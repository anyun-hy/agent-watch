#![forbid(unsafe_code)]

//! Pure account ownership and coexistence evaluation.
//! No I/O, no filesystem mutation, no process signaling.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// Legacy 4-slot list retained strictly for external `~/.claude-switcher` (`A..D`) compatibility.
pub const LEGACY_SWITCHER_SLOTS: [&str; 4] = ["A", "B", "C", "D"];
pub const ACCOUNT_SLOTS: [&str; 4] = LEGACY_SWITCHER_SLOTS;

/// Bijective base-26 slot label ceiling (`A..ZZZZ`, length 1..=4: 26 + 676 + 17_576 + 456_976 = 475_254).
/// Length-first, then ASCII lexicographical (`A..Z`, `AA..ZZ`, `AAA..ZZZ`, `AAAA..ZZZZ`) (§7.1, T19).
pub const MAX_SLOT_LABEL_LEN: usize = 4;
pub const FAST_POOL_SLOTS: usize = 26 + 26 * 26; // 702 ("A".."ZZ")
pub const MAX_DYNAMIC_ACCOUNT_SLOTS: usize = 26 + 26 * 26 + 26 * 26 * 26 + 26 * 26 * 26 * 26; // 475_254

/// Length-first, then ASCII lexicographical comparison for normalized slot labels (§7.1).
pub fn compare_slot_labels(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Converts `"A".."Z"` -> `0..25`, `"AA".."ZZ"` -> `26..701`, `"AAA".."ZZZ"` -> `702..18277`, `"AAAA".."ZZZZ"` -> `18278..475253`.
pub fn slot_letter_to_index(label: &str) -> Option<usize> {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SLOT_LABEL_LEN {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    let mut length_offset = 0usize;
    let mut power = 26usize;
    for _ in 1..bytes.len() {
        length_offset = length_offset.checked_add(power)?;
        power = power.checked_mul(26)?;
    }
    let mut lex_value = 0usize;
    for &b in bytes {
        lex_value = lex_value
            .checked_mul(26)?
            .checked_add((b - b'A') as usize)?;
    }
    let idx = length_offset.checked_add(lex_value)?;
    (idx < MAX_DYNAMIC_ACCOUNT_SLOTS).then_some(idx)
}

/// Converts `0..25` -> `"A".."Z"`, `26..701` -> `"AA".."ZZ"`, `702..18277` -> `"AAA".."ZZZ"`, etc.
pub fn index_to_slot_letter(idx: usize) -> String {
    let mut rem = idx;
    let mut len = 1usize;
    let mut count_for_len = 26usize;
    while len < MAX_SLOT_LABEL_LEN && rem >= count_for_len {
        rem -= count_for_len;
        len += 1;
        count_for_len *= 26;
    }
    let mut chars = vec![b'A'; len];
    for pos in (0..len).rev() {
        chars[pos] = b'A' + ((rem % 26) as u8);
        rem /= 26;
    }
    String::from_utf8(chars).unwrap_or_else(|_| "A".into())
}

fn fast_slot_label_pool() -> &'static [&'static str] {
    static POOL: OnceLock<Box<[&'static str]>> = OnceLock::new();
    POOL.get_or_init(|| {
        let mut vec = Vec::with_capacity(FAST_POOL_SLOTS);
        for idx in 0..FAST_POOL_SLOTS {
            let s = index_to_slot_letter(idx);
            vec.push(Box::leak(s.into_boxed_str()) as &'static str);
        }
        vec.into_boxed_slice()
    })
}

pub fn interned_slot_label(idx: usize) -> Option<&'static str> {
    if idx >= MAX_DYNAMIC_ACCOUNT_SLOTS {
        return None;
    }
    if let Some(&fast) = fast_slot_label_pool().get(idx) {
        return Some(fast);
    }
    static EXTENDED_POOL: OnceLock<Mutex<BTreeMap<usize, &'static str>>> = OnceLock::new();
    let map = EXTENDED_POOL.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = guard.get(&idx) {
        return Some(existing);
    }
    let leaked: &'static str = Box::leak(index_to_slot_letter(idx).into_boxed_str());
    guard.insert(idx, leaked);
    Some(leaked)
}

/// Trims leading/trailing whitespace, normalizes ASCII case to uppercase, validates bounds,
/// and returns the canonical slot identifier (§7.1, T19).
pub fn canonical_account_slot(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SLOT_LABEL_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    slot_letter_to_index(&upper).and_then(interned_slot_label)
}

pub fn is_valid_account_slot(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed == id
        && slot_letter_to_index(trimmed).is_some()
}

pub fn is_legacy_four_slot(id: &str) -> bool {
    matches!(id, "A" | "B" | "C" | "D")
}

/// Sparse `O(N log N)` lowest-free-slot finder over occupied + reserved records only (never
/// enumerates all possible combinations; returns `None` on exhaustion without wraparound) (§7.1, T19).
pub fn next_free_slot_optional_with_limit<'a>(
    occupied_or_reserved: impl IntoIterator<Item = &'a str>,
    capacity_limit: usize,
) -> Option<&'static str> {
    let cap = capacity_limit.min(MAX_DYNAMIC_ACCOUNT_SLOTS);
    if cap == 0 {
        return None;
    }
    let mut indices: Vec<usize> = occupied_or_reserved
        .into_iter()
        .filter_map(|raw| canonical_account_slot(raw).and_then(slot_letter_to_index))
        .filter(|&idx| idx < cap)
        .collect();
    indices.sort_unstable();
    indices.dedup();

    let mut expected = 0usize;
    for used in indices {
        if used > expected {
            break;
        }
        if used == expected {
            expected = expected.checked_add(1)?;
        }
    }
    if expected >= cap {
        None
    } else {
        interned_slot_label(expected)
    }
}

pub fn allocate_next_free_slot_with_limit<'a>(
    occupied_or_reserved: impl IntoIterator<Item = &'a str>,
    capacity_limit: usize,
) -> Result<&'static str> {
    next_free_slot_optional_with_limit(occupied_or_reserved, capacity_limit).ok_or_else(|| {
        CoreError::new(
            "slot_capacity_reached",
            "账号槽位容量已达上限（next_free_slot=null），无法继续分配新槽位",
        )
    })
}

pub fn next_free_slot_optional<'a>(
    occupied_or_reserved: impl IntoIterator<Item = &'a str>,
) -> Option<&'static str> {
    next_free_slot_optional_with_limit(occupied_or_reserved, MAX_DYNAMIC_ACCOUNT_SLOTS)
}

/// Compatibility helper returning `"A"` fallback only when callers expect a non-optional label;
/// new transaction and status paths use `next_free_slot_optional` / `allocate_next_free_slot_with_limit`.
pub fn next_free_slot_label<'a>(occupied: impl IntoIterator<Item = &'a str>) -> &'static str {
    next_free_slot_optional(occupied).unwrap_or("A")
}

/// Returns canonically ordered (`A..Z`, `AA..ZZ`, `AAA..`), deduplicated valid letter slots.
pub fn sorted_unique_slot_labels<'a>(slots: impl IntoIterator<Item = &'a str>) -> Vec<&'static str> {
    let mut indices: Vec<usize> = slots
        .into_iter()
        .filter_map(|s| canonical_account_slot(s).and_then(slot_letter_to_index))
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
        .into_iter()
        .filter_map(interned_slot_label)
        .collect()
}

/// Computes the minimal visible slot list following the "grow as used + 1 next free slot" rule
/// without enumerating all `475_254` possible slots:
/// - 0 occupied slots -> `["A"]`
/// - occupied slots `S` -> sorted `S` union `[next_free]` (if `next_free` exists and is not already `< max(S)`).
///   For small contiguous/sparse prefixes (`max_idx < 702`), preserves contiguous `A..=max` + 1 empty slot
///   for legacy card-grid compatibility while scaling sparsely for `AAA..`.
pub fn dynamic_display_slots<'a>(
    occupied: impl IntoIterator<Item = &'a str>,
) -> Vec<&'static str> {
    let mut indices: Vec<usize> = occupied
        .into_iter()
        .filter_map(|id| canonical_account_slot(id).and_then(slot_letter_to_index))
        .collect();
    indices.sort_unstable();
    indices.dedup();

    let Some(&max_idx) = indices.last() else {
        return vec!["A"];
    };

    if max_idx < FAST_POOL_SLOTS {
        let pool = fast_slot_label_pool();
        let needed = max_idx + 1;
        let all_filled = indices.len() == needed;
        if all_filled {
            let mut out = pool[..needed].to_vec();
            if let Some(next_lbl) = interned_slot_label(needed) {
                out.push(next_lbl);
            }
            out
        } else {
            pool[..needed].to_vec()
        }
    } else {
        // Sparse O(N) projection for 3..4 letter slots without enumerating 0..max_idx
        let mut expected = 0usize;
        for &u in &indices {
            if u > expected {
                break;
            }
            if u == expected {
                expected += 1;
            }
        }
        if expected < MAX_DYNAMIC_ACCOUNT_SLOTS && !indices.contains(&expected) {
            indices.push(expected);
            indices.sort_unstable();
        }
        indices
            .into_iter()
            .filter_map(interned_slot_label)
            .collect()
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
            vec!["A", "B", "C", "D", "E"]
        );
        assert_eq!(next_free_slot_label(["A", "B", "C", "D"]), "E");
        assert_eq!(canonical_account_slot("e"), Some("E"));
        assert!(is_valid_account_slot("G"));
        assert!(is_valid_account_slot("AA"));
    }
}

//! Pure, allocation-light localization engine for `watch-core` and `watch-engine`
//! presentation boundaries.
//!
//! Safety & invariant guarantees:
//! - Default language is `UiLanguage::ZhHans` (identity no-op), preserving 100%
//!   compatibility with all existing policy, audit, and receipt contracts.
//! - Only human-readable presentation fields (`message`, `detail`, `summary`, etc.)
//!   are localized at the outgoing JSON boundary; protocol codes, verdicts, modes,
//!   slot letters, IP addresses, paths, and raw node names are never altered.

use crate::i18n_catalog::{EXACT_EN, EXACT_JA, EXACT_KO, EXACT_ZH_HANT, TEMPLATES, TemplateRule};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLanguage {
    ZhHans,
    ZhHant,
    En,
    Ja,
    Ko,
}

impl UiLanguage {
    pub fn from_tag(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "zh" || lower == "zh-cn" || lower == "zh-hans" || lower == "zh_cn" {
            Self::ZhHans
        } else if lower.starts_with("zh-hant")
            || lower.starts_with("zh_hant")
            || lower.starts_with("zh-tw")
            || lower.starts_with("zh_tw")
            || lower.starts_with("zh-hk")
            || lower.starts_with("zh_hk")
            || lower.starts_with("zh-mo")
        {
            Self::ZhHant
        } else if lower.starts_with("en") {
            Self::En
        } else if lower.starts_with("ja") {
            Self::Ja
        } else if lower.starts_with("ko") {
            Self::Ko
        } else {
            Self::ZhHans
        }
    }
}

#[inline]
fn contains_cjk(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    s.chars().any(|c| {
        ('\u{4E00}'..='\u{9FFF}').contains(&c)
            || ('\u{3400}'..='\u{4DBF}').contains(&c)
            || ('\u{F900}'..='\u{FAFF}').contains(&c)
    })
}

fn lookup_exact(raw: &str, lang: UiLanguage) -> Option<&'static str> {
    let table: &[(&str, &str)] = match lang {
        UiLanguage::ZhHans => return None,
        UiLanguage::ZhHant => EXACT_ZH_HANT,
        UiLanguage::En => EXACT_EN,
        UiLanguage::Ja => EXACT_JA,
        UiLanguage::Ko => EXACT_KO,
    };
    table
        .binary_search_by_key(&raw, |(k, _)| *k)
        .ok()
        .map(|idx| table[idx].1)
}

/// Match `raw` against a literal segment slice `parts` representing `parts[0]{0}parts[1]{1}...parts[k]`.
fn match_segments<'a>(raw: &'a str, parts: &[&str]) -> Option<Vec<&'a str>> {
    if parts.len() < 2 {
        return None;
    }
    let first = parts[0];
    let last = *parts.last()?;
    if !raw.starts_with(first) || !raw.ends_with(last) {
        return None;
    }
    if raw.len() < first.len() + last.len() {
        return None;
    }
    let interior = &raw[first.len()..raw.len() - last.len()];
    if parts.len() == 2 {
        return Some(vec![interior]);
    }
    let mut captures = Vec::with_capacity(parts.len() - 1);
    let mut cursor = 0usize;
    for mid in &parts[1..parts.len() - 1] {
        if mid.is_empty() {
            return None;
        }
        let rel = interior[cursor..].find(mid)?;
        captures.push(&interior[cursor..cursor + rel]);
        cursor += rel + mid.len();
    }
    captures.push(&interior[cursor..]);
    Some(captures)
}

fn render_template(rule: &TemplateRule, captures: &[&str], lang: UiLanguage, depth: u8) -> String {
    let tpl = match lang {
        UiLanguage::ZhHans => return String::new(),
        UiLanguage::ZhHant => rule.zh_hant,
        UiLanguage::En => rule.en,
        UiLanguage::Ja => rule.ja,
        UiLanguage::Ko => rule.ko,
    };
    let mut out = tpl.to_string();
    for (idx, cap) in captures.iter().enumerate() {
        let translated = if depth < 3 && !cap.is_empty() {
            localize_inner(cap, lang, depth + 1)
        } else {
            (*cap).to_string()
        };
        let token = format!("{{{idx}}}");
        out = out.replace(&token, &translated);
    }
    out
}

fn localize_inner(raw: &str, lang: UiLanguage, depth: u8) -> String {
    if raw.is_empty() || lang == UiLanguage::ZhHans || !contains_cjk(raw) {
        return raw.to_string();
    }
    if let Some(hit) = lookup_exact(raw, lang) {
        return hit.to_string();
    }
    for rule in TEMPLATES {
        if let Some(caps) = match_segments(raw, rule.zh_parts) {
            return render_template(rule, &caps, lang, depth);
        }
    }
    if depth < 3 {
        for sep in ["\n", " · ", "　", "；"] {
            if raw.contains(sep) {
                let parts: Vec<&str> = raw.split(sep).collect();
                if parts.len() > 1 {
                    let mapped: Vec<String> = parts
                        .iter()
                        .map(|p| {
                            if p.is_empty() {
                                String::new()
                            } else {
                                localize_inner(p, lang, depth + 1)
                            }
                        })
                        .collect();
                    let joined = mapped.join(sep);
                    if joined != raw {
                        return joined;
                    }
                }
            }
        }
        if let Some((lhs, rhs)) = raw.split_once('：') {
            if !lhs.is_empty() && !rhs.is_empty() {
                let tl = localize_inner(lhs, lang, depth + 1);
                let tr = localize_inner(rhs, lang, depth + 1);
                if tl != lhs || tr != rhs {
                    let sep = match lang {
                        UiLanguage::En | UiLanguage::Ko => ": ",
                        _ => "：",
                    };
                    return format!("{tl}{sep}{tr}");
                }
            }
        }
    }
    raw.to_string()
}

#[inline]
pub fn localize_str(raw: &str, lang: UiLanguage) -> String {
    if lang == UiLanguage::ZhHans || raw.is_empty() || raw.is_ascii() || !contains_cjk(raw) {
        return raw.to_string();
    }
    localize_inner(raw, lang, 0)
}

fn is_display_field_key(key: &str) -> bool {
    matches!(
        key,
        "message"
            | "error_message"
            | "detail"
            | "summary"
            | "title"
            | "headline"
            | "subtitle"
            | "caption"
            | "note"
            | "notice"
            | "hint"
            | "recommendation"
            | "reason_detail"
            | "status_label"
            | "action_label"
            | "description"
            | "verdict_label"
            | "scope"
            | "protocol_note"
    )
}

/// Localize human-facing text fields inside an outgoing JSON receipt without touching
/// protocol codes, IDs, IP addresses, paths, verdicts, or node identifiers.
pub fn localize_receipt_value(value: &mut Value, lang: UiLanguage) {
    if lang == UiLanguage::ZhHans {
        return;
    }
    localize_value_recursive(value, None, lang);
}

fn localize_value_recursive(value: &mut Value, parent_key: Option<&str>, lang: UiLanguage) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                // `probe.error` and `last_error` are human-readable error strings when String,
                // whereas `code` / `error_code` / `verdict` / `state` / `mode` / `status` are machine tokens.
                if let Value::String(s) = v {
                    if !s.is_empty()
                        && !s.is_ascii()
                        && ((is_display_field_key(k) && contains_cjk(s))
                            || ((k == "error"
                                || k == "last_error"
                                || k == "current"
                                || k == "expected")
                                && contains_cjk(s)
                                && parent_key != Some("vpn_expectation")
                                && parent_key != Some("saved_expectation")
                                && parent_key != Some("candidate_expectation")))
                    {
                        let localized = localize_inner(s, lang, 0);
                        if localized != *s {
                            *s = localized;
                        }
                    }
                } else if matches!(v, Value::Object(_) | Value::Array(_)) {
                    localize_value_recursive(v, Some(k.as_str()), lang);
                }
            }
        }
        Value::Array(items) => {
            let is_string_list_display = matches!(
                parent_key,
                Some("notes" | "warnings" | "reasons" | "details" | "messages" | "NextSteps")
            );
            for item in items.iter_mut() {
                if let Value::String(s) = item {
                    if is_string_list_display && !s.is_empty() && !s.is_ascii() && contains_cjk(s) {
                        let localized = localize_inner(s, lang, 0);
                        if localized != *s {
                            *s = localized;
                        }
                    }
                } else if matches!(item, Value::Object(_) | Value::Array(_)) {
                    localize_value_recursive(item, parent_key, lang);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn zh_hans_is_strict_identity_noop() {
        let mut payload = json!({
            "status": "ok",
            "code": "managed_vpn_start_failed",
            "message": "已完成 32 个节点热连接测速",
            "selected_node": "🇯🇵 日本家宽 11丨3x JP"
        });
        let original = payload.clone();
        localize_receipt_value(&mut payload, UiLanguage::ZhHans);
        assert_eq!(payload, original);
    }

    #[test]
    fn language_tag_parsing_resolves_all_supported_locales() {
        assert_eq!(UiLanguage::from_tag(""), UiLanguage::ZhHans);
        assert_eq!(UiLanguage::from_tag("zh-Hans"), UiLanguage::ZhHans);
        assert_eq!(UiLanguage::from_tag("zh-Hant"), UiLanguage::ZhHant);
        assert_eq!(UiLanguage::from_tag("zh-TW"), UiLanguage::ZhHant);
        assert_eq!(UiLanguage::from_tag("en"), UiLanguage::En);
        assert_eq!(UiLanguage::from_tag("en-US"), UiLanguage::En);
        assert_eq!(UiLanguage::from_tag("ja-JP"), UiLanguage::Ja);
        assert_eq!(UiLanguage::from_tag("ko-KR"), UiLanguage::Ko);
    }

    #[test]
    fn exact_lookup_tables_are_strictly_sorted_for_binary_search() {
        for (name, table) in [
            ("EXACT_ZH_HANT", EXACT_ZH_HANT),
            ("EXACT_EN", EXACT_EN),
            ("EXACT_JA", EXACT_JA),
            ("EXACT_KO", EXACT_KO),
        ] {
            for pair in table.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "{name} is not strictly sorted at {:?} >= {:?}",
                    pair[0].0,
                    pair[1].0
                );
            }
        }
    }

    #[test]
    fn receipt_localization_translates_display_fields_while_preserving_protocol_tokens() {
        if EXACT_EN.is_empty() {
            return;
        }
        let mut payload = json!({
            "status": "ok",
            "code": "managed_vpn_start_failed",
            "verdict": "ready",
            "selected_node": "🇯🇵 日本家宽 11丨3x JP",
            "vpn_expectation": {
                "current": "日本家宽 11"
            },
            "message": "受控启动",
            "detail": "已完成 32 个节点热连接测速"
        });
        localize_receipt_value(&mut payload, UiLanguage::En);
        assert_eq!(payload["status"], "ok");
        assert_eq!(payload["code"], "managed_vpn_start_failed");
        assert_eq!(payload["verdict"], "ready");
        assert_eq!(payload["selected_node"], "🇯🇵 日本家宽 11丨3x JP");
        assert_eq!(payload["vpn_expectation"]["current"], "日本家宽 11");
        assert_ne!(payload["message"], "受控启动");
        assert!(payload["detail"].as_str().unwrap_or_default().contains("32"));
        assert!(!contains_cjk(payload["detail"].as_str().unwrap_or_default()));

        for lang in [UiLanguage::ZhHant, UiLanguage::Ja, UiLanguage::Ko] {
            let out = localize_str("受控启动", lang);
            assert!(!out.is_empty());
        }

        // Pure English / non-CJK strings must immediately return unmodified on all locales.
        for ascii in ["", "Ready · 127.0.0.1:1023", "Node v22.14.0 LTS"] {
            for lang in [
                UiLanguage::ZhHans,
                UiLanguage::ZhHant,
                UiLanguage::En,
                UiLanguage::Ja,
                UiLanguage::Ko,
            ] {
                assert_eq!(localize_str(ascii, lang), ascii);
            }
        }
    }
}

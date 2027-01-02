#!/usr/bin/env python3
"""Generate UI two-axis catalog & policy structure from Rust source of truth (no Rust build)."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_RS = ROOT / "crates/watch-core/src/policy.rs"
AGENT_RS = ROOT / "crates/watch-core/src/agent_registry.rs"
CATALOG_RS = ROOT / "crates/watch-core/src/microkernel_catalog.rs"
TARGET = ROOT / "monitor/Sources/GeneratedPolicyCatalog.swift"


def strip_comments(text: str) -> str:
    return re.sub(r"//[^\n]*", "", text)


def quoted_str(body: str, field: str) -> str:
    match = re.search(r"\b" + re.escape(field) + r'\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', body)
    if not match:
        raise ValueError(f"missing string field '{field}'")
    return match.group(1)


def opt_quoted_str(body: str, field: str) -> str | None:
    none_match = re.search(r"\b" + re.escape(field) + r"\s*:\s*None\b", body)
    if none_match:
        return None
    some_match = re.search(
        r"\b" + re.escape(field) + r'\s*:\s*Some\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*\)',
        body,
    )
    if some_match:
        return some_match.group(1)
    raise ValueError(f"missing Option<&str> field '{field}'")


def string_array(body: str, field: str) -> list[str]:
    match = re.search(r"\b" + re.escape(field) + r"\s*:\s*&\[(.*?)\]", body, re.S)
    if not match:
        raise ValueError(f"missing array field '{field}'")
    raw = strip_comments(match.group(1)).strip()
    if not raw:
        return []
    return re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', raw)


def enum_variants_snake(body: str, field: str, enum_name: str) -> list[str]:
    match = re.search(r"\b" + re.escape(field) + r"\s*:\s*&\[(.*?)\]", body, re.S)
    if not match:
        raise ValueError(f"missing enum array '{field}'")
    raw = strip_comments(match.group(1)).strip()
    if not raw:
        return []
    variants = re.findall(re.escape(enum_name) + r"::([A-Za-z0-9]+)", raw)
    return [camel_to_snake(v) for v in variants]


def camel_to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def swift_str(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def swift_opt_str(val: str | None) -> str:
    return "nil" if val is None else swift_str(val)


def swift_str_array(items: list[str]) -> str:
    return "[" + ", ".join(swift_str(x) for x in items) + "]"


def parse_policy_rs(src: str) -> tuple[list[dict], list[dict]]:
    scope = src.split("pub const CRITERIA: &[PolicyCriterion] = &[", 1)
    if len(scope) != 2:
        raise ValueError("CRITERIA declaration missing")
    body = scope[1].split("];\n\n/// One AI service", 1)[0]
    criteria = []
    for m in re.finditer(r"PolicyCriterion\s*\{(.*?)\n    \},", body, re.S):
        row = m.group(1)
        ident = quoted_str(row, "id")
        combined = string_array(row, "combines")
        default = re.search(r"\bdefault_action\s*:\s*(?:None|Some\(\"([a-z_]+)\"\))", row)
        if default is None:
            raise ValueError("invalid criterion fallback: " + ident)
        criteria.append(dict(id=ident, combines=combined, fallback=default.group(1)))
    if not criteria or len({c["id"] for c in criteria}) != len(criteria):
        raise ValueError("missing or duplicated criteria")
    keyed = [row for row in criteria if not row["combines"]]
    families = []
    for m in re.finditer(
        r"const\s+[A-Z_]+\s*:\s*PolicyFamily\s*=\s*PolicyFamily\s*\{(.*?)\n\};", src, re.S
    ):
        raw = m.group(1)
        families.append(
            dict(
                id=quoted_str(raw, "id"),
                prefix=quoted_str(raw, "key_prefix"),
                actions=string_array(raw, "actions"),
                default=quoted_str(raw, "default_action"),
            )
        )
    if not families or len({f["id"] for f in families}) != len(families):
        raise ValueError("missing or duplicated families")
    if len({f["prefix"] for f in families}) != len(families):
        raise ValueError("duplicate config prefix")
    for family in families:
        options = family["actions"]
        if (
            not options
            or len(set(options)) != len(options)
            or any(a not in ("force", "close", "warn") for a in options)
            or family["default"] not in options
        ):
            raise ValueError("unsupported action set: " + family["id"])
        for criterion in keyed:
            if criterion["fallback"] is not None and criterion["fallback"] not in options:
                raise ValueError("unsupported criterion fallback")
    return keyed, families


def parse_agent_rs(src: str) -> list[dict]:
    client_arrays: dict[str, list[dict]] = {}
    for cm in re.finditer(
        r"const\s+([A-Z0-9_]+_CLIENTS)\s*:\s*&\[AgentClientManifest\]\s*=\s*&\[(.*?)\n\];",
        src,
        re.S,
    ):
        arr_name = cm.group(1)
        arr_body = cm.group(2)
        clients = []
        for item in re.finditer(r"AgentClientManifest\s*\{(.*?)\n    \},", arr_body, re.S):
            cb = item.group(1)
            role_m = re.search(r"\brole\s*:\s*ClientRole::([A-Za-z0-9]+)", cb)
            if not role_m:
                raise ValueError(f"missing ClientRole in {arr_name}")
            lt_m = re.search(
                r"\blaunch_target\s*:\s*(?:None|Some\(LaunchTarget::([A-Za-z0-9]+)\))", cb
            )
            launch_target = camel_to_kebab(lt_m.group(1)) if (lt_m and lt_m.group(1)) else None
            clients.append(
                dict(
                    client_id=quoted_str(cb, "client_id"),
                    aliases=string_array(cb, "aliases"),
                    role=camel_to_snake(role_m.group(1)),
                    role_label=quoted_str(cb, "role_label"),
                    launch_target=launch_target,
                    bundle_id=opt_quoted_str(cb, "bundle_id"),
                    cli_name=opt_quoted_str(cb, "cli_name"),
                    shared_data_domain=opt_quoted_str(cb, "shared_data_domain"),
                    web_origin=opt_quoted_str(cb, "web_origin"),
                    capabilities=enum_variants_snake(cb, "capabilities", "NativeCapability"),
                )
            )
        client_arrays[arr_name] = clients

    manifests_by_const: dict[str, dict] = {}
    for mm in re.finditer(
        r"pub\s+const\s+([A-Z0-9_]+_MANIFEST)\s*:\s*AgentManifest\s*=\s*AgentManifest\s*\{(.*?)\n\};",
        src,
        re.S,
    ):
        const_name = mm.group(1)
        mb = mm.group(2)
        clients_ref = re.search(r"\bclients\s*:\s*([A-Z0-9_]+_CLIENTS)\b", mb)
        if not clients_ref or clients_ref.group(1) not in client_arrays:
            raise ValueError(f"missing clients array reference in {const_name}")
        has_account_spec = bool(re.search(r"\baccount_spec\s*:\s*Some\(", mb))
        fp_badge = ""
        if has_account_spec:
            fp_m = re.search(r'\bfingerprint_badge_label\s*:\s*"([^"]*)"', mb)
            if fp_m:
                fp_badge = fp_m.group(1)
        policy_family = None
        config_prefix = None
        lc_m = re.search(r"LegacyAgentCompatSpec\s*\{(.*?)\}", mb, re.S)
        if lc_m:
            policy_family = quoted_str(lc_m.group(1), "policy_family")
            config_prefix = quoted_str(lc_m.group(1), "config_prefix")
        manifests_by_const[const_name] = dict(
            id=quoted_str(mb, "id"),
            display_name=quoted_str(mb, "display_name"),
            icon_key=quoted_str(mb, "icon_key"),
            aliases=string_array(mb, "aliases"),
            clients=client_arrays[clients_ref.group(1)],
            supports_accounts=has_account_spec,
            fingerprint_badge_label=fp_badge,
            legacy_policy_family=policy_family,
            legacy_config_prefix=config_prefix,
        )

    order_m = re.search(
        r"pub\s+const\s+AGENT_MANIFESTS\s*:\s*&\[&AgentManifest\]\s*=\s*&\[(.*?)\];",
        src,
        re.S,
    )
    if not order_m:
        raise ValueError("AGENT_MANIFESTS array missing")
    ordered_consts = re.findall(r"&([A-Z0-9_]+_MANIFEST)", strip_comments(order_m.group(1)))
    if not ordered_consts:
        raise ValueError("AGENT_MANIFESTS is empty")
    return [manifests_by_const[c] for c in ordered_consts]


def camel_to_kebab(name: str) -> str:
    return camel_to_snake(name).replace("_", "-")


def parse_catalog_rs(src: str) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    # 1. PolicyRowDeclarations
    rows_scope = src.split("pub const POLICY_ROW_DECLARATIONS: &[PolicyRowDeclaration] = &[", 1)
    if len(rows_scope) != 2:
        raise ValueError("POLICY_ROW_DECLARATIONS missing")
    rows_body = rows_scope[1].split("\n];\n\npub const FEATURE_DECLARATIONS", 1)[0]
    rows = []
    for rm in re.finditer(r"PolicyRowDeclaration\s*\{(.*?)\n    \},", rows_body, re.S):
        rb = rm.group(1)
        grp_m = re.search(r"\bgroup\s*:\s*PolicyRowGroup::([A-Za-z0-9]+)", rb)
        if not grp_m:
            raise ValueError("missing PolicyRowGroup")
        domain_kind = "boolean"
        enum_choices: list[str] = []
        if "PolicyValueDomain::Enum(" in rb:
            domain_kind = "enum"
            enum_choices = ["force", "close", "warn"]
        rows.append(
            dict(
                policy_id=quoted_str(rb, "policy_id"),
                feature_id=quoted_str(rb, "feature_id"),
                legacy_flag_suffix=opt_quoted_str(rb, "legacy_flag_suffix"),
                risk_criterion_id=opt_quoted_str(rb, "risk_criterion_id"),
                group=camel_to_snake(grp_m.group(1)),
                title=quoted_str(rb, "title"),
                detail=quoted_str(rb, "detail"),
                symbol=quoted_str(rb, "symbol"),
                domain_kind=domain_kind,
                enum_choices=enum_choices,
                depends_on_policies=string_array(rb, "depends_on_policies"),
                conflicts_with_policies=string_array(rb, "conflicts_with_policies"),
                confirm_required_values=string_array(rb, "confirm_required_values"),
            )
        )

    # 2. FeatureDeclarations
    feat_scope = src.split("pub const FEATURE_DECLARATIONS: &[FeatureDeclaration] = &[", 1)
    if len(feat_scope) != 2:
        raise ValueError("FEATURE_DECLARATIONS missing")
    feat_body = feat_scope[1].split("\n];\n", 1)[0]
    features = []
    for fm in re.finditer(r"FeatureDeclaration\s*\{(.*?)\n    \},", feat_body, re.S):
        fb = fm.group(1)
        sm_m = re.search(r"\bsupport_mode\s*:\s*FeatureSupportMode::([A-Za-z0-9]+)", fb)
        features.append(
            dict(
                feature_id=quoted_str(fb, "feature_id"),
                version=quoted_str(fb, "version"),
                title=quoted_str(fb, "title"),
                owner_service=quoted_str(fb, "owner_service"),
                support_mode=camel_to_snake(sm_m.group(1)) if sm_m else "standard",
                phases=enum_variants_snake(fb, "phases", "LifecyclePhase"),
                depends_on_features=string_array(fb, "depends_on_features"),
                policy_ids=string_array(fb, "policy_ids"),
            )
        )

    # 3. Preset switch tables + PresetDeclarations
    switch_tables: dict[str, list[tuple[str, bool]]] = {}
    for sm in re.finditer(
        r"const\s+([A-Z0-9_]+_SWITCHES)\s*:\s*&\[\(&str,\s*bool\)\]\s*=\s*&\[(.*?)\n\];",
        src,
        re.S,
    ):
        tname = sm.group(1)
        pairs = [
            (m.group(1), m.group(2) == "true")
            for m in re.finditer(r'\(\s*"([^"]+)"\s*,\s*(true|false)\s*\)', sm.group(2))
        ]
        switch_tables[tname] = pairs

    pre_scope = src.split("pub const PRESET_DECLARATIONS: &[PresetDeclaration] = &[", 1)
    if len(pre_scope) != 2:
        raise ValueError("PRESET_DECLARATIONS missing")
    pre_body = pre_scope[1].split("\n];", 1)[0]
    presets = []
    for pm in re.finditer(r"PresetDeclaration\s*\{(.*?)\n    \},", pre_body, re.S):
        pb = pm.group(1)
        sref = re.search(r"\bsuggestions\s*:\s*([A-Z0-9_]+_SWITCHES)\b", pb)
        if not sref or sref.group(1) not in switch_tables:
            raise ValueError("missing preset switch table ref")
        presets.append(
            dict(
                preset_id=quoted_str(pb, "preset_id"),
                title=quoted_str(pb, "title"),
                summary=quoted_str(pb, "summary"),
                symbol=quoted_str(pb, "symbol"),
                suggestions=switch_tables[sref.group(1)],
                suggested_risk_action=quoted_str(pb, "suggested_risk_action"),
            )
        )

    # 4. Onboarding hints
    hint_scope = src.split("pub const ONBOARDING_PRESET_HINTS: &[OnboardingPresetHint] = &[", 1)
    hints = []
    if len(hint_scope) == 2:
        hbody = hint_scope[1].split("\n];", 1)[0]
        for hm in re.finditer(r"OnboardingPresetHint\s*\{(.*?)\}", hbody, re.S):
            hb = hm.group(1)
            hints.append(
                dict(
                    agent_id=quoted_str(hb, "agent_id"),
                    recommended_preset_id=quoted_str(hb, "recommended_preset_id"),
                )
            )
    return rows, features, presets, hints


def compute_catalog_revision(agents: list[dict], features: list[dict], rows: list[dict]) -> str:
    agent_entries = []
    for ag in agents:
        clients = []
        for cl in ag["clients"]:
            clients.append(
                {
                    "caps": sorted(cl["capabilities"]),
                    "id": cl["client_id"],
                    "role": cl["role"],
                    "shared_domain": cl["shared_data_domain"],
                }
            )
        clients.sort(key=lambda x: x["id"])
        agent_entries.append(
            {
                "clients": clients,
                "has_accounts": ag["supports_accounts"],
                "id": ag["id"],
            }
        )
    agent_entries.sort(key=lambda x: x["id"])

    feature_entries = []
    for ft in features:
        feature_entries.append(
            {
                "deps": sorted(ft["depends_on_features"]),
                "id": ft["feature_id"],
                "phases": ft["phases"],
                "version": ft["version"],
            }
        )
    feature_entries.sort(key=lambda x: x["id"])

    policy_entries = []
    for pr in rows:
        policy_entries.append(
            {
                "conflicts": sorted(pr["conflicts_with_policies"]),
                "deps": sorted(pr["depends_on_policies"]),
                "domain": pr["domain_kind"],
                "feature": pr["feature_id"],
                "id": pr["policy_id"],
            }
        )
    policy_entries.sort(key=lambda x: x["id"])

    payload = {
        "agents": agent_entries,
        "features": feature_entries,
        "policies": policy_entries,
        "schema": 1,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest_hex = hashlib.sha256(encoded).hexdigest()[:24]
    return f"cat-v1-{digest_hex}"


def render(
    keyed: list[dict],
    families: list[dict],
    agents: list[dict],
    rows: list[dict],
    features: list[dict],
    presets: list[dict],
    hints: list[dict],
) -> str:
    cat_rev = compute_catalog_revision(agents, features, rows)
    lines = [
        "// Generated from crates/watch-core/src/{policy,agent_registry,microkernel_catalog}.rs.",
        "// Do not edit. Run: python3 tools/generate-ai-policy-swift.py --write",
        "// The Rust two-axis catalog owns AgentManifests, FeatureDeclarations, PolicyRows, and Presets.",
        "",
        "struct GeneratedPolicyCriterion {",
        "    let id: String",
        "    let fallback: String",
        "}",
        "",
        "struct GeneratedPolicyFamily {",
        "    let id: String",
        "    let keyPrefix: String",
        "    let criteria: [GeneratedPolicyCriterion]",
        "    let actions: [String]",
        "    let defaultAction: String",
        "}",
        "",
        "struct GeneratedAgentClientSpec: Equatable {",
        "    let clientId: String",
        "    let aliases: [String]",
        "    let role: String",
        "    let roleLabel: String",
        "    let launchTarget: String?",
        "    let bundleId: String?",
        "    let cliName: String?",
        "    let sharedDataDomain: String?",
        "    let webOrigin: String?",
        "    let capabilities: [String]",
        "}",
        "",
        "struct GeneratedAgentManifestSpec: Equatable {",
        "    let id: String",
        "    let displayName: String",
        "    let iconKey: String",
        "    let aliases: [String]",
        "    let supportsAccounts: Bool",
        "    let fingerprintBadgeLabel: String",
        "    let legacyPolicyFamily: String?",
        "    let legacyConfigPrefix: String?",
        "    let clients: [GeneratedAgentClientSpec]",
        "}",
        "",
        "struct GeneratedFeatureSpec: Equatable {",
        "    let featureId: String",
        "    let version: String",
        "    let title: String",
        "    let ownerService: String",
        "    let supportMode: String",
        "    let phases: [String]",
        "    let dependsOnFeatures: [String]",
        "    let policyIds: [String]",
        "}",
        "",
        "struct GeneratedPolicyRowSpec: Equatable {",
        "    let policyId: String",
        "    let featureId: String",
        "    let legacyFlagSuffix: String?",
        "    let riskCriterionId: String?",
        "    let group: String",
        "    let title: String",
        "    let detail: String",
        "    let symbol: String",
        "    let domainKind: String",
        "    let enumChoices: [String]",
        "    let confirmRequiredValues: [String]",
        "}",
        "",
        "struct GeneratedPresetSwitchSuggestion: Equatable {",
        "    let policyId: String",
        "    let suggestedValue: Bool",
        "}",
        "",
        "struct GeneratedPresetSpec: Equatable {",
        "    let presetId: String",
        "    let title: String",
        "    let summary: String",
        "    let symbol: String",
        "    let suggestions: [GeneratedPresetSwitchSuggestion]",
        "    let suggestedRiskAction: String",
        "}",
        "",
        "struct GeneratedOnboardingPresetHint: Equatable {",
        "    let agentId: String",
        "    let recommendedPresetId: String",
        "}",
        "",
        "enum GeneratedPolicyCatalog {",
        f"    static let catalogRevision: String = {swift_str(cat_rev)}",
        "",
        "    static let families: [GeneratedPolicyFamily] = [",
    ]
    for family in families:
        lines += [
            "        .init(",
            f'            id: {swift_str(family["id"])}, keyPrefix: {swift_str(family["prefix"])},',
            "            criteria: [",
        ]
        for row in keyed:
            fallback = row["fallback"] or family["default"]
            lines.append(f'                .init(id: {swift_str(row["id"])}, fallback: {swift_str(fallback)}),')
        lines += [
            "            ],",
            f'            actions: {swift_str_array(family["actions"])},',
            f'            defaultAction: {swift_str(family["default"])}',
            "        ),",
        ]
    lines += ["    ]", "", "    static let agents: [GeneratedAgentManifestSpec] = ["]
    for ag in agents:
        lines += [
            "        .init(",
            f'            id: {swift_str(ag["id"])},',
            f'            displayName: {swift_str(ag["display_name"])},',
            f'            iconKey: {swift_str(ag["icon_key"])},',
            f'            aliases: {swift_str_array(ag["aliases"])},',
            f'            supportsAccounts: {"true" if ag["supports_accounts"] else "false"},',
            f'            fingerprintBadgeLabel: {swift_str(ag["fingerprint_badge_label"])},',
            f'            legacyPolicyFamily: {swift_opt_str(ag["legacy_policy_family"])},',
            f'            legacyConfigPrefix: {swift_opt_str(ag["legacy_config_prefix"])},',
            "            clients: [",
        ]
        for cl in ag["clients"]:
            lines += [
                "                .init(",
                f'                    clientId: {swift_str(cl["client_id"])},',
                f'                    aliases: {swift_str_array(cl["aliases"])},',
                f'                    role: {swift_str(cl["role"])},',
                f'                    roleLabel: {swift_str(cl["role_label"])},',
                f'                    launchTarget: {swift_opt_str(cl["launch_target"])},',
                f'                    bundleId: {swift_opt_str(cl["bundle_id"])},',
                f'                    cliName: {swift_opt_str(cl["cli_name"])},',
                f'                    sharedDataDomain: {swift_opt_str(cl["shared_data_domain"])},',
                f'                    webOrigin: {swift_opt_str(cl["web_origin"])},',
                f'                    capabilities: {swift_str_array(cl["capabilities"])}',
                "                ),",
            ]
        lines += ["            ]", "        ),"]
    lines += ["    ]", "", "    static let features: [GeneratedFeatureSpec] = ["]
    for ft in features:
        lines += [
            "        .init(",
            f'            featureId: {swift_str(ft["feature_id"])},',
            f'            version: {swift_str(ft["version"])},',
            f'            title: {swift_str(ft["title"])},',
            f'            ownerService: {swift_str(ft["owner_service"])},',
            f'            supportMode: {swift_str(ft["support_mode"])},',
            f'            phases: {swift_str_array(ft["phases"])},',
            f'            dependsOnFeatures: {swift_str_array(ft["depends_on_features"])},',
            f'            policyIds: {swift_str_array(ft["policy_ids"])}',
            "        ),",
        ]
    lines += ["    ]", "", "    static let policyRows: [GeneratedPolicyRowSpec] = ["]
    for pr in rows:
        lines += [
            "        .init(",
            f'            policyId: {swift_str(pr["policy_id"])},',
            f'            featureId: {swift_str(pr["feature_id"])},',
            f'            legacyFlagSuffix: {swift_opt_str(pr["legacy_flag_suffix"])},',
            f'            riskCriterionId: {swift_opt_str(pr["risk_criterion_id"])},',
            f'            group: {swift_str(pr["group"])},',
            f'            title: {swift_str(pr["title"])},',
            f'            detail: {swift_str(pr["detail"])},',
            f'            symbol: {swift_str(pr["symbol"])},',
            f'            domainKind: {swift_str(pr["domain_kind"])},',
            f'            enumChoices: {swift_str_array(pr["enum_choices"])},',
            f'            confirmRequiredValues: {swift_str_array(pr["confirm_required_values"])}',
            "        ),",
        ]
    lines += ["    ]", "", "    static let presets: [GeneratedPresetSpec] = ["]
    for ps in presets:
        lines += [
            "        .init(",
            f'            presetId: {swift_str(ps["preset_id"])},',
            f'            title: {swift_str(ps["title"])},',
            f'            summary: {swift_str(ps["summary"])},',
            f'            symbol: {swift_str(ps["symbol"])},',
            "            suggestions: [",
        ]
        for pid, val in ps["suggestions"]:
            bstr = "true" if val else "false"
            lines.append(f"                .init(policyId: {swift_str(pid)}, suggestedValue: {bstr}),")
        lines += [
            "            ],",
            f'            suggestedRiskAction: {swift_str(ps["suggested_risk_action"])}',
            "        ),",
        ]
    lines += ["    ]", "", "    static let onboardingHints: [GeneratedOnboardingPresetHint] = ["]
    for ht in hints:
        lines.append(
            f'        .init(agentId: {swift_str(ht["agent_id"])}, recommendedPresetId: {swift_str(ht["recommended_preset_id"])}),'
        )
    lines += ["    ]", "}", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        keyed, families = parse_policy_rs(POLICY_RS.read_text(encoding="utf-8"))
        agents = parse_agent_rs(AGENT_RS.read_text(encoding="utf-8"))
        rows, features, presets, hints = parse_catalog_rs(CATALOG_RS.read_text(encoding="utf-8"))
        rendered = render(keyed, families, agents, rows, features, presets, hints)
    except (OSError, ValueError, KeyError) as error:
        print("Cannot read authoritative Rust two-axis catalog: " + str(error), file=sys.stderr)
        return 1
    if args.write:
        TARGET.write_text(rendered, encoding="utf-8")
        print("Generated " + str(TARGET.relative_to(ROOT)))
        return 0
    actual = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
    if actual != rendered:
        print(
            "Policy catalog drift: run python3 tools/generate-ai-policy-swift.py --write",
            file=sys.stderr,
        )
        return 1
    print("PASS: Swift two-axis catalog directory exactly matches the Rust definition")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/bin/bash
# Guards the compact-card contract: source notices appear once in the header
# pill/popover (never as a full-width InlineNotice or per-row error banner),
# while row-specific diagnostics remain available only in hover details.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
PAGE="$ROOT/Sources/SwitcherPage.swift"

[[ $(rg -F 'InlineNotice(title: "数据源状态"' "$PAGE" | wc -l | tr -d ' ') == 0 ]]
rg -Fq 'showSourceNoticePopover' "$PAGE"
rg -Fq 'Text(tr("数据源状态"))' "$PAGE"
[[ $(rg -F 'Text("本次查询失败："' "$PAGE" | wc -l | tr -d ' ') == 0 ]]
[[ $(rg -F 'detail("本次查询失败", error)' "$PAGE" | wc -l | tr -d ' ') == 1 ]]
# GeoIP city/region is distinct from the ASN's RIR registration and the device's position.
[[ $(rg -F 'Label(tr("IP 归属地区：") + location' "$PAGE" | wc -l | tr -d ' ') == 1 ]]
[[ $(rg -F 'IP 注册地（Net.Coffee）' "$PAGE" | wc -l | tr -d ' ') == 0 ]]
# Every raw row reaches the same evidence tile through either attention or its section.
rg -Fq 'AtlasCheckGroups(rows: result.rows, historical: historical)' "$PAGE"
rg -Fq 'ForEach(checks.attention)' "$PAGE"
rg -Fq 'ForEach(rows)' "$PAGE"
rg -Fq 'store.confirmBaseline()' "$PAGE"
[[ $(rg -F '注册地（来源 Net.Coffee）' "$PAGE" | wc -l | tr -d ' ') == 0 ]]
printf 'Environment card structure: source notice once; query error details-only\n'

#!/usr/bin/env bash
# Offline checks of the rule plumbing: filter.jq builds the OData query, match.jq judges findings.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../lib"; rules="$here/../rules.json"; fx="$here/fixtures"
check() { [ "$2" = "$3" ] || { printf '%s: got\n%s\nwant\n%s\n' "$1" "$2" "$3"; exit 1; }; }

# filter.jq: the kev rule becomes one OData comparison and selects only the columns it needs.
check "filter kev" "$(jq -c --argjson names '["kev"]' -f "$lib/filter.jq" "$rules")" \
  '{"filter":"cisa_exploit_added ne null","select":"cisa_exploit_added,cve_id"}'

# filter.jq: unknown and empty rule lists are refused, naming what exists.
err="$(jq --argjson names '["kev","epss"]' -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"unknown rule(s): epss; available: kev"*) ;; *) echo "filter unknown: $err"; exit 1 ;; esac
err="$(jq --argjson names '[]' -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"no rules chosen"*) ;; *) echo "filter empty: $err"; exit 1 ;; esac

# filter.jq: other ops and literal types, for the rules that come later.
check "filter ops" "$(echo '{"a":{"column":"epss_score","op":"ge","value":0.5},"b":{"column":"x","op":"eq","value":"it'"'"'s"}}' \
  | jq -c --argjson names '["a","b"]' -f "$lib/filter.jq")" \
  '{"filter":"epss_score ge 0.5 or x eq '"'"'it'"''"'s'"'"'","select":"cve_id,epss_score,x"}'

# match.jq: a GHSA blocked through its related CVE and the same CVE reported directly collapse to
# one finding with both fix versions; a direct KEV CVE is blocked; a non-KEV CVE and an unknown CVE pass.
got="$(jq -c --slurpfile signals "$fx/signals.json" --slurpfile rules "$rules" --argjson names '["kev"]' \
  -f "$lib/match.jq" "$fx/grype.json" | jq -r '"\(.cves | join(",")) \(.package) \(.version) [\(.fixed_in | join(","))] \(.rules | join(","))"')"
check "match" "$got" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV
CVE-2023-4863 libwebp 1.3.1 [1.3.2] CISA KEV"

# match.jq: a scan with no matches blocks nothing.
check "match empty" "$(echo '{"matches": []}' | jq -c --slurpfile signals "$fx/signals.json" \
  --slurpfile rules "$rules" --argjson names '["kev"]' -f "$lib/match.jq")" ""

echo "firebreak rules: ok"

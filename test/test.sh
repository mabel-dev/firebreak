#!/usr/bin/env bash
# Offline checks of the rule plumbing: filter.jq builds the OData query, match.jq judges findings.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/../lib"; rules="$here/../rules.json"; fx="$here/fixtures"
check() { [ "$2" = "$3" ] || { printf '%s: got\n%s\nwant\n%s\n' "$1" "$2" "$3"; exit 1; }; }

# filter.jq: the kev rule becomes one OData comparison and selects only the columns it needs.
check "filter kev" "$(jq -c --argjson names '["kev"]' -L "$lib" -f "$lib/filter.jq" "$rules")" \
  '{"filter":"cisa_exploit_added ne null","select":"cisa_exploit_added,cve_id"}'

# filter.jq: unknown and empty rule lists are refused, naming what exists.
err="$(jq --argjson names '["kev","epss"]' -L "$lib" -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"unknown rule(s): epss; available: kev, kev-remote"*) ;; *) echo "filter unknown: $err"; exit 1 ;; esac
err="$(jq --argjson names '[]' -L "$lib" -f "$lib/filter.jq" "$rules" 2>&1 || true)"
case "$err" in *"no rules chosen"*) ;; *) echo "filter empty: $err"; exit 1 ;; esac

# filter.jq: other ops and literal types, for the rules that come later.
check "filter ops" "$(echo '{"a":{"column":"epss_score","op":"ge","value":0.5},"b":{"column":"x","op":"eq","value":"it'"'"'s"}}' \
  | jq -c --argjson names '["a","b"]' -L "$lib" -f "$lib/filter.jq")" \
  '{"filter":"epss_score ge 0.5 or x eq '"'"'it'"''"'s'"'"'","select":"cve_id,epss_score,x"}'

# filter.jq: kev-remote nests all/any groups in parentheses and selects every column it reads.
check "filter kev-remote" "$(jq -c --argjson names '["kev-remote"]' -L "$lib" -f "$lib/filter.jq" "$rules")" \
  '{"filter":"(cisa_exploit_added ne null and (cvss_v3_attack_vector eq '"'NETWORK'"' or cvss_v3_attack_vector eq null) and (cvss_v3_user_interaction eq '"'NONE'"' or cvss_v3_user_interaction eq null))","select":"cisa_exploit_added,cve_id,cvss_v3_attack_vector,cvss_v3_user_interaction"}'

# filter.jq: a malformed rule is refused before anything is fetched.
for bad in '{"r":{"column":"x","op":"like","value":1}}' '{"r":{"all":[]}}' '{"r":{"label":"no condition"}}'; do
  err="$(echo "$bad" | jq --argjson names '["r"]' -L "$lib" -f "$lib/filter.jq" 2>&1 || true)"
  case "$err" in *"rule r:"*) ;; *) echo "filter malformed $bad: $err"; exit 1 ;; esac
done

# match.jq, kev: a GHSA blocked through its related CVE and the same CVE reported directly collapse
# to one finding with both fix versions; a KEV CVE needing user interaction is blocked; a KEV CVE
# with no CVSS v3 score is blocked; a non-KEV CVE and a CVE with no row pass.
match() { jq -c --slurpfile signals "$fx/signals.json" --slurpfile rules "$rules" --argjson names "$1" \
  -L "$lib" -f "$lib/match.jq" "$fx/grype.json" | jq -r '"\(.cves | join(",")) \(.package) \(.version) [\(.fixed_in | join(","))] \(.rules | join(","))"'; }
check "match kev" "$(match '["kev"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV
CVE-2023-4863 libwebp 1.3.1 [1.3.2] CISA KEV
CVE-2099-0001 unknown 0.1 [] CISA KEV"

# match.jq, kev-remote: the same, less the KEV CVE that needs user interaction (libwebp).
check "match kev-remote" "$(match '["kev-remote"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV (network; no user interaction)
CVE-2099-0001 unknown 0.1 [] CISA KEV (network; no user interaction)"

# match.jq, both rules: a finding is listed once, with every rule that blocks it.
check "match both" "$(match '["kev","kev-remote"]')" "CVE-2021-44228 log4j-core 2.14.1 [2.12.2,2.15.0] CISA KEV,CISA KEV (network; no user interaction)
CVE-2023-4863 libwebp 1.3.1 [1.3.2] CISA KEV
CVE-2099-0001 unknown 0.1 [] CISA KEV,CISA KEV (network; no user interaction)"

# match.jq: a scan with no matches blocks nothing.
check "match empty" "$(echo '{"matches": []}' | jq -c --slurpfile signals "$fx/signals.json" \
  --slurpfile rules "$rules" --argjson names '["kev"]' -L "$lib" -f "$lib/match.jq")" ""

echo "firebreak rules: ok"

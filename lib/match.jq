# Grype JSON in; out: one JSON object per blocked finding.
#   $signals[0]: array of cve_risk_signals rows (cve_id plus the rule columns)
#   $rules[0]:   rules.json
#   $names:      the chosen rule names
# A finding is checked under its own id and every related id (so a GHSA is judged by its CVE).
def holds($row):
  .column as $c | .value as $v | ($row[$c]) as $x
  | if   .op == "eq" then $x == $v
    elif .op == "ne" then $x != $v
    elif .op == "gt" then ($x != null and $x >  $v)
    elif .op == "ge" then ($x != null and $x >= $v)
    elif .op == "lt" then ($x != null and $x <  $v)
    elif .op == "le" then ($x != null and $x <= $v)
    else error("rule op \(.op) is not supported") end;

($signals[0] | INDEX(.cve_id)) as $by_cve
| [$names[] as $n | $rules[0][$n] + {name: $n}] as $chosen
| [ .matches[]
    | . as $m
    | ([$m.vulnerability.id] + [$m.relatedVulnerabilities[]?.id] | unique) as $ids
    | [ $ids[] as $id | ($by_cve[$id] // empty) as $row
        | $chosen[] | select(holds($row)) | {cve: $id, rule: .name, label: .label} ] as $hits
    | select($hits | length > 0)
    | {
        cves: ($hits | map(.cve) | unique),
        rules: ($hits | map(.label) | unique),
        id: $m.vulnerability.id,
        package: $m.artifact.name,
        version: $m.artifact.version,
        type: $m.artifact.type,
        fixed_in: ($m.vulnerability.fix.versions // []),
        location: ($m.artifact.locations[0].path // null)
      }
  ]
# Grype often reports one flaw twice (as a GHSA and as its CVE): merge them, keeping every fix.
| group_by([.cves, .package, .version])
| .[]
| .[0] + {
    id: (map(.id) | unique | join(",")),
    rules: (map(.rules[]) | unique),
    fixed_in: (map(.fixed_in[]) | unique)
  }

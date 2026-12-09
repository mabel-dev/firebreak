# rules.json in, with $names (the rule names chosen); out: {filter, select} for the OData query.
# A CVE is fetched if ANY chosen rule holds. Conditions are in conditions.jq, which match.jq
# shares, so the query and the verdict cannot disagree. Run with -L pointing at this directory.
include "conditions";
. as $rules
| ($names | map(select($rules[.] == null))) as $unknown
| if ($names | length) == 0 then error("no rules chosen; available: \($rules | keys | join(", "))")
  elif ($unknown | length) > 0 then error("unknown rule(s): \($unknown | join(", ")); available: \($rules | keys | join(", "))")
  else . end
| [$names[] as $n | $rules[$n] | validate($n)] as $_
| [$names[] | $rules[.]] as $chosen
| {
    filter: ($chosen | map(odata) | join(" or ")),
    select: (["cve_id"] + [$chosen[] | columns[]] | unique | join(","))
  }

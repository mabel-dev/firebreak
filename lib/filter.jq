# rules.json in, with $names (the rule names chosen); out: {filter, select} for the OData query.
# Each rule is one comparison on one column of cve_risk_signals; a CVE is fetched if ANY
# chosen rule holds. match.jq applies the same comparisons, so the two cannot disagree.
def literal: if type == "string" then "'" + gsub("'"; "''") + "'" else tojson end;
. as $rules
| ($names | map(select($rules[.] == null))) as $unknown
| if ($names | length) == 0 then error("no rules chosen; available: \($rules | keys | join(", "))")
  elif ($unknown | length) > 0 then error("unknown rule(s): \($unknown | join(", ")); available: \($rules | keys | join(", "))")
  else . end
| [$names[] | $rules[.]] as $chosen
| {
    filter: ($chosen | map("\(.column) \(.op) \(.value | literal)") | join(" or ")),
    select: (["cve_id"] + ($chosen | map(.column)) | unique | join(","))
  }

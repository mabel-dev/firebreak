# A rule's condition, shared by filter.jq (which turns it into an OData $filter) and match.jq
# (which evaluates it on a fetched row), so the query and the verdict cannot disagree.
#
# A condition is one of:
#   {"column": C, "op": OP, "value": V}   OP is eq, ne, gt, ge, lt or le; V a string, number,
#                                         boolean or null
#   {"all": [condition, ...]}             every condition holds
#   {"any": [condition, ...]}             at least one condition holds

def condition_ops: ["eq", "ne", "gt", "ge", "lt", "le"];

# Refuse a malformed condition, naming the rule, before anything is fetched.
def validate($rule):
  if has("all") or has("any") then
    ((.all // .any) as $parts
     | if ($parts | type) != "array" or ($parts | length) == 0
       then error("rule \($rule): all/any needs a non-empty list") else . end
     | $parts[] | validate($rule))
  elif has("column") then
    .op as $op
    | if (condition_ops | index($op)) == null
    then error("rule \($rule): op \($op | tojson) is not one of \(condition_ops | join(", "))")
    else empty end
  else error("rule \($rule): a condition needs column, all or any") end;

def columns:
  if has("all") then [.all[] | columns[]]
  elif has("any") then [.any[] | columns[]]
  else [.column] end;

def odata_literal: if type == "string" then "'" + gsub("'"; "''") + "'" else tojson end;

def odata:
  if has("all") then "(" + ([.all[] | odata] | join(" and ")) + ")"
  elif has("any") then "(" + ([.any[] | odata] | join(" or ")) + ")"
  else "\(.column) \(.op) \(.value | odata_literal)" end;

def holds($row):
  if has("all") then all(.all[]; holds($row))
  elif has("any") then any(.any[]; holds($row))
  else
    .value as $v | ($row[.column]) as $x
    | if   .op == "eq" then $x == $v
      elif .op == "ne" then $x != $v
      elif .op == "gt" then ($x != null and $x >  $v)
      elif .op == "ge" then ($x != null and $x >= $v)
      elif .op == "lt" then ($x != null and $x <  $v)
      else                  ($x != null and $x <= $v) end
  end;

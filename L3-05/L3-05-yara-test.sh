#!/usr/bin/env bash
# L3-05 : Advanced malware analysis - YARA positive + neighbour tests against an expectation table.
#
# Usage : L3-05-yara-test.sh <rules.yar> <expected.csv> <target-dir> [neighbour-dir]
#   rules.yar      L3-05-yara-rules.yar
#   expected.csv   L3-05-yara-expected.csv  (case,file,rule,expect,why)
#   target-dir     /cases/l305 or /cases/t2155 ; its basename selects the "case" rows (l305 / t2155)
#   neighbour-dir  default: <target-dir>/pma-all, else /cases/l305/pma-all
#
# What it checks
#   1. every (file, rule) row of this case: expect=1 must match, expect=0 must not. Missing file = SKIP.
#   2. neighbour set: every hit of a "family" or "sample" rule (rule name contains _Family or _Sample) on any file
#      in the neighbour dir must be allow-listed in the "neighbour" rows (by file basename). Anything else = FAIL.
#      triage / hunting / canary rules are ignored in the neighbour check (tags, not verdicts).
# Output : stdout and <target-dir>/yara-test-<UTC timestamp>.txt (text only: safe for outbox-export).
# Exit   : 0 all pass, 1 any fail, 2 usage error.
# Where  : REMnux inside MAL-NET. Uses classic yara. NOT run in the authoring environment.

set -u
RULES="${1:-}"; CSV="${2:-}"; TARGET="${3:-}"; NEIGH="${4:-}"
if [[ -z "$RULES" || -z "$CSV" || -z "$TARGET" ]]; then
  echo "usage: $0 <rules.yar> <expected.csv> <target-dir> [neighbour-dir]" >&2; exit 2
fi
command -v yara >/dev/null || { echo "ERROR: yara not found" >&2; exit 2; }
[[ -f "$RULES" && -f "$CSV" && -d "$TARGET" ]] || { echo "ERROR: missing rules, csv or target dir" >&2; exit 2; }
TARGET="${TARGET%/}"
CASE="$(basename "$TARGET")"
if [[ -z "$NEIGH" ]]; then
  if [[ -d "$TARGET/pma-all" ]]; then NEIGH="$TARGET/pma-all"; elif [[ -d /cases/l305/pma-all ]]; then NEIGH=/cases/l305/pma-all; fi
fi
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$TARGET/yara-test-$STAMP.txt"
PASS=0; FAIL=0; SKIP=0

{
echo "== L3-05 yara-test $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
echo "rules : $RULES   ($(yara --version 2>/dev/null | head -1 | sed 's/^/yara /'))"
echo "[expected matrix]"
# compile check first: a syntax error must not look like "no match"
if ! yara -w "$RULES" /dev/null >/dev/null 2>"$TARGET/.yara-err-$STAMP"; then
  echo "  FAIL  rules do not compile:"; sed 's/^/        /' "$TARGET/.yara-err-$STAMP"; rm -f "$TARGET/.yara-err-$STAMP"
  exit 1
fi
rm -f "$TARGET/.yara-err-$STAMP"

while IFS=, read -r c file rule expect why; do
  [[ "$c" == "case" || "$c" != "$CASE" ]] && continue
  f="$TARGET/$file"
  if [[ ! -f "$f" ]]; then
    printf "  SKIP  %-28s %-40s (file not present)\n" "$file" "$rule"; SKIP=$((SKIP+1)); continue
  fi
  if yara -w "$RULES" "$f" 2>/dev/null | awk '{print $1}' | grep -qx "$rule"; then got=1; else got=0; fi
  if [[ "$got" == "$expect" ]]; then
    printf "  PASS  %-28s %-40s expect=%s got=%s\n" "$file" "$rule" "$expect" "$got"; PASS=$((PASS+1))
  else
    printf "  FAIL  %-28s %-40s expect=%s got=%s   (%s)\n" "$file" "$rule" "$expect" "$got" "$why"; FAIL=$((FAIL+1))
  fi
done < "$CSV"

if [[ -n "$NEIGH" && -d "$NEIGH" ]]; then
  echo "[neighbour set : $NEIGH, family/sample rules must stay silent except on their own lab]"
  nfiles=$(find "$NEIGH" -type f | wc -l)
  allowed=0; unexpected=0
  while read -r rule path; do
    [[ -z "${rule:-}" ]] && continue
    [[ "$rule" == *_Family* || "$rule" == *_Sample* ]] || continue
    base="$(basename "$path")"
    if grep -q "^neighbour,${base},${rule}," "$CSV"; then
      allowed=$((allowed+1))
    else
      printf "  FAIL  unexpected hit  %-40s %s\n" "$rule" "$path"; unexpected=$((unexpected+1))
    fi
  done < <(yara -w -r "$RULES" "$NEIGH" 2>/dev/null)
  echo "  files scanned: $nfiles   allowed hits: $allowed   unexpected hits: $unexpected"
  FAIL=$((FAIL+unexpected))
else
  echo "[neighbour set] not found: SKIPPED (this is a gap: add one before trusting family rules)"
fi
echo "== $PASS pass, $FAIL fail, $SKIP skip =="
[[ $FAIL -eq 0 ]]
} 2>&1 | tee "$OUT"
exit "${PIPESTATUS[0]}"

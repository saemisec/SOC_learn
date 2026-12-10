#!/usr/bin/env bash
# BASE-04 : Scripting for analysts
# Summarize a Wazuh alerts.json (one JSON alert per line) with jq + classic text tools.
# Works for Windows (data.win.eventdata.*) and Linux sshd (data.srcip / data.dstuser) alerts.
#
# Read-only. Run on the Wazuh manager (10.10.10.50) as root, or on an analysis VM with a copy:
#   sudo ./BASE-04-alerts-summary.sh                                   # today's live file
#   sudo ./BASE-04-alerts-summary.sh /var/ossec/logs/alerts/2026/Dec/ossec-alerts-12.json.gz
#   ./BASE-04-alerts-summary.sh BASE-04-sample-wazuh-alerts-2026-12-12.json 2026-12-12
#
# Arg 1: alerts file (.json or .json.gz). Default /var/ossec/logs/alerts/alerts.json
# Arg 2: optional UTC day YYYY-MM-DD (matches the alert "timestamp" prefix)
# Needs: bash 4+, jq 1.6+ (Ubuntu 24.04 ships jq 1.7.1), coreutils, awk.
#
# SENSITIVE DATA: alerts contain client usernames and IPs. Do not copy the output to tickets outside
# the case system.

set -euo pipefail

FILE="${1:-/var/ossec/logs/alerts/alerts.json}"
DAY="${2:-}"

command -v jq >/dev/null || { echo "jq is missing: sudo apt install jq" >&2; exit 1; }
[[ -r "$FILE" ]] || { echo "cannot read $FILE (root needed for /var/ossec?)" >&2; exit 1; }

# read plain or gzip, keep only the requested day, drop lines that are not valid JSON
read_alerts() {
  if [[ "$FILE" == *.gz ]]; then zcat -- "$FILE"; else cat -- "$FILE"; fi |
    jq -c --arg day "$DAY" 'select($day == "" or (.timestamp | startswith($day)))' 2>/dev/null
}

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
read_alerts > "$TMP/day.json"
total=$(wc -l < "$TMP/day.json")
echo "file: $FILE   day: ${DAY:-all}   alerts: $total"
[[ "$total" -gt 0 ]] || exit 0

echo
echo "== [1] alerts per rule (count, id, level, description)"
jq -r '[.rule.id, (.rule.level|tostring), .rule.description] | @tsv' "$TMP/day.json" |
  sort | uniq -c | sort -rn | head -15

# one TSV line per failed authentication: user, source, agent, timestamp
jq -r 'select(.rule.groups | index("authentication_failed"))
       | [ ((.data.win.eventdata.targetUserName // .data.dstuser // "-") | ascii_downcase),
           (.data.win.eventdata.ipAddress // .data.srcip // "-"),
           .agent.name, .timestamp ] | @tsv' "$TMP/day.json" > "$TMP/fails.tsv"

echo
echo "== [2] failed authentications per user + source (top 15)"
cut -f1,2 "$TMP/fails.tsv" | sort | uniq -c | sort -rn | head -15

echo
echo "== [3] distinct users per source (spray shows many users, few tries each)"
awk -F'\t' '{print $2"\t"$1}' "$TMP/fails.tsv" | sort -u | cut -f1 | uniq -c | sort -rn |
  while read -r users src; do
    tries=$(awk -F'\t' -v s="$src" '$2==s' "$TMP/fails.tsv" | wc -l)
    printf '%6s users %6s failures  %s\n' "$users" "$tries" "$src"
  done

echo
echo "== [4] failures per hour (UTC). Tehran = UTC+03:30"
cut -f4 "$TMP/fails.tsv" | cut -c12-13 | sort | uniq -c |
  awk '{printf "%s:00Z %5d ", $2, $1; for (i = 0; i < $1 && i < 60; i++) printf "#"; print ""}'

echo
echo "== [5] correlation / high alerts (level >= 10)"
jq -r 'select(.rule.level >= 10)
       | [.timestamp, .rule.id, .rule.description, .agent.name,
          (.data.win.eventdata.ipAddress // .data.srcip // "-")] | @tsv' "$TMP/day.json" | head -20

echo
echo "== [6] successful logons from sources that also failed (excluding local/-, machine accounts)"
cut -f2 "$TMP/fails.tsv" | grep -Ev '^(-|127\.0\.0\.1|::1)$' | sort -u > "$TMP/bad_src.txt" || true
jq -r 'select(.rule.groups | index("authentication_success"))
       | select(((.data.win.eventdata.targetUserName // .data.dstuser // "-") | endswith("$")) | not)
       | [(.data.win.eventdata.ipAddress // .data.srcip // "-"),
          (.data.win.eventdata.targetUserName // .data.dstuser // "-"),
          (.data.win.eventdata.logonType // "-"), .agent.name, .timestamp] | @tsv' "$TMP/day.json" |
  awk -F'\t' 'NR==FNR {bad[$1]=1; next} ($1 in bad) {print "  " $5 "  " $2 " from " $1 " on " $4 " (logon type " $3 ")"}' \
      "$TMP/bad_src.txt" - || true

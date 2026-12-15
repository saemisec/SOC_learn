#!/usr/bin/env bash
# L1-02 : SIEM and the log pipeline
# Hop-by-hop check of the Wazuh MANAGER side for one source (chapter sections 3.9 and 4).
#
# Where : Wazuh manager 10.10.10.50 (all-in-one lab: manager + indexer + dashboard on one VM), as root.
# Usage : ./L1-02-pipeline-check.sh <source-ip> [agent-id]
#         ./L1-02-pipeline-check.sh 10.10.10.2           # FW01 over syslog
#         ./L1-02-pipeline-check.sh 10.10.10.22 004      # WS02 over the agent
# Env   : INDEXER_USER / INDEXER_PASS for step 7 (default user admin; the script asks if PASS is empty).
#
# Read-only, except step 3: tcpdump runs for at most 30 s. Nothing in ossec.conf is changed.
# Sensitive data: tcpdump -A and archives show raw log text (user names, URLs, command lines).
# Do not save the output outside the case folder.
#
# Written for Wazuh 4.14.11. The .state file field names were taken from the 4.x documentation
# and may differ slightly in your build; the script prints the whole file if a field is missing.

set -u
SRC="${1:-}"
AGENT="${2:-}"
OSSEC=/var/ossec
INDEXER="https://127.0.0.1:9200"
[ -z "$SRC" ] && { echo "usage: $0 <source-ip> [agent-id]"; exit 1; }
[ "$(id -u)" -ne 0 ] && { echo "run as root"; exit 1; }

hr() { printf '\n==== %s ====\n' "$1"; }

hr "1. Services"
for s in wazuh-manager wazuh-indexer filebeat wazuh-dashboard; do
  printf '%-16s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null)"
done

hr "2. Listeners (1514 agents, 1515 enrollment, 514 syslog, 9200 indexer)"
ss -tulnp 2>/dev/null | grep -E ':(1514|1515|514|9200|55000)\b' || echo "none found"

if [ -z "$AGENT" ]; then
  hr "3. Syslog: is $SRC allowed and are packets arriving? (max 30 s / 5 packets)"
  echo "allowed-ips in ossec.conf:"
  grep -n 'allowed-ips' "$OSSEC/etc/ossec.conf" || echo "  NONE -> remoted drops every syslog sender"
  grep -q "<allowed-ips>$SRC" "$OSSEC/etc/ossec.conf" || echo "  WARNING: $SRC not listed literally (a subnet entry may still cover it)"
  echo "firewall on the manager:"
  (command -v ufw >/dev/null && ufw status | head -n 5) || (command -v firewall-cmd >/dev/null && firewall-cmd --list-ports) || echo "  no ufw/firewalld"
  timeout 30 tcpdump -ni any -c 5 -A "udp port 514 and host $SRC" 2>/dev/null | grep -v '^$' | head -n 20 \
    || echo "  no packets in 30 s -> problem is on the sender or the network, not in Wazuh"
else
  hr "3. Agent $AGENT: status, version, groups, last keepalive"
  "$OSSEC/bin/agent_control" -i "$AGENT" 2>/dev/null | grep -Ei 'name|ip|status|version|last keep alive|syscheck' || echo "agent not found"
  echo "groups:"
  "$OSSEC/bin/agent_groups" -s -i "$AGENT" -q 2>/dev/null || echo "  could not read groups"
fi

hr "4. remoted and analysisd counters (dropped events = lost logs)"
for f in wazuh-remoted.state wazuh-analysisd.state; do
  p="$OSSEC/var/run/$f"
  if [ -f "$p" ]; then
    echo "-- $f"
    grep -E "^(discarded_count|recv_bytes|msg_sent|evt_count|tcp_sessions|events_received|events_processed|events_dropped|event_queue_usage|syscollector_queue_usage)=" "$p" || cat "$p"
  else
    echo "-- $f not found"
  fi
done

hr "5. Manager errors in the last 200 lines of ossec.log"
tail -n 200 "$OSSEC/logs/ossec.log" | grep -Ei 'error|critical|warning' | tail -n 15 || echo "none"

hr "6. Archives (only filled while <logall_json>yes</logall_json>)"
ARCH="$OSSEC/logs/archives/archives.json"
if [ -s "$ARCH" ]; then
  if [ -z "$AGENT" ]; then
    grep -F "\"location\":\"$SRC\"" "$ARCH" | tail -n 2 | cut -c1-400 || echo "no event with location $SRC"
  else
    grep -F "\"agent\":{\"id\":\"$AGENT\"" "$ARCH" | tail -n 2 | cut -c1-400 || echo "no event from agent $AGENT"
  fi
else
  echo "archives.json empty or missing: logall_json is off (normal). Turn it on only while troubleshooting."
fi

hr "7. Alerts: last alert for this source in alerts.json and in the indexer"
if [ -z "$AGENT" ]; then KEY="\"location\":\"$SRC\""; Q="location:\"$SRC\""; else KEY="\"agent\":{\"id\":\"$AGENT\""; Q="agent.id:\"$AGENT\""; fi
grep -F "$KEY" "$OSSEC/logs/alerts/alerts.json" | tail -n 1 | cut -c1-300 || echo "no alert in today's alerts.json"
USER_="${INDEXER_USER:-admin}"
if [ -z "${INDEXER_PASS:-}" ]; then read -r -s -p "indexer password for $USER_ (empty to skip): " INDEXER_PASS; echo; fi
if [ -n "${INDEXER_PASS:-}" ]; then
  curl -sk -u "$USER_:$INDEXER_PASS" "$INDEXER/wazuh-alerts-*/_search" \
    -H 'Content-Type: application/json' \
    -d "{\"size\":1,\"sort\":[{\"timestamp\":\"desc\"}],\"_source\":[\"timestamp\",\"rule.id\",\"rule.level\",\"location\",\"agent.name\"],\"query\":{\"query_string\":{\"query\":\"$(printf '%s' "$Q" | sed 's/"/\\"/g')\"}}}"
  echo
  echo "filebeat -> indexer:"
  filebeat test output 2>/dev/null | tail -n 4
fi

hr "Reading the result"
cat <<'EOF'
Walk the hops in order. The first hop that is empty is the break:
  no packets (3)            -> sender, routing, firewall in between, wrong port/protocol
  packets but no archives   -> allowed-ips, remoted port/protocol, manager firewall (logall_json must be on)
  archives but no alert     -> decoder or rule: run wazuh-logtest -v with the raw line (section 3.4)
  alert in alerts.json only -> filebeat / indexer (step 7, filebeat test output, disk watermark)
  alert in indexer only     -> dashboard: time range, time zone, index pattern, filters
EOF

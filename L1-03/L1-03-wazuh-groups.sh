#!/bin/bash
# L1-03 : Building the SOC lab
# Create the Wazuh agent groups of the lab and fill their agent.conf from the earlier chapters.
#
# Where : Wazuh manager (10.10.10.50), root.
# Usage : bash L1-03-wazuh-groups.sh <book-dir>
#         <book-dir> contains the folders BASE-01, BASE-02 and BASE-03 of this book, e.g. /root
#
# Groups:
#   windows             <- BASE-01/BASE-01-wazuh-agent-windows-channels.xml   (DC01, WS01, WS02)
#   domain_controllers  <- BASE-03/BASE-03-wazuh-agent-dc.xml                 (DC01)
#   linux               <- BASE-02/BASE-02-wazuh-agent-linux.xml              (SRV-LNX01)
# The files contain <agent_config> blocks plus comments; agent.conf accepts both.
# Each agent.conf is validated with verify-agent-conf BEFORE it replaces the current one, so agents
# never pull a broken file. Existing agent.conf files are backed up with a date suffix.
# Agents are assigned at enrollment (WAZUH_AGENT_GROUP), not here.

set -u
BOOK="${1:-}"
OSSEC=/var/ossec
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -d "$BOOK/BASE-01" ] && [ -d "$BOOK/BASE-02" ] && [ -d "$BOOK/BASE-03" ] || { echo "usage: $0 <dir with BASE-01, BASE-02, BASE-03>"; exit 1; }

declare -A SRC=(
  [windows]="$BOOK/BASE-01/BASE-01-wazuh-agent-windows-channels.xml"
  [domain_controllers]="$BOOK/BASE-03/BASE-03-wazuh-agent-dc.xml"
  [linux]="$BOOK/BASE-02/BASE-02-wazuh-agent-linux.xml"
)

rc=0
for g in windows domain_controllers linux; do
  f="${SRC[$g]}"
  [ -f "$f" ] || { echo "MISSING $f"; rc=1; continue; }
  if [ ! -d "$OSSEC/etc/shared/$g" ]; then
    "$OSSEC/bin/agent_groups" -a -g "$g" -q && echo "group $g created"
  else
    echo "group $g exists"
  fi
  tmp="$(mktemp)"
  cp "$f" "$tmp"
  if "$OSSEC/bin/verify-agent-conf" -f "$tmp" >/dev/null 2>&1; then
    dst="$OSSEC/etc/shared/$g/agent.conf"
    [ -s "$dst" ] && cp "$dst" "$dst.bak-$(date +%F)"
    install -m 660 -o wazuh -g wazuh "$tmp" "$dst"
    echo "  agent.conf of $g <- $(basename "$f")  sha256 $(sha256sum "$dst" | cut -c1-16)..."
  else
    echo "  INVALID $(basename "$f"): not installed. Details:"
    "$OSSEC/bin/verify-agent-conf" -f "$tmp"
    rc=1
  fi
  rm -f "$tmp"
done

echo
echo "Groups now:"
"$OSSEC/bin/agent_groups" -l
echo
echo "Next: enroll agents in this order to keep the book's IDs: DC01 (001), WS01 (002), SRV-LNX01 (003), WS02 (004)"
echo "      then: for i in 001 002 003 004; do $OSSEC/bin/agent_groups -s -i \$i; done"
exit $rc

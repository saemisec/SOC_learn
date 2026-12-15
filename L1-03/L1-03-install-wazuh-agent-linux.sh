#!/bin/bash
# L1-03 : Building the SOC lab
# Install and enroll the Wazuh agent on SRV-LNX01 (Ubuntu Server 24.04), group "linux".
#
# Where : SRV-LNX01 (10.10.10.30), root.
# Usage :
#   set +o history ; read -rs WAZUH_REG_PASS && export WAZUH_REG_PASS ; set -o history
#   bash L1-03-install-wazuh-agent-linux.sh 4.14.11-1
# The package version must not be newer than the manager (4.14.11 in this lab).
#
# Deployment variables (Wazuh docs, Linux): WAZUH_MANAGER, WAZUH_AGENT_NAME, WAZUH_AGENT_GROUP,
# WAZUH_REGISTRATION_PASSWORD. They are read by the package scripts during installation.
# After install: the Wazuh repository is disabled so that "apt upgrade" never moves the agent ahead
# of the manager. Upgrades are planned changes.
#
# Then do the BASE-02 steps listed at the top of BASE-02/BASE-02-wazuh-agent-linux.xml
# (logcollector.remote_commands=1, proc-triage script).

set -euo pipefail
VERSION="${1:-}"
MANAGER="10.10.10.50"
NAME="SRV-LNX01"
GROUP="linux"

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -n "$VERSION" ] || { echo "usage: $0 <package-version, e.g. 4.14.11-1>"; exit 1; }
[ -n "${WAZUH_REG_PASS:-}" ] || { echo "export WAZUH_REG_PASS first (read -rs)"; exit 1; }
dpkg -s wazuh-agent >/dev/null 2>&1 && { echo "wazuh-agent already installed; refusing (agent ID would change)"; exit 1; }

for port in 1514 1515; do
  timeout 5 bash -c "echo > /dev/tcp/$MANAGER/$port" 2>/dev/null || { echo "manager $MANAGER:$port not reachable"; exit 1; }
done

# official repository and key (packages.wazuh.com)
apt-get install -y gnupg apt-transport-https curl
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update

WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" WAZUH_AGENT_GROUP="$GROUP" \
WAZUH_REGISTRATION_PASSWORD="$WAZUH_REG_PASS" \
  apt-get install -y "wazuh-agent=$VERSION"
unset WAZUH_REG_PASS

systemctl daemon-reload
systemctl enable --now wazuh-agent

# freeze the version
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt-get update >/dev/null
apt-mark hold wazuh-agent

sleep 15
systemctl is-active wazuh-agent
grep -E 'Connected to the server|Valid key received|ERROR' /var/ossec/logs/ossec.log | tail -n 5 || true
echo "Check on the manager: /var/ossec/bin/agent_control -l   (expect ID 003 SRV-LNX01)"

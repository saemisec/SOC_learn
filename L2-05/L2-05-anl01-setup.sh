#!/usr/bin/env bash
# L2-05 : Network forensics - prepare ANL01 (10.10.10.40), the network-forensics analysis host.
#
# ANL01 is added to the lab by chapter L2-05 (section 3.2):
#   Proxmox VM 140, Ubuntu Server 24.04 LTS, 4 vCPU / 12 GB RAM / 120 GB disk, vmbr1, static 10.10.10.40/24,
#   gateway 10.10.10.1, DNS 10.10.10.10 (A record anl01.corp.internal on DC01), NTP from DC01 (chrony),
#   Wazuh agent 006 in group "linux" (L1-03-install-wazuh-agent-linux.sh), optional.
# Roles: IPFIX collector (nfcapd), RITA, offline Zeek/tshark, case work area /cases. Never the suspect host.
#
# Run as root on ANL01, ONCE, during an L1-03 "build window" (FW01 rule 4 enabled for Internet access).
# Close the build window afterwards. Every step is idempotent; read it before running.
#   sudo bash L2-05-anl01-setup.sh            # nfdump collector, tshark, ufw, folders
#   sudo bash L2-05-anl01-setup.sh --zeek     # + Zeek 8.0 LTS from the official openSUSE Build Service repo
# RITA is installed by hand (section 3.7): it needs Docker and its own installer.
#
# Versions checked 2026-12-13: nfdump 1.7.10 upstream (Ubuntu 24.04 ships an older 1.7.x: check `nfcapd -V`),
# Zeek 9.0.2 current LTS / 8.0.12 previous LTS (Security Onion 2.4.211 ships Zeek 8.0.6, so 8.0 keeps parity).
# Not executed by the author.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ "$(hostname -s)" == "anl01" ]] || { echo "this script is for ANL01 (hostname anl01), not $(hostname -s)" >&2; exit 1; }

FLOWDIR=/var/lib/nfcapd/mikrotik
EXPORTER=10.10.10.1
LISTEN=10.10.10.40

echo "[1] packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y nfdump tshark jq python3 ufw chrony
nfcapd -V || true

echo "[2] collector directory: owned by a dedicated user, not world-readable (flows are client data)"
id nfcapd >/dev/null 2>&1 || useradd --system --home-dir /var/lib/nfcapd --shell /usr/sbin/nologin nfcapd
install -d -o nfcapd -g nfcapd -m 0750 "$FLOWDIR"

echo "[3] systemd unit for nfcapd (foreground, restarted by systemd)"
# The Ubuntu package may ship its own nfdump.service; it is disabled here so only one collector binds 2055.
systemctl disable --now nfdump.service 2>/dev/null || true
cat > /etc/systemd/system/l205-nfcapd.service <<EOF
[Unit]
Description=L2-05 nfcapd IPFIX collector for MikroTik ${EXPORTER}
After=network-online.target
Wants=network-online.target

[Service]
User=nfcapd
Group=nfcapd
# -w dir      : flow directory          -S 1 : sub-directories %Y/%m/%d
# -t 300      : new file every 5 min    -p 2055 -b ${LISTEN} : listen only on the LAN address
# -I mikrotik : ident string in the files
# Source filtering is done by ufw below (only ${EXPORTER} may send). nfcapd 1.7.10 can also filter with
# -n 'mikrotik,${EXPORTER},${FLOWDIR}' ; check that your version has -n before using it.
ExecStart=/usr/bin/nfcapd -w ${FLOWDIR} -S 1 -t 300 -p 2055 -b ${LISTEN} -I mikrotik
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now l205-nfcapd.service
systemctl --no-pager status l205-nfcapd.service | head -n 5 || true

echo "[4] firewall: SSH from the LAN, IPFIX only from the MikroTik"
ufw allow from 10.10.10.0/24 to any port 22 proto tcp comment 'L2-05 ssh from LAN'
ufw allow from ${EXPORTER} to ${LISTEN} port 2055 proto udp comment 'L2-05 IPFIX from MikroTik'
ufw --force enable
ufw status numbered

echo "[5] case work area: /cases, root-owned, group analysts"
getent group analysts >/dev/null || groupadd analysts
install -d -o root -g analysts -m 2770 /cases

echo "[6] time source: DC01 (L1-03 2.8). Flow and Zeek timestamps are only comparable if every clock agrees."
if ! grep -q '^server 10.10.10.10' /etc/chrony/chrony.conf; then
  sed -i 's/^\(pool .*\)$/# \1  # disabled by L2-05/' /etc/chrony/chrony.conf
  echo 'server 10.10.10.10 iburst' >> /etc/chrony/chrony.conf
  systemctl restart chrony
fi
chronyc tracking | grep -E 'Reference ID|System time' || true

if [[ "${1:-}" == "--zeek" ]]; then
  echo "[7] Zeek 8.0 LTS from the official OBS repository (packages: zeek-8.0)"
  # Repository path as documented on zeek.org/get-zeek for Ubuntu 24.04 (verify the URL there first).
  REPO="https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04"
  curl -fsSL "${REPO}/Release.key" | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
  echo "deb ${REPO}/ /" > /etc/apt/sources.list.d/security:zeek.list
  apt-get update
  apt-get install -y zeek-8.0
  /opt/zeek/bin/zeek --version
fi

echo "done. Next: import L2-05-mikrotik-traffic-flow.rsc on the MikroTik, then within 5 minutes:"
echo "  ls -l ${FLOWDIR}/\$(date -u +%Y/%m/%d)/"
echo "  nfdump -r ${FLOWDIR}/\$(date -u +%Y/%m/%d) -c 5"

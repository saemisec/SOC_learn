#!/bin/bash
# L3-04 : DFIR at enterprise scale
# Install the Velociraptor CLIENT on a Linux host of the lab (SRV-LNX01 10.10.10.30, ANL01 10.10.10.40). Section 3.4.
#
# Where : the target host, root.
# Input : the client .deb built ONCE on VR01 (it embeds client.config.yaml):
#           velociraptor debian client --config /root/vr-build/client.config.yaml
#         copied with its SHA256 to the target (scp from VR01).
# Usage : bash L3-04-install-vr-client-linux.sh /root/velociraptor_client_0.77.4_amd64.deb <sha256>
#
# Checks: lab host and LAN address, deb hash, reachability of vr01.corp.internal:8000 before install, service active,
# established session to 10.10.10.45:8000 owned by the velociraptor process.
# Version notes: service name velociraptor_client and the config path /etc/velociraptor/ are what the 0.7x Debian
# client package uses as far as I could check; the script reports what it finds instead of assuming.
# NOT executed in the writing environment.

set -euo pipefail
DEB="${1:-}"; SHA="${2:-}"
VR_NAME=vr01.corp.internal; VR_IP=10.10.10.45; VR_PORT=8000

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[*] $*"; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$DEB" ] && [ -n "$SHA" ] || { sed -n '2,10p' "$0"; exit 1; }
case "$(hostname -s)" in srv-lnx01|anl01) ;; *) die "host $(hostname -s) is not a lab Linux client (srv-lnx01, anl01)";; esac
ip -4 -o addr show | grep -Eq ' 10\.10\.10\.[0-9]+/24' || die "no 10.10.10.0/24 address: not the lab LAN"
[ "$(sha256sum "$DEB" | awk '{print $1}')" = "${SHA,,}" ] || die "SHA256 mismatch for $DEB"

RES=$(getent hosts "$VR_NAME" | awk '{print $1}' | head -n1)
[ "$RES" = "$VR_IP" ] || die "$VR_NAME resolves to '$RES', expected $VR_IP (DNS is DC01)"
timeout 5 bash -c "</dev/tcp/$VR_IP/$VR_PORT" 2>/dev/null || die "cannot reach $VR_IP:$VR_PORT (ufw on VR01?)"

dpkg -i "$DEB"
UNIT=$(systemctl list-unit-files --no-legend | awk '{print $1}' | grep -m1 -E '^velociraptor.*client.*\.service$' || true)
[ -n "$UNIT" ] || die "no velociraptor client unit found after install: systemctl list-unit-files | grep -i velociraptor"
systemctl enable --now "$UNIT"
info "unit $UNIT : $(systemctl is-active "$UNIT")"

for i in $(seq 1 18); do
  if ss -tnp state established "( dport = :$VR_PORT )" 2>/dev/null | grep -q "$VR_IP:$VR_PORT.*velociraptor"; then
    info "session to $VR_IP:$VR_PORT established"
    ss -tnp state established "( dport = :$VR_PORT )" | grep velociraptor
    ls -l /etc/velociraptor* 2>/dev/null || true
    logger -t L304VRDeploy "L3-04: Velociraptor client OK on $(hostname -s), unit $UNIT, session to $VR_IP:$VR_PORT"
    exit 0
  fi
  sleep 5
done
logger -t L304VRDeploy "L3-04: Velociraptor client FAIL on $(hostname -s): no session to $VR_IP:$VR_PORT after 90 s"
die "client runs but has no session to $VR_IP:$VR_PORT after 90 s: journalctl -u $UNIT -n 50"

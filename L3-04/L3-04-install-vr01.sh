#!/bin/bash
# L3-04 : DFIR at enterprise scale
# Install the Velociraptor SERVER on VR01 (10.10.10.45, Ubuntu Server 24.04, VM 145). Chapter section 3.3.
#
# Where : VR01, root (sudo -i). The LAN has no internet outside the L1-03 "build window": copy the release
#         binary to VR01 first (scp from the machine that downloaded it), and check its SHA256 against the
#         value published on the GitHub release page of Velocidex/velociraptor.
# Usage :
#   bash L3-04-install-vr01.sh <path-to-velociraptor-vX.Y.Z-linux-amd64> <expected-sha256>
#   e.g. bash L3-04-install-vr01.sh /root/velociraptor-v0.77.4-linux-amd64 <sha256 from the release page>
#
# What it does (idempotent; re-running skips finished steps):
#   1. guards: hostname vr01, address 10.10.10.45 present, binary hash matches
#   2. installs the binary as /usr/local/bin/velociraptor
#   3. runs the interactive config wizard (config generate -i) ONLY if no server config exists yet, and prints the
#      answers this chapter uses
#   4. checks the generated config for the values the chapter depends on (frontend 8000, GUI 127.0.0.1:8889,
#      datastore /opt/velociraptor) and warns about the API bind address
#   5. builds and installs the Debian server package, enables the service, checks the listening ports
#   6. host firewall (ufw): clients -> 8000 from the LAN, API 8001 only from ANL01, SSH only from the LAN
#
# Version notes: written against Velociraptor 0.77.4 (current on docs.velociraptor.app/downloads when this chapter
# was checked; previous line 0.76.7). The "debian server" sub-command, its output file name and the service name
# velociraptor_server come from the deployment docs; the exact .deb file name differs per version, so the script
# globs for it. NOT executed in the writing environment. Read it before running.
#
# Confidentiality: server.config.yaml holds the CA private key and the frontend key. Anyone who has it can
# impersonate the server or mint clients. It stays on VR01 (0600) and in the SOC-LAB vault, nowhere else.

set -euo pipefail

BIN="${1:-}"; SHA_EXPECTED="${2:-}"
WORK=/root/vr-build
CFG="$WORK/server.config.yaml"
CLIENT_CFG="$WORK/client.config.yaml"
DATASTORE=/opt/velociraptor
LAN=10.10.10.0/24
ANL01=10.10.10.40

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[*] $*"; }
warn() { echo "[!] $*" >&2; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$BIN" ] && [ -n "$SHA_EXPECTED" ] || { sed -n '2,12p' "$0"; exit 1; }
[ -f "$BIN" ] || die "binary not found: $BIN"

# ---------- 1. guards ----------
[ "$(hostname -s)" = "vr01" ] || die "this is $(hostname -s), not vr01. LAB ONLY."
ip -4 -o addr show | grep -q ' 10\.10\.10\.45/' || die "10.10.10.45 is not configured on this host"
SHA_REAL=$(sha256sum "$BIN" | awk '{print $1}')
[ "${SHA_REAL,,}" = "${SHA_EXPECTED,,}" ] || die "SHA256 mismatch: got $SHA_REAL, expected $SHA_EXPECTED"
info "binary hash OK ($SHA_REAL)"

# ---------- 2. binary ----------
install -m 0755 "$BIN" /usr/local/bin/velociraptor
info "installed /usr/local/bin/velociraptor : $(/usr/local/bin/velociraptor version 2>/dev/null | grep -m1 -i 'version' || echo 'version unknown')"

mkdir -p "$WORK" && chmod 700 "$WORK"
cd "$WORK"

# ---------- 3. config wizard (interactive, once) ----------
if [ ! -f "$CFG" ]; then
  cat <<'HINT'
==================== Answers used in chapter L3-04 (section 3.3) ====================
  OS of the server                 : Linux
  Deployment type                  : Self Signed SSL
  Path to the datastore            : /opt/velociraptor
  Public DNS name of the frontend  : vr01.corp.internal
  Frontend port (clients)          : 8000
  GUI port                         : 8889   (the GUI binds to 127.0.0.1 by default; keep it that way)
  Dynamic DNS                      : none
  GUI admin user                   : vr.admin   (password from the SOC-LAB vault)
  Logs directory                   : /opt/velociraptor/logs
  Server config file               : /root/vr-build/server.config.yaml
  Client config file               : /root/vr-build/client.config.yaml
The wizard's wording changes between versions. If a question is not in this list, keep the default and note it
in the as-built.
=====================================================================================
HINT
  /usr/local/bin/velociraptor config generate -i
fi
[ -f "$CFG" ] || die "no $CFG after the wizard"
chmod 600 "$CFG"; [ -f "$CLIENT_CFG" ] && chmod 600 "$CLIENT_CFG"

# ---------- 4. config checks (grep, not a YAML parser: report, do not edit) ----------
check() {  # $1 description, $2 grep -E pattern
  if grep -Eq "$2" "$CFG"; then info "config: $1 OK"; else warn "config: $1 NOT found (pattern: $2). Check $CFG by hand."; fi
}
check "frontend port 8000"          'bind_port: 8000'
check "GUI port 8889"               'bind_port: 8889'
check "datastore /opt/velociraptor" "location: $DATASTORE"
check "client server_urls vr01"     'https://vr01\.corp\.internal:8000/'
if awk '/^API:/{f=1} f&&/bind_address:/{print; exit}' "$CFG" | grep -q '127\.0\.0\.1'; then
  warn "API.bind_address is 127.0.0.1. For the ANL01 API client (section 3.3.5) set it to 10.10.10.45 in $CFG, then re-run."
fi

# ---------- 5. Debian package and service ----------
if ! dpkg -s velociraptor-server >/dev/null 2>&1 && ! systemctl list-unit-files | grep -q '^velociraptor_server'; then
  info "building the server .deb"
  /usr/local/bin/velociraptor debian server --config "$CFG"
  DEB=$(ls -t "$WORK"/velociraptor*server*.deb 2>/dev/null | head -n1 || true)
  [ -n "$DEB" ] || die "no server .deb produced in $WORK (check the command output above)"
  info "installing $DEB"
  dpkg -i "$DEB"
fi
systemctl enable --now velociraptor_server
sleep 5
systemctl is-active --quiet velociraptor_server || die "velociraptor_server is not active: journalctl -u velociraptor_server -n 50"
info "listening sockets:"
ss -tlnp | grep -E ':(8000|8001|8889) ' || warn "expected 8000 (frontend), 8889 (GUI, 127.0.0.1) and 8001 (API) to listen"

# ---------- 6. host firewall ----------
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$LAN"   to any port 22   proto tcp comment 'L3-04 admin ssh and GUI tunnel from LAN'
ufw allow from "$LAN"   to any port 8000 proto tcp comment 'L3-04 Velociraptor clients'
ufw allow from "$ANL01" to any port 8001 proto tcp comment 'L3-04 Velociraptor API, ANL01 only'
ufw --force enable
ufw status numbered

cat <<NEXT

Done. Next steps (chapter section 3.3.4 and 3.3.5), as root on VR01:
  # second GUI user (role names: check 'velociraptor user add --help' in your version)
  sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml user add b.tehrani --role investigator
  systemctl restart velociraptor_server      # CLI user changes take effect after a restart (docs)
  # API client for ANL01 (secret: contains a client certificate and key)
  velociraptor --config $CFG config api_client --name anl01-api --role investigator,api $WORK/anl01-api.config.yaml
  # GUI from an admin workstation:  ssh -L 8889:127.0.0.1:8889 <you>@vr01.corp.internal   then https://127.0.0.1:8889/
Record in the as-built: version, binary SHA256, config SHA256 ($(sha256sum "$CFG" | cut -c1-16)), datastore path.
NEXT

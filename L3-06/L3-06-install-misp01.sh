#!/usr/bin/env bash
# L3-06 : Cyber threat intelligence - MISP01 install wrapper (chapter section 3.3)
#
# This script does NOT replace the official MISP installer. It checks the host before the install, downloads the
# official INSTALL.ubuntu2404.sh (MISP 2.5 branch) into an empty folder so you can READ it, runs it only after an
# explicit flag, and applies the lab hardening afterwards.
#
# Host: MISP01, Ubuntu Server 24.04, 10.10.10.55, hostname misp01.corp.internal (VM 155).
# Run as a normal admin user with sudo:   sudo bash L3-06-install-misp01.sh <subcommand>
#
#   preflight          OS, RAM, disk, IP, DNS, clock offset to DC01
#   fetch              download the official installer to /opt/l306/install/ and print its SHA256 + first lines
#   run --i-read-it    run the downloaded installer (only after 'fetch' and after you read it)
#   post               chrony -> DC01, ufw (22/443 from the LAN only), version + HTTPS check
#
# Internet: FW01 build window (L1-03 section 3.3, rule 4) must be OPEN for 'fetch' and 'run', CLOSED afterwards.
# Not executed by the author. Read before running. Lab only.
set -euo pipefail

LAB_IP="10.10.10.55"
LAB_FQDN="misp01.corp.internal"
DC01="10.10.10.10"
LAN="10.10.10.0/24"
WORKDIR="/opt/l306/install"
INSTALLER_URL="https://raw.githubusercontent.com/MISP/MISP/2.5/INSTALL/INSTALL.ubuntu2404.sh"
INSTALLER="${WORKDIR}/INSTALL.ubuntu2404.sh"
MISP_ROOT="/var/www/MISP"

log()  { printf '[L3-06] %s\n' "$*"; }
fail() { printf '[L3-06] FAIL: %s\n' "$*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || fail "run with sudo"; }

preflight() {
  need_root
  local ok=1
  . /etc/os-release
  if [ "${ID:-}" = "ubuntu" ] && [ "${VERSION_ID:-}" = "24.04" ]; then log "OS: Ubuntu 24.04 OK"; else log "OS: ${PRETTY_NAME:-unknown} (installer expects Ubuntu 24.04)"; ok=0; fi

  local mem_mb; mem_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
  if [ "$mem_mb" -ge 7500 ]; then log "RAM: ${mem_mb} MB OK"; else log "RAM: ${mem_mb} MB (lab assumption: 8 GB)"; ok=0; fi

  local disk_gb; disk_gb=$(df -BG --output=avail / | tail -n1 | tr -dc '0-9')
  if [ "$disk_gb" -ge 60 ]; then log "disk free on /: ${disk_gb} GB OK"; else log "disk free on /: ${disk_gb} GB (want >= 60 GB)"; ok=0; fi

  if ip -4 -br addr | grep -q "${LAB_IP}/24"; then log "IP ${LAB_IP}/24 present"; else log "IP ${LAB_IP}/24 NOT found"; ok=0; fi

  local resolved; resolved=$(getent hosts "${LAB_FQDN}" | awk '{print $1}' | head -n1 || true)
  if [ "$resolved" = "$LAB_IP" ]; then log "DNS ${LAB_FQDN} -> ${resolved} OK"; else log "DNS ${LAB_FQDN} -> '${resolved}' (add the A record on DC01)"; ok=0; fi

  # Clock: ask DC01 once, without changing anything (chrony is configured in 'post').
  if command -v chronyc >/dev/null 2>&1; then
    local off; off=$(chronyc -n sourcestats 2>/dev/null | awk -v dc="$DC01" '$1==dc {print $7}' || true)
    log "clock offset to DC01 (chrony sourcestats): ${off:-not a chrony source yet - 'post' fixes this}"
  else
    log "chrony not installed yet - 'post' installs and points it to DC01"
  fi

  [ "$ok" -eq 1 ] && log "preflight: PASS" || fail "preflight: fix the items above"
}

fetch() {
  need_root
  install -d -m 750 "$WORKDIR"
  if [ -n "$(ls -A "$WORKDIR" 2>/dev/null)" ]; then
    fail "${WORKDIR} is not empty. Move old files away first (downloaded files go to an empty folder)."
  fi
  log "downloading ${INSTALLER_URL}"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$INSTALLER" "$INSTALLER_URL" || fail "download failed (build window open?)"
  chmod 640 "$INSTALLER"
  log "saved: ${INSTALLER}"
  log "sha256: $(sha256sum "$INSTALLER" | awk '{print $1}')   <- record it in the as-built"
  log "size:   $(wc -c < "$INSTALLER") bytes"
  log "first 25 lines (read the WHOLE file with: less ${INSTALLER}):"
  head -n 25 "$INSTALLER" | sed 's/^/    | /'
}

run_installer() {
  need_root
  [ "${1:-}" = "--i-read-it" ] || fail "add --i-read-it after reading ${INSTALLER}"
  [ -f "$INSTALLER" ] || fail "run 'fetch' first"
  log "installer sha256: $(sha256sum "$INSTALLER" | awk '{print $1}')"
  # Assumption (chapter 10.4 item 2): the 2.5 installer is started with 'sudo bash' by a normal admin user.
  # If it refuses to run as root, run it yourself as that user:  bash ${INSTALLER}
  log "running the official installer; output also goes to /opt/l306/install/install.log"
  ( cd "$WORKDIR" && bash "$INSTALLER" ) 2>&1 | tee "${WORKDIR}/install.log"
  log "installer finished. Copy the admin credentials it printed (if any) to the SOC-LAB vault, then: post"
}

post() {
  need_root
  # Time: DC01 is the lab time source (L1-03 section 2.8).
  if ! command -v chronyc >/dev/null 2>&1; then
    apt-get -y -q install chrony >/dev/null || fail "apt install chrony failed (build window open?)"
  fi
  local conf=/etc/chrony/chrony.conf
  sed -i -E 's/^(pool|server) /# L3-06 disabled: &/' "$conf"
  grep -q "^server ${DC01} " "$conf" || echo "server ${DC01} iburst prefer   # L3-06: DC01 (PDC) is the lab time source" >> "$conf"
  systemctl restart chrony
  sleep 5
  local off; off=$(chronyc -n tracking | awk -F': ' '/^System time/ {print $2}')
  log "chrony: server ${DC01} iburst prefer  -> ${off}"

  # Firewall: SSH and HTTPS from the LAN only. Attacker segment is also dropped on MikroTik (section 3.2).
  apt-get -y -q install ufw >/dev/null || true
  ufw --force reset >/dev/null
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow from "$LAN" to any port 22 proto tcp comment 'L3-06 ssh from LAN' >/dev/null
  ufw allow from "$LAN" to any port 443 proto tcp comment 'L3-06 MISP UI/API from LAN' >/dev/null
  ufw --force enable >/dev/null
  log "ufw: 22/tcp and 443/tcp ALLOW from ${LAN}; default deny incoming"

  # HTTPS answers?
  local code; code=$(curl -sk -o /dev/null -w '%{http_code}' "https://${LAB_FQDN}/users/login" || true)
  log "https://${LAB_FQDN}/users/login -> HTTP ${code}"

  # Version from the code tree (no API key needed).
  if [ -f "${MISP_ROOT}/VERSION.json" ]; then
    local ver; ver=$(python3 -c "import json;v=json.load(open('${MISP_ROOT}/VERSION.json'));print(f\"{v['major']}.{v['minor']}.{v['hotfix']}\")" 2>/dev/null || echo "unreadable")
    log "MISP version (VERSION.json): ${ver}"
  else
    log "VERSION.json not found under ${MISP_ROOT} (installed elsewhere?)"
  fi
  [ -f "$INSTALLER" ] && log "installer sha256: $(sha256sum "$INSTALLER" | awk '{print $1}')  (record it in the as-built)"

  # Feed schedule (section 3.5). User ID 1 = first admin; check Administration > List Users.
  cat > /etc/cron.d/l306-misp-feeds <<'EOF'
# L3-06: fetch and cache the enabled feeds at 04:30 UTC (before misp-to-wazuh on the manager at 05:00)
30 4 * * * www-data /var/www/MISP/app/Console/cake Server fetchFeed 1 all >/dev/null 2>&1 && /var/www/MISP/app/Console/cake Server cacheFeed 1 all >/dev/null 2>&1
EOF
  chmod 644 /etc/cron.d/l306-misp-feeds
  log "cron: /etc/cron.d/l306-misp-feeds written (04:30 UTC)"
  log "next: log in, change the admin password, set MISP.baseurl, create org CORP-SOC (section 3.4)"
  log "and CLOSE the FW01 build window (rule 4); feeds use rule L3-06-CTI-OUT only"
}

case "${1:-}" in
  preflight) preflight ;;
  fetch)     fetch ;;
  run)       shift; run_installer "${1:-}" ;;
  post)      post ;;
  *) echo "usage: sudo bash $0 {preflight|fetch|run --i-read-it|post}"; exit 2 ;;
esac

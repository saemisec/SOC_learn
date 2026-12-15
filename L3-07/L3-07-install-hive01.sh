#!/usr/bin/env bash
# L3-07 : Automation and SOAR - TheHive 6.0 + Cortex 4.2 on HIVE01 (10.10.10.70) with the official
# StrangeBee docker repository, "testing" profile (chapter section 3.3).
#
# The testing profile is marked by StrangeBee as NOT for production. It is right for this lab: one VM, demo
# credentials that you change on first login, everything in containers.
#
# Usage (HIVE01, Ubuntu Server 24.04, as a sudo user, during an open BUILD WINDOW on FW01: L1-03 section 3.3):
#   sudo bash L3-07-install-hive01.sh preflight
#   sudo bash L3-07-install-hive01.sh install
#   sudo bash L3-07-install-hive01.sh post
# Close the build window afterwards. Cortex analyzers that call the Internet go out through FW01 rule
# L3-07-CORTEX-OUT only (chapter section 3.2).
#
# Versions seen in StrangeBeeCorp/docker versions.env (December 2026): TheHive 6.0.0-3, Cortex 4.2.0,
# Cassandra 4.1.12, Elasticsearch 8.19.26, Nginx 1.31.11; the compose also starts TheHive Flow components
# (PostgreSQL, Temporal, SeaweedFS). READ versions.env and the profile README before "install": they change.
# Not executed in the writing environment.
set -euo pipefail

REPO="https://github.com/StrangeBeeCorp/docker.git"
DEST="/opt/strangebee-docker"
PROFILE="testing"
EXPECTED_IP="10.10.10.70"
MIN_RAM_GB=16
MIN_DISK_GB=150

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

preflight() {
  . /etc/os-release
  [[ "${VERSION_ID:-}" == "24.04" ]] || die "Ubuntu 24.04 expected, found ${PRETTY_NAME:-unknown}"
  ram=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
  (( ram >= MIN_RAM_GB - 1 )) || die "RAM ${ram} GB < ${MIN_RAM_GB} GB (TheHive + Cassandra + Elasticsearch + Cortex + Flow)"
  disk=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
  (( disk >= MIN_DISK_GB )) || die "free disk ${disk} GB < ${MIN_DISK_GB} GB"
  ip -4 -br addr | grep -q "${EXPECTED_IP}/24" || die "this host does not have ${EXPECTED_IP}/24"
  getent hosts hive01.corp.internal | grep -q "${EXPECTED_IP}" || die "DNS: hive01.corp.internal does not resolve to ${EXPECTED_IP} (add the A record on DC01)"
  chronyc tracking >/dev/null 2>&1 && chronyc tracking | grep -E 'Reference ID|System time' || log "chrony not found: time sync must match DC01 (L1-03 section 2.8)"
  log "preflight OK: Ubuntu 24.04, ${ram} GB RAM, ${disk} GB free, ${EXPECTED_IP}"
}

install() {
  preflight
  log "Docker Engine from the official Docker apt repository"
  apt-get update -y
  apt-get install -y ca-certificates curl git jq
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

  log "Elasticsearch needs vm.max_map_count >= 262144"
  echo "vm.max_map_count=262144" > /etc/sysctl.d/99-l307-elasticsearch.conf
  sysctl --system >/dev/null

  if [[ ! -d "${DEST}/.git" ]]; then
    git clone --depth 1 "${REPO}" "${DEST}"
  fi
  log "Pinned versions (write them into the as-built):"
  cat "${DEST}/versions.env" || die "versions.env not found: the repository layout changed, read its README"
  [[ -d "${DEST}/${PROFILE}" ]] || die "profile directory ${PROFILE} not found: the layout changed, read the README"
  log "Profile README (read it; if it asks for an init script, run it by hand and re-run this step):"
  sed -n '1,60p' "${DEST}/${PROFILE}/README.md" 2>/dev/null || true
  cd "${DEST}/${PROFILE}"
  docker compose --env-file ../versions.env config >/dev/null 2>&1 || log "compose config with ../versions.env failed: check how the README passes versions"
  docker compose up -d
  log "containers starting; Cassandra and Elasticsearch take a few minutes"
}

post() {
  cd "${DEST}/${PROFILE}"
  docker compose ps
  log "Listening ports (expect 9000 TheHive, 9001 Cortex, 443 nginx):"
  ss -ltnp | grep -E ':(9000|9001|443)\s' || log "expected ports not listening yet"
  for u in http://127.0.0.1:9000/api/status http://127.0.0.1:9001/api/status; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$u" || true)
    log "GET $u -> HTTP ${code}"
  done
  log "Docker publishes ports through iptables and BYPASSES ufw. Restrict 9000/9001 in the DOCKER-USER chain"
  log "and keep the MikroTik drop for 10.10.99.0/24 -> 10.10.10.70 (chapter section 3.2 and section 5)."
  log "Next: log in, change the demo passwords, request the Community license (chapter section 3.3)."
}

case "${1:-}" in
  preflight) preflight ;;
  install)   install ;;
  post)      post ;;
  *) echo "usage: $0 preflight|install|post" >&2; exit 2 ;;
esac

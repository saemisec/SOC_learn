#!/usr/bin/env bash
# L3-07 : Automation and SOAR - Shuffle 2.3.0 on SHUF01 (10.10.10.71), plus the Python venv for the phishing
# intake glue (chapter sections 3.6 and 4.3).
#
# Usage (SHUF01, Ubuntu Server 24.04, sudo user, during an open BUILD WINDOW on FW01):
#   sudo bash L3-07-install-shuf01.sh preflight
#   sudo bash L3-07-install-shuf01.sh install
#   sudo bash L3-07-install-shuf01.sh post
#
# Facts used (Shuffle install guide and docker-compose.yml on GitHub, checked December 2026):
#   latest stable release v2.3.0 (2026-09-28); license AGPL-3.0 (core), apps and SDK MIT
#   frontend 3001 (HTTP) and 3443 (HTTPS), backend 5001, OpenSearch 9200 (opensearch 3.2.0, 3 GB heap),
#   since 2.3.0 also a shuffle-security service on 3002/3444
#   ./shuffle-database must belong to uid 1000; vm.max_map_count=262144; the guide recommends swapoff -a
#   minimum 4 GB RAM, 8 GB+ recommended. No default login: the first account you create is the admin.
# Not executed in the writing environment.
set -euo pipefail

TAG="v2.3.0"
DEST="/opt/shuffle"
EXPECTED_IP="10.10.10.71"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

preflight() {
  . /etc/os-release
  [[ "${VERSION_ID:-}" == "24.04" ]] || die "Ubuntu 24.04 expected"
  ram=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
  (( ram >= 7 )) || die "RAM ${ram} GB: use 8 GB or more"
  ip -4 -br addr | grep -q "${EXPECTED_IP}/24" || die "this host does not have ${EXPECTED_IP}/24"
  getent hosts shuf01.corp.internal | grep -q "${EXPECTED_IP}" || die "DNS: shuf01.corp.internal missing on DC01"
  log "preflight OK (${ram} GB RAM)"
}

install() {
  preflight
  apt-get update -y
  apt-get install -y ca-certificates curl git jq python3-venv
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

  echo "vm.max_map_count=262144" > /etc/sysctl.d/99-l307-opensearch.conf
  sysctl --system >/dev/null
  swapoff -a
  sed -i.l307bak -E 's@^([^#].*\sswap\s.*)$@# L3-07 swapoff: \1@' /etc/fstab

  if [[ ! -d "${DEST}/.git" ]]; then
    git clone https://github.com/Shuffle/Shuffle.git "${DEST}"
  fi
  cd "${DEST}"
  git fetch --tags
  git checkout "tags/${TAG}"
  mkdir -p shuffle-database
  chown -R 1000:1000 shuffle-database
  docker compose up -d

  log "Python venv for the phishing intake glue (L3-07-phish-intake.py)"
  install -d -m 750 /opt/l307 /etc/l307 /srv/l307/vault /var/lib/l307
  python3 -m venv /opt/l307/venv
  log "the glue uses the standard library only; no pip packages needed"
}

post() {
  cd "${DEST}"
  docker compose ps
  ss -ltnp | grep -E ':(3001|3443|5001|9200)\s' || log "ports not listening yet"
  log "OpenSearch 9200 must NOT be reachable from the LAN: check with 'ss -ltn' which address it binds to,"
  log "and restrict it in DOCKER-USER if it listens on 0.0.0.0 (Docker bypasses ufw)."
  log "Open https://shuf01.corp.internal:3443 from the analyst browser and create the admin account NOW:"
  log "until then, the first person who opens the page becomes admin."
}

case "${1:-}" in
  preflight) preflight ;;
  install)   install ;;
  post)      post ;;
  *) echo "usage: $0 preflight|install|post" >&2; exit 2 ;;
esac

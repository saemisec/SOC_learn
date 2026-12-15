#!/usr/bin/env bash
# L2-09 : Vulnerability management
# Install Greenbone Community Edition (OpenVAS) with the official community containers on SRV-LNX01
# (Ubuntu 24.04, 10.10.10.30). SRV-LNX01 is already the lab's authorized scanner (L1-08 T-1085, CHG-2026-031/047).
#
# Before running (chapter section 3.3):
#   1. Proxmox host: give VM 130 more resources and a bigger disk (Greenbone docs, recommended: 4 cores,
#      8 GB RAM, 60 GB disk). Example:  qm set 130 --cores 4 --memory 10240 ; qm resize 130 <disk> +60G
#      (<disk> from `qm config 130`, e.g. scsi0). Grow the filesystem inside the VM afterwards.
#   2. Open the FW01 build window (L1-03 section 3.3, rule 4). Images and feeds come from the Internet.
#   3. Snapshot:  /root/L1-03-pve-snapshots.sh pre L209   (or qm snapshot 130 pre_L209_20270221)
#
# What it does
#   - installs docker.io and docker-compose-v2 from the Ubuntu 24.04 archive (Greenbone's docs link to Docker's
#     own repository instead; both give Compose v2. Choose one and write it in the as-built.)
#   - downloads the official compose file (rolling release) into /opt/greenbone and records its SHA256
#   - pulls images, starts the stack, waits for gvmd, sets the admin password (asked, never stored)
#   - leaves the web UI on 127.0.0.1 only (the default). Reach it through an SSH tunnel from WS01:
#       ssh -L 9443:127.0.0.1:443 soc@10.10.10.30     then browse https://127.0.0.1:9443
#
# Checked against greenbone.github.io/docs (2026-12-13): compose URL .../_static/compose.yaml, images from
# registry.community.greenbone.net, nginx publishes 127.0.0.1:443 and 127.0.0.1:9392, feed loading can take
# "from several minutes up to hours", the docs say the setup "is not intended for production setups".
# Not executed in the writing environment. Read it before you run it.
#
# Usage (SRV-LNX01, as a sudo-capable user):   sudo bash L2-09-greenbone-setup.sh

set -euo pipefail

GB_DIR=/opt/greenbone
COMPOSE_URL="https://greenbone.github.io/docs/latest/_static/compose.yaml"
COMPOSE="docker compose -f ${GB_DIR}/compose.yaml"
LOG=/var/log/l209-greenbone-setup.log

say() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$LOG"; }

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }

# --- 0. resources (warn only: a small VM works, slowly, and feed loading may fail with OOM)
cores=$(nproc)
mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
free_gb=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
say "resources: ${cores} cores, ${mem_gb} GB RAM, ${free_gb} GB free on /"
(( cores >= 4 )) || say "WARNING: fewer than 4 cores (Greenbone recommends 4)"
(( mem_gb >= 7 )) || say "WARNING: less than 8 GB RAM (Greenbone recommends 8)"
(( free_gb >= 40 )) || say "WARNING: less than 40 GB free; feeds and reports need space"

# --- 1. Internet check (build window open?)
if ! curl -fsS --max-time 10 -o /dev/null https://greenbone.github.io/; then
  say "ERROR: no HTTPS to greenbone.github.io. Is the FW01 build window open?"
  exit 2
fi

# --- 2. Docker and Compose v2
if ! command -v docker >/dev/null; then
  say "installing docker.io and docker-compose-v2"
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io docker-compose-v2 ca-certificates curl
  systemctl enable --now docker
fi
docker compose version | tee -a "$LOG"

# --- 3. Compose file
mkdir -p "$GB_DIR"
curl -f -L -o "${GB_DIR}/compose.yaml" "$COMPOSE_URL"
sha256sum "${GB_DIR}/compose.yaml" | tee -a "$LOG"
cp "${GB_DIR}/compose.yaml" "${GB_DIR}/compose.yaml.$(date -u +%Y%m%d)"   # keep the version you ran
if grep -qE '^\s*-\s*"?0\.0\.0\.0:|^\s*-\s*"?(80|443|9392):' "${GB_DIR}/compose.yaml"; then
  say "WARNING: the compose file publishes a port on all interfaces. Review before starting."
fi

# --- 4. Pull and start
say "pulling images (this downloads several GB)"
$COMPOSE pull 2>&1 | tail -n 5 | tee -a "$LOG"
$COMPOSE up -d 2>&1 | tee -a "$LOG"

# --- 5. Wait for gvmd
say "waiting for gvmd (up to 15 minutes)"
for i in $(seq 1 90); do
  if $COMPOSE exec -T -u gvmd gvmd gvmd --get-users >/dev/null 2>&1; then
    say "gvmd answers"
    break
  fi
  sleep 10
  [[ $i -eq 90 ]] && { say "ERROR: gvmd did not answer. Check: $COMPOSE logs gvmd | tail -n 50"; exit 3; }
done

# --- 6. Admin password: asked here, passed once, never written to disk or shell history.
# Note: it is visible in the process list for the second the command runs. Acceptable in the lab.
read -r -s -p "New password for the Greenbone web user 'admin': " GBPW; echo
read -r -s -p "Repeat: " GBPW2; echo
[[ "$GBPW" == "$GBPW2" && -n "$GBPW" ]] || { echo "passwords differ or empty"; exit 4; }
$COMPOSE exec -T -u gvmd gvmd gvmd --user=admin --new-password="$GBPW"
unset GBPW GBPW2
say "admin password set (store it in the SOC-LAB vault)"

# --- 7. What to watch next (feed loading runs in the background)
cat <<EOF | tee -a "$LOG"

Next steps
  Follow feed loading:      $COMPOSE logs -f gvmd ospd-openvas
  Ready when gvmd logged:   "Updating VTs in database ... done"   and   "Updating SCAP info succeeded"
                            and the scan config "Full and fast" has been created.
  Web UI (from WS01):       ssh -L 9443:127.0.0.1:443 soc@10.10.10.30   ->  https://127.0.0.1:9443
  CLI test:                 $COMPOSE run --rm gvm-tools
                            gvm-cli --gmp-username admin socket --pretty --xml "<get_version/>"
  Close the FW01 build window when feeds are loaded. Write the compose SHA256 and the date in the as-built.
  Feed updates later = build window + "$COMPOSE pull && $COMPOSE up -d". No window, no new tests.
EOF

#!/usr/bin/env bash
# L3-02 : Detection engineering - telemetry for DE-2027-003 (account added to sudo/admin/wheel) on SRV-LNX01.
#
# !!! ISOLATED LAB ONLY. Refuses to run unless the host is SRV-LNX01 in corp.internal (L1-03). !!!
#
# Creates a throw-away local user "l302test" with a locked password and no shell login, then:
#   tp      usermod -aG sudo l302test ; gpasswd -a l302test sudo        -> 103210 (level 10), twice
#   benign  usermod -aG docker l302test (group created if missing) ; gpasswd -d l302test sudo -> no 103210 ; 103211 (level 3)
#   cleanup remove l302test from every group, delete the user and the docker group if this script created it
# While l302test is in sudo it has NO usable password (locked) and no SSH key: it cannot be used to log in.
#
# Run as the admin user (auid 1000 = sysadmin in BASE-02), with sudo, so auditd records the real auid:
#   sudo bash L3-02-detection-tests-linux.sh tp
#   sudo bash L3-02-detection-tests-linux.sh benign
#   sudo bash L3-02-detection-tests-linux.sh cleanup
# Requires BASE-02-audit.rules loaded (key base02_exec on every execve) and the agent group "linux" shipping audit.log.
# Check the raw records right after a run:
#   sudo ausearch -k base02_exec -ts recent -i | grep -E 'type=EXECVE.*(usermod|gpasswd)'
#
# Chapter L3-02 section 3.7. Not executed in the writing environment.
set -euo pipefail

STATE=/var/tmp/l302-linux-state
U=l302test

die() { echo "ERROR: $*" >&2; exit 1; }
step() { printf '%sZ  %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S)" "$*"; }

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ "$(hostname -s | tr '[:lower:]' '[:upper:]')" == "SRV-LNX01" ]] || die "refusing: this is $(hostname -s), not SRV-LNX01 (LAB ONLY)"
grep -qi 'corp.internal' /etc/resolv.conf /etc/hosts 2>/dev/null || die "refusing: corp.internal not found in resolv.conf/hosts (LAB ONLY)"
auditctl -l 2>/dev/null | grep -q 'key=base02_exec' || die "auditd rule base02_exec not loaded (BASE-02-audit.rules)"

ensure_user() {
  if ! id "$U" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$U"
    passwd -l "$U" >/dev/null
    echo "user" >> "$STATE"
    step "created locked system user $U (nologin)"
  fi
}

case "${1:-}" in
  tp)
    ensure_user
    step "TP-01: usermod -aG sudo $U"
    usermod -aG sudo "$U"
    sleep 2
    gpasswd -d "$U" sudo >/dev/null
    sleep 2
    step "TP-02: gpasswd -a $U sudo"
    gpasswd -a "$U" sudo >/dev/null
    sleep 2
    gpasswd -d "$U" sudo >/dev/null
    step "done: expect 103210 twice, and 103211 (level 3) for each removal"
    ;;
  benign)
    ensure_user
    if ! getent group docker >/dev/null; then groupadd docker; echo "docker" >> "$STATE"; fi
    step "BN-01: usermod -aG docker $U (not an admin group)"
    usermod -aG docker "$U"
    sleep 2
    step "BN-02: gpasswd -a then -d $U sudo (removal = 103211, level 3; the -a also fires 103210 by design)"
    gpasswd -a "$U" sudo >/dev/null
    sleep 2
    gpasswd -d "$U" sudo >/dev/null
    ;;
  cleanup)
    if id "$U" >/dev/null 2>&1; then
      for g in sudo admin wheel docker; do gpasswd -d "$U" "$g" >/dev/null 2>&1 || true; done
      userdel "$U"
      step "user $U deleted"
    fi
    if [[ -f "$STATE" ]] && grep -qx docker "$STATE"; then groupdel docker 2>/dev/null || true; step "docker group (created by this script) deleted"; fi
    rm -f "$STATE"
    ;;
  *)
    die "usage: $0 tp|benign|cleanup"
    ;;
esac

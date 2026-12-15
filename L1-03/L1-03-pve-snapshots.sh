#!/bin/bash
# L1-03 : Building the SOC lab
# Snapshot helper for the whole lab on the Proxmox VE host: one name for every VM, ordered shutdown
# and start, list and rollback of a complete set. Rolling back only some VMs of a domain breaks
# computer account trust (chapter section 2.9).
#
# Where : Proxmox host, root.
# Usage :
#   L1-03-pve-snapshots.sh shutdown-all
#   L1-03-pve-snapshots.sh start-all
#   L1-03-pve-snapshots.sh snapshot <name> "<description>"     e.g. base_20261205
#   L1-03-pve-snapshots.sh list <name>
#   L1-03-pve-snapshots.sh rollback <name>                     asks for confirmation
#
# Snapshot names: start with a letter, then letters, digits, "_" or "-". No spaces.
# Snapshots are taken with the VMs powered off (no RAM state). For a victim host whose memory
# you need as evidence, take a separate snapshot with:  qm snapshot <id> post_<chapter>_<date> --vmstate 1
# A snapshot is NOT a backup: it lives on the same storage. Use vzdump to another storage as well.

set -u

# VM IDs from the asset table (chapter section 2.4)
FW01=100; MIKROTIK=101; DC01=110; WS01=121; WS02=122; SRVLNX01=130; WAZUH=150; SO01=160; ATTACKER=199
ALL="$FW01 $MIKROTIK $DC01 $WS01 $WS02 $SRVLNX01 $WAZUH $SO01 $ATTACKER"
# shutdown order: clients, attacker and tools first, then the DC, then the network last
SHUTDOWN_ORDER="$WS01 $WS02 $ATTACKER $SRVLNX01 $SO01 $WAZUH $DC01 $MIKROTIK $FW01"
# start order: network, DC, then the rest
START_ORDER="$FW01 $MIKROTIK $DC01 $WAZUH $SO01 $SRVLNX01 $WS01 $WS02 $ATTACKER"

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root on the Proxmox host"
command -v qm >/dev/null || die "qm not found: this is not a Proxmox host"

status() { qm status "$1" 2>/dev/null | awk '{print $2}'; }

valid_name() { [[ "$1" =~ ^[A-Za-z][A-Za-z0-9_-]{1,39}$ ]] || die "invalid snapshot name: $1"; }

cmd="${1:-}"
case "$cmd" in
  shutdown-all)
    for id in $SHUTDOWN_ORDER; do
      if [ "$(status "$id")" = "running" ]; then
        echo "shutdown $id ..."
        qm shutdown "$id" --timeout 180 || { echo "  clean shutdown failed, stopping $id"; qm stop "$id"; }
      fi
    done
    ;;
  start-all)
    for id in $START_ORDER; do
      [ "$(status "$id")" = "stopped" ] && { echo "start $id"; qm start "$id"; }
      # give the network and the DC time before the others
      if [ "$id" = "$MIKROTIK" ] || [ "$id" = "$DC01" ]; then sleep 60; fi
    done
    ;;
  snapshot)
    name="${2:-}"; desc="${3:-L1-03 lab snapshot}"
    valid_name "$name"
    for id in $ALL; do
      [ "$(status "$id")" = "running" ] && die "VM $id is running. Run shutdown-all first for a consistent set."
    done
    for id in $ALL; do
      echo "snapshot $id -> $name"
      qm snapshot "$id" "$name" --description "$desc" || die "snapshot of $id failed; set $name is INCOMPLETE"
    done
    echo "done: $name on all VMs"
    ;;
  list)
    name="${2:-}"; valid_name "$name"
    n=0
    for id in $ALL; do
      if qm listsnapshot "$id" 2>/dev/null | grep -qw -- "$name"; then
        echo "$id  $(qm config "$id" | awk -F': ' '/^name:/{print $2}')  has $name"; n=$((n+1))
      else
        echo "$id  $(qm config "$id" | awk -F': ' '/^name:/{print $2}')  MISSING $name"
      fi
    done
    echo "$n of $(echo $ALL | wc -w) VMs have $name"
    ;;
  rollback)
    name="${2:-}"; valid_name "$name"
    for id in $ALL; do
      qm listsnapshot "$id" | grep -qw -- "$name" || die "VM $id has no snapshot $name; refusing a partial rollback"
    done
    read -r -p "Roll back ALL lab VMs to $name? Current state is lost. Type YES: " ok
    [ "$ok" = "YES" ] || die "aborted"
    "$0" shutdown-all
    for id in $ALL; do echo "rollback $id"; qm rollback "$id" "$name"; done
    echo "rolled back. Start with: $0 start-all, then run the health check (chapter 3.14)."
    ;;
  *)
    sed -n '2,20p' "$0"; exit 1
    ;;
esac

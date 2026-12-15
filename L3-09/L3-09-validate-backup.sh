#!/bin/bash
# L3-09 : Leading a major incident
# Backup validation on the Proxmox VE host: record archive hashes at backup time, test an archive, restore it into
# the isolated clean-room bridge vmbr4 with a NEW VM ID, and time the restore (a measured RTO, not a guessed one).
#
# "The backup job is green" proves that a file was written. It does not prove that the file is complete, that it
# boots, that it predates the intruder, or how long a restore takes. This script covers the first, second and last;
# L3-09-Test-RestoredDC.ps1 covers "predates the intruder" from inside the restored DC (chapter 2.9 and 3.8).
#
# Where : Proxmox host, root, from the home network (management is NOT reachable from the lab LAN: L1-03 as-built).
# Usage :
#   L3-09-validate-backup.sh record  [dump-dir]                       write <archive>.sha256 for archives that have none
#   L3-09-validate-backup.sh check   <archive>                        hash (vs .sha256), zstd -t, vzdump log
#   L3-09-validate-backup.sh restore <archive> <new-vmid> [storage]   check + qmrestore + move NICs to vmbr4 + no autostart
#   L3-09-validate-backup.sh list    <vmid> [dump-dir]                archives of one VM, newest first
#
# Example (chapter 3.8, rehearsal on Wednesday 2027-09-08; chapter 4, INC-2027-012 on Friday 2027-09-17):
#   L3-09-validate-backup.sh list 110
#   L3-09-validate-backup.sh restore /mnt/bkp-store/dump/vzdump-qemu-110-2027_09_01-02_00_05.vma.zst 910 local-lvm
#
# Clean-room bridge vmbr4: add to /etc/network/interfaces (same rules as vmbr2/vmbr3: no physical port, no host IP),
# then ifreload -a :
#     auto vmbr4
#     iface vmbr4 inet manual
#         bridge-ports none
#         bridge-stp off
#         bridge-fd 0
#     #CLEAN ROOM L3-09 - restore tests and AD rebuild - no port, no host IP, never mirrored
#
# Assumptions (state them in the as-built): backup storage "bkp-store" mounted at /mnt/bkp-store, vzdump archives in
# /mnt/bkp-store/dump, compression zstd. During an incident mount it read-only:  mount -o remount,ro /mnt/bkp-store
# (restore only reads the archive). qmrestore options used: --storage, --unique (verify with: man qmrestore, 10.4).
# Sensitive data: a DC archive contains ntds.dit (every password hash of the domain). Whoever reads the archive owns
# the domain. Treat the backup store as Tier 0.

set -u
DUMP_DIR_DEFAULT=/mnt/bkp-store/dump
CLEAN_BRIDGE=vmbr4
LOG_DIR=/root/L309
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/backup-validation-$(date -u +%Y%m%dT%H%M%SZ).log"

die() { echo "ERROR: $*" | tee -a "$LOG" >&2; exit 1; }
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
[ "$(id -u)" -eq 0 ] || die "run as root on the Proxmox host"
command -v qm >/dev/null || die "qm not found: not a Proxmox host"

check_bridge() {
  ip link show "$CLEAN_BRIDGE" >/dev/null 2>&1 || die "$CLEAN_BRIDGE does not exist (see header)"
  if ip -4 -o addr show dev "$CLEAN_BRIDGE" | grep -q inet; then die "$CLEAN_BRIDGE has a host IP: not a clean room"; fi
  ports=$(ls /sys/class/net/"$CLEAN_BRIDGE"/brif 2>/dev/null | grep -Ev '^(tap|fwpr|veth)' || true)
  [ -z "$ports" ] || die "$CLEAN_BRIDGE has non-VM ports: $ports"
  say "bridge $CLEAN_BRIDGE: no host IP, no physical port"
}

check_archive() {
  a="$1"
  [ -f "$a" ] || die "no archive $a"
  say "archive  : $a ($(du -h "$a" | cut -f1))"
  h=$(sha256sum "$a" | cut -d' ' -f1)
  say "sha256   : $h"
  if [ -f "$a.sha256" ]; then
    if [ "$(cut -d' ' -f1 "$a.sha256")" = "$h" ]; then say "hash     : MATCHES the value recorded at backup time"
    else die "hash DIFFERS from $a.sha256: archive changed after backup. Stop. Treat as evidence of tampering"; fi
  else
    say "hash     : no recorded value (run 'record' after every backup from now on). Integrity only from zstd -t"
  fi
  case "$a" in
    *.zst) zstd -tq "$a" && say "zstd -t  : OK" || die "zstd -t failed: archive is corrupt or truncated" ;;
    *.lzo) lzop -t "$a" && say "lzop -t  : OK" || die "lzop -t failed" ;;
    *.gz)  gzip -t "$a" && say "gzip -t  : OK" || die "gzip -t failed" ;;
    *)     say "no compression test for this extension" ;;
  esac
  log="${a%%.vma*}.log"
  if [ -f "$log" ]; then
    if grep -q "ERROR" "$log"; then say "vzdump log: contains ERROR lines:"; grep "ERROR" "$log" | tee -a "$LOG"
    else say "vzdump log: no ERROR lines; $(grep -m1 -E 'Finished Backup|Backup finished' "$log" || echo 'no finish line found')"; fi
  else
    say "vzdump log: $log not found"
  fi
}

cmd="${1:-}"
case "$cmd" in
  record)
    d="${2:-$DUMP_DIR_DEFAULT}"
    for a in "$d"/vzdump-qemu-*.vma.*; do
      case "$a" in *.sha256|*.log|*.notes) continue ;; esac
      [ -f "$a.sha256" ] && continue
      sha256sum "$a" > "$a.sha256" && say "recorded $(basename "$a")"
    done
    say "copy the .sha256 files to a second place (paper, password vault, another system): a hash next to the archive proves nothing if both can be rewritten"
    ;;
  list)
    id="${2:?vmid}"; d="${3:-$DUMP_DIR_DEFAULT}"
    ls -1t "$d"/vzdump-qemu-"$id"-*.vma.* 2>/dev/null | grep -Ev '\.(sha256|log|notes)$' || say "no archives for $id in $d"
    ;;
  check)
    check_archive "${2:?archive}"
    ;;
  restore)
    a="${2:?archive}"; new="${3:?new vmid}"; st="${4:-local-lvm}"
    qm status "$new" >/dev/null 2>&1 && die "VM $new exists. Choose a free ID (convention: 9xx = restore tests)"
    check_bridge
    check_archive "$a"
    t0=$(date +%s)
    say "qmrestore $a $new --storage $st --unique 1"
    qmrestore "$a" "$new" --storage "$st" --unique 1 >>"$LOG" 2>&1 || die "qmrestore failed (see $LOG)"
    t1=$(date +%s)
    say "restore duration: $((t1 - t0)) s   <- this is your measured restore time for this VM size and storage"
    # every NIC to the clean room, no autostart, tag
    for n in $(qm config "$new" | awk -F: '/^net[0-9]+:/{print $1}'); do
      cur=$(qm config "$new" | awk -v k="$n" -F': ' '$1==k{print $2}')
      newcfg=$(echo "$cur" | sed -E "s/bridge=[^,]+/bridge=$CLEAN_BRIDGE/")
      qm set "$new" --"$n" "$newcfg" >/dev/null && say "$n -> $newcfg"
    done
    qm set "$new" --onboot 0 --tags "l309-cleanroom" >/dev/null
    name=$(qm config "$new" | awk -F': ' '/^name:/{print $2}')
    qm set "$new" --name "${name}-RESTORE" >/dev/null
    say "VM $new renamed ${name}-RESTORE, onboot 0, tag l309-cleanroom"
    say "vmgenid : $(qm config "$new" | awk -F': ' '/^vmgenid:/{print $2}')   (a DC detects a restore when this differs from the value it last saw)"
    say "NEXT    : qm start $new ; open the console (not the network); log on with CORP\\Administrator or DSRM;"
    say "          run L3-09-Test-RestoredDC.ps1 -SuspectSince <earliest evidence> ; copy the JSON out via the console or an ISO."
    say "NEVER   : attach this VM to vmbr1 before the AD trust rebuild of L3-09-ad-trust-recovery-plan.md is complete."
    ;;
  *)
    sed -n '2,40p' "$0"; exit 1 ;;
esac
say "log: $LOG"

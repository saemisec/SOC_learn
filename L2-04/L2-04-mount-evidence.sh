#!/bin/bash
# L2-04 : Linux forensics and incident response
# Mount the file systems of a Linux evidence disk READ-ONLY on an analysis station, including LVM,
# without activating the evidence volume group and without writing anything to the evidence.
#
# Why this script exists (chapter section 3.9):
#   Ubuntu Server installs with LVM and the volume group is always called "ubuntu-vg". The analysis station
#   (also Ubuntu) has its own "ubuntu-vg". "vgchange -ay" on the evidence clashes, and the usual fix
#   (vgimportclone / vgrename) REWRITES the LVM metadata on the evidence. Not allowed on evidence.
#   Instead this script reads the LV layout read-only and builds a read-only device-mapper "linear" device
#   with a new name (l204ev-<lv>) that points at the same sectors.
#
# What it does in "mount" mode:
#   1. sets the evidence disk and its partitions read-only in the kernel (blockdev --setro, not persistent)
#   2. ext2/3/4 partitions : mount -o ro,noload,noexec,nodev,nosuid       (noload: do NOT replay the journal)
#      xfs partitions      : mount -o ro,norecovery,nouuid,noexec,nodev,nosuid
#   3. LVM2_member         : for each LV with ONE linear segment, dmsetup create --readonly l204ev-<lv>
#                            with offset = pe_start + start_pe * extent_size, then mount as in step 2
#      LVs with several segments, thin LVs, RAID or encrypted (LUKS) volumes are reported and skipped.
#
# Where : the analysis station (in the lab: SRV-LNX01 after rollback to pre_L204_20270201), root.
#         The evidence image is attached to the VM read-only, e.g. on the Proxmox host:
#           qm set 130 --scsi1 /mnt/evidence/INC-2027-004/work-SRV-LNX01-scsi0.raw,ro=1
# Usage :
#   L2-04-mount-evidence.sh mount  <evidence block device> <mount base>    e.g. mount /dev/sdb /mnt/l204
#   L2-04-mount-evidence.sh umount <mount base>                            e.g. umount /mnt/l204
#
# Before attaching an evidence disk to an Ubuntu analysis station, make sure LVM event-based
# auto-activation will not touch it (lvm.conf: global/event_activation, activation/auto_activation_volume_list,
# or the LVM devices file). Behaviour differs between lvm2 versions; check yours (chapter section 10.4).
#
# Requirements: util-linux (lsblk, blockdev, mount), lvm2 (pvs, lvs), dmsetup, blkid.
# NOT executed in the writing environment. Test it first on a copy of a non-evidence disk.
# Exit code: 0 if every supported file system was mounted, 1 on error, 2 if something was skipped.

set -u
set -o pipefail

die()  { echo "[mount-evidence] ERROR: $*" >&2; exit 1; }
info() { echo "[mount-evidence] $*"; }

[ "$(id -u)" -eq 0 ] || die "run as root"
MODE="${1:-}"

mount_fs() {   # $1 device, $2 mountpoint
  local dev="$1" mp="$2" fstype
  fstype=$(blkid -p -o value -s TYPE "$dev" 2>/dev/null || true)
  mkdir -p "$mp"
  case "$fstype" in
    ext2|ext3|ext4)
      mount -t "$fstype" -o ro,noload,noexec,nodev,nosuid "$dev" "$mp" || return 1
      info "$dev -> $mp ($fstype, ro,noload,noexec,nodev,nosuid)" ;;
    xfs)
      mount -t xfs -o ro,norecovery,nouuid,noexec,nodev,nosuid "$dev" "$mp" || return 1
      info "$dev -> $mp (xfs, ro,norecovery,nouuid,noexec,nodev,nosuid)" ;;
    swap|"")
      rmdir "$mp" 2>/dev/null; info "$dev: ${fstype:-no file system} -> skipped"; return 2 ;;
    *)
      rmdir "$mp" 2>/dev/null; info "$dev: file system $fstype not handled by this script -> skipped"; return 2 ;;
  esac
}

# LVM commands restricted to ONE physical volume, read-only, without the host's devices file.
lvm_ro() {   # $1 PV device, rest: lvm command and args
  local pv="$1"; shift
  local cmd="$1"; shift
  if "$cmd" --readonly --devices "$pv" "$@" 2>/dev/null; then return 0; fi
  # older lvm2 without --devices: classic filter
  "$cmd" --readonly --config "devices { filter = [ \"a|^${pv}\$|\", \"r|.*|\" ] global_filter = [ \"a|^${pv}\$|\", \"r|.*|\" ] }" "$@" 2>/dev/null
}

do_mount() {
  local disk="$1" base="$2" rc=0
  [ -b "$disk" ] || die "not a block device: $disk"
  if mountpoint -q "$base" 2>/dev/null || [ -n "$(ls -A "$base" 2>/dev/null)" ]; then
    die "$base is not empty. Use a new mount base."
  fi
  mkdir -p "$base"

  # 1. read-only at kernel level
  blockdev --setro "$disk"
  [ "$(blockdev --getro "$disk")" = "1" ] || die "could not set $disk read-only"
  info "$disk is read-only (blockdev --getro = 1) OK"

  local parts
  parts=$(lsblk -rnpo NAME,TYPE "$disk" | awk '$2=="part" {print $1}')
  if [ -z "$parts" ]; then parts="$disk"; fi      # whole-disk file system or PV
  info "partitions: $(for p in $parts; do printf '%s (%s, %s) ' "${p##*/}" "$(lsblk -dnro SIZE "$p")" "$(blkid -p -o value -s TYPE "$p" 2>/dev/null || echo none)"; done)"

  local local_vgs
  local_vgs=$(vgs --noheadings -o vg_name 2>/dev/null | tr -d ' ')

  for p in $parts; do
    blockdev --setro "$p"
    local t n
    t=$(blkid -p -o value -s TYPE "$p" 2>/dev/null || true)
    n=${p##*[!0-9]}; [ -z "$n" ] && n=0
    case "$t" in
      LVM2_member)
        local vg pe_start ext
        vg=$(lvm_ro "$p" pvs --noheadings -o vg_name "$p" | tr -d ' ')
        [ -n "$vg" ] || { info "$p: cannot read VG name"; rc=2; continue; }
        if echo "$local_vgs" | grep -qx "$vg"; then
          info "${p##*/}: VG $vg (clashes with local VG $vg) -> using dm linear, no LVM activation"
        else
          info "${p##*/}: VG $vg -> using dm linear, no LVM activation"
        fi
        pe_start=$(lvm_ro "$p" pvs --noheadings --units s --nosuffix -o pe_start "$p" | tr -d ' ')
        ext=$(lvm_ro "$p" vgs --noheadings --units s --nosuffix -o vg_extent_size "$vg" | tr -d ' ')
        [[ "$pe_start" =~ ^[0-9]+$ && "$ext" =~ ^[0-9]+$ ]] || { info "$p: cannot read pe_start/extent size"; rc=2; continue; }
        while IFS='|' read -r lv segtype ranges; do
          lv=$(echo "$lv" | tr -d ' '); segtype=$(echo "$segtype" | tr -d ' '); ranges=$(echo "$ranges" | tr -d ' ')
          [ -n "$lv" ] || continue
          local nseg
          nseg=$(lvm_ro "$p" lvs --noheadings --segments -o lv_name "$vg/$lv" | wc -l)
          if [ "$nseg" -ne 1 ] || [ "$segtype" != "linear" ]; then
            info "LV $lv: $nseg segment(s), type $segtype -> not supported, skipped"; rc=2; continue
          fi
          # ranges like /dev/sdb3:0-9727
          local r a b off len name
          r=${ranges##*:}; a=${r%-*}; b=${r#*-}
          [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || { info "LV $lv: cannot parse range $ranges"; rc=2; continue; }
          off=$(( pe_start + a * ext )); len=$(( (b - a + 1) * ext ))
          name="l204ev-$lv"
          dmsetup create "$name" --readonly --table "0 $len linear $p $off" || { info "dmsetup failed for $lv"; rc=1; continue; }
          info "LV $lv: 1 segment, start $off s, length $len s -> /dev/mapper/$name (read-only)"
          mount_fs "/dev/mapper/$name" "$base/${lv/ubuntu-lv/root}" || rc=$(( rc > 0 ? rc : 2 ))
        done < <(lvm_ro "$p" lvs --noheadings --segments --separator '|' -o lv_name,segtype,seg_pe_ranges "$vg")
        ;;
      crypto_LUKS)
        info "${p##*/}: LUKS. Needs the key from the owner; opening with cryptsetup --readonly is a separate, documented step. Skipped"; rc=2 ;;
      *)
        mount_fs "$p" "$base/p$n" || rc=$(( rc > 0 ? rc : 2 )) ;;
    esac
  done
  info "done. Unmount with: $0 umount $base"
  exit "$rc"
}

do_umount() {
  local base="$1"
  [ -d "$base" ] || die "no such directory: $base"
  findmnt -rn -o TARGET | grep "^$base" | sort -r | while read -r m; do umount "$m" && info "unmounted $m"; done
  dmsetup ls 2>/dev/null | awk '$1 ~ /^l204ev-/ {print $1}' | while read -r d; do dmsetup remove "$d" && info "removed /dev/mapper/$d"; done
  exit 0
}

case "$MODE" in
  mount)  [ $# -eq 3 ] || die "usage: $0 mount <device> <mount base>"; do_mount "$2" "$3" ;;
  umount) [ $# -eq 2 ] || die "usage: $0 umount <mount base>"; do_umount "$2" ;;
  *) sed -n '2,36p' "$0"; exit 1 ;;
esac

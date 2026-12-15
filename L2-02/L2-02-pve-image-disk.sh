#!/bin/bash
# L2-02 : Windows forensics
# Forensic image of one VM disk, read from an existing Proxmox snapshot on LVM-thin storage.
# The running VM is not touched: the image comes from the snapshot LV, not from the live disk.
#
# Where : Proxmox host, root. (L1-03 lab: storage local-lvm = LVM-thin pool in volume group "pve".)
# Usage :
#   L2-02-pve-image-disk.sh <vmid> <snapshot> <disk key> <output dir> <case id>
#   e.g.  L2-02-pve-image-disk.sh 121 post_L202_20270118 scsi0 /mnt/evidence/INC-2027-002 INC-2027-002
#
# What it does:
#   1. reads the volume of <disk key> as it was in <snapshot> (qm config --snapshot)
#   2. finds the thin snapshot LV  snap_<volume>_<snapshot>  in the same volume group
#   3. activates it (-K: thin snapshots are created with "activation skip") and sets the block device read-only
#      in the kernel (blockdev --setro, not persistent, nothing written to LVM metadata)
#   4. one pass: dd -> tee image -> sha256sum  (hash of exactly what was read)
#   5. second pass: sha256sum of the image file and of the source device again. All three must match.
#   6. writes <image>.txt: acquisition note with times (UTC), commands, sizes, hashes, lvs output
#   7. deactivates the snapshot LV
#
# Requirements: enough free space in <output dir> for the full logical size of the disk (raw image, not sparse).
#   The output dir must be on a different physical disk than the thin pool (L1-03 section 2.9: snapshot != backup).
# Evidence handling: the image is CONFIDENTIAL client data (user files, hashes of passwords in hives, browser data).
#   Keep <output dir> on an encrypted volume. The note file is what you register as evidence (L2-01 E-item),
#   because the image itself stays on the host.
# Not executed in the writing environment. Read it before the first run. Exit code 0 only if all hashes match.

set -u
set -o pipefail

die() { echo "ERROR: $*" >&2; exit 1; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

[ "$(id -u)" -eq 0 ] || die "run as root on the Proxmox host"
command -v qm >/dev/null || die "qm not found: this is not a Proxmox host"
[ $# -eq 5 ] || { sed -n '2,30p' "$0"; exit 1; }

VMID="$1"; SNAP="$2"; DISKKEY="$3"; OUTDIR="$4"; CASE="$5"
[[ "$VMID" =~ ^[0-9]+$ ]] || die "vmid must be numeric"
[[ "$SNAP" =~ ^[A-Za-z][A-Za-z0-9_-]{1,39}$ ]] || die "invalid snapshot name"
[[ "$DISKKEY" =~ ^(scsi|sata|ide|virtio)[0-9]+$ ]] || die "disk key like scsi0"
[[ "$CASE" =~ ^[A-Z]{2,6}-[0-9]{4}-[0-9]{3,5}$ ]] || die "case id like INC-2027-002"

qm listsnapshot "$VMID" | grep -qw -- "$SNAP" || die "VM $VMID has no snapshot $SNAP"

# 1. volume of the disk at snapshot time, e.g. "local-lvm:vm-121-disk-2,iothread=1,size=64G"
LINE=$(qm config "$VMID" --snapshot "$SNAP" | awk -v k="$DISKKEY:" '$1==k {print $2}')
[ -n "$LINE" ] || die "no $DISKKEY in snapshot $SNAP of VM $VMID"
VOLID="${LINE%%,*}"                 # local-lvm:vm-121-disk-2
STORAGE="${VOLID%%:*}"              # local-lvm
VOLNAME="${VOLID#*:}"               # vm-121-disk-2

# 2. volume group of the thin pool
VG=$(awk -v s="$STORAGE" '
  $1 ~ /^lvmthin:$/ {inblk = ($2 == s)}
  inblk && $1 == "vgname" {print $2; exit}' /etc/pve/storage.cfg)
[ -n "$VG" ] || die "storage $STORAGE is not lvmthin in /etc/pve/storage.cfg (this script handles LVM-thin only)"
SNAPLV="snap_${VOLNAME}_${SNAP}"
lvs --noheadings "$VG/$SNAPLV" >/dev/null 2>&1 || die "LV $VG/$SNAPLV not found (check: lvs $VG | grep $VOLNAME)"

mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
HOST=$(qm config "$VMID" | awk -F': ' '/^name:/{print $2}')
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
IMG="$OUTDIR/${HOST:-vm$VMID}-${DISKKEY}-${SNAP}-${STAMP}.raw"
NOTE="$IMG.txt"
DEV="/dev/$VG/$SNAPLV"

# 3. activate, read-only in the kernel
START=$(utc)
lvchange -ay -K "$VG/$SNAPLV" || die "lvchange -ay -K failed"
trap 'blockdev --setrw "$DEV" 2>/dev/null; lvchange -an "$VG/$SNAPLV" 2>/dev/null' EXIT
blockdev --setro "$DEV" || die "blockdev --setro failed"
SIZE=$(blockdev --getsize64 "$DEV")
FREE=$(df --output=avail -B1 "$OUTDIR" | tail -n 1)
[ "$FREE" -gt "$SIZE" ] || die "not enough space in $OUTDIR: need $SIZE bytes, have $FREE"

echo "imaging $DEV ($SIZE bytes) -> $IMG"
# 4. one read, hash of the stream
STREAM_HASH=$(dd if="$DEV" bs=4M status=progress iflag=direct | tee "$IMG" | sha256sum | awk '{print $1}') \
  || die "dd/tee/sha256sum pipeline failed"
END_READ=$(utc)

# 5. verify the file and re-read the source
echo "verifying image file ..."
FILE_HASH=$(sha256sum "$IMG" | awk '{print $1}')
echo "re-reading source ..."
SRC_HASH=$(sha256sum "$DEV" | awk '{print $1}')
IMGSIZE=$(stat -c %s "$IMG")
END=$(utc)

STATUS="OK"
[ "$STREAM_HASH" = "$FILE_HASH" ] && [ "$FILE_HASH" = "$SRC_HASH" ] && [ "$IMGSIZE" -eq "$SIZE" ] || STATUS="MISMATCH"

# 6. acquisition note
{
  echo "CASE            : $CASE"
  echo "ITEM            : raw image of $DISKKEY of VM $VMID ($HOST), read from snapshot $SNAP"
  echo "SOURCE DEVICE   : $DEV  (thin snapshot LV, volume $VOLID)"
  echo "IMAGE FILE      : $IMG"
  echo "SIZE (bytes)    : source $SIZE, image $IMGSIZE"
  echo "SHA256 stream   : $STREAM_HASH"
  echo "SHA256 file     : $FILE_HASH"
  echo "SHA256 re-read  : $SRC_HASH"
  echo "RESULT          : $STATUS"
  echo "STARTED UTC     : $START"
  echo "READ DONE UTC   : $END_READ"
  echo "VERIFIED UTC    : $END"
  echo "COMMANDS        : lvchange -ay -K $VG/$SNAPLV ; blockdev --setro $DEV ;"
  echo "                  dd if=$DEV bs=4M iflag=direct | tee <image> | sha256sum ; sha256sum <image> ; sha256sum $DEV"
  echo "OPERATOR        : $(logname 2>/dev/null || echo root) on $(hostname)"
  echo "--- qm config --snapshot $SNAP ---"
  qm config "$VMID" --snapshot "$SNAP"
  echo "--- lvs ---"
  lvs -o lv_name,lv_size,pool_lv,origin,lv_attr "$VG" | grep -E "LV|$VOLNAME"
} > "$NOTE"
chmod 0440 "$IMG" "$NOTE"

cat "$NOTE" | sed -n '1,12p'
[ "$STATUS" = "OK" ] || die "hash or size mismatch: do NOT use this image, read $NOTE"
echo "done. Register $NOTE as evidence (L2-01-New-EvidenceItem.ps1) and keep the image read-only."
exit 0

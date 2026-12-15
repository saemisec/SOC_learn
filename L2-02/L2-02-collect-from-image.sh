#!/bin/bash
# L2-02 : Windows forensics
# Offline triage collection from a Windows disk image attached read-only to the analysis machine.
# Same idea as a KAPE target, without KAPE: copy only the artifacts this chapter parses, keep their paths,
# hash every file, write a log, pack one tar, hash the tar.
#
# Where : SRV-LNX01 (10.10.10.30), Ubuntu 24.04, root.
# Needs : ntfs-3g (apt install ntfs-3g, during the L1-03 build window), coreutils, tar.
#         The image is attached as a block device, read-only at the hypervisor (chapter section 3.5).
# Usage :
#   L2-02-collect-from-image.sh <block device> <case id> <host name> <case root>
#   e.g.  L2-02-collect-from-image.sh /dev/sdb INC-2027-002 WS01 /cases/INC-2027-002
#
# Output:
#   <case root>/collect/<host>-triage-<UTC stamp>/C/...        artifacts with their original relative paths
#   <case root>/collect/<host>-triage-<UTC stamp>/manifest.sha256
#   <case root>/collect/<host>-triage-<UTC stamp>/collection.log
#   <case root>/evidence/<host>-triage-from-image-<UTC stamp>.tar   + .sha256
#
# What is collected (chapter section 2 explains each one):
#   NTFS      : $MFT, $LogFile, $Extend/$UsnJrnl:$J, $Boot
#   Registry  : SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT (+ .LOG1/.LOG2), Amcache.hve (+ logs)
#   Users     : NTUSER.DAT, UsrClass.dat (+ logs), Recent (LNK, AutomaticDestinations, CustomDestinations)
#   Execution : Prefetch, PCA (Windows 11 22H2+), SRUM (SRUDB.dat + ESE logs)
#   Logs      : all *.evtx
#   Other     : Recycle Bin $I files, Edge/Chrome History databases, PowerShell PSReadLine history
#
# Sensitive data: SAM and SECURITY hold password hashes and LSA secrets. NTUSER.DAT, browser history and
# PSReadLine history are personal data. The tar is CONFIDENTIAL-PERSONAL-DATA (L2-01 sensitivity label).
# Collect SAM/SECURITY only if the case needs them; remove them from PATTERNS below otherwise.
#
# Not executed in the writing environment. Read it before the first run. Exit code 0 on success.

set -u
set -o pipefail
die() { echo "ERROR: $*" >&2; exit 1; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ $# -eq 4 ] || { sed -n '2,32p' "$0"; exit 1; }
DEV="$1"; CASE="$2"; HOSTN="$3"; ROOT="$4"
[ -b "$DEV" ] || die "$DEV is not a block device"
[[ "$CASE" =~ ^[A-Z]{2,6}-[0-9]{4}-[0-9]{3,5}$ ]] || die "case id like INC-2027-002"
command -v ntfs-3g >/dev/null || die "ntfs-3g not installed"

# Largest NTFS partition on the device = the Windows volume (EFI, MSR and recovery are smaller or not NTFS).
PART=$(lsblk -bnrpo NAME,FSTYPE,SIZE "$DEV" | awk '$2=="ntfs" {print $3, $1}' | sort -n | tail -n 1 | awk '{print $2}')
[ -n "$PART" ] || die "no NTFS partition found on $DEV (BitLocker? check: lsblk -f $DEV)"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$ROOT/collect/$HOSTN-triage-$STAMP"
MNT="/mnt/l202-$HOSTN-$STAMP"
TAR="$ROOT/evidence/$HOSTN-triage-from-image-$STAMP.tar"
LOG="$OUT/collection.log"
mkdir -p "$OUT/C" "$ROOT/evidence" "$MNT" || die "cannot create output folders"
log() { echo "$(utc)  $*" | tee -a "$LOG"; }

log "case $CASE host $HOSTN device $DEV partition $PART operator $(logname 2>/dev/null || echo root)"
# Kernel-level read-only on the device and the partition, in addition to ro=1 at the hypervisor.
blockdev --setro "$DEV" "$PART" || die "blockdev --setro failed"
log "blockdev ro: $(blockdev --getro "$DEV") $(blockdev --getro "$PART")"

# show_sys_files exposes $MFT, $LogFile, $Extend. streams_interface=windows allows "file:stream" paths.
# A volume from a live snapshot is "unclean". ntfs-3g mounts it read-only without replaying $LogFile.
mount -t ntfs-3g -o ro,show_sys_files,streams_interface=windows,noexec,nodev,nosuid "$PART" "$MNT" \
  || die "mount failed (unclean volume needing replay, hibernation, BitLocker?)"
trap 'umount "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null' EXIT
log "mounted $PART on $MNT (ro)"

copy_one() {   # $1 = path relative to the volume root
  local rel="$1" src="$MNT/$1"
  [ -e "$src" ] || return 0
  mkdir -p "$OUT/C/$(dirname "$rel")"
  if cp --sparse=always --preserve=timestamps "$src" "$OUT/C/$rel" 2>>"$LOG"; then
    echo "$rel" >> "$OUT/.copied"
  else
    log "FAILED $rel"
  fi
}

# --- NTFS metadata files (names are exact; ntfs-3g is case-sensitive for these) ---
for f in '$MFT' '$LogFile' '$Boot'; do copy_one "$f"; done
if [ -e "$MNT/\$Extend/\$UsnJrnl:\$J" ]; then
  mkdir -p "$OUT/C/\$Extend"
  # $J is sparse: logical size can be GBs, real data a few tens of MB. --sparse=always keeps the copy small.
  cp --sparse=always "$MNT/\$Extend/\$UsnJrnl:\$J" "$OUT/C/\$Extend/\$J" 2>>"$LOG" \
    && echo '$Extend/$J' >> "$OUT/.copied" || log "FAILED \$J"
else
  log "WARNING \$UsnJrnl:\$J not visible. Fallback: The Sleuth Kit (ifind -n '/\$Extend/\$UsnJrnl', istat, icat <inode>-128-<id>)"
fi

# --- everything else, matched case-insensitively ---
PATTERNS=(
  'Windows/System32/config/SYSTEM*'   'Windows/System32/config/SOFTWARE*'
  'Windows/System32/config/SAM*'      'Windows/System32/config/SECURITY*'
  'Windows/System32/config/DEFAULT*'
  'Windows/AppCompat/Programs/Amcache.hve*'
  'Windows/Prefetch/*.pf'
  'Windows/appcompat/pca/*'
  'Windows/System32/sru/*'
  'Windows/System32/winevt/Logs/*.evtx'
  'Users/*/NTUSER.DAT*'
  'Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat*'
  'Users/*/AppData/Roaming/Microsoft/Windows/Recent/*'
  'Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*'
  'Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*'
  'Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*'
  'Users/*/AppData/Local/Microsoft/Edge/User Data/*/History'
  'Users/*/AppData/Local/Google/Chrome/User Data/*/History'
  '$Recycle.Bin/*/$I*'
)
cd "$MNT" || die "cd $MNT"
for p in "${PATTERNS[@]}"; do
  # find -ipath: case-insensitive. Directories that the pattern only partly names are skipped.
  find . -ipath "./$p" -type f 2>/dev/null | sed 's|^\./||' | while IFS= read -r rel; do copy_one "$rel"; done
done
cd / || true

COUNT=$(sort -u "$OUT/.copied" 2>/dev/null | wc -l)
log "copied $COUNT files"

# Required artifacts for this chapter: warn loudly if one is missing.
for need in '$MFT' 'Windows/System32/config/SYSTEM' 'Windows/AppCompat/Programs/Amcache.hve'; do
  grep -qixF -- "$need" "$OUT/.copied" || log "MISSING required artifact: $need"
done
ls "$OUT/C/Windows/Prefetch" >/dev/null 2>&1 || log "MISSING Prefetch folder (server OS? Prefetch disabled? deleted?)"

# Manifest, then tar, then hash of the tar.
( cd "$OUT/C" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "$OUT/manifest.sha256"
rm -f "$OUT/.copied"
log "manifest: $(wc -l < "$OUT/manifest.sha256") entries"
tar -C "$OUT" --sparse -cf "$TAR" C manifest.sha256 collection.log || die "tar failed"
sha256sum "$TAR" | tee "$TAR.sha256"
chmod 0440 "$TAR" "$TAR.sha256"
log "tar $TAR $(stat -c %s "$TAR") bytes"
echo "done. Next: copy $TAR to the analysis workstation and register it (L2-01-New-EvidenceItem.ps1)."
exit 0

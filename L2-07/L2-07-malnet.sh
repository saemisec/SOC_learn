#!/bin/bash
# L2-07 : Malware triage
# MAL-NET helper on the Proxmox VE host. The host is the ONLY bridge between the malware-analysis
# network (vmbr3, 172.16.98.0/24, REMnux VM 170 and FLARE-VM VM 171) and anything else.
# Nothing crosses by network. Samples go IN as a read-only ISO. Results come OUT on a fresh disk that the
# host mounts read-only and noexec, and only text/log file types are copied.
#
# Where : Proxmox host, root. Written for Proxmox VE 9.3. NOT executed in the authoring environment;
#         read it before the first run and test every subcommand once with dummy files.
#
# Usage :
#   L2-07-malnet.sh check                          isolation checks (run before EVERY case)
#   L2-07-malnet.sh snapshot <name> ["desc"]       snapshot VM 170 and 171 (stopped VMs = consistent)
#   L2-07-malnet.sh rollback <name>                roll back VM 170 and 171, asks for YES
#   L2-07-malnet.sh mkiso <dir> <label>            build malnet-<label>.iso from encrypted archives in <dir>
#   L2-07-malnet.sh attach-iso <170|171> <label>   attach malnet-<label>.iso as read-only CD-ROM (ide2)
#   L2-07-malnet.sh detach-iso <170|171>
#   L2-07-malnet.sh inbox-new <lan-vmid>           fresh ext4 disk on a LAN VM (e.g. 130 SRV-LNX01) to hand over a sample
#   L2-07-malnet.sh inbox-collect <lan-vmid> <label>   take the archives off that disk (read-only), destroy the disk,
#                                                  and build malnet-<label>.iso for MAL-NET
#   L2-07-malnet.sh outbox-new                     fresh ext4 "outbox" disk on REMnux (170)
#   L2-07-malnet.sh outbox-export <case-id>        REMnux must be stopped. Copies allowed file types to
#                                                  /root/malnet/export/<case-id>/, writes a SHA256 manifest, destroys the disk
#   L2-07-malnet.sh lan-disk <lan-vmid> <dir>      fresh disk with the contents of <dir> for a LAN VM (export to the case vault)
#
# Prerequisites (once):
#   apt install -y genisoimage p7zip-full        (xorriso works too; see mkiso)
#   pvesm set local --content iso,vztmpl,backup,images     raw disks for inbox/outbox live on storage "local"
#   mkdir -p /root/malnet/{inbox,staging,export}
#
# Safety:
#   - Archives only. mkiso refuses anything that is not .7z or .zip, and refuses unencrypted 7z archives.
#   - Never extract a sample on this host. Never "just look" inside an archive here.
#   - outbox-export mounts with ro,noexec,nosuid,nodev and copies only ALLOWED_EXT. Binary samples never
#     leave MAL-NET this way. A crafted file system image is a residual risk (kernel ext4 driver); accepted
#     for the lab, see the runbook.
#   - Data sensitivity: inbox/staging/export hold case data. Treat /root/malnet as confidential.

set -u

MALNET_BRIDGE="vmbr3"
REMNUX=170
FLARE=171
MALNET_VMS="$REMNUX $FLARE"
ISO_DIR="/var/lib/vz/template/iso"
DISK_STORE="local"
BASE="/root/malnet"
ALLOWED_EXT="txt csv json md yar yara log pcap pcapng evtx xml html"
INBOX_DISKNO=7      # vm-<lan-vmid>-disk-7.raw on the LAN VM
LAN_DISKNO=8        # vm-<lan-vmid>-disk-8.raw export disk for the LAN VM
OUTBOX_DISKNO=9     # vm-170-disk-9.raw

die()  { echo "ERROR: $*" >&2; exit 1; }
ok()   { echo "  OK    $*"; }
bad()  { echo "  FAIL  $*"; FAILS=$((FAILS+1)); }
warn() { echo "  WARN  $*"; }

[ "$(id -u)" -eq 0 ] || die "run as root on the Proxmox host"
command -v qm >/dev/null || die "qm not found: this is not a Proxmox host"

status()     { qm status "$1" 2>/dev/null | awk '{print $2}'; }
valid_name() { [[ "$1" =~ ^[A-Za-z][A-Za-z0-9_-]{1,39}$ ]] || die "invalid name: $1"; }
is_malnet()  { [ "$1" = "$REMNUX" ] || [ "$1" = "$FLARE" ] || die "VM $1 is not a MAL-NET VM ($MALNET_VMS)"; }
not_malnet() { [ "$1" = "$REMNUX" ] || [ "$1" = "$FLARE" ] && die "VM $1 is a MAL-NET VM; refusing"; return 0; }
volid()      { echo "$DISK_STORE:$1/vm-$1-disk-$2.raw"; }

# Find the config key (scsiN or unusedN) that references a volume
key_of() {  # $1 vmid  $2 volid
  qm config "$1" | awk -F': ' -v v="$2" 'index($2, v)==1 {print $1}' | head -n1
}

new_disk() {  # $1 vmid  $2 diskno  $3 size  $4 label  -> echoes path
  local vid path
  vid=$(volid "$1" "$2")
  pvesm path "$vid" >/dev/null 2>&1 && [ -e "$(pvesm path "$vid")" ] && die "$vid already exists; finish or destroy the previous one first"
  pvesm alloc "$DISK_STORE" "$1" "vm-$1-disk-$2.raw" "$3" --format raw >/dev/null || die "pvesm alloc failed (is 'images' enabled on storage $DISK_STORE?)"
  path=$(pvesm path "$vid")
  mkfs.ext4 -q -F -L "$4" "$path" || die "mkfs.ext4 failed on $path"
  echo "$path"
}

destroy_disk() {  # $1 vmid  $2 diskno
  local vid key
  vid=$(volid "$1" "$2")
  key=$(key_of "$1" "$vid")
  if [ -n "$key" ]; then
    # first unlink from scsiN -> unusedN, then force-remove the unused entry (physical delete)
    if [[ "$key" == scsi* ]]; then qm disk unlink "$1" --idlist "$key" >/dev/null; key=$(key_of "$1" "$vid"); fi
    [ -n "$key" ] && qm disk unlink "$1" --idlist "$key" --force 1 >/dev/null
  fi
  pvesm path "$vid" >/dev/null 2>&1 && [ -e "$(pvesm path "$vid")" ] && pvesm free "$vid" >/dev/null 2>&1
  [ -e "$(pvesm path "$vid" 2>/dev/null)" ] && warn "$vid still exists; remove it by hand" || echo "destroyed $vid"
}

ro_mount() {  # $1 image path  $2 mountpoint -> echoes loop device
  local loop
  mkdir -p "$2"
  loop=$(losetup -r -f --show "$1") || die "losetup failed"
  mount -o ro,noexec,nosuid,nodev "$loop" "$2" || { losetup -d "$loop"; die "mount failed"; }
  echo "$loop"
}

ro_umount() { umount "$2" 2>/dev/null; losetup -d "$1" 2>/dev/null; }

cmd="${1:-}"
case "$cmd" in

  check)
    FAILS=0
    echo "== MAL-NET isolation check $(date -u +%FT%TZ) =="
    # 1. bridge exists and has no IP on the host
    ip link show "$MALNET_BRIDGE" >/dev/null 2>&1 || die "$MALNET_BRIDGE does not exist (L1-04 created it)"
    if ip -o addr show dev "$MALNET_BRIDGE" | grep -q 'inet'; then bad "$MALNET_BRIDGE has an IP on the host"; else ok "$MALNET_BRIDGE has no IP on the host"; fi
    # 2. no physical port in the bridge definition, and only tap/fw ports of MAL-NET VMs attached
    if awk -v b="$MALNET_BRIDGE" '$1=="iface"&&$2==b{f=1;next} $1=="iface"{f=0} f&&$1=="bridge-ports"{print $2}' /etc/network/interfaces | grep -qv '^none$'; then
      bad "$MALNET_BRIDGE has a physical bridge-port in /etc/network/interfaces"
    else ok "$MALNET_BRIDGE: bridge-ports none"; fi
    for p in $(ls /sys/class/net/"$MALNET_BRIDGE"/brif 2>/dev/null); do
      case "$p" in
        tap${REMNUX}i*|tap${FLARE}i*|fwpr${REMNUX}p*|fwpr${FLARE}p*) ok "port $p belongs to MAL-NET" ;;
        *) bad "unexpected port on $MALNET_BRIDGE: $p" ;;
      esac
    done
    # 3. MAL-NET VMs have NICs only on vmbr3; no other VM has a NIC on vmbr3
    for id in $(qm list | awk 'NR>1{print $1}'); do
      nics=$(qm config "$id" | grep -E '^net[0-9]+:' || true)
      if [ "$id" = "$REMNUX" ] || [ "$id" = "$FLARE" ]; then
        if echo "$nics" | grep -v "bridge=$MALNET_BRIDGE" | grep -q 'bridge='; then bad "VM $id has a NIC outside $MALNET_BRIDGE: $(echo "$nics" | tr '\n' ' ')"
        else ok "VM $id NICs only on $MALNET_BRIDGE"; fi
        qm config "$id" | grep -qE '^agent:.*(1|enabled=1)' && warn "VM $id has the QEMU guest agent enabled (host<->guest channel); disable unless needed"
        qm config "$id" | grep -qE '^vga:.*clipboard=vnc' && bad "VM $id has VNC clipboard sharing enabled"
        qm config "$id" | grep -qE '^(usb|hostpci)[0-9]+:' && bad "VM $id has USB or PCI passthrough"
      else
        echo "$nics" | grep -q "bridge=$MALNET_BRIDGE" && bad "VM $id (not MAL-NET) has a NIC on $MALNET_BRIDGE"
      fi
    done
    # 4. no ISO from the previous case still attached
    for id in $MALNET_VMS; do
      qm config "$id" | grep -E '^ide2:' | grep -q 'malnet-' && warn "VM $id still has a case ISO attached: $(qm config "$id" | grep '^ide2:')"
    done
    echo "== $FAILS failure(s) =="
    [ "$FAILS" -eq 0 ] || exit 1
    ;;

  snapshot)
    name="${2:-}"; desc="${3:-L2-07 MAL-NET snapshot}"; valid_name "$name"
    for id in $MALNET_VMS; do
      [ "$(status "$id")" = "running" ] && warn "VM $id is running; a clean baseline should be taken powered off"
    done
    for id in $MALNET_VMS; do
      echo "snapshot $id -> $name"; qm snapshot "$id" "$name" --description "$desc" || die "snapshot of $id failed"
    done
    ;;

  rollback)
    name="${2:-}"; valid_name "$name"
    for id in $MALNET_VMS; do qm listsnapshot "$id" | grep -qw -- "$name" || die "VM $id has no snapshot $name"; done
    read -r -p "Roll back REMnux ($REMNUX) and FLARE-VM ($FLARE) to $name? Type YES: " a
    [ "$a" = "YES" ] || die "aborted"
    for id in $MALNET_VMS; do
      [ "$(status "$id")" = "running" ] && qm stop "$id"
      echo "rollback $id"; qm rollback "$id" "$name" || die "rollback of $id failed"
    done
    echo "done. Run: $0 check"
    ;;

  mkiso)
    dir="${2:-}"; label="${3:-}"; valid_name "$label"
    [ -d "$dir" ] || die "no such directory: $dir"
    for f in "$dir"/*; do
      [ -f "$f" ] || continue
      case "${f,,}" in
        *.7z)  if command -v 7z >/dev/null; then
                 7z l -slt -p"__wrong__" "$f" 2>/dev/null | grep -q '^Encrypted = +' || \
                 7z t -p"__wrong__" "$f" 2>&1 | grep -qi 'wrong password' || die "7z archive is NOT encrypted: $f"
               fi ;;
        *.zip) ;;  # zip encryption is not checked here; use 7z with -p when you build it
        *)     die "refusing non-archive file: $f (wrap it: 7z a -pinfected -mhe=on name.7z file)" ;;
      esac
    done
    out="$ISO_DIR/malnet-$label.iso"
    if command -v genisoimage >/dev/null; then
      genisoimage -quiet -J -R -V "$label" -o "$out" "$dir" || die "genisoimage failed"
    elif command -v xorriso >/dev/null; then
      xorriso -as mkisofs -quiet -J -R -V "$label" -o "$out" "$dir" || die "xorriso failed"
    else die "install genisoimage or xorriso"; fi
    sha256sum "$out"
    echo "attach with: $0 attach-iso $REMNUX $label"
    ;;

  attach-iso)
    id="${2:-}"; label="${3:-}"; is_malnet "$id"; valid_name "$label"
    [ -f "$ISO_DIR/malnet-$label.iso" ] || die "no $ISO_DIR/malnet-$label.iso"
    qm set "$id" --ide2 "local:iso/malnet-$label.iso,media=cdrom" && echo "attached malnet-$label.iso to VM $id (read-only CD-ROM)"
    ;;

  detach-iso)
    id="${2:-}"; is_malnet "$id"
    qm set "$id" --ide2 none,media=cdrom && echo "CD-ROM of VM $id emptied"
    ;;

  inbox-new)
    lan="${2:-}"; [[ "$lan" =~ ^[0-9]+$ ]] || die "usage: inbox-new <lan-vmid>"; not_malnet "$lan"
    path=$(new_disk "$lan" "$INBOX_DISKNO" 1G INBOX)
    qm set "$lan" --scsi7 "$(volid "$lan" "$INBOX_DISKNO")" >/dev/null || die "attach failed"
    echo "attached $path to VM $lan as scsi7 (label INBOX)."
    echo "On the VM: mount it, copy ONLY encrypted archives (7z a -pinfected -mhe=on ...), sync, umount. Then: $0 inbox-collect $lan <label>"
    ;;

  inbox-collect)
    lan="${2:-}"; label="${3:-}"; [[ "$lan" =~ ^[0-9]+$ ]] || die "usage: inbox-collect <lan-vmid> <label>"; not_malnet "$lan"; valid_name "$label"
    vid=$(volid "$lan" "$INBOX_DISKNO"); key=$(key_of "$lan" "$vid")
    [ -n "$key" ] || die "$vid is not attached to VM $lan"
    qm disk unlink "$lan" --idlist "$key" >/dev/null || die "detach failed (unmount it inside the VM first)"
    stage="$BASE/staging/$label"; rm -rf "$stage"; mkdir -p "$stage"
    mnt="/mnt/malnet-inbox"; loop=$(ro_mount "$(pvesm path "$vid")" "$mnt")
    find "$mnt" -maxdepth 2 -type f \( -iname '*.7z' -o -iname '*.zip' \) -exec cp --no-preserve=mode,ownership {} "$stage"/ \;
    other=$(find "$mnt" -type f ! -iname '*.7z' ! -iname '*.zip' ! -path '*/lost+found/*' | wc -l)
    ro_umount "$loop" "$mnt"
    [ "$other" -gt 0 ] && warn "$other non-archive file(s) on the inbox disk were ignored"
    destroy_disk "$lan" "$INBOX_DISKNO"
    ( cd "$stage" && sha256sum ./* )
    "$0" mkiso "$stage" "$label"
    ;;

  outbox-new)
    path=$(new_disk "$REMNUX" "$OUTBOX_DISKNO" 2G OUTBOX)
    qm set "$REMNUX" --scsi9 "$(volid "$REMNUX" "$OUTBOX_DISKNO")" >/dev/null || die "attach failed"
    echo "attached $path to REMnux as scsi9 (label OUTBOX). Inside REMnux: sudo mount LABEL=OUTBOX /mnt/outbox"
    ;;

  outbox-export)
    case_id="${2:-}"; valid_name "$case_id"
    [ "$(status "$REMNUX")" = "stopped" ] || die "stop REMnux first (qm shutdown $REMNUX)"
    vid=$(volid "$REMNUX" "$OUTBOX_DISKNO"); [ -e "$(pvesm path "$vid" 2>/dev/null)" ] || die "no outbox disk"
    dest="$BASE/export/$case_id"; mkdir -p "$dest"
    mnt="/mnt/malnet-outbox"; loop=$(ro_mount "$(pvesm path "$vid")" "$mnt")
    n=0; skipped=0
    while IFS= read -r -d '' f; do
      ext="${f##*.}"; ext="${ext,,}"
      if [[ " $ALLOWED_EXT " == *" $ext "* ]]; then
        rel="${f#$mnt/}"; mkdir -p "$dest/$(dirname "$rel")"
        cp --no-preserve=mode,ownership "$f" "$dest/$rel"; chmod 0640 "$dest/$rel"; n=$((n+1))
      else
        echo "  skip (type not allowed): ${f#$mnt/}"; skipped=$((skipped+1))
      fi
    done < <(find "$mnt" -type f ! -path '*/lost+found/*' -print0)
    ro_umount "$loop" "$mnt"
    ( cd "$dest" && find . -type f ! -name MANIFEST.sha256 -print0 | xargs -0 -r sha256sum > MANIFEST.sha256 )
    echo "exported $n file(s), skipped $skipped, to $dest (manifest: $dest/MANIFEST.sha256)"
    destroy_disk "$REMNUX" "$OUTBOX_DISKNO"
    ;;

  lan-disk)
    lan="${2:-}"; src="${3:-}"; [[ "$lan" =~ ^[0-9]+$ ]] || die "usage: lan-disk <lan-vmid> <dir>"; not_malnet "$lan"
    [ -d "$src" ] || die "no such directory: $src"
    case "$src" in "$BASE/export/"*) ;; *) die "lan-disk only takes directories under $BASE/export/" ;; esac
    path=$(new_disk "$lan" "$LAN_DISKNO" 1G CASEOUT)
    mnt="/mnt/malnet-lan"; mkdir -p "$mnt"
    loop=$(losetup -f --show "$path") && mount -o nosuid,nodev "$loop" "$mnt" || die "mount failed"
    cp -r --no-preserve=ownership "$src"/. "$mnt"/ && sync
    umount "$mnt"; losetup -d "$loop"
    qm set "$lan" --scsi8 "$(volid "$lan" "$LAN_DISKNO")" >/dev/null || die "attach failed"
    echo "attached CASEOUT disk to VM $lan as scsi8. On the VM: mount LABEL=CASEOUT, verify MANIFEST.sha256, copy to the case vault,"
    echo "umount, then remove it: qm disk unlink $lan --idlist scsi8 --force 1"
    ;;

  *)
    sed -n '2,36p' "$0"; exit 1
    ;;
esac

#!/bin/bash
# L2-03 : Memory forensics
# Acquire a VM's physical memory to an analysable ELF file, from OUTSIDE the guest, on the Proxmox VE host.
#
# Why from outside: no process, driver or file is created on the (suspect) guest, and the dump is atomic
# because the VM is paused while QEMU writes it (less page smearing). This is the lab's preferred method
# (chapter L2-03 section 3.5, and the gap left open in L2-01 section 3.6: turn volatile state into a
# hashed file).
#
# What it does:
#   1. Optionally takes a --vmstate snapshot first (RAM+disk) as an insurance copy (NOT the evidence file).
#   2. Enters the QEMU monitor of the VM via `qm monitor`, issues `stop` (pause vCPUs),
#      `dump-guest-memory <file>` (default = ELF, physical memory), then `cont` (resume).
#   3. SHA256-hashes the ELF and writes a .elf.txt reference note for the evidence log.
#
# Where : Proxmox VE host, root.
# Usage :
#   L2-03-acquire-memory.sh <vmid> <outdir> <case-id> [--snapshot <name>]
# Example :
#   L2-03-acquire-memory.sh 121 /mnt/evidence/INC-2027-003 INC-2027-003 --snapshot post_L203_20270125
#
# Default dump format is ELF with no -p: physical memory, paging done later by Volatility (correct for
# Windows analysis). See chapter section 3.5. If Volatility cannot read the ELF, see section 10.4 for the
# QemuSuspendLayer / -w crashdump alternatives.
#
# NOT TESTED in the writing environment. First run in your lab is the real test. Read it before running.
# The `qm monitor` interaction here is scripted via a heredoc piped to the monitor; verify the prompt
# behaviour of qm monitor on your Proxmox version (chapter section 10.4).

set -u

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root on the Proxmox host"
command -v qm >/dev/null || die "qm not found: this is not a Proxmox host"

VMID="${1:-}"; OUTDIR="${2:-}"; CASEID="${3:-}"; shift 3 2>/dev/null || true
[ -n "$VMID" ] && [ -n "$OUTDIR" ] && [ -n "$CASEID" ] || {
  sed -n '2,40p' "$0"; exit 1; }
[[ "$VMID" =~ ^[0-9]+$ ]] || die "vmid must be numeric"

SNAPNAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --snapshot) SNAPNAME="${2:-}"; shift 2;;
    *) die "unknown option: $1";;
  esac
done

[ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" = "running" ] || die "VM $VMID is not running; a dump needs a live VM"
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VMNAME="$(qm config "$VMID" | awk -F': ' '/^name:/{print $2}')"
ELF="$OUTDIR/${VMNAME:-vm$VMID}-mem-${TS}.elf"

# 1. insurance snapshot with RAM (optional). This is NOT the hashed evidence; the ELF is.
if [ -n "$SNAPNAME" ]; then
  echo "$CASEID: taking --vmstate snapshot $SNAPNAME (insurance copy) ..."
  qm snapshot "$VMID" "$SNAPNAME" --vmstate 1 \
    --description "$CASEID RAM+disk before memory dump" || die "snapshot failed"
fi

# 2. pause, dump, resume via the QEMU monitor
echo "$CASEID: pausing VM $VMID (stop) and dumping guest memory to $ELF ..."
PAUSE_START="$(date -u +%s)"
# Feed monitor commands. 'stop' pauses vCPUs; dump-guest-memory (no -p, no compression) writes ELF of
# physical memory; 'cont' resumes. dump-guest-memory itself blocks until the dump is complete.
qm monitor "$VMID" <<EOF
stop
dump-guest-memory ${ELF}
cont
quit
EOF
RC=$?
PAUSE_END="$(date -u +%s)"
PAUSED=$(( PAUSE_END - PAUSE_START ))

# Make sure the VM is running again no matter what happened above.
if [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" != "running" ]; then
  echo "WARNING: VM $VMID not running after dump; forcing resume"
  qm resume "$VMID" 2>/dev/null || qm start "$VMID" 2>/dev/null || true
fi

[ $RC -eq 0 ] || die "qm monitor returned $RC; check the dump and the VM state"
[ -s "$ELF" ] || die "dump file is empty or missing: $ELF"

# 3. hash and reference note
echo "hashing ..."
SIZE="$(stat -c %s "$ELF")"
SHA="$(sha256sum "$ELF" | awk '{print $1}')"
NOTE="${ELF}.txt"
cat > "$NOTE" <<EOF
CASE          : $CASEID
ITEM          : ELF physical-memory dump of VM $VMID (${VMNAME:-unknown})
IMAGE FILE    : $ELF
SIZE (bytes)  : $SIZE
SHA256        : $SHA
METHOD        : qm monitor $VMID -> stop; dump-guest-memory (ELF); cont
PAUSED (s)    : $PAUSED
STARTED UTC   : $STARTED
TAKEN BY      : $(whoami) (root on the Proxmox host)
RESULT        : OK
EOF

cat "$NOTE"
echo "done. Register $NOTE as evidence (L2-01-New-EvidenceItem.ps1), verify the SHA256 after transfer,"
echo "and keep $ELF read-only (chmod 440)."

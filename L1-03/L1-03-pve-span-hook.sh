#!/bin/bash
# L1-03 : Building the SOC lab
# Proxmox VE hookscript for the Security Onion VM (VM 160, so01).
# Re-creates the Open vSwitch mirror "span-lan" on vmbr1 every time the VM starts, because the
# mirror points at the VM's tap port (tap160i1) and that port is destroyed and re-created with
# every VM start.
#
# Install on the Proxmox host (root):
#   grep -A3 '^dir: local' /etc/pve/storage.cfg          # see current content types first
#   pvesm set local --content iso,vztmpl,backup,snippets  # keep the existing types in this list
#   cp L1-03-pve-span-hook.sh /var/lib/vz/snippets/ && chmod 755 /var/lib/vz/snippets/L1-03-pve-span-hook.sh
#   qm set 160 --hookscript local:snippets/L1-03-pve-span-hook.sh
# Verify:
#   qm start 160 ; ovs-vsctl list mirror                  # name span-lan, select_all true, statistics growing
#   journalctl -t l103-span --since -10min                # messages written by this script
#
# Requirements:
#   - vmbr1 is an OVS bridge (L1-03-pve-network-interfaces.conf)
#   - the SO sniffing NIC is net1 with firewall=0. With firewall=1 Proxmox puts the tap behind
#     an extra Linux bridge and tap160i1 is not a port of vmbr1, so the mirror cannot be built.
#
# Proxmox calls: <script> <vmid> <phase>   phases: pre-start, post-start, pre-stop, post-stop
# Anything printed goes to the task log. A non-zero exit in pre-start would abort the start,
# so this script always exits 0 and logs problems instead.

VMID="$1"
PHASE="$2"
BRIDGE="vmbr1"
NIC_INDEX="1"                         # net1 = sniffing NIC
TAP="tap${VMID}i${NIC_INDEX}"
MIRROR="span-lan"

log() { logger -t l103-span "vm ${VMID} ${PHASE}: $*"; echo "l103-span: $*"; }

case "$PHASE" in
  post-start)
    # wait up to 10 s for the tap to appear on the OVS bridge
    for _ in $(seq 1 10); do
      ovs-vsctl list-ports "$BRIDGE" 2>/dev/null | grep -qx "$TAP" && break
      sleep 1
    done
    if ! ovs-vsctl list-ports "$BRIDGE" 2>/dev/null | grep -qx "$TAP"; then
      log "ERROR: $TAP is not a port of $BRIDGE (firewall=1 on net${NIC_INDEX}? wrong bridge?). No mirror built."
      exit 0
    fi
    # remove any stale mirror, then build a fresh one: all ports, both directions, output to the SO tap
    ovs-vsctl clear bridge "$BRIDGE" mirrors 2>/dev/null
    if ovs-vsctl -- --id=@p get port "$TAP" \
                 -- --id=@m create mirror name="$MIRROR" select-all=true output-port=@p \
                 -- set bridge "$BRIDGE" mirrors=@m >/dev/null; then
      log "mirror $MIRROR on $BRIDGE -> $TAP created"
    else
      log "ERROR: ovs-vsctl failed to create the mirror"
    fi
    # offloads merge packets before the sensor sees them (Security Onion Proxmox notes)
    for f in rx tx sg tso gso gro lro; do ethtool -K "$TAP" "$f" off >/dev/null 2>&1; done
    log "offloads disabled on $TAP (unsupported options are ignored)"
    ;;
  pre-stop)
    ovs-vsctl clear bridge "$BRIDGE" mirrors 2>/dev/null && log "mirror removed from $BRIDGE"
    ;;
  *)
    ;;
esac
exit 0

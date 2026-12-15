# L3-09 : Leading a major incident
# Pre-staged IR isolation rules for the MikroTik CHR of the lab (RouterOS 7.x). Imported DISABLED, enabled in seconds
# during an incident by decision of the incident commander (playbook PB-04, step C2).
#
# Upload and import once, in peace time (WinBox Files or scp), RouterOS terminal:
#   /import file-name=L3-09-mikrotik-ir-isolation.rsc
# Enable during an incident (log the decision first, D-xx):
#   /ip firewall filter enable [find comment~"^L3-09 IR"]
# Disable (re-open) after the decision to re-open:
#   /ip firewall filter disable [find comment~"^L3-09 IR"]
# Verify:
#   /ip firewall filter print stats where comment~"^L3-09 IR"
#   /log print where message~"IR-EGRESS|IR-ATKSEG"
#
# What these rules can and cannot do in THIS lab (chapter section 2.6):
#   - They stop traffic that is ROUTED by the MikroTik: LAN <-> attacker segment (the lab's stand-in for "the Internet"
#     and for the C2 at 10.10.99.5), and LAN -> FW01 hairpin to the outside.
#   - They do NOT stop host-to-host traffic inside 10.10.10.0/24. Hosts in the same subnet talk directly through
#     the bridge vmbr1; the router never sees it. East-west isolation in a flat subnet happens at the hypervisor
#     (qm set ... link_down=1, qm suspend), on the host firewall (L1-07-Set-HostIsolation.ps1), or with VLANs/ACLs on a
#     real switch. A client with one flat VLAN has the same limit.
#   - The router's own syslog to Wazuh (output chain) is not affected, so firewall logging keeps working.
# The "LAN to Internet" block on FW01 (OPNsense) is a separate, pre-staged GUI rule: chapter section 3.7.1.

/ip firewall filter
# placed at the top of the forward chain so that "established,related" does not keep existing C2 sessions alive
add chain=forward action=drop in-interface=ether2 out-interface=ether3 log=yes log-prefix="IR-ATKSEG" disabled=yes place-before=0 comment="L3-09 IR isolate: LAN to attacker segment (C2 stand-in)"
add chain=forward action=drop in-interface=ether3 log=yes log-prefix="IR-ATKSEG" disabled=yes place-before=0 comment="L3-09 IR isolate: attacker segment to anything"
add chain=forward action=drop in-interface=ether2 out-interface=ether2 dst-address=!10.10.10.0/24 log=yes log-prefix="IR-EGRESS" disabled=yes place-before=0 comment="L3-09 IR isolate: LAN egress via FW01 (hairpin)"

# Existing connections: firewall rules in RouterOS are evaluated per packet, so a drop rule at the top of the forward
# chain also stops packets of already established connections. Optionally clear the tracking table as well:
#   /ip firewall connection remove [find where src-address~"^10.10.10." and dst-address~"^10.10.99."]

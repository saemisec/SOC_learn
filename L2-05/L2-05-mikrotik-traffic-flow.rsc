# L2-05 : Network forensics
# MikroTik CHR (RouterOS 7.x) : export IPFIX flow records to the collector on ANL01 (10.10.10.40, nfcapd, UDP 2055).
# Builds on L1-03-mikrotik-lab-base.rsc (ether2 = LAN 10.10.10.0/24, ether3 = attacker 10.10.99.0/24)
# and L1-02-mikrotik-logging.rsc (remote logging action "wazuh").
#
# Written against the RouterOS 7 manual (Traffic Flow guide labelled 7.26, CLI reference 7.24), checked 2026-12-13.
# Not executed by the author. Read every line before importing:
#   /import file-name=L2-05-mikrotik-traffic-flow.rsc
#
# What the router CAN record : traffic that reaches the input, forward or output chain (manual).
#   - routed LAN <-> attacker traffic (forward chain)    -> yes
#   - the router's own traffic: syslog, NTP, this export  -> yes (output chain)
#   - east-west traffic inside 10.10.10.0/24 (WS01 -> DC01, SRV-LNX01 -> DC01 DNS) -> NO, it never crosses the router
#   - HW-offloaded / switch-chip bridged traffic          -> NO (not relevant on CHR)
# Records are unidirectional: one TCP session = at least two records (one per direction).

# --- 1. Flow cache and timeouts
#   active-flow-timeout : a long-lived flow is exported every <timeout> while it is still open.
#                         Default 30m. For forensics 1m: a 3-hour SSH session becomes 180 records per direction,
#                         but you see it minute by minute, and a router reboot loses at most 1 minute of it.
#   inactive-flow-timeout : export after this much silence. Default 15s (kept).
#   interfaces : only the two routed interfaces. "all" would also work; explicit is easier to defend in a report.
/ip traffic-flow set enabled=yes interfaces=ether2,ether3 active-flow-timeout=1m inactive-flow-timeout=15s

# --- 2. Export target: IPFIX (version=ipfix, i.e. 10) to ANL01, UDP 2055.
#   src-address pinned to the LAN address so the collector can filter on one exporter IP.
/ip traffic-flow target add dst-address=10.10.10.40 port=2055 version=ipfix src-address=10.10.10.1 \
    comment="L2-05 IPFIX to ANL01 nfcapd"

# --- 3. IPFIX fields: all are on by default (manual). Keep them. Do NOT switch off tcp-flags or
#   first-forwarded/last-forwarded: they are the fields you need for "did the session complete" and timelines.
# /ip traffic-flow ipfix print

# --- 4. Optional: send configuration changes to Wazuh, so that "traffic-flow disabled" becomes an alert
#   (L2-05-wazuh-rules.xml, rule 102500). L1-02 forwards only firewall, account, critical and script.
#   How RouterOS combines several topics in one rule (AND or OR) was not verified; "system" alone is used.
#   This adds volume: watch the Wazuh EPS for a day before keeping it.
/system logging add topics=system action=wazuh comment="L2-05 config changes to Wazuh"

# --- 5. Verify
# /ip traffic-flow print
# /ip traffic-flow target print detail
# /ip traffic-flow monitor duration=3        (active-flows should be > 0; finished-flows must rise after ~1 min)
# On ANL01 : sudo tcpdump -ni any -c 5 'udp port 2055 and host 10.10.10.1'
# On ANL01 : ls -l /var/lib/nfcapd/mikrotik/$(date -u +%Y/%m/%d)/    (a new nfcapd.* file every 5 minutes)
#
# --- 6. Undo (end of the chapter, if you do not want to keep flow export)
# /ip traffic-flow target remove [find comment~"L2-05"]
# /ip traffic-flow set enabled=no
# /system logging remove [find comment~"L2-05"]

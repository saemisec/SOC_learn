# L1-03 : Building the SOC lab
# MikroTik CHR (RouterOS 7.x) base configuration: addressing, default route, services, and the
# isolation of the attacker segment. Run BEFORE L1-02-mikrotik-logging.rsc (logging, NTP, heartbeat).
#
# Upload with WinBox (Files) or scp, then in the RouterOS terminal:
#   /import file-name=L1-03-mikrotik-lab-base.rsc
#   /import file-name=L1-02-mikrotik-logging.rsc
#
# Interfaces (Proxmox VM 101):  net0 -> ether1 (link_down, unused)
#                               net1 -> ether2 = LAN corp.internal 10.10.10.0/24 (vmbr1)
#                               net2 -> ether3 = ATTACKER 10.10.99.0/24 (vmbr2)
# Check the mapping by MAC first: /interface ethernet print  vs  qm config 101 | grep net
#
# Set a password for admin BEFORE importing (/user set admin password=...). Never put it in this file.
# Identity stays "MikroTik" so that it matches the L1-02 sample logs. In a client network use a unique identity.

/system identity set name=MikroTik

# --- 1. Interfaces and addresses
/interface ethernet set [find default-name=ether1] disabled=yes comment="L1-03 unused"
/interface ethernet set [find default-name=ether2] comment="L1-03 LAN corp.internal (vmbr1)"
/interface ethernet set [find default-name=ether3] comment="L1-03 ATTACKER segment (vmbr2)"
/ip address add address=10.10.10.1/24 interface=ether2 comment="L1-03 LAN gateway"
/ip address add address=10.10.99.1/24 interface=ether3 comment="L1-03 attacker gateway"

# --- 2. Routing and DNS. FW01 is the only way to the Internet. DC01 answers DNS.
/ip route add dst-address=0.0.0.0/0 gateway=10.10.10.2 comment="L1-03 default via FW01"
/ip dns set servers=10.10.10.10 allow-remote-requests=no

# --- 3. Services: reduce the router's own attack surface
/ip service set telnet disabled=yes
/ip service set ftp disabled=yes
/ip service set www disabled=yes
/ip service set api disabled=yes
/ip service set api-ssl disabled=yes
/ip service set winbox address=10.10.10.0/24
# ssh from the attacker segment exists ONLY for the L1-02 login exercise. Remove 10.10.99.0/24 afterwards.
/ip service set ssh address=10.10.10.0/24,10.10.99.0/24

# --- 4. Forward chain. Order matters. L1-02 later inserts its ATK-SEG log rule at the very top.
/ip firewall filter
add chain=forward action=accept connection-state=established,related comment="L1-03 fwd established"
add chain=forward action=drop in-interface=ether3 dst-address=10.10.10.50 log=yes log-prefix="ATK-TOOLS" comment="L1-03 attacker may not reach Wazuh"
add chain=forward action=drop in-interface=ether3 dst-address=10.10.10.60 log=yes log-prefix="ATK-TOOLS" comment="L1-03 attacker may not reach Security Onion"
add chain=forward action=accept in-interface=ether3 out-interface=ether2 dst-address=10.10.10.0/24 comment="L1-03 attacker to LAN (simulations)"
add chain=forward action=drop in-interface=ether3 log=yes log-prefix="ATK-ESCAPE" comment="L1-03 attacker may go nowhere else"
add chain=forward action=accept in-interface=ether2 out-interface=ether3 comment="L1-03 LAN to attacker (beacons, BASE-05)"
add chain=forward action=accept in-interface=ether2 out-interface=ether2 comment="L1-03 hairpin LAN to FW01, no state check on purpose"
add chain=forward action=drop log=yes log-prefix="FWD-DROP" comment="L1-03 forward default drop"

# --- 5. Input chain (traffic to the router itself)
add chain=input action=accept connection-state=established,related comment="L1-03 in established"
add chain=input action=accept protocol=icmp comment="L1-03 in icmp"
add chain=input action=accept in-interface=ether2 comment="L1-03 in from LAN (management, syslog source, NTP)"
add chain=input action=accept in-interface=ether3 protocol=tcp dst-port=22 comment="L1-03 in ssh from attacker, L1-02 exercise only"
add chain=input action=drop log=yes log-prefix="IN-DROP" comment="L1-03 input default drop"

# --- 6. Also send the new drop prefixes to Wazuh: the "firewall" topic is already forwarded by L1-02.
# Nothing to add here; after importing L1-02 check:  /system logging print where action=wazuh

# --- 7. Verify
# /ip address print
# /ip route print where dst-address=0.0.0.0/0
# /ip firewall filter print stats where comment~"L1-0"
# /ping 10.10.10.2 count=3
# From the attacker (10.10.99.5): ping 10.10.10.10 works; 10.10.10.50, 192.168.50.1 and 1.1.1.1 fail
# /log print where message~"ATK-ESCAPE|ATK-TOOLS"

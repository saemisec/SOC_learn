# L1-02 : SIEM and the log pipeline
# MikroTik RouterOS 7.x : remote logging to the Wazuh manager, firewall log rule, NTP, heartbeat.
# Run in the RouterOS terminal (WinBox > New Terminal, or SSH to 10.10.10.1) line by line,
# or upload the file and run:  /import file-name=L1-02-mikrotik-logging.rsc
#
# Written for RouterOS 7.18 or later (remote-log-format and syslog-time-format exist there).
# On older 7.x builds the equivalent of remote-log-format=syslog is bsd-syslog=yes;
# check with:  /system logging action print detail
#
# Interfaces as in BASE-04 and L1-01: ether2 = LAN 10.10.10.0/24, ether3 = attacker segment 10.10.99.0/24.
# Nothing here opens new traffic. The firewall rule only LOGS and then passes to the next rule.

# --- 1. Clock: UTC, from DC01 (the AD time source). Check: /system clock print ; /system ntp client print
/system clock set time-zone-autodetect=no time-zone-name=UTC
/system ntp client set enabled=yes servers=10.10.10.10

# --- 2. Remote logging action. BSD syslog (RFC 3164) over UDP 514 to the Wazuh manager.
#        BSD time has no year and no time zone: that is why the clock above is UTC.
/system logging action add name=wazuh target=remote remote=10.10.10.50 remote-port=514 \
    remote-log-format=syslog syslog-time-format=bsd-syslog syslog-facility=local5 syslog-severity=auto

# --- 3. Which topics go to Wazuh.
#        firewall      : lines produced by firewall rules with action=log (or log=yes)
#        account       : logins and logouts (success lines, "logged in from")
#        critical      : login failures are logged with topics system,error,critical
#        script        : the heartbeat below (:log info from a scheduler script)
/system logging add topics=firewall action=wazuh
/system logging add topics=account action=wazuh
/system logging add topics=critical action=wazuh
/system logging add topics=script action=wazuh

# --- 4. Log new forwarded connections from the attacker segment into the LAN.
#        place-before=0 puts it at the top so it sees traffic before any accept/drop rule.
#        Check counters: /ip firewall filter print stats where comment~"L1-02"
/ip firewall filter add chain=forward in-interface=ether3 out-interface=ether2 connection-state=new \
    action=log log-prefix="ATK-SEG" comment="L1-02 log attacker segment to LAN" place-before=0

# --- 5. Heartbeat every 5 minutes. A missing heartbeat in Wazuh means the pipeline is broken
#        somewhere between this router and the indexer (see L1-02-source-silence-check.py).
/system scheduler add name=siem-heartbeat interval=5m start-time=startup \
    on-event=":global hbseq; :if ([:typeof \$hbseq] = \"nothing\") do={:set hbseq 0}; :set hbseq (\$hbseq + 1); :log info (\"SIEM-HEARTBEAT src=MikroTik seq=\" . \$hbseq)"

# --- 6. Verify
# /system logging action print detail where name=wazuh
# /system logging print where action=wazuh
# /log print where message~"SIEM-HEARTBEAT"
# On the Wazuh manager: tcpdump -ni any udp port 514 and host 10.10.10.1 -c 5 -A

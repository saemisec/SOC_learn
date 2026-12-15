#!/usr/bin/env python3
"""
L2-09 : Vulnerability management
Reconcile three asset sources and print what each one misses. A vulnerability program can only be as complete
as its inventory: a host that is in no list is never scanned and never patched.

Sources (produce them on the hosts named, then copy to SRV-LNX01 /cases/L209/):
  1. AD computer objects (DC01, PowerShell):
       Get-ADComputer -Filter * -Properties DNSHostName,IPv4Address,OperatingSystem,LastLogonDate,Enabled |
         Select-Object Name,DNSHostName,IPv4Address,OperatingSystem,LastLogonDate,Enabled |
         Export-Csv -NoTypeInformation -Encoding UTF8 C:\Cases\L209\ad-computers.csv
  2. Wazuh agents (Wazuh manager 10.10.10.50, root):
       /var/ossec/bin/agent_control -l > /root/wazuh-agents.txt
     Lines look like:   ID: 002, Name: WS01, IP: any, Active
     (the IP column shows the registration IP or "any"; the script therefore matches agents by NAME)
  3. Network discovery from the scanner (SRV-LNX01):
       sudo nmap -sn -PE -PS22,80,135,443,445,3389 -PA80,443 -oG discovery.gnmap 10.10.10.0/24
     (ICMP alone misses Windows hosts whose firewall drops echo requests; the TCP probes are the fix)
  Optional 4. a static list for agentless devices (firewall, router, sensor):  --static static.csv
     columns: name,ip,role

Matching: by short host name (case-insensitive); for discovery, by IP, with reverse DNS from the gnmap line or
the AD IPv4Address. Output: one table + a list of gaps, and optionally a CSV for the asset inventory.

Usage:
  python3 L2-09-inventory-reconcile.py --ad ad-computers.csv --wazuh wazuh-agents.txt \
      --discovery discovery.gnmap --static static.csv --out lab-inventory.csv
Not executed in the writing environment. Sample output: chapter section 3.2.
"""

import argparse
import csv
import re
import sys


def short(name):
    return (name or "").split(".")[0].strip().upper()


def load_ad(path):
    hosts = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            hosts[short(r.get("Name"))] = {
                "ip": (r.get("IPv4Address") or "").strip(),
                "os": (r.get("OperatingSystem") or "").strip(),
                "enabled": (r.get("Enabled") or "").strip(),
                "lastlogon": (r.get("LastLogonDate") or "").strip(),
            }
    return hosts


AGENT_RE = re.compile(r"ID:\s*(\d+),\s*Name:\s*([^,]+),\s*IP:\s*([^,]+),\s*(.+)$")


def load_wazuh(path):
    agents = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = AGENT_RE.search(line)
            if m:
                agent_id, name, ip, status = m.groups()
                agents[short(name)] = {"id": agent_id, "ip": ip.strip(), "status": status.strip()}
    return agents


GNMAP_RE = re.compile(r"^Host:\s+(\S+)\s+\(([^)]*)\)\s+Status:\s+Up")


def load_discovery(path):
    up = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = GNMAP_RE.match(line)
            if m:
                up[m.group(1)] = short(m.group(2)) if m.group(2) else ""
    return up


def load_static(path):
    items = {}
    if not path:
        return items
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            items[short(r["name"])] = {"ip": r["ip"].strip(), "role": r.get("role", "").strip()}
    return items


def main():
    ap = argparse.ArgumentParser(description="L2-09 asset inventory reconciliation")
    ap.add_argument("--ad", required=True)
    ap.add_argument("--wazuh", required=True)
    ap.add_argument("--discovery", required=True)
    ap.add_argument("--static")
    ap.add_argument("--out")
    args = ap.parse_args()

    ad, wz, disc, static = load_ad(args.ad), load_wazuh(args.wazuh), load_discovery(args.discovery), load_static(args.static)

    # name -> ip from every source that knows both
    ip_of = {}
    for n, v in ad.items():
        if v["ip"]:
            ip_of[n] = v["ip"]
    for n, v in static.items():
        ip_of.setdefault(n, v["ip"])
    for ip, n in disc.items():
        if n:
            ip_of.setdefault(n, ip)
    name_of_ip = {ip: n for n, ip in ip_of.items()}

    names = set(ad) | set(wz) | set(static) | {n for n in (name_of_ip.get(ip) or d for ip, d in disc.items()) if n}
    unnamed_up = sorted(ip for ip, n in disc.items() if not n and ip not in name_of_ip)

    rows = []
    for n in sorted(names):
        ip = ip_of.get(n, "")
        rows.append({
            "name": n,
            "ip": ip or "-",
            "in_ad": "yes" if n in ad else "no",
            "ad_enabled": ad.get(n, {}).get("enabled", "-") or "-",
            "wazuh_agent": wz[n]["id"] + " " + wz[n]["status"] if n in wz else "no",
            "static": static[n]["role"] if n in static else "no",
            "seen_on_network": "yes" if ip and ip in disc else "no",
            "os": ad.get(n, {}).get("os", "-") or "-",
        })

    print(f"{'name':<12}{'ip':<15}{'AD':<5}{'enabled':<9}{'wazuh':<22}{'static':<14}{'net':<5}")
    for r in rows:
        print(f"{r['name']:<12}{r['ip']:<15}{r['in_ad']:<5}{r['ad_enabled']:<9}{r['wazuh_agent']:<22}"
              f"{r['static'][:13]:<14}{r['seen_on_network']:<5}")
    for ip in unnamed_up:
        print(f"{'?':<12}{ip:<15}{'no':<5}{'-':<9}{'no':<22}{'no':<14}{'yes':<5}  <- UNKNOWN DEVICE")

    print("\nGaps")
    for r in rows:
        if r["in_ad"] == "yes" and r["wazuh_agent"] == "no" and r["ad_enabled"].lower() != "false":
            print(f"  {r['name']}: in AD, no Wazuh agent  -> no inventory, no Vulnerability Detection")
        if r["in_ad"] == "yes" and r["seen_on_network"] == "no":
            print(f"  {r['name']}: in AD, not seen on the network -> stale object, powered off, or firewall drops probes")
        if r["wazuh_agent"] != "no" and "Disconnected" in r["wazuh_agent"]:
            print(f"  {r['name']}: Wazuh agent disconnected -> its vulnerability inventory is getting old")
        if r["in_ad"] == "no" and r["static"] == "no" and r["wazuh_agent"] == "no":
            print(f"  {r['name']}: only seen on the network -> add to the static list or investigate")
    for ip in unnamed_up:
        print(f"  {ip}: answers on the network, in no list and no reverse DNS -> investigate first, scan second")

    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f"\nwritten: {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()

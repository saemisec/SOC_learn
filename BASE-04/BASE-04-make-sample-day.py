#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts
Generate the chapter's SYNTHETIC "one day of logons" dataset, so every reader gets the same data.

The data is invented for training. It is built to be internally consistent with the standard lab
(corp.internal, DC01 10.10.10.10, WS01 10.10.10.21, WS02 10.10.10.22, attacker 10.10.99.5) and with
the field layout of real Windows Security events (4624, 4625, 4771, 4776) and of Wazuh 4.x alerts.
It is NOT a capture from a real network.

Story of 2026-12-12 (UTC; Tehran = UTC+03:30):
  04:55 / 05:01  two users mistype their password at the morning logon (normal noise)
  every 30 min   a scheduled task on WS02 still uses s.rahimi's OLD password (stale credential)
  08:11          it.admin mistypes once on an RDP (NLA) logon to WS02, then succeeds
  19:21-19:23    40 fast NTLM failures for local "administrator" on WS01 from 10.10.99.5 (brute force)
  19:40-19:58    one attempt per account for 23 accounts from 10.10.99.5 (password spray), quiet pace
  19:58:40       n.jafari logs on to WS01 over the network from 10.10.99.5 (the spray worked)

Outputs (written next to this script unless --outdir is given):
  BASE-04-sample-security-2026-12-12.jsonl        evtx2json schema (same keys as BASE-04-evtx2json.py)
  BASE-04-sample-wazuh-alerts-2026-12-12.json     NDJSON in the shape of /var/ossec/logs/alerts/alerts.json
  BASE-04-sample-failed-logons-2026-12-12.csv     columns of BASE-04-Get-FailedLogonReport.ps1 -ExportCsv

Usage:
  python3 BASE-04-make-sample-day.py                 # regenerate the three files (deterministic, seed 4)
  python3 BASE-04-make-sample-day.py --outdir /tmp/x
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
from datetime import datetime, timedelta, timezone

random.seed(4)
DAY = datetime(2026, 12, 12, tzinfo=timezone.utc)
DOMAIN_SID = "S-1-5-21-1587564213-3092312768-3042459991"
HOSTS = {
    "DC01": {"fqdn": "DC01.corp.internal", "ip": "10.10.10.10", "agent": "001"},
    "WS01": {"fqdn": "WS01.corp.internal", "ip": "10.10.10.21", "agent": "002"},
    "WS02": {"fqdn": "WS02.corp.internal", "ip": "10.10.10.22", "agent": "004"},
}
ATTACKER = "10.10.99.5"
RID = {  # m.ahmadi 1142 and svc-sql 1144 come from BASE-03; the rest are new in BASE-04
    "m.ahmadi": 1142, "svc-sql": 1144, "it.admin": 1141, "n.jafari": 1150, "z.karimi": 1151,
    "s.rahimi": 1152, "a.rezaei": 1153, "h.moradi": 1154, "r.hosseini": 1155, "m.kazemi": 1156,
    "f.najafi": 1157, "e.sadeghi": 1158, "p.ghasemi": 1159, "l.heidari": 1160, "b.ebrahimi": 1161,
    "y.akbari": 1162, "t.salehi": 1163, "o.bagheri": 1164, "k.mousavi": 1165,
}
# Task (category) numbers as Windows writes them: Logon 12544, Credential Validation 14336,
# Kerberos Authentication Service 14339
TASK = {4624: "12544", 4625: "12544", 4776: "14336", 4771: "14339"}
GUID = "{54849625-5478-4994-a5ba-3e3b0328c30d}"

events: list[dict] = []
record_ids = {"DC01": 884210, "WS01": 120450, "WS02": 98760}


def ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"  # 7 fractional digits like Windows


def at(h, m, s, ms=None) -> datetime:
    return DAY + timedelta(hours=h, minutes=m, seconds=s,
                           milliseconds=ms if ms is not None else random.randint(0, 999))


def base(host: str, eid: int, when: datetime, keywords: str) -> dict:
    record_ids[host] += random.randint(3, 40)
    return {
        "TimeCreated": ts(when), "EventID": eid, "EventRecordID": record_ids[host],
        "Computer": HOSTS[host]["fqdn"], "Channel": "Security",
        "Provider": "Microsoft-Windows-Security-Auditing", "Level": 0, "Keywords": keywords,
    }


def e4625(host, when, user, domain, ltype, status, sub, ip="-", port="-", ws="-",
          lproc="NtLmSsp", auth="NTLM", proc="-", pid="0x0"):
    ev = base(host, 4625, when, "0x8010000000000000")
    ev.update({
        "SubjectUserSid": "S-1-0-0" if ltype == 3 else "S-1-5-18",
        "SubjectUserName": "-" if ltype == 3 else f"{host}$",
        "SubjectDomainName": "-" if ltype == 3 else "CORP",
        "SubjectLogonId": "0x0" if ltype == 3 else "0x3e7",
        "TargetUserSid": "S-1-0-0", "TargetUserName": user, "TargetDomainName": domain,
        "Status": status, "FailureReason": "%%2313", "SubStatus": sub, "LogonType": str(ltype),
        "LogonProcessName": lproc, "AuthenticationPackageName": auth, "WorkstationName": ws,
        "TransmittedServices": "-", "LmPackageName": "-", "KeyLength": "0",
        "ProcessId": pid, "ProcessName": proc, "IpAddress": ip, "IpPort": port,
    })
    events.append(ev)


def e4624(host, when, user, domain, ltype, ip="-", port="-", ws="-", lproc="Kerberos",
          auth="Kerberos", lm="-", keylen="0", proc="-", pid="0x0", sid=None):
    ev = base(host, 4624, when, "0x8020000000000000")
    if sid is None:
        sid = f"{DOMAIN_SID}-{RID[user]}" if user in RID else "S-1-5-18"
    ev.update({
        "SubjectUserSid": "S-1-0-0" if ltype == 3 else "S-1-5-18",
        "SubjectUserName": "-" if ltype == 3 else f"{host}$",
        "SubjectDomainName": "-" if ltype == 3 else "CORP",
        "SubjectLogonId": "0x0" if ltype == 3 else "0x3e7",
        "TargetUserSid": sid, "TargetUserName": user, "TargetDomainName": domain,
        "TargetLogonId": hex(random.randint(0x1000000, 0x9ffffff)), "LogonType": str(ltype),
        "LogonProcessName": lproc, "AuthenticationPackageName": auth, "WorkstationName": ws,
        "LogonGuid": "{00000000-0000-0000-0000-000000000000}", "TransmittedServices": "-",
        "LmPackageName": lm, "KeyLength": keylen, "ProcessId": pid, "ProcessName": proc,
        "IpAddress": ip, "IpPort": port, "ImpersonationLevel": "%%1833",
        "RestrictedAdminMode": "-", "TargetOutboundUserName": "-", "TargetOutboundDomainName": "-",
        "VirtualAccount": "%%1843", "TargetLinkedLogonId": "0x0", "ElevatedToken": "%%1843",
    })
    events.append(ev)


def e4771(when, user, client_ip, status="0x18"):
    ev = base("DC01", 4771, when, "0x8010000000000000")
    ev.update({
        "TargetUserName": user, "TargetSid": f"{DOMAIN_SID}-{RID[user]}",
        "ServiceName": "krbtgt/CORP.INTERNAL", "TicketOptions": "0x40810010", "Status": status,
        "PreAuthType": "2", "IpAddress": f"::ffff:{client_ip}", "IpPort": str(random.randint(49152, 65535)),
        "CertIssuerName": "-", "CertSerialNumber": "-", "CertThumbprint": "-",
    })
    events.append(ev)


def e4776(when, user, workstation, status):
    ev = base("DC01", 4776, when, "0x8010000000000000" if status != "0x0" else "0x8020000000000000")
    ev.update({
        "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", "TargetUserName": user,
        "Workstation": workstation, "Status": status,
    })
    events.append(ev)


def build() -> None:
    # --- background: SYSTEM service logons (type 5) on every host, every hour
    for host in HOSTS:
        for h in range(24):
            e4624(host, at(h, random.randint(0, 59), random.randint(0, 59)), "SYSTEM", "NT AUTHORITY", 5,
                  lproc="Advapi", auth="Negotiate", proc=r"C:\Windows\System32\services.exe",
                  pid="0x2f4", sid="S-1-5-18")
    # --- background: machine accounts talking to the DC (type 3, Kerberos), every 30 min
    for h in range(24):
        for m in (5, 35):
            for ws in ("WS01", "WS02"):
                e4624("DC01", at(h, m, random.randint(0, 59)), f"{ws}$", "CORP.INTERNAL", 3,
                      ip=HOSTS[ws]["ip"], port=str(random.randint(49152, 65535)), sid=f"{DOMAIN_SID}-{1100 + int(ws[-1])}")

    # --- 04:55 m.ahmadi mistypes twice at the WS01 logon screen, then logs on
    for s in (10, 31):
        w = at(4, 55, s)
        e4625("WS01", w, "m.ahmadi", "CORP", 2, "0xc000006d", "0xc000006a", ip="127.0.0.1", port="0",
              ws="WS01", lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3a8")
        e4771(w + timedelta(milliseconds=40), "m.ahmadi", HOSTS["WS01"]["ip"])
    e4624("WS01", at(4, 55, 48), "m.ahmadi", "CORP", 2, ip="127.0.0.1", port="0", ws="WS01",
          lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3a8")
    e4624("DC01", at(4, 55, 49), "m.ahmadi", "CORP.INTERNAL", 3, ip=HOSTS["WS01"]["ip"], port="50122")

    # --- 05:01 z.karimi mistypes three times on WS02
    for s in (20, 44, 58):
        w = at(5, 1, s)
        e4625("WS02", w, "z.karimi", "CORP", 2, "0xc000006d", "0xc000006a", ip="127.0.0.1", port="0",
              ws="WS02", lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3b0")
        e4771(w + timedelta(milliseconds=35), "z.karimi", HOSTS["WS02"]["ip"])
    e4624("WS02", at(5, 2, 15), "z.karimi", "CORP", 2, ip="127.0.0.1", port="0", ws="WS02",
          lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3b0")

    # --- unlocks after lunch (type 7)
    e4624("WS01", at(9, 31, 2), "m.ahmadi", "CORP", 7, ip="127.0.0.1", port="0", ws="WS01",
          lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3a8")
    e4624("WS02", at(9, 44, 40), "z.karimi", "CORP", 7, ip="127.0.0.1", port="0", ws="WS02",
          lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x3b0")

    # --- stale credential: scheduled task on WS02 runs as s.rahimi with the old password, every 30 min
    for h in range(24):
        for m in (0, 30):
            w = at(h, m, 7)
            e4625("WS02", w, "s.rahimi", "CORP", 4, "0xc000006d", "0xc000006a", ws="WS02",
                  lproc="Advapi", auth="Negotiate", proc=r"C:\Windows\System32\svchost.exe", pid="0x5c4")
            e4771(w + timedelta(milliseconds=30), "s.rahimi", HOSTS["WS02"]["ip"])

    # --- 08:11 it.admin RDP to WS02 by IP (mstsc /v:10.10.10.22 -> NTLM, NLA): one failure (type 3),
    #     then success (type 3 for the NLA step, then type 10)
    w = at(8, 11, 50)
    e4625("WS02", w, "it.admin", "CORP", 3, "0xc000006d", "0xc000006a", ip=HOSTS["WS01"]["ip"],
          port="0", ws="WS01", lproc="NtLmSsp", auth="NTLM")
    e4776(w + timedelta(milliseconds=20), "it.admin", "WS01", "0xc000006a")
    e4776(at(8, 12, 4, 10), "it.admin", "WS01", "0x0")
    e4624("WS02", at(8, 12, 4, 30), "it.admin", "CORP", 3, ip=HOSTS["WS01"]["ip"], port="0", ws="WS01",
          lproc="NtLmSsp", auth="NTLM", lm="NTLM V2", keylen="128")
    e4624("WS02", at(8, 12, 5), "it.admin", "CORP", 10, ip=HOSTS["WS01"]["ip"], port="0", ws="WS02",
          lproc="User32", auth="Negotiate", proc=r"C:\Windows\System32\winlogon.exe", pid="0x4d0")

    # --- 19:21 brute force: local "administrator" on WS01 over SMB/NTLM (SMB rate limiter: >= 2 s apart)
    w = at(19, 21, 5, 412)
    for _ in range(40):
        e4625("WS01", w, "administrator", "WS01", 3, "0xc000006d", "0xc000006a", ip=ATTACKER,
              port=str(random.randint(40000, 60999)))
        w += timedelta(milliseconds=random.randint(2050, 2600))

    # --- 19:40 password spray: one attempt per account, ~45-55 s apart (stays under Wazuh 60204: 8 in 240 s)
    spray = [
        ("a.rezaei", "ok"), ("admin", "nouser"), ("s.rahimi", "ok"), ("h.moradi", "ok"),
        ("z.karimi", "ok"), ("test", "nouser"), ("r.hosseini", "ok"), ("m.kazemi", "ok"),
        ("k.mousavi", "disabled"), ("f.najafi", "ok"), ("e.sadeghi", "ok"), ("backup", "nouser"),
        ("p.ghasemi", "ok"), ("l.heidari", "ok"), ("b.ebrahimi", "ok"), ("y.akbari", "ok"),
        ("scanner", "nouser"), ("t.salehi", "ok"), ("o.bagheri", "ok"), ("m.ahmadi", "ok"),
        ("it.admin", "ok"), ("svc-sql", "ok"), ("n.jafari", "SUCCESS"),
    ]
    w = at(19, 40, 12, 87)
    for user, kind in spray:
        port = str(random.randint(40000, 60999))
        if kind == "SUCCESS":
            w = at(19, 58, 40, 233)
            e4776(w - timedelta(milliseconds=15), user, "-", "0x0")
            e4624("WS01", w, user, "CORP", 3, ip=ATTACKER, port=port, ws="-", lproc="NtLmSsp",
                  auth="NTLM", lm="NTLM V2", keylen="128")
            e4624("WS01", w + timedelta(seconds=22), user, "CORP", 3, ip=ATTACKER,
                  port=str(int(port) + 3), ws="-", lproc="NtLmSsp", auth="NTLM", lm="NTLM V2", keylen="128")
            break
        status, sub = {
            "ok": ("0xc000006d", "0xc000006a"),
            "nouser": ("0xc000006d", "0xc0000064"),
            "disabled": ("0xc000006e", "0xc0000072"),
        }[kind]
        e4625("WS01", w, user, "CORP", 3, status, sub, ip=ATTACKER, port=port)
        e4776(w - timedelta(milliseconds=15), user, "-", sub)
        w += timedelta(seconds=random.randint(44, 56), milliseconds=random.randint(0, 999))

    events.sort(key=lambda e: e["TimeCreated"])


# ---------------------------------------------------------------------------
# Wazuh alert shape (alerts.json). Rule IDs from 0580-win-security_rules.xml, Wazuh 4.14.11:
#   60122 4625 "Logon Failure - Unknown user or bad password" (level 5, T1531)
#   60104 any audit failure (level 5)  -> 4771 / 4776 failures land here
#   60106 4624 "Windows Logon Success" (level 3); type 5 SYSTEM is 60232 (level 0, not written)
#   60204 8 failures in 240 s with the same win.eventdata.ipAddress (level 10, T1110)
# ---------------------------------------------------------------------------
def lower_first(k: str) -> str:
    return k[:1].lower() + k[1:]


def wazuh_alert(ev: dict, rule: dict, seq: int) -> dict:
    host = ev["Computer"].split(".")[0]
    t = datetime.strptime(ev["TimeCreated"][:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    t_alert = t + timedelta(milliseconds=600)
    failure = ev["Keywords"] == "0x8010000000000000"
    system = {
        "providerName": ev["Provider"], "providerGuid": GUID, "eventID": str(ev["EventID"]),
        "version": "0", "level": "0", "task": TASK.get(ev["EventID"], "0"), "opcode": "0", "keywords": ev["Keywords"],
        "systemTime": ev["TimeCreated"], "eventRecordID": str(ev["EventRecordID"]),
        "processID": "772", "threadID": str(1000 + seq % 4000), "channel": "Security",
        "computer": ev["Computer"], "severityValue": "AUDIT_FAILURE" if failure else "AUDIT_SUCCESS",
    }
    skip = {"TimeCreated", "EventID", "EventRecordID", "Computer", "Channel", "Provider", "Level", "Keywords"}
    eventdata = {lower_first(k): v for k, v in ev.items() if k not in skip and v != "-"}
    return {
        "timestamp": t_alert.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t_alert.microsecond // 1000:03d}+0000",
        "rule": rule,
        "agent": {"id": HOSTS[host]["agent"], "name": host, "ip": HOSTS[host]["ip"]},
        "manager": {"name": "wazuh-manager"},
        "id": f"{int(t_alert.timestamp())}.{1000000 + seq * 1337}",
        "decoder": {"name": "windows_eventchannel"},
        "data": {"win": {"system": system, "eventdata": eventdata}},
        "location": "EventChannel",
    }


R60122 = {"level": 5, "description": "Logon Failure - Unknown user or bad password", "id": "60122",
          "mitre": {"id": ["T1531"], "tactic": ["Impact"], "technique": ["Account Access Removal"]},
          "groups": ["windows", "windows_security", "authentication_failed"]}
R60104 = {"level": 5, "description": "Windows audit failure event", "id": "60104",
          "groups": ["windows", "windows_security"]}
R60106 = {"level": 3, "description": "Windows Logon Success", "id": "60106",
          "mitre": {"id": ["T1078"], "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
                    "technique": ["Valid Accounts"]},
          "groups": ["windows", "windows_security", "authentication_success"]}
R60204 = {"level": 10, "description": "Multiple Windows Logon Failures", "id": "60204", "frequency": 8,
          "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
          "groups": ["windows", "windows_security", "authentication_failures"]}


def build_alerts() -> list[dict]:
    alerts, window = [], {}
    for seq, ev in enumerate(events):
        eid = ev["EventID"]
        if eid == 4624 and ev.get("LogonType") == "5" and ev.get("TargetUserName") == "SYSTEM":
            continue  # 60232, level 0: not written to alerts.json
        if eid == 4625:
            alerts.append(wazuh_alert(ev, dict(R60122, firedtimes=seq), seq))
            ip = ev.get("IpAddress", "-")
            if ip not in ("-", "127.0.0.1"):
                t = datetime.strptime(ev["TimeCreated"][:19], "%Y-%m-%dT%H:%M:%S")
                hits = [x for x in window.get(ip, []) if (t - x).total_seconds() <= 240] + [t]
                if len(hits) >= 8:  # fire, then start counting again
                    alerts.append(wazuh_alert(ev, dict(R60204, firedtimes=seq), seq + 50000))
                    hits = []
                window[ip] = hits
        elif eid in (4771, 4776) and ev["Keywords"] == "0x8010000000000000":
            alerts.append(wazuh_alert(ev, dict(R60104, firedtimes=seq), seq))
        elif eid == 4624:
            alerts.append(wazuh_alert(ev, dict(R60106, firedtimes=seq), seq))
    for a in alerts:  # firedtimes is a per-rule counter in Wazuh; keep it simple and monotonic
        a["rule"]["firedtimes"] = 1 + sum(1 for b in alerts[: alerts.index(a)] if b["rule"]["id"] == a["rule"]["id"])
    return alerts


CSV_COLS = ["TimeCreatedUtc", "Computer", "EventId", "TargetUserName", "TargetDomainName", "LogonType",
            "Status", "SubStatus", "IpAddress", "IpPort", "WorkstationName", "AuthenticationPackageName",
            "LogonProcessName"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default=os.path.dirname(os.path.abspath(__file__)))
    args = ap.parse_args()
    build()
    os.makedirs(args.outdir, exist_ok=True)
    p1 = os.path.join(args.outdir, "BASE-04-sample-security-2026-12-12.jsonl")
    with open(p1, "w", encoding="utf-8", newline="\n") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    p2 = os.path.join(args.outdir, "BASE-04-sample-wazuh-alerts-2026-12-12.json")
    with open(p2, "w", encoding="utf-8", newline="\n") as f:
        for a in build_alerts():
            f.write(json.dumps(a, ensure_ascii=False, separators=(",", ":")) + "\n")
    p3 = os.path.join(args.outdir, "BASE-04-sample-failed-logons-2026-12-12.csv")
    with open(p3, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\r\n")
        w.writerow(CSV_COLS)
        for ev in events:
            if ev["EventID"] != 4625:
                continue
            w.writerow([ev["TimeCreated"], ev["Computer"], ev["EventID"], ev["TargetUserName"],
                        ev["TargetDomainName"], ev["LogonType"], ev["Status"], ev["SubStatus"],
                        ev["IpAddress"], ev["IpPort"], ev["WorkstationName"],
                        ev["AuthenticationPackageName"], ev["LogonProcessName"]])
    print(f"events={len(events)} -> {p1}\n{p2}\n{p3}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts  -  practical scenario
Summarize failed logons per user and per source IP from one day of logs, and flag
brute force, password spray, stale credentials and "success after failures".

Inputs (format is detected per file, you can mix them):
  *.jsonl / *.json  records from BASE-04-evtx2json.py      (keys: EventID, TargetUserName, IpAddress ...)
  *.json (NDJSON)   Wazuh alerts, /var/ossec/logs/alerts/alerts.json   (keys: data.win.eventdata.*)
  *.csv             BASE-04-Get-FailedLogonReport.ps1 -ExportCsv     (TimeCreatedUtc, TargetUserName ...)

Events used:
  4625            failed logon on the host the user tried to log on to (WS01, WS02, a server ...)
  4624            successful logon, used only for "success after failures" from the same IP
  4771, 4776      DC-side failures (Kerberos pre-auth / NTLM validation). Off by default because one
                  failed domain logon usually gives BOTH a 4625 on the target and a 4771/4776 on the DC,
                  so counting both double-counts. Turn on with --dc-events to see the DC view.

SENSITIVE DATA: the output holds usernames and IP addresses from a client's logs. Keep it in the case
folder, do not paste it into public tools or chats. Use --pseudonymize before you share a report
outside the case team (key from the environment variable BASE04_PSEUDO_KEY).

Usage (analysis VM, Python 3.10+, no third-party packages needed):
  python3 BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl
  python3 BASE-04-failed-logon-summary.py BASE-04-sample-wazuh-alerts-2026-12-12.json --day 2026-12-12
  python3 BASE-04-failed-logon-summary.py BASE-04-sample-failed-logons-2026-12-12.csv --csv-out per-user-ip.csv
  python3 BASE-04-failed-logon-summary.py day.jsonl --dc-events --json-out summary.json
  BASE04_PSEUDO_KEY='case-2026-031' python3 BASE-04-failed-logon-summary.py day.jsonl --pseudonymize
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import ipaddress
import json
import os
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

SUBSTATUS = {  # Microsoft "Audit Logon" / event 4625 documentation; 4776 uses the same NTSTATUS codes
    "0xc0000064": "user does not exist",
    "0xc000006a": "bad password",
    "0xc000006d": "bad user name or password (generic)",
    "0xc000006e": "account restriction",
    "0xc000006f": "outside allowed hours",
    "0xc0000070": "workstation restriction",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc0000133": "clock skew",
    "0xc000015b": "logon type not granted",
    "0xc0000193": "account expired",
    "0xc0000224": "must change password",
    "0xc0000234": "account locked out",
    "0xc000005e": "no logon servers",
    "0xc0000413": "authentication firewall",
    "0x18": "Kerberos: bad password (4771)",
    "0x12": "Kerberos: account disabled/expired/locked (4771)",
    "0x17": "Kerberos: password expired (4771)",
    "0x0": "success",
}
LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive",
               "11": "CachedInteractive"}
LOCAL = {"-", "", "127.0.0.1", "::1", "local"}


@dataclass
class Ev:
    t: datetime
    eid: int
    host: str
    user: str
    domain: str
    src: str
    ltype: str
    status: str
    sub: str
    auth: str
    rid: str = "-"


@dataclass
class Bucket:
    times: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    ltypes: set = field(default_factory=set)
    subs: dict = field(default_factory=lambda: defaultdict(int))
    auths: set = field(default_factory=set)


# ----------------------------------------------------------------------------- parsing
def parse_time(s: str) -> datetime:
    s = s.strip().replace("Z", "+00:00")
    if len(s) > 5 and (s[-5] in "+-") and s[-3] != ":":  # Wazuh "+0000" -> "+00:00"
        s = s[:-2] + ":" + s[-2:]
    if "." in s:
        head, rest = s.split(".", 1)
        digits = "".join(c for c in rest if c.isdigit())
        s = f"{head}.{digits[:6]}{rest[len(digits):]}"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def clean_ip(v: str) -> str:
    v = (v or "-").strip()
    if v.lower().startswith("::ffff:"):
        v = v[7:]
    return "local" if v in LOCAL else v


def lower_hex(v) -> str:
    v = str(v or "-").strip()
    if v.lower().startswith("0x"):
        try:
            return hex(int(v, 16))
        except ValueError:
            return v.lower()
    return v


def from_flat(d: dict, eid_key="EventID", time_key="TimeCreated") -> Ev | None:
    get = lambda *ks: next((str(d[k]) for k in ks if k in d and d[k] not in (None, "")), "-")
    try:
        eid = int(get(eid_key))
        t = parse_time(get(time_key))
    except ValueError:
        return None
    src = get("IpAddress")
    if eid == 4776:  # 4776 has no IP, only the workstation name the client sent
        ws = get("Workstation")
        src = f"ws:{ws}" if ws not in ("-", "") else "unknown"
    return Ev(
        t=t, eid=eid, host=get("Computer").split(".")[0].upper(),
        user=get("TargetUserName").lower(), domain=get("TargetDomainName").upper(),
        src=clean_ip(src) if not src.startswith("ws:") and src != "unknown" else src,
        ltype=get("LogonType"), status=lower_hex(get("Status")), sub=lower_hex(get("SubStatus")),
        auth=get("AuthenticationPackageName"), rid=get("EventRecordID"),
    )


def from_wazuh(a: dict) -> Ev | None:
    win = a.get("data", {}).get("win", {})
    sysd, ed = win.get("system", {}), win.get("eventdata", {})
    flat = {k[:1].upper() + k[1:]: v for k, v in ed.items()}
    flat["EventID"] = sysd.get("eventID")
    flat["TimeCreated"] = sysd.get("systemTime") or a.get("timestamp")
    flat["Computer"] = sysd.get("computer") or a.get("agent", {}).get("name", "-")
    flat["EventRecordID"] = sysd.get("eventRecordID", "-")
    return from_flat(flat)


def read_file(path: str):
    if path.lower().endswith(".csv"):
        with open(path, encoding="utf-8-sig", newline="") as f:  # -sig: PowerShell 5.1 may write a BOM
            for row in csv.DictReader(f):
                ev = from_flat(row, eid_key="EventId", time_key="TimeCreatedUtc")
                if ev:
                    yield ev
        return
    with open(path, encoding="utf-8-sig") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                print(f"[warn] {path}:{n} is not JSON, skipped", file=sys.stderr)
                continue
            ev = from_wazuh(d) if "rule" in d and "data" in d else from_flat(d)
            if ev:
                yield ev


# ----------------------------------------------------------------------------- analysis
def pattern(times: list[datetime]) -> str:
    if len(times) < 2:
        return "single"
    span = (times[-1] - times[0]).total_seconds()
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    if len(gaps) >= 5:
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 0
        if cv < 0.10 and mean >= 60:
            return f"periodic ~{round(mean / 60)}m (machine-like)"
    rate = len(times) / max(span / 60, 1 / 60)
    if len(times) >= 10 and rate >= 10:
        return f"burst {rate:.0f}/min"
    return f"{len(times)} in {span / 60:.0f}m"


def pseudo(value: str, key: bytes | None) -> str:
    if not key or value in ("local", "unknown", "-"):
        return value
    return "u_" + hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:10]


def fmt(t: datetime, off: timedelta) -> str:
    return f"{t.strftime('%H:%M:%S')}Z ({(t + off).strftime('%H:%M')})"


def main() -> int:
    ap = argparse.ArgumentParser(description="Failed logons per user and source IP (BASE-04 scenario)")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--day", help="UTC day to keep, e.g. 2026-12-12")
    ap.add_argument("--dc-events", action="store_true", help="also count DC-side 4771/4776 failures")
    ap.add_argument("--spray-users", type=int, default=10, help="distinct users from one IP to call it spray")
    ap.add_argument("--brute-count", type=int, default=20, help="failures for one user+IP to call it brute force")
    ap.add_argument("--success-window", type=int, default=120, help="minutes after the last failure to look for a 4624")
    ap.add_argument("--tz-offset", default="+03:30", help="local time shown next to UTC (default Tehran)")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--csv-out", help="write the per user+IP table to this CSV")
    ap.add_argument("--json-out", help="write the full summary as JSON")
    ap.add_argument("--pseudonymize", action="store_true", help="HMAC user names (key in BASE04_PSEUDO_KEY)")
    args = ap.parse_args()

    sign = -1 if args.tz_offset.startswith("-") else 1
    hh, mm = args.tz_offset.lstrip("+-").split(":")
    off = timedelta(hours=sign * int(hh), minutes=sign * int(mm))
    key = None
    if args.pseudonymize:
        k = os.environ.get("BASE04_PSEUDO_KEY")
        if not k:
            sys.exit("[error] set BASE04_PSEUDO_KEY first (never pass secrets on the command line)")
        key = k.encode()

    fail_ids = {4625} | ({4771, 4776} if args.dc_events else set())
    day_start = parse_time(args.day + "T00:00:00Z") if args.day else None
    fails, succ, per_eid, seen, dupes = [], [], defaultdict(int), set(), 0
    for path in args.files:
        for ev in read_file(path):
            # one event can appear twice: Wazuh writes a 4625 under 60122 AND again inside a 60204
            # correlation alert; and the same day may be loaded from two exports. Dedupe on host+record ID.
            if ev.rid != "-":
                k = (ev.host, ev.eid, ev.rid)
                if k in seen:
                    dupes += 1
                    continue
                seen.add(k)
            if day_start and not (day_start <= ev.t < day_start + timedelta(days=1)):
                continue
            per_eid[ev.eid] += 1
            is_fail = ev.eid in fail_ids and not (ev.eid in (4771, 4776) and ev.status == "0x0")
            if is_fail:
                fails.append(ev)
            elif ev.eid == 4624 and ev.ltype != "5" and not ev.user.endswith("$"):
                succ.append(ev)
    if not fails:
        print("no failed logons found with these filters")
        return 0
    fails.sort(key=lambda e: e.t)
    succ.sort(key=lambda e: e.t)

    by_pair: dict[tuple, Bucket] = defaultdict(Bucket)
    by_ip: dict[str, dict] = defaultdict(lambda: {"fails": 0, "users": set(), "nouser": set(), "times": []})
    for e in fails:
        b = by_pair[(e.user, e.src)]
        b.times.append(e.t)
        b.hosts.add(e.host)
        b.ltypes.add(e.ltype)
        b.subs[e.sub if e.sub not in ("-",) else e.status] += 1
        b.auths.add(e.auth)
        ip = by_ip[e.src]
        ip["fails"] += 1
        ip["users"].add(e.user)
        ip["times"].append(e.t)
        if e.sub == "0xc0000064" or e.status == "0xc0000064":
            ip["nouser"].add(e.user)

    win = timedelta(minutes=args.success_window)
    # success after failures: same IP, any user, within the window after that IP's last failure
    ip_success = defaultdict(list)
    for s in succ:
        if s.src in by_ip and s.src not in ("local", "unknown"):
            times = by_ip[s.src]["times"]
            if times[0] <= s.t <= times[-1] + win:
                ip_success[s.src].append(s)

    rows = []
    for (user, src), b in by_pair.items():
        after = [s for s in succ if s.user == user and s.src == src and b.times[0] <= s.t <= b.times[-1] + win]
        rows.append({
            "user": pseudo(user, key), "src": src, "count": len(b.times),
            "first_utc": b.times[0].isoformat(), "last_utc": b.times[-1].isoformat(),
            "hosts": ",".join(sorted(b.hosts)), "logon_types": ",".join(sorted(b.ltypes, key=lambda x: (len(x), x))),
            "reasons": "; ".join(f"{SUBSTATUS.get(k, k)} x{v}" for k, v in sorted(b.subs.items(), key=lambda kv: -kv[1])),
            "auth": ",".join(sorted(b.auths)), "pattern": pattern(b.times),
            "success_after": after[0].t.isoformat() if after else "",
            "_b": b,
        })
    rows.sort(key=lambda r: (-r["count"], r["user"]))

    # ------------------------------------------------------------------------- report
    t0, t1 = fails[0].t, fails[-1].t
    print(f"Failed-logon summary  {t0:%Y-%m-%d}  window {fmt(t0, off)} -> {fmt(t1, off)}   local = UTC{args.tz_offset}")
    print("events read: " + ", ".join(f"{k}={v}" for k, v in sorted(per_eid.items()))
          + (f"   duplicates dropped: {dupes}" if dupes else ""))
    print(f"failures counted: {len(fails)} (event IDs {sorted(fail_ids)}), user+IP pairs: {len(rows)}, source IPs: {len(by_ip)}\n")

    print(f"[1] per user + source IP (top {args.top})")
    print(f"{'user':<16}{'source':<15}{'n':>4}  {'first':<20}{'last':<20}{'type':<6}{'hosts':<11}{'pattern':<30}reason")
    for r in rows[: args.top]:
        b = r["_b"]
        flag = ""
        if r["success_after"]:
            flag = "  (then logged on: typo?)" if r["src"] == "local" else "  <-- SUCCESS AFTER FAILURES"
        print(f"{r['user'][:15]:<16}{r['src'][:14]:<15}{r['count']:>4}  {fmt(b.times[0], off):<20}{fmt(b.times[-1], off):<20}"
              f"{r['logon_types']:<6}{r['hosts'][:10]:<11}{r['pattern'][:29]:<30}{r['reasons']}{flag}")

    print("\n[2] per source IP")
    print(f"{'source':<15}{'fails':>6}{'users':>6}{'no-such-user':>13}  {'first':<20}{'last':<20}verdict hint")
    ip_rows = []
    for src, d in sorted(by_ip.items(), key=lambda kv: -kv[1]["fails"]):
        d["times"].sort()
        users = len(d["users"])
        tries = [len(by_pair[(u, src)].times) for u in d["users"]]
        per_user = statistics.median(tries)  # median: one hammered account must not hide a spray
        labels = []
        if src == "local":
            labels.append("no network source (interactive/batch logon); look at the host and the user")
        elif src == "unknown" or src.startswith("ws:"):
            labels.append("no IP in the event (4776 has only a workstation name); match it to 4625 on the target")
        else:
            if users >= args.spray_users and per_user <= 3:
                labels.append(f"PASSWORD SPRAY ({users} users, median {per_user:g} try/user)")
            heavy = [u for u in d["users"] if len(by_pair[(u, src)].times) >= args.brute_count]
            periodic = [u for u in heavy if pattern(by_pair[(u, src)].times).startswith("periodic")]
            if periodic:
                labels.append("PERIODIC failures for " + ",".join(pseudo(u, key) for u in sorted(periodic))
                              + " (stale credential?)")
            bursty = sorted(set(heavy) - set(periodic))
            if bursty:
                labels.append("BRUTE FORCE on " + ",".join(pseudo(u, key) for u in bursty))
        hint = " + ".join(labels) if labels else "low volume; check context"
        hits = ip_success.get(src, [])
        if hits:
            hint += " | SUCCESS from this IP: " + ", ".join(
                f"{pseudo(s.user, key)}@{s.host} type {s.ltype} {fmt(s.t, off)}" for s in hits[:3])
        ip_rows.append({"src": src, "fails": d["fails"], "users": users, "nouser": len(d["nouser"]),
                        "first_utc": d["times"][0].isoformat(), "last_utc": d["times"][-1].isoformat(), "hint": hint})
        print(f"{src[:14]:<15}{d['fails']:>6}{users:>6}{len(d['nouser']):>13}  {fmt(d['times'][0], off):<20}{fmt(d['times'][-1], off):<20}{hint}")

    print("\n[3] reading notes")
    print(" - 'periodic' + one user + local/own-host source is usually a stale saved credential (task, service, drive map).")
    print(" - 'no-such-user' > 0 from a network source means someone is guessing account names.")
    print(" - A spray shows few failures PER USER, so the per-user view hides it; the per-IP view shows it.")
    print(" - SUCCESS from an IP that failed for other users is the line that turns this into an incident.")

    for r in rows:
        r.pop("_b")
    if args.csv_out:
        with open(args.csv_out, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f"\n[info] per user+IP table written to {args.csv_out} (contains client data: keep it in the case folder)")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({"pairs": rows, "sources": ip_rows, "events": per_eid}, f, indent=2, default=str)
        print(f"[info] JSON summary written to {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

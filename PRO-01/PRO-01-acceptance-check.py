#!/usr/bin/env python3
"""
PRO-01 : Packaging the service
Acceptance check for a Wazuh deployment project (SOW annex B): is every in-scope host really sending data?

Two tiers, because you cannot run a canary on 150 workstations by hand (chapter section 2.11):
  Tier 1, every host  : natural telemetry. The host has at least one indexed alert in the presence window,
                        and Windows hosts have at least one Sysmon alert (rule.groups:sysmon).
                        Syslog sources: at least one alert with location:<ip>.
  Tier 2, sample hosts: canary. Rules 109100 (Sysmon), 109103 (4688 with command line), 109101 (4625) on Windows,
                        109102 on Linux (PRO-01-wazuh-acceptance-rules.xml), after --since.
                        The sample is chosen in the SOW: all DCs and servers + at least 10 % of workstations per site.
A host passes when all checks of its row pass. The project passes when the share of passing hosts reaches
--threshold (default 95 %) AND every failed host is listed as an exception the client signed.

Where to run : a host allowed to reach the indexer on 9200. Lab: SRV-LNX01 (10.10.10.30), as in L1-03.
               Python 3.9+, package: requests.
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=acceptance
               read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS        (never in the script or history)
               python3 PRO-01-acceptance-check.py --inventory PRO-01-acceptance-inventory-lab.csv \
                       --since 2027-08-02T09:15:00Z --insecure --markdown acceptance-lab.md
               python3 PRO-01-acceptance-check.py --selftest                     (no indexer needed)
Inventory    : CSV with header  hostname,platform,role,site,canary,location
               platform = windows | linux | syslog ; canary = yes | no ; location = source IP for syslog rows.
Exit code    : 0 threshold reached, 1 below threshold, 2 query or input error.

Use a read-only indexer user limited to wazuh-alerts-* (L1-02 section 3.10), not admin.
Written for Wazuh 4.14.x (wazuh-alerts-4.x-* indices; fields rule.id, rule.groups, agent.name, location, timestamp).
Sensitive data: the inventory and the output contain client host names. Store them with the project evidence.
"""
import argparse
import csv
import math
import os
import sys
from datetime import datetime, timezone

try:
    import requests
except ImportError:  # selftest works without it
    requests = None

INDEX = "wazuh-alerts-*"
CANARY_RULES = {
    "windows": [("Sysmon canary", "rule.id:109100"),
                ("4688 canary", "rule.id:109103"),
                ("4625 canary", "rule.id:109101")],
    "linux": [("SSH canary", "rule.id:109102")],
}


def parse_ts(value):
    """Accept 2027-08-02T09:15:00Z and Wazuh's 2027-08-02T09:15:00.118+0000."""
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def load_inventory(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for i, r in enumerate(csv.DictReader(fh), start=2):
            r = {k.strip(): (v or "").strip() for k, v in r.items()}
            if not r.get("hostname"):
                raise ValueError(f"line {i}: hostname is empty")
            if r.get("platform") not in ("windows", "linux", "syslog"):
                raise ValueError(f"line {i}: platform must be windows, linux or syslog")
            if r["platform"] == "syslog" and not r.get("location"):
                raise ValueError(f"line {i}: syslog row needs location (source IP)")
            r["canary"] = r.get("canary", "no").lower() == "yes"
            rows.append(r)
    return rows


def checks_for(row):
    """Return a list of (check name, query, window) where window is 'presence' or 'since'."""
    h = row["hostname"]
    if row["platform"] == "syslog":
        return [("syslog presence", f'location:"{row["location"]}"', "presence")]
    out = [("agent presence", f'agent.name:"{h}"', "presence")]
    if row["platform"] == "windows":
        out.append(("Sysmon natural", f'agent.name:"{h}" AND rule.groups:"sysmon"', "presence"))
    if row["canary"]:
        for name, q in CANARY_RULES[row["platform"]]:
            out.append((name, f'{q} AND agent.name:"{h}"', "since"))
    return out


def body(query, gte):
    return {
        "size": 1,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp"],
        "query": {"bool": {"filter": [
            {"query_string": {"query": query}},
            {"range": {"timestamp": {"gte": gte}}},
        ]}},
    }


def count_hits(session, url, query, gte):
    r = session.post(f"{url}/{INDEX}/_search", json=body(query, gte), timeout=30)
    r.raise_for_status()
    total = r.json().get("hits", {}).get("total", {})
    return total.get("value", 0) if isinstance(total, dict) else int(total or 0)


def coverage(results):
    """results: {host: [(check, ok)]} -> (passed hosts, total hosts, percent)."""
    total = len(results)
    passed = sum(1 for checks in results.values() if checks and all(ok for _, ok in checks))
    pct = 100.0 * passed / total if total else 0.0
    return passed, total, pct


def sample_size(workstations_per_site, share=0.10, minimum=2):
    """Canary sample per site: at least `minimum`, at least `share` of workstations (rounded up)."""
    # round() first: 110 * 0.10 is 11.000000000000002 in floating point and would ceil to 12
    return {site: min(n, max(minimum, math.ceil(round(n * share, 6)))) for site, n in workstations_per_site.items()}


def to_markdown(results, rows, since, presence_h, pct, threshold):
    lines = [f"| host | platform | role | site | check | result |", "|---|---|---|---|---|---|"]
    meta = {r["hostname"]: r for r in rows}
    for host, checks in results.items():
        m = meta[host]
        for name, ok in checks:
            lines.append(f"| {host} | {m['platform']} | {m.get('role') or '–'} | {m.get('site') or '–'} | {name} | {'PASS' if ok else 'FAIL'} |")
    lines.append("")
    lines.append(f"Canary window since {since}. Presence window {presence_h} h. Coverage {pct:.1f} %, threshold {threshold:.0f} %.")
    return "\n".join(lines) + "\n"


def selftest():
    assert parse_ts("2027-08-02T09:15:00Z") == datetime(2027, 8, 2, 9, 15, tzinfo=timezone.utc)
    assert parse_ts("2027-08-02T09:15:00.118+0000").microsecond == 118000
    w = {"hostname": "WS01", "platform": "windows", "canary": True}
    names = [c[0] for c in checks_for(w)]
    assert names == ["agent presence", "Sysmon natural", "Sysmon canary", "4688 canary", "4625 canary"], names
    s = {"hostname": "FW01", "platform": "syslog", "canary": False, "location": "10.10.10.2"}
    assert checks_for(s) == [("syslog presence", 'location:"10.10.10.2"', "presence")]
    res = {"A": [("x", True)], "B": [("x", True), ("y", False)], "C": [("x", True)], "D": [("x", True)]}
    assert coverage(res) == (3, 4, 75.0)
    assert sample_size({"HQ": 110, "BR1": 18, "BR2": 14}) == {"HQ": 11, "BR1": 2, "BR2": 2}
    md = to_markdown({"WS01": [("agent presence", True)]}, [w], "2027-08-02T09:15:00Z", 24, 100.0, 95)
    assert "| WS01 | windows |" in md
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="PRO-01 acceptance check for a Wazuh deployment")
    ap.add_argument("--inventory", help="CSV: hostname,platform,role,site,canary,location")
    ap.add_argument("--since", help="UTC start of the canary run, e.g. 2027-08-02T09:15:00Z")
    ap.add_argument("--presence-hours", type=int, default=24, help="natural telemetry window (default 24)")
    ap.add_argument("--threshold", type=float, default=95.0, help="required %% of passing hosts (default 95)")
    ap.add_argument("--markdown", help="write the result table for the acceptance certificate to this file")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks without an indexer")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.inventory or not args.since:
        ap.error("--inventory and --since are required")
    if requests is None:
        print("pip install requests", file=sys.stderr)
        return 2
    try:
        rows = load_inventory(args.inventory)
        since = parse_ts(args.since)
    except (OSError, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2

    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_INDEXER_USER", "acceptance")
    pwd = os.environ.get("WAZUH_INDEXER_PASS")
    if not pwd:
        print("set WAZUH_INDEXER_PASS (read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS)", file=sys.stderr)
        return 2
    s = requests.Session()
    s.auth = (user, pwd)
    s.verify = not args.insecure
    if args.insecure:
        requests.packages.urllib3.disable_warnings()

    gte_since = since.strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    gte_presence = f"now-{args.presence_hours}h"
    now = datetime.now(timezone.utc)
    print(f"PRO-01 acceptance check  canary since {since:%Y-%m-%dT%H:%M:%SZ}  presence {args.presence_hours} h  now {now:%Y-%m-%dT%H:%M:%SZ}")
    print(f"{'host':<12} {'check':<16} {'state':<6} {'hits':>5}  query")
    results = {}
    error = False
    for row in rows:
        results[row["hostname"]] = []
        for name, query, window in checks_for(row):
            gte = gte_since if window == "since" else gte_presence
            try:
                n = count_hits(s, url, query, gte)
            except Exception as exc:  # network, auth, mapping
                print(f"{row['hostname']:<12} {name:<16} {'ERROR':<6} {'-':>5}  {exc}")
                results[row["hostname"]].append((name, False))
                error = True
                continue
            ok = n >= 1
            results[row["hostname"]].append((name, ok))
            print(f"{row['hostname']:<12} {name:<16} {'PASS' if ok else 'FAIL':<6} {n:>5}  {query}")

    passed, total, pct = coverage(results)
    failed = [h for h, c in results.items() if not all(ok for _, ok in c)]
    print()
    print(f"Hosts passing: {passed}/{total} = {pct:.1f} %  (threshold {args.threshold:.0f} %)")
    if failed:
        print("Hosts to fix or to list as signed exceptions: " + ", ".join(failed))
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(results, rows, f"{since:%Y-%m-%dT%H:%M:%SZ}", args.presence_hours, pct, args.threshold))
        print(f"Markdown table written to {args.markdown}")
    if error:
        return 2
    return 0 if pct >= args.threshold else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
L1-03 : Building the SOC lab
Lab health check: did every canary reach the Wazuh indexer after a given start time?

A canary is a harmless, known event with a unique marker (chapter section 2.11). If its alert is in the
index, the whole pipeline of that source works: generation, collection, transport, decoding, rule, index.

Where to run : SRV-LNX01 (10.10.10.30), allowed to reach the indexer on 9200 (ufw rule in chapter 3.8).
               Python 3.9+, package: requests  (python3 -m venv ~/venv && ~/venv/bin/pip install requests)
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=admin
               read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS      (never in the script or history)
               python3 L1-03-lab-health-check.py --since 2026-12-05T11:30:00Z --insecure
               python3 L1-03-lab-health-check.py --since 2026-12-05T12:15:00Z --insecure --only WS02
               python3 L1-03-lab-health-check.py --selftest          (no indexer needed)
Before       : run the canaries: L1-03-Invoke-LabCanary.ps1 on DC01/WS01/WS02, the ssh canary on SRV-LNX01,
               and the nc canaries on the attacker (chapter section 3.14).
Exit code    : 0 all automatic checks PASS, 1 at least one FAIL, 2 query error.

Written for Wazuh 4.14.x (wazuh-alerts-4.x-* indices, fields rule.id, agent.name, location,
data.hb_source, timestamp). Rules: L1-03-wazuh-rules.xml (101300-101304), L1-02 (101230, 101260).
Sensitive data: the output contains host names only, no event content. Keep it in the project folder.
"""
import argparse
import os
import sys
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:  # selftest works without it
    requests = None

INDEX = "wazuh-alerts-*"

# name, host tag (for --only), query_string, minimum hits
CHECKS = [
    ("DC01 Sysmon canary",            "DC01",      "rule.id:101300 AND agent.name:DC01", 1),
    ("DC01 Security canary",          "DC01",      "rule.id:101301 AND agent.name:DC01", 1),
    ("WS01 Sysmon canary",            "WS01",      "rule.id:101300 AND agent.name:WS01", 1),
    ("WS01 Security canary",          "WS01",      "rule.id:101301 AND agent.name:WS01", 1),
    ("WS02 Sysmon canary",            "WS02",      "rule.id:101300 AND agent.name:WS02", 1),
    ("WS02 Security canary",          "WS02",      "rule.id:101301 AND agent.name:WS02", 1),
    ("SRV-LNX01 SSH canary",          "SRV-LNX01", "rule.id:101302 AND agent.name:SRV-LNX01", 1),
    ("FW01 canary from LAN",          "FW01",      "rule.id:101303 AND location:10.10.10.2", 1),
    ("FW01 block from attacker",      "FW01",      "rule.id:101230 AND location:10.10.10.2", 1),
    ("MikroTik canary from attacker", "MikroTik",  "rule.id:101304 AND location:10.10.10.1", 1),
    ("MikroTik heartbeat",            "MikroTik",  "rule.id:101260 AND data.hb_source:MikroTik", 1),
]
EXPECTED_AGENTS = ["DC01", "SRV-LNX01", "WS01", "WS02"]
MANUAL = [
    ("Build window closed", "FW01 rule 4 disabled? WS01 -> 1.1.1.1:443 must fail"),
    ("Security Onion", "SOC Alerts 2100498 and Hunt port 88 (chapter 3.14)"),
]


def parse_ts(value):
    """Wazuh writes 2026-12-05T11:31:05.118+0000; accept that and ISO 8601 with Z."""
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def build_query(query, since):
    return {
        "size": 1,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp"],
        "query": {"bool": {"filter": [
            {"query_string": {"query": query}},
            {"range": {"timestamp": {"gte": since.strftime("%Y-%m-%dT%H:%M:%S.000+0000")}}},
        ]}},
    }


def run_check(session, url, query, since):
    r = session.post(f"{url}/{INDEX}/_search", json=build_query(query, since), timeout=30)
    r.raise_for_status()
    hits = r.json().get("hits", {})
    total = hits.get("total", {})
    count = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
    newest = parse_ts(hits["hits"][0]["_source"]["timestamp"]) if hits.get("hits") else None
    return count, newest


def agents_reporting(session, url, minutes=15):
    body = {
        "size": 0,
        "query": {"range": {"timestamp": {"gte": f"now-{minutes}m"}}},
        "aggs": {"a": {"terms": {"field": "agent.name", "size": 50}}},
    }
    r = session.post(f"{url}/{INDEX}/_search", json=body, timeout=30)
    r.raise_for_status()
    return sorted(b["key"] for b in r.json()["aggregations"]["a"]["buckets"])


def judge(count, minimum):
    return "PASS" if count >= minimum else "FAIL"


def selftest():
    assert parse_ts("2026-12-05T11:31:05.118+0000") == datetime(2026, 12, 5, 11, 31, 5, 118000, tzinfo=timezone.utc)
    assert parse_ts("2026-12-05T11:30:00Z") == datetime(2026, 12, 5, 11, 30, tzinfo=timezone.utc)
    q = build_query("rule.id:101300", parse_ts("2026-12-05T11:30:00Z"))
    assert q["query"]["bool"]["filter"][1]["range"]["timestamp"]["gte"] == "2026-12-05T11:30:00.000+0000"
    assert judge(0, 1) == "FAIL" and judge(3, 1) == "PASS"
    assert set(EXPECTED_AGENTS) - set(["DC01", "WS01", "WS02"]) == {"SRV-LNX01"}
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L1-03 lab health check (canaries in the Wazuh indexer)")
    ap.add_argument("--since", help="UTC start time of the canary run, e.g. 2026-12-05T11:30:00Z")
    ap.add_argument("--only", help="limit to one host tag: DC01, WS01, WS02, SRV-LNX01, FW01, MikroTik")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks without an indexer")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.since:
        ap.error("--since is required")
    if requests is None:
        print("pip install requests", file=sys.stderr)
        return 2

    since = parse_ts(args.since)
    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_INDEXER_USER", "admin")
    pwd = os.environ.get("WAZUH_INDEXER_PASS")
    if not pwd:
        print("set WAZUH_INDEXER_PASS (read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS)", file=sys.stderr)
        return 2

    s = requests.Session()
    s.auth = (user, pwd)
    s.verify = not args.insecure
    if args.insecure:
        requests.packages.urllib3.disable_warnings()

    now = datetime.now(timezone.utc)
    print(f"L1-03 lab health check  since {since:%Y-%m-%dT%H:%M:%SZ}  now {now:%Y-%m-%dT%H:%M:%SZ}")
    print(f"{'check':<35} {'state':<7} {'hits':>4}  {'newest (UTC)':<21} query")
    n_pass = n_fail = n_manual = 0
    worst = 0

    for name, tag, query, minimum in CHECKS:
        if args.only and tag.lower() != args.only.lower():
            continue
        try:
            count, newest = run_check(s, url, query, since)
        except Exception as exc:  # network, auth, mapping
            print(f"{name:<35} {'ERROR':<7} {'-':>4}  {'-':<21} {exc}")
            worst = 2
            continue
        state = judge(count, minimum)
        shown = newest.strftime("%Y-%m-%d %H:%M:%S") if newest else "-"
        print(f"{name:<35} {state:<7} {count:>4}  {shown:<21} {query}")
        if state == "PASS":
            n_pass += 1
        else:
            n_fail += 1
            worst = max(worst, 1)

    if not args.only:
        try:
            seen = agents_reporting(s, url)
            missing = [a for a in EXPECTED_AGENTS if a not in seen]
            state = "PASS" if not missing else "FAIL"
            detail = ", ".join(a for a in EXPECTED_AGENTS if a in seen)
            if missing:
                detail += f"  MISSING: {', '.join(missing)}"
            print(f"{'Agents reporting':<35} {state:<7} {len(EXPECTED_AGENTS) - len(missing):>4}  {'-':<21} {detail}")
            if state == "PASS":
                n_pass += 1
            else:
                n_fail += 1
                worst = max(worst, 1)
        except Exception as exc:
            print(f"{'Agents reporting':<35} {'ERROR':<7} {'-':>4}  {'-':<21} {exc}")
            worst = 2
        for name, detail in MANUAL:
            print(f"{name:<35} {'MANUAL':<7} {'-':>4}  {'-':<21} {detail}")
            n_manual += 1

    print()
    print(f"{n_pass} PASS, {n_fail} FAIL, {n_manual} MANUAL. Exit code {worst}.")
    return worst


if __name__ == "__main__":
    sys.exit(main())

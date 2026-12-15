#!/usr/bin/env python3
"""
L1-02 : SIEM and the log pipeline
Silent log source check: which source has sent nothing for longer than its expected interval?

A SIEM does not alert on what it does not receive. This script turns "silence" into a finding.
It asks the Wazuh indexer for the newest event per source and compares it with the expected
maximum gap in a small inventory (the SOURCES list below; edit it for your lab).

Where to run : SRV-LNX01 or the Wazuh manager 10.10.10.50 (Python 3.9+, package: requests).
               Schedule every 15 minutes with cron and send the exit code to your monitoring.
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200
               export WAZUH_INDEXER_USER=admin
               export WAZUH_INDEXER_PASS='...'          (never put the password in the script)
               python3 L1-02-source-silence-check.py
               python3 L1-02-source-silence-check.py --insecure     (lab self-signed certificate)
               python3 L1-02-source-silence-check.py --selftest     (no indexer needed)
Exit code    : 0 all sources fresh, 1 at least one source silent, 2 query error.

Important     : it searches wazuh-alerts-*. A source whose events never reach level >= log_alert_level
               is invisible here. That is why every syslog source sends a heartbeat (rule 101260, level 3)
               and every agent has at least one regular low-level alert. See chapter section 3.10.

Written for Wazuh 4.14.x (indexer based on OpenSearch). Field names: agent.name, location,
data.hb_source, timestamp.
"""
import argparse
import os
import sys
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:  # selftest works without it
    requests = None

# name, query_string that selects the source, maximum silence in minutes
SOURCES = [
    ("DC01 agent",            'agent.name:"DC01"',                        15),
    ("WS01 agent",            'agent.name:"WS01"',                        30),
    ("WS02 agent",            'agent.name:"WS02"',                        30),
    ("WS02 Sysmon",           'agent.name:"WS02" AND rule.groups:"sysmon"', 60),
    ("SRV-LNX01 agent",       'agent.name:"SRV-LNX01"',                   30),
    ("MikroTik heartbeat",    'rule.id:"101260" AND data.hb_source:"MikroTik"', 15),
    ("FW01 syslog",           'location:"10.10.10.2"',                    30),
]


def newest(session, url, query):
    body = {
        "size": 1,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp", "rule.id", "rule.description"],
        "query": {"query_string": {"query": query}},
    }
    r = session.post(f"{url}/wazuh-alerts-*/_search", json=body, timeout=30)
    r.raise_for_status()
    hits = r.json().get("hits", {}).get("hits", [])
    if not hits:
        return None, None
    src = hits[0]["_source"]
    return parse_ts(src["timestamp"]), src.get("rule", {}).get("id")


def parse_ts(value):
    # Wazuh writes e.g. 2026-12-14T07:35:00.123+0000 ; make it ISO 8601 for fromisoformat
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def judge(now, last, max_min):
    if last is None:
        return "SILENT", "no event at all in the index"
    gap = now - last
    minutes = int(gap.total_seconds() // 60)
    if gap > timedelta(minutes=max_min):
        return "SILENT", f"last {last:%Y-%m-%d %H:%M:%S}Z, {minutes} min ago (max {max_min})"
    return "OK", f"last {last:%Y-%m-%d %H:%M:%S}Z, {minutes} min ago"


def selftest():
    now = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)
    assert parse_ts("2026-12-14T08:55:00.118+0000") == datetime(2026, 12, 14, 8, 55, tzinfo=timezone.utc).replace(microsecond=118000)
    assert judge(now, parse_ts("2026-12-14T08:55:00.000+0000"), 15)[0] == "OK"
    assert judge(now, parse_ts("2026-12-11T16:02:44.000+0000"), 60)[0] == "SILENT"
    assert judge(now, None, 15)[0] == "SILENT"
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Find silent log sources in Wazuh")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks without an indexer")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if requests is None:
        print("pip install requests", file=sys.stderr)
        return 2

    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_INDEXER_USER", "admin")
    pwd = os.environ.get("WAZUH_INDEXER_PASS")
    if not pwd:
        print("set WAZUH_INDEXER_PASS", file=sys.stderr)
        return 2

    s = requests.Session()
    s.auth = (user, pwd)
    s.verify = not args.insecure
    if args.insecure:
        requests.packages.urllib3.disable_warnings()

    now = datetime.now(timezone.utc)
    worst = 0
    print(f"{'source':<22} {'state':<7} detail")
    for name, query, max_min in SOURCES:
        try:
            last, _ = newest(s, url, query)
        except Exception as exc:  # network, auth, mapping
            print(f"{name:<22} {'ERROR':<7} {exc}")
            worst = max(worst, 2)
            continue
        state, detail = judge(now, last, max_min)
        print(f"{name:<22} {state:<7} {detail}")
        if state == "SILENT":
            worst = max(worst, 1)
    return worst


if __name__ == "__main__":
    sys.exit(main())

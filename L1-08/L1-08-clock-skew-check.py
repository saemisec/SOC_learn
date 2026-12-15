#!/usr/bin/env python3
"""
L1-08 : L1 triage tickets (T-shoot) - clock skew check per Windows agent (answer key T-1092, section 7.4).
ADDITION ("افزوده"): written for this chapter, NOT yet run. Run --selftest first, then one real query.

Why: a timestamp is data, and it can be wrong. In T-1092 the sensor clock was 28 minutes slow and the
health check said "canary missing". This script finds Windows agents whose own clock disagrees with the
Wazuh manager clock.

How: for each alert of the last N minutes that carries data.win.system.systemTime (time written by the
host into the event), skew = timestamp (manager, when the alert was made) - systemTime (host).
Per agent, the MEDIAN skew is reported. Queue and network delay make a few seconds normal; a clock problem
shows as minutes, or as a negative value (host clock ahead of the manager).

Where to run : Wazuh manager 10.10.10.50 or SRV-LNX01 (Python 3.9+, package: requests).
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200
               export WAZUH_INDEXER_USER=admin
               export WAZUH_INDEXER_PASS='...'          (never put the password in the script)
               python3 L1-08-clock-skew-check.py --insecure --minutes 60 --max-skew 5
               python3 L1-08-clock-skew-check.py --selftest     (no indexer needed)
Exit code    : 0 all agents within --max-skew seconds, 1 at least one agent SKEW, 2 query error or no data.

Limits       : - Only agents that send Windows eventchannel events. so01 has no agent: check it with the
                 SO canary row of the health check (section 7.8).
               - Linux and syslog sources are not covered (their host time sits in different fields).
               - Up to --size alerts are sampled (newest first); a very busy agent may dominate the sample.
Written for Wazuh 4.14.x. Field names: timestamp, agent.name, data.win.system.systemTime.
"""
import argparse
import os
import statistics
import sys
from datetime import datetime, timezone

try:
    import requests
except ImportError:  # selftest works without it
    requests = None


def parse_ts(value):
    """Parse Wazuh and Windows timestamps into aware UTC datetimes.

    Accepts e.g. 2026-12-21T08:44:11.020+0000 (Wazuh) and 2026-12-21T08:44:10.4020000Z (Windows, 7 digits).
    """
    v = value.strip().replace(" ", "T", 1)
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    # Python's fromisoformat accepts at most 6 fraction digits on 3.9/3.10: cut longer fractions.
    if "." in v:
        head, rest = v.split(".", 1)
        digits = ""
        i = 0
        while i < len(rest) and rest[i].isdigit():
            digits += rest[i]
            i += 1
        v = head + "." + (digits[:6].ljust(6, "0")) + rest[i:]
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def skew_seconds(manager_ts, host_ts):
    return (parse_ts(manager_ts) - parse_ts(host_ts)).total_seconds()


def summarize(rows, max_skew):
    """rows: iterable of (agent, manager_ts, host_ts). Returns list of (agent, n, median, state)."""
    per_agent = {}
    for agent, m_ts, h_ts in rows:
        try:
            per_agent.setdefault(agent, []).append(skew_seconds(m_ts, h_ts))
        except (ValueError, TypeError):
            continue
    out = []
    for agent in sorted(per_agent):
        values = per_agent[agent]
        med = statistics.median(values)
        state = "OK" if -max_skew <= med <= max_skew else "SKEW"
        out.append((agent, len(values), med, state))
    return out


def fetch(session, url, minutes, size):
    body = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp", "agent.name", "data.win.system.systemTime"],
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": f"now-{minutes}m"}}},
            {"exists": {"field": "data.win.system.systemTime"}},
        ]}},
    }
    r = session.post(f"{url}/wazuh-alerts-*/_search", json=body, timeout=60)
    r.raise_for_status()
    for hit in r.json().get("hits", {}).get("hits", []):
        src = hit["_source"]
        host_ts = src.get("data", {}).get("win", {}).get("system", {}).get("systemTime")
        if host_ts:
            yield src.get("agent", {}).get("name", "?"), src["timestamp"], host_ts


def selftest():
    # T-1092 evidence 1: manager 08:44:11.020, host 08:44:10.402 -> 0.618 s
    s = skew_seconds("2026-12-21T08:44:11.020+0000", "2026-12-21T08:44:10.4020000Z")
    assert abs(s - 0.618) < 0.001, s
    # a host 28 min 28 s slow
    s = skew_seconds("2026-12-21T08:52:30.000+0000", "2026-12-21T08:24:02.0000000Z")
    assert abs(s - 1708.0) < 0.001, s
    rows = [
        ("WS01", "2026-12-21T08:44:11.020+0000", "2026-12-21T08:44:10.4020000Z"),
        ("WS01", "2026-12-21T08:45:00.900+0000", "2026-12-21T08:45:00.1000000Z"),
        ("WS02", "2026-12-21T08:44:11.000+0000", "2026-12-21T08:15:30.0000000Z"),
        ("DC01", "2026-12-21T08:44:11.000+0000", "2026-12-21T08:44:41.0000000Z"),
        ("BAD", "not-a-time", "2026-12-21T08:44:41Z"),
    ]
    result = {a: (n, med, st) for a, n, med, st in summarize(rows, 5)}
    assert result["WS01"][2] == "OK"
    assert result["WS02"][2] == "SKEW"
    assert result["DC01"][2] == "SKEW" and result["DC01"][1] < 0   # host ahead of manager
    assert "BAD" not in result
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Median clock skew per Windows agent (manager time - host time)")
    ap.add_argument("--minutes", type=int, default=60, help="look-back window (default 60)")
    ap.add_argument("--max-skew", type=float, default=5.0, help="allowed median skew in seconds (default 5)")
    ap.add_argument("--size", type=int, default=5000, help="max alerts sampled (default 5000)")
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

    try:
        rows = list(fetch(s, url, args.minutes, args.size))
    except Exception as exc:  # network, auth, mapping
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if not rows:
        print(f"no Windows alerts with systemTime in the last {args.minutes} min", file=sys.stderr)
        return 2

    worst = 0
    print(f"{'agent':<14} {'samples':>7} {'median skew s':>14}  state")
    for agent, n, med, state in summarize(rows, args.max_skew):
        print(f"{agent:<14} {n:>7} {med:>14.1f}  {state}")
        if state == "SKEW":
            worst = 1
    return worst


if __name__ == "__main__":
    sys.exit(main())

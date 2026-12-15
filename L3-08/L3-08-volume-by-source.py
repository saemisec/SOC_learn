#!/usr/bin/env python3
"""
L3-08 : SOC engineering and architecture
Alert volume by source, by level band and by rule, from the Wazuh indexer.
The manager-side half of the pilot measurement (chapter section 3.4) and the first query of a SIEM
health assessment (chapter section 4).

Where to run : SRV-LNX01 (10.10.10.30), allowed to reach the indexer on 9200 (same access as
               L1-03-lab-health-check.py). Python 3.9+, package: requests.
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=admin
               read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS      (never in the script or history)
               python3 L3-08-volume-by-source.py --days 7 --insecure
               python3 L3-08-volume-by-source.py --days 30 --top 20 --index 'wazuh-archives-*' --insecure
               python3 L3-08-volume-by-source.py --selftest          (no indexer needed)
Output       : 1. alerts per source (agent name; for syslog sources the sender IP from "location")
               2. alerts per level band (3, 4-6, 7-9, 10+): how much of the index is triage material
               3. top rules by volume with their share: where tuning pays first
               4. stored bytes per document of the queried indices (store size / docs)
Exit code    : 0 ok, 2 query error.

Written for Wazuh 4.14.x (indices wazuh-alerts-4.x-*, fields agent.id, agent.name, location, rule.id,
rule.level, rule.description, timestamp). With --index 'wazuh-archives-*' the same fields exist only if
archives are shipped (L1-02 section 2.7); events without a rule have no rule.id and are counted under source only.
Sensitive data: the output holds host names, sender IPs and rule names. No event content. Project folder only.
The script has not been executed in the writing environment. Run --selftest first.
"""
import argparse
import os
import re
import sys

try:
    import requests
except ImportError:  # selftest works without it
    requests = None

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
BANDS = [("3", 0, 3), ("4-6", 4, 6), ("7-9", 7, 9), ("10+", 10, 99)]


def build_query(days, top):
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"range": {"timestamp": {"gte": f"now-{days}d/d", "lt": "now/d"}}},
        "aggs": {
            "agents": {
                "filter": {"bool": {"must_not": [{"term": {"agent.id": "000"}}]}},
                "aggs": {"names": {"terms": {"field": "agent.name", "size": 2000}}},
            },
            "manager": {
                "filter": {"term": {"agent.id": "000"}},
                "aggs": {"locations": {"terms": {"field": "location", "size": 500}}},
            },
            "levels": {"range": {"field": "rule.level", "ranges": [
                {"key": k, "from": lo, "to": hi + 1} for k, lo, hi in BANDS]}},
            "rules": {
                "terms": {"field": "rule.id", "size": top},
                "aggs": {"meta": {"top_hits": {"size": 1, "_source": ["rule.level", "rule.description"]}}},
            },
        },
    }


def merge_sources(agent_buckets, location_buckets, manager_name="wazuh (manager itself)"):
    """Agents by name; manager events by sender IP when 'location' is an IP, otherwise the manager itself."""
    out = {}
    for b in agent_buckets:
        out[b["key"]] = out.get(b["key"], 0) + b["doc_count"]
    for b in location_buckets:
        key = b["key"] if IP_RE.match(str(b["key"])) else manager_name
        out[key] = out.get(key, 0) + b["doc_count"]
    return sorted(out.items(), key=lambda kv: -kv[1])


def share(part, total):
    return 100.0 * part / total if total else 0.0


def selftest():
    q = build_query(7, 5)
    assert q["query"]["range"]["timestamp"] == {"gte": "now-7d/d", "lt": "now/d"}
    assert q["aggs"]["levels"]["range"]["ranges"][3] == {"key": "10+", "from": 10, "to": 100}
    merged = merge_sources(
        [{"key": "DC01", "doc_count": 10}, {"key": "WS01", "doc_count": 4}],
        [{"key": "10.10.10.2", "doc_count": 6}, {"key": "/var/log/syslog", "doc_count": 1},
         {"key": "wazuh-monitord", "doc_count": 2}],
    )
    assert merged == [("DC01", 10), ("10.10.10.2", 6), ("WS01", 4), ("wazuh (manager itself)", 3)]
    assert abs(share(1, 8) - 12.5) < 1e-9 and share(1, 0) == 0.0
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L3-08 alert volume by source, level and rule")
    ap.add_argument("--days", type=int, default=7, help="full UTC days before today")
    ap.add_argument("--top", type=int, default=10, help="number of rules to list")
    ap.add_argument("--index", default="wazuh-alerts-*")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if requests is None:
        print("package 'requests' is missing", file=sys.stderr)
        return 2
    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_INDEXER_USER", "admin")
    password = os.environ.get("WAZUH_INDEXER_PASS")
    if not password:
        print("set WAZUH_INDEXER_PASS in the environment (read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS)",
              file=sys.stderr)
        return 2
    s = requests.Session()
    s.auth = (user, password)
    s.verify = not args.insecure
    if args.insecure:
        requests.packages.urllib3.disable_warnings()
    try:
        r = s.post(f"{url}/{args.index}/_search", json=build_query(args.days, args.top), timeout=60)
        r.raise_for_status()
        body = r.json()
        st = s.get(f"{url}/{args.index}/_stats/docs,store", timeout=60)
        st.raise_for_status()
        prim = st.json()["_all"]["primaries"]
    except (requests.RequestException, KeyError, ValueError) as exc:
        print(f"query error: {exc}", file=sys.stderr)
        return 2

    aggs = body["aggregations"]
    total = body["hits"]["total"]["value"]
    days = args.days
    print(f"L3-08 volume by source  ({args.index}, last {days} full days UTC, {total:,} documents)")
    print(f"{'source':<26}{'docs':>10}{'per day':>10}{'share':>8}")
    for name, count in merge_sources(aggs["agents"]["names"]["buckets"], aggs["manager"]["locations"]["buckets"]):
        print(f"{name:<26}{count:>10,}{round(count / days):>10,}{share(count, total):>7.1f}%")
    print()
    print(f"{'level':<26}{'docs':>10}{'per day':>10}{'share':>8}")
    for b in aggs["levels"]["buckets"]:
        print(f"{b['key']:<26}{b['doc_count']:>10,}{round(b['doc_count'] / days):>10,}{share(b['doc_count'], total):>7.1f}%")
    print()
    print(f"{'rule':<8}{'level':>6}{'docs':>10}{'share':>8}  description")
    top_sum = 0
    for b in aggs["rules"]["buckets"]:
        src = b["meta"]["hits"]["hits"][0]["_source"]["rule"]
        top_sum += b["doc_count"]
        print(f"{b['key']:<8}{src.get('level', '?'):>6}{b['doc_count']:>10,}{share(b['doc_count'], total):>7.1f}%  {src.get('description', '')[:60]}")
    print(f"top {len(aggs['rules']['buckets'])} rules together: {share(top_sum, total):.1f}% of all documents")
    docs = prim["docs"]["count"]
    size = prim["store"]["size_in_bytes"]
    if docs:
        print(f"stored size of {args.index} (primaries, all days): {size / 1e9:.2f} GB, {docs:,} docs, {size / docs / 1000:.2f} KB per doc")
    return 0


if __name__ == "__main__":
    sys.exit(main())

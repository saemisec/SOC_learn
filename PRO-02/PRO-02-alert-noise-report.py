#!/usr/bin/env python3
"""
PRO-02 : Capstone engagement
Alert noise report for SIEM tuning (phase P2): which rules produce the volume, on which hosts,
and what changed between the baseline window and the window after tuning.

What it prints
  1. Totals for a window: alerts, alerts per day, alerts per day at level >= --queue-level
     (the triage queue: what a human is expected to look at).
  2. Top rules by count with level, share of the total, cumulative share and number of distinct agents.
     The cumulative column shows the usual shape: a handful of rules is most of the volume.
  3. With --compare-from/--compare-to: the same rules in a second window and the change per day.
     Rules that DISAPPEARED are listed separately. A rule that went to zero is either tuned or broken;
     the report cannot tell which. Check each one against the tuning log and run its test (chapter 3.4).

It never changes anything. It reads wazuh-alerts-* with the read-only engagement user pro02_ro (chapter 3.2).
Different from L1-05-alert-noise-report.py, which ranks Suricata signatures in Security Onion; this one ranks
Wazuh rules and compares two windows.

Where to run : SRV-LNX01 (10.10.10.30). Python 3.9+, package: requests.
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=pro02_ro
               read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS
               # baseline (same weekdays as the "after" window, chapter 3.4)
               python3 PRO-02-alert-noise-report.py --from 2028-01-19T08:00:00Z --to 2028-01-25T00:00:00Z \
                       --exclude 'rule.groups:(l103_canary OR pro01_acceptance OR pro02_engagement)' --insecure
               # before and after
               python3 PRO-02-alert-noise-report.py --from 2028-01-19T08:00:00Z --to 2028-01-25T00:00:00Z \
                       --compare-from 2028-01-26T08:00:00Z --compare-to 2028-02-01T00:00:00Z \
                       --exclude 'rule.groups:(l103_canary OR pro01_acceptance OR pro02_engagement)' \
                       --insecure --markdown noise-before-after.md
               python3 PRO-02-alert-noise-report.py --selftest
Exit code    : 0 ok, 2 query or input error.

Written for Wazuh 4.14.x (fields rule.id, rule.level, rule.description, agent.name, timestamp; rule.id is a
keyword field in the default template). Not executed in the writing environment.
Sensitive data: rule descriptions can contain host and account names. Project evidence.
"""
import argparse
import os
import sys
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    requests = None

INDEX = "wazuh-alerts-*"


def parse_ts(value):
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def iso(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


def body(start, end, exclude, top):
    must_not = [{"query_string": {"query": exclude}}] if exclude else []
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {
            "filter": [{"range": {"timestamp": {"gte": iso(start), "lt": iso(end)}}}],
            "must_not": must_not,
        }},
        "aggs": {
            "rules": {
                "terms": {"field": "rule.id", "size": top},
                "aggs": {
                    "level": {"max": {"field": "rule.level"}},
                    "agents": {"cardinality": {"field": "agent.name"}},
                    "sample": {"top_hits": {"size": 1, "_source": ["rule.description"]}},
                },
            },
            "levels": {"terms": {"field": "rule.level", "size": 20}},
        },
    }


def parse_response(j):
    total = j.get("hits", {}).get("total", {})
    total = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
    rules = {}
    for b in j.get("aggregations", {}).get("rules", {}).get("buckets", []):
        hit = b.get("sample", {}).get("hits", {}).get("hits", [])
        desc = hit[0].get("_source", {}).get("rule", {}).get("description", "") if hit else ""
        rules[str(b["key"])] = {"count": b["doc_count"], "level": int(b.get("level", {}).get("value") or 0),
                                "agents": int(b.get("agents", {}).get("value") or 0), "desc": desc}
    levels = {int(b["key"]): b["doc_count"] for b in j.get("aggregations", {}).get("levels", {}).get("buckets", [])}
    return total, rules, levels


def days_between(start, end):
    d = (end - start).total_seconds() / 86400.0
    if d <= 0:
        raise ValueError("--to must be after --from")
    return d


def queue_count(levels, queue_level):
    return sum(n for lvl, n in levels.items() if lvl >= queue_level)


def table(total, rules, days):
    """-> list of (rule id, level, count, per day, share %, cumulative %, agents, desc), sorted by count."""
    out, cum = [], 0.0
    for rid, r in sorted(rules.items(), key=lambda kv: -kv[1]["count"]):
        share = 100.0 * r["count"] / total if total else 0.0
        cum += share
        out.append((rid, r["level"], r["count"], r["count"] / days, share, cum, r["agents"], r["desc"]))
    return out


def compare(rules_a, days_a, rules_b, days_b):
    """-> list of (rule id, per day before, per day after, change %), plus ids that disappeared."""
    rows, gone = [], []
    for rid, r in sorted(rules_a.items(), key=lambda kv: -kv[1]["count"]):
        before = r["count"] / days_a
        after = rules_b.get(rid, {}).get("count", 0) / days_b
        change = 100.0 * (after - before) / before if before else 0.0
        rows.append((rid, before, after, change))
        if rid not in rules_b:
            gone.append(rid)
    return rows, gone


def render(label, start, end, total, rules, levels, queue_level, md=False):
    days = days_between(start, end)
    q = queue_count(levels, queue_level)
    lines = [f"{label}: {start:%Y-%m-%dT%H:%MZ} to {end:%Y-%m-%dT%H:%MZ} ({days:.1f} d)",
             f"  alerts {total}  = {total / days:.0f} per day;  level >= {queue_level}: {q} = {q / days:.1f} per day"]
    if md:
        lines += ["", "| rule | level | count | per day | share % | cumulative % | agents | description |",
                  "|---|---|---|---|---|---|---|---|"]
        for rid, lvl, cnt, per, share, cum, agents, desc in table(total, rules, days):
            lines.append(f"| {rid} | {lvl} | {cnt} | {per:.1f} | {share:.1f} | {cum:.1f} | {agents} | {desc[:70] or '–'} |")
    else:
        lines.append(f"  {'rule':<8} {'lvl':>3} {'count':>8} {'per day':>9} {'share%':>7} {'cum%':>6} {'agents':>6}  description")
        for rid, lvl, cnt, per, share, cum, agents, desc in table(total, rules, days):
            lines.append(f"  {rid:<8} {lvl:>3} {cnt:>8} {per:>9.1f} {share:>7.1f} {cum:>6.1f} {agents:>6}  {desc[:70]}")
    return "\n".join(lines)


def selftest():
    a, b = parse_ts("2027-09-01T00:00:00Z"), parse_ts("2027-09-08T00:00:00Z")
    assert days_between(a, b) == 7.0
    j = {"hits": {"total": {"value": 1000}},
         "aggregations": {"rules": {"buckets": [
             {"key": "60106", "doc_count": 600, "level": {"value": 3}, "agents": {"value": 3},
              "sample": {"hits": {"hits": [{"_source": {"rule": {"description": "Windows logon success"}}}]}}},
             {"key": "92057", "doc_count": 300, "level": {"value": 12}, "agents": {"value": 2},
              "sample": {"hits": {"hits": []}}}]},
             "levels": {"buckets": [{"key": 3, "doc_count": 700}, {"key": 12, "doc_count": 300}]}}}
    total, rules, levels = parse_response(j)
    assert total == 1000 and rules["60106"]["count"] == 600 and rules["92057"]["desc"] == ""
    assert queue_count(levels, 7) == 300
    t = table(total, rules, 7.0)
    assert t[0][0] == "60106" and abs(t[0][4] - 60.0) < 1e-9 and abs(t[1][5] - 90.0) < 1e-9
    rows, gone = compare(rules, 7.0, {"60106": {"count": 300}}, 3.0)
    assert gone == ["92057"]
    assert abs(rows[0][1] - 85.714) < 0.01 and abs(rows[0][2] - 100.0) < 1e-9 and rows[1][2] == 0.0
    assert body(a, b, "rule.groups:x", 5)["query"]["bool"]["must_not"][0]["query_string"]["query"] == "rule.groups:x"
    try:
        days_between(b, a)
        raise AssertionError("days_between should reject a reversed window")
    except ValueError:
        pass
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="PRO-02 alert noise report for SIEM tuning")
    ap.add_argument("--from", dest="start", help="window start, UTC, e.g. 2028-01-19T08:00:00Z")
    ap.add_argument("--to", dest="end", help="window end (exclusive), UTC")
    ap.add_argument("--compare-from", help="second window start (after tuning)")
    ap.add_argument("--compare-to", help="second window end (exclusive)")
    ap.add_argument("--top", type=int, default=15, help="number of rules to list (default 15)")
    ap.add_argument("--queue-level", type=int, default=7, help="alerts at or above this level count as triage queue (default 7)")
    ap.add_argument("--exclude", default="", help="Lucene query of alerts to leave out, e.g. canary groups")
    ap.add_argument("--markdown", help="write the report as Markdown to this file")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.start or not a.end:
        ap.error("--from and --to are required")
    if bool(a.compare_from) != bool(a.compare_to):
        ap.error("--compare-from and --compare-to go together")
    if requests is None:
        print("pip install requests", file=sys.stderr)
        return 2
    try:
        w1 = (parse_ts(a.start), parse_ts(a.end))
        days_between(*w1)
        w2 = (parse_ts(a.compare_from), parse_ts(a.compare_to)) if a.compare_from else None
        if w2:
            days_between(*w2)
    except ValueError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2

    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_INDEXER_USER", "pro02_ro")
    pwd = os.environ.get("WAZUH_INDEXER_PASS")
    if not pwd:
        print("set WAZUH_INDEXER_PASS (read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS)", file=sys.stderr)
        return 2
    s = requests.Session()
    s.auth = (user, pwd)
    s.verify = not a.insecure
    if a.insecure:
        requests.packages.urllib3.disable_warnings()

    def fetch(window, top):
        r = s.post(f"{url}/{INDEX}/_search", json=body(window[0], window[1], a.exclude, top), timeout=60)
        r.raise_for_status()
        return parse_response(r.json())

    try:
        total1, rules1, levels1 = fetch(w1, a.top)
        text = [render("Baseline", w1[0], w1[1], total1, rules1, levels1, a.queue_level)]
        md = [render("Baseline", w1[0], w1[1], total1, rules1, levels1, a.queue_level, md=True)]
        if w2:
            # ask for many rules in the second window so that "disappeared" really means zero, not "below top N"
            total2, rules2, levels2 = fetch(w2, 2000)
            d1, d2 = days_between(*w1), days_between(*w2)
            rows, gone = compare(rules1, d1, rules2, d2)
            q1, q2 = queue_count(levels1, a.queue_level) / d1, queue_count(levels2, a.queue_level) / d2
            head = (f"After: {w2[0]:%Y-%m-%dT%H:%MZ} to {w2[1]:%Y-%m-%dT%H:%MZ} ({d2:.1f} d)\n"
                    f"  alerts per day {total1 / d1:.0f} -> {total2 / d2:.0f};  "
                    f"level >= {a.queue_level} per day {q1:.1f} -> {q2:.1f}")
            text += ["", head, f"  {'rule':<8} {'before/d':>9} {'after/d':>9} {'change%':>8}"]
            md += ["", head, "", "| rule | before per day | after per day | change % |", "|---|---|---|---|"]
            for rid, before, after, change in rows:
                text.append(f"  {rid:<8} {before:>9.1f} {after:>9.1f} {change:>8.0f}")
                md.append(f"| {rid} | {before:.1f} | {after:.1f} | {change:.0f} |")
            note = ("Rules with zero alerts after tuning (tuned OR broken, verify each with its test): "
                    + (", ".join(gone) if gone else "none"))
            text += ["", note]
            md += ["", note]
    except Exception as exc:  # network, auth, mapping
        print(f"query error: {exc}", file=sys.stderr)
        return 2

    print("\n".join(text))
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md) + "\n")
        print(f"\nMarkdown written to {a.markdown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

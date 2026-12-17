#!/usr/bin/env python3
"""
PRO-02 : Capstone engagement
Log readiness matrix from the Wazuh indexer (phase P1): for every host and every data type the
investigation needs, is there data, since when, and how fresh is it?

Why a second script next to PRO-01-acceptance-check.py:
  PRO-01 answers "does every host send something?" (acceptance of a deployment).
  This one answers "which QUESTIONS can I answer on which host, and from which date?"
  The output is the "telemetry start" table of the readiness report (handover row A5) and the
  data-availability column of the hunt plan in phase P3: a hunt can only say "nothing found" for
  the window in which the data type existed on that host (L1-03 insight 6.6).

What it measures and what it does not:
  It queries wazuh-alerts-*. That index holds only events that matched a rule with level >= log_alert_level
  (3 in the lab, L1-02 section 2.6). So:
    OK       at least --min-hits alerts of this data type in the window, newest one younger than --stale-hours
    STALE    data exists but the newest alert is older than --stale-hours (source went quiet?)
    MISSING  no alert of this data type in the window
  MISSING does not prove the host is not logging. It proves nothing ALERTABLE arrived. Confirm on the host
  (PRO-02-Get-HostLogReadiness.ps1) or in wazuh-archives-* if logall_json is on. The chapter calls this
  the three-layer check: generated on the host, collected by the agent, visible in the index.
  With --index wazuh-archives-* (archives enabled in L3-01, 21 days in the lab) the same matrix measures
  COLLECTION instead of alerting; run it against both and compare the two tables.
  "first" is the oldest alert INSIDE the window, so with --window-days smaller than the retention it is a
  lower bound, not the real start. Use --window-days equal to the hot retention for the report.

Where to run : SRV-LNX01 (10.10.10.30), allowed to reach the indexer on 9200 (L1-03). Python 3.9+, requests.
How to run   : export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=pro02_ro
               read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS        (never in the script or history)
               python3 PRO-02-log-readiness-check.py --matrix PRO-02-readiness-matrix-lab.csv \
                       --window-days 30 --stale-hours 24 --insecure --markdown readiness-matrix.md
               python3 PRO-02-log-readiness-check.py --selftest                 (no indexer needed)
Matrix       : CSV with header  hostname,datatype,query,required,question
               query    = Lucene query_string; {host} is replaced by the hostname
               required = yes | no   (a "no" row is reported but does not fail the run)
Exit code    : 0 every required row OK, 1 at least one required row STALE or MISSING, 2 query or input error.

Use the read-only engagement user pro02_ro (chapter section 3.2: read on wazuh-alerts-* and wazuh-archives-*,
created for this engagement and deleted at closure), not admin.
Written for Wazuh 4.14.x (wazuh-alerts-4.x-* indices; fields timestamp, agent.name, location,
data.win.system.channel, data.win.system.eventID, rule.groups). Not executed in the writing environment.
Sensitive data: the matrix and the output contain host names and the client's blind spots. Project evidence.
"""
import argparse
import csv
import os
import sys
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:  # selftest works without it
    requests = None

INDEX = "wazuh-alerts-*"


def parse_ts(value):
    """Accept 2028-01-23T06:10:00Z and Wazuh's 2028-01-23T06:10:00.118+0000."""
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def load_matrix(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for i, r in enumerate(csv.DictReader(fh), start=2):
            r = {k.strip(): (v or "").strip() for k, v in r.items() if k}
            if not r.get("hostname") or r["hostname"].startswith("#"):
                continue
            for col in ("datatype", "query"):
                if not r.get(col):
                    raise ValueError(f"line {i}: {col} is empty")
            r["query"] = r["query"].replace("{host}", r["hostname"])
            r["required"] = r.get("required", "yes").lower() != "no"
            rows.append(r)
    if not rows:
        raise ValueError("matrix has no rows")
    return rows


def body(query, gte):
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [
            {"query_string": {"query": query}},
            {"range": {"timestamp": {"gte": gte}}},
        ]}},
        "aggs": {"first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}},
    }


def run_query(session, url, query, gte):
    r = session.post(f"{url}/{INDEX}/_search", json=body(query, gte), timeout=60)
    r.raise_for_status()
    j = r.json()
    total = j.get("hits", {}).get("total", {})
    hits = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
    # a pattern that matches no index returns 0 hits and no error: the caller prints the index name so a typo is visible
    aggs = j.get("aggregations", {})
    first = aggs.get("first", {}).get("value_as_string")
    last = aggs.get("last", {}).get("value_as_string")
    return hits, (parse_ts(first) if first else None), (parse_ts(last) if last else None)


def classify(hits, last, now, min_hits, stale_hours):
    if hits < min_hits or last is None:
        return "MISSING"
    if now - last > timedelta(hours=stale_hours):
        return "STALE"
    return "OK"


def fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M") if ts else "-"


def summarize(results):
    """results: list of dicts with required/state -> (required rows, required OK, percent)."""
    req = [r for r in results if r["required"]]
    ok = sum(1 for r in req if r["state"] == "OK")
    pct = 100.0 * ok / len(req) if req else 0.0
    return len(req), ok, pct


def to_markdown(results, window_days, stale_hours, now):
    lines = ["| host | data type | question it answers | hits | first in window (UTC) | last (UTC) | state | required |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['hostname']} | {r['datatype']} | {r.get('question') or '–'} | {r['hits']} | "
                     f"{fmt(r['first'])} | {fmt(r['last'])} | {r['state']} | {'yes' if r['required'] else 'no'} |")
    n, ok, pct = summarize(results)
    lines.append("")
    lines.append(f"Window {window_days} d, stale after {stale_hours} h, run at {now:%Y-%m-%dT%H:%M:%SZ}. "
                 f"Required rows OK: {ok}/{n} = {pct:.1f} %. Source: {INDEX} (alerts only, level >= log_alert_level).")
    return "\n".join(lines) + "\n"


def selftest():
    now = datetime(2027, 9, 8, 6, 0, tzinfo=timezone.utc)
    assert parse_ts("2027-09-07T06:10:00.118+0000").microsecond == 118000
    assert classify(0, None, now, 1, 24) == "MISSING"
    assert classify(5, now - timedelta(hours=30), now, 1, 24) == "STALE"
    assert classify(5, now - timedelta(hours=2), now, 1, 24) == "OK"
    assert classify(2, now, now, 3, 24) == "MISSING"
    res = [{"required": True, "state": "OK"}, {"required": True, "state": "MISSING"},
           {"required": False, "state": "MISSING"}, {"required": True, "state": "OK"}]
    n, ok, pct = summarize(res)
    assert (n, ok) == (3, 2) and abs(pct - 66.666) < 0.01
    b = body('agent.name:"WS01"', "now-30d")
    assert b["aggs"]["first"]["min"]["field"] == "timestamp" and b["size"] == 0
    md = to_markdown([{"hostname": "WS01", "datatype": "sysmon", "question": "what ran", "hits": 9,
                       "first": now - timedelta(days=3), "last": now, "state": "OK", "required": True}], 30, 24, now)
    assert "| WS01 | sysmon | what ran | 9 | 2027-09-05 06:00 | 2027-09-08 06:00 | OK | yes |" in md
    print("selftest OK")
    return 0


def main():
    global INDEX
    ap = argparse.ArgumentParser(description="PRO-02 log readiness matrix from the Wazuh indexer")
    ap.add_argument("--matrix", help="CSV: hostname,datatype,query,required,question")
    ap.add_argument("--window-days", type=int, default=30, help="how far back to look (default 30 = hot retention of the lab)")
    ap.add_argument("--stale-hours", type=int, default=24, help="newest alert older than this -> STALE (default 24)")
    ap.add_argument("--min-hits", type=int, default=1, help="minimum alerts in the window (default 1)")
    ap.add_argument("--index", default=INDEX,
                    help="index pattern (default wazuh-alerts-*). With archives on (L3-01): wazuh-archives-* and a user allowed to read it")
    ap.add_argument("--markdown", help="write the matrix as a Markdown table to this file")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer TLS certificate (lab only)")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks without an indexer")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.matrix:
        ap.error("--matrix is required")
    if requests is None:
        print("pip install requests", file=sys.stderr)
        return 2
    try:
        rows = load_matrix(a.matrix)
    except (OSError, ValueError) as exc:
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

    INDEX = a.index
    now = datetime.now(timezone.utc)
    gte = f"now-{a.window_days}d"
    print(f"PRO-02 log readiness  index {INDEX}  window {a.window_days} d  stale {a.stale_hours} h  now {now:%Y-%m-%dT%H:%M:%SZ}")
    print(f"{'host':<10} {'data type':<22} {'state':<8} {'hits':>7}  {'first in window':<16}  {'last':<16}  req")
    results, error = [], False
    for row in rows:
        try:
            hits, first, last = run_query(s, url, row["query"], gte)
            state = classify(hits, last, now, a.min_hits, a.stale_hours)
        except Exception as exc:  # network, auth, mapping
            hits, first, last, state, error = 0, None, None, "ERROR", True
            print(f"{row['hostname']:<10} {row['datatype']:<22} ERROR    {exc}")
        results.append({**row, "hits": hits, "first": first, "last": last, "state": state})
        if state != "ERROR":
            print(f"{row['hostname']:<10} {row['datatype']:<22} {state:<8} {hits:>7}  {fmt(first):<16}  {fmt(last):<16}  "
                  f"{'yes' if row['required'] else 'no'}")

    n, ok, pct = summarize(results)
    bad = [f"{r['hostname']}/{r['datatype']}" for r in results if r["required"] and r["state"] != "OK"]
    print()
    print(f"Required rows OK: {ok}/{n} = {pct:.1f} %")
    if bad:
        print("Gaps to explain in the readiness report: " + ", ".join(bad))
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(results, a.window_days, a.stale_hours, now))
        print(f"Markdown table written to {a.markdown}")
    if error:
        return 2
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())

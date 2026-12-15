#!/usr/bin/env python3
"""
L3-07 : triage-time metrics for user-reported phishing, before and after automation (chapter section 4.4).

Input A (always works): CSV files with one row per REPORTED MESSAGE (a ticket or a TheHive alert):
  ref,reported_utc,ack_utc,verdict_utc,verdict,suggestion,reporters,shift
    reported_utc  first user report (mailbox arrival)       ISO 8601 UTC, e.g. 2027-08-17T09:41:12Z
    ack_utc       an analyst opened it                      ISO 8601 UTC
    verdict_utc   verdict written with evidence             ISO 8601 UTC
    verdict       TP | FP | BTP | SIM                       (SIM = internal simulation)
    suggestion    likely-malicious | needs-analyst | likely-benign | simulation | -   ("-" before automation)
    reporters     number of users who reported the same message
    shift         day | night
Input B (best effort): --thehive URL with TH_KEY in the environment exports the same columns from TheHive
alerts of type user-reported-phish. Field names for verdict times differ between TheHive versions (chapter 10.4);
check the exported CSV by hand before you trust the numbers.

Output: per file, n, TTA and TTT (median, mean, p90, max) in minutes, per shift, the reports-per-alert ratio,
and a suggestion-vs-verdict matrix. The line that matters most: "likely-benign but TP" must be 0.

Usage (SRV-LNX01 or SHUF01):
  python3 L3-07-triage-metrics.py --csv L3-07-phish-baseline.csv --csv L3-07-phish-after.csv
  TH_KEY=$(cat /etc/l307/thehive.key) python3 L3-07-triage-metrics.py --thehive http://hive01.corp.internal:9000 \
      --since 2027-08-02 --until 2027-08-28 --export after-from-thehive.csv
Standard library only. Python 3.10+.
"""
import argparse
import csv
import json
import os
import statistics
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s and s != "-" else None


def minutes(a, b):
    return (b - a).total_seconds() / 60 if a and b else None


def p90(v):
    if not v:
        return float("nan")
    s = sorted(v)
    k = max(0, int(round(0.9 * len(s) + 0.5)) - 1)
    return s[min(k, len(s) - 1)]


def line(label, v):
    if not v:
        return f"  {label:<10} n=0"
    return (f"  {label:<10} median {statistics.median(v):6.1f} | mean {statistics.mean(v):6.1f} | "
            f"p90 {p90(v):6.1f} | max {max(v):6.1f} min | n={len(v)}")


def report(path, rows):
    print(f"=== {os.path.basename(path)} ===")
    tta = [minutes(ts(r["reported_utc"]), ts(r["ack_utc"])) for r in rows]
    ttt = [minutes(ts(r["reported_utc"]), ts(r["verdict_utc"])) for r in rows]
    tta = [x for x in tta if x is not None]
    ttt = [x for x in ttt if x is not None]
    first = min(ts(r["reported_utc"]) for r in rows)
    last = max(ts(r["reported_utc"]) for r in rows)
    print(f"  window     {first:%Y-%m-%d} .. {last:%Y-%m-%d}   messages {len(rows)}   "
          f"user reports {sum(int(r.get('reporters') or 1) for r in rows)}")
    print(line("TTA", tta))
    print(line("TTT", ttt))
    by_shift = defaultdict(list)
    for r in rows:
        m = minutes(ts(r["reported_utc"]), ts(r["verdict_utc"]))
        if m is not None:
            by_shift[r.get("shift", "?")].append(m)
    for s in sorted(by_shift):
        print(line(f"TTT {s}", by_shift[s]))
    verdicts = Counter(r["verdict"] for r in rows)
    print("  verdicts   " + ", ".join(f"{k} {v}" for k, v in sorted(verdicts.items())))
    sug = [r for r in rows if r.get("suggestion", "-") not in ("-", "")]
    if sug:
        mat = Counter((r["suggestion"], r["verdict"]) for r in sug)
        print("  suggestion -> verdict")
        for (s, v), n in sorted(mat.items()):
            print(f"    {s:<17} -> {v:<4} {n}")
        danger = sum(n for (s, v), n in mat.items() if s == "likely-benign" and v == "TP")
        print(f"  likely-benign but TP : {danger}   (must be 0; every one is a near-miss to review)")
        mal_fp = sum(n for (s, v), n in mat.items() if s == "likely-malicious" and v in ("FP", "BTP"))
        print(f"  likely-malicious but FP/BTP : {mal_fp}   (costs analyst time, not safety)")
    print()


def from_thehive(url, key, since, until):
    q = {"query": [{"_name": "listAlert"},
                   {"_name": "filter", "_and": [{"_eq": {"_field": "type", "_value": "user-reported-phish"}},
                                                {"_between": {"_field": "date",
                                                              "_from": int(ts(since + "T00:00:00Z").timestamp() * 1000),
                                                              "_to": int(ts(until + "T00:00:00Z").timestamp() * 1000)}}]}]}
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/query", data=json.dumps(q).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        alerts = json.load(r)
    rows = []
    for a in alerts:
        cf = a.get("customFields") or {}
        if isinstance(cf, list):
            cf = {c.get("name"): c.get("value") for c in cf}
        iso = lambda ms: datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ms else "-"
        rows.append({"ref": a.get("sourceRef"), "reported_utc": iso(a.get("date")),
                     "ack_utc": iso(a.get("_updatedAt")),          # approximation: first update (chapter 10.4)
                     "verdict_utc": iso(a.get("_updatedAt")) if a.get("stage") == "Closed" or a.get("caseId") else "-",
                     "verdict": a.get("status", "?"), "suggestion": cf.get("l307-suggestion", "-"),
                     "reporters": cf.get("l307-reporters", 1), "shift": "?"})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", action="append", default=[])
    ap.add_argument("--thehive")
    ap.add_argument("--since")
    ap.add_argument("--until")
    ap.add_argument("--export")
    a = ap.parse_args()
    if a.thehive:
        key = os.environ.get("TH_KEY")
        if not (key and a.since and a.until):
            print("--thehive needs TH_KEY, --since and --until", file=sys.stderr)
            return 2
        rows = from_thehive(a.thehive, key, a.since, a.until)
        if a.export:
            with open(a.export, "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["ref"])
                w.writeheader()
                w.writerows(rows)
            print(f"exported {len(rows)} rows to {a.export}: CHECK verdict times by hand")
        if rows:
            report("thehive", rows)
    for p in a.csv:
        with open(p, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if rows:
            report(p, rows)
    if not a.csv and not a.thehive:
        ap.print_usage()
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

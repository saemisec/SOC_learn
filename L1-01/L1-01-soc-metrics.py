#!/usr/bin/env python3
"""L1-01 : SOC metrics from a ticket export.

Reads a CSV export of closed tickets and prints the operational metrics
discussed in chapter L1-01: verdict mix, per-rule quality, MTTA, MTTT,
MTTD, MTTC, MTTR and SLA breaches.

Usage (any host with Python 3.10+, e.g. SRV-LNX01):
    python3 L1-01-soc-metrics.py L1-01-sample-tickets.csv

Input columns (all timestamps ISO 8601 in UTC, e.g. 2026-12-01T22:44:20Z):
    ticket_id, severity (P1..P4), rule_id, rule_desc, host,
    first_activity_utc  earliest malicious activity found in the investigation (TP only)
    alert_utc           when the SIEM raised the alert
    ack_utc             when an analyst took ownership
    verdict_utc         when the triage verdict was recorded
    contained_utc       when the threat was contained (TP only)
    resolved_utc        when the ticket was resolved
    verdict             TP | FP | BTP
    escalated           yes | no
    analyst, shift

Definitions used here (definitions differ between organisations; state yours):
    MTTA = mean(ack - alert)                  acknowledge
    MTTT = mean(verdict - alert)              triage
    MTTD = mean(alert - first_activity)       detect, TP only
    MTTC = mean(contained - alert)            contain, TP only
    MTTR = mean(resolved - alert)             resolve, TP only

The SLA table below is the one designed in the chapter. It is an example,
not an industry standard. Change it to match the contract or the charter.
"""
from __future__ import annotations

import csv
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

# minutes: (acknowledge, triage verdict)
SLA_MIN = {"P1": (15, 30), "P2": (30, 60), "P3": (120, 240), "P4": (480, 1440)}


def ts(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def minutes(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return (end - start).total_seconds() / 60


def fmt(values: list[float]) -> str:
    if not values:
        return "n/a"
    return (f"mean {statistics.mean(values):7.1f} min | median {statistics.median(values):7.1f} min"
            f" | max {max(values):7.1f} min | n={len(values)}")


def main(path: str) -> int:
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        print("no tickets in file")
        return 1

    for row in rows:
        alert = ts(row["alert_utc"])
        row["_tta"] = minutes(alert, ts(row["ack_utc"]))
        row["_ttt"] = minutes(alert, ts(row["verdict_utc"]))
        row["_ttd"] = minutes(ts(row["first_activity_utc"]), alert)
        row["_ttc"] = minutes(alert, ts(row["contained_utc"]))
        row["_ttr"] = minutes(alert, ts(row["resolved_utc"]))

    total = len(rows)
    print(f"== Tickets: {total}  ({rows[0]['alert_utc'][:10]} .. {rows[-1]['alert_utc'][:10]}, UTC)")

    print("\n== Verdict mix")
    verdicts = Counter(r["verdict"] for r in rows)
    for verdict in ("TP", "BTP", "FP"):
        count = verdicts.get(verdict, 0)
        print(f"  {verdict:<4}{count:>3}  {100 * count / total:5.1f}%")
    escalated = sum(1 for r in rows if r["escalated"] == "yes")
    print(f"  escalated to Tier 2: {escalated} ({100 * escalated / total:.1f}%)")

    print("\n== Per rule (tuning candidates first)")
    per_rule: dict[str, Counter] = defaultdict(Counter)
    desc = {}
    for r in rows:
        per_rule[r["rule_id"]][r["verdict"]] += 1
        desc[r["rule_id"]] = r["rule_desc"]
    print(f"  {'rule':<7}{'n':>3}{'TP':>4}{'BTP':>5}{'FP':>4}  {'non-TP%':>7}  description")
    ordered = sorted(per_rule.items(),
                     key=lambda kv: (-(kv[1]["FP"] + kv[1]["BTP"]) / sum(kv[1].values()), -sum(kv[1].values())))
    for rule_id, c in ordered:
        n = sum(c.values())
        non_tp = 100 * (c["FP"] + c["BTP"]) / n
        print(f"  {rule_id:<7}{n:>3}{c['TP']:>4}{c['BTP']:>5}{c['FP']:>4}  {non_tp:6.1f}%  {desc[rule_id]}")

    print("\n== MTTA (alert -> acknowledge) by severity")
    for sev in sorted(SLA_MIN):
        print(f"  {sev}  {fmt([r['_tta'] for r in rows if r['severity'] == sev])}")

    print("\n== MTTA by shift")
    for shift in ("day", "evening", "night"):
        print(f"  {shift:<8}{fmt([r['_tta'] for r in rows if r['shift'] == shift])}")

    print("\n== MTTT (alert -> triage verdict), all tickets")
    print(f"  {fmt([r['_ttt'] for r in rows])}")

    tps = [r for r in rows if r["verdict"] == "TP"]
    print(f"\n== True positives only (n={len(tps)})")
    print(f"  MTTD (first activity -> alert)  {fmt([r['_ttd'] for r in tps if r['_ttd'] is not None])}")
    print(f"  MTTC (alert -> contained)       {fmt([r['_ttc'] for r in tps if r['_ttc'] is not None])}")
    print(f"  MTTR (alert -> resolved)        {fmt([r['_ttr'] for r in tps if r['_ttr'] is not None])}")

    print("\n== SLA breaches (ack / triage, minutes)")
    breaches = 0
    for r in rows:
        ack_sla, triage_sla = SLA_MIN[r["severity"]]
        problems = []
        if r["_tta"] is not None and r["_tta"] > ack_sla:
            problems.append(f"ack {r['_tta']:.0f} > {ack_sla}")
        if r["_ttt"] is not None and r["_ttt"] > triage_sla:
            problems.append(f"triage {r['_ttt']:.0f} > {triage_sla}")
        if problems:
            breaches += 1
            print(f"  {r['ticket_id']} {r['severity']} {r['verdict']:<3} shift={r['shift']:<8}"
                  f"{'; '.join(problems)}")
    print(f"  SLA compliance: {total - breaches}/{total} = {100 * (total - breaches) / total:.1f}%")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))

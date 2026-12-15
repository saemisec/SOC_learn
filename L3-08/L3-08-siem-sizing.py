#!/usr/bin/env python3
"""
L3-08 : SOC engineering and architecture
SIEM sizing calculator: from a log source matrix to EPS, GB per day, hot and cold storage.

Where to run : anywhere with Python 3.9+ (analyst workstation, SRV-LNX01). No network, no packages.
How to run   : python3 L3-08-siem-sizing.py --input L3-08-log-source-matrix.csv
               python3 L3-08-siem-sizing.py --input L3-08-log-source-matrix.csv --alerts-hot-days 30 --nodes 1
               python3 L3-08-siem-sizing.py --selftest
Input        : CSV with the columns source_id, wazuh_class, count, events_per_day_per_unit, event_kb,
               alert_ratio, archive (other columns are ignored). Lines starting with # are ignored.
Output       : one table per source, totals, hot storage, cold storage, and a comparison with the
               per-endpoint planning figures of the Wazuh 4.x documentation.
Exit code    : 0 ok, 2 input error.

The model, in plain words (chapter section 3.5):
  events per day      = count x events_per_day_per_unit
  EPS (average)       = events per day / 86400          peak EPS = average x --peak-factor
  raw GB per day      = events per day x event_kb / 1,000,000        (decimal GB; KB as stored in the index)
  alerts per day      = events per day x alert_ratio
  alert GB per day    = alerts per day x (event_kb + --alert-overhead-kb) / 1,000,000
  hot storage         = (alert GB x alerts_hot_days + archive GB x archives_hot_days) x (1 + replicas)
  disk to buy         = hot storage x (1 + growth) / watermark
  cold storage        = GB per day x (total_days - hot_days) x cold_factor      (one copy, snapshot repository)

Every default below is an assumption of the chapter, not a vendor value, except WAZUH_DOC_GB_90D.
The script has not been executed in the writing environment; the sample output in the chapter was
calculated by hand from the same formulas. Run --selftest first.
"""
import argparse
import csv
import sys

SECONDS_PER_DAY = 86400
KB_PER_GB = 1_000_000

# Wazuh 4.x documentation, "Wazuh indexer" installation page: storage for 90 days of alerts per endpoint.
# workstation 0.1 APS -> 1.5 GB, server 0.25 APS -> 3.7 GB, network device 0.5 APS -> 7.4 GB.
WAZUH_DOC_GB_90D = {"workstation": 1.5, "server": 3.7, "network": 7.4}


def load_sources(path):
    with open(path, newline="", encoding="utf-8") as fh:
        lines = [ln for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    rows = []
    for r in csv.DictReader(lines):
        rows.append({
            "id": r["source_id"].strip(),
            "cls": r.get("wazuh_class", "none").strip().lower(),
            "count": int(r["count"]),
            "epd": float(r["events_per_day_per_unit"]),
            "kb": float(r["event_kb"]),
            "ratio": float(r["alert_ratio"]),
            "archive": r["archive"].strip().lower() == "yes",
        })
    if not rows:
        raise ValueError("no data rows in " + path)
    return rows


def per_source(row, alert_overhead_kb):
    events = row["count"] * row["epd"]
    alerts = events * row["ratio"]
    raw_gb = events * row["kb"] / KB_PER_GB
    return {
        "id": row["id"],
        "cls": row["cls"],
        "count": row["count"],
        "epd": row["epd"],
        "events": events,
        "eps": events / SECONDS_PER_DAY,
        "raw_gb": raw_gb,
        "archive_gb": raw_gb if row["archive"] else 0.0,
        "alerts": alerts,
        "alert_gb": alerts * (row["kb"] + alert_overhead_kb) / KB_PER_GB,
    }


def totals(calc):
    keys = ("events", "eps", "raw_gb", "archive_gb", "alerts", "alert_gb")
    return {k: sum(c[k] for c in calc) for k in keys}


def storage(alert_gb, archive_gb, p):
    hot_alerts = alert_gb * p.alerts_hot_days * (1 + p.replicas)
    hot_archives = archive_gb * p.archives_hot_days * (1 + p.replicas)
    subtotal = hot_alerts + hot_archives
    required = subtotal * (1 + p.growth) / p.watermark
    cold_alerts = alert_gb * max(p.alerts_total_days - p.alerts_hot_days, 0) * p.cold_factor
    cold_archives = archive_gb * max(p.archives_total_days - p.archives_hot_days, 0) * p.cold_factor
    shards = (p.alerts_hot_days + p.archives_hot_days) * p.primaries * (1 + p.replicas)
    return {
        "hot_alerts": hot_alerts,
        "hot_archives": hot_archives,
        "subtotal": subtotal,
        "required": required,
        "per_node": required / p.nodes,
        "cold_alerts": cold_alerts,
        "cold_archives": cold_archives,
        "cold_total": cold_alerts + cold_archives,
        "shards": shards,
    }


def vendor_check(calc):
    units = {"workstation": 0, "server": 0, "network": 0}
    for c in calc:
        if c["cls"] in units:
            units[c["cls"]] += c["count"]
    gb = sum(units[k] * WAZUH_DOC_GB_90D[k] for k in units)
    return units, gb


def report(path, calc, p):
    t = totals(calc)
    s = storage(t["alert_gb"], t["archive_gb"], p)
    print(f"L3-08 SIEM sizing  (input: {path}, {len(calc)} sources)")
    print(f"{'source':<20}{'units':>6}{'ev/day/unit':>13}{'EPS':>9}{'raw GB/d':>10}{'alerts/d':>12}{'alert GB/d':>12}")
    for c in calc:
        print(f"{c['id']:<20}{c['count']:>6}{c['epd']:>13.0f}{c['eps']:>9.2f}{c['raw_gb']:>10.2f}"
              f"{c['alerts']:>12.0f}{c['alert_gb']:>12.2f}")
    print(f"{'TOTAL':<20}{'':>6}{'':>13}{t['eps']:>9.2f}{t['raw_gb']:>10.2f}{t['alerts']:>12.0f}{t['alert_gb']:>12.2f}")
    print(f"{'peak EPS (x' + format(p.peak_factor, '.1f') + ')':<39}{t['eps'] * p.peak_factor:>9.2f}")
    print(f"{'alerts per second':<39}{t['alerts'] / SECONDS_PER_DAY:>9.2f}")
    print(f"{'indexed GB per day (archives + alerts)':<39}{t['archive_gb'] + t['alert_gb']:>9.2f}")
    print()
    print(f"Hot storage (replicas={p.replicas})")
    print(f"  {'alerts    ' + str(p.alerts_hot_days) + ' d':<34}{s['hot_alerts']:>12.2f} GB")
    print(f"  {'archives  ' + str(p.archives_hot_days) + ' d':<34}{s['hot_archives']:>12.2f} GB")
    print(f"  {'subtotal':<34}{s['subtotal']:>12.2f} GB")
    label = f"+ growth {p.growth:.0%}, watermark {p.watermark:.0%}"
    print(f"  {label:<34}{s['required']:>12.2f} GB")
    print(f"  {'per data node (' + str(p.nodes) + ' nodes)':<34}{s['per_node']:>12.2f} GB")
    print(f"  {'shards on the hot tier':<34}{s['shards']:>12d}")
    print(f"Cold storage (factor {p.cold_factor:.2f}, single copy)")
    print(f"  {'alerts    day ' + str(p.alerts_hot_days + 1) + '-' + str(p.alerts_total_days):<34}{s['cold_alerts']:>12.2f} GB")
    print(f"  {'archives  day ' + str(p.archives_hot_days + 1) + '-' + str(p.archives_total_days):<34}{s['cold_archives']:>12.2f} GB")
    print(f"  {'total':<34}{s['cold_total']:>12.2f} GB")
    units, vendor_gb = vendor_check(calc)
    own_gb = t["alert_gb"] * 90
    print("Vendor quick check (Wazuh 4.x docs: alerts only, 90 d, no replica)")
    print(f"  {units['workstation']} workstations x 1.5 + {units['server']} servers x 3.7 + "
          f"{units['network']} network x 7.4 = {vendor_gb:.2f} GB")
    ratio = vendor_gb / own_gb if own_gb else 0.0
    print(f"  {'this model, same scope':<34}{own_gb:>12.2f} GB   (ratio {ratio:.2f})")
    return 0


def selftest():
    class P:  # minimal parameter set
        alerts_hot_days, archives_hot_days = 90, 30
        alerts_total_days, archives_total_days = 365, 180
        replicas, growth, watermark, cold_factor, primaries, nodes = 1, 0.20, 0.85, 0.60, 1, 3
    row = {"id": "x", "cls": "server", "count": 2, "epd": 43200.0, "kb": 1.0, "ratio": 0.5, "archive": True}
    c = per_source(row, 0.4)
    assert c["events"] == 86400 and abs(c["eps"] - 1.0) < 1e-9
    assert abs(c["raw_gb"] - 0.0864) < 1e-9 and c["alerts"] == 43200
    assert abs(c["alert_gb"] - 43200 * 1.4 / KB_PER_GB) < 1e-12
    s = storage(1.0, 2.0, P)
    assert abs(s["hot_alerts"] - 180.0) < 1e-9 and abs(s["hot_archives"] - 120.0) < 1e-9
    assert abs(s["required"] - 300.0 * 1.2 / 0.85) < 1e-9
    assert abs(s["cold_alerts"] - 165.0) < 1e-9 and abs(s["cold_archives"] - 180.0) < 1e-9
    assert s["shards"] == 240
    row2 = dict(row, archive=False)
    assert per_source(row2, 0.4)["archive_gb"] == 0.0
    units, gb = vendor_check([c])
    assert units["server"] == 2 and abs(gb - 7.4) < 1e-9
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L3-08 SIEM sizing from a log source matrix")
    ap.add_argument("--input", help="CSV log source matrix, e.g. L3-08-log-source-matrix.csv")
    ap.add_argument("--alert-overhead-kb", type=float, default=0.4, help="rule metadata added to an alert document (KB)")
    ap.add_argument("--peak-factor", type=float, default=3.0, help="peak EPS / average EPS")
    ap.add_argument("--alerts-hot-days", type=int, default=90)
    ap.add_argument("--alerts-total-days", type=int, default=365)
    ap.add_argument("--archives-hot-days", type=int, default=30)
    ap.add_argument("--archives-total-days", type=int, default=180)
    ap.add_argument("--replicas", type=int, default=1, help="replica shards on the hot tier")
    ap.add_argument("--primaries", type=int, default=1, help="primary shards per daily index")
    ap.add_argument("--nodes", type=int, default=3, help="indexer data nodes")
    ap.add_argument("--growth", type=float, default=0.20, help="planned growth of the data volume")
    ap.add_argument("--watermark", type=float, default=0.85, help="keep disk usage below this share (low watermark)")
    ap.add_argument("--cold-factor", type=float, default=0.60, help="size of a cold copy / size of the hot primary")
    ap.add_argument("--selftest", action="store_true")
    p = ap.parse_args()
    if p.selftest:
        return selftest()
    if not p.input:
        ap.error("--input is required (or use --selftest)")
    try:
        rows = load_sources(p.input)
    except (OSError, KeyError, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    calc = [per_source(r, p.alert_overhead_kb) for r in rows]
    return report(p.input, calc, p)


if __name__ == "__main__":
    sys.exit(main())

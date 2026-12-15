#!/usr/bin/env python3
"""
L2-11-tz-normalize.py : normalize a mixed-time-zone timeline to UTC (L2-11, ticket T-2112).

Why : sources show time in different zones (Wazuh JSON in UTC, Wazuh dashboard in browser time,
Event Viewer CSV in server local time, MikroTik syslog in router local time without a year,
badge systems in local time). Putting them side by side without conversion produces fake gaps.

Input CSV (header required):
    source,time_raw,tz,event[,evidence]
  source   : free text, e.g. "C-RTR01 syslog"
  time_raw : the timestamp exactly as the source shows it
  tz       : zone of time_raw if it has no offset : IANA name (Asia/Tehran, Asia/Dubai, UTC)
             or a fixed offset (+03:30, -05:00). Ignored when time_raw carries Z or an offset,
             but a warning is printed if the two disagree.
  event    : free text
  evidence : optional evidence item, e.g. E-006

Supported time_raw formats:
  2027-03-08T07:12:40.9921045Z        ISO 8601 with Z (7-digit fractions are truncated to 6)
  2027-03-08T07:12:41.118+0000        ISO 8601 with offset
  2027-03-08 10:42:40                 naive date-time, zone from the tz column
  3/8/2027 10:42:40 AM                US format (Event Viewer CSV), zone from the tz column
  Mar  8 10:38:05                     syslog without year : needs --year
  Mar 8, 2027 @ 10:42:40.992          Wazuh / OpenSearch Dashboards display format

Output CSV columns:
  time_utc,source,time_raw,tz_used,event,evidence

Usage (any host with Python 3.9+; on Windows install the tzdata package first : py -m pip install tzdata):
  python3 L2-11-tz-normalize.py T-2112-raw.csv T-2112-utc.csv --year 2027
Confirm : the 4663 row from the Event Viewer CSV (3/8/2027 10:42:40 AM, Asia/Tehran) must become
2027-03-08T07:12:40Z, the same second as the Wazuh JSON systemTime.

Not executed in the writing environment. Test with the T-2112 sample rows first.
"""

import argparse
import csv
import re
import sys
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Python < 3.9
    sys.exit("Python 3.9+ is required (zoneinfo).")

OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
ISO_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$")
DASHBOARD_RE = re.compile(r"^([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) @ (\d{2}:\d{2}:\d{2})(\.\d+)?$")


def parse_zone(tz_text):
    """Return a tzinfo for an IANA name or a fixed offset like +03:30."""
    tz_text = (tz_text or "").strip()
    if not tz_text:
        return None
    if tz_text.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    m = OFFSET_RE.match(tz_text)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
        return timezone(sign * delta)
    return ZoneInfo(tz_text)


def parse_time(raw, zone, year):
    """Return (aware datetime, note). note says which zone was used."""
    raw = raw.strip()

    # ISO 8601 with Z or explicit offset
    iso = ISO_FRACTION_RE.sub(r"\1", raw)
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso)
    dt = None
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        dt = None
    if dt is not None:
        if dt.tzinfo is not None:
            return dt, "embedded offset"
        if zone is None:
            raise ValueError("naive ISO time and no tz given")
        return dt.replace(tzinfo=zone), "tz column"

    # US format from Event Viewer CSV
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
        try:
            dt = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        if zone is None:
            raise ValueError("US-format time needs a tz")
        return dt.replace(tzinfo=zone), "tz column"

    # Wazuh / OpenSearch Dashboards display
    m = DASHBOARD_RE.match(raw)
    if m:
        frac = (m.group(5) or ".0")[:7]
        dt = datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)} {m.group(4)}{frac}", "%b %d %Y %H:%M:%S.%f")
        if zone is None:
            raise ValueError("dashboard time is shown in browser zone; give the browser tz")
        return dt.replace(tzinfo=zone), "tz column (browser zone)"

    # syslog without year
    m = SYSLOG_RE.match(raw)
    if m:
        if year is None:
            raise ValueError("syslog time without year; use --year")
        if zone is None:
            raise ValueError("syslog time without zone; give the device tz")
        dt = datetime.strptime(f"{m.group(1)} {m.group(2)} {year} {m.group(3)}", "%b %d %Y %H:%M:%S")
        return dt.replace(tzinfo=zone), f"tz column, year {year} assumed"

    raise ValueError(f"unsupported time format: {raw!r}")


def main():
    ap = argparse.ArgumentParser(description="Normalize a mixed-time-zone timeline CSV to UTC.")
    ap.add_argument("infile")
    ap.add_argument("outfile")
    ap.add_argument("--year", type=int, help="year for syslog lines that have none")
    args = ap.parse_args()

    rows_out, errors = [], 0
    with open(args.infile, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        missing = {"source", "time_raw", "tz", "event"} - set(reader.fieldnames or [])
        if missing:
            sys.exit(f"missing columns: {', '.join(sorted(missing))}")
        for n, row in enumerate(reader, start=2):
            try:
                zone = parse_zone(row.get("tz"))
                dt, note = parse_time(row["time_raw"], zone, args.year)
                if note == "embedded offset" and zone is not None:
                    probe = dt.astimezone(zone).utcoffset()
                    if probe != dt.utcoffset():
                        print(f"line {n}: note: time carries offset {dt.utcoffset()}, tz column says {row.get('tz')}; "
                              f"embedded offset used", file=sys.stderr)
                utc = dt.astimezone(timezone.utc)
                rows_out.append({
                    "time_utc": utc.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                    "source": row["source"],
                    "time_raw": row["time_raw"],
                    "tz_used": f"{row.get('tz') or '-'} ({note})",
                    "event": row["event"],
                    "evidence": row.get("evidence") or "-",
                })
            except Exception as exc:  # report and continue
                errors += 1
                print(f"line {n}: ERROR {exc}", file=sys.stderr)

    rows_out.sort(key=lambda r: r["time_utc"])
    with open(args.outfile, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["time_utc", "source", "time_raw", "tz_used", "event", "evidence"])
        writer.writeheader()
        writer.writerows(rows_out)

    print(f"rows written: {len(rows_out)}  errors: {errors}  -> {args.outfile}")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()

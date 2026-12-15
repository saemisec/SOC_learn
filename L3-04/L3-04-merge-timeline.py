#!/usr/bin/env python3
"""
L3-04 : DFIR at enterprise scale - merge several tools' output into ONE normalised, time-sorted timeline.

Chapter section 3.7. Each DFIR tool speaks its own dialect:
  - Hayabusa dfir-timeline CSV (standard profile): Timestamp, Computer, Channel, EventID, Level, RecordID,
    RuleTitle, Details, ...
  - Chainsaw hunt --csv (one CSV per detection group, in the output directory): timestamp, detections,
    "Event.System.Computer", ... (column names vary by mapping; we look them up case-insensitively)
  - plaso psort -o dynamic CSV: datetime, timestamp_desc, source, source_long, message, ... , host, ...
  - Velociraptor rows exported as CSV from a notebook (any artifact): we read a timestamp column and a message
    column that YOU name with --vr-time-col / --vr-msg-col, because artifacts differ.

This script does NOT parse EVTX or disks. It is the glue AFTER the tools have run (BASE-04's rule: glue, don't
compete with Hayabusa/plaso). Output: one CSV sorted by UTC time with columns
    utc, host, source_tool, kind, detail, extra
plus an optional --from/--to window and a --host filter, so the super-timeline fits on a screen.

Everything is normalised to UTC. Tell the script the input's zone with --assume-tz if a tool wrote local time
without an offset (Hayabusa default is LOCAL time unless you ran it with -U/--utc; plaso dynamic defaults to UTC).
Getting this wrong is the classic super-timeline mistake (chapter section 5): a one-hour shift that invents or
hides causality.

Python 3.8+ standard library only. Run --selftest first. Not executed in the writing environment.
"""
from __future__ import annotations
import argparse
import csv
import glob
import os
import sys
from datetime import datetime, timezone, timedelta

FIELDS = ["utc", "host", "source_tool", "kind", "detail", "extra"]


# ----------------------------- time parsing -----------------------------

def parse_time(s: str, assume_tz: timedelta | None) -> datetime | None:
    """Parse the many timestamp shapes these tools emit. Return an aware UTC datetime, or None."""
    if s is None:
        return None
    s = s.strip().strip('"')
    if not s or s.lower() in ("-", "n/a", "null"):
        return None
    # normalise a trailing Z and a space-separated date/time
    t = s.replace("Z", "+00:00")
    if len(t) >= 11 and t[10] == " ":
        t = t[:10] + "T" + t[11:]
    # plaso dynamic sometimes writes "2027-06-17T09:05:12.123456+00:00" already ISO; try ISO first
    dt = None
    try:
        dt = datetime.fromisoformat(t)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                    "%m/%d/%Y %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                dt = datetime.strptime(t, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(assume_tz) if assume_tz is not None else timezone.utc)
    return dt.astimezone(timezone.utc)


def tz_offset(spec: str | None) -> timedelta | None:
    """'+03:30' / '-05:00' / 'UTC' / None -> timedelta or None (None means UTC)."""
    if spec is None or spec.upper() == "UTC":
        return None
    sign = 1
    if spec[0] in "+-":
        sign = -1 if spec[0] == "-" else 1
        spec = spec[1:]
    hh, _, mm = spec.partition(":")
    return timedelta(hours=sign * int(hh), minutes=sign * int(mm or 0))


def ci_get(row: dict, *names: str) -> str:
    """Case-insensitive column lookup; returns the first that exists, else ''."""
    lower = {k.lower(): v for k, v in row.items() if k}
    for n in names:
        if n.lower() in lower and lower[n.lower()] not in (None, ""):
            return lower[n.lower()]
    return ""


# ----------------------------- readers -----------------------------

def read_csv_rows(path: str):
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        yield from csv.DictReader(fh)


def from_hayabusa(path, assume_tz):
    for r in read_csv_rows(path):
        dt = parse_time(ci_get(r, "Timestamp"), assume_tz)
        if not dt:
            continue
        yield dict(utc=dt, host=ci_get(r, "Computer"), source_tool="hayabusa",
                   kind=ci_get(r, "Level") + "/" + ci_get(r, "RuleTitle"),
                   detail=ci_get(r, "Details"),
                   extra="ch=%s eid=%s rec=%s" % (ci_get(r, "Channel"), ci_get(r, "EventID"), ci_get(r, "RecordID")))


def from_chainsaw(path, assume_tz):
    for r in read_csv_rows(path):
        dt = parse_time(ci_get(r, "timestamp", "Event.System.TimeCreated", "_time"), assume_tz)
        if not dt:
            continue
        yield dict(utc=dt, host=ci_get(r, "computer", "Event.System.Computer", "Computer"),
                   source_tool="chainsaw",
                   kind=ci_get(r, "detections", "name", "title", "group"),
                   detail=ci_get(r, "Event.System.EventID", "event_id") + " " + ci_get(r, "count", ""),
                   extra=os.path.basename(path))


def from_plaso(path, assume_tz):
    for r in read_csv_rows(path):
        dt = parse_time(ci_get(r, "datetime", "date", "timestamp"), assume_tz)
        if not dt:
            continue
        yield dict(utc=dt, host=ci_get(r, "host", "hostname"),
                   source_tool="plaso",
                   kind=ci_get(r, "timestamp_desc", "macb") + "/" + ci_get(r, "source", "source_short"),
                   detail=ci_get(r, "message", "display_name"),
                   extra=ci_get(r, "source_long", "parser"))


def from_velociraptor(path, assume_tz, time_col, msg_col, host_col):
    for r in read_csv_rows(path):
        dt = parse_time(ci_get(r, time_col), assume_tz)
        if not dt:
            continue
        yield dict(utc=dt, host=ci_get(r, host_col) if host_col else "",
                   source_tool="velociraptor",
                   kind=os.path.basename(path).replace(".csv", ""),
                   detail=ci_get(r, msg_col),
                   extra="")


READERS = {"hayabusa": from_hayabusa, "chainsaw": from_chainsaw, "plaso": from_plaso}


# ----------------------------- main -----------------------------

def collect(args):
    rows = []
    for spec in args.input:
        tool, _, pattern = spec.partition(":")
        if not pattern:
            sys.exit("bad --input %r, expected tool:path (hayabusa|chainsaw|plaso|velo)" % spec)
        tz = tz_offset(args.assume_tz.get(tool) if isinstance(args.assume_tz, dict) else args.assume_tz)
        paths = sorted(glob.glob(pattern))
        if not paths:
            print("[!] no files match %r" % pattern, file=sys.stderr)
        for p in paths:
            if tool == "velo":
                gen = from_velociraptor(p, tz, args.vr_time_col, args.vr_msg_col, args.vr_host_col)
            elif tool in READERS:
                gen = READERS[tool](p, tz)
            else:
                sys.exit("unknown tool %r in --input" % tool)
            for row in gen:
                rows.append(row)
    return rows


def window_filter(rows, args):
    lo = parse_time(args.from_, None) if args.from_ else None
    hi = parse_time(args.to, None) if args.to else None
    hosts = {h.lower() for h in args.host} if args.host else None
    out = []
    for r in rows:
        if lo and r["utc"] < lo:
            continue
        if hi and r["utc"] > hi:
            continue
        if hosts and r["host"].lower() not in hosts:
            continue
        out.append(r)
    return out


def write_out(rows, fh):
    rows.sort(key=lambda r: r["utc"])
    w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        r = dict(r)
        r["utc"] = r["utc"].strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        w.writerow(r)


def selftest():
    assert parse_time("2027-06-17T09:05:12Z", None).hour == 9
    assert parse_time("2027-06-17 09:05:12", tz_offset("+03:30")).hour == 5  # 09:05 +03:30 -> 05:35 UTC
    assert parse_time("2027-06-17 09:05:12", tz_offset("+03:30")).minute == 35
    assert parse_time("06/17/2027 09:05:12", None).day == 17
    assert parse_time("-", None) is None
    assert ci_get({"Computer": "WS02"}, "computer") == "WS02"
    assert tz_offset("UTC") is None and tz_offset("-05:00") == timedelta(hours=-5)
    # ordering + window
    import io
    rs = [dict(utc=parse_time("2027-06-17T10:00:00Z", None), host="WS01", source_tool="t", kind="k", detail="b", extra=""),
          dict(utc=parse_time("2027-06-17T09:00:00Z", None), host="WS02", source_tool="t", kind="k", detail="a", extra="")]
    buf = io.StringIO(); write_out(rs, buf)
    body = buf.getvalue().splitlines()
    assert body[1].startswith("2027-06-17T09:00:00") and "WS02" in body[1], body
    f = window_filter(rs, argparse.Namespace(from_="2027-06-17T09:30:00Z", to=None, host=["ws01"]))
    assert len(f) == 1 and f[0]["host"] == "WS01"
    print("selftest OK")


def main():
    ap = argparse.ArgumentParser(description="L3-04 merge DFIR tool output into one UTC timeline")
    ap.add_argument("--input", "-i", action="append", default=[],
                    help="tool:glob, repeatable. tool in {hayabusa,chainsaw,plaso,velo}. "
                         "e.g. -i hayabusa:out/*hayabusa.csv -i plaso:out/ws02.csv -i velo:out/*.csv")
    ap.add_argument("--assume-tz", default="UTC",
                    help="offset to assume for inputs that lack one, e.g. +03:30 (default UTC). "
                         "Hayabusa default output is LOCAL time unless you ran it with -U.")
    ap.add_argument("--vr-time-col", default="Mtime", help="velo: timestamp column name")
    ap.add_argument("--vr-msg-col", default="OSPath", help="velo: message column name")
    ap.add_argument("--vr-host-col", default="", help="velo: host column name (often added in the notebook)")
    ap.add_argument("--from", dest="from_", help="only events at/after this UTC time")
    ap.add_argument("--to", help="only events at/before this UTC time")
    ap.add_argument("--host", action="append", default=[], help="keep only these hosts (repeatable)")
    ap.add_argument("--out", "-o", default="-", help="output CSV (default stdout)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest(); return
    if not args.input:
        ap.error("need at least one --input")
    rows = window_filter(collect(args), args)
    if args.out == "-":
        write_out(rows, sys.stdout)
    else:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            write_out(rows, fh)
        print("[*] wrote %d rows to %s" % (len(rows), args.out), file=sys.stderr)


if __name__ == "__main__":
    main()

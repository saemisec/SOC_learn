#!/usr/bin/env python3
"""
L2-02 : Windows forensics
Merge the CSV output of Eric Zimmerman's tools (written by L2-02-Invoke-EZParse.ps1) into ONE
mini-timeline CSV, limited to a time window and, optionally, to keywords. Open the result in Timeline Explorer.

Why a mini-timeline and not a super timeline: a super timeline (plaso, L3-04) holds every timestamp of the disk,
millions of rows. A mini-timeline holds the artifacts that answer one question. For "did X run, when, by whom",
it is a few hundred rows that a human can read.

Where : SRV-LNX01 (10.10.10.30), Python 3.8+, standard library only. Also runs on Windows with Python.
Usage :
  python3 L2-02-merge-timeline.py <parsed dir> <output csv> --start 2027-01-18T08:30:00 --end 2027-01-18T10:30:00 \
          [--keyword bonuscalc --keyword q4_bonus] [--host WS01] [--no-logons]

Columns of the output:
  TimeUtc     ISO 8601, UTC, as written by the tool (EZ tools write UTC)
  Source      tool / artifact family (Prefetch, Amcache, Shimcache, MFT, UsnJrnl, EventLog, Registry, ShellBags,
              LNK, JumpList, SRUM, PCA)
  TimeMeaning what this timestamp means. Read this column before drawing any conclusion: a Shimcache time is
              the file's modification time, an Amcache time is a key write time, a SRUM time is the end of a
              collection interval. None of them is "execution time" unless this column says so.
  Path        file, folder or key
  User        user or SID when the artifact has one, else "-"
  Detail      the remaining useful fields
  SourceFile  the CSV the row came from (for the evidence reference in the report)

Keyword filter: a row is kept if any field contains any keyword (case-insensitive). Logon events
(4624, 4634, 4647, 4648, 4800, 4801), log-clearing events (1102, 104) and session events from
TerminalServices-LocalSessionManager/Operational (21, 23, 24, 25) inside the window are always kept,
because "who was logged on" is half of the question. --no-logons disables that.

Column names differ between tool versions. Every lookup tries several names and the script prints which
sources it found and how many rows each gave. A source with 0 rows is a question, not a proof.

Evidence is CONFIDENTIAL. The output contains user names and file paths.
Not executed in the writing environment. Read it before the first run. Exit code 0 on success, 2 on bad arguments.
"""
import argparse
import csv
import glob
import os
import re
import sys
from datetime import datetime, timezone

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?")
LOGON_IDS = {"4624", "4634", "4647", "4648", "4800", "4801", "1102", "104"}
# Session events from TerminalServices-LocalSessionManager/Operational (console and RDP sessions).
# Kept by channel, because the same numbers mean other things in other channels (e.g. Sysmon 23 = FileDelete).
LSM_IDS = {"21", "23", "24", "25"}


def parse_ts(value):
    """Return (datetime UTC, normalized string) or (None, None). Accepts EZ formats and ISO 8601."""
    if not value:
        return None, None
    m = TS_RE.search(str(value))
    if not m:
        return None, None
    frac = (m.group(3) or "")[:7]
    try:
        dt = datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None, None
    if dt.year < 1990:          # 1601 / 1970 placeholders
        return None, None
    return dt, f"{m.group(1)}T{m.group(2)}{frac}Z"


def col(row, *names):
    """First non-empty value among candidate column names (case-insensitive)."""
    lower = {k.lower(): k for k in row.keys() if k}
    for n in names:
        k = lower.get(n.lower())
        if k is not None and row[k] not in (None, ""):
            return row[k]
    return ""


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        yield from csv.DictReader(fh)


def files(base, pattern):
    return sorted(glob.glob(os.path.join(base, "**", pattern), recursive=True))


class Merger:
    def __init__(self, start, end, keywords, keep_logons):
        self.start, self.end = start, end
        self.keywords = [k.lower() for k in keywords]
        self.keep_logons = keep_logons
        self.rows = []
        self.counts = {}

    def add(self, source, ts_value, meaning, path, user, detail, srcfile, force=False):
        dt, norm = parse_ts(ts_value)
        if dt is None or dt < self.start or dt > self.end:
            return
        rec = {"TimeUtc": norm, "Source": source, "TimeMeaning": meaning, "Path": path or "-",
               "User": user or "-", "Detail": detail or "-", "SourceFile": os.path.basename(srcfile)}
        if self.keywords and not force:
            blob = " ".join(rec.values()).lower()
            if not any(k in blob for k in self.keywords):
                return
        self.rows.append(rec)
        self.counts[source] = self.counts.get(source, 0) + 1


def collect(m, base):
    found = []

    # Prefetch: timeline file has one row per stored run time; main file gives first-run estimate.
    for f in files(base, "*PECmd_Output_Timeline.csv"):
        found.append(f)
        for r in read_csv(f):
            m.add("Prefetch", col(r, "RunTime"), "execution (one of the last 8 run times)",
                  col(r, "ExecutableName"), "-", "run time stored inside the .pf", f)
    for f in [x for x in files(base, "*PECmd_Output.csv")]:
        found.append(f)
        for r in read_csv(f):
            exe = col(r, "ExecutableName")
            det = f"RunCount={col(r, 'RunCount')} Hash={col(r, 'Hash')} pf={col(r, 'SourceFilename')}"
            m.add("Prefetch", col(r, "SourceCreated"), ".pf file created (about 10 s after the FIRST run still on record)",
                  exe, "-", det, f)

    # Amcache
    for f in files(base, "*FileEntries.csv"):
        found.append(f)
        for r in read_csv(f):
            det = (f"SHA1={col(r, 'SHA1')} Product={col(r, 'ProductName')} Publisher={col(r, 'Publisher')} "
                   f"OrigName={col(r, 'OriginalFileName')} LinkDate={col(r, 'LinkDate')} Size={col(r, 'Size')}")
            m.add("Amcache", col(r, "FileKeyLastWriteTimestamp", "KeyLastWriteTimestamp"),
                  "registry key last write (presence; NOT proof of execution)",
                  col(r, "FullPath", "Path"), "-", det, f)

    # Shimcache
    for f in files(base, "*AppCompatCache*.csv"):
        found.append(f)
        for r in read_csv(f):
            det = f"Position={col(r, 'CacheEntryPosition')} Executed={col(r, 'Executed')} ControlSet={col(r, 'ControlSet')}"
            m.add("Shimcache", col(r, "LastModifiedTimeUTC"), "file $SI last-modified time (NOT execution time)",
                  col(r, "Path"), "-", det, f)

    # $MFT
    for f in files(base, "MFT.csv"):
        found.append(f)
        for r in read_csv(f):
            parent = col(r, "ParentPath")
            name = col(r, "FileName")
            path = f"{parent}\\{name}" if parent else name
            det = (f"InUse={col(r, 'InUse')} Entry={col(r, 'EntryNumber')}-{col(r, 'SequenceNumber')} "
                   f"Size={col(r, 'FileSize')} SI<FN={col(r, 'SI<FN')} uSecZeros={col(r, 'uSecZeros')} "
                   f"Zone={col(r, 'ZoneIdContents')[:160]}")
            m.add("MFT", col(r, "Created0x10"), "$SI created", path, "-", det, f)
            m.add("MFT", col(r, "Created0x30"), "$FN created", path, "-", det, f)
            m.add("MFT", col(r, "LastModified0x10"), "$SI modified (content)", path, "-", det, f)

    # USN journal
    for f in files(base, "UsnJrnl_J.csv"):
        found.append(f)
        for r in read_csv(f):
            parent = col(r, "ParentPath")
            name = col(r, "Name")
            m.add("UsnJrnl", col(r, "UpdateTimestamp"), "file-system change",
                  f"{parent}\\{name}" if parent else name, "-",
                  f"Reasons={col(r, 'UpdateReasons')} Entry={col(r, 'EntryNumber')}-{col(r, 'SequenceNumber')}", f)

    # Event logs
    for f in files(base, "evtx.csv"):
        found.append(f)
        for r in read_csv(f):
            eid = col(r, "EventId")
            payload = " | ".join(x for x in (col(r, "PayloadData1"), col(r, "PayloadData2"), col(r, "PayloadData3"),
                                             col(r, "PayloadData4"), col(r, "PayloadData5"), col(r, "PayloadData6")) if x)
            det = f"EventId={eid} {col(r, 'MapDescription')} | {payload} | {col(r, 'ExecutableInfo')}"
            channel = col(r, "Channel")
            force = m.keep_logons and (eid in LOGON_IDS or ("LocalSessionManager" in channel and eid in LSM_IDS))
            m.add("EventLog", col(r, "TimeCreated"), f"event written ({channel})",
                  col(r, "ExecutableInfo") or col(r, "Computer"), col(r, "UserName"), det, f, force=force)

    # Registry batch output (UserAssist, BAM, RecentDocs, RunMRU, ...)
    for f in files(base, "*RECmd_Batch*Output.csv"):
        found.append(f)
        for r in read_csv(f):
            hive = col(r, "HivePath")
            det = f"{col(r, 'Category')} | {col(r, 'Description')} | {col(r, 'ValueData')} | {col(r, 'ValueData2')} | {col(r, 'ValueData3')}"
            name = col(r, "ValueName") or col(r, "KeyPath")
            m.add("Registry", col(r, "LastWriteTimestamp"), "key last write (whole key, not this value)",
                  name, hive, det, f)
            # UserAssist "last executed" and BAM times live in the value data. Take the first timestamp found.
            for vd in (col(r, "ValueData2"), col(r, "ValueData3"), col(r, "ValueData")):
                if parse_ts(vd)[0]:
                    m.add("Registry", vd, f"time from value data ({col(r, 'Description')})", name, hive, det, f)
                    break

    # ShellBags
    for f in files(base, "*.csv"):
        if os.sep + "SBECmd" + os.sep not in f:
            continue
        found.append(f)
        for r in read_csv(f):
            p = col(r, "AbsolutePath")
            m.add("ShellBags", col(r, "FirstInteracted"), "folder first interacted (this user)", p, "-", col(r, "ShellType"), f)
            m.add("ShellBags", col(r, "LastInteracted"), "folder last interacted (this user)", p, "-", col(r, "ShellType"), f)

    # LNK
    for f in files(base, "*LECmd_Output.csv"):
        found.append(f)
        for r in read_csv(f):
            p = col(r, "LocalPath", "TargetIDAbsolutePath", "NetworkPath")
            det = f"lnk={col(r, 'SourceFile')} Machine={col(r, 'MachineID')} TargetCreated={col(r, 'TargetCreated')}"
            m.add("LNK", col(r, "SourceCreated"), ".lnk created (first open of the target)", p, "-", det, f)
            m.add("LNK", col(r, "SourceModified"), ".lnk modified (last open of the target)", p, "-", det, f)

    # Jump lists
    for f in files(base, "*AutomaticDestinations.csv"):
        found.append(f)
        for r in read_csv(f):
            p = col(r, "Path", "LocalPath")
            det = f"App={col(r, 'AppIdDescription', 'AppId')} jl={col(r, 'SourceFile')}"
            m.add("JumpList", col(r, "LastModified", "SourceModified"), "jump list entry last used", p, "-", det, f)

    # SRUM
    for f in files(base, "*SrumECmd_*_Output.csv"):
        found.append(f)
        table = os.path.basename(f).split("SrumECmd_")[-1].replace("_Output.csv", "")
        for r in read_csv(f):
            det = (f"table={table} sent={col(r, 'BytesSent')} recv={col(r, 'BytesReceived')} "
                   f"fg={col(r, 'ForegroundCycleTime')} bg={col(r, 'BackgroundCycleTime')}")
            m.add("SRUM", col(r, "Timestamp"), "end of SRUM interval (about hourly), not execution time",
                  col(r, "ExeInfo"), col(r, "UserName") or col(r, "Sid"), det, f)

    # PCA
    for f in files(base, "pca.csv"):
        found.append(f)
        for r in read_csv(f):
            m.add("PCA", col(r, "TimeUtc"), "launch through Explorer (PcaSvc)", col(r, "Path"), "-",
                  f"{col(r, 'SourceFile')} type={col(r, 'RecordType')} {col(r, 'ProductName')} {col(r, 'Message')}", f)
    return found


def main():
    ap = argparse.ArgumentParser(description="L2-02 mini-timeline from EZ tools CSV output")
    ap.add_argument("parsed_dir")
    ap.add_argument("output_csv")
    ap.add_argument("--start", required=True, help="UTC, e.g. 2027-01-18T08:30:00")
    ap.add_argument("--end", required=True, help="UTC, e.g. 2027-01-18T10:30:00")
    ap.add_argument("--keyword", action="append", default=[], help="repeatable, case-insensitive")
    ap.add_argument("--host", default="-", help="host name written into the summary")
    ap.add_argument("--no-logons", action="store_true", help="do not force-keep logon / log-clear events")
    a = ap.parse_args()

    start, _ = parse_ts(a.start)
    end, _ = parse_ts(a.end)
    if not start or not end or end <= start:
        print("ERROR: --start and --end must be valid UTC times and end > start", file=sys.stderr)
        return 2
    if not os.path.isdir(a.parsed_dir):
        print(f"ERROR: not a directory: {a.parsed_dir}", file=sys.stderr)
        return 2

    m = Merger(start, end, a.keyword, not a.no_logons)
    found = collect(m, a.parsed_dir)
    m.rows.sort(key=lambda r: (r["TimeUtc"], r["Source"]))

    fields = ["TimeUtc", "Source", "TimeMeaning", "Path", "User", "Detail", "SourceFile"]
    with open(a.output_csv, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(m.rows)

    print(f"host {a.host}  window {a.start} .. {a.end}  keywords {a.keyword or '-'}")
    print(f"input CSV files read: {len(found)}")
    for src in ("Prefetch", "Amcache", "Shimcache", "MFT", "UsnJrnl", "EventLog", "Registry",
                "ShellBags", "LNK", "JumpList", "SRUM", "PCA"):
        print(f"  {src:<10} {m.counts.get(src, 0):>6} rows")
    print(f"written: {a.output_csv} ({len(m.rows)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

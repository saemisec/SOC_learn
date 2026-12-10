#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts
evtx2json - convert a Windows .evtx file to flat JSON Lines and (optionally) count logon types.

Read-only. It never modifies the input file. Work on a COPY of the evidence, never on the
original, and record the SHA-256 of the copy (the script prints it to stderr).

Backends (pick with --backend, default "auto"):
  evtx         pip package "evtx" (Rust parser, github.com/omerbenamram/pyevtx-rs).
               Fast, maintained (0.17.0 released 2026-12-05), Python >= 3.10.
  python-evtx  pip package "python-evtx" (pure Python, github.com/williballenthin/python-evtx).
               Slow, last release 0.8.1 on 2025-05-02, Python >= 3.9. Fallback only.
Both were tested by the author of BASE-04 on Python 3.13 with the sample
Security_short_selected.evtx that ships with the "evtx" source package.

Output: one JSON object per line. Fixed keys first, then every EventData / UserData field:
  TimeCreated   ISO 8601 UTC from System/TimeCreated/@SystemTime
  EventID, EventRecordID, Computer, Channel, Provider, Level, Keywords
  <Field>       every named field of EventData (TargetUserName, IpAddress, LogonType ...)
  Data_<n>      unnamed <Data> elements (classic events), numbered from 0
Hex fields such as Status/SubStatus are lower-cased so "0xC000006D" and "0xc000006d" match.

Usage examples (any shell with Python 3.10+, on the analysis VM, NOT on the evidence host):
  python3 BASE-04-evtx2json.py Security-WS01.evtx -o ws01.jsonl
  python3 BASE-04-evtx2json.py Security-WS01.evtx --event-id 4624 4625 --count-logon-types
  python3 BASE-04-evtx2json.py Security-WS01.evtx --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z -o day.jsonl
  python3 BASE-04-evtx2json.py --from-jsonl BASE-04-sample-security-2026-12-12.jsonl --count-logon-types
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Iterator

LOGON_TYPES = {
    "0": "System",
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive",
    "11": "CachedInteractive",
    "12": "CachedRemoteInteractive",
    "13": "CachedUnlock",
}
HEX_FIELDS = {"Status", "SubStatus", "FailureCode", "TicketOptions", "TicketEncryptionType",
              "Keywords", "TargetLogonId", "SubjectLogonId", "ProcessId", "NewProcessId"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def norm_value(key: str, value):
    """Make values comparable: strings stripped, hex lower-case, None -> '-'."""
    if value is None:
        return "-"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, dict):  # {"#text": ..., "#attributes": ...}
        value = value.get("#text", json.dumps(value, ensure_ascii=False))
    if isinstance(value, list):
        return ",".join(str(v) for v in value)
    value = str(value).strip()
    if key in HEX_FIELDS and value.lower().startswith("0x"):
        try:  # "0x00000000000003E7" and "0x3e7" are the same value
            value = hex(int(value, 16))
        except ValueError:
            value = value.lower()
    return value if value != "" else "-"


# ---------------------------------------------------------------------------
# backend 1: "evtx" (pyevtx-rs). records_json() yields dicts with keys
# event_record_id, timestamp, data (a JSON string with an "Event" root).
# ---------------------------------------------------------------------------
def flatten_rs(event: dict) -> dict:
    ev = event.get("Event", event)
    sysd = ev.get("System", {}) or {}
    tc = (sysd.get("TimeCreated") or {}).get("#attributes", {}).get("SystemTime", "")
    prov = (sysd.get("Provider") or {}).get("#attributes", {}).get("Name", "")
    eid = sysd.get("EventID")
    if isinstance(eid, dict):  # <EventID Qualifiers="..">7045</EventID>
        eid = eid.get("#text")
    out = {
        "TimeCreated": tc,
        "EventID": int(eid) if str(eid).isdigit() else eid,
        "EventRecordID": sysd.get("EventRecordID"),
        "Computer": sysd.get("Computer", ""),
        "Channel": sysd.get("Channel", ""),
        "Provider": prov,
        "Level": sysd.get("Level"),
        "Keywords": norm_value("Keywords", sysd.get("Keywords")),
    }
    payload = ev.get("EventData") or ev.get("UserData") or {}
    if isinstance(payload, dict):
        # UserData has one wrapper element, e.g. {"LogFileCleared": {...}}
        if "EventData" not in ev and len(payload) == 1 and isinstance(next(iter(payload.values())), dict):
            payload = next(iter(payload.values()))
        for k, v in payload.items():
            if k == "#attributes":
                continue
            if k == "Data":  # unnamed classic data: string or list
                vals = v if isinstance(v, list) else [v]
                for i, item in enumerate(vals):
                    out[f"Data_{i}"] = norm_value("Data", item)
                continue
            out[k] = norm_value(k, v)
    return out


def iter_rs(path: str) -> Iterator[dict]:
    from evtx import PyEvtxParser  # pip install evtx
    parser = PyEvtxParser(path)
    for rec in parser.records_json():
        try:
            yield flatten_rs(json.loads(rec["data"]))
        except (ValueError, KeyError) as exc:
            print(f"[warn] record {rec.get('event_record_id')} skipped: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# backend 2: "python-evtx". Each record gives XML; we parse it with ElementTree.
# ---------------------------------------------------------------------------
def flatten_xml(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    sysd = root.find(f"{NS}System")

    def s(tag, attr=None):
        el = sysd.find(f"{NS}{tag}") if sysd is not None else None
        if el is None:
            return ""
        return el.get(attr, "") if attr else (el.text or "")

    eid = s("EventID")
    rid = s("EventRecordID")
    tc = s("TimeCreated", "SystemTime")
    # python-evtx prints "2016-06-29 15:24:36.686000+00:00"; make it ISO like the Rust backend
    if tc and "T" not in tc:
        try:
            tc = datetime.fromisoformat(tc).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
        except ValueError:
            pass
    lvl = s("Level")
    out = {
        "TimeCreated": tc,
        "EventID": int(eid) if eid.isdigit() else eid,
        "EventRecordID": int(rid) if rid.isdigit() else rid,
        "Computer": s("Computer"),
        "Channel": s("Channel"),
        "Provider": s("Provider", "Name"),
        "Level": int(lvl) if lvl.isdigit() else lvl,
        "Keywords": norm_value("Keywords", s("Keywords")),
    }
    ed = root.find(f"{NS}EventData")
    if ed is None:
        ud = root.find(f"{NS}UserData")
        ed = list(ud)[0] if ud is not None and len(ud) else None
    if ed is not None:
        unnamed = 0
        for child in ed:
            name = child.get("Name")
            tag = child.tag.split("}")[-1]
            text = child.text
            if name:
                out[name] = norm_value(name, text)
            elif text is None:
                continue  # empty <Data/> or <Binary/>: the Rust backend omits these too
            elif tag == "Data":
                # classic events: python-evtx renders a multi-string as "<string>a</string><string>b</string>"
                parts = re.findall(r"<string>(.*?)</string>", text, re.S)
                out[f"Data_{unnamed}"] = norm_value("Data", ",".join(parts) if parts else text)
                unnamed += 1
            elif tag == "Binary":
                try:  # python-evtx gives base64, the Rust backend gives hex; use hex
                    out[tag] = base64.b64decode(text, validate=True).hex().upper()
                except (binascii.Error, ValueError):
                    out[tag] = norm_value(tag, text)
            else:
                out[tag] = norm_value(tag, text)
    return out


def iter_py(path: str) -> Iterator[dict]:
    import Evtx.Evtx as evtx  # pip install python-evtx
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                yield flatten_xml(rec.xml())
            except Exception as exc:  # broken records happen in carved/dirty logs
                print(f"[warn] record skipped: {exc}", file=sys.stderr)


def iter_jsonl(path: str) -> Iterator[dict]:
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def pick_backend(name: str):
    if name in ("auto", "evtx"):
        try:
            import evtx  # noqa: F401
            return iter_rs, "evtx"
        except ImportError:
            if name == "evtx":
                sys.exit("[error] pip install evtx")
    try:
        import Evtx.Evtx  # noqa: F401
        return iter_py, "python-evtx"
    except ImportError:
        sys.exit("[error] no EVTX library. Run: pip install evtx   (or: pip install python-evtx)")


def parse_time(t: str) -> datetime:
    t = t.strip().replace("Z", "+00:00")
    if "." in t:  # Windows gives 7 fractional digits; Python wants at most 6
        head, frac = t.split(".", 1)
        digits = "".join(ch for ch in frac if ch.isdigit())
        tz = frac[len(digits):]
        t = f"{head}.{digits[:6]}{tz}"
    dt = datetime.fromisoformat(t)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def main() -> int:
    ap = argparse.ArgumentParser(description="EVTX -> JSON Lines, with optional logon-type counts (BASE-04)")
    ap.add_argument("evtx", nargs="?", help="path to a .evtx file (a copy, never the original evidence)")
    ap.add_argument("--from-jsonl", help="skip parsing; read an existing JSONL produced by this script")
    ap.add_argument("-o", "--output", help="write JSONL here (default: stdout unless --count-logon-types)")
    ap.add_argument("--event-id", nargs="+", type=int, help="keep only these event IDs, e.g. 4624 4625")
    ap.add_argument("--start", help="keep events at/after this UTC time, e.g. 2026-12-12T00:00:00Z")
    ap.add_argument("--end", help="keep events before this UTC time")
    ap.add_argument("--count-logon-types", action="store_true",
                    help="print a table of LogonType per EventID (4624/4625/4634)")
    ap.add_argument("--backend", choices=["auto", "evtx", "python-evtx"], default="auto")
    args = ap.parse_args()

    if not args.evtx and not args.from_jsonl:
        ap.error("give an .evtx file or --from-jsonl")

    if args.from_jsonl:
        records, used = iter_jsonl(args.from_jsonl), "jsonl"
    else:
        reader, used = pick_backend(args.backend)
        print(f"[info] backend={used} sha256={sha256_of(args.evtx)} file={args.evtx}", file=sys.stderr)
        records = reader(args.evtx)

    start = parse_time(args.start) if args.start else None
    end = parse_time(args.end) if args.end else None
    wanted = set(args.event_id or [])

    out = None
    if args.output:
        out = open(args.output, "w", encoding="utf-8", newline="\n")
    elif not args.count_logon_types:
        out = sys.stdout

    counts: dict[int, Counter] = defaultdict(Counter)
    total = kept = 0
    for r in records:
        total += 1
        if wanted and r.get("EventID") not in wanted:
            continue
        if start or end:
            try:
                ts = parse_time(r.get("TimeCreated", ""))
            except ValueError:
                continue
            if (start and ts < start) or (end and ts >= end):
                continue
        kept += 1
        if out:
            out.write(json.dumps(r, ensure_ascii=False) + "\n")
        if args.count_logon_types and r.get("EventID") in (4624, 4625, 4634):
            counts[r["EventID"]][str(r.get("LogonType", "-"))] += 1

    if out and out is not sys.stdout:
        out.close()
    print(f"[info] records read={total} kept={kept}", file=sys.stderr)

    if args.count_logon_types:
        print(f"{'EventID':<8} {'LogonType':<10} {'Name':<24} {'Count':>7}")
        for eid in sorted(counts):
            for lt, n in sorted(counts[eid].items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"{eid:<8} {lt:<10} {LOGON_TYPES.get(lt, 'unknown'):<24} {n:>7}")
        if not counts:
            print("(no 4624/4625/4634 events after filtering)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

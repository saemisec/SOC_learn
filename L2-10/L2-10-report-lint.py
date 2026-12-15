#!/usr/bin/env python3
"""
L2-10 : Reporting and communication
Mechanical checks for an incident timeline (CSV) and an incident report (Markdown).

It does not judge whether a report is good. It catches the mistakes that a tired analyst makes at the end of
an incident: a timeline out of order, a "confirmed" row with no evidence, an evidence reference that does not
exist, an absolute claim, a report with no TLP label or no time zone statement.

Two subcommands.

  timeline  check a timeline CSV and optionally render it as a Markdown table
  report    check a Markdown report

Where : SRV-LNX01 or any analysis host with Python 3.8+. Reads only. Never changes its input.

Usage :
  python3 L2-10-report-lint.py timeline L2-10-INC-2027-006-timeline.csv
  python3 L2-10-report-lint.py timeline L2-10-INC-2027-006-timeline.csv --evidence-ids E-001:E-011 --max-gap 20
  python3 L2-10-report-lint.py timeline L2-10-INC-2027-006-timeline.csv --markdown timeline.md --lanes attacker,gap
  python3 L2-10-report-lint.py report L2-10-INC-2027-006-technical-report.md
  python3 L2-10-report-lint.py report L2-10-INC-2027-006-executive-summary.md --kind executive --evidence-ids E-001:E-011

Timeline CSV columns (header required) :
  time_utc    ISO 8601 with Z, e.g. 2027-02-09T09:12:44Z
  lane        attacker | detection | response | recovery | gap
  host        host the event happened on (may be empty)
  actor       account, address or person
  event       what happened, one line
  source      where the fact comes from (log, tool, ticket)
  evidence    evidence item IDs separated by ';' (E-003;E-009), may be empty for response rows
  confidence  confirmed | probable | possible
  attack_id   ATT&CK technique ID or empty

Evidence IDs : either --evidence-log <CASE>-evidence-log.csv (the file written by L2-01-New-EvidenceItem.ps1,
column item_id) or --evidence-ids E-001:E-011 (a range) or E-001,E-002 (a list). For "report", if neither is
given, the IDs are read from the evidence register table inside the report (rows whose first cell is E-nnn).

Exit code : 0 no errors (warnings allowed), 1 at least one error, 2 usage problem.
Not executed in the writing environment (script execution was not permitted there). The sample output in
chapter L2-10 section 3.7 was traced by hand. The first run in your lab is the real test.
"""
import argparse
import csv
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

LANES = {"attacker", "detection", "response", "recovery", "gap"}
CONFIDENCE = {"confirmed", "probable", "possible"}
COLUMNS = ["time_utc", "lane", "host", "actor", "event", "source", "evidence", "confidence", "attack_id"]
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EVID_RE = re.compile(r"E-\d{3,}")
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TLP_RE = re.compile(r"TLP:(RED|AMBER\+STRICT|AMBER|GREEN|CLEAR)")
BAD_TLP_RE = re.compile(r"TLP:\s+\w|TLP:WHITE", re.IGNORECASE)

# Phrases that claim more than evidence can usually support. Persian and English.
ABSOLUTES = [
    "هیچ داده‌ای", "هیچ اطلاعاتی", "قطعاً", "قطعا", "صددرصد", "صد درصد", "بدون شک", "بی‌شک", "کاملاً امن",
    "کاملا امن", "کاملاً پاک", "کاملا پاک", "تضمین می‌کنیم", "به‌طور کامل برطرف", "هرگز",
    "no data was", "definitely", "100%", "guarantee", "completely clean", "fully secure", "certainly", "never",
]
# Words that are fine in a technical report and noise in an executive summary.
JARGON = [
    "Kerberos", "Kerberoasting", "SPN", "TGT", "TGS", "RC4", "4769", "4768", "4728", "7045", "Sysmon", "SMB",
    "LDAP", "hash", "ACL", "GenericAll", "krbtgt", "DCSync", "ntds.dit", "LSASS", "ATT&CK", "Zeek", "syslog",
]
TECH_SECTIONS = ["خلاصه", "دامنه", "timeline", "یافته", "root cause", "evidence", "توصیه", "محدودیت"]


class Result:
    def __init__(self) -> None:
        self.errors = 0
        self.warnings = 0

    def error(self, where: str, text: str) -> None:
        self.errors += 1
        print(f"ERROR    {where:<10} {text}")

    def warn(self, where: str, text: str) -> None:
        self.warnings += 1
        print(f"WARNING  {where:<10} {text}")


def load_evidence_ids(args) -> set:
    ids = set()
    if getattr(args, "evidence_log", None):
        with Path(args.evidence_log).open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if "item_id" not in (reader.fieldnames or []):
                print(f"ERROR: {args.evidence_log} has no item_id column", file=sys.stderr)
                sys.exit(2)
            ids.update(row["item_id"].strip() for row in reader)
    if getattr(args, "evidence_ids", None):
        for part in args.evidence_ids.split(","):
            part = part.strip()
            if ":" in part:
                first, last = part.split(":", 1)
                a, b = int(first.split("-")[1]), int(last.split("-")[1])
                ids.update(f"E-{n:03d}" for n in range(a, b + 1))
            elif part:
                ids.add(part)
    return ids


def parse_time(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def lint_timeline(args) -> int:
    res = Result()
    path = Path(args.csv_file)
    known = load_evidence_ids(args)
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            print(f"ERROR: missing columns: {', '.join(missing)}", file=sys.stderr)
            return 2
        # a short row gives None for the missing columns: normalise to empty strings
        rows = [{key: (value or "") for key, value in row.items() if key} for row in reader]

    previous = None
    last_attacker = None
    gap_seen = False
    used = set()
    for number, row in enumerate(rows, start=2):  # line 1 is the header
        where = f"line {number}"
        stamp = row["time_utc"].strip()
        if not TIME_RE.match(stamp):
            res.error(where, f"time_utc is not ISO 8601 UTC with Z: '{stamp}'")
            continue
        try:
            moment = parse_time(stamp)
        except ValueError:
            res.error(where, f"time_utc is not a real date or time: '{stamp}'")
            continue
        if previous and moment < previous:
            res.error(where, f"out of order: {stamp} is earlier than the row above")
        previous = moment

        lane = row["lane"].strip()
        conf = row["confidence"].strip()
        refs = [r.strip() for r in row["evidence"].split(";") if r.strip()]
        if lane not in LANES:
            res.error(where, f"lane '{lane}' is not one of {sorted(LANES)}")
        if conf not in CONFIDENCE:
            res.error(where, f"confidence '{conf}' is not one of {sorted(CONFIDENCE)}")
        if not row["event"].strip():
            res.error(where, "empty event")
        if not row["source"].strip():
            res.error(where, "empty source: every row says where the fact comes from")
        for ref in refs:
            if not EVID_RE.fullmatch(ref):
                res.error(where, f"bad evidence reference '{ref}' (expected E-nnn, separated by ';')")
            elif known and ref not in known:
                res.error(where, f"evidence {ref} is not in the evidence register")
            used.add(ref)
        if lane in {"attacker", "gap"} and not refs:
            res.error(where, "attacker or gap row without an evidence reference")
        if lane == "gap" and conf == "confirmed":
            res.error(where, "a gap row is an inference: it cannot be 'confirmed'")
        if "inference" in row["source"].lower() and conf == "confirmed":
            res.error(where, "source says inference but confidence says confirmed")
        if lane == "attacker" and conf == "confirmed" and len(refs) < 2 and ";" not in row["source"]:
            res.warn(where, "confirmed on a single source: say so in the report, or find a second source")
        attack = row["attack_id"].strip()
        if attack and not ATTACK_RE.match(attack):
            res.error(where, f"attack_id '{attack}' does not look like Tnnnn or Tnnnn.nnn")

        # silence in the attacker lane must be explained by a gap row placed before the next attacker row
        if lane == "gap":
            gap_seen = True
        elif lane == "attacker":
            if last_attacker is not None:
                minutes = (moment - last_attacker).total_seconds() / 60
                if minutes > args.max_gap and not gap_seen:
                    res.warn(where, f"{minutes:.0f} min without attacker activity before this row and no gap row explains it")
            last_attacker = moment
            gap_seen = False

    if known:
        for item in sorted(known - used):
            res.warn("register", f"{item} is registered but no timeline row cites it")

    if args.markdown:
        lanes = set(args.lanes.split(",")) if args.lanes else LANES
        lines = ["| time (UTC) | lane | host | actor | event | source | evidence | confidence | ATT&CK |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for row in rows:
            if row["lane"].strip() not in lanes:
                continue
            cells = [(row[c].strip() or "–").replace("|", "\\|") for c in COLUMNS]
            cells[6] = cells[6].replace(";", ", ")
            lines.append("| " + " | ".join(cells) + " |")
        Path(args.markdown).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"-- wrote {args.markdown} ({len(lines) - 2} rows)")

    print(f"-- {path.name}: {len(rows)} rows | errors {res.errors} | warnings {res.warnings}")
    return 1 if res.errors else 0


def strip_code(text: str):
    """Yield (line number, line) for lines outside fenced code blocks."""
    fenced = False
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            yield number, line


def lint_report(args) -> int:
    res = Result()
    path = Path(args.md_file)
    text = path.read_text(encoding="utf-8-sig")
    lines = list(strip_code(text))
    head = "\n".join(line for _, line in lines[:40])

    if not TLP_RE.search(head):
        res.error("header", "no TLP label in the first 40 lines")
    for number, line in lines:
        if BAD_TLP_RE.search(line):
            res.error(f"line {number}", "TLP label written wrongly (TLP:WHITE is obsolete; no space after the colon)")
    if "UTC" not in head:
        res.error("header", "no time zone statement (UTC) in the first 40 lines")
    if not re.search(r"(نسخه|Version)\s*:?\s*\d+\.\d+", head):
        res.error("header", "no document version in the first 40 lines")
    if not re.search(r"INC-\d{4}-\d{3,5}", head):
        res.error("header", "no incident ID in the first 40 lines")

    # evidence register inside the report : table rows whose first cell is E-nnn
    register = set()
    for _, line in lines:
        match = re.match(r"^\|\s*‏?(E-\d{3,})\s*\|", line)
        if match:
            register.add(match.group(1))
    known = load_evidence_ids(args) or register
    cited = set()
    for number, line in lines:
        if re.match(r"^\|\s*‏?E-\d{3,}\s*\|", line):
            continue
        for ref in EVID_RE.findall(line):
            cited.add(ref)
            if known and ref not in known:
                res.error(f"line {number}", f"cites {ref}, which is not in the evidence register")

    for number, line in lines:
        low = line.lower()
        for phrase in ABSOLUTES:
            if phrase.lower() in low:
                res.warn(f"line {number}", f"absolute wording '{phrase}': state the window and the data source instead")
        if re.search(r"(password|رمز عبور|گذرواژه)\s*[:=]\s*\S", line, re.IGNORECASE):
            res.error(f"line {number}", "looks like a secret written in the report")

    if args.kind == "technical":
        if not known:
            res.error("register", "no evidence register found (no table row starting with E-nnn)")
        for item in sorted(known - cited):
            res.warn("register", f"{item} is in the register but never cited in the text")
        headings = " ".join(line.lower() for _, line in lines if line.startswith("#"))
        for section in TECH_SECTIONS:
            if section.lower() not in headings:
                res.warn("structure", f"no heading contains '{section}'")
        if not re.search(r"\d{4}-\d{2}-\d{2}", text):
            res.warn("structure", "no ISO date anywhere")
    else:
        # body words only: no headings, no header block, no table rulers, no pipe characters
        body = [line.replace("|", " ") for _, line in lines
                if not line.startswith("#") and not line.startswith(">") and not re.match(r"^\|[-| ]+\|$", line)]
        words = len(re.findall(r"\S+", "\n".join(body)))
        if words > args.max_words:
            res.warn("length", f"{words} words: an executive summary over {args.max_words} words will not be read")
        for number, line in lines:
            if line.startswith("#") or line.startswith(">"):
                continue
            for term in JARGON:
                if re.search(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", line):
                    res.warn(f"line {number}", f"technical term '{term}' in an executive summary")
        if not re.search(r"تصمیم|decision", text, re.IGNORECASE):
            res.warn("structure", "no decision asked from the reader")

    print(f"-- {path.name} ({args.kind}): errors {res.errors} | warnings {res.warnings} | "
          f"evidence items {len(known)} | cited {len(cited & known) if known else len(cited)}")
    return 1 if res.errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Lint an incident timeline CSV or an incident report (Markdown).")
    sub = parser.add_subparsers(dest="command", required=True)

    tl = sub.add_parser("timeline", help="check a timeline CSV")
    tl.add_argument("csv_file")
    tl.add_argument("--evidence-log", help="<CASE>-evidence-log.csv from L2-01-New-EvidenceItem.ps1")
    tl.add_argument("--evidence-ids", help="E-001:E-011 or E-001,E-002")
    tl.add_argument("--max-gap", type=float, default=20, help="minutes of attacker silence that need a gap row (default 20)")
    tl.add_argument("--markdown", help="write the timeline as a Markdown table to this file")
    tl.add_argument("--lanes", help="comma-separated lanes to render, e.g. attacker,gap")
    tl.set_defaults(func=lint_timeline)

    rp = sub.add_parser("report", help="check a Markdown report")
    rp.add_argument("md_file")
    rp.add_argument("--kind", choices=["technical", "executive"], default="technical")
    rp.add_argument("--evidence-log", help="<CASE>-evidence-log.csv from L2-01-New-EvidenceItem.ps1")
    rp.add_argument("--evidence-ids", help="E-001:E-011 or E-001,E-002")
    rp.add_argument("--max-words", type=int, default=700, help="body word limit for an executive summary (default 700)")
    rp.set_defaults(func=lint_report)

    args = parser.parse_args()
    for name in ("csv_file", "md_file"):
        value = getattr(args, name, None)
        if value and not Path(value).is_file():
            print(f"ERROR: not a file: {value}", file=sys.stderr)
            return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

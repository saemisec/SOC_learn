#!/usr/bin/env python3
"""
L2-01 : The incident response process
Verify an evidence folder against its evidence log.

Reads <case root>/<CASE>-evidence-log.csv (written by L2-01-New-EvidenceItem.ps1), recomputes the
SHA256 of every registered file and reports:

  OK        hash and size match the log
  MISMATCH  the file changed after registration (hash or size differs)
  MISSING   the file named in the log is not there
  UNLOGGED  a file sits in <case root>/evidence/ but has no row in the log

The script only reads. It never changes evidence or logs.

Where : SRV-LNX01 (the case volume mounted read-only) or any analysis host with Python 3.8+.
Usage :
  python3 L2-01-evidence-verify.py /cases/INC-2027-001
  python3 L2-01-evidence-verify.py /cases/INC-2027-001 --quiet     # print problems only

Exit code: 0 everything OK, 1 at least one MISMATCH / MISSING / UNLOGGED, 2 usage or log problem.
Run it before every handover, before analysis of a copy, and before the final report (chapter 3.6).
Not executed in the writing environment. Test it on a dummy case folder first.
"""
import argparse
import csv
import hashlib
import sys
from pathlib import Path

REQUIRED = {"item_id", "relative_path", "size_bytes", "sha256"}


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify evidence files against the evidence log.")
    parser.add_argument("case_root", help="case folder holding <CASE>-evidence-log.csv and evidence/")
    parser.add_argument("--quiet", action="store_true", help="print only problems and the summary")
    args = parser.parse_args()

    root = Path(args.case_root)
    if not root.is_dir():
        print(f"ERROR: not a folder: {root}", file=sys.stderr)
        return 2
    logs = sorted(root.glob("*-evidence-log.csv"))
    if len(logs) != 1:
        print(f"ERROR: expected exactly one *-evidence-log.csv in {root}, found {len(logs)}", file=sys.stderr)
        return 2

    # utf-8-sig: Windows PowerShell 5.1 writes a BOM
    with logs[0].open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing_cols = REQUIRED - set(reader.fieldnames or [])
        if missing_cols:
            print(f"ERROR: {logs[0].name} lacks columns: {', '.join(sorted(missing_cols))}", file=sys.stderr)
            return 2
        rows = list(reader)

    counts = {"OK": 0, "MISMATCH": 0, "MISSING": 0, "UNLOGGED": 0}
    logged = set()

    for row in rows:
        relative = row["relative_path"].replace("\\", "/")
        target = root / relative
        logged.add(target.resolve())
        if not target.is_file():
            state, detail = "MISSING", relative
        else:
            actual_hash = sha256_of(target)
            actual_size = target.stat().st_size
            same_hash = actual_hash == row["sha256"].strip().lower()
            same_size = str(actual_size) == row["size_bytes"].strip()
            if same_hash and same_size:
                state, detail = "OK", relative
            else:
                state = "MISMATCH"
                detail = f"{relative} (log {row['sha256'][:16]}.. {row['size_bytes']} B, now {actual_hash[:16]}.. {actual_size} B)"
        counts[state] += 1
        if state != "OK" or not args.quiet:
            print(f"{state:<9} {row['item_id']:<6} {detail}")

    evidence_dir = root / "evidence"
    if evidence_dir.is_dir():
        for path in sorted(p for p in evidence_dir.rglob("*") if p.is_file()):
            if path.resolve() not in logged:
                counts["UNLOGGED"] += 1
                print(f"{'UNLOGGED':<9} {'-':<6} {path.relative_to(root).as_posix()}")

    print(
        f"-- {logs[0].name}: {len(rows)} items | OK {counts['OK']} | MISMATCH {counts['MISMATCH']} | "
        f"MISSING {counts['MISSING']} | UNLOGGED {counts['UNLOGGED']}"
    )
    return 0 if counts["MISMATCH"] + counts["MISSING"] + counts["UNLOGGED"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# L2-03 : Memory forensics
# Cross-read the CSV output of windows.pslist, windows.psscan and windows.netscan (from L2-03-vol-run.sh)
# and surface the three anomalies that mattered in INC-2027-003:
#   1. processes present in psscan but NOT in pslist (exited / unlinked -> possible hidden dropper),
#   2. network connections to the attacker segment (10.10.99.0/24 by default),
#   3. socket owners whose image is a system binary that has no business doing network I/O
#      (notepad.exe, calc.exe, ...), i.e. a likely injection host.
#
# This is a triage aid, not a verdict. Every hit must be confirmed with malfind / Sysmon / Zeek
# (chapter L2-03 section 3.7).
#
# Usage (analysis station, Python 3.8+):
#   python3 L2-03-mem-vs-disk.py --pslist pslist.csv --psscan psscan.csv --netscan netscan.csv \
#       --out mem-vs-disk-report.md
# Optional:
#   --attacker-net 10.10.99.      prefix string matched against ForeignAddr (default 10.10.99.)
#   --no-network-procs notepad.exe,calc.exe,mspaint.exe,...   image names that should never own a socket
#
# Column names follow Volatility 3 2.28.2 CSV output. If your version differs, adjust COL_* below
# (chapter section 10.4). The script matches columns case-insensitively and tolerates the extra leading
# "TreeDepth" column that csv rendering can add.
#
# NOT TESTED in the writing environment. Read before running. Reads only the CSVs you pass.

import argparse
import csv
import sys
from pathlib import Path

DEFAULT_NO_NET = [
    "notepad.exe", "calc.exe", "mspaint.exe", "write.exe",
    "charmap.exe", "eudcedit.exe", "notepad",
]


def load_csv(path):
    """Return (rows, fieldnames). Rows are dicts keyed by the original header."""
    p = Path(path)
    if not p.is_file():
        sys.exit(f"ERROR: file not found: {path}")
    with p.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        rows = [r for r in reader]
        return rows, (reader.fieldnames or [])


def col(row, *names):
    """Fetch a column value by any of several candidate names, case-insensitive. '' if absent."""
    lower = {k.lower(): v for k, v in row.items() if k is not None}
    for n in names:
        if n.lower() in lower:
            return (lower[n.lower()] or "").strip()
    return ""


def pid_set(rows):
    s = set()
    for r in rows:
        pid = col(r, "PID")
        if pid:
            s.add(pid)
    return s


def main():
    ap = argparse.ArgumentParser(description="L2-03 memory-vs-disk triage helper")
    ap.add_argument("--pslist", required=True)
    ap.add_argument("--psscan", required=True)
    ap.add_argument("--netscan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--attacker-net", default="10.10.99.")
    ap.add_argument("--no-network-procs", default=",".join(DEFAULT_NO_NET))
    args = ap.parse_args()

    pslist, _ = load_csv(args.pslist)
    psscan, _ = load_csv(args.psscan)
    netscan, _ = load_csv(args.netscan)

    no_net = {x.strip().lower() for x in args.no_network_procs.split(",") if x.strip()}

    live = pid_set(pslist)

    # 1. in psscan, not in pslist
    hidden = []
    for r in psscan:
        pid = col(r, "PID")
        if pid and pid not in live:
            hidden.append({
                "pid": pid,
                "ppid": col(r, "PPID"),
                "name": col(r, "ImageFileName", "Image"),
                "create": col(r, "CreateTime"),
                "exit": col(r, "ExitTime"),
            })

    # 2 and 3. network findings
    to_attacker = []
    bad_owner = []
    for r in netscan:
        foreign = col(r, "ForeignAddr", "ForeignAddress")
        owner = col(r, "Owner")
        state = col(r, "State")
        rec = {
            "proto": col(r, "Proto"),
            "local": f"{col(r, 'LocalAddr', 'LocalAddress')}:{col(r, 'LocalPort')}",
            "foreign": f"{foreign}:{col(r, 'ForeignPort')}",
            "state": state,
            "pid": col(r, "PID"),
            "owner": owner,
            "created": col(r, "Created"),
        }
        if foreign.startswith(args.attacker_net):
            to_attacker.append(rec)
        if owner and owner.lower() in no_net and foreign and foreign not in ("", "0.0.0.0", "*", "::"):
            bad_owner.append(rec)

    def table(rows, cols):
        if not rows:
            return "هیچ موردی یافت نشد.\n"
        head = "| " + " | ".join(cols) + " |\n"
        sep = "|" + "|".join(["---"] * len(cols)) + "|\n"
        body = ""
        for r in rows:
            body += "| " + " | ".join(str(r.get(c.split()[0].lower(), r.get(c, ""))) for c in cols) + " |\n"
        return head + sep + body

    lines = []
    lines.append("# L2-03 : memory vs disk triage report\n")
    lines.append(f"- attacker network prefix : `{args.attacker_net}`")
    lines.append(f"- process names that should not own a socket : `{', '.join(sorted(no_net))}`")
    lines.append(f"- live PIDs (pslist) : {len(live)}  |  psscan rows : {len(psscan)}  |  netscan rows : {len(netscan)}\n")

    lines.append("## 1. در psscan ولی نه در pslist (exited / unlinked)\n")
    lines.append(table(
        [{"pid": h["pid"], "ppid": h["ppid"], "name": h["name"], "create": h["create"], "exit": h["exit"]} for h in hidden],
        ["pid", "ppid", "name", "create", "exit"],
    ))
    lines.append("\n> بررسی کن : این process‌ها چرا در لیست زنده نیستند؟ dropper‌ها معمولاً بعد از injection exit می‌کنند.\n")

    lines.append("## 2. اتصال به attacker segment\n")
    lines.append(table(to_attacker, ["proto", "local", "foreign", "state", "pid", "owner", "created"]))
    lines.append("\n> هر ردیف ESTABLISHED را با Zeek و Sysmon event 3 تأیید کن.\n")

    lines.append("## 3. مالک socket که نباید شبکه کند\n")
    lines.append(table(bad_owner, ["proto", "local", "foreign", "state", "pid", "owner", "created"]))
    lines.append("\n> هر کدام کاندیدای injection host است. با `windows.malware.malfind --pid <PID>` تأیید کن.\n")

    out = Path(args.out)
    out.write_text("\n".join(lines), encoding="utf-8")

    # console summary
    print(f"hidden-in-psscan : {len(hidden)}")
    print(f"to-attacker-net  : {len(to_attacker)}")
    print(f"bad-socket-owner : {len(bad_owner)}")
    print(f"report written   : {out}")
    if hidden or to_attacker or bad_owner:
        print("Findings present. Confirm each with malfind / Zeek / Sysmon before any verdict.")


if __name__ == "__main__":
    main()

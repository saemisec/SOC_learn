#!/usr/bin/env python3
"""
L3-04 : DFIR at enterprise scale - the scoping ledger for "find every affected host in under an hour".

Chapter section 4.3. During the scoping hour you pivot from one IOC to many hosts, and you must be able to say, at
any minute, three things management and the next analyst will ask:
  1. which hosts are AFFECTED, which are CLEAR, which are still UNKNOWN (not yet checked)?
  2. which IOCs are still OPEN, i.e. found somewhere but not yet swept across the whole fleet?
  3. what is my evidence for each verdict (which tool, which hunt)?

This script keeps that ledger. Input is a findings CSV you append to as hunts return (one row per observation):
    host,ioc,ioc_type,source,verdict,note
      verdict in {affected, clear, unknown}
      source  free text (flow id, hunt id, "Velociraptor H.A1B2", "hayabusa WS02.csv")
Pass --fleet with the full host list so CLEAR-by-absence is explicit, not assumed: a host with no row is UNKNOWN,
never clear. That distinction is the whole point (chapter section 5: "no hit" is not "clean" unless you looked).

Output: a host x status matrix, the open-IOC list, and (with --exit-nonzero-if-unknown) a non-zero exit while any
fleet host is still UNKNOWN, so it can gate a runbook step.

Python 3.8+ standard library only. Run --selftest first. Not executed in the writing environment.
"""
from __future__ import annotations
import argparse
import csv
import sys
from collections import defaultdict

VERDICTS = ("affected", "clear", "unknown")
RANK = {"affected": 2, "unknown": 1, "clear": 0}  # worst verdict wins per host


def load_findings(path):
    rows = []
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        for i, r in enumerate(csv.DictReader(fh), start=2):
            host = (r.get("host") or "").strip()
            verdict = (r.get("verdict") or "unknown").strip().lower()
            if not host:
                continue
            if verdict not in VERDICTS:
                sys.exit("line %d: verdict %r not in %s" % (i, verdict, VERDICTS))
            rows.append(dict(host=host, ioc=(r.get("ioc") or "").strip(),
                             ioc_type=(r.get("ioc_type") or "").strip(),
                             source=(r.get("source") or "").strip(),
                             verdict=verdict, note=(r.get("note") or "").strip()))
    return rows


def host_status(rows, fleet):
    status = {h: "unknown" for h in fleet}
    evidence = defaultdict(list)
    for r in rows:
        status.setdefault(r["host"], "unknown")
        if RANK[r["verdict"]] > RANK[status[r["host"]]]:
            status[r["host"]] = r["verdict"]
        if r["verdict"] != "clear":
            evidence[r["host"]].append("%s[%s] via %s" % (r["ioc"] or "-", r["ioc_type"] or "-", r["source"] or "-"))
    return status, evidence


def open_iocs(rows, fleet):
    """An IOC is OPEN while at least one fleet host has not been checked for it."""
    seen = defaultdict(set)      # ioc -> hosts with any row for it
    affected = defaultdict(set)  # ioc -> affected hosts
    for r in rows:
        if not r["ioc"]:
            continue
        seen[r["ioc"]].add(r["host"])
        if r["verdict"] == "affected":
            affected[r["ioc"]].add(r["host"])
    out = []
    fleet_set = set(fleet)
    for ioc, checked in seen.items():
        missing = sorted(fleet_set - checked)
        out.append(dict(ioc=ioc, affected=sorted(affected[ioc]), unchecked=missing,
                        open=bool(missing)))
    return sorted(out, key=lambda d: (not d["open"], d["ioc"]))


def render(rows, fleet, args):
    status, evidence = host_status(rows, fleet)
    hosts = sorted(status, key=lambda h: (-RANK[status[h]], h))
    lines = []
    counts = {v: sum(1 for s in status.values() if s == v) for v in VERDICTS}
    lines.append("# Scope matrix  (affected=%d  unknown=%d  clear=%d  of %d hosts)"
                 % (counts["affected"], counts["unknown"], counts["clear"], len(status)))
    width = max((len(h) for h in hosts), default=4)
    for h in hosts:
        ev = ("  <- " + "; ".join(evidence[h])) if evidence.get(h) else ""
        lines.append("  %-*s  %-8s%s" % (width, h, status[h].upper(), ev))
    lines.append("")
    lines.append("# Open IOCs (found somewhere, not yet swept fleet-wide)")
    any_open = False
    for d in open_iocs(rows, fleet):
        tag = "OPEN " if d["open"] else "closed"
        any_open = any_open or d["open"]
        extra = (" unchecked: " + ", ".join(d["unchecked"])) if d["unchecked"] else ""
        lines.append("  [%s] %-40s affected: %s%s"
                     % (tag, d["ioc"], ", ".join(d["affected"]) or "-", extra))
    if not any_open:
        lines.append("  (none open)")
    return "\n".join(lines), counts


def selftest():
    fleet = ["DC01", "WS01", "WS02", "SRV-LNX01"]
    rows = [
        dict(host="WS02", ioc="devsync.cmd", ioc_type="file", source="start", verdict="affected", note=""),
        dict(host="WS01", ioc="devsync.cmd", ioc_type="file", source="hashsweep", verdict="affected", note=""),
        dict(host="DC01", ioc="devsync.cmd", ioc_type="file", source="hashsweep", verdict="clear", note=""),
        dict(host="SRV-LNX01", ioc="sync.l304lab.test", ioc_type="domain", source="zeek", verdict="affected", note=""),
    ]
    status, _ = host_status(rows, fleet)
    assert status["WS02"] == "affected" and status["DC01"] == "clear"
    assert status["SRV-LNX01"] == "affected"
    oi = {d["ioc"]: d for d in open_iocs(rows, fleet)}
    # devsync.cmd checked on WS02/WS01/DC01 but not SRV-LNX01 -> OPEN
    assert oi["devsync.cmd"]["open"] and oi["devsync.cmd"]["unchecked"] == ["SRV-LNX01"]
    # domain seen only on SRV-LNX01 -> OPEN (3 hosts unchecked)
    assert oi["sync.l304lab.test"]["open"]
    txt, counts = render(rows, fleet, argparse.Namespace())
    assert "affected=2" in txt and "UNKNOWN" not in txt.split("Open IOCs")[0] or counts["unknown"] == 0
    print("selftest OK")


def main():
    ap = argparse.ArgumentParser(description="L3-04 scoping ledger: host status matrix and open-IOC list")
    ap.add_argument("findings", nargs="?", help="findings CSV (host,ioc,ioc_type,source,verdict,note)")
    ap.add_argument("--fleet", help="comma-separated full host list, or @file with one host per line")
    ap.add_argument("--exit-nonzero-if-unknown", action="store_true",
                    help="exit 2 if any fleet host is still UNKNOWN (gate a runbook step)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest(); return
    if not args.findings:
        ap.error("need a findings CSV (or --selftest)")
    fleet = []
    if args.fleet:
        if args.fleet.startswith("@"):
            with open(args.fleet[1:], encoding="utf-8") as fh:
                fleet = [l.strip() for l in fh if l.strip()]
        else:
            fleet = [h.strip() for h in args.fleet.split(",") if h.strip()]
    rows = load_findings(args.findings)
    if not fleet:
        fleet = sorted({r["host"] for r in rows})
        print("[!] no --fleet given: CLEAR-by-absence cannot be shown; hosts not in the file are invisible.",
              file=sys.stderr)
    txt, counts = render(rows, fleet, args)
    print(txt)
    if args.exit_nonzero_if_unknown and counts["unknown"]:
        sys.exit(2)


if __name__ == "__main__":
    main()

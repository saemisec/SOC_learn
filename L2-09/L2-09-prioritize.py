#!/usr/bin/env python3
"""
L2-09 : Vulnerability management
Risk-based prioritization of scanner findings: CVSS + EPSS + CISA KEV + exposure + asset criticality.

What it does
  1. Reads a findings CSV (one row per host and finding, reduced Greenbone-style export, see
     L2-09-client-b-findings.csv), an asset inventory CSV (L2-09-client-b-assets.csv) and a threat-intel
     snapshot CSV (L2-09-intel-snapshot.csv: KEV yes/no and EPSS per CVE).
  2. Optionally refreshes the intel snapshot first (--refresh-intel): KEV JSON from CISA (or a local file),
     EPSS from the FIRST API. Needs Internet. In the lab, run it only inside the FW01 build window (L1-03),
     or on a machine outside the lab and copy the snapshot in.
  3. Applies the decision table of chapter L2-09 section 2.9 (first match wins):
       NA : applicable == no                       -> close with evidence, no SLA
       P1 : KEV and the vulnerable service is reachable from the Internet
       P2 : KEV (any exposure)  OR  Internet-reachable and (EPSS >= 0.1 or CVSS >= 9.0)
       P3 : CVSS >= 7.0  OR  EPSS >= 0.1
       P4 : everything else
     Modifiers, in this order:
       - restricted exposure (isolated segment, no route from users) and NOT KEV : one level lower (max P4)
       - asset criticality 4 : one level higher, but never into P1 (P1 stays "KEV and Internet")
     Exposure rule: a local vector (CVSS AV:L or AV:P) needs a foothold first, so an "internet" host is treated
     as "internal" for that finding. A per-finding exposure_override (e.g. SSH on a DMZ web server that is not
     NATed) wins over the asset's exposure.
     Forensic triage flag: P1 and KEV and impact == total (the attacker may already have full control).
  4. Groups findings by fix_id (one change fixes many findings) and gives each action the highest priority
     of its findings and the earliest due date.

This is the chapter's model, not a standard. It borrows ideas from CISA SSVC and BOD 26-04 (exposure,
exploitation, technical impact) but the thresholds (EPSS 0.1, CVSS 7/9) and SLAs (3/14/60/90 days) are
design choices. Change them in DECISION below and say so in the report.

Usage (SRV-LNX01 or any analyst machine, Python 3.8+, stdlib only):
  python3 L2-09-prioritize.py --findings L2-09-client-b-findings.csv --assets L2-09-client-b-assets.csv \
      --intel L2-09-intel-snapshot.csv --start 2027-02-27 --out-prefix out/client-b
  # refresh KEV/EPSS first (Internet):
  python3 L2-09-prioritize.py ... --refresh-intel
  # refresh from a KEV file you downloaded yourself:
  python3 L2-09-prioritize.py ... --refresh-intel --kev-json known_exploited_vulnerabilities.json

Outputs
  <prefix>-findings.csv  every finding with priority, reasons, due date, triage flag
  <prefix>-actions.csv   one row per fix_id: priority, findings, hosts, due date
  console                summary per priority, naive CVSS-only view for comparison, action table

Sensitive data: findings and asset files of a real client are CONFIDENTIAL. Only CVE IDs leave the machine
when --refresh-intel is used (EPSS API query string). Never send host names or IPs to any external service.
Not executed in the writing environment. Test on the sample files first; expected totals are in chapter
section 4 (P1 3, P2 79, P3 110, P4 7, NA 1; 14 actions + 3 projects + 1 closed).
"""

import argparse
import csv
import datetime as dt
import json
import os
import sys
import urllib.request

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_API = "https://api.first.org/data/v1/epss?cve="
UA = {"User-Agent": "L2-09-prioritize/1.0 (defensive vulnerability prioritization)"}

DECISION = {
    "epss_threshold": 0.1,
    "cvss_internet_critical": 9.0,
    "cvss_high": 7.0,
    "sla_days": {1: 3, 2: 14, 3: 60, 4: 90},
}


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def to_float(value, default=None):
    try:
        if value in (None, "", "-"):
            return default
        return float(value)
    except ValueError:
        return default


def attack_vector(vector):
    """Return N, A, L or P from a CVSS v3.x/v4.0 vector; N if unknown (network-detected finding)."""
    if not vector or vector == "-":
        return "N"
    for part in vector.split("/"):
        if part.startswith("AV:"):
            return part[3:]
    return "N"


# ---------------------------------------------------------------- intel refresh
def http_json(url, timeout=60):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_kev(kev_json_path):
    if kev_json_path:
        with open(kev_json_path, encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        data, last_err = None, None
        for url in KEV_URLS:
            try:
                data = http_json(url)
                print(f"[i] KEV loaded from {url}", file=sys.stderr)
                break
            except Exception as err:  # noqa: BLE001 - report and try the mirror
                last_err = err
                print(f"[!] KEV download failed from {url}: {err}", file=sys.stderr)
        if data is None:
            raise SystemExit(f"KEV not available: {last_err}")
    print(f"[i] KEV catalogVersion {data.get('catalogVersion')} count {data.get('count')}", file=sys.stderr)
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def load_epss(cves):
    result = {}
    cves = sorted(cves)
    for i in range(0, len(cves), 50):
        chunk = cves[i:i + 50]
        data = http_json(EPSS_API + ",".join(chunk))
        for row in data.get("data", []):
            result[row["cve"]] = row
    return result


def refresh_intel(cves, intel_path, kev_json_path):
    kev = load_kev(kev_json_path)
    epss = load_epss(cves)
    rows = []
    for cve in sorted(cves):
        k = kev.get(cve)
        e = epss.get(cve, {})
        rows.append({
            "cve": cve,
            "kev": "yes" if k else "no",
            "kev_date_added": k.get("dateAdded", "-") if k else "-",
            "epss": e.get("epss", "-"),
            "epss_percentile": e.get("percentile", "-"),
            "epss_date": e.get("date", "-"),
        })
    with open(intel_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"[i] intel snapshot written: {intel_path} ({len(rows)} CVEs)", file=sys.stderr)


# ---------------------------------------------------------------- decision
def decide(f, asset, intel):
    reasons = []
    cve = f["cve"]
    info = intel.get(cve, {}) if cve != "-" else {}
    kev = info.get("kev") == "yes"
    epss = to_float(info.get("epss"), 0.0)
    cvss = to_float(f["cvss"], 0.0)
    av = attack_vector(f["cvss_vector"])

    if f.get("applicable", "yes") == "no":
        return "NA", ["applicable=no: close with evidence"], False

    exposure = f["exposure_override"] if f.get("exposure_override") not in (None, "", "-") else asset["exposure"]
    if av in ("L", "P") and exposure == "internet":
        exposure = "internal"
        reasons.append(f"AV:{av} needs a foothold, treated as internal")

    t = DECISION
    if kev and exposure == "internet":
        p = 1
        reasons.append("KEV + Internet-reachable")
    elif kev or (exposure == "internet" and (epss >= t["epss_threshold"] or cvss >= t["cvss_internet_critical"])):
        p = 2
        reasons.append("KEV" if kev else f"Internet + (EPSS {epss:.2f} or CVSS {cvss})")
    elif cvss >= t["cvss_high"] or epss >= t["epss_threshold"]:
        p = 3
        reasons.append(f"CVSS {cvss} / EPSS {epss:.2f}")
    else:
        p = 4
        reasons.append("below thresholds")

    if exposure == "restricted" and not kev and p < 4:
        p += 1
        reasons.append("restricted segment: -1 level")
    crit = int(asset.get("criticality", "2") or 2)
    if crit == 4 and p > 2:
        p -= 1
        reasons.append("criticality 4: +1 level (never into P1)")

    if f.get("applicable") == "unverified":
        reasons.append("VERIFY applicability before closing")
    if to_float(f.get("qod"), 100) < 70:
        reasons.append("QoD < 70: low-confidence detection, verify")

    triage = p == 1 and kev and f.get("impact") == "total"
    return f"P{p}", reasons, triage


def naive_band(cvss):
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0:
        return "Low"
    return "Log"


def main():
    ap = argparse.ArgumentParser(description="L2-09 risk-based prioritization")
    ap.add_argument("--findings", required=True)
    ap.add_argument("--assets", required=True)
    ap.add_argument("--intel", required=True)
    ap.add_argument("--refresh-intel", action="store_true")
    ap.add_argument("--kev-json", help="local KEV JSON file (instead of downloading)")
    ap.add_argument("--start", default=dt.date.today().isoformat(), help="SLA clock start, YYYY-MM-DD")
    ap.add_argument("--out-prefix", default="l209")
    args = ap.parse_args()

    findings = read_csv(args.findings)
    assets = {a["hostname"]: a for a in read_csv(args.assets)}
    cves = {f["cve"] for f in findings if f["cve"] not in ("", "-")}

    if args.refresh_intel:
        refresh_intel(cves, args.intel, args.kev_json)
    intel = {r["cve"]: r for r in read_csv(args.intel)}

    missing_assets = sorted({f["host"] for f in findings if f["host"] not in assets})
    if missing_assets:
        print(f"[!] hosts in findings but NOT in the asset inventory: {', '.join(missing_assets)}", file=sys.stderr)
    missing_intel = sorted(c for c in cves if c not in intel)
    if missing_intel:
        print(f"[!] CVEs without intel (treated as not KEV, EPSS 0): {', '.join(missing_intel)}", file=sys.stderr)

    start = dt.date.fromisoformat(args.start)
    out_rows, actions = [], {}
    prio_count, naive_count = {}, {}
    for f in findings:
        asset = assets.get(f["host"], {"exposure": "internal", "criticality": "2"})
        prio, reasons, triage = decide(f, asset, intel)
        due = "-"
        if prio.startswith("P"):
            due = (start + dt.timedelta(days=DECISION["sla_days"][int(prio[1])])).isoformat()
        info = intel.get(f["cve"], {})
        out_rows.append({
            "finding_id": f["finding_id"], "host": f["host"], "cve": f["cve"], "cvss": f["cvss"],
            "kev": info.get("kev", "-"), "epss": info.get("epss", "-"), "exposure": asset["exposure"],
            "criticality": asset["criticality"], "priority": prio, "due": due,
            "forensic_triage": "yes" if triage else "no", "fix_id": f["fix_id"], "reasons": "; ".join(reasons),
        })
        prio_count[prio] = prio_count.get(prio, 0) + 1
        band = naive_band(to_float(f["cvss"], 0.0))
        naive_count[band] = naive_count.get(band, 0) + 1

        a = actions.setdefault(f["fix_id"], {"fix_id": f["fix_id"], "priority": "P9", "findings": 0,
                                              "hosts": set(), "due": "9999-12-31", "triage": False})
        a["findings"] += 1
        a["hosts"].add(f["host"])
        a["triage"] = a["triage"] or triage
        if prio == "NA":
            a["priority"] = "NA" if a["priority"] == "P9" else a["priority"]
        elif a["priority"] in ("P9", "NA") or int(prio[1]) < int(a["priority"][1]):
            a["priority"] = prio
        if due != "-" and due < a["due"]:
            a["due"] = due

    os.makedirs(os.path.dirname(args.out_prefix) or ".", exist_ok=True)
    with open(f"{args.out_prefix}-findings.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)

    def sort_key(a):
        order = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "NA": 9}
        return (order.get(a["priority"], 8), -a["findings"], a["fix_id"])

    act_rows = []
    for a in sorted(actions.values(), key=sort_key):
        act_rows.append({
            "fix_id": a["fix_id"], "priority": a["priority"], "findings": a["findings"],
            "hosts": len(a["hosts"]), "due": a["due"] if a["due"] != "9999-12-31" else "-",
            "project": "yes" if a["fix_id"].startswith("PRJ-") else "no",
            "forensic_triage": "yes" if a["triage"] else "no",
            "host_list": " ".join(sorted(a["hosts"])),
        })
    with open(f"{args.out_prefix}-actions.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(act_rows[0].keys()))
        w.writeheader()
        w.writerows(act_rows)

    total = len(findings)
    print(f"findings: {total}   assets: {len(assets)}   unique CVEs: {len(cves)}   SLA start: {start}")
    print("risk-based : " + "  ".join(f"{k} {prio_count.get(k, 0)}" for k in ("P1", "P2", "P3", "P4", "NA")))
    print("CVSS only  : " + "  ".join(f"{k} {naive_count.get(k, 0)}" for k in ("Critical", "High", "Medium", "Low", "Log")))
    print()
    print(f"{'fix_id':<24}{'prio':<6}{'find':>5}{'hosts':>6}  {'due':<11}{'proj':<5}{'triage':<6}")
    for r in act_rows:
        print(f"{r['fix_id']:<24}{r['priority']:<6}{r['findings']:>5}{r['hosts']:>6}  {r['due']:<11}"
              f"{r['project']:<5}{r['forensic_triage']:<6}")
    print()
    print(f"written: {args.out_prefix}-findings.csv, {args.out_prefix}-actions.csv")


if __name__ == "__main__":
    main()

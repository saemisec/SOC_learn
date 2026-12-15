#!/usr/bin/env python3
"""
L3-02 : Detection engineering - coverage and quality metrics of the detection repository (chapter sections 2.10, 3.10).

Reads
  --sigma      Sigma rule files (ATT&CK technique tags, status, level)
  --wazuh      Wazuh rule files (<mitre><id>, level, groups, overwrite tombstones)
  --inventory  L3-02-detection-inventory.csv (lifecycle state, confidence, last validation, ADS, owner)
  --results    JSON written by "L3-02-run-tests.py logtest --results" (which detections passed their tests)
  --priority   optional CSV with a "technique" column: the techniques that matter for this environment
               (default: L3-02-priority-techniques.csv next to this script, if present)
Writes
  --layer      an ATT&CK Navigator layer (JSON) with one score per technique:
                 1 = a rule exists, no passing test      2 = tested (TP validation passed)
                 3 = tested + ADS complete + in production
  stdout       a metrics report (Markdown)

Why both: a coloured technique in Navigator says "someone wrote something". The table says whether it was tested,
whether it is in production, how noisy it is and when it was last proven to work (chapter 2.10).

Run on SRV-LNX01 in the repository (standard library only; PyYAML is NOT needed, the Sigma parsing below is a
line-based reader that understands only what it needs: id, title, status, level, tags):
  python3 L3-02-coverage.py --sigma L3-02-sigma-rules.yml --wazuh L3-02-wazuh-rules.xml \
      --inventory L3-02-detection-inventory.csv --results build/test-results.json --layer build/l302-navigator-layer.json
Open the layer in ATT&CK Navigator (offline copy, or the public site WITHOUT client data: a layer of a client is
confidential, it is a map of what they cannot see). Layer format written: 4.5; Navigator version field 5.1.0;
ATT&CK domain enterprise v20 - re-check these numbers against your Navigator copy (chapter 10.4).

Chapter L3-02. Not executed in the writing environment.
"""
import argparse
import csv
import datetime as dt
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

TECH = re.compile(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", re.I)


def parse_sigma(files):
    rules = []
    for f in files:
        text = Path(f).read_text(encoding="utf-8")
        for doc in re.split(r"^---\s*$", text, flags=re.M):
            r = {"file": f, "techniques": set()}
            in_tags = False
            for line in doc.splitlines():
                if re.match(r"^(id|title|status|level):", line):
                    k, v = line.split(":", 1)
                    r[k] = v.strip().strip("'\"")
                if re.match(r"^tags:\s*$", line):
                    in_tags = True
                    continue
                if in_tags:
                    m = TECH.match(line)
                    if m:
                        r["techniques"].add(m.group(1).upper())
                    elif not line.startswith(" ") and line.strip():
                        in_tags = False
                de = re.findall(r"DE-\d{4}-\d{3}", line)
                if de:
                    r.setdefault("de", set()).update(de)
            if "id" in r:
                rules.append(r)
    return rules


def parse_wazuh(files):
    rules = []
    for f in files:
        raw = Path(f).read_text(encoding="utf-8")
        root = ET.fromstring("<root>" + raw + "</root>")
        for g in root.iter("group"):
            gnames = [x for x in (g.get("name") or "").split(",") if x]
            for r in g.findall("rule"):
                desc = (r.findtext("description") or "").strip()
                rules.append({
                    "file": f, "id": r.get("id"), "level": int(r.get("level", "0")),
                    "overwrite": r.get("overwrite") == "yes",
                    "groups": gnames + [x for x in (r.findtext("group") or "").split(",") if x],
                    "techniques": {e.text.strip().upper() for e in r.iter("id") if e.text},
                    "de": set(re.findall(r"DE-\d{4}-\d{3}", desc)),
                    "description": desc,
                })
    return rules


def load_inventory(path):
    with open(path, encoding="utf-8") as fh:
        return {row["det_id"]: row for row in csv.DictReader(fh)}


def load_results(path):
    if not path or not Path(path).exists():
        return {}
    res = json.loads(Path(path).read_text(encoding="utf-8"))["results"]
    by_det = defaultdict(lambda: {"pass": 0, "fail": 0, "tp_pass": 0})
    for r in res:
        d = by_det[r["detection"]]
        d["pass" if r["ok"] else "fail"] += 1
        if r["ok"] and r.get("kind") in ("tp", "regression"):
            d["tp_pass"] += 1
    return by_det


def load_priority(path):
    if not path or not Path(path).exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return [row["technique"].strip().upper() for row in csv.DictReader(fh) if row.get("technique")]


def main():
    ap = argparse.ArgumentParser(description="L3-02 coverage and quality metrics")
    ap.add_argument("--sigma", nargs="+", required=True)
    ap.add_argument("--wazuh", nargs="+", required=True)
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--results")
    ap.add_argument("--priority", default=str(Path(__file__).with_name("L3-02-priority-techniques.csv")))
    ap.add_argument("--layer", default="build/l302-navigator-layer.json")
    ap.add_argument("--today", default=dt.date.today().isoformat(), help="reference date for staleness, YYYY-MM-DD")
    a = ap.parse_args()

    sig, waz = parse_sigma(a.sigma), parse_wazuh(a.wazuh)
    inv, res, prio = load_inventory(a.inventory), load_results(a.results), load_priority(a.priority)
    today = dt.date.fromisoformat(a.today)

    # technique -> detections
    tech_det = defaultdict(set)
    for r in sig + waz:
        for t in r["techniques"]:
            for d in r.get("de", set()) or {"(no DE-ID)"}:
                tech_det[t].add(d)

    # ---- per detection quality
    rows, problems = [], []
    for det, row in sorted(inv.items()):
        tr = res.get(det, {"pass": 0, "fail": 0, "tp_pass": 0})
        tested = tr["tp_pass"] > 0 and tr["fail"] == 0
        ads_ok = row.get("ads_complete", "no").lower() == "yes"
        prod = row.get("state", "") == "production"
        last = row.get("last_validated", "")
        age = (today - dt.date.fromisoformat(last)).days if last else None
        stale = age is None or age > 90
        if prod and not tested:
            problems.append(f"{det}: in production without a passing TP test")
        if prod and stale:
            problems.append(f"{det}: last validation {last or 'never'} (> 90 days)")
        if prod and not ads_ok:
            problems.append(f"{det}: in production without a complete ADS")
        rows.append((det, row.get("title", ""), row.get("state", ""), row.get("severity", ""), row.get("confidence", ""),
                     "yes" if tested else "no", "yes" if ads_ok else "no", last or "-", row.get("alerts_per_day_30d", "-"),
                     row.get("precision_30d", "-")))

    # ---- layer
    techniques = []
    for t, dets in sorted(tech_det.items()):
        score, notes = 1, []
        for d in dets:
            row = inv.get(d, {})
            tr = res.get(d, {"pass": 0, "fail": 0, "tp_pass": 0})
            tested = tr["tp_pass"] > 0 and tr["fail"] == 0
            s = 1
            if tested:
                s = 2
                if row.get("ads_complete", "").lower() == "yes" and row.get("state") == "production":
                    s = 3
            score = max(score, s)
            notes.append(f"{d}:{row.get('state', '?')}")
        techniques.append({"techniqueID": t, "score": score, "comment": ", ".join(sorted(notes)), "enabled": True})
    layer = {
        "name": "L3-02 lab detections",
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "20"},
        "domain": "enterprise-attack",
        "description": f"Generated by L3-02-coverage.py on {today}. 1=rule, 2=tested, 3=tested+ADS+production",
        "techniques": techniques,
        "gradient": {"colors": ["#fde0c5", "#facba6", "#2e8b57"], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": "rule only", "color": "#fde0c5"}, {"label": "tested", "color": "#facba6"},
                        {"label": "tested + ADS + production", "color": "#2e8b57"}],
    }
    Path(a.layer).parent.mkdir(parents=True, exist_ok=True)
    Path(a.layer).write_text(json.dumps(layer, indent=2), encoding="utf-8")

    # ---- report
    print(f"# Detection coverage report ({today})\n")
    print(f"Sigma rules: {len(sig)}   Wazuh rules: {len([w for w in waz if not w['overwrite']])}   "
          f"tombstones: {len([w for w in waz if w['overwrite']])}   detections in inventory: {len(inv)}\n")
    print("| det | title | state | severity | confidence | TP test | ADS | last validated | alerts/day | precision |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(str(x) for x in r) + " |")
    n = len(rows) or 1
    print(f"\ntested: {sum(r[5] == 'yes' for r in rows)}/{len(rows)} ({100 * sum(r[5] == 'yes' for r in rows) // n}%)   "
          f"ADS complete: {sum(r[6] == 'yes' for r in rows)}/{len(rows)}")
    if prio:
        covered = [t for t in prio if t in tech_det or t.split(".")[0] in tech_det]
        print(f"\npriority techniques covered (rule exists): {len(covered)}/{len(prio)}")
        missing = [t for t in prio if t not in covered]
        if missing:
            print("not covered: " + ", ".join(missing))
    if problems:
        print("\n## problems")
        for p in problems:
            print(f"- {p}")
    print(f"\nNavigator layer: {a.layer}")


if __name__ == "__main__":
    sys.exit(main())

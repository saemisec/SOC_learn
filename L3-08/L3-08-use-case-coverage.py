#!/usr/bin/env python3
"""
L3-08 : SOC engineering and architecture
Use-case catalog check and coverage report, plus an ATT&CK Navigator layer.

Where to run : analyst workstation or SRV-LNX01. Python 3.9+, package: PyYAML
               (python3 -m venv ~/venv && ~/venv/bin/pip install pyyaml)
How to run   : python3 L3-08-use-case-coverage.py --catalog L3-08-use-case-catalog.yml --as-of 2027-03-05
               python3 L3-08-use-case-coverage.py --catalog L3-08-use-case-catalog.yml --layer my-layer.json
               python3 L3-08-use-case-coverage.py --selftest          (no file, no PyYAML needed)
What it does : 1. validates every use case (required fields, known state, known tactic names)
               2. counts use cases by state, by threat scenario and by ATT&CK tactic,
                  separately for "live" (production, tuning) and "pipeline" (idea, planned, dev, test)
               3. flags live use cases without a runbook, with a test older than --max-test-age days,
                  or with a source that is not in catalog.onboarded_sources
               4. warns about live use cases whose last test expires within --warn-days (plan the re-test)
               5. writes a Navigator layer: score 2 = live coverage, score 1 = in the pipeline
Exit code    : 0 no flag, 1 at least one FLAG, 2 catalog or validation error. WARN lines do not change it.

What the report does NOT say: that a technique is "covered". One live use case for T1071.001 detects one
way of doing T1071.001 on the sources it reads. Read the blind_spots field before you colour a cell green.

Tactic names follow ATT&CK v20.1 as used in this handbook (stealth = TA0005, defense-impairment = TA0112).
The Navigator layer version numbers below are from memory; if Navigator refuses the file, change VERSIONS.
The script has not been executed in the writing environment; the sample output in the chapter was derived
by hand from the catalog. Run --selftest first.
"""
import argparse
import json
import sys
from datetime import date, datetime

STATES_LIVE = ("production", "tuning")
STATES_PIPELINE = ("idea", "planned", "dev", "test")
STATES = STATES_LIVE + STATES_PIPELINE + ("retired",)
STATE_ORDER = ("production", "tuning", "test", "dev", "planned", "idea", "retired")
TACTICS = (
    "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment",
    "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
)
REQUIRED = ("id", "name", "scenario", "priority", "phase", "state", "attack", "tactics", "sources",
            "detection", "runbook", "severity", "false_positives", "blind_spots", "validation", "owner")
VERSIONS = {"attack": "20", "navigator": "5.1.0", "layer": "4.5"}


def to_date(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def validate(use_cases):
    errors = []
    seen = set()
    for uc in use_cases:
        uid = uc.get("id", "?")
        for key in REQUIRED:
            if key not in uc:
                errors.append(f"{uid}: missing field {key}")
        if uid in seen:
            errors.append(f"{uid}: duplicate id")
        seen.add(uid)
        if uc.get("state") not in STATES:
            errors.append(f"{uid}: unknown state {uc.get('state')}")
        for t in uc.get("tactics") or []:
            if t not in TACTICS:
                errors.append(f"{uid}: unknown tactic {t}")
        if uc.get("state") in STATES_LIVE and not (uc.get("detection") or {}).get("rules"):
            errors.append(f"{uid}: live use case without detection rules")
    return errors


def analyse(use_cases, onboarded, as_of, max_age, warn_days=14):
    live = [u for u in use_cases if u["state"] in STATES_LIVE]
    pipe = [u for u in use_cases if u["state"] in STATES_PIPELINE]
    by_state = {s: sum(1 for u in use_cases if u["state"] == s) for s in STATE_ORDER}

    scenarios = []
    for u in use_cases:
        if u["state"] != "retired" and u["scenario"] not in scenarios:
            scenarios.append(u["scenario"])
    by_scenario = [(s, sum(1 for u in live if u["scenario"] == s), sum(1 for u in pipe if u["scenario"] == s))
                   for s in scenarios]
    by_scenario.sort(key=lambda x: (-(x[1] + x[2]), scenarios.index(x[0])))

    by_tactic = [(t, sum(1 for u in live if t in (u["tactics"] or [])),
                  sum(1 for u in pipe if t in (u["tactics"] or []))) for t in TACTICS]

    tech_live = []
    for u in live:
        for t in u["attack"] or []:
            if t not in tech_live:
                tech_live.append(t)
    tech_pipe = []
    for u in pipe:
        for t in u["attack"] or []:
            if t not in tech_live and t not in tech_pipe:
                tech_pipe.append(t)

    no_runbook = [u["id"] for u in live if not u.get("runbook")]
    stale, expiring = [], []
    for u in live:
        tested = to_date((u.get("validation") or {}).get("last_tested"))
        if tested is None:
            stale.append(f"{u['id']} (never)")
            continue
        age = (as_of - tested).days
        if age > max_age:
            stale.append(f"{u['id']} ({tested.isoformat()}, {age} d)")
        elif age > max_age - warn_days:
            expiring.append(f"{u['id']} ({tested.isoformat()}, expires in {max_age - age} d)")
    missing_live, waiting = [], []
    for u in live + pipe:
        gap = [s for s in (u["sources"] or []) if s not in onboarded]
        if gap:
            (missing_live if u["state"] in STATES_LIVE else waiting).append(f"{u['id']} ({', '.join(gap)})")
    return {
        "total": len(use_cases), "live": len(live), "pipeline": len(pipe), "retired": by_state["retired"],
        "by_state": by_state, "by_scenario": by_scenario, "by_tactic": by_tactic,
        "tech_live": tech_live, "tech_pipe": tech_pipe,
        "no_runbook": no_runbook, "stale": stale, "expiring": expiring,
        "missing_live": missing_live, "waiting": waiting,
    }


def build_layer(name, res, use_cases):
    comments = {}
    for u in use_cases:
        if u["state"] == "retired":
            continue
        for t in u["attack"] or []:
            comments.setdefault(t, []).append(f"{u['id']} [{u['state']}] {u['name']}")
    techniques = []
    for t in res["tech_live"]:
        techniques.append({"techniqueID": t, "score": 2, "comment": "; ".join(comments[t])})
    for t in res["tech_pipe"]:
        techniques.append({"techniqueID": t, "score": 1, "comment": "; ".join(comments[t])})
    return {
        "name": name,
        "versions": VERSIONS,
        "domain": "enterprise-attack",
        "description": "score 2 = at least one live use case, score 1 = only in the pipeline. Not a claim of full coverage.",
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#ffe08a", "#7fc97f"], "minValue": 0, "maxValue": 2},
        "legendItems": [{"label": "pipeline", "color": "#ffe08a"}, {"label": "live", "color": "#7fc97f"}],
    }


def print_report(path, meta, res, as_of, max_age, layer_path, warn_days=14):
    print(f"L3-08 use-case coverage  (catalog: {path}, as of {as_of.isoformat()}, ATT&CK v{meta.get('attack_version', '?')})")
    print(f"use cases: {res['total']}   live: {res['live']}   pipeline: {res['pipeline']}   retired: {res['retired']}")
    print("by state : " + ", ".join(f"{s} {res['by_state'][s]}" for s in STATE_ORDER))
    print()
    print(f"{'scenario':<20}{'live':>6}{'pipeline':>10}")
    for s, lv, pp in res["by_scenario"]:
        print(f"{s:<20}{lv:>6}{pp:>10}")
    print()
    print(f"{'tactic':<24}{'live':>6}{'pipeline':>10}")
    for t, lv, pp in res["by_tactic"]:
        mark = ""
        if lv == 0 and pp == 0:
            mark = "   <-- GAP"
        elif lv == 0:
            mark = "   <-- no live coverage"
        print(f"{t:<24}{lv:>6}{pp:>10}{mark}")
    print()
    print(f"techniques with live coverage: {len(res['tech_live'])}   only in pipeline: {len(res['tech_pipe'])}")
    print(f"FLAG live without runbook      : {', '.join(res['no_runbook']) or 'none'}")
    print(f"FLAG live, test older than {max_age} d: {', '.join(res['stale']) or 'none'}")
    print(f"FLAG live, source not onboarded: {', '.join(res['missing_live']) or 'none'}")
    print(f"WARN live, test expires within {warn_days} d: {', '.join(res['expiring']) or 'none'}")
    print(f"WAIT pipeline blocked by source: {', '.join(res['waiting']) or 'none'}")
    if layer_path:
        print(f"navigator layer written: {layer_path} ({len(res['tech_live']) + len(res['tech_pipe'])} techniques)")


def has_flags(res):
    return bool(res["no_runbook"] or res["stale"] or res["missing_live"])


def selftest():
    def uc(i, state, attack, tactics, sources, runbook, tested, scenario="s1"):
        return {"id": i, "name": i, "scenario": scenario, "priority": 1, "phase": "0-30", "state": state,
                "attack": attack, "tactics": tactics, "sources": sources,
                "detection": {"rules": [1] if state in STATES_LIVE else []}, "runbook": runbook,
                "severity": "high", "false_positives": "x", "blind_spots": "x",
                "validation": {"last_tested": tested}, "owner": "x"}
    cases = [
        uc("A", "production", ["T1003.001"], ["credential-access"], ["win-dc"], "RB-A", "2027-02-08"),
        uc("B", "tuning", ["T1071.001"], ["command-and-control"], ["proxy"], None, "2026-11-20"),
        uc("C", "planned", ["T1490", "T1003.001"], ["impact"], ["backup"], None, None, "s2"),
        uc("D", "retired", ["T1110"], ["credential-access"], ["win-dc"], None, None),
        uc("E", "production", ["T1046"], ["discovery"], ["win-dc"], "RB-E", "2026-12-10"),
    ]
    assert validate(cases) == []
    bad = [dict(cases[0], state="live")]
    assert any("unknown state" in e for e in validate(bad))
    res = analyse(cases, ["win-dc"], date(2027, 3, 5), 90, 14)
    assert (res["total"], res["live"], res["pipeline"], res["retired"]) == (5, 3, 1, 1)
    assert res["tech_live"] == ["T1003.001", "T1071.001", "T1046"] and res["tech_pipe"] == ["T1490"]
    assert res["no_runbook"] == ["B"]
    assert res["stale"] == ["B (2026-11-20, 105 d)"]
    assert res["expiring"] == ["E (2026-12-10, expires in 5 d)"]
    assert res["missing_live"] == ["B (proxy)"] and res["waiting"] == ["C (backup)"]
    tac = {t: (lv, pp) for t, lv, pp in res["by_tactic"]}
    assert tac["credential-access"] == (1, 0) and tac["impact"] == (0, 1) and tac["exfiltration"] == (0, 0)
    assert res["by_scenario"][0] == ("s1", 3, 0)
    layer = build_layer("t", res, cases)
    assert [t["score"] for t in layer["techniques"]] == [2, 2, 2, 1]
    assert has_flags(res)
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L3-08 use-case catalog coverage report")
    ap.add_argument("--catalog", help="YAML catalog, e.g. L3-08-use-case-catalog.yml")
    ap.add_argument("--as-of", help="report date (UTC), default: catalog.updated or today")
    ap.add_argument("--max-test-age", type=int, default=90, help="days before a successful test counts as stale")
    ap.add_argument("--warn-days", type=int, default=14, help="warn when a live test expires within this many days")
    ap.add_argument("--layer", default="L3-08-coverage-layer.json", help="Navigator layer output file ('' to skip)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.catalog:
        ap.error("--catalog is required (or use --selftest)")
    try:
        import yaml
    except ImportError:
        print("PyYAML is missing: pip install pyyaml", file=sys.stderr)
        return 2
    try:
        with open(args.catalog, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        meta = doc.get("catalog") or {}
        use_cases = doc["use_cases"]
    except (OSError, KeyError, AttributeError, yaml.YAMLError) as exc:
        print(f"catalog error: {exc}", file=sys.stderr)
        return 2
    errors = validate(use_cases)
    if errors:
        print("validation errors:", file=sys.stderr)
        for e in errors:
            print("  " + e, file=sys.stderr)
        return 2
    as_of = to_date(args.as_of) if args.as_of else (to_date(meta.get("updated")) or date.today())
    res = analyse(use_cases, meta.get("onboarded_sources") or [], as_of, args.max_test_age, args.warn_days)
    if args.layer:
        layer = build_layer(f"{meta.get('name', 'use-case catalog')} {as_of.isoformat()}", res, use_cases)
        with open(args.layer, "w", encoding="utf-8") as fh:
            json.dump(layer, fh, indent=2)
    print_report(args.catalog, meta, res, as_of, args.max_test_age, args.layer, args.warn_days)
    return 1 if has_flags(res) else 0


if __name__ == "__main__":
    sys.exit(main())

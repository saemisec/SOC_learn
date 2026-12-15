#!/usr/bin/env python3
"""
L3-03 : Validation through adversary emulation
Score one emulation run and build the before/after coverage layers (chapter sections 3.5, 3.6).

For every step of the plan it asks the Wazuh indexer two questions, inside the step's own time window:
  1. did an EXPECTED alert fire?      -> query rule.id:(<expected_rules>) AND agent.name:<host>
  2. is the RAW telemetry there?      -> the step's telemetry_query
and turns the answers into a score (chapter section 2.6 / plan file):
  3 detected   an expected alert fired within grace_min (or a delayed analytic within delayed_hours -> 2)
  2 partial    only some expected rules fired, or an unexpected but related alert, or a delayed analytic
  1 logged     no useful alert, but the raw event is in archives
  0 blind      no telemetry at all
  NA not_tested the step was not run (missing from the run log)

Inputs
  --plan      L3-03-emulation-plan-EP-2027-01.yml       (needs PyYAML; on SRV-LNX01: ~/venv/bin/pip install pyyaml)
  --run-log   JSON written by L3-03-Invoke-EmulationPlan.ps1 -Record : per step start/end/marker/host/executed
  --label     R1 or R2 (free text, stored in the output)
Env (never on the command line or in history)
  WAZUH_INDEXER_URL (default https://10.10.10.50:9200)  WAZUH_INDEXER_USER (default admin)  WAZUH_INDEXER_PASS
Outputs
  --out       per-run result JSON (feeds --compare and the Navigator layer)
  --layer     an ATT&CK Navigator layer for THIS run (1..3 like L3-02; 0 and NA shown in grey)
  stdout      a Markdown table

Compare two runs and build the before/after layer:
  python3 L3-03-score-run.py --compare build/R1.json build/R2.json --layer-before build/nav-before.json \
      --layer-after build/nav-after.json
(--compare needs no indexer.)

Written for Wazuh 4.14.x (wazuh-alerts-* and wazuh-archives-* ; fields rule.id, agent.name, timestamp).
Index note: alerts are in wazuh-alerts-*, raw events in wazuh-archives-* (L3-01 turned archives on). Sensitive data:
the output names hosts and techniques only, no event content. A coverage map is confidential: keep it in the project folder.
Chapter L3-03. Not executed in the writing environment; run --selftest first.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:
    requests = None
try:
    import yaml
except ImportError:
    yaml = None

ALERTS = "wazuh-alerts-*"
ARCHIVES = "wazuh-archives-*"


def parse_ts(value):
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    elif len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(timezone.utc)


def count(session, url, index, query, start, end):
    """Number of docs matching query with start <= timestamp < end (both UTC)."""
    body = {
        "size": 0, "track_total_hits": True,
        "query": {"bool": {"filter": [
            {"query_string": {"query": query}},
            {"range": {"timestamp": {
                "gte": start.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                "lt": end.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            }}},
        ]}},
    }
    r = session.post(f"{url}/{index}/_search", json=body, timeout=30)
    r.raise_for_status()
    total = r.json().get("hits", {}).get("total", {})
    return total.get("value", 0) if isinstance(total, dict) else int(total or 0)


def score_step(expected_hits, expected_total, delayed_hits, telemetry_hits):
    """Pure decision function (unit-tested in selftest).
    expected_total = number of expected rule ids for the step (0 means "no rule should fire -> this step IS the gap").
    """
    if telemetry_hits == 0 and expected_hits == 0 and delayed_hits == 0:
        return "0"                      # blind: nothing at all
    if expected_total == 0:
        # no rule was expected: the best we can prove is that the raw event landed
        return "1" if telemetry_hits > 0 else "0"
    if expected_hits >= expected_total:
        return "3"                      # every expected rule fired in the real-time window
    if expected_hits > 0:
        return "2"                      # some but not all expected rules
    if delayed_hits > 0:
        return "2"                      # a scheduled analytic caught it late
    if telemetry_hits > 0:
        return "1"                      # data is there, no alert -> a real gap to fix
    return "0"


ORDER = {"0": 0, "1": 1, "2": 2, "3": 3}


def cap_score(sc, cap):
    """Lower sc to cap when cap is set and stricter. Never raises a score. Returns (score, was_capped)."""
    if cap is None:
        return sc, False
    if ORDER[sc] > ORDER[str(cap)]:
        return str(cap), True
    return sc, False


def rules_query(ids, host):
    ids_s = " OR ".join(str(i) for i in ids)
    return f"rule.id:({ids_s}) AND agent.name:{host}"


def run_scoring(args):
    if yaml is None:
        sys.exit("PyYAML needed: pip install pyyaml")
    if requests is None:
        sys.exit("requests needed: pip install requests")
    doc = yaml.safe_load(open(args.plan, encoding="utf-8"))
    steps = doc["steps"]
    run_log = json.loads(open(args.run_log, encoding="utf-8").read())
    executed = run_log["steps"]          # {step_id: {start, end, host, executed}}

    pwd = os.environ.get("WAZUH_INDEXER_PASS")
    if not pwd:
        sys.exit("set WAZUH_INDEXER_PASS (read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS)")
    url = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    s = requests.Session()
    s.auth = (os.environ.get("WAZUH_INDEXER_USER", "admin"), pwd)
    s.verify = not args.insecure
    if args.insecure:
        requests.packages.urllib3.disable_warnings()

    results = {"label": args.label, "plan": doc["plan"]["id"], "steps": {}, "techniques": {}}
    print(f"# Emulation run {args.label} ({doc['plan']['id']})\n")
    print(f"{'step':5} {'host':9} {'score':5} {'expected':8} {'got':3} {'raw':3}  techniques")
    for st in steps:
        sid = st["id"]
        info = executed.get(sid)
        if not info or not info.get("executed", True):
            results["steps"][sid] = {"score": "NA", "techniques": st["techniques"]}
            print(f"{sid:5} {'-':9} {'NA':5} {'-':8} {'-':3} {'-':3}  {','.join(st['techniques'])}")
            continue
        host = info["host"]
        start = parse_ts(info["start"]) - timedelta(minutes=1)
        end_real = parse_ts(info["end"]) + timedelta(minutes=st.get("grace_min", 10))
        expected = list(st.get("expected_rules") or [])
        if args.label != "R1":
            expected += list(st.get("new_rule_since_R2") or [])
        exp_total = len(expected)
        exp_hits = 0
        if expected:
            exp_hits = min(exp_total, _distinct_rule_hits(s, url, expected, host, start, end_real))
        # delayed analytic window
        delayed = 0
        if st.get("delayed_hours"):
            end_del = parse_ts(info["end"]) + timedelta(hours=st["delayed_hours"])
            dq = rules_query(expected or [0], host)
            delayed = count(s, url, ALERTS, dq, end_real, end_del)
        tq = st["telemetry_query"].replace("{host}", host)
        raw = count(s, url, ARCHIVES, tq, start, end_real)
        sc = score_step(exp_hits, exp_total, delayed, raw)
        # analyst cap: a documented reason to score lower than the mechanical result (e.g. a list-bound rule that
        # fires but covers only its list). Never used to raise a score. See the plan's max_score and chapter 3.8.
        sc, capped = cap_score(sc, st.get("max_score"))
        results["steps"][sid] = {"score": sc, "host": host, "techniques": st["techniques"], "capped": capped,
                                 "expected": expected, "expected_hits": exp_hits, "raw": raw, "delayed": delayed}
        note = "  (capped)" if capped else ""
        print(f"{sid:5} {host:9} {sc:5} {exp_total:<8} {exp_hits:<3} {raw:<3}  {','.join(st['techniques'])}{note}")

    # technique score = MIN over steps that exercise it (NA is ignored unless it is the only one)
    order = {"0": 0, "1": 1, "2": 2, "3": 3}
    for st in steps:
        sc = results["steps"][st["id"]]["score"]
        for t in st["techniques"]:
            cur = results["techniques"].get(t)
            if sc == "NA":
                results["techniques"].setdefault(t, "NA")
                continue
            if cur is None or cur == "NA" or order[sc] < order.get(cur, 9):
                results["techniques"][t] = sc

    if args.out:
        _write(args.out, results)
        print(f"\nrun result -> {args.out}")
    if args.layer:
        write_layer(args.layer, results["techniques"], f"L3-03 {args.label}",
                    doc["plan"]["attack_version"])
        print(f"Navigator layer -> {args.layer}")
    return 0


def _distinct_rule_hits(session, url, ids, host, start, end):
    """How many of the expected rule ids fired at least once (not the total alert count)."""
    body = {
        "size": 0,
        "query": {"bool": {"filter": [
            {"terms": {"rule.id": [str(i) for i in ids]}},
            {"term": {"agent.name": host}},
            {"range": {"timestamp": {
                "gte": start.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                "lt": end.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            }}},
        ]}},
        "aggs": {"r": {"terms": {"field": "rule.id", "size": 50}}},
    }
    r = session.post(f"{url}/{ALERTS}/_search", json=body, timeout=30)
    r.raise_for_status()
    return len(r.json().get("aggregations", {}).get("r", {}).get("buckets", []))


SCORE_TO_NAV = {"0": 0, "1": 1, "2": 2, "3": 3, "NA": 0}


def write_layer(path, techniques, name, attack_ver):
    techs = []
    for t, sc in sorted(techniques.items()):
        techs.append({"techniqueID": t, "score": SCORE_TO_NAV[sc],
                      "comment": f"EP-2027-01 score {sc}", "enabled": sc != "NA"})
    layer = {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "5.3.2", "attack": attack_ver.split(".")[0]},
        "domain": "enterprise-attack",
        "description": f"{name}. 0=blind 1=logged 2=partial 3=detected. Lab coverage map - CONFIDENTIAL.",
        "techniques": techs,
        "gradient": {"colors": ["#b3b3b3", "#fde0c5", "#facba6", "#2e8b57"], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": "0 blind / NA", "color": "#b3b3b3"},
                        {"label": "1 logged", "color": "#fde0c5"},
                        {"label": "2 partial", "color": "#facba6"},
                        {"label": "3 detected", "color": "#2e8b57"}],
    }
    _write(path, layer)


def _write(path, obj):
    from pathlib import Path
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2), encoding="utf-8")


def compare(args):
    before = json.loads(open(args.compare[0], encoding="utf-8").read())
    after = json.loads(open(args.compare[1], encoding="utf-8").read())
    bt, at = before["techniques"], after["techniques"]
    order = {"0": 0, "1": 1, "2": 2, "3": 3, "NA": -1}
    allt = sorted(set(bt) | set(at))
    print(f"# Coverage delta  {before['label']} -> {after['label']}\n")
    print(f"{'technique':12} {'before':7} {'after':7} change")
    improved = regressed = same = 0
    for t in allt:
        b, a = bt.get(t, "NA"), at.get(t, "NA")
        mark = "="
        if order[a] > order[b]:
            mark, improved = "UP  (+)", improved + 1
        elif order[a] < order[b]:
            mark, regressed = "DOWN (!)", regressed + 1
        else:
            same += 1
        print(f"{t:12} {b:7} {a:7} {mark}")
    det_b = sum(1 for v in bt.values() if v == "3")
    det_a = sum(1 for v in at.values() if v == "3")
    print(f"\ndetected (score 3): {det_b} -> {det_a}   improved: {improved}   regressed: {regressed}   unchanged: {same}")
    if regressed:
        print("REGRESSION: a technique dropped. A re-test must never lose coverage silently; investigate before reporting.")
    if args.layer_before:
        write_layer(args.layer_before, bt, f"L3-03 {before['label']} (before)", "20.1")
        print(f"before layer -> {args.layer_before}")
    if args.layer_after:
        write_layer(args.layer_after, at, f"L3-03 {after['label']} (after)", "20.1")
        print(f"after layer -> {args.layer_after}")
    return 0


def selftest():
    # blind / logged / partial / detected
    assert score_step(0, 2, 0, 0) == "0"
    assert score_step(0, 2, 0, 5) == "1"
    assert score_step(1, 2, 0, 5) == "2"
    assert score_step(2, 2, 0, 5) == "3"
    assert score_step(0, 2, 3, 5) == "2"          # delayed analytic
    # a step that IS the gap (no rule expected): best case is "logged"
    assert score_step(0, 0, 0, 5) == "1"
    assert score_step(0, 0, 0, 0) == "0"
    # analyst cap lowers but never raises
    assert cap_score("3", "2") == ("2", True)
    assert cap_score("1", "2") == ("1", False)
    assert cap_score("3", None) == ("3", False)
    # parse_ts accepts Wazuh and ISO Z
    assert parse_ts("2027-05-06T09:04:00.118+0000").hour == 9
    assert parse_ts("2027-05-06T09:04:00Z").minute == 4
    # layer scores map
    assert SCORE_TO_NAV["3"] == 3 and SCORE_TO_NAV["NA"] == 0
    print("selftest OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="L3-03 emulation scorer and before/after layers")
    ap.add_argument("--plan")
    ap.add_argument("--run-log")
    ap.add_argument("--label", default="R1")
    ap.add_argument("--out")
    ap.add_argument("--layer")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--compare", nargs=2, metavar=("BEFORE.json", "AFTER.json"))
    ap.add_argument("--layer-before")
    ap.add_argument("--layer-after")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.compare:
        return compare(a)
    if not (a.plan and a.run_log):
        ap.error("--plan and --run-log are required (or use --selftest / --compare)")
    return run_scoring(a)


if __name__ == "__main__":
    sys.exit(main())

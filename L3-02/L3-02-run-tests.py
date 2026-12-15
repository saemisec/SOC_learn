#!/usr/bin/env python3
"""
L3-02 : Detection engineering - test runner for the detection repository (chapter sections 3.3 - 3.10 and 4).

Three sub-commands, standard library only (Python 3.10+, no pip packages):

  logtest      Send every test event of L3-02-test-events.jsonl to the Wazuh logtest API (PUT /logtest) and compare
               the final rule (id, level) with the expectation. Exit code 1 if any test fails.
               This is the unit test of the Wazuh translation. It runs against the rules ON DISK of the manager,
               so it is only meaningful after the new rule file is installed there (chapter 3.3, staging trade-off).

  backtest     Run Lucene queries (output of "sigma convert -t opensearch -p L3-02-pysigma-wazuh-pipeline.yml") against
               wazuh-archives-* for a time window and print total hits, hits per host and per day.
               This estimates the false-positive volume of a rule on REAL past data before it goes live.

  sigma-events Convert the Wazuh-shaped test events into Sigma field names (one JSONL per log source) for
               "sigma match", so the Sigma rule itself is tested, not only its Wazuh translation.

Where to run: SRV-LNX01 (10.10.10.30), user analyst, inside the detection repository.
  - logtest needs TCP 55000 to the manager (allowed from the LAN, L1-03 3.8) and an API user with the logtest
    permission. Password: environment variable WAZUH_API_PASS or an interactive prompt. Never on the command line.
  - backtest needs TCP 9200 to the indexer (allowed only from 10.10.10.30) and the read-only user hunt_ro (L3-01 10.2).
    Password: environment variable WAZUH_INDEXER_PASS or a prompt.

Examples:
  python3 L3-02-run-tests.py logtest --api-user l302_ci --results build/test-results.json
  python3 L3-02-run-tests.py logtest --only DE-2027-006
  python3 L3-02-run-tests.py backtest --queries build/lucene --from 2027-03-22T08:00:00Z --to 2027-04-05T08:00:00Z
  python3 L3-02-run-tests.py sigma-events --out build/sigma-events

TLS: the lab uses the self-signed certificates created by the Wazuh installer. Pass --ca /path/root-ca.pem to verify;
without it the script does not verify and prints a warning (acceptable in the isolated lab only).

Confidentiality: backtest output contains host names and command lines from real logs. In a client environment keep
it inside the client's systems (chapter 3.3).

Chapter L3-02. Not executed in the writing environment: the first run in your lab is the real test.
"""
import argparse
import base64
import getpass
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_TESTS = HERE / "L3-02-test-events.jsonl"


# ----------------------------------------------------------------------------------------------------------------- HTTP
def ssl_context(ca):
    if ca:
        return ssl.create_default_context(cafile=ca)
    print("WARNING: TLS certificate NOT verified (lab only). Use --ca to verify.", file=sys.stderr)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http(method, url, ctx, headers=None, body=None, timeout=30):
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def basic(user, password):
    tok = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


def secret(env_name, prompt):
    val = os.environ.get(env_name)
    if val:
        return val
    return getpass.getpass(prompt)


# -------------------------------------------------------------------------------------------------------------- tests
def load_tests(path, only=None):
    tests = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                t = json.loads(line)
            except json.JSONDecodeError as e:
                sys.exit(f"{path}:{n}: invalid JSON: {e}")
            for k in ("id", "detection", "log_format", "location", "expect", "event"):
                if k not in t:
                    sys.exit(f"{path}:{n}: missing key '{k}'")
            if only and not (t["detection"] == only or t["id"].startswith(only)):
                continue
            tests.append(t)
    ids = [t["id"] for t in tests]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        sys.exit(f"duplicate test ids: {sorted(dup)}")
    return tests


def judge(expect, rule_id, level):
    """Return (ok, reason)."""
    if "rule" in expect:
        if rule_id != str(expect["rule"]):
            return False, f"expected rule {expect['rule']}, got {rule_id}"
        if "level" in expect and level != int(expect["level"]):
            return False, f"expected level {expect['level']}, got {level}"
        return True, "ok"
    if "not_rules" in expect:
        if rule_id in {str(r) for r in expect["not_rules"]}:
            return False, f"rule {rule_id} must NOT be the final rule"
        return True, f"ok (final {rule_id or 'none'})"
    return False, "expect needs 'rule' or 'not_rules'"


def cmd_logtest(a):
    tests = load_tests(a.tests, a.only)
    if not tests:
        sys.exit("no tests selected")
    ctx = ssl_context(a.ca)
    base = f"https://{a.manager}:{a.api_port}"
    pw = secret("WAZUH_API_PASS", f"Wazuh API password for {a.api_user}: ")
    st, raw = http("POST", f"{base}/security/user/authenticate?raw=true", ctx, basic(a.api_user, pw))
    if st != 200:
        sys.exit(f"API authentication failed ({st}): {raw[:200]}")
    hdr = {"Authorization": f"Bearer {raw.strip()}"}

    results, sessions, failed = [], {}, 0
    for t in tests:
        # Events of one correlation chain share a logtest session (L1-02 3.7.4); default: a fresh session per test.
        sess_name = t.get("session")
        body = {
            "event": t["event"] if isinstance(t["event"], str) else json.dumps(t["event"], ensure_ascii=False),
            "log_format": t["log_format"],
            "location": t["location"],
        }
        if sess_name and sess_name in sessions:
            body["token"] = sessions[sess_name]
        st, raw = http("PUT", f"{base}/logtest", ctx, hdr, body)
        rule_id, level, desc, err = "", 0, "", ""
        if st != 200:
            err = f"HTTP {st}: {raw[:160]}"
        else:
            data = json.loads(raw).get("data", {})
            if sess_name:
                sessions[sess_name] = data.get("token", "")
            elif data.get("token"):
                # close the session we do not need any more (DELETE /logtest/sessions/{token})
                http("DELETE", f"{base}/logtest/sessions/{data['token']}", ctx, hdr)
            rule = (data.get("output") or {}).get("rule") or {}
            rule_id, level, desc = str(rule.get("id", "")), int(rule.get("level", 0) or 0), rule.get("description", "")
            if data.get("messages"):
                err = "; ".join(m for m in data["messages"] if "WARNING" in m or "ERROR" in m)[:160]
        ok, reason = (False, err) if st != 200 else judge(t["expect"], rule_id, level)
        failed += 0 if ok else 1
        results.append({"id": t["id"], "detection": t["detection"], "kind": t.get("kind", ""), "ok": ok,
                        "rule": rule_id, "level": level, "reason": reason, "description": desc})
        mark = "PASS" if ok else "FAIL"
        print(f"{mark}  {t['id']:<20} {t['detection']:<15} final={rule_id or '-':<7} L{level:<3} {reason}")
        if err and ok:
            print(f"      logtest message: {err}")

    for tok in sessions.values():
        if tok:
            http("DELETE", f"{base}/logtest/sessions/{tok}", ctx, hdr)
    print(f"\n{len(tests) - failed} PASS, {failed} FAIL of {len(tests)}")
    if a.results:
        Path(a.results).parent.mkdir(parents=True, exist_ok=True)
        with open(a.results, "w", encoding="utf-8") as fh:
            json.dump({"suite": "L3-02 logtest", "manager": a.manager, "results": results}, fh, indent=2)
        print(f"results written to {a.results}")
    sys.exit(1 if failed else 0)


# ----------------------------------------------------------------------------------------------------------- backtest
def read_queries(path):
    """A directory of *.txt/*.lucene files (one query per file, file stem = name), or one file with
    'name<TAB>query' lines. sigma convert --output-dir build/lucene --output-filename-template '{stem}-{index}.txt'
    produces the first form."""
    p = Path(path)
    out = []
    if p.is_dir():
        for f in sorted(p.iterdir()):
            if f.suffix in (".txt", ".lucene"):
                q = f.read_text(encoding="utf-8").strip()
                if q:
                    out.append((f.stem, q))
    else:
        for line in p.read_text(encoding="utf-8").splitlines():
            if "\t" in line and not line.startswith("#"):
                name, q = line.split("\t", 1)
                out.append((name.strip(), q.strip()))
    if not out:
        sys.exit(f"no queries found in {path}")
    return out


def cmd_backtest(a):
    ctx = ssl_context(a.ca)
    pw = secret("WAZUH_INDEXER_PASS", f"Indexer password for {a.idx_user}: ")
    hdr = basic(a.idx_user, pw)
    url = f"https://{a.indexer}:9200/{urllib.parse.quote(a.index, safe='*,-')}/_search"
    print(f"index {a.index}  window {a.time_from} -> {a.time_to} (field {a.time_field})\n")
    print(f"{'query':<42} {'hits':>7}  top hosts / days")
    for name, q in read_queries(a.queries):
        body = {
            "size": 0,
            "track_total_hits": True,
            "query": {"bool": {"filter": [
                {"query_string": {"query": q, "analyze_wildcard": False}},
                {"range": {a.time_field: {"gte": a.time_from, "lt": a.time_to}}},
            ]}},
            "aggs": {
                "host": {"terms": {"field": "agent.name", "size": 10}},
                "day": {"date_histogram": {"field": a.time_field, "calendar_interval": "1d", "min_doc_count": 1}},
            },
        }
        st, raw = http("POST", url, ctx, hdr, body, timeout=120)
        if st != 200:
            print(f"{name:<42} ERROR {st}: {raw[:200]}")
            continue
        r = json.loads(raw)
        hits = r["hits"]["total"]["value"]
        hosts = ", ".join(f"{b['key']}={b['doc_count']}" for b in r["aggregations"]["host"]["buckets"]) or "-"
        days = len(r["aggregations"]["day"]["buckets"])
        print(f"{name:<42} {hits:>7}  {hosts}  ({days} days with hits)")
        if a.show and hits:
            body2 = {"size": a.show, "_source": ["timestamp", "agent.name", "rule.id",
                                                  "data.win.eventdata.commandLine", "data.win.eventdata.targetObject",
                                                  "data.win.system.message", "full_log"],
                     "query": body["query"], "sort": [{a.time_field: "asc"}]}
            st2, raw2 = http("POST", url, ctx, hdr, body2, timeout=120)
            if st2 == 200:
                for h in json.loads(raw2)["hits"]["hits"]:
                    s = h["_source"]
                    print(f"    {s.get('timestamp', '')} {s.get('agent', {}).get('name', '')} {json.dumps(s.get('data', s.get('full_log', '')))[:220]}")


# ------------------------------------------------------------------------------------------------------- sigma-events
SYSMON_CATEGORY = {"1": "process_creation", "10": "process_access", "11": "file_event", "13": "registry_set",
                   "22": "dns_query", "3": "network_connection"}
EXECVE_ARG = re.compile(r'\b(a\d+)=("([^"]*)"|(\S+))')


def to_sigma(t):
    """Return (logsource_key, event_dict) in Sigma field names, or None."""
    ev = t["event"]
    if t["log_format"] == "eventchannel":
        sysd, data = ev["win"]["system"], ev["win"].get("eventdata", {})
        out = {"EventID": int(sysd["eventID"]), "Channel": sysd.get("channel", ""), "Computer": sysd.get("computer", "")}
        if sysd.get("providerName") == "Microsoft-Windows-Sysmon":
            cat = SYSMON_CATEGORY.get(sysd["eventID"])
            if not cat:
                return None
            for k, v in data.items():
                out[k[0].upper() + k[1:]] = v          # commandLine -> CommandLine
            return f"windows_{cat}", out
        if sysd.get("providerName") == "Microsoft-Windows-Windows Defender":
            out["NewValue"] = data.get("new Value", "")
            out["OldValue"] = data.get("old Value", "")
            return "windows_windefend", out
        return None
    if t["log_format"] == "audit" and isinstance(ev, str) and "type=EXECVE" in ev:
        execve = ev.split("type=EXECVE", 1)[1].split(" type=", 1)[0]
        out = {"type": "EXECVE"}
        for m in EXECVE_ARG.finditer(execve):
            out[m.group(1)] = m.group(3) if m.group(3) is not None else m.group(4)
        return "linux_auditd", out
    return None


SIGMA_MATCH_ARGS = {
    "windows_process_creation": "--product windows --category process_creation",
    "windows_registry_set": "--product windows --category registry_set",
    "windows_process_access": "--product windows --category process_access",
    "windows_windefend": "--product windows --service windefend",
    "linux_auditd": "--product linux --service auditd",
}


def cmd_sigma_events(a):
    tests = load_tests(a.tests, a.only)
    buckets = defaultdict(list)
    for t in tests:
        r = to_sigma(t)
        if r:
            key, ev = r
            ev["_test_id"] = t["id"]
            buckets[key].append(ev)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for key, evs in buckets.items():
        f = out / f"{key}.jsonl"
        with open(f, "w", encoding="utf-8") as fh:
            for e in evs:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        print(f"{f}  ({len(evs)} events)")
        print(f"   sigma match {SIGMA_MATCH_ARGS.get(key, '--ignore-logsource')} -F jsonl -e {f} L3-02-sigma-rules.yml")


# ---------------------------------------------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="L3-02 detection test runner")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("logtest", help="unit-test Wazuh rules through the logtest API")
    p.add_argument("--tests", default=str(DEFAULT_TESTS))
    p.add_argument("--only", help="detection ID (DE-2027-003) or test id prefix")
    p.add_argument("--manager", default="10.10.10.50")
    p.add_argument("--api-port", default=55000, type=int)
    p.add_argument("--api-user", default="l302_ci")
    p.add_argument("--ca")
    p.add_argument("--results", help="write JSON results (input of L3-02-coverage.py)")
    p.set_defaults(func=cmd_logtest)

    p = sub.add_parser("backtest", help="count matches of converted Sigma queries on wazuh-archives-*")
    p.add_argument("--queries", required=True, help="directory of query files or a name<TAB>query file")
    p.add_argument("--from", dest="time_from", required=True)
    p.add_argument("--to", dest="time_to", required=True)
    p.add_argument("--index", default="wazuh-archives-4.x-*")
    p.add_argument("--time-field", default="timestamp")
    p.add_argument("--indexer", default="10.10.10.50")
    p.add_argument("--idx-user", default="hunt_ro")
    p.add_argument("--ca")
    p.add_argument("--show", type=int, default=0, help="print the first N matching documents")
    p.set_defaults(func=cmd_backtest)

    p = sub.add_parser("sigma-events", help="export test events in Sigma field names for 'sigma match'")
    p.add_argument("--tests", default=str(DEFAULT_TESTS))
    p.add_argument("--only")
    p.add_argument("--out", default="build/sigma-events")
    p.set_defaults(func=cmd_sigma_events)

    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()

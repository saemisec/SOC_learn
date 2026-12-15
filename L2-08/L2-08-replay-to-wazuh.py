#!/usr/bin/env python3
"""
L2-08 : replay the chapter's constructed cloud telemetry into Wazuh, or test it against the rules with logtest.

Why : the L1-03 lab has no Microsoft 365 / Entra / AWS / Azure tenant (chapter L2-08 section 3.1). This script turns
      L2-08-sample-cloud-logs.jsonl into flat JSON lines that the Wazuh JSON decoder reads, so the rules in
      L2-08-wazuh-rules.xml fire in the lab as they would on streamed cloud logs.

IMPORTANT : the output format is THIS CHAPTER'S OWN replay format ("integration": "l208-replay").
            It is not what the Wazuh office365 or ms-graph modules write. With a real tenant, re-point the rules
            (chapter section 3.10 and the header of L2-08-wazuh-rules.xml) and re-test with wazuh-logtest.

What the script changes in each record (structural normalisation only, no detection logic):
  - arrays of {Name, Value} (UAL Parameters, OperationProperties, ExtendedProperties) -> objects params.<Name>
  - authenticationDetails / appliedConditionalAccessPolicies / signInEventTypes -> one string each
  - Entra audit targetResources[0] -> target.*, modifiedProperties -> modified.<name with . replaced by _>
  - UAL ClientIP "ip:port" -> l208.ip without port
  - adds l208.source, l208.tag, l208.note, l208.user (lower case UPN or caller), l208.ip, l208.event_time
    (the event's own time; the Wazuh alert timestamp is the ingest time, not the event time)
  Why the arrays are flattened : how the Wazuh 4.x JSON decoder exposes arrays of objects to <field> was not verified
  for this chapter (section 10.4). Objects and scalars are safe.

Where : SRV-LNX01 (10.10.10.30, Wazuh agent 003), Python 3.10+, standard library only.
Usage :
  # 1) write to the file the agent watches (L2-08-wazuh-localfile.xml), as root:
  sudo python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --out /var/log/l208/cloud-replay.json
  sudo python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --out /var/log/l208/cloud-replay.json \
       --tag INC-2027-007 --delay 0.5
  # 2) or test each record against the manager rules without ingesting (logtest API, no alert is stored):
  WAZUH_API_USER=wazuh-wui WAZUH_API_PASS='<vault SOC-LAB>' \
       python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --logtest https://10.10.10.50:55000
  # 3) or just print the flattened lines:
  python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --print
Confirm : Wazuh dashboard, Threat Hunting, query  rule.groups:l208  for the replay window.
          Logtest mode prints one line per record: note, final rule id, level, description.
The --logtest mode keeps ONE session token for the whole file so frequency rules (102821) can correlate.
Not executed in the writing environment. Read it before the first run.
"""
import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.request
import base64


def kv_list(items):
    out = {}
    for p in items or []:
        if isinstance(p, dict) and "Name" in p:
            out[str(p["Name"]).replace(".", "_")] = str(p.get("Value", ""))
    return out


def strip_port(ip):
    ip = str(ip or "").strip()
    m = re.match(r"^\[(.+)\]:\d+$", ip)
    if m:
        return m.group(1)
    if ip.count(":") == 1 and "." in ip:
        return ip.split(":")[0]
    return ip


def flat_signin(r):
    s = {k: v for k, v in r.items() if not isinstance(v, list)}
    s["authDetails"] = " | ".join(
        f"{d.get('authenticationMethod', '')}: {d.get('authenticationStepResultDetail', '')}"
        for d in r.get("authenticationDetails", []) or [])
    s["caPolicies"] = " | ".join(
        f"{p.get('displayName', '')}: {p.get('result', '')}" for p in r.get("appliedConditionalAccessPolicies", []) or [])
    s["signInEventTypes"] = ",".join(r.get("signInEventTypes", []) or [])
    if s.get("autonomousSystemNumber") is not None:
        s["autonomousSystemNumber"] = str(s["autonomousSystemNumber"])
    if isinstance(s.get("status"), dict):
        s["status"] = dict(s["status"])
        s["status"]["errorCode"] = str(s["status"].get("errorCode"))
    return s, str(r.get("userPrincipalName", "")).lower(), r.get("ipAddress", ""), r.get("createdDateTime", "")


def flat_audit(r):
    a = {k: v for k, v in r.items() if not isinstance(v, list)}
    tgts = r.get("targetResources", []) or []
    if tgts:
        t = tgts[0]
        a["target"] = {k: v for k, v in t.items() if not isinstance(v, list)}
        a["modified"] = {str(m.get("displayName", "")).replace(".", "_"): str(m.get("newValue", ""))
                         for m in t.get("modifiedProperties", []) or []}
    a["details"] = {str(d.get("key", "")).replace(" ", "_").replace(".", "_"): str(d.get("value", ""))
                    for d in r.get("additionalDetails", []) or []}
    who = r.get("initiatedBy") or {}
    user = who.get("user") or {}
    app = who.get("app") or {}
    return a, str(user.get("userPrincipalName") or app.get("displayName") or "").lower(), \
        user.get("ipAddress", ""), r.get("activityDateTime", "")


def flat_ual(r):
    u = {k: v for k, v in r.items() if not isinstance(v, list)}
    u["params"] = {**kv_list(r.get("Parameters")), **kv_list(r.get("OperationProperties"))}
    u["extended"] = kv_list(r.get("ExtendedProperties"))
    if "Folders" in r:
        u["folderCount"] = str(len(r.get("Folders") or []))
    if "OperationCount" in u:
        u["OperationCount"] = str(u["OperationCount"])
    if "RecordType" in u:
        u["RecordType"] = str(u["RecordType"])
    ip = strip_port(r.get("ClientIP") or r.get("ClientIPAddress"))
    return u, str(r.get("UserId", "")).lower(), ip, r.get("CreationTime", "")


def flat_generic(r, user_keys, ip_keys, time_key):
    def dig(d, path):
        for p in path.split("."):
            d = d.get(p) if isinstance(d, dict) else None
        return d
    user = next((dig(r, k) for k in user_keys if dig(r, k)), "")
    ip = next((dig(r, k) for k in ip_keys if dig(r, k)), "")
    return r, str(user).lower(), ip, dig(r, time_key) or ""


def convert(wrapper):
    src, rec = wrapper.get("source"), wrapper.get("record", {})
    if src == "signIns":
        body, user, ip, t = flat_signin(rec)
        key = "signin"
    elif src == "directoryAudits":
        body, user, ip, t = flat_audit(rec)
        key = "audit"
    elif src == "ual":
        body, user, ip, t = flat_ual(rec)
        key = "ual"
    elif src == "cloudtrail":
        body, user, ip, t = flat_generic(rec, ["userIdentity.userName", "userIdentity.arn"], ["sourceIPAddress"],
                                         "eventTime")
        key = "cloudtrail"
    elif src == "azureActivity":
        body, user, ip, t = flat_generic(rec, ["caller"], ["httpRequest.clientIpAddress"], "eventTimestamp")
        key = "azact"
    else:
        return None
    return {
        "integration": "l208-replay",
        "l208": {"source": src, "tag": wrapper.get("tag", ""), "note": wrapper.get("note", "")[:120],
                 "user": user, "ip": strip_port(ip), "event_time": t},
        key: body,
    }


def logtest(api, events):
    user, pw = os.environ.get("WAZUH_API_USER"), os.environ.get("WAZUH_API_PASS")
    if not user or not pw:
        sys.exit("set WAZUH_API_USER and WAZUH_API_PASS")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # lab manager uses the self-signed certificate from the installer (L1-03)
    ctx.verify_mode = ssl.CERT_NONE

    def call(method, path, body=None, token=None, basic=False):
        req = urllib.request.Request(api + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header("Content-Type", "application/json")
        if basic:
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())
        if token:
            req.add_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            return resp.read().decode()

    token = call("POST", "/security/user/authenticate?raw=true", basic=True).strip()
    session = None
    for ev in events:
        body = {"event": json.dumps(ev, separators=(",", ":")), "log_format": "json",
                "location": "/var/log/l208/cloud-replay.json"}
        if session:
            body["token"] = session
        out = json.loads(call("PUT", "/logtest", body, token=token))
        data = out.get("data", {})
        session = data.get("token", session)
        rule = (data.get("output") or {}).get("rule") or {}
        print(f"{ev['l208']['note'][:44]:<44} rule {rule.get('id', 'none'):<7} lvl {str(rule.get('level', '-')):<3} "
              f"{rule.get('description', '')}")
    if session:
        call("DELETE", f"/logtest/sessions/{session}", token=token)


def main():
    ap = argparse.ArgumentParser(description="L2-08 cloud log replay for Wazuh")
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", help="append flattened JSON lines to this file (watched by the Wazuh agent)")
    ap.add_argument("--logtest", metavar="API_URL", help="send each line to the Wazuh logtest API instead")
    ap.add_argument("--print", action="store_true", help="print flattened lines to stdout")
    ap.add_argument("--tag", help="only records with this tag")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between lines in --out mode")
    a = ap.parse_args()

    events = []
    with open(a.inp, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            w = json.loads(line)
            if a.tag and w.get("tag") != a.tag:
                continue
            ev = convert(w)
            if ev:
                events.append(ev)
    print(f"{len(events)} events", file=sys.stderr)

    if a.print:
        for ev in events:
            print(json.dumps(ev, separators=(",", ":")))
    if a.logtest:
        logtest(a.logtest.rstrip("/"), events)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "a", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
                fh.flush()
                time.sleep(a.delay)
        print(f"appended to {a.out}", file=sys.stderr)
    if not (a.print or a.logtest or a.out):
        ap.error("choose --out, --logtest or --print")
    return 0


if __name__ == "__main__":
    sys.exit(main())

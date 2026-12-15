#!/var/ossec/framework/python/bin/python3
"""
L3-07 : Automation and SOAR - Wazuh custom integration: Wazuh alert -> TheHive alert with dedup, Cortex
enrichment, and (for a short list of rules) a case plus a containment request that waits for a human in Shuffle.
Chapter sections 3.7 to 3.11.

Install on the Wazuh manager (10.10.10.50), root:
  cp L3-07-custom-l307-thehive.py /var/ossec/integrations/custom-l307-thehive.py
  chown root:wazuh /var/ossec/integrations/custom-l307-thehive.py && chmod 750 /var/ossec/integrations/custom-l307-thehive.py
  install -d -o wazuh -g wazuh -m 750 /var/ossec/var/l307 /var/ossec/var/l307/spool /var/ossec/var/l307/spool/dead
  cp L3-07-l307-soar.example.json /var/ossec/etc/l307-soar.json   (then put the real keys in it)
  chown root:wazuh /var/ossec/etc/l307-soar.json && chmod 640 /var/ossec/etc/l307-soar.json
  ossec.conf: block 1 of L3-07-wazuh-ossec-additions.xml
  cron (root): */5 * * * * /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-l307-thehive.py --drain-spool

How integratord calls it (Wazuh 4.x, same as L3-06):
  custom-l307-thehive.py <alert_file> <api_key> <hook_url> [debug]
  <api_key> is ignored on purpose: keys live in /var/ossec/etc/l307-soar.json, not in a process argument.

Other modes (run by hand as root on the manager):
  --drain-spool            retry alerts that could not be delivered
  --test-alert FILE        process one saved alert JSON (e.g. copied from alerts.json) and print what happens
  --check                  test TheHive, Cortex and Shuffle reachability with the configured keys

Pipeline for one alert
  1. real host: agent.name, or data.source.agent_name for events the manager created (L3-06 MISP hits)
  2. observables from the alert, each with a TLP: identities and internal IPs AMBER (2), public IOCs GREEN (1).
     Cortex refuses to send an observable to an analyzer whose Max TLP is lower (chapter section 2.5).
  3. fingerprint = sha256(rule.id | host | key); key depends on the alert (image or SHA256, query name, IOC value)
  4. dedup in SQLite with a sliding window (dedup_window_s). A duplicate updates l307-occurrences and
     l307-last-seen on the existing TheHive alert and adds new observables; no new alert, no new enrichment.
     sourceRef = "wz-<fp16>-<period>": a new period starts when the window has passed. TheHive keeps
     type+source+sourceRef unique, so a retry after a timeout cannot create a second alert.
  5. new alert -> Cortex jobs through TheHive (POST /api/connector/cortex/job) for the analyzers in the config
  6. rule in containment_rules and host allowed -> promote to a case with template "L3-07 Endpoint containment",
     find task "Containment approval", POST a request to the Shuffle webhook. NOTHING is executed here.
  7. every step writes a status event to the Wazuh queue ("1:l307-soar:{json}", rules 103710-103723) and a JSON
     line to /var/ossec/logs/l307-soar.log
  Any failure before the TheHive alert exists -> spool + status "error" (103720). Retry with --drain-spool.

API endpoints used (TheHive 6.0 / 5.x API v1, Cortex 4.x). Verified against thehive4py and the Cortex API guide;
the ones marked (10.4) are not confirmed for 6.0 and are listed in chapter section 10.4:
  POST  /api/v1/alert                         create alert
  PATCH /api/v1/alert/{id}                    update custom fields                         (10.4: body shape)
  POST  /api/v1/alert/{id}/observable         add observable
  POST  /api/v1/alert/{id}/case               promote to case
  POST  /api/v1/query                         find alert by sourceRef, list observables/tasks (10.4: filter syntax)
  POST  /api/v1/case/{id}/task                create task if the template did not
  POST  /api/v1/task/{id}/log                 task log
  POST  /api/connector/cortex/job             run analyzer {analyzerId, cortexId, artifactId}
  GET   /api/analyzer  (Cortex)               analyzer name -> id                         (10.4: paging param)
Standard library only. Not executed in the writing environment: run --check and --test-alert first.
"""
import hashlib
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import time
import uuid
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
CONFIG_FILE = "/var/ossec/etc/l307-soar.json"
STATE_DIR = "/var/ossec/var/l307"
DB_FILE = os.path.join(STATE_DIR, "dedup.sqlite")
SPOOL_DIR = os.path.join(STATE_DIR, "spool")
ANALYZER_CACHE = os.path.join(STATE_DIR, "cortex-analyzers.json")
LOG_FILE = "/var/ossec/logs/l307-soar.log"

DEFAULTS = {
    "thehive_url": "http://hive01.corp.internal:9000",
    "thehive_ui_url": "http://hive01.corp.internal:9000",
    "thehive_key": "",
    "cortex_url": "http://hive01.corp.internal:9001",
    "cortex_key": "",
    "cortex_id": "CORTEX01",
    "shuffle_contain_hook": "",
    "ca_file": "",
    "verify_tls": True,
    "timeout": 10,
    "response_enabled": True,
    "dedup_window_s": 3600,
    "approval_ttl_s": 1800,
    "max_spool_age_s": 86400,
    "case_template": "L3-07 Endpoint containment",
    "approval_task_title": "Containment approval",
    "containment_rules": {"101415": "isolate", "103620": "isolate", "103631": "isolate", "103700": "isolate"},
    "protected_hosts": ["DC01", "wazuh", "so01", "EX01", "HIVE01", "SHUF01", "MISP01", "VR01", "ANL01", "SRV-LNX01"],
    "isolation_allowed_regex": "^WS\\d{2}$",
    "analyzers": {
        "ip": ["AbuseIPDB_2_0", "MISP_2_1"],
        "domain": ["MISP_2_1", "VirusTotal_GetReport_3_1", "RDAP_1_0"],
        "fqdn": ["MISP_2_1", "VirusTotal_GetReport_3_1"],
        "hash": ["MISP_2_1", "VirusTotal_GetReport_3_1"],
        "url": ["Urlscan_io_Search_0_2_0", "MISP_2_1"]
    },
    "severity_by_level": [[13, 4], [10, 3], [7, 2], [0, 1]],
    "internal_suffixes": ["corp.internal"]
}

PRIVATE = re.compile(r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)")
SHA256_RE = re.compile(r"SHA256=([A-Fa-f0-9]{64})")
URL_RE = re.compile(r"https?://[^\s\"'<>|^]+", re.I)
DEBUG = False


# ---------------------------------------------------------------- utilities

def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def jlog(event, **kw):
    rec = {"ts": iso(now_utc()), "event": event}
    rec.update(kw)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass
    if DEBUG:
        print(json.dumps(rec), file=sys.stderr)


def load_config():
    cfg = dict(DEFAULTS)
    with open(CONFIG_FILE, encoding="utf-8") as fh:
        cfg.update(json.load(fh))
    return cfg


def ssl_ctx(cfg):
    if not cfg.get("verify_tls", True):
        return ssl._create_unverified_context()
    ca = cfg.get("ca_file")
    return ssl.create_default_context(cafile=ca) if ca and os.path.exists(ca) else ssl.create_default_context()


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {str(body)[:200]}")
        self.status = status
        self.body = body


def http(cfg, method, url, key=None, body=None, retries=3):
    """One HTTP call with timeout and retry on temporary errors only (429, 502, 503, 504, network)."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Accept": "application/json", "User-Agent": "L3-07-soar-glue"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if key:
        headers["Authorization"] = f"Bearer {key}"
    delay = 1
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            ctx = ssl_ctx(cfg) if url.startswith("https") else None
            with urllib.request.urlopen(req, timeout=float(cfg["timeout"]), context=ctx) as r:
                raw = r.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            if e.code in (429, 502, 503, 504) and attempt < retries:
                time.sleep(delay)
                delay *= 2
                continue
            raise ApiError(e.code, raw)
        except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
            if attempt < retries:
                time.sleep(delay)
                delay *= 2
                continue
            raise ApiError(0, getattr(e, "reason", str(e)))
    raise ApiError(0, "unreachable")


def send_status(status, source, thehive=None, **extra):
    msg = {"integration": "l307", "l307": dict(status=status, **extra), "source": source}
    if thehive:
        msg["thehive"] = thehive
    payload = "1:l307-soar:" + json.dumps(msg, separators=(",", ":"))
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.connect(QUEUE_SOCKET)
        s.send(payload.encode())
        s.close()
    except OSError as e:
        jlog("queue_send_failed", error=str(e))
    jlog("status", status=status, source=source, thehive=thehive, **extra)


# ---------------------------------------------------------------- alert parsing

def alert_context(alert):
    """Real host, agent id, user and the Wazuh alert identity. Manager-created events carry data.source.*"""
    data = alert.get("data") or {}
    agent = alert.get("agent") or {}
    src = data.get("source") if isinstance(data.get("source"), dict) else {}
    ed = ((data.get("win") or {}).get("eventdata") or {})
    host = src.get("agent_name") or agent.get("name", "")
    return {
        "alert_id": str(alert.get("id", "")),
        "rule_id": str((alert.get("rule") or {}).get("id", "")),
        "rule_level": int((alert.get("rule") or {}).get("level", 0)),
        "agent_name": host,
        "agent_id": str(src.get("agent_id") or agent.get("id", "")),
        "user": src.get("user") or ed.get("user") or ed.get("targetUserName", ""),
        "image": src.get("image") or ed.get("image", ""),
        "timestamp": alert.get("timestamp", ""),
    }


def obs(dtype, value, tlp, tags=None, message="", ioc=False):
    return {"dataType": dtype, "data": value, "tlp": tlp, "pap": 2, "ioc": ioc,
            "tags": tags or [], "message": message[:500]}


def is_internal_name(name, cfg):
    n = name.lower().rstrip(".")
    return any(n == s or n.endswith("." + s) for s in cfg["internal_suffixes"]) or "." not in n


def extract_observables(alert, ctx, cfg):
    data = alert.get("data") or {}
    ed = ((data.get("win") or {}).get("eventdata") or {})
    out = []
    seen = set()

    def add(o):
        k = (o["dataType"], o["data"].lower())
        if o["data"] and k not in seen:
            seen.add(k)
            out.append(o)

    if ctx["agent_name"]:
        add(obs("hostname", ctx["agent_name"], 2, ["internal", "asset"], "host from the Wazuh agent"))
    if ctx["user"]:
        add(obs("other", ctx["user"], 2, ["internal", "user"], "account from the event"))
    if ctx["image"]:
        add(obs("filename", re.split(r"[\\/]", ctx["image"])[-1], 2, ["process"], ctx["image"]))
    m = SHA256_RE.search(ed.get("hashes", "") or "")
    if m:
        add(obs("hash", m.group(1).lower(), 1, ["sha256", "process"], f"SHA256 of {ctx['image']}"))
    for fld in ("queryName",):
        v = ed.get(fld)
        if v and not is_internal_name(v, cfg):
            add(obs("domain", v.lower().rstrip("."), 1, ["dns"], "Sysmon 22 QueryName"))
    for fld in ("destinationIp", "sourceIp"):
        v = ed.get(fld)
        if v:
            internal = bool(PRIVATE.match(v))
            add(obs("ip", v, 2 if internal else 1, ["internal"] if internal else [], f"Sysmon {fld}"))
    for fld in ("srcip", "dstip"):
        v = data.get(fld)
        if v:
            internal = bool(PRIVATE.match(v))
            add(obs("ip", v, 2 if internal else 1, ["internal"] if internal else [], f"decoded {fld}"))
    for u in URL_RE.findall(ed.get("commandLine", "") or ""):
        u = u.rstrip(".,;)")
        has_query = "?" in u
        # a URL with a query string can carry a victim address or a token: AMBER, so lookup analyzers skip it
        add(obs("url", u, 2 if has_query else 1, ["cmdline"] + (["has-query"] if has_query else []),
                "URL in the command line"))
        host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split(":")[0]
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            add(obs("ip", host, 2 if PRIVATE.match(host) else 1, [], "host of a URL in the command line"))
        elif host and not is_internal_name(host, cfg):
            add(obs("domain", host.lower(), 1, ["cmdline"], "host of a URL in the command line"))
    misp = data.get("misp") if isinstance(data.get("misp"), dict) else None
    if misp and misp.get("value"):
        t = {"sha256": "hash", "md5": "hash", "sha1": "hash", "ip-dst": "ip", "ip-src": "ip",
             "domain": "domain", "hostname": "fqdn", "url": "url"}.get(misp.get("ioc_type", ""), "other")
        add(obs(t, misp["value"], 1, ["misp-hit", f"misp-event:{misp.get('event_id', '')}"],
                f"MISP event {misp.get('event_id', '')} {misp.get('event_info', '')}", ioc=True))
    return out


def fingerprint(alert, ctx):
    data = alert.get("data") or {}
    ed = ((data.get("win") or {}).get("eventdata") or {})
    misp = data.get("misp") if isinstance(data.get("misp"), dict) else {}
    m = SHA256_RE.search(ed.get("hashes", "") or "")
    key = (misp.get("value") or ed.get("queryName") or (m.group(1) if m else "") or ed.get("image")
           or data.get("srcip") or "")
    if ctx["rule_id"] == "103700":
        key = ed.get("commandLine", "")      # every canary run is a new test
    raw = "|".join([ctx["rule_id"], ctx["agent_name"].lower(), str(key).lower()])
    return hashlib.sha256(raw.encode()).hexdigest(), raw


def severity(level, cfg):
    for lvl, sev in cfg["severity_by_level"]:
        if level >= lvl:
            return sev
    return 1


def alert_body(alert, ctx, cfg, source_ref, observables):
    rule = alert.get("rule") or {}
    mitre = ((rule.get("mitre") or {}).get("id") or [])
    ts = ctx["timestamp"]
    try:
        date_ms = int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)
    except ValueError:
        date_ms = int(time.time() * 1000)
    desc = "\n".join([
        f"**Wazuh rule** {ctx['rule_id']} (level {ctx['rule_level']}): {rule.get('description', '')}",
        "",
        "| field | value |", "|---|---|",
        f"| host | {ctx['agent_name']} (agent {ctx['agent_id']}) |",
        f"| user | {ctx['user'] or '-'} |",
        f"| image | {ctx['image'] or '-'} |",
        f"| Wazuh alert id | {ctx['alert_id']} |",
        f"| alert time (UTC) | {ts} |",
        f"| ATT&CK (v20.1) | {', '.join(mitre) or '-'} |",
        "",
        "Raw event: Wazuh Threat Hunting, query `id:\"" + ctx["alert_id"] + "\"`.",
        "Created by L3-07 glue. Enrichment runs in Cortex; colours appear on the observables.",
    ])
    return {
        "type": "wazuh",
        "source": "wazuh-manager",
        "sourceRef": source_ref,
        "title": f"[{ctx['agent_name']}] {rule.get('description', 'Wazuh alert')}"[:250],
        "description": desc,
        "severity": severity(ctx["rule_level"], cfg),
        "date": date_ms,
        "tlp": 2,
        "pap": 2,
        "tags": ["l307", "wazuh", f"rule:{ctx['rule_id']}", f"agent:{ctx['agent_name']}"] + [f"attack:{m}" for m in mitre],
        "observables": observables,
        "customFields": [{"name": "l307-occurrences", "value": 1}, {"name": "l307-last-seen", "value": date_ms}],
    }


# ---------------------------------------------------------------- state

def db():
    con = sqlite3.connect(DB_FILE, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS fp (
        fingerprint TEXT PRIMARY KEY, period INTEGER, thehive_id TEXT, source_ref TEXT,
        first_seen REAL, last_seen REAL, count INTEGER, requested INTEGER DEFAULT 0, obs TEXT)""")
    return con


# ---------------------------------------------------------------- TheHive and Cortex

def th(cfg, method, path, body=None):
    return http(cfg, method, cfg["thehive_url"].rstrip("/") + path, cfg["thehive_key"], body)


def th_find_by_ref(cfg, source_ref):
    q = {"query": [{"_name": "listAlert"},
                   {"_name": "filter", "_and": [{"_eq": {"_field": "sourceRef", "_value": source_ref}},
                                                {"_eq": {"_field": "type", "_value": "wazuh"}}]},
                   {"_name": "page", "from": 0, "to": 1}]}
    res = th(cfg, "POST", "/api/v1/query", q)
    return res[0] if isinstance(res, list) and res else None


def th_observables(cfg, kind, obj_id):
    q = {"query": [{"_name": "getAlert" if kind == "alert" else "getCase", "idOrName": obj_id},
                   {"_name": "observables"}]}
    res = th(cfg, "POST", "/api/v1/query", q)
    return res if isinstance(res, list) else []


def cortex_analyzer_ids(cfg):
    try:
        st = os.stat(ANALYZER_CACHE)
        if time.time() - st.st_mtime < 3600:
            with open(ANALYZER_CACHE, encoding="utf-8") as fh:
                return json.load(fh)
    except (OSError, ValueError):
        pass
    res = http(cfg, "GET", cfg["cortex_url"].rstrip("/") + "/api/analyzer?range=all", cfg["cortex_key"])
    mapping = {a.get("name"): a.get("id") for a in (res if isinstance(res, list) else []) if a.get("name")}
    try:
        with open(ANALYZER_CACHE, "w", encoding="utf-8") as fh:
            json.dump(mapping, fh)
    except OSError:
        pass
    return mapping


def run_enrichment(cfg, alert_id, source, thehive_ref):
    """Fire-and-forget Cortex jobs through TheHive, so the reports attach to the observables."""
    errors = []
    started = 0
    try:
        ids = cortex_analyzer_ids(cfg)
        observables = th_observables(cfg, "alert", alert_id)
    except ApiError as e:
        send_status("enrichment_partial", source, thehive_ref, error=f"cannot list analyzers/observables: {e}")
        return 0
    for o in observables:
        if "internal" in (o.get("tags") or []):
            continue
        for name in cfg["analyzers"].get(o.get("dataType", ""), []):
            aid = ids.get(name)
            if not aid:
                errors.append(f"{name} not enabled in Cortex")
                continue
            try:
                th(cfg, "POST", "/api/connector/cortex/job",
                   {"analyzerId": aid, "cortexId": cfg["cortex_id"], "artifactId": o.get("_id")})
                started += 1
            except ApiError as e:
                errors.append(f"{name} on {o.get('dataType')}: {e}")
    if errors:
        send_status("enrichment_partial", source, thehive_ref, error="; ".join(sorted(set(errors)))[:400])
    return started


def request_containment(cfg, alert_id, ctx, source, thehive_ref):
    action = cfg["containment_rules"].get(ctx["rule_id"])
    host = ctx["agent_name"]
    reason = None
    if not cfg.get("response_enabled", True):
        reason = "kill switch: response_enabled=false"
    elif host.lower() in [h.lower() for h in cfg["protected_hosts"]]:
        reason = f"{host} is a protected host (incident commander decides)"
    elif not re.match(cfg["isolation_allowed_regex"], host):
        reason = f"{host} does not match isolation_allowed_regex {cfg['isolation_allowed_regex']}"
    elif not ctx["agent_id"] or ctx["agent_id"] == "000":
        reason = "no agent id for the host"
    elif not cfg.get("shuffle_contain_hook"):
        reason = "shuffle_contain_hook not configured"
    if reason:
        send_status("containment_skipped", source, thehive_ref, reason=reason, action=action)
        return False

    case = th(cfg, "POST", f"/api/v1/alert/{alert_id}/case", {"caseTemplate": cfg["case_template"]})
    case_id, case_no = case.get("_id"), case.get("number")
    q = {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "tasks"}]}
    tasks = th(cfg, "POST", "/api/v1/query", q)
    task = next((t for t in (tasks or []) if t.get("title") == cfg["approval_task_title"]), None)
    if not task:
        task = th(cfg, "POST", f"/api/v1/case/{case_id}/task",
                  {"title": cfg["approval_task_title"], "group": "containment",
                   "description": "Approve or deny the containment request from the Shuffle User Input link."})
    created = now_utc()
    req = {
        "request_id": str(uuid.uuid4()),
        "action": action,
        "created": iso(created),
        "expires": iso(created + timedelta(seconds=int(cfg["approval_ttl_s"]))),
        "agent_id": ctx["agent_id"],
        "agent_name": host,
        "user": ctx["user"],
        "rule_id": ctx["rule_id"],
        "rule_level": ctx["rule_level"],
        "wazuh_alert_id": ctx["alert_id"],
        "case_id": case_id,
        "case_number": case_no,
        "task_id": task.get("_id"),
        "case_url": f"{cfg['thehive_ui_url'].rstrip('/')}/cases/{case_id}/details",
        "lab_test": ctx["rule_id"] == "103700",
        "rollback": f"on {host}, elevated: .\\L1-07-Set-HostIsolation.ps1 -Disable",
    }
    http(cfg, "POST", cfg["shuffle_contain_hook"], None, req)
    th(cfg, "POST", f"/api/v1/task/{task.get('_id')}/log", {"message": (
        f"Containment request {req['request_id']} sent to Shuffle at {req['created']}.\n"
        f"Action: {action} {host} (agent {ctx['agent_id']}). Expires {req['expires']} (default deny).\n"
        f"Evidence: Wazuh rule {ctx['rule_id']} level {ctx['rule_level']}, alert {ctx['alert_id']}.\n"
        f"Rollback: {req['rollback']}")})
    send_status("containment_requested", source, dict(thehive_ref, case_number=case_no),
                request_id=req["request_id"], expires=req["expires"], action=action)
    return True


# ---------------------------------------------------------------- main flow

def process(alert, cfg, from_spool=False):
    ctx = alert_context(alert)
    source = {k: ctx[k] for k in ("alert_id", "rule_id", "agent_name", "agent_id", "user")}
    fp, raw = fingerprint(alert, ctx)
    observables = extract_observables(alert, ctx, cfg)
    now = time.time()
    con = db()
    try:
        row = con.execute("SELECT period, thehive_id, source_ref, last_seen, count, obs FROM fp WHERE fingerprint=?",
                          (fp,)).fetchone()
        if row and now - row[3] < int(cfg["dedup_window_s"]) and row[1]:
            period, th_id, ref, _, count, obs_json = row
            count += 1
            known = set(json.loads(obs_json or "[]"))
            new_obs = [o for o in observables if f"{o['dataType']}:{o['data'].lower()}" not in known]
            th(cfg, "PATCH", f"/api/v1/alert/{th_id}", {"customFields": [
                {"name": "l307-occurrences", "value": count},
                {"name": "l307-last-seen", "value": int(now * 1000)}]})
            for o in new_obs:
                th(cfg, "POST", f"/api/v1/alert/{th_id}/observable", o)
                known.add(f"{o['dataType']}:{o['data'].lower()}")
            con.execute("UPDATE fp SET last_seen=?, count=?, obs=? WHERE fingerprint=?",
                        (now, count, json.dumps(sorted(known)), fp))
            con.commit()
            send_status("dedup", source, {"source_ref": ref, "id": th_id}, occurrences=count,
                        new_observables=len(new_obs))
            return "dedup"

        period = (row[0] + 1) if row else 1
        ref = f"wz-{fp[:16]}-{period}"
        body = alert_body(alert, ctx, cfg, ref, observables)
        try:
            created = th(cfg, "POST", "/api/v1/alert", body)
        except ApiError as e:
            # idempotency: a timeout on the first try may have created it already
            existing = th_find_by_ref(cfg, ref) if e.status in (400, 409) else None
            if not existing:
                raise
            created = existing
        th_id = created.get("_id")
        known = sorted(f"{o['dataType']}:{o['data'].lower()}" for o in observables)
        con.execute("INSERT OR REPLACE INTO fp VALUES (?,?,?,?,?,?,?,?,?)",
                    (fp, period, th_id, ref, now, now, 1, 0, json.dumps(known)))
        con.commit()
        thehive_ref = {"source_ref": ref, "id": th_id}
        send_status("spool_ok" if from_spool else "created", source, thehive_ref, fingerprint_input=raw[:200])
    finally:
        con.close()

    run_enrichment(cfg, th_id, source, thehive_ref)
    if ctx["rule_id"] in cfg["containment_rules"]:
        try:
            if request_containment(cfg, th_id, ctx, source, thehive_ref):
                c2 = db()
                c2.execute("UPDATE fp SET requested=1 WHERE fingerprint=?", (fp,))
                c2.commit()
                c2.close()
        except ApiError as e:
            send_status("containment_skipped", source, thehive_ref,
                        reason=f"request failed, contain by hand: {e}")
    return "created"


def spool(alert, err):
    os.makedirs(SPOOL_DIR, exist_ok=True)
    name = f"{int(time.time())}-{re.sub(r'[^0-9.]', '', str(alert.get('id', 'x')))}.json"
    with open(os.path.join(SPOOL_DIR, name), "w", encoding="utf-8") as fh:
        json.dump({"first_try": time.time(), "error": str(err), "alert": alert}, fh)


def drain_spool(cfg):
    if not os.path.isdir(SPOOL_DIR):
        return 0
    for name in sorted(os.listdir(SPOOL_DIR)):
        path = os.path.join(SPOOL_DIR, name)
        if not name.endswith(".json") or not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as fh:
            item = json.load(fh)
        alert = item["alert"]
        try:
            process(alert, cfg, from_spool=True)
            os.remove(path)
        except (ApiError, OSError, sqlite3.Error) as e:
            if time.time() - item["first_try"] > int(cfg["max_spool_age_s"]):
                ctx = alert_context(alert)
                send_status("dropped", {k: ctx[k] for k in ("alert_id", "rule_id", "agent_name", "agent_id", "user")},
                            error=str(e)[:200])
                os.replace(path, os.path.join(SPOOL_DIR, "dead", name))
            else:
                jlog("spool_retry_failed", file=name, error=str(e)[:200])
    return 0


def check(cfg):
    ok = True
    for label, fn in [
        ("TheHive", lambda: th(cfg, "GET", "/api/v1/user/current")),
        ("Cortex", lambda: http(cfg, "GET", cfg["cortex_url"].rstrip("/") + "/api/user/current", cfg["cortex_key"])),
        ("Cortex analyzers", lambda: cortex_analyzer_ids(cfg)),
    ]:
        try:
            res = fn()
            print(f"OK   {label}: {json.dumps(res)[:160]}")
        except (ApiError, OSError) as e:
            ok = False
            print(f"FAIL {label}: {e}")
    print("Shuffle hook configured:", bool(cfg.get("shuffle_contain_hook")),
          "(not called by --check: a call starts a real approval run)")
    print("response_enabled:", cfg.get("response_enabled"))
    return 0 if ok else 1


def main():
    global DEBUG
    args = sys.argv[1:]
    try:
        cfg = load_config()
    except (OSError, ValueError) as e:
        print(f"cannot read {CONFIG_FILE}: {e}", file=sys.stderr)
        return 1
    if args and args[0] == "--drain-spool":
        return drain_spool(cfg)
    if args and args[0] == "--check":
        return check(cfg)
    if len(args) >= 2 and args[0] == "--test-alert":
        DEBUG = True
        with open(args[1], encoding="utf-8") as fh:
            alert = json.load(fh)
        print(process(alert, cfg))
        return 0
    if len(args) < 1:
        print("usage: custom-l307-thehive.py <alert_file> <api_key> <hook_url> [debug] | --drain-spool | --check | "
              "--test-alert FILE", file=sys.stderr)
        return 2
    DEBUG = len(args) > 3 and "debug" in args[3:]
    try:
        with open(args[0], encoding="utf-8") as fh:
            alert = json.load(fh)
    except (OSError, ValueError) as e:
        jlog("bad_alert_file", file=args[0], error=str(e))
        return 1
    try:
        process(alert, cfg)
    except (ApiError, OSError, sqlite3.Error) as e:
        spool(alert, e)
        ctx = alert_context(alert)
        send_status("error", {k: ctx[k] for k in ("alert_id", "rule_id", "agent_name", "agent_id", "user")},
                    error=str(e)[:200])
    return 0


if __name__ == "__main__":
    sys.exit(main())

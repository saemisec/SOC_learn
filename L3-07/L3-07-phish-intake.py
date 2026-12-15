#!/usr/bin/env python3
"""
L3-07 : Automation and SOAR - intake of user-reported phishing (chapter section 4.3).

Reads the report mailbox phish-report@corp.internal on EX01 over IMAPS, finds the reported message (forwarded
as attachment, message/rfc822), parses it WITHOUT opening links or attachments, deduplicates by Message-ID,
creates or updates one TheHive alert per message, runs Cortex lookups, and writes a rule-based suggestion.
It never closes, purges or blocks anything. Purge and isolation are human decisions (chapter section 2.9).

Runs on SHUF01 (10.10.10.71), user l307 (no sudo), every minute from a systemd timer:
  /opt/l307/venv/bin/python /opt/l307/L3-07-phish-intake.py --once
Test without IMAP and without writing to TheHive:
  python3 -I L3-07-phish-intake.py --file /srv/l307/test/Invoice_INV-2026-0912.eml --dry-run
  (-I: the .eml is untrusted data; keep it in its own folder, away from the scripts)

Config /etc/l307/phish-intake.json (root:l307 640). Secrets in separate files (root:l307 640):
  /etc/l307/imap.pass, /etc/l307/thehive.key (soar-bot), /etc/l307/cortex.key (Cortex analyze role),
  /etc/l307/sim.token (shared secret of the phishing-simulation header)

What is stored and where (SENSITIVE: the reported message may contain personal or client data)
  /srv/l307/vault/<sha256>.eml.gz  the reported message, mode 600 = evidence; the hash goes to the alert
  /var/lib/l307/phish.sqlite       dedup state: Message-ID hash, alert id, reporters, times
  /var/log/l307/phish-intake.log   JSON lines: one per report, with timings for the metrics
Nothing is sent to an external service except Cortex lookups that pass the analyzer's Max TLP / Max PAP.

Exit codes: 0 done, 1 error (logged), 2 usage.
Standard library only (imaplib, email, sqlite3, urllib). Python 3.10+. Not executed in the writing environment.
"""
import argparse
import difflib
import email
import email.policy
import gzip
import hashlib
import html
import imaplib
import ipaddress
import json
import os
import re
import smtplib
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parseaddr, parsedate_to_datetime

CONFIG = "/etc/l307/phish-intake.json"
DEFAULTS = {
    "imap_host": "ex01.corp.internal", "imap_port": 993, "imap_user": "svc-phishreport",
    "imap_password_file": "/etc/l307/imap.pass", "imap_folder": "INBOX", "done_folder": "SOC-Processed",
    "ca_file": "/etc/l307/corp-ca.crt",
    "thehive_url": "http://hive01.corp.internal:9000", "thehive_key_file": "/etc/l307/thehive.key",
    "cortex_url": "http://hive01.corp.internal:9001", "cortex_key_file": "/etc/l307/cortex.key",
    "cortex_id": "CORTEX01",
    "vault_dir": "/srv/l307/vault", "db": "/var/lib/l307/phish.sqlite", "log": "/var/log/l307/phish-intake.log",
    "internal_domains": ["corp.internal"], "brand_tokens": ["corp"],
    "trusted_sender_domains": ["corp.internal"],
    "simulation_header": "X-L307-Simulation", "simulation_token_file": "/etc/l307/sim.token",
    "dedup_window_s": 604800, "wait_enrichment_s": 90,
    "case_template": "L3-07 Phishing report",
    "ack_enabled": False, "smtp_host": "ex01.corp.internal", "smtp_port": 587,
    "ack_from": "phish-report@corp.internal",
    "analyzers": {"ip": ["AbuseIPDB_2_0", "MISP_2_1"], "domain": ["MISP_2_1", "VirusTotal_GetReport_3_1", "RDAP_1_0"],
                  "url": ["Urlscan_io_Search_0_2_0", "MISP_2_1"], "hash": ["MISP_2_1", "VirusTotal_GetReport_3_1"],
                  "mail": ["MISP_2_1"]},
    "weights": {"misp_malicious": 40, "any_malicious": 30, "any_suspicious": 15, "lookalike_sender": 25,
                "young_domain": 15, "reply_to_mismatch": 10, "risky_attachment": 10, "llm_instruction": 15,
                "hidden_text": 5, "trusted_dmarc_pass": -20, "enrichment_failed": 0},
    "threshold_malicious": 50, "threshold_benign": 0
}
RISKY_EXT = (".html", ".htm", ".shtml", ".svg", ".iso", ".img", ".vhd", ".vhdx", ".lnk", ".js", ".jse", ".vbs",
             ".vbe", ".hta", ".wsf", ".one", ".zip", ".7z", ".rar", ".exe", ".scr", ".msi", ".docm", ".xlsm")
LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                 "169.254.0.0/16", "100.64.0.0/10")]
URL_RE = re.compile(r"""https?://[^\s"'<>()\[\]]+""", re.I)
HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
RECV_FROM_IP = re.compile(r"from\s.*?[\[(]((?:\d{1,3}\.){3}\d{1,3})[\])]", re.I | re.S)
LLM_RE = re.compile(r"(?i)(ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|prompts)|"
                    r"\b(ai|llm|language model|security assistant|copilot)\b[^.\n]{0,60}\b(classify|mark|label|treat)\b|"
                    r"\b(classify|mark|label)\s+(this|the)\s+(e-?mail|message)\s+as\s+(safe|benign|legitimate|clean)|"
                    r"system\s+prompt|<\|im_start\|>|\bassistant\s*:)")
HIDDEN_RE = re.compile(r"(?i)style\s*=\s*[\"'][^\"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
                       r"color\s*:\s*#?(fff|ffffff|white)\b)")


def utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_secret(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def defang(s):
    return s.replace("http", "hxxp").replace(".", "[.]")


class Api:
    def __init__(self, base, key, timeout=15):
        self.base, self.key, self.timeout = base.rstrip("/"), key, timeout

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.key}", "Accept": "application/json",
                                              "Content-Type": "application/json", "User-Agent": "L3-07-phish-intake"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return json.loads(raw) if raw.strip().startswith(("{", "[")) else raw


# ---------------------------------------------------------------- parsing (no link is opened, no file is run)

def reported_message(report):
    """Return (message, mode). mode = attached | eml-file | inline."""
    for part in report.walk():
        if part.get_content_type() == "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list) and payload:
                return payload[0], "attached"
        fn = (part.get_filename() or "").lower()
        if fn.endswith(".eml"):
            data = part.get_payload(decode=True) or b""
            return email.message_from_bytes(data, policy=email.policy.default), "eml-file"
    return report, "inline"


def first_external_hop(msg, internal_nets):
    """Newest Received header first; the first 'from [ip]' that is not internal is the sender as seen by our edge.
    Older hops below it can be forged (L1-04 section 3.4: hop 1 10.0.0.9)."""
    for h in msg.get_all("Received", []) or []:
        m = RECV_FROM_IP.search(str(h))
        if not m:
            continue
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        # explicit RFC 1918 / loopback / link-local list: ipaddress.is_private is ALSO True for the documentation
        # ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) used by the training samples
        if not any(ip in n for n in internal_nets + LOCAL_NETS):
            return str(ip)
    return ""


def auth_results(msg):
    ar = " ".join(str(h) for h in (msg.get_all("Authentication-Results", []) or []))
    out = {}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", ar, re.I)
        out[k] = m.group(1).lower() if m else "none"
    return out


def bodies(msg):
    text, htm = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ct = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, KeyError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ct == "text/plain":
            text.append(content)
        elif ct == "text/html":
            htm.append(content)
    return "\n".join(text), "\n".join(htm)


def attachments(msg):
    out = []
    for part in msg.walk():
        if part.get_content_disposition() != "attachment" and not part.get_filename():
            continue
        data = part.get_payload(decode=True) or b""
        out.append({"name": part.get_filename() or "(no name)", "type": part.get_content_type(),
                    "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return out


def domain_of(addr):
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def lookalike(dom, cfg):
    if not dom or dom in cfg["internal_domains"]:
        return False
    flat = dom.replace("-", "").replace(".", "")
    for idom in cfg["internal_domains"]:
        r = difflib.SequenceMatcher(None, flat, idom.replace("-", "").replace(".", "")).ratio()
        if r >= 0.6:
            return True
    return any(t in dom for t in cfg["brand_tokens"])


def parse(report_bytes, cfg):
    report = email.message_from_bytes(report_bytes, policy=email.policy.default)
    reporter = parseaddr(str(report.get("From", "")))[1].lower()
    msg, mode = reported_message(report)
    internal_nets = [ipaddress.ip_network("10.10.10.0/24")]
    sender = parseaddr(str(msg.get("From", "")))[1].lower()
    reply_to = parseaddr(str(msg.get("Reply-To", "")))[1].lower()
    msgid = str(msg.get("Message-ID", "")).strip()
    text, htm = bodies(msg)
    urls = sorted(set(u.rstrip(".,;") for u in URL_RE.findall(text) + HREF_RE.findall(htm) if u.lower().startswith("http")))
    sim_ok = False
    sim_hdr = str(msg.get(cfg["simulation_header"], "")).strip()
    if sim_hdr and os.path.exists(cfg["simulation_token_file"]):
        sim_ok = sim_hdr == read_secret(cfg["simulation_token_file"])
    try:
        date = parsedate_to_datetime(str(msg.get("Date"))).astimezone(timezone.utc)
    except (TypeError, ValueError):
        date = None
    raw_reported = msg.as_bytes() if mode != "inline" else report_bytes
    return {
        "reporter": reporter, "mode": mode, "message_id": msgid,
        "from": sender, "from_domain": domain_of(sender), "reply_to": reply_to,
        "return_path": parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        "subject": re.sub(r"[\r\n\t]+", " ", str(msg.get("Subject", "")))[:200],
        "date": iso(date) if date else "",
        "auth": auth_results(msg), "sending_ip": first_external_hop(msg, internal_nets),
        "urls": urls[:50], "attachments": attachments(msg),
        "llm_instruction": bool(LLM_RE.search(text) or LLM_RE.search(html.unescape(re.sub(r"<[^>]+>", " ", htm)))),
        "hidden_text": bool(HIDDEN_RE.search(htm)),
        "simulation": sim_ok, "simulation_header_present": bool(sim_hdr),
        "raw_sha256": hashlib.sha256(raw_reported).hexdigest(), "raw": raw_reported,
    }


# ---------------------------------------------------------------- TheHive alert

def observables(p, cfg):
    out = []

    def add(dt, val, tlp, tags, msg="", ioc=False):
        if val:
            out.append({"dataType": dt, "data": val, "tlp": tlp, "pap": 2, "tags": tags, "message": msg, "ioc": ioc})

    ext = p["from_domain"] not in cfg["internal_domains"]
    add("mail", p["from"], 1 if ext else 2, ["sender"])
    add("domain", p["from_domain"] if ext else "", 1, ["sender-domain"])
    if p["reply_to"] and domain_of(p["reply_to"]) != p["from_domain"]:
        add("mail", p["reply_to"], 1, ["reply-to"])
        add("domain", domain_of(p["reply_to"]), 1, ["reply-to-domain"])
    add("ip", p["sending_ip"], 1, ["sending-ip", "first-external-hop"])
    seen_dom = {p["from_domain"]}
    for u in p["urls"]:
        q = "?" in u
        # a URL with a query string can carry the victim's address or a token: AMBER, so lookup analyzers skip it
        add("url", u, 2 if q else 1, ["body-url"] + (["has-query"] if q else []))
        d = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split(":")[0].lower()
        if d and d not in seen_dom and not any(d == i or d.endswith("." + i) for i in cfg["internal_domains"]):
            seen_dom.add(d)
            add("domain", d, 1, ["url-domain"])
    for a in p["attachments"]:
        add("hash", a["sha256"], 1, ["attachment", "sha256"], f"{a['name']} {a['type']} {a['size']} bytes")
        add("filename", a["name"], 1, ["attachment"])
    add("other", p["message_id"], 2, ["message-id"])
    add("other", p["subject"], 2, ["subject"], "attacker-controlled text")
    add("mail", p["reporter"], 2, ["reporter", "internal"])
    add("hash", p["raw_sha256"], 2, ["evidence", "eml-sha256"], "SHA-256 of the reported message in the vault")
    return out


def description(p, suggestion=None):
    rows = [
        "| field | value |", "|---|---|",
        f"| reported by | {p['reporter']} ({p['mode']}) |",
        f"| From | {p['from']} |",
        f"| Reply-To | {p['reply_to'] or '-'} |",
        f"| Return-Path | {p['return_path'] or '-'} |",
        f"| Subject | `{p['subject']}` (attacker-controlled) |",
        f"| Message-ID | `{p['message_id'] or '(missing)'}` |",
        f"| Date | {p['date'] or '-'} |",
        f"| SPF / DKIM / DMARC | {p['auth']['spf']} / {p['auth']['dkim']} / {p['auth']['dmarc']} |",
        f"| first external hop | {p['sending_ip'] or '-'} |",
        f"| hidden HTML text / AI-instruction text | {p['hidden_text']} / {p['llm_instruction']} |",
        f"| evidence | /srv/l307/vault/{p['raw_sha256']}.eml.gz |",
    ]
    urls = "\n".join(f"- `{defang(u)}`" for u in p["urls"]) or "- none"
    att = "\n".join(f"- `{a['name']}` {a['type']} {a['size']} B sha256 `{a['sha256']}`" for a in p["attachments"]) or "- none"
    mid = p["message_id"].replace("'", "''")
    cmds = "\n".join([
        "Scope (EX01, Exchange Management Shell):",
        "```powershell",
        f".\\L1-04-Get-PhishingScope.ps1 -MessageId '{mid}' -Start '<delivery - 1h>' -End '<now>'",
        "```",
        "Purge, ONLY after approval in the task (first without -Execute):",
        "```powershell",
        f".\\L1-04-Remove-PhishingMessage.ps1 -SearchQuery 'from:{p['from']} AND subject:\"<exact subject>\"'",
        "```",
    ])
    sug = ""
    if suggestion:
        sug = ("\n\n**Suggestion (rule-based, NOT a verdict):** " + suggestion["label"] +
               f" (score {suggestion['score']})\n" + "\n".join(f"- {r}" for r in suggestion["reasons"]))
    return ("\n".join(rows) + "\n\n**URLs (defanged, never opened):**\n" + urls + "\n\n**Attachments (hash only):**\n"
            + att + "\n\n" + cmds + sug)


# ---------------------------------------------------------------- enrichment and suggestion

def cortex_run(cx, cfg, obs_list, log):
    """Direct Cortex lookups for scoring. TheHive jobs started afterwards are expected to hit the Cortex job cache."""
    results, failed = [], []
    try:
        ids = {a["name"]: a["id"] for a in cx.call("GET", "/api/analyzer?range=all") if a.get("name")}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return [], [f"cannot list analyzers: {e}"]
    jobs = []
    for o in obs_list:
        if o["tlp"] > 1 or "internal" in o["tags"]:
            continue
        for name in cfg["analyzers"].get(o["dataType"], []):
            if name not in ids:
                failed.append(f"{name} not enabled")
                continue
            try:
                j = cx.call("POST", f"/api/analyzer/{ids[name]}/run",
                            {"data": o["data"], "dataType": o["dataType"], "tlp": o["tlp"], "pap": o["pap"],
                             "message": "L3-07 phishing intake"})
                jobs.append((name, o, j.get("id")))
            except (urllib.error.URLError, OSError, ValueError) as e:
                failed.append(f"{name} on {o['dataType']}: {e}")
    deadline = time.time() + cfg["wait_enrichment_s"]
    for name, o, jid in jobs:
        if time.time() > deadline:
            failed.append(f"{name}: no report within {cfg['wait_enrichment_s']} s")
            continue
        try:
            rep = cx.call("GET", f"/api/job/{jid}/waitreport?atMost=1minute")
            tax = ((rep.get("report") or {}).get("summary") or {}).get("taxonomies") or []
            if rep.get("status") != "Success":
                failed.append(f"{name} on {o['data'][:40]}: {rep.get('status')}")
            results.append({"analyzer": name, "observable": o["data"], "dataType": o["dataType"], "taxonomies": tax,
                            "full": (rep.get("report") or {}).get("full") or {}})
        except (urllib.error.URLError, OSError, ValueError) as e:
            failed.append(f"{name}: {e}")
    return results, failed


def young_domain(results, days=30):
    """RDAP full report: look for an 'events' list with eventAction 'registration' (field names: chapter 10.4)."""
    for r in results:
        if not r["analyzer"].startswith("RDAP"):
            continue
        for ev in (r["full"].get("events") or []):
            if str(ev.get("eventAction", "")).lower() == "registration":
                try:
                    reg = datetime.fromisoformat(str(ev.get("eventDate")).replace("Z", "+00:00"))
                    if (utc() - reg).days < days:
                        return r["observable"], (utc() - reg).days
                except ValueError:
                    pass
    return None, None


def suggest(p, results, failed, cfg):
    w, score, reasons = cfg["weights"], 0, []
    if p["simulation"]:
        return {"label": "simulation", "score": -100,
                "reasons": ["valid simulation header token: internal awareness campaign (still visible to the SOC)"]}
    if p["simulation_header_present"]:
        score += 20
        reasons.append("simulation header present but token WRONG: someone copies the header (+20)")
    levels = [(r["analyzer"], t.get("level"), t.get("namespace"), t.get("value"), r["observable"])
              for r in results for t in r["taxonomies"]]
    if any(lv == "malicious" and a.startswith("MISP") for a, lv, *_ in levels):
        score += w["misp_malicious"]
        reasons.append(f"MISP hit (+{w['misp_malicious']})")
    if any(lv == "malicious" and not a.startswith("MISP") for a, lv, *_ in levels):
        score += w["any_malicious"]
        hit = next(f"{ns} {val} on {ob}" for a, lv, ns, val, ob in levels if lv == "malicious" and not a.startswith("MISP"))
        reasons.append(f"analyzer malicious: {hit} (+{w['any_malicious']})")
    elif any(lv == "suspicious" for _, lv, *_ in levels):
        score += w["any_suspicious"]
        reasons.append(f"analyzer suspicious (+{w['any_suspicious']})")
    if lookalike(p["from_domain"], cfg):
        score += w["lookalike_sender"]
        reasons.append(f"sender domain {p['from_domain']} looks like an internal domain (+{w['lookalike_sender']})")
    yd, age = young_domain(results)
    if yd:
        score += w["young_domain"]
        reasons.append(f"{yd} registered {age} days ago (+{w['young_domain']})")
    if p["reply_to"] and domain_of(p["reply_to"]) != p["from_domain"]:
        score += w["reply_to_mismatch"]
        reasons.append(f"Reply-To domain {domain_of(p['reply_to'])} differs from From (+{w['reply_to_mismatch']})")
    risky = [a["name"] for a in p["attachments"] if a["name"].lower().endswith(RISKY_EXT)]
    if risky:
        score += w["risky_attachment"]
        reasons.append(f"risky attachment type: {', '.join(risky)} (+{w['risky_attachment']})")
    if p["llm_instruction"]:
        score += w["llm_instruction"]
        reasons.append(f"text addressed to an AI/assistant inside the mail: prompt-injection attempt (+{w['llm_instruction']})")
    if p["hidden_text"]:
        score += w["hidden_text"]
        reasons.append(f"hidden HTML text (+{w['hidden_text']})")
    trusted = p["from_domain"] in cfg["trusted_sender_domains"]
    if trusted and p["auth"]["dmarc"] == "pass":
        score += w["trusted_dmarc_pass"]
        reasons.append(f"trusted sender domain with DMARC pass ({w['trusted_dmarc_pass']})")
    if failed:
        reasons.append("enrichment incomplete: " + "; ".join(failed[:4]))
    if p["mode"] == "inline":
        reasons.append("reported inline (not as attachment): original headers are missing, ask the user to forward as attachment")
    if score >= cfg["threshold_malicious"]:
        label = "likely-malicious"
    elif score <= cfg["threshold_benign"] and not failed and trusted and not p["urls"] and not p["attachments"]:
        label = "likely-benign"
    else:
        label = "needs-analyst"
    return {"label": label, "score": score, "reasons": reasons or ["no signal"]}


# ---------------------------------------------------------------- state, vault, ack

def db(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS reports (key TEXT PRIMARY KEY, alert_id TEXT, source_ref TEXT,
                   first REAL, last REAL, reporters TEXT)""")
    return con


def vault(p, cfg):
    os.makedirs(cfg["vault_dir"], exist_ok=True)
    path = os.path.join(cfg["vault_dir"], f"{p['raw_sha256']}.eml.gz")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(gzip.compress(p["raw"]))
    return path


def send_ack(p, cfg, case_hint):
    if not cfg["ack_enabled"] or not p["reporter"].endswith("@" + cfg["internal_domains"][0]):
        return
    m = EmailMessage()
    m["From"], m["To"] = cfg["ack_from"], p["reporter"]
    m["Subject"] = "Thank you: your report reached the SOC"
    m.set_content("Thank you for reporting a suspicious message. The SOC is looking at it ("
                  f"{case_hint}). Do not open links or attachments in it. If you already did, call the SOC now.")
    ctx = ssl.create_default_context(cafile=cfg["ca_file"]) if os.path.exists(cfg["ca_file"]) else ssl.create_default_context()
    with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=15) as s:
        s.starttls(context=ctx)
        s.login(cfg["imap_user"], read_secret(cfg["imap_password_file"]))
        s.send_message(m)


# ---------------------------------------------------------------- main flow

def handle(report_bytes, cfg, th, cx, con, dry, log):
    t0 = time.time()
    p = parse(report_bytes, cfg)
    key_src = p["message_id"].lower() or f"{p['from']}|{p['subject']}|{p['date']}"
    key = hashlib.sha256(key_src.encode()).hexdigest()
    ref = f"ph-{key[:20]}"
    if not dry:
        vault(p, cfg)
    row = con.execute("SELECT alert_id, reporters, last FROM reports WHERE key=?", (key,)).fetchone()
    if row and time.time() - row[2] < cfg["dedup_window_s"]:
        reporters = json.loads(row[1])
        new = p["reporter"] not in reporters
        if new:
            reporters.append(p["reporter"])
        if not dry and new:
            th.call("PATCH", f"/api/v1/alert/{row[0]}",
                    {"customFields": [{"name": "l307-reporters", "value": len(reporters)},
                                      {"name": "l307-last-seen", "value": int(time.time() * 1000)}]})
            th.call("POST", f"/api/v1/alert/{row[0]}/observable",
                    {"dataType": "mail", "data": p["reporter"], "tlp": 2, "pap": 2, "tags": ["reporter", "internal"]})
        con.execute("UPDATE reports SET reporters=?, last=? WHERE key=?", (json.dumps(reporters), time.time(), key))
        con.commit()
        log({"event": "dedup", "ref": ref, "reporter": p["reporter"], "reporters": len(reporters),
             "secs": round(time.time() - t0, 1)})
        return ref, "dedup"

    obs = observables(p, cfg)
    body = {"type": "user-reported-phish", "source": "phish-report-mailbox", "sourceRef": ref,
            "title": f"Reported phish: {p['subject'][:120]}", "description": description(p),
            "severity": 2, "tlp": 2, "pap": 2, "tags": ["l307", "phishing", "user-report", f"intake:{p['mode']}"],
            "observables": obs,
            "customFields": [{"name": "l307-reporters", "value": 1}, {"name": "l307-occurrences", "value": 1}]}
    if dry:
        alert_id = "(dry-run)"
        print(json.dumps({k: v for k, v in p.items() if k != "raw"}, indent=2))
    else:
        alert_id = th.call("POST", "/api/v1/alert", body).get("_id")
        con.execute("INSERT OR REPLACE INTO reports VALUES (?,?,?,?,?,?)",
                    (key, alert_id, ref, time.time(), time.time(), json.dumps([p["reporter"]])))
        con.commit()
    t_alert = time.time()

    results, failed = cortex_run(cx, cfg, obs, log) if cx else ([], ["Cortex not configured"])
    s = suggest(p, results, failed, cfg)
    sev = {"likely-malicious": 3, "needs-analyst": 2, "likely-benign": 1, "simulation": 1}[s["label"]]
    if dry:
        print(json.dumps(s, indent=2))
    else:
        th.call("PATCH", f"/api/v1/alert/{alert_id}", {
            "description": description(p, s), "severity": sev,
            "tags": body["tags"] + [f"suggestion:{s['label']}"],
            "customFields": [{"name": "l307-suggestion", "value": s["label"]}, {"name": "l307-score", "value": s["score"]}]})
        # attach reports to the observables in TheHive (expected to come from the Cortex job cache)
        try:
            ids = {a["name"]: a["id"] for a in cx.call("GET", "/api/analyzer?range=all") if a.get("name")}
            for o in th.call("POST", "/api/v1/query", {"query": [{"_name": "getAlert", "idOrName": alert_id},
                                                                  {"_name": "observables"}]}):
                if o.get("tlp", 2) > 1:
                    continue
                for name in cfg["analyzers"].get(o.get("dataType"), []):
                    if name in ids:
                        th.call("POST", "/api/connector/cortex/job",
                                {"analyzerId": ids[name], "cortexId": cfg["cortex_id"], "artifactId": o["_id"]})
        except (urllib.error.URLError, OSError, ValueError) as e:
            failed.append(f"TheHive jobs: {e}")
        if s["label"] == "likely-malicious":
            th.call("POST", f"/api/v1/alert/{alert_id}/case", {"caseTemplate": cfg["case_template"]})
        try:
            send_ack(p, cfg, f"reference {ref}")
        except (OSError, smtplib.SMTPException) as e:
            failed.append(f"ack mail: {e}")
    log({"event": "created", "ref": ref, "alert_id": alert_id, "reporter": p["reporter"], "mode": p["mode"],
         "suggestion": s["label"], "score": s["score"], "secs_to_alert": round(t_alert - t0, 1),
         "secs_to_suggestion": round(time.time() - t0, 1), "enrichment_failed": failed[:5]})
    return ref, s["label"]


def main():
    ap = argparse.ArgumentParser(description="L3-07 user-reported phishing intake")
    ap.add_argument("--once", action="store_true", help="process unseen messages in the report mailbox")
    ap.add_argument("--file", help="process one local .eml (test)")
    ap.add_argument("--dry-run", action="store_true", help="no TheHive writes, no vault, print the result")
    ap.add_argument("--config", default=CONFIG)
    a = ap.parse_args()
    cfg = dict(DEFAULTS)
    if os.path.exists(a.config):
        cfg.update(json.load(open(a.config, encoding="utf-8")))
    elif not a.dry_run:
        print(f"config {a.config} missing", file=sys.stderr)
        return 2

    def log(rec):
        rec = dict(ts=iso(utc()), **rec)
        line = json.dumps(rec, separators=(",", ":"))
        try:
            os.makedirs(os.path.dirname(cfg["log"]), exist_ok=True)
            with open(cfg["log"], "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            print(line)

    th = cx = None
    if os.path.exists(cfg["thehive_key_file"]):
        th = Api(cfg["thehive_url"], read_secret(cfg["thehive_key_file"]))
    if os.path.exists(cfg["cortex_key_file"]):
        cx = Api(cfg["cortex_url"], read_secret(cfg["cortex_key_file"]), timeout=70)
    if not a.dry_run and not th:
        print("TheHive key missing", file=sys.stderr)
        return 2
    con = db(cfg["db"]) if not a.dry_run else sqlite3.connect(":memory:")
    if a.dry_run:
        con.execute("CREATE TABLE reports (key TEXT PRIMARY KEY, alert_id TEXT, source_ref TEXT, first REAL, last REAL, reporters TEXT)")

    if a.file:
        with open(a.file, "rb") as fh:
            print(handle(fh.read(), cfg, th, cx, con, a.dry_run, log))
        return 0
    if not a.once:
        ap.print_usage()
        return 2

    ctx = ssl.create_default_context(cafile=cfg["ca_file"]) if os.path.exists(cfg["ca_file"]) else ssl.create_default_context()
    rc = 0
    with imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"], ssl_context=ctx, timeout=30) as im:
        im.login(cfg["imap_user"], read_secret(cfg["imap_password_file"]))
        if not a.dry_run:
            im.create(cfg["done_folder"])          # "already exists" answer is harmless
        im.select(cfg["imap_folder"])
        typ, data = im.search(None, "UNSEEN")
        for num in (data[0].split() if typ == "OK" else []):
            typ, msgdata = im.fetch(num, "(RFC822)")
            if typ != "OK" or not msgdata or not isinstance(msgdata[0], tuple):
                continue
            try:
                handle(msgdata[0][1], cfg, th, cx, con, a.dry_run, log)
                if not a.dry_run:
                    im.copy(num, cfg["done_folder"])
                    im.store(num, "+FLAGS", "\\Deleted")
            except (urllib.error.URLError, OSError, ValueError, sqlite3.Error) as e:
                rc = 1
                im.store(num, "-FLAGS", "\\Seen")      # stays unseen: retried next minute
                log({"event": "error", "error": str(e)[:300]})
        im.expunge()
    return rc


if __name__ == "__main__":
    sys.exit(main())

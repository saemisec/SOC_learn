#!/usr/bin/env python3
"""
L2-08 : offline hunt over Entra ID sign-in logs, Entra audit logs and the Microsoft 365 unified audit log (UAL).

Why offline: the lab of chapter L1-03 has no Microsoft 365 tenant (chapter L2-08 section 3.1). The same script runs
on exports from a real client tenant: Graph JSON (Microsoft Extractor Suite, Graph Explorer, Invoke-MgGraphRequest),
JSON Lines, or the CSV that the Purview audit search exports (column AuditData).

Where  : SRV-LNX01 (10.10.10.30) or the analyst workstation, Python 3.10+, standard library only.
Usage  :
  python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json
  python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json \
          --timeline n.jafari@corp.example
  python3 -I L2-08-cloud-hunt.py --signins signins.json --audits audits.json --ual ual.csv \
          --config client-config.json --json findings.json
Input formats (auto-detected per file):
  {"value":[...]} (Graph page), a JSON array, JSON Lines, or (UAL only) a CSV with an AuditData column.
  --bundle reads the chapter's wrapper format: {"source": "...", "tag": "...", "record": {...}} per line.
Detections (chapter section 3, Wazuh rules 1028xx are the streaming twin of the same logic):
  IMPOSSIBLE_TRAVEL, SESSION_MULTI_ORIGIN, MFA_FATIGUE, INBOX_RULE, MAILBOX_FORWARDING, TRANSPORT_RULE,
  OAUTH_CONSENT, MFA_METHOD_REGISTERED, DEVICE_CODE
Output : findings sorted by time, one per line. --json writes them as JSON too. Exit code 0 always (a hunt, not a gate).

The data is CONFIDENTIAL client data (user names, IPs, mail subjects). Do not paste it into public tools or AI services.
Not executed against a live tenant in the writing environment. Read before the first run.
"""
import argparse
import csv
import ipaddress
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------- loading

def parse_time(value):
    """ISO 8601 with or without Z / fraction. UAL CreationTime has no zone but is UTC."""
    if not value:
        return None
    v = str(value).strip().replace("Z", "+00:00")
    if "." in v:
        head, _, tail = v.partition(".")
        frac = re.match(r"\d+", tail)
        rest = tail[frac.end():] if frac else tail
        v = head + "." + (frac.group(0)[:6] if frac else "0") + rest
    try:
        t = datetime.fromisoformat(v)
    except ValueError:
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
            try:
                t = datetime.strptime(str(value), fmt)
                break
            except ValueError:
                t = None
        if t is None:
            return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


def load_records(path):
    """Return a list of dicts from Graph JSON, a JSON array, JSON Lines, or a Purview CSV."""
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if path.lower().endswith(".csv"):
        rows = list(csv.DictReader(text.splitlines()))
        out = []
        for row in rows:
            raw = row.get("AuditData") or row.get("auditData")
            if raw:
                try:
                    out.append(json.loads(raw))
                except json.JSONDecodeError:
                    print(f"warning: bad AuditData JSON in {path}", file=sys.stderr)
        return out
    if stripped.startswith("{") and "\n{" not in stripped.strip():
        obj = json.loads(stripped)
        return obj.get("value", [obj]) if isinstance(obj, dict) else obj
    if stripped.startswith("["):
        return json.loads(stripped)
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"warning: {path}:{n} is not JSON, skipped", file=sys.stderr)
    return out


def g(d, *keys, default=None):
    """First present key among camelCase / PascalCase variants (Graph vs Log Analytics exports)."""
    for k in keys:
        if isinstance(d, dict) and k in d and d[k] not in (None, ""):
            return d[k]
    return default


# ---------------------------------------------------------------- normalisation

def norm_signin(r):
    status = g(r, "status", "Status", default={}) or {}
    if isinstance(status, str):
        try:
            status = json.loads(status)
        except json.JSONDecodeError:
            status = {}
    loc = g(r, "location", "LocationDetails", default={}) or {}
    if isinstance(loc, str):
        try:
            loc = json.loads(loc)
        except json.JSONDecodeError:
            loc = {}
    geo = loc.get("geoCoordinates", {}) or {}
    dev = g(r, "deviceDetail", "DeviceDetail", default={}) or {}
    if isinstance(dev, str):
        try:
            dev = json.loads(dev)
        except json.JSONDecodeError:
            dev = {}
    err = status.get("errorCode", g(r, "ResultType", default=None))
    try:
        err = int(err)
    except (TypeError, ValueError):
        err = -1
    details = g(r, "authenticationDetails", "AuthenticationDetails", default=[]) or []
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except json.JSONDecodeError:
            details = []
    return {
        "kind": "signin",
        "time": parse_time(g(r, "createdDateTime", "TimeGenerated", "CreatedDateTime")),
        "user": str(g(r, "userPrincipalName", "UserPrincipalName", default="?")).lower(),
        "ip": g(r, "ipAddress", "IPAddress", default=""),
        "asn": g(r, "autonomousSystemNumber", "AutonomousSystemNumber", default=None),
        "city": loc.get("city", ""),
        "country": loc.get("countryOrRegion", ""),
        "lat": geo.get("latitude"),
        "lon": geo.get("longitude"),
        "error": err,
        "success": err == 0,
        "session": g(r, "sessionId", "SessionId", default=""),
        "interactive": g(r, "isInteractive", "IsInteractive", default=None),
        "app": g(r, "appDisplayName", "AppDisplayName", default=""),
        "ua": g(r, "userAgent", "UserAgent", default=""),
        "device": dev.get("deviceId", "") or "",
        "compliant": bool(dev.get("isCompliant", False)),
        "protocol": g(r, "authenticationProtocol", "AuthenticationProtocol", default=""),
        "details": [d.get("authenticationStepResultDetail", "") for d in details if isinstance(d, dict)],
        "id": g(r, "id", "Id", default=""),
    }


def norm_audit(r):
    who = (g(r, "initiatedBy", "InitiatedBy", default={}) or {})
    user = who.get("user") or {}
    app = who.get("app") or {}
    targets = g(r, "targetResources", "TargetResources", default=[]) or []
    return {
        "kind": "audit",
        "time": parse_time(g(r, "activityDateTime", "TimeGenerated")),
        "user": str(user.get("userPrincipalName") or app.get("displayName") or "?").lower(),
        "ip": user.get("ipAddress", ""),
        "activity": g(r, "activityDisplayName", "OperationName", default=""),
        "result": g(r, "result", "Result", default=""),
        "reason": g(r, "resultReason", "ResultReason", default=""),
        "targets": targets,
        "id": g(r, "id", "Id", default=""),
    }


def ual_params(r):
    out = {}
    for key in ("Parameters", "OperationProperties"):
        for p in r.get(key, []) or []:
            if isinstance(p, dict) and "Name" in p:
                out[p["Name"]] = str(p.get("Value", ""))
    return out


def norm_ual(r):
    ip = r.get("ClientIP") or r.get("ClientIPAddress") or ""
    ip = strip_port(ip)
    return {
        "kind": "ual",
        "time": parse_time(r.get("CreationTime")),
        "user": str(r.get("UserId", "?")).lower(),
        "ip": ip,
        "op": r.get("Operation", ""),
        "params": ual_params(r),
        "object": r.get("ObjectId") or "",
        "session": (r.get("AppAccessContext") or {}).get("AADSessionId", ""),
        "app": r.get("AppId", "") or r.get("ApplicationId", ""),
        "count": r.get("OperationCount"),
        "id": r.get("Id", ""),
    }


def strip_port(ip):
    """UAL writes 198.51.100.23:50412 or [2001:db8::1]:443 in some record types."""
    ip = str(ip).strip()
    m = re.match(r"^\[(.+)\]:\d+$", ip)
    if m:
        return m.group(1)
    if ip.count(":") == 1 and "." in ip:
        return ip.split(":")[0]
    return ip


# ---------------------------------------------------------------- helpers

def km(a_lat, a_lon, b_lat, b_lon):
    r = 6371.0
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    dp, dl = p2 - p1, math.radians(b_lon - a_lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


class Egress:
    def __init__(self, entries):
        self.nets = []
        for e in entries:
            try:
                self.nets.append((ipaddress.ip_network(e["cidr"], strict=False), e.get("label", e["cidr"])))
            except ValueError:
                print(f"warning: bad cidr in config: {e}", file=sys.stderr)

    def label(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, lab in self.nets:
            if a.version == net.version and a in net:
                return lab
        return None


def external(addr, org_domains):
    dom = addr.split("@")[-1].lower().strip(">")
    return not any(dom == d or dom.endswith("." + d) for d in org_domains)


def fmt(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else "????-??-??T??:??:??Z"


# ---------------------------------------------------------------- detections

def det_travel(signins, cfg, egress, findings):
    c = cfg["impossible_travel"]
    by_user = defaultdict(list)
    for s in signins:
        if s["time"] and s["lat"] is not None and (s["success"] or not c.get("only_success", True)):
            by_user[s["user"]].append(s)
    for user, rows in by_user.items():
        rows.sort(key=lambda x: x["time"])
        for a, b in zip(rows, rows[1:]):
            if a["ip"] == b["ip"]:
                continue
            dist = km(a["lat"], a["lon"], b["lat"], b["lon"])
            hours = max((b["time"] - a["time"]).total_seconds() / 3600, 1 / 60)
            speed = dist / hours
            if dist < c["min_km"] or speed < c["max_kmh"]:
                continue
            hints = []
            for s in (a, b):
                lab = egress.label(s["ip"])
                if lab:
                    hints.append(f"{s['ip']} is known egress ({lab})")
                if s["asn"] in cfg["mobile_carrier_asn"]:
                    hints.append(f"{s['ip']} is a mobile carrier ASN {s['asn']} (geolocation is coarse)")
            if a["device"] and a["device"] == b["device"] and a["compliant"] and b["compliant"]:
                hints.append(f"same compliant device {a['device'][:8]}")
            hosting = [s["ip"] for s in (a, b) if s["asn"] in cfg["hosting_asn"]]
            if hosting:
                sev, verdict = "high", "suspicious: hosting ASN " + ",".join(hosting)
            elif hints:
                sev, verdict = "info", "likely FP: " + "; ".join(hints)
            else:
                sev, verdict = "medium", "check user, device and session"
            findings.append({
                "time": b["time"], "user": user, "detection": "IMPOSSIBLE_TRAVEL", "severity": sev,
                "detail": (f"{a['city'] or '?'},{a['country']} {a['ip']} {fmt(a['time'])} -> "
                           f"{b['city'] or '?'},{b['country']} {b['ip']} {fmt(b['time'])} : "
                           f"{dist:.0f} km in {hours * 60:.0f} min = {speed:.0f} km/h. {verdict}"),
                "evidence": [a["id"], b["id"]],
            })


def det_session(signins, cfg, egress, findings):
    by_sess = defaultdict(list)
    for s in signins:
        if s["session"] and s["success"] and s["time"]:
            by_sess[s["session"]].append(s)
    for sess, rows in by_sess.items():
        asns = {r["asn"] for r in rows if r["asn"] is not None}
        countries = {r["country"] for r in rows if r["country"]}
        if len(asns) < 2 and len(countries) < 2:
            continue
        rows.sort(key=lambda x: x["time"])
        origins = []
        for r in rows:
            o = f"{r['ip']}/AS{r['asn']}/{r['country']}{'' if r['device'] else '/no-device'}"
            if o not in origins:
                origins.append(o)
        hosting = any(r["asn"] in cfg["hosting_asn"] for r in rows)
        claim = any("satisfied by claim in the token" in d for r in rows for d in r["details"])
        # A session that only moves between the company's own egress points (office, SSE/VPN PoP) on the same
        # compliant device is the normal split-tunnel / VPN picture, not replay.
        unknown = {(r["asn"], r["country"]) for r in rows if not egress.label(r["ip"])}
        same_dev = len({r["device"] for r in rows}) == 1 and rows[0]["device"] and all(r["compliant"] for r in rows)
        if hosting or claim:
            sev = "high"
        elif len(unknown) <= 1 and same_dev:
            sev = "info"
        else:
            sev = "medium"
        findings.append({
            "time": rows[0]["time"], "user": rows[0]["user"], "detection": "SESSION_MULTI_ORIGIN",
            "severity": sev,
            "detail": (f"sessionId {sess} used from {len(origins)} origins: {' | '.join(origins)}; "
                       f"{len(rows)} successful sign-ins {fmt(rows[0]['time'])}..{fmt(rows[-1]['time'])}"
                       + ("; MFA satisfied by claim in the token (replay pattern)" if claim else "")
                       + ("; only known egress points on one compliant device: likely FP" if sev == "info" else "")),
            "evidence": [r["id"] for r in rows],
        })


def det_fatigue(signins, audits, cfg, findings):
    c = cfg["mfa_fatigue"]
    window = timedelta(minutes=c["window_minutes"])
    by_user = defaultdict(list)
    for s in signins:
        if s["time"]:
            by_user[s["user"]].append(s)
    reported = defaultdict(list)
    for a in audits:
        if a["time"] and a["activity"].lower() == "suspicious activity reported":
            reported[a["user"]].append(a)
    for user, rows in by_user.items():
        rows.sort(key=lambda x: x["time"])
        fails = [r for r in rows if r["error"] in c["error_codes"]]
        i = 0
        while i < len(fails):
            j = i
            while j + 1 < len(fails) and fails[j + 1]["time"] - fails[i]["time"] <= window:
                j += 1
            burst = fails[i:j + 1]
            if len(burst) >= c["threshold"]:
                start, end = burst[0]["time"], burst[-1]["time"]
                pw_ok = any("Correct password" in d for b in burst for d in b["details"])
                after = [r for r in rows if r["success"] and end < r["time"] <= end + timedelta(hours=1)
                         and r["ip"] in {b["ip"] for b in burst}]
                rep = [a for a in reported[user] if start - window <= a["time"] <= end + window]
                sev = "critical" if after else "high"
                findings.append({
                    "time": start, "user": user, "detection": "MFA_FATIGUE", "severity": sev,
                    "detail": (f"{len(burst)} x {sorted({b['error'] for b in burst})} from "
                               f"{sorted({b['ip'] for b in burst})} {fmt(start)}..{fmt(end)}; "
                               f"password correct: {'yes' if pw_ok else 'unknown'}; "
                               f"success from same IP within 1h: {'YES ' + fmt(after[0]['time']) if after else 'no'}; "
                               f"user reported: {'yes ' + fmt(rep[0]['time']) if rep else 'no'}"),
                    "evidence": [b["id"] for b in burst] + [a["id"] for a in rep],
                })
                i = j + 1
            else:
                i += 1


def rule_targets(params):
    out = []
    for k, v in params.items():
        if k in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress", "ForwardingAddress",
                 "BlindCopyTo", "RedirectMessageTo", "AddToRecipients", "CopyTo"):
            out += EMAIL_RE.findall(v)
    if "RuleActions" in params:
        out += EMAIL_RE.findall(params["RuleActions"])
    return out


def det_mail(ual, signins, cfg, findings):
    c = cfg["inbox_rule"]
    hosting_ips = {s["ip"] for s in signins if s["asn"] in cfg["hosting_asn"]}
    org = [d.lower() for d in cfg["org_domains"]]
    for u in ual:
        op, p = u["op"], u["params"]
        if op in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules"):
            reasons, score = [], 0
            actions = p.get("RuleActions", "")
            tgts = rule_targets(p)
            ext = [t for t in tgts if external(t, org)]
            if ext:
                score += 3
                reasons.append("external forward/redirect to " + ",".join(ext))
            elif tgts:
                reasons.append("internal forward to " + ",".join(tgts))
            if p.get("DeleteMessage", "").lower() == "true" or p.get("SoftDeleteMessage", "").lower() == "true" \
                    or re.search(r"\bDelete", actions):
                score += 2
                reasons.append("deletes message")
            folder = (p.get("MoveToFolder") or "")
            m = re.search(r"MoveToFolder:\s*([^;]+)", actions)
            if m:
                folder = m.group(1)
            if folder and folder.strip().lower().lstrip("\\") in c["suspicious_folders"]:
                score += 2
                reasons.append(f"moves to '{folder.strip()}'")
            if p.get("MarkAsRead", "").lower() == "true":
                score += 1
                reasons.append("marks as read")
            words = " ".join(p.get(k, "") for k in ("SubjectContainsWords", "SubjectOrBodyContainsWords",
                                                     "BodyContainsWords", "RuleCondition")).lower()
            hits = [w for w in c["finance_keywords"] if w in words]
            if hits:
                score += 1
                reasons.append("finance keywords: " + ",".join(hits))
            name = p.get("Name") or p.get("RuleName") or ""
            if len(name.strip()) <= 2 or not re.search(r"[A-Za-z0-9]", name):
                score += 2
                reasons.append(f"meaningless rule name '{name}'")
            if p.get("From") and external(p["From"], org) and (folder or p.get("DeleteMessage")):
                reasons.append(f"hides mail from {p['From']}")
            if u["ip"] in hosting_ips:
                score += 2
                reasons.append(f"created from {u['ip']}, an IP seen in sign-ins from a hosting ASN")
            sev = "high" if score >= 5 else "medium" if score >= 3 else "low"
            findings.append({
                "time": u["time"], "user": u["user"], "detection": "INBOX_RULE", "severity": sev,
                "detail": f"{op} '{name}' score {score}: " + ("; ".join(reasons) or "no suspicious property")
                          + (f"; AADSessionId {u['session']}" if u["session"] else ""),
                "evidence": [u["id"]],
            })
        elif op == "Set-Mailbox" and ("ForwardingSmtpAddress" in p or "ForwardingAddress" in p):
            tgts = rule_targets(p)
            ext = [t for t in tgts if external(t, org)]
            findings.append({
                "time": u["time"], "user": u["user"], "detection": "MAILBOX_FORWARDING",
                "severity": "high" if ext else "info",
                "detail": (f"Set-Mailbox {p.get('Identity', u['object'])} forwarding to "
                           f"{','.join(tgts) or p.get('ForwardingAddress', '?')} "
                           f"(DeliverToMailboxAndForward={p.get('DeliverToMailboxAndForward', '?')})"
                           + ("; EXTERNAL" if ext else "; internal, confirm the change ticket")),
                "evidence": [u["id"]],
            })
        elif op in ("New-TransportRule", "Set-TransportRule"):
            tgts = rule_targets(p)
            findings.append({
                "time": u["time"], "user": u["user"], "detection": "TRANSPORT_RULE",
                "severity": "high" if any(external(t, org) for t in tgts) else "medium",
                "detail": f"{op} {p.get('Name', u['object'])} recipients {','.join(tgts) or 'none'}; "
                          f"org-wide mail flow change by {u['user']}",
                "evidence": [u["id"]],
            })


def consent_scopes(targets):
    scopes, admin = set(), None
    for t in targets:
        for mp in t.get("modifiedProperties", []) or []:
            name = mp.get("displayName", "")
            val = str(mp.get("newValue") or "")
            if name == "ConsentAction.Permissions":
                for m in re.finditer(r"Scope:\s*([^,\]]+)", val):
                    scopes.update(m.group(1).split())
            if name == "ConsentContext.IsAdminConsent":
                admin = "true" in val.lower()
    return scopes, admin


def det_audit(audits, signins, cfg, findings):
    window = timedelta(minutes=cfg["mfa_registration_window_minutes"])
    risky = {s.lower() for s in cfg["risky_scopes"]}
    for a in audits:
        if not a["time"]:
            continue
        act = a["activity"].lower()
        if act == "consent to application":
            scopes, admin = consent_scopes(a["targets"])
            app = a["targets"][0].get("displayName", "?") if a["targets"] else "?"
            bad = sorted(s for s in scopes if s.lower() in risky)
            sev = "high" if bad and any(s.lower().startswith(("mail.", "files.", "sites.")) for s in bad) \
                else "medium" if bad else "low"
            findings.append({
                "time": a["time"], "user": a["user"], "detection": "OAUTH_CONSENT", "severity": sev,
                "detail": (f"consent to '{app}' admin={admin} scopes={' '.join(sorted(scopes)) or '?'}"
                           + (f"; risky: {' '.join(bad)}" if bad else "") + f"; from {a['ip'] or '?'}"),
                "evidence": [a["id"]],
            })
        elif act in ("add service principal credentials",
                     "update application - certificates and secrets management",
                     "update application – certificates and secrets management"):
            findings.append({
                "time": a["time"], "user": a["user"], "detection": "OAUTH_CONSENT", "severity": "medium",
                "detail": f"{a['activity']} on {a['targets'][0].get('displayName', '?') if a['targets'] else '?'}",
                "evidence": [a["id"]],
            })
        elif act == "user registered security info":
            prior = [s for s in signins if s["user"] == a["user"] and s["success"] and s["time"]
                     and a["time"] - window <= s["time"] <= a["time"]]
            same_ip = [s for s in prior if s["ip"] == a["ip"]]
            hosting = any(s["asn"] in cfg["hosting_asn"] for s in same_ip)
            older = [s for s in signins if s["user"] == a["user"] and s["success"] and s["time"]
                     and s["time"] < a["time"] - window and s["ip"] == a["ip"]]
            sev = "high" if hosting or (same_ip and not older) else "low"
            findings.append({
                "time": a["time"], "user": a["user"], "detection": "MFA_METHOD_REGISTERED", "severity": sev,
                "detail": (f"{a['reason'] or a['activity']} from {a['ip'] or '?'}; "
                           f"IP seen in this user's sign-ins before the window: {'yes' if older else 'no'}; "
                           f"hosting ASN: {'yes' if hosting else 'no'}"),
                "evidence": [a["id"]] + [s["id"] for s in same_ip],
            })


def det_devicecode(signins, cfg, findings):
    by_sess = defaultdict(list)
    for s in signins:
        if s["session"]:
            by_sess[s["session"]].append(s)
    for s in signins:
        if str(s["protocol"]).lower() == "devicecode":
            later = [x for x in by_sess.get(s["session"], []) if x is not s and x["asn"] in cfg["hosting_asn"]]
            findings.append({
                "time": s["time"], "user": s["user"], "detection": "DEVICE_CODE",
                "severity": "high" if later else "medium",
                "detail": (f"device code sign-in to {s['app']} from {s['ip']}"
                           + (f"; same session then used from hosting {later[0]['ip']} ua='{later[0]['ua']}'"
                              if later else "; confirm the user really used a device without a browser")),
                "evidence": [s["id"]] + [x["id"] for x in later],
            })


# ---------------------------------------------------------------- timeline

def timeline(user, signins, audits, ual):
    rows = []
    for s in signins:
        if s["user"] == user:
            rows.append((s["time"], "SIGNIN", f"{'OK ' if s['success'] else 'ERR' + str(s['error'])} {s['ip']} "
                         f"AS{s['asn']} {s['city']},{s['country']} app={s['app']} "
                         f"{'int' if s['interactive'] else 'non-int'} sess={str(s['session'])[:8]} "
                         f"dev={s['device'][:8] or '-'}"))
    for a in audits:
        if a["user"] == user:
            rows.append((a["time"], "AUDIT", f"{a['activity']} ({a['result']}) from {a['ip'] or '?'}"))
    for u in ual:
        if u["user"] == user or u["object"].lower().startswith(user.split("@")[0]):
            keys = {k: v for k, v in u["params"].items()
                    if k in ("Name", "ForwardTo", "RedirectTo", "MoveToFolder", "DeleteMessage", "From",
                             "SubjectOrBodyContainsWords", "MailAccessType", "RuleName", "Identity")}
            rows.append((u["time"], "UAL", f"{u['op']} by {u['user']} from {u['ip'] or '?'} {json.dumps(keys)}"
                         + (f" count={u['count']}" if u["count"] else "")))
    rows.sort(key=lambda r: r[0] or datetime.min.replace(tzinfo=timezone.utc))
    for t, src, text in rows:
        print(f"{fmt(t)}  {src:<6} {text}")


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="L2-08 offline hunt over Entra and M365 logs")
    ap.add_argument("--bundle", help="chapter wrapper JSONL (source/tag/record)")
    ap.add_argument("--tag", help="only bundle records with this tag, e.g. INC-2027-007")
    ap.add_argument("--signins")
    ap.add_argument("--audits")
    ap.add_argument("--ual")
    ap.add_argument("--config", required=True)
    ap.add_argument("--user", help="only findings for this UPN")
    ap.add_argument("--timeline", metavar="UPN", help="print a merged timeline for one user and exit")
    ap.add_argument("--json", help="write findings to this file")
    a = ap.parse_args()

    with open(a.config, encoding="utf-8") as fh:
        cfg = json.load(fh)
    raw = {"signIns": [], "directoryAudits": [], "ual": []}
    if a.bundle:
        for w in load_records(a.bundle):
            if a.tag and w.get("tag") != a.tag:
                continue
            if w.get("source") in raw:
                raw[w["source"]].append(w["record"])
    for key, path in (("signIns", a.signins), ("directoryAudits", a.audits), ("ual", a.ual)):
        if path:
            raw[key] += load_records(path)

    signins = [norm_signin(r) for r in raw["signIns"]]
    audits = [norm_audit(r) for r in raw["directoryAudits"]]
    ual_records = []
    for r in raw["ual"]:
        # Search-UnifiedAuditLog output keeps the record in AuditData (JSON string);
        # Graph AuditLogQuery records keep it in auditData (object).
        inner = r.get("AuditData", r.get("auditData")) if isinstance(r, dict) else None
        if isinstance(inner, str):
            try:
                inner = json.loads(inner)
            except json.JSONDecodeError:
                inner = None
        ual_records.append(inner if isinstance(inner, dict) else r)
    ual = [norm_ual(r) for r in ual_records]
    print(f"loaded: {len(signins)} sign-ins, {len(audits)} directory audits, {len(ual)} UAL records", file=sys.stderr)

    if a.timeline:
        timeline(a.timeline.lower(), signins, audits, ual)
        return 0

    egress = Egress(cfg.get("known_egress", []))
    findings = []
    det_travel(signins, cfg, egress, findings)
    det_session(signins, cfg, egress, findings)
    det_fatigue(signins, audits, cfg, findings)
    det_mail(ual, signins, cfg, findings)
    det_audit(audits, signins, cfg, findings)
    det_devicecode(signins, cfg, findings)
    if a.user:
        findings = [f for f in findings if f["user"] == a.user.lower()]
    findings.sort(key=lambda f: f["time"] or datetime.min.replace(tzinfo=timezone.utc))
    for f in findings:
        print(f"{fmt(f['time'])}  {f['severity']:<8} {f['detection']:<21} {f['user']:<24} {f['detail']}")
    print(f"findings: {len(findings)}", file=sys.stderr)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([{**f, "time": fmt(f["time"])} for f in findings], fh, indent=2, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())

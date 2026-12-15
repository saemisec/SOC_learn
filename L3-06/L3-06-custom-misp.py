#!/var/ossec/framework/python/bin/python3
"""
L3-06 : Cyber threat intelligence - Wazuh integration: live MISP lookup of the SHA256 of a Sysmon 1 alert
(chapter section 3.8).

Install on the Wazuh manager (10.10.10.50):
  cp L3-06-custom-misp.py /var/ossec/integrations/custom-misp.py
  chown root:wazuh /var/ossec/integrations/custom-misp.py && chmod 750 /var/ossec/integrations/custom-misp.py
  ossec.conf: the <integration> block of L3-06-wazuh-ossec-additions.xml (name custom-misp.py, rule_id 103610)

How integratord calls it (Wazuh 4.x, chapter 10.4 item 14):
  custom-misp.py <alert_file> <api_key> <hook_url> [debug]
  alert_file : JSON of ONE alert (alert_format json)
  api_key    : the MISP key of user wazuh-sync (Read Only, Allowed IPs 10.10.10.50)
  hook_url   : https://misp01.corp.internal

What it does
  1. takes SHA256 from data.win.eventdata.hashes ("SHA256=...,IMPHASH=...")
  2. asks MISP: POST /attributes/restSearch  {value, type sha256, to_ids 1, enforceWarninglist 1, includeEventTags 1}
  3. on a hit, or on a lookup error, sends one JSON event to the Wazuh queue socket:
       1:misp:{"integration":"misp","misp":{...},"source":{...}}
     rules 103620 (hit), 103621 (hit, Admiralty credibility 4-6), 103622 (lookup failed) alert on it
  4. caches answers for cache_ttl seconds in /var/ossec/logs/l306-misp-cache.json, so one binary that runs
     every minute does not query MISP every minute. A cached HIT still produces an alert (new host, new run).

Optional config file /var/ossec/etc/l306-misp.json (root:wazuh 640):
  {"ca_file": "/var/ossec/etc/l306-misp01.crt", "cache_ttl": 3600, "timeout": 8, "insecure": false}

Note: the event is created by the MANAGER, so alert.agent.name is the manager ("wazuh"). The original host,
user and image are copied to data.source.* (chapter insight 6.5).
Standard library only. Not executed by the author.
"""
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
CONFIG_FILE = "/var/ossec/etc/l306-misp.json"
CACHE_FILE = "/var/ossec/logs/l306-misp-cache.json"
LOG_FILE = "/var/ossec/logs/l306-misp.log"
LAB_TAG = "corp:lab-test"
SHA_RE = re.compile(r"SHA256=([A-Fa-f0-9]{64})")

DEBUG = False


def log(msg):
    if not DEBUG:
        return
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}\n")
    except OSError:
        pass


def load_config():
    cfg = {"ca_file": "/var/ossec/etc/l306-misp01.crt", "cache_ttl": 3600, "timeout": 8, "insecure": False}
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            cfg.update(json.load(fh))
    except (OSError, ValueError):
        pass
    return cfg


def load_cache():
    try:
        with open(CACHE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_cache(cache, ttl):
    now = time.time()
    cache = {k: v for k, v in cache.items() if now - v.get("t", 0) < ttl}
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CACHE_FILE), prefix=".l306-cache-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, CACHE_FILE)
    except OSError as e:
        log(f"cache write failed: {e}")


def send(msg):
    payload = "1:misp:" + json.dumps(msg, separators=(",", ":"))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.connect(QUEUE_SOCKET)
        s.send(payload.encode())
    finally:
        s.close()
    log(f"sent: {payload[:300]}")


def tag_names(a):
    names = [t.get("name", "") for t in (a.get("Tag") or [])]
    names += [t.get("name", "") for t in ((a.get("Event") or {}).get("Tag") or [])]
    return [n for n in names if n]


def summarize(a):
    tags = tag_names(a)
    tlp = next((t.lower() for t in tags if t.lower().startswith("tlp:")), "tlp:unknown")
    rel = next((re.sub(r'.*="?([a-fA-F])"?$', r"\1", t).upper() for t in tags
                if t.startswith("admiralty-scale:source-reliability")), "")
    cred = next((re.sub(r'.*="?([1-6])"?$', r"\1", t) for t in tags
                 if t.startswith("admiralty-scale:information-credibility")), "")
    weak = "yes" if cred in ("4", "5", "6") else "no"
    return {
        "hit": "yes",
        "ioc_type": a.get("type", "sha256"),
        "value": a.get("value", ""),
        "event_id": str(a.get("event_id", "")),
        "event_info": ((a.get("Event") or {}).get("info") or "")[:120],
        "category": a.get("category", ""),
        "tlp": tlp,
        "admiralty": (rel + cred) or "-",
        "weak": weak,
        "lab_test": "yes" if LAB_TAG in tags else "no",
    }


def misp_lookup(sha, hook_url, api_key, cfg):
    url = hook_url.rstrip("/") + "/attributes/restSearch"
    body = {"returnFormat": "json", "value": sha, "type": "sha256", "to_ids": 1, "enforceWarninglist": 1,
            "includeEventTags": 1, "deleted": 0, "limit": 5}
    if cfg.get("insecure"):
        ctx = ssl._create_unverified_context()
    else:
        ca = cfg.get("ca_file")
        ctx = ssl.create_default_context(cafile=ca) if ca and os.path.exists(ca) else ssl.create_default_context()
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": api_key, "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "L3-06-custom-misp"})
    with urllib.request.urlopen(req, context=ctx, timeout=float(cfg.get("timeout", 8))) as r:
        data = json.load(r)
    attrs = (data.get("response") or {}).get("Attribute") or []
    return summarize(attrs[0]) if attrs else None


def main():
    global DEBUG
    if len(sys.argv) < 4:
        print("usage: custom-misp.py <alert_file> <api_key> <hook_url> [debug]", file=sys.stderr)
        sys.exit(1)
    alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
    DEBUG = len(sys.argv) > 4 and "debug" in sys.argv[4:]
    cfg = load_config()

    try:
        with open(alert_file, encoding="utf-8") as fh:
            alert = json.load(fh)
    except (OSError, ValueError) as e:
        log(f"cannot read alert file {alert_file}: {e}")
        sys.exit(1)

    win = ((alert.get("data") or {}).get("win") or {})
    ed = win.get("eventdata") or {}
    m = SHA_RE.search(ed.get("hashes", "") or "")
    if not m:
        log(f"alert {alert.get('id')} has no SHA256 in data.win.eventdata.hashes; skipped")
        sys.exit(0)
    sha = m.group(1).lower()

    agent = alert.get("agent") or {}
    source = {
        "alert_id": str(alert.get("id", "")),
        "rule_id": str((alert.get("rule") or {}).get("id", "")),
        "agent_id": str(agent.get("id", "")),
        "agent_name": agent.get("name", ""),
        "image": ed.get("image", ""),
        "user": ed.get("user", ""),
        "process_id": str(ed.get("processId", "")),
        "computer": (win.get("system") or {}).get("computer", ""),
    }

    ttl = int(cfg.get("cache_ttl", 3600))
    cache = load_cache()
    entry = cache.get(sha)
    result = None
    if entry and time.time() - entry.get("t", 0) < ttl:
        result = entry.get("result")
        log(f"cache {'hit' if result else 'miss-result'} for {sha}")
    else:
        try:
            result = misp_lookup(sha, hook_url, api_key, cfg)
            cache[sha] = {"t": time.time(), "result": result}
            save_cache(cache, ttl)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError, ssl.SSLError) as e:
            err = getattr(e, "reason", None) or str(e)
            send({"integration": "misp",
                  "misp": {"hit": "error", "error": f"MISP lookup failed: {str(err)[:200]}", "value": sha},
                  "source": source})
            sys.exit(0)

    if result:
        send({"integration": "misp", "misp": result, "source": source})
    sys.exit(0)


if __name__ == "__main__":
    main()

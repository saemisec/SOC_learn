#!/usr/bin/env python3
"""
L1-06 : Threat intelligence for triage
L1-06-enrich.py - lookup-only enrichment of hashes, IPv4 addresses and domains.

Where it runs
  SRV-LNX01 (10.10.10.30), the only lab host allowed out to the reputation APIs
  (FW01 alias TI_APIS, rule L1-06-ENRICH-OUT, change CHG-2026-040). Chapter sections 3.2, 3.3 and 4.3 step 6.

Sources (API versions as written for this chapter, December 2026)
  hash (md5/sha1/sha256) : VirusTotal API v3 /files, MalwareBazaar get_info, ThreatFox search_hash
  ipv4                   : AbuseIPDB v2 /check, GreyNoise Community v3, Shodan InternetDB, Onionoo details,
                           VirusTotal /ip_addresses, ThreatFox search_ioc
  domain                 : RDAP (rdap.org bootstrap), VirusTotal /domains, URLhaus /v1/host/, ThreatFox search_ioc

Safety rules enforced in code (chapter section 2.8)
  - Lookup only. Nothing is ever uploaded, submitted for scanning or re-analysed.
  - Private, reserved and documentation addresses are never sent out.
  - Internal names (corp.internal, .internal, .local, .lan, .home.arpa, single labels, --internal-suffix) are never sent out.
  - Reserved / documentation names (.example, .test, .invalid, .localhost, example.com/.net/.org) are not sent out.
  - URLs and email addresses are not looked up: they can carry victim data. Look up the domain instead.
  - Strings that look like file names (INVOICE.lnk) are not treated as domains.

API keys (sensitive data: never in a ticket, Git, a screenshot or shell history)
  Read from the environment only. Load them with:   set -a; . ~/.config/l106/keys.env; set +a
    VT_API_KEY          VirusTotal (public API: 4 requests/min, 500/day, non-commercial use only)
    ABUSEIPDB_API_KEY   AbuseIPDB
    ABUSECH_AUTH_KEY    abuse.ch Auth-Key (MalwareBazaar, ThreatFox, URLhaus; free for non-commercial use)
    GREYNOISE_API_KEY   optional; the community endpoint answers without a key (weekly cap)

Cache and quota
  Answers are cached for 24 h in ~/.cache/l106-enrich (mode 700). VirusTotal calls are spaced 15 s apart.
  Use --no-cache when you need a fresh answer, and write the lookup time in the ticket.

Examples
  python L1-06-enrich.py --self-test
  python L1-06-enrich.py 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
  python L1-06-enrich.py 185.220.101.47 corp-invoice-portal.com
  python L1-06-enrich.py --ticket --ticket-id T-1040 185.220.101.47 cdn-invoices.net
  python L1-06-enrich.py --file L1-04-iocs.csv --types sha256,ipv4,domain

Exit codes: 0 done, 1 self-test failed, 2 usage error.
Not executed in the writing environment. The first run in your lab is its real test (chapter header).
Requires Python 3.10+ and requests.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import textwrap
import time
from pathlib import Path

try:
    import requests
except ImportError:  # pragma: no cover
    sys.stderr.write("requests is missing. Install it in the venv: ~/l106-venv/bin/pip install requests\n")
    sys.exit(2)

USER_AGENT = "l106-enrich/1.0 (SOC lab)"   # generic: no name, no email, no client data
TIMEOUT = 20
CACHE_DIR = Path(os.environ.get("L106_CACHE_DIR", str(Path.home() / ".cache" / "l106-enrich")))
VT_INTERVAL = 15.0          # public API: 4 requests per minute
ABUSEIPDB_MAX_AGE = 90      # API default is 30, maximum 365 (chapter A4)
COL = 17                    # width of the "[source]" column

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
INTERNAL_SUFFIXES = ["corp.internal", "internal", "local", "lan", "home.arpa", "localdomain", "intranet"]
RESERVED_TLDS = {"example", "test", "invalid", "localhost"}
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}
# File extensions that are NOT top-level domains. Real TLDs such as .zip, .mov, .sh or .py are left out on purpose.
FILE_EXTENSIONS = {
    "lnk", "exe", "dll", "iso", "img", "vhd", "vhdx", "hta", "js", "vbs", "vbe", "ps1", "psm1", "bat", "cmd",
    "html", "htm", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "txt", "msi", "scr",
    "jar", "bin", "dat", "tmp", "eml", "msg", "rtf", "csv", "json", "xml", "cab", "wsf", "jse", "chm",
}
# A small list of two-level public suffixes, used only to guess the registrable domain for RDAP.
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br",
    "com.tr", "co.ir", "ac.ir", "org.ir", "com.cn", "co.in", "com.mx", "co.za",
}

RE_MD5 = re.compile(r"^[a-f0-9]{32}$")
RE_SHA1 = re.compile(r"^[a-f0-9]{40}$")
RE_SHA256 = re.compile(r"^[a-f0-9]{64}$")
RE_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
HASH_TYPES = ("md5", "sha1", "sha256")


# ----------------------------------------------------------------------------------------------- helpers
def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_iso(value) -> str:
    if not isinstance(value, (int, float)):
        return "?"
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def refang(s: str) -> str:
    s = s.strip().strip('"').strip("'")
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":")
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    return s


def defang(value: str, kind: str) -> str:
    if kind in HASH_TYPES:
        return f"{value[:8]}...{value[-7:]}" if len(value) > 20 else value
    out = value.replace(".", "[.]")
    return re.sub(r"^http", "hxxp", out, flags=re.IGNORECASE)


def row(label: str, text: str) -> str:
    return f"[{label}]".ljust(COL) + text


def cont(text: str) -> str:
    return " " * COL + text


def registrable(domain: str) -> str:
    labels = domain.split(".")
    if len(labels) <= 2:
        return domain
    if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def classify(raw: str, extra_internal: list[str]) -> tuple[str, str, str | None]:
    """Return (type, normalised value, skip reason or None)."""
    s = refang(raw)
    low = s.lower()
    if "://" in low or low.startswith("www.") and "/" in low:
        return "url", s, "URL: not looked up (path and query can carry victim data). Look up the domain instead"
    if "@" in s:
        return "email", s, "email address: not looked up. Look up the domain instead"
    if RE_SHA256.match(low):
        return "sha256", low, None
    if RE_SHA1.match(low):
        return "sha1", low, None
    if RE_MD5.match(low):
        return "md5", low, None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version == 6:
            return "ipv6", str(ip), "IPv6 is not supported in this version: look it up by hand"
        if any(ip in n for n in DOC_NETS):
            return "ipv4", str(ip), "documentation range (RFC 5737): not looked up"
        if not ip.is_global:
            return "ipv4", str(ip), "private or reserved address: never sent to an external service"
        return "ipv4", str(ip), None
    name = low.rstrip(".")
    if "/" in name or " " in name:
        return "unknown", s, "not a hash, IPv4 address or domain"
    if "." not in name:
        return "name", name, "single-label name: internal, never sent to an external service"
    for suf in INTERNAL_SUFFIXES + [x.lower().lstrip(".") for x in extra_internal]:
        if name == suf or name.endswith("." + suf):
            return "domain", name, "internal name: never sent to an external service"
    tld = name.rsplit(".", 1)[1]
    if tld in RESERVED_TLDS:
        return "domain", name, f"reserved or documentation TLD (.{tld}): not looked up"
    if registrable(name) in RESERVED_DOMAINS:
        return "domain", name, f"reserved documentation domain ({registrable(name)}): not looked up"
    if tld in FILE_EXTENSIONS:
        return "filename", s, f"looks like a file name (.{tld}), not a domain: not looked up"
    if RE_DOMAIN.match(name):
        return "domain", name, None
    return "unknown", s, "not a hash, IPv4 address or domain"


# ----------------------------------------------------------------------------------------------- HTTP + cache
class Ctx:
    def __init__(self, args):
        self.use_cache = not args.no_cache
        self.cache_seconds = args.cache_hours * 3600
        self.queries = 0
        self.cache_hits = 0
        self.skipped = 0
        self.last_vt = 0.0
        self.vt_key = os.environ.get("VT_API_KEY", "").strip()
        self.abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
        self.abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        self.greynoise_key = os.environ.get("GREYNOISE_API_KEY", "").strip()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        ensure_cache_dir()


def ensure_cache_dir() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CACHE_DIR, 0o700)
    except OSError:
        pass


def fetch(ctx: Ctx, source: str, ioc: str, method: str, url: str, **kw):
    """Return (http_status or None, parsed JSON body or None, from_cache)."""
    ctx.queries += 1
    key = hashlib.sha256(f"{source}|{ioc}".encode()).hexdigest()[:32]
    path = CACHE_DIR / f"{source}-{key}.json"
    if ctx.use_cache and path.exists():
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
            if time.time() - rec["fetched_epoch"] < ctx.cache_seconds:
                ctx.cache_hits += 1
                return rec["status"], rec["body"], True
        except (ValueError, KeyError, OSError):
            pass
    if source == "virustotal":
        wait = VT_INTERVAL - (time.monotonic() - ctx.last_vt)
        if ctx.last_vt and wait > 0:
            sys.stderr.write(f"[wait] VirusTotal public API pacing: {wait:.0f} s\n")
            time.sleep(wait)
        ctx.last_vt = time.monotonic()
    try:
        r = ctx.session.request(method, url, timeout=TIMEOUT, **kw)
    except requests.RequestException as exc:
        return None, {"error": type(exc).__name__}, False
    try:
        body = r.json()
    except ValueError:
        body = None
    if r.status_code in (200, 404):   # cache real answers only, never errors or rate limits
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"fetched_epoch": time.time(), "status": r.status_code, "body": body}, fh)
        except OSError:
            pass
    return r.status_code, body, False


def http_problem(code, body) -> str | None:
    if code is None:
        return f"error  network ({(body or {}).get('error', 'unknown')}): check FW01 alias TI_APIS and DNS"
    if code in (401, 403):
        return f"auth failed (HTTP {code}): check the API key"
    if code == 429:
        return "rate limited (HTTP 429): quota used. Wait, or rely on the cache"
    if code != 200:
        return f"HTTP {code}"
    if body is None:
        return "HTTP 200 but the answer is not JSON"
    return None


# ----------------------------------------------------------------------------------------------- sources
def src_virustotal(ctx: Ctx, kind: str, value: str):
    if not ctx.vt_key:
        return ["skipped: VT_API_KEY not set"], "VT not checked"
    path = "files" if kind in HASH_TYPES else ("ip_addresses" if kind == "ipv4" else "domains")
    code, body, _ = fetch(ctx, "virustotal", value, "GET",
                          f"https://www.virustotal.com/api/v3/{path}/{value}", headers={"x-apikey": ctx.vt_key})
    if code == 404:
        return ["not_found (HTTP 404)"], "not found in VT"
    err = http_problem(code, body)
    if err:
        return [err], f"VT {err}"
    a = (body.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    m, s, u, h = (st.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    total = sum(v for v in st.values() if isinstance(v, int))   # includes timeout and type-unsupported
    stats = f"malicious={m} suspicious={s} undetected={u} harmless={h}"
    last = epoch_iso(a.get("last_analysis_date"))
    if kind in HASH_TYPES:
        lines = [f"found  {stats}  type={a.get('type_description', '?')}  name={a.get('meaningful_name', '?')}",
                 f"first_submission={epoch_iso(a.get('first_submission_date'))}  last_analysis={last}  "
                 f"reputation={a.get('reputation', '?')}"]
    elif kind == "ipv4":
        lines = [f"{stats}  as_owner={a.get('as_owner', '?')}  asn={a.get('asn', '?')}  network={a.get('network', '?')}",
                 f"last_analysis={last}"]
    else:
        lines = [f"{stats}  categories={a.get('categories', {})}  last_analysis={last}"]
    return lines, f"VT {m}/{total} (analysed {last[:10]})"


def src_malwarebazaar(ctx: Ctx, value: str):
    if not ctx.abusech_key:
        return ["skipped: ABUSECH_AUTH_KEY not set"], "MalwareBazaar not checked"
    code, body, _ = fetch(ctx, "malwarebazaar", value, "POST", "https://mb-api.abuse.ch/api/v1/",
                          data={"query": "get_info", "hash": value}, headers={"Auth-Key": ctx.abusech_key})
    err = http_problem(code, body)
    if err:
        return [err], f"MalwareBazaar {err}"
    qs = body.get("query_status", "?")
    if qs != "ok" or not body.get("data"):
        return [str(qs)], "not in MalwareBazaar" if qs == "hash_not_found" else f"MalwareBazaar {qs}"
    d = body["data"][0]
    lines = [f"found  signature={d.get('signature')}  file_type={d.get('file_type')}  first_seen={d.get('first_seen')}",
             f"file_name={d.get('file_name')}  tags={d.get('tags')}"]
    return lines, f"MalwareBazaar: {d.get('signature')} first seen {str(d.get('first_seen'))[:10]}"


def src_threatfox(ctx: Ctx, kind: str, value: str):
    if not ctx.abusech_key:
        return ["skipped: ABUSECH_AUTH_KEY not set"], "ThreatFox not checked"
    if kind in HASH_TYPES:
        payload = {"query": "search_hash", "hash": value}
    else:
        payload = {"query": "search_ioc", "search_term": value, "exact_match": False}
    code, body, _ = fetch(ctx, "threatfox", value, "POST", "https://threatfox-api.abuse.ch/api/v1/",
                          json=payload, headers={"Auth-Key": ctx.abusech_key})
    err = http_problem(code, body)
    if err:
        return [err], f"ThreatFox {err}"
    qs = body.get("query_status", "?")
    data = body.get("data") if isinstance(body.get("data"), list) else []
    if qs != "ok" or not data:
        return [str(qs)], "not in ThreatFox"
    if kind == "ipv4":   # search_ioc can match more than the exact address: keep ip and ip:port only
        exact = [d for d in data if str(d.get("ioc", "")) == value or str(d.get("ioc", "")).startswith(value + ":")]
    elif kind == "domain":
        exact = [d for d in data if value in str(d.get("ioc", "")).lower()]
    else:
        exact = data
    if not exact:
        return [f"no exact match ({len(data)} partial results ignored)"], "not in ThreatFox (exact)"
    d = exact[0]
    n = len(exact)
    lines = [f"found  {n} result{'s' if n > 1 else ''}: ioc={d.get('ioc')}  threat_type={d.get('threat_type')}  "
             f"malware={d.get('malware_printable')}  confidence={d.get('confidence_level')}",
             f"first_seen={d.get('first_seen')}  reporter={d.get('reporter')}  tags={d.get('tags')}"]
    if n > 1:
        lines.append(f"(+{n - 1} more; open the ThreatFox page for all of them)")
    return lines, (f"ThreatFox {d.get('threat_type')} conf {d.get('confidence_level')}, "
                   f"first seen {str(d.get('first_seen'))[:10]}, tags {d.get('tags')}")


def src_abuseipdb(ctx: Ctx, ip: str):
    if not ctx.abuseipdb_key:
        return ["skipped: ABUSEIPDB_API_KEY not set"], "AbuseIPDB not checked"
    code, body, _ = fetch(ctx, "abuseipdb", ip, "GET", "https://api.abuseipdb.com/api/v2/check",
                          params={"ipAddress": ip, "maxAgeInDays": ABUSEIPDB_MAX_AGE},
                          headers={"Key": ctx.abuseipdb_key, "Accept": "application/json"})
    err = http_problem(code, body)
    if err:
        return [err], f"AbuseIPDB {err}"
    d = body.get("data") or {}
    lines = [f"score={d.get('abuseConfidenceScore')}  reports={d.get('totalReports')}  "
             f"distinct_users={d.get('numDistinctUsers')}  last_reported={d.get('lastReportedAt')}",
             f"usage_type={d.get('usageType')}  isp={d.get('isp')}  country={d.get('countryCode')}  "
             f"is_tor={d.get('isTor')}  whitelisted={d.get('isWhitelisted')}"]
    return lines, (f"AbuseIPDB {d.get('abuseConfidenceScore')} ({d.get('totalReports')} reports / "
                   f"{d.get('numDistinctUsers')} users, {ABUSEIPDB_MAX_AGE}d), {d.get('usageType')}")


def src_greynoise(ctx: Ctx, ip: str):
    headers = {"key": ctx.greynoise_key} if ctx.greynoise_key else {}
    code, body, _ = fetch(ctx, "greynoise", ip, "GET", f"https://api.greynoise.io/v3/community/{ip}", headers=headers)
    if code == 404 and isinstance(body, dict):
        code = 200   # 404 = "not observed"; the body is still a valid answer
        not_seen = True
    else:
        not_seen = False
    err = http_problem(code, body)
    if err:
        return [err], f"GreyNoise {err}"
    cls = body.get("classification") or "unknown"
    text = f"noise={body.get('noise')}  riot={body.get('riot')}  classification={cls}"
    if body.get("name") and body.get("name") != "unknown":
        text += f"  name={body.get('name')}"
    if body.get("last_seen"):
        text += f"  last_seen={body.get('last_seen')}"
    if not_seen and body.get("message"):
        text += f'  message="{body.get("message")}"'
    return [text], f"GreyNoise noise={body.get('noise')} riot={body.get('riot')} {cls}"


def src_internetdb(ctx: Ctx, ip: str):
    code, body, _ = fetch(ctx, "internetdb", ip, "GET", f"https://internetdb.shodan.io/{ip}")
    if code == 404:
        return ["no data (HTTP 404)"], "InternetDB no data"
    err = http_problem(code, body)
    if err:
        return [err], f"InternetDB {err}"
    ports, hostnames = body.get("ports", []), body.get("hostnames", [])
    lines = [f"ports={ports}  hostnames={hostnames}  tags={body.get('tags', [])}  vulns={len(body.get('vulns', []))}"]
    hn = ", ".join(defang(h, "domain") for h in hostnames[:2]) or "none"
    return lines, f"InternetDB ports {ports}, hostnames {hn} (snapshot, date unknown)"


def src_onionoo(ctx: Ctx, ip: str):
    # Onionoo "search" matches the BEGINNING of an address, so 1.2.3.4 also matches 1.2.3.45: filter exactly.
    code, body, _ = fetch(ctx, "onionoo", ip, "GET", "https://onionoo.torproject.org/details",
                          params={"search": ip, "fields": "nickname,fingerprint,or_addresses,exit_addresses,"
                                                           "flags,running,last_seen"})
    err = http_problem(code, body)
    if err:
        return [err], f"Onionoo {err}"
    hits = []
    for relay in body.get("relays", []):
        addrs = [a.rsplit(":", 1)[0] for a in relay.get("or_addresses", [])] + list(relay.get("exit_addresses", []))
        if ip in addrs:
            hits.append(relay)
    if not hits:
        return ["no relay found for this address"], "not a Tor relay (Onionoo)"
    r = hits[0]
    exit_flag = "Exit" in (r.get("flags") or [])
    lines = [f"relay found  nickname={r.get('nickname')}  running={r.get('running')}  exit_flag={exit_flag}  "
             f"last_seen={r.get('last_seen')}"]
    if len(hits) > 1:
        lines.append(f"(+{len(hits) - 1} more relays on this address)")
    return lines, f"Tor relay ({'exit' if exit_flag else 'non-exit'}): shared by many users"


def src_rdap(ctx: Ctx, domain: str):
    reg = registrable(domain)
    code, body, _ = fetch(ctx, "rdap", reg, "GET", f"https://rdap.org/domain/{reg}",
                          headers={"Accept": "application/rdap+json"})
    pre = [] if reg == domain else [f"queried {reg} (registrable domain guessed from the last labels)"]
    if code == 404:
        return pre + ["not_found (HTTP 404): not registered, or the registry has no RDAP record"], "RDAP not found"
    err = http_problem(code, body)
    if err:
        return pre + [err], f"RDAP {err}"
    events = {e.get("eventAction"): e.get("eventDate") for e in body.get("events", []) if isinstance(e, dict)}
    registered = events.get("registration")
    registrar = "?"
    for ent in body.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if isinstance(item, list) and item and item[0] == "fn":
                    registrar = item[3]
    text = f"registered={registered or 'unknown'}  registrar={registrar}"
    if body.get("status"):
        text += f"  status={body.get('status')}"
    summary = "RDAP registration date unknown"
    if registered:
        try:
            when = dt.datetime.fromisoformat(registered.replace("Z", "+00:00"))
            age = (dt.datetime.now(dt.timezone.utc) - when).days
            summary = f"registered {registered[:10]} ({age} days before lookup, RDAP)"
        except ValueError:
            summary = f"registered {registered[:10]} (RDAP)"
    return pre + [text], summary


def src_urlhaus(ctx: Ctx, domain: str):
    if not ctx.abusech_key:
        return ["skipped: ABUSECH_AUTH_KEY not set"], "URLhaus not checked"
    code, body, _ = fetch(ctx, "urlhaus", domain, "POST", "https://urlhaus-api.abuse.ch/v1/host/",
                          data={"host": domain}, headers={"Auth-Key": ctx.abusech_key})
    err = http_problem(code, body)
    if err:
        return [err], f"URLhaus {err}"
    qs = body.get("query_status", "?")
    urls = body.get("urls") or []
    if qs != "ok" or not urls:
        return [str(qs)], "not in URLhaus"
    first = min(urls, key=lambda u: str(u.get("date_added", "")))
    count = body.get("url_count") or len(urls)
    lines = [f"found  urls={count}  first={defang(str(first.get('url')), 'url')}  "
             f"url_status={first.get('url_status')}  threat={first.get('threat')}"]
    return lines, (f"URLhaus {count} URL(s), first {defang(str(first.get('url')), 'url')} "
                   f"{first.get('threat')} ({first.get('url_status')})")


def lookup(ctx: Ctx, kind: str, value: str):
    """Return a list of (source, lines, summary)."""
    if kind in HASH_TYPES:
        plan = [("virustotal", lambda: src_virustotal(ctx, kind, value)),
                ("malwarebazaar", lambda: src_malwarebazaar(ctx, value)),
                ("threatfox", lambda: src_threatfox(ctx, kind, value))]
    elif kind == "ipv4":
        plan = [("abuseipdb", lambda: src_abuseipdb(ctx, value)),
                ("greynoise", lambda: src_greynoise(ctx, value)),
                ("internetdb", lambda: src_internetdb(ctx, value)),
                ("onionoo", lambda: src_onionoo(ctx, value)),
                ("virustotal", lambda: src_virustotal(ctx, kind, value)),
                ("threatfox", lambda: src_threatfox(ctx, kind, value))]
    else:
        plan = [("rdap", lambda: src_rdap(ctx, value)),
                ("virustotal", lambda: src_virustotal(ctx, kind, value)),
                ("urlhaus", lambda: src_urlhaus(ctx, value)),
                ("threatfox", lambda: src_threatfox(ctx, kind, value))]
    results = []
    for name, fn in plan:
        try:
            lines, summary = fn()
        except Exception as exc:   # one broken source must not stop the triage
            lines, summary = [f"error  unexpected answer ({type(exc).__name__})"], f"{name} error"
        results.append((name, lines, summary))
    return results


# ----------------------------------------------------------------------------------------------- input
def read_file(path: str) -> list[str]:
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    first = text.splitlines()[0] if text.strip() else ""
    if "," in first and "value" in [c.strip().lower() for c in first.split(",")]:
        with p.open(newline="", encoding="utf-8-sig") as fh:
            return [r["value"] for r in csv.DictReader(fh) if r.get("value")]
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


# ----------------------------------------------------------------------------------------------- self-test
def self_test() -> int:
    def line(name: str, value: str) -> None:
        dots = 22 - len(name)
        print(f"[self-test] {name} {'.' * dots + ' ' if dots > 0 else ' '}{value}")

    for var, note in (("VT_API_KEY", ""), ("ABUSEIPDB_API_KEY", ""), ("ABUSECH_AUTH_KEY", ""),
                      ("GREYNOISE_API_KEY", " (community endpoint works without a key)")):
        line(var, ("present" if os.environ.get(var, "").strip() else "absent") +
             (note if not os.environ.get(var, "").strip() else ""))
    ok = True
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    # Only key-less services are called, so the daily VirusTotal and AbuseIPDB quota is not used.
    for host, url in (("internetdb.shodan.io", "https://internetdb.shodan.io/1.1.1.1"),
                      ("onionoo.torproject.org", "https://onionoo.torproject.org/summary?limit=1")):
        try:
            r = s.get(url, timeout=TIMEOUT)
            line(host, f"HTTP {r.status_code}")
            ok = ok and r.status_code == 200
        except requests.RequestException as exc:
            line(host, f"FAILED ({type(exc).__name__}): check FW01 rule L1-06-ENRICH-OUT and alias TI_APIS")
            ok = False
    ensure_cache_dir()
    mode = oct(CACHE_DIR.stat().st_mode & 0o777)[2:]
    line("cache dir", f"{CACHE_DIR} (mode {mode})")
    return 0 if ok else 1


# ----------------------------------------------------------------------------------------------- ticket block
def ticket_block(args, records, start: str, end: str) -> str:
    host = socket.gethostname().split(".")[0].upper()
    try:
        user = getpass.getuser()
    except Exception:
        user = "analyst"
    looked = [r for r in records if not r["skip"]]
    skipped = [r for r in records if r["skip"]]
    n_hash = sum(r["type"] in HASH_TYPES for r in looked)
    n_ip = sum(r["type"] == "ipv4" for r in looked)
    n_dom = sum(r["type"] == "domain" for r in looked)
    out = [f"{args.ticket_id}  ENRICHMENT  ({start[:10]}, {user} on {host})   {args.tlp}",
           f"Looked up externally (lookup only, no upload): {n_hash} hash, {n_ip} IP, {n_dom} domains."]
    if skipped:
        out.append("Not looked up: " + "; ".join(f"{defang(r['value'], r['type'])} ({r['skip'].split(':')[0]})"
                                                for r in skipped) + ".")
    out += [f"Lookup time (UTC): {start} - {end}. Results are what the sources said at that time.",
            "Cache: answers up to 24 h old may be included (run with --no-cache for fresh answers).", "",
            f"{'IOC':<38}{'Result':<52}Grade"]
    for r in looked:
        summary = "; ".join(s for _, _, s in r["results"])
        label = defang(r["value"], r["type"]) + (f" ({r['type']})" if r["type"] in HASH_TYPES else "")
        wrapped = textwrap.wrap(summary, 50) or ["-"]
        out.append(f"{label:<38}{wrapped[0]:<52}<grade>")
        out += [" " * 38 + w for w in wrapped[1:]]
    out += ["", "ATT&CK (version): <map by hand, chapter section 2.14>",
            "Conclusion: <one line>",
            "Not checked: <sources or questions left open>"]
    return "\n".join(out)


# ----------------------------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="L1-06 lookup-only IOC enrichment (hash, IPv4, domain).")
    ap.add_argument("iocs", nargs="*", help="hashes, IPv4 addresses or domains (defanged input is accepted)")
    ap.add_argument("--file", help="file with one IOC per line, or a CSV with a 'value' column (e.g. L1-04-iocs.csv)")
    ap.add_argument("--types", help="comma list to keep: md5,sha1,sha256,ipv4,domain (default: all)")
    ap.add_argument("--ticket", action="store_true", help="also print a defanged block for the ticket")
    ap.add_argument("--ticket-id", default="T-????", help="ticket ID for the block header (default T-????)")
    ap.add_argument("--tlp", default="TLP:AMBER", help="TLP label for the block header (default TLP:AMBER)")
    ap.add_argument("--no-cache", action="store_true", help="ignore cached answers (uses more quota)")
    ap.add_argument("--cache-hours", type=float, default=24.0, help="cache lifetime in hours (default 24)")
    ap.add_argument("--internal-suffix", action="append", default=[],
                    help="extra internal DNS suffix never sent out, e.g. a client's AD domain (repeatable)")
    ap.add_argument("--self-test", action="store_true", help="check keys, egress and cache dir, then exit")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    raw = list(args.iocs)
    if args.file:
        try:
            raw += read_file(args.file)
        except OSError as exc:
            sys.stderr.write(f"cannot read {args.file}: {exc}\n")
            return 2
    if not raw:
        ap.print_usage(sys.stderr)
        sys.stderr.write("no IOC given\n")
        return 2
    keep = {t.strip().lower() for t in args.types.split(",")} if args.types else None

    ctx = Ctx(args)
    seen, records = set(), []
    for item in raw:
        kind, value, skip = classify(item, args.internal_suffix)
        if keep is not None and kind not in keep:
            continue
        if value in seen:
            continue
        seen.add(value)
        records.append({"type": kind, "value": value, "skip": skip, "results": []})

    start = utc_now()
    for i, rec in enumerate(records):
        if i:
            print()
        print(f"L1-06 enrich  {utc_now()}  ioc={rec['value']}  type={rec['type']}")
        if rec["skip"]:
            ctx.skipped += 1
            print(row("skip", rec["skip"]))
            continue
        rec["results"] = lookup(ctx, rec["type"], rec["value"])
        for name, lines, _ in rec["results"]:
            print(row(name, lines[0]))
            for extra in lines[1:]:
                print(cont(extra))
    end = utc_now()
    print(f"lookups: {ctx.queries}  cache hits: {ctx.cache_hits}  skipped: {ctx.skipped}")

    if args.ticket:
        print()
        print("---- ticket block (defanged; add grades and the ATT&CK map by hand) ----")
        print(ticket_block(args, records, start, end))
    return 0


if __name__ == "__main__":
    sys.exit(main())

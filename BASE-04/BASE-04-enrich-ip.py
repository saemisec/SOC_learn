#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts
Enrich IP addresses with public threat-intel REST APIs, with caching, rate limits and safe defaults.

Providers (endpoints checked against vendor docs, Dec 2026):
  abuseipdb   GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90
              headers: Key: <key>, Accept: application/json. Free (Standard) plan: 1,000 checks/day.
              429 when over the daily limit, with Retry-After / X-RateLimit-* headers.
  virustotal  GET https://www.virustotal.com/api/v3/ip_addresses/<ip>   header: x-apikey: <key>
              Public API: 4 requests/minute, 500/day, and NOT allowed in commercial products or
              business workflows. For client work you need a premium licence or another source.
  internetdb  GET https://internetdb.shodan.io/<ip>   no key. Open ports / tags / CVEs seen by Shodan.
              404 means "nothing known about this IP".

Safety rules built in:
  * Only globally routable IPs are sent out. RFC1918, loopback, documentation, CGNAT ... are never
    sent (that would leak the client's internal addressing to a third party).
  * API keys come ONLY from environment variables: ABUSEIPDB_API_KEY, VT_API_KEY. Never put a key in
    the script, in a ticket, or on the command line (shell history, process list).
  * Looking up an IP is a query, not a submission. But VirusTotal states that queried indicators
    are added to its dataset: never send anything that identifies the client.
  * Results are cached (default .base04-enrich-cache.json, 24 h) so re-running a report does not
    burn your quota and does not query the same IP again and again.

Usage (analysis VM with Internet access, Python 3.10+, pip install requests):
  export ABUSEIPDB_API_KEY='...'        # PowerShell: $env:ABUSEIPDB_API_KEY = '...'
  python3 BASE-04-enrich-ip.py 8.8.8.8 --providers internetdb abuseipdb
  python3 BASE-04-enrich-ip.py --from-summary summary.json --providers abuseipdb --jsonl > enrich.jsonl
  python3 BASE-04-enrich-ip.py --file ips.txt --providers internetdb --cache /cases/C031/enrich-cache.json
  python3 BASE-04-enrich-ip.py 10.10.99.5            # skipped: not a public IP (nothing is sent)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time

try:
    import requests
except ImportError:
    sys.exit("[error] pip install requests")

UA = "soc-enrich/1.0"  # generic client name: never put the analyst's or client's identity here
TIMEOUT = (5, 20)      # (connect, read) seconds: a hung API must not hang the whole report
MIN_INTERVAL = {"abuseipdb": 1.0, "virustotal": 15.0, "internetdb": 1.0}  # seconds between calls
_last_call: dict[str, float] = {}


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def throttle(provider: str) -> None:
    wait = MIN_INTERVAL[provider] - (time.monotonic() - _last_call.get(provider, 0))
    if wait > 0:
        time.sleep(wait)
    _last_call[provider] = time.monotonic()


def get_json(provider: str, url: str, headers: dict, params: dict | None = None, retries: int = 2):
    """GET with throttling, timeouts and 429 handling. Returns (status_code, json_or_None)."""
    for attempt in range(retries + 1):
        throttle(provider)
        try:
            r = requests.get(url, headers={"User-Agent": UA, **headers}, params=params, timeout=TIMEOUT)
        except requests.RequestException as exc:
            print(f"[warn] {provider}: {type(exc).__name__}", file=sys.stderr)  # never print headers (keys!)
            return None, None
        if r.status_code == 429:
            retry_after = int(r.headers.get("Retry-After", "60") or 60)
            if retry_after > 120 or attempt == retries:
                print(f"[warn] {provider}: rate limited (Retry-After {retry_after}s); giving up for now", file=sys.stderr)
                return 429, None
            time.sleep(retry_after)
            continue
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None
    return None, None


def q_abuseipdb(ip: str, base: str) -> dict:
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return {"error": "ABUSEIPDB_API_KEY not set"}
    code, j = get_json("abuseipdb", f"{base}/api/v2/check",
                       {"Key": key, "Accept": "application/json"},
                       {"ipAddress": ip, "maxAgeInDays": 90})
    if code != 200 or not j:
        return {"error": f"HTTP {code}"}
    d = j.get("data", {})
    return {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "lastReportedAt", "countryCode",
                                  "isp", "domain", "usageType", "isTor", "isWhitelisted")}


def q_virustotal(ip: str, base: str) -> dict:
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"error": "VT_API_KEY not set"}
    code, j = get_json("virustotal", f"{base}/api/v3/ip_addresses/{ip}", {"x-apikey": key})
    if code != 200 or not j:
        return {"error": f"HTTP {code}"}
    a = j.get("data", {}).get("attributes", {})
    return {"last_analysis_stats": a.get("last_analysis_stats"), "reputation": a.get("reputation"),
            "as_owner": a.get("as_owner"), "asn": a.get("asn"), "country": a.get("country")}


def q_internetdb(ip: str, base: str) -> dict:
    code, j = get_json("internetdb", f"{base}/{ip}", {})
    if code == 404:
        return {"known": False}
    if code != 200 or not j:
        return {"error": f"HTTP {code}"}
    return {"known": True, "ports": j.get("ports"), "tags": j.get("tags"), "hostnames": j.get("hostnames"),
            "vulns": (j.get("vulns") or [])[:10]}


PROVIDERS = {
    # base URLs can be overridden for a proxy or a local mock: ENRICH_<NAME>_URL
    "abuseipdb": (q_abuseipdb, "https://api.abuseipdb.com"),
    "virustotal": (q_virustotal, "https://www.virustotal.com"),
    "internetdb": (q_internetdb, "https://internetdb.shodan.io"),
}


def load_cache(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def main() -> int:
    ap = argparse.ArgumentParser(description="Enrich public IPs with AbuseIPDB / VirusTotal / InternetDB (BASE-04)")
    ap.add_argument("ips", nargs="*")
    ap.add_argument("--file", help="text file, one IP per line")
    ap.add_argument("--from-summary", help="JSON from BASE-04-failed-logon-summary.py --json-out")
    ap.add_argument("--providers", nargs="+", choices=list(PROVIDERS), default=["internetdb"])
    ap.add_argument("--cache", default=".base04-enrich-cache.json")
    ap.add_argument("--ttl-hours", type=float, default=24)
    ap.add_argument("--jsonl", action="store_true")
    args = ap.parse_args()

    ips = list(args.ips)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            ips += [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    if args.from_summary:
        with open(args.from_summary, encoding="utf-8") as f:
            ips += [s["src"] for s in json.load(f).get("sources", [])]
    ips = list(dict.fromkeys(ips))  # dedupe, keep order
    if not ips:
        ap.error("no IPs given")

    cache = load_cache(args.cache)
    now = time.time()
    for ip in ips:
        result = {"ip": ip}
        if not is_public(ip):
            result["skipped"] = "not a public IP: nothing sent (internal context comes from your own logs)"
        else:
            for name in args.providers:
                ck = f"{name}:{ip}"
                hit = cache.get(ck)
                if hit and now - hit["t"] < args.ttl_hours * 3600:
                    result[name] = {**hit["v"], "cached": True}
                    continue
                fn, default_base = PROVIDERS[name]
                base = os.environ.get(f"ENRICH_{name.upper()}_URL", default_base).rstrip("/")
                v = fn(ip, base)
                result[name] = v
                if "error" not in v:
                    cache[ck] = {"t": now, "v": v}
        if args.jsonl:
            print(json.dumps(result, ensure_ascii=False))
        else:
            print(f"\n== {ip}")
            for k, v in result.items():
                if k != "ip":
                    print(f"  {k:<11} {json.dumps(v, ensure_ascii=False)}")
    try:
        with open(args.cache, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except OSError as exc:
        print(f"[warn] cache not saved: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts
Query the Wazuh server API (agents, syscollector) and the Wazuh indexer (alerts) from a script.

Two different APIs, do not mix them up:
  Wazuh server API   https://10.10.10.50:55000   manager data: agents, groups, syscollector inventory,
                     rules, logtest ... Auth: POST /security/user/authenticate with HTTP Basic,
                     returns a JWT; send it as "Authorization: Bearer <token>". The token expires after
                     auth_token_exp_timeout seconds (default 900). DELETE /security/user/authenticate
                     logs out (invalidates the user's tokens).
  Wazuh indexer API  https://10.10.10.50:9200    the alerts themselves (index wazuh-alerts-4.x-*).
                     OpenSearch REST API with HTTP Basic auth. The server API does NOT return alerts.
Verified against the Wazuh v4.14.11 OpenAPI spec (api/api/spec/spec.yaml) and index template.
Wazuh 5.0 is a release candidate at the time of writing; re-check endpoints before you upgrade.

Credentials (environment variables only; nothing is hardcoded, nothing goes on the command line):
  WAZUH_API_URL       default https://10.10.10.50:55000
  WAZUH_API_USER      a read-only API user (role "readonly"), not the "wazuh" admin user
  WAZUH_API_PASS
  WAZUH_INDEXER_URL   default https://10.10.10.50:9200
  WAZUH_INDEXER_USER  a read-only indexer user, not "admin"
  WAZUH_INDEXER_PASS
  WAZUH_CA_BUNDLE     path to the lab root CA (root-ca.pem from wazuh-certificates.tar). Preferred.
  WAZUH_INSECURE=1    LAB ONLY: skip TLS verification (self-signed certs). Never on a client network.

Usage (analysis VM or the manager, Python 3.10+, pip install requests):
  python3 BASE-04-wazuh-api.py info
  python3 BASE-04-wazuh-api.py agents --status disconnected,never_connected
  python3 BASE-04-wazuh-api.py agents --select name,ip,status,os.name,version,lastKeepAlive
  python3 BASE-04-wazuh-api.py summary
  python3 BASE-04-wazuh-api.py processes 002 --name powershell.exe
  python3 BASE-04-wazuh-api.py ports 002
  python3 BASE-04-wazuh-api.py failed-logons --hours 24
  python3 BASE-04-wazuh-api.py failed-logons --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z --agent WS01
"""
from __future__ import annotations

import argparse
import json
import os
import sys

try:
    import requests
except ImportError:
    sys.exit("[error] pip install requests")

TIMEOUT = (5, 60)


def tls_verify():
    ca = os.environ.get("WAZUH_CA_BUNDLE")
    if ca:
        return ca
    if os.environ.get("WAZUH_INSECURE") == "1":
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("[warn] TLS verification is OFF (WAZUH_INSECURE=1). Lab only.", file=sys.stderr)
        return False
    return True


def need(var: str) -> str:
    v = os.environ.get(var)
    if not v:
        sys.exit(f"[error] environment variable {var} is not set")
    return v


class WazuhAPI:
    """Minimal client: login, GET with automatic re-login on 401, paging, logout."""

    def __init__(self):
        self.base = os.environ.get("WAZUH_API_URL", "https://10.10.10.50:55000").rstrip("/")
        self.verify = tls_verify()
        self.s = requests.Session()
        self.token = None

    def login(self):
        r = self.s.post(f"{self.base}/security/user/authenticate",
                        auth=(need("WAZUH_API_USER"), need("WAZUH_API_PASS")),
                        verify=self.verify, timeout=TIMEOUT)
        if r.status_code != 200:
            # 401 = bad credentials; after too many failures the API blocks the IP (max_login_attempts / block_time)
            sys.exit(f"[error] login failed: HTTP {r.status_code} {r.text[:200]}")
        self.token = r.json()["data"]["token"]
        self.s.headers["Authorization"] = f"Bearer {self.token}"

    def get(self, path: str, params: dict | None = None) -> dict:
        if not self.token:
            self.login()
        for _ in range(2):
            r = self.s.get(f"{self.base}{path}", params=params, verify=self.verify, timeout=TIMEOUT)
            if r.status_code == 401:  # token expired (default 900 s): log in again once
                self.login()
                continue
            if r.status_code == 429:
                sys.exit("[error] HTTP 429: API rate limit (max_request_per_minute, default 300)")
            r.raise_for_status()
            return r.json()
        sys.exit("[error] still 401 after re-login: check the user's RBAC role")

    def get_all(self, path: str, params: dict | None = None, page: int = 500) -> list:
        """Page through data.affected_items with offset/limit (limit default 500, keep it <= 500)."""
        params = dict(params or {})
        items, offset = [], 0
        while True:
            params.update({"offset": offset, "limit": page})
            data = self.get(path, params)["data"]
            batch = data.get("affected_items", [])
            items += batch
            offset += len(batch)
            if not batch or offset >= data.get("total_affected_items", 0):
                return items

    def logout(self):
        if self.token:
            try:
                self.s.delete(f"{self.base}/security/user/authenticate", verify=self.verify, timeout=TIMEOUT)
            except requests.RequestException:
                pass


def pick(d: dict, dotted: str):
    for part in dotted.split("."):
        d = d.get(part, {}) if isinstance(d, dict) else {}
    return d if d != {} else "-"


def table(rows: list, cols: list):
    widths = [max(len(c), *(len(str(pick(r, c))) for r in rows)) if rows else len(c) for c in cols]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        print("  ".join(str(pick(r, c)).ljust(w) for c, w in zip(cols, widths)))
    print(f"({len(rows)} rows)")


def failed_logons(args):
    base = os.environ.get("WAZUH_INDEXER_URL", "https://10.10.10.50:9200").rstrip("/")
    must = [
        {"term": {"rule.id": "60122"}},  # 4625 "Logon Failure - Unknown user or bad password" (Wazuh 4.14.11)
        {"range": {"timestamp": {"gte": args.start or f"now-{args.hours}h", "lt": args.end or "now"}}},
    ]
    if args.agent:
        must.append({"term": {"agent.name": args.agent}})
    body = {
        "size": 0,
        "query": {"bool": {"filter": must}},
        "aggs": {
            "by_ip": {
                "terms": {"field": "data.win.eventdata.ipAddress", "size": 50, "missing": "-"},
                "aggs": {
                    "users": {"terms": {"field": "data.win.eventdata.targetUserName", "size": 50}},
                    "first": {"min": {"field": "timestamp"}},
                    "last": {"max": {"field": "timestamp"}},
                },
            }
        },
    }
    r = requests.post(f"{base}/wazuh-alerts-4.x-*/_search",
                      auth=(need("WAZUH_INDEXER_USER"), need("WAZUH_INDEXER_PASS")),
                      json=body, verify=tls_verify(), timeout=TIMEOUT)
    if r.status_code != 200:
        sys.exit(f"[error] indexer: HTTP {r.status_code} {r.text[:300]}")
    j = r.json()
    total = j["hits"]["total"]["value"]
    print(f"4625 alerts (rule 60122): {total}" + ("+" if j["hits"]["total"].get("relation") == "gte" else ""))
    print(f"{'source ip':<16}{'fails':>6}{'users':>6}  {'first':<25}{'last':<25}top users")
    for b in j["aggregations"]["by_ip"]["buckets"]:
        users = b["users"]["buckets"]
        top = ", ".join(f"{u['key']}({u['doc_count']})" for u in users[:5])
        print(f"{b['key']:<16}{b['doc_count']:>6}{len(users):>6}  {b['first']['value_as_string']:<25}"
              f"{b['last']['value_as_string']:<25}{top}")
    if args.raw:
        print(json.dumps(j["aggregations"], indent=2))


def main() -> int:
    ap = argparse.ArgumentParser(description="Wazuh server API + indexer helper (BASE-04)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="GET / and GET /manager/info")
    a = sub.add_parser("agents", help="GET /agents (paged)")
    a.add_argument("--status", help="active,pending,never_connected,disconnected")
    a.add_argument("--select", default="id,name,ip,status,os.name,version,lastKeepAlive")
    a.add_argument("--q", help='WQL filter, e.g. "os.platform=windows"')
    sub.add_parser("summary", help="GET /agents/summary/status")
    p = sub.add_parser("processes", help="GET /syscollector/{agent_id}/processes")
    p.add_argument("agent_id")
    p.add_argument("--name", help="exact process name, e.g. powershell.exe")
    po = sub.add_parser("ports", help="GET /syscollector/{agent_id}/ports")
    po.add_argument("agent_id")
    f = sub.add_parser("failed-logons", help="indexer aggregation of 4625 alerts per IP and user")
    f.add_argument("--hours", type=int, default=24)
    f.add_argument("--start", help="ISO time, e.g. 2026-12-12T00:00:00Z (overrides --hours)")
    f.add_argument("--end")
    f.add_argument("--agent", help="agent.name, e.g. WS01")
    f.add_argument("--raw", action="store_true")
    args = ap.parse_args()

    if args.cmd == "failed-logons":
        failed_logons(args)
        return 0

    api = WazuhAPI()
    try:
        if args.cmd == "info":
            print(json.dumps(api.get("/")["data"], indent=2))
            print(json.dumps(api.get("/manager/info")["data"]["affected_items"][0], indent=2))
        elif args.cmd == "agents":
            params = {"select": args.select}
            if args.status:
                params["status"] = args.status
            if args.q:
                params["q"] = args.q
            rows = api.get_all("/agents", params)
            table(rows, args.select.split(","))
        elif args.cmd == "summary":
            print(json.dumps(api.get("/agents/summary/status")["data"], indent=2))
        elif args.cmd == "processes":
            params = {"select": "pid,ppid,name,cmd,euser"}
            if args.name:
                params["name"] = args.name
            rows = api.get_all(f"/syscollector/{args.agent_id}/processes", params)
            table(rows, ["pid", "ppid", "name", "euser", "cmd"])
        elif args.cmd == "ports":
            rows = api.get_all(f"/syscollector/{args.agent_id}/ports",
                               {"select": "protocol,local.ip,local.port,remote.ip,remote.port,state,pid,process"})
            table(rows, ["protocol", "local.ip", "local.port", "remote.ip", "remote.port", "state", "pid", "process"])
    finally:
        api.logout()
    return 0


if __name__ == "__main__":
    sys.exit(main())

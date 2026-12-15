#!/usr/bin/env python3
"""
L3-07 : create the custom fields and case templates of L3-07-thehive-bootstrap.json in TheHive (section 3.4).

Run once, from SHUF01 or the Wazuh manager, with the key of an ORG ADMIN of org "CORP-SOC" (not the soar-bot key:
soar-bot is an analyst and cannot manage templates, which is the point):
  read -rs TH_ADMIN_KEY; export TH_ADMIN_KEY
  python3 L3-07-thehive-bootstrap.py --url http://hive01.corp.internal:9000 --file L3-07-thehive-bootstrap.json --dry-run
  python3 L3-07-thehive-bootstrap.py --url http://hive01.corp.internal:9000 --file L3-07-thehive-bootstrap.json

Endpoints (TheHive API v1; NOT confirmed for 6.0, chapter 10.4):
  POST /api/v1/customField     custom field definition (needs a platform/org admin permission "manageCustomField")
  POST /api/v1/caseTemplate    case template with tasks
If either returns 404/405 in your version, create the objects in the UI from the same JSON; the glue scripts only
need the names to exist. Existing objects are reported, not overwritten.
Standard library only. Not executed in the writing environment.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def call(url, key, method, path, body=None):
    req = urllib.request.Request(url.rstrip("/") + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                                          "Accept": "application/json", "User-Agent": "L3-07-bootstrap"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--file", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    key = os.environ.get("TH_ADMIN_KEY", "")
    if not key:
        print("export TH_ADMIN_KEY first (org admin key, read with read -rs)", file=sys.stderr)
        return 2
    spec = json.load(open(a.file, encoding="utf-8"))
    st, body = call(a.url, key, "GET", "/api/v1/user/current")
    print(f"whoami -> HTTP {st}: {body[:160]}")
    if st != 200:
        return 1
    rc = 0
    for cf in spec.get("customFields", []):
        if a.dry_run:
            print(f"DRY customField {cf['name']} ({cf['type']})")
            continue
        st, body = call(a.url, key, "POST", "/api/v1/customField", cf)
        print(f"customField {cf['name']}: HTTP {st} {body[:120]}")
        rc |= 0 if st in (200, 201, 400, 409) else 1     # 400/409 usually = exists
    for ct in spec.get("caseTemplates", []):
        if a.dry_run:
            print(f"DRY caseTemplate {ct['name']} with {len(ct.get('tasks', []))} tasks")
            continue
        st, body = call(a.url, key, "POST", "/api/v1/caseTemplate", ct)
        print(f"caseTemplate {ct['name']}: HTTP {st} {body[:120]}")
        rc |= 0 if st in (200, 201, 400, 409) else 1
    print("If you saw 404/405: create the same objects in the UI (chapter 3.4).")
    return rc


if __name__ == "__main__":
    sys.exit(main())

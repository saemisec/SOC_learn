#!/usr/bin/env python3
"""
L2-09 : Vulnerability management
Turn the CISA KEV catalog (JSON) into a Wazuh CDB list, so that rule 102900 (L2-09-wazuh-rules.xml) can raise
Wazuh Vulnerability Detection alerts for CVEs that are known to be exploited.

CDB list format (one line per key):   CVE-2025-0411:2025-02-06|Unknown
  key   = cveID
  value = dateAdded|knownRansomwareCampaignUse     (value is informational; the rule only checks the key)

Where to run
  Wazuh manager 10.10.10.50 as root (it writes into /var/ossec/etc/lists), or anywhere and copy the file.
  The lab has no Internet outside the FW01 build window (L1-03). Two ways:
    a) during the build window:   python3 L2-09-kev-to-cdb.py --download
    b) offline: download known_exploited_vulnerabilities.json on another machine, copy it to the manager:
                                  python3 L2-09-kev-to-cdb.py --kev-json /root/known_exploited_vulnerabilities.json

After writing the list (first time only, add the <list> line from L2-09-wazuh-vd-ossec.xml to ossec.conf):
  chown wazuh:wazuh /var/ossec/etc/lists/l209/l209-kev-cves
  /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
  (Wazuh 4.x compiles CDB lists when the manager starts. A restart = a short gap in analysis; L2-01 insight 6.7.)

Options
  --since YYYY-MM-DD   also print the KEV entries added on or after that date (weekly review of new KEVs)
  --check CVE ...      print whether the given CVEs are in KEV (quick triage lookup)

Verified against the live feed on 2026-12-13 (GitHub mirror): top-level fields title, catalogVersion,
dateReleased, count, vulnerabilities; per entry cveID, vendorProject, product, vulnerabilityName, dateAdded,
shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes.
"forensicTriage" was new to me; its values were not inspected (chapter section 10.4).
Not executed in the writing environment.
"""

import argparse
import json
import os
import sys
import urllib.request

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
DEFAULT_OUT = "/var/ossec/etc/lists/l209/l209-kev-cves"


def download():
    last = None
    for url in KEV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "L2-09-kev-to-cdb/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                print(f"[i] downloaded from {url}", file=sys.stderr)
                return json.loads(resp.read().decode("utf-8"))
        except Exception as err:  # noqa: BLE001
            last = err
            print(f"[!] {url}: {err}", file=sys.stderr)
    raise SystemExit(f"KEV download failed: {last}")


def main():
    ap = argparse.ArgumentParser(description="CISA KEV JSON -> Wazuh CDB list")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--download", action="store_true")
    src.add_argument("--kev-json")
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--since")
    ap.add_argument("--check", nargs="*")
    args = ap.parse_args()

    if args.download:
        data = download()
    else:
        with open(args.kev_json, encoding="utf-8") as fh:
            data = json.load(fh)

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        raise SystemExit("no 'vulnerabilities' array: not a KEV JSON file?")
    print(f"[i] {data.get('title')} | catalogVersion {data.get('catalogVersion')} | "
          f"dateReleased {data.get('dateReleased')} | count {data.get('count')} (entries read: {len(vulns)})")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for v in sorted(vulns, key=lambda x: x["cveID"]):
            ransom = (v.get("knownRansomwareCampaignUse") or "Unknown").replace(":", " ")
            fh.write(f"{v['cveID']}:{v.get('dateAdded', '-')}|{ransom}\n")
    os.replace(tmp, args.out)  # atomic: the manager never reads a half-written list
    print(f"[i] wrote {len(vulns)} keys to {args.out}")

    if args.since:
        new = [v for v in vulns if v.get("dateAdded", "") >= args.since]
        print(f"\nKEV entries added since {args.since}: {len(new)}")
        for v in sorted(new, key=lambda x: x["dateAdded"]):
            print(f"  {v['dateAdded']}  {v['cveID']:<16} {v.get('vendorProject')} {v.get('product')}  "
                  f"ransomware={v.get('knownRansomwareCampaignUse')}  due={v.get('dueDate')}")

    if args.check:
        index = {v["cveID"]: v for v in vulns}
        print()
        for cve in args.check:
            v = index.get(cve.upper())
            if v:
                print(f"  {cve.upper():<16} IN KEV  added {v.get('dateAdded')}  "
                      f"ransomware={v.get('knownRansomwareCampaignUse')}  {v.get('vulnerabilityName')}")
            else:
                print(f"  {cve.upper():<16} not in KEV (as of catalogVersion {data.get('catalogVersion')})")


if __name__ == "__main__":
    main()

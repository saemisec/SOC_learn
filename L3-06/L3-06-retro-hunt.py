#!/usr/bin/env python3
"""
L3-06 : Cyber threat intelligence - retro-hunt: search MISP indicators in past Wazuh data and SAY HOW FAR BACK
the search could see (chapter sections 3.9 and 4.3 step 5).

Input (one of)
  --misp-event ID     attributes of one MISP event (to_ids only; add --include-context for all)
  --misp-tag TAG      attributes of all events with this tag
  --ioc-file CSV      columns type,value (MISP type names), when MISP is not reachable

Searched indices (defaults): wazuh-archives-4.x-* (raw events; 21 d in the lab, L3-01) and wazuh-alerts-4.x-*
(alerts; 90 d, L1-02). The first lines of the output are the COVERAGE of each index: oldest and newest event.
"No hits" only means "not in that window".

Fields per type
  ip-dst / ip-src / ip-*|port     data.win.eventdata.destinationIp, data.win.eventdata.sourceIp, data.dstip, data.srcip
  domain / hostname               data.win.eventdata.queryName (exact, or as parent of a sub-domain)
  sha256 / filename|sha256        data.win.eventdata.hashes  (*SHA256=<HASH>*)
  user-agent, filename, windows-scheduled-task, text, other strings
                                  data.win.eventdata.{commandLine,parentCommandLine,image,targetFilename,taskName,
                                  scriptBlockText} (wildcard *value*) and full_log (match_phrase)

Access: run on SRV-LNX01 (10.10.10.30), the only host allowed to 9200 (L1-03, L3-01), with the read-only user:
  export WAZUH_INDEXER=https://10.10.10.50:9200 WAZUH_USER=hunt_ro
  read -rs WAZUH_PASS && export WAZUH_PASS
  read -rs MISP_KEY && export MISP_KEY          # MISP user 'hunt' (Read Only, Allowed IPs 10.10.10.30)
  python3 L3-06-retro-hunt.py --misp https://misp01.corp.internal --misp-ca /etc/l306/misp01.crt \
      --misp-event 2541 --include-context --days 90 --insecure --out /cases/INT-2027-014/retro-2541.tsv
--insecure is for the self-signed INDEXER certificate in the lab only (as L3-01); use --ca on a client network.

Leading wildcards on large text fields are slow; keep the window small on a production indexer.
SENSITIVE: output contains host and user names. Keep it with the case.
Python 3.8+, standard library only. Not executed by the author.
"""
import argparse
import base64
import csv
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

IP_FIELDS = ["data.win.eventdata.destinationIp", "data.win.eventdata.sourceIp", "data.dstip", "data.srcip"]
STR_FIELDS = ["data.win.eventdata.commandLine", "data.win.eventdata.parentCommandLine", "data.win.eventdata.image",
              "data.win.eventdata.targetFilename", "data.win.eventdata.taskName", "data.win.eventdata.scriptBlockText"]


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def ms_to_iso(v):
    if v is None:
        return "-"
    try:
        return iso(datetime.fromtimestamp(float(v) / 1000, tz=timezone.utc))
    except (TypeError, ValueError):
        return str(v)


def http_json(url, body, headers, ctx, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} from {url}: {e.read().decode(errors='replace')[:400]}")
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"cannot reach {url}: {e}")


# ------------------------------------------------------------------ IOC input
def iocs_from_misp(args):
    key = os.environ.get("MISP_KEY")
    if args.misp_key_file:
        with open(args.misp_key_file, encoding="utf-8") as fh:
            key = fh.read().strip()
    if not key:
        key = getpass.getpass("MISP key: ")
    if args.misp_insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context(cafile=args.misp_ca) if args.misp_ca else ssl.create_default_context()
    body = {"returnFormat": "json", "includeEventTags": 1, "deleted": 0}
    if args.misp_event:
        body["eventid"] = str(args.misp_event)
    if args.misp_tag:
        body["tags"] = [args.misp_tag]
    if not args.include_context:
        body["to_ids"] = 1
    data = http_json(args.misp.rstrip("/") + "/attributes/restSearch", body,
                     {"Authorization": key, "Accept": "application/json", "User-Agent": "L3-06-retro-hunt"}, ctx)
    out = []
    for a in (data.get("response") or {}).get("Attribute") or []:
        out.append({"type": a.get("type", ""), "value": str(a.get("value", "")),
                    "ctx": not bool(a.get("to_ids")), "event": str(a.get("event_id", ""))})
    return out


def iocs_from_file(path):
    out = []
    with open(path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("type") and row.get("value"):
                out.append({"type": row["type"].strip(), "value": row["value"].strip(), "ctx": False, "event": "file"})
    return out


# ------------------------------------------------------------------ query building
def wc_escape(s):
    return s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def ioc_query(ioc):
    t, v = ioc["type"], ioc["value"]
    if "|" in t and t not in ("filename|sha256",):
        t, v = t.split("|", 1)[0], v.split("|", 1)[0]          # ip-dst|port, domain|ip -> first part
    if t in ("ip-dst", "ip-src"):
        return {"bool": {"should": [{"term": {f: v}} for f in IP_FIELDS], "minimum_should_match": 1}}
    if t in ("domain", "hostname"):
        v = v.lower().rstrip(".")
        return {"bool": {"should": [
            {"term": {"data.win.eventdata.queryName": v}},
            {"wildcard": {"data.win.eventdata.queryName": {"value": "*." + wc_escape(v), "case_insensitive": True}}}],
            "minimum_should_match": 1}}
    if t in ("sha256", "filename|sha256"):
        h = v.split("|")[-1].upper()
        return {"wildcard": {"data.win.eventdata.hashes": {"value": f"*SHA256={h}*", "case_insensitive": True}}}
    # strings: user-agent, filename, windows-scheduled-task, text ...
    should = [{"wildcard": {f: {"value": "*" + wc_escape(v) + "*", "case_insensitive": True}}} for f in STR_FIELDS]
    should.append({"match_phrase": {"full_log": v}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="L3-06 retro-hunt with coverage")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--misp-event", type=int)
    src.add_argument("--misp-tag")
    src.add_argument("--ioc-file")
    ap.add_argument("--misp", default="https://misp01.corp.internal")
    ap.add_argument("--misp-ca")
    ap.add_argument("--misp-insecure", action="store_true", help="LAB ONLY")
    ap.add_argument("--misp-key-file")
    ap.add_argument("--include-context", action="store_true", help="also attributes without to_ids")
    ap.add_argument("--index-archives", default="wazuh-archives-4.x-*")
    ap.add_argument("--index-alerts", default="wazuh-alerts-4.x-*")
    ap.add_argument("--days", type=int, default=90, help="requested window (retention decides the real one)")
    ap.add_argument("--from", dest="from_", help="UTC start, e.g. 2027-06-01T00:00:00Z (instead of --days)")
    ap.add_argument("--to", help="UTC end (default now)")
    ap.add_argument("--insecure", action="store_true", help="LAB ONLY: do not verify the indexer certificate")
    ap.add_argument("--ca", help="CA file for the indexer")
    ap.add_argument("--pass-file", help="file with the indexer password (chmod 600)")
    ap.add_argument("--out", help="TSV output file")
    args = ap.parse_args()

    if args.ioc_file:
        iocs, origin = iocs_from_file(args.ioc_file), f"file {args.ioc_file}"
    else:
        iocs = iocs_from_misp(args)
        origin = (f"MISP event {args.misp_event}" if args.misp_event else f"MISP tag {args.misp_tag}") + \
                 (" (to_ids + context)" if args.include_context else " (to_ids only)")
    if not iocs:
        sys.exit("no indicators to search")

    base = os.environ.get("WAZUH_INDEXER", "https://10.10.10.50:9200").rstrip("/")
    user = os.environ.get("WAZUH_USER", "hunt_ro")
    if args.pass_file:
        with open(args.pass_file, encoding="utf-8") as fh:
            pw = fh.read().strip()
    else:
        pw = os.environ.get("WAZUH_PASS") or getpass.getpass(f"indexer password for {user}: ")
    auth = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
    if args.insecure:
        ictx = ssl._create_unverified_context()
    else:
        ictx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()

    now = datetime.now(timezone.utc).replace(microsecond=0)
    to = datetime.strptime(args.to.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) if args.to else now
    frm = (datetime.strptime(args.from_.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
           if args.from_ else to - timedelta(days=args.days))
    rng = {"range": {"timestamp": {"gte": iso(frm), "lte": iso(to)}}}
    req_days = (to - frm).total_seconds() / 86400

    print(f"L3-06 retro-hunt  {iso(now)}  iocs={len(iocs)} from {origin}  requested window {req_days:.0f} d")
    for label, idx in (("archives", args.index_archives), ("alerts", args.index_alerts)):
        res = http_json(f"{base}/{idx}/_search", {"size": 0, "query": rng, "aggs": {
            "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}}, auth, ictx)
        a = res.get("aggregations") or {}
        f, l = (a.get("first") or {}).get("value"), (a.get("last") or {}).get("value")
        span = f"({(float(l) - float(f)) / 86400000:.1f} d of {'raw events' if label == 'archives' else 'alerts'})" if f and l else "(no data)"
        print(f"coverage  {idx:22s}  {ms_to_iso(f)} .. {ms_to_iso(l)}  {span}")
    print()

    rows = []
    for ioc in iocs:
        q = {"bool": {"filter": [rng, ioc_query(ioc)]}}
        counts, first, last, hosts = {}, None, None, set()
        for label, idx in (("archives", args.index_archives), ("alerts", args.index_alerts)):
            res = http_json(f"{base}/{idx}/_search", {"size": 0, "track_total_hits": True, "query": q, "aggs": {
                "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}},
                "hosts": {"terms": {"field": "agent.name", "size": 20}}}}, auth, ictx)
            total = ((res.get("hits") or {}).get("total") or {})
            counts[label] = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
            ag = res.get("aggregations") or {}
            fv, lv = (ag.get("first") or {}).get("value"), (ag.get("last") or {}).get("value")
            if fv is not None:
                first = fv if first is None else min(first, fv)
            if lv is not None:
                last = lv if last is None else max(last, lv)
            hosts.update(b["key"] for b in ((ag.get("hosts") or {}).get("buckets") or []))
        hs = ",".join(sorted(hosts)) or "-"
        if ioc["ctx"] and hosts:
            hs += " (ctx)"
        rows.append([ioc["type"], ioc["value"], counts.get("archives", 0), counts.get("alerts", 0),
                     ms_to_iso(first), ms_to_iso(last), hs])

    tw = max(4, *(len(r[0]) for r in rows))
    vw = min(40, max(5, *(len(r[1]) for r in rows)))
    print(f"{'type':{tw}s}  {'value':{vw}s}  {'archives':>8s}  {'alerts':>6s}  {'first_seen':20s}  {'last_seen':20s}  hosts")
    for r in rows:
        print(f"{r[0]:{tw}s}  {r[1][:vw]:{vw}s}  {r[2]:8d}  {r[3]:6d}  {r[4]:20s}  {r[5]:20s}  {r[6]}")
    print("\nnote: 'no hits' only covers the window above. Older activity can only come from case records, backups or EDR.")

    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["type", "value", "archives", "alerts", "first_seen", "last_seen", "hosts"])
            w.writerows(rows)
        print(f"wrote {args.out} ({len(rows)} rows)")


if __name__ == "__main__":
    main()

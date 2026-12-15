#!/usr/bin/env python3
"""
L3-01 : Threat hunting method - stacking and long-tail analysis for hunts H-2027-001, H-2027-002 and H-2027-004.

Modes
  tasks      stack the CSV output of L3-01-Get-TaskInventory.ps1 by peer group (prevalence = hosts in the group)
  pairs      stack Sysmon 1 parent -> child pairs from the Wazuh indexer (composite aggregation, paged, exact)
  relocated  OriginalFileNames that run from System32/SysWOW64 somewhere, seen running from another folder
  field      stack any keyword field by host prevalence (quick look)

Why composite and not terms: terms with ascending order is inaccurate for rare values (each shard returns only
its own top terms). composite returns every combination page by page; sorting happens here.
Why host sets and not cardinality: prevalence must be computed AFTER normalization (two raw paths can become one).

Indexer access (pairs, relocated, field): from SRV-LNX01 (10.10.10.30), the only host allowed to 9200 by ufw
on the Wazuh manager (L1-03 section 3.8). Use a READ-ONLY user (chapter section 10.2), never admin.
  export WAZUH_INDEXER=https://10.10.10.50:9200 WAZUH_USER=hunt_ro
  read -rs WAZUH_PASS && export WAZUH_PASS          # or --pass-file /root/.hunt_ro (chmod 600) for cron
Lab TLS is self-signed: --insecure. On a client network pass --ca <file> instead.

Examples (chapter sections 3.3, 3.4, 4.3)
  python3 L3-01-hunt-stack.py tasks --csv /cases/hunt/H-2027-001/tasks-*.csv \
      --peer-group workstations=WS01,WS02 --peer-group servers=DC01 --since 2026-12-05 --max-prevalence 1
  python3 L3-01-hunt-stack.py pairs --index 'wazuh-archives-4.x-*' --from 2027-03-08T08:00:00Z \
      --to 2027-03-15T08:00:00Z --peer-group workstations=WS01,WS02 --with-parent-cmd --max-prevalence 1 --insecure
  python3 L3-01-hunt-stack.py pairs ... --children-of 'c:\\windows\\system32\\cmd.exe'
  python3 L3-01-hunt-stack.py pairs --index 'wazuh-archives-4.x-*' --relative-days 7 --baseline-days 7 \
      --new-only --with-parent-cmd --insecure --jsonl-out /var/log/l301/new-pairs.jsonl
  python3 L3-01-hunt-stack.py relocated --index 'wazuh-archives-4.x-*' --from 2027-03-15T08:00:00Z \
      --to 2027-03-22T08:00:00Z --insecure
  python3 L3-01-hunt-stack.py field --index 'wazuh-archives-4.x-*' --field data.win.eventdata.originalFileName \
      --term data.win.system.eventID=1 --relative-days 7 --insecure
  python3 L3-01-hunt-stack.py --show-rules

Output is plain text (or TSV with --out). SENSITIVE: command lines, user names and paths. Keep output with the hunt.
Python 3.8+, standard library only. Not executed by the author.
"""
import argparse
import base64
import csv
import getpass
import glob
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------- normalization
# Order matters. Each rule: (name, compiled regex, replacement). Printed by --show-rules; copy that output
# into the hunt record so the stack can be reproduced.
NORM_RULES = [
    ("lowercase", None, None),
    ("user profile", re.compile(r"c:\\users\\(?!public\\|default\\)[^\\]+\\"), r"%userprofile%\\"),
    ("sid", re.compile(r"s-1-5-21-\d+-\d+-\d+-\d+"), "<sid>"),
    ("guid", re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?"), "{<guid>}"),
    ("winsxs component", re.compile(r"\\winsxs\\(amd64|x86|wow64|msil)_([a-z0-9.\-]+?)_[0-9a-f]{16}_[0-9.]+_[a-z\-]+_[0-9a-f]+"),
     r"\\winsxs\\<arch>_\2_<ver>"),
    ("version", re.compile(r"(?<![a-z0-9])\d+(?:\.\d+){2,}(?:-\d+)?(?![a-z0-9])"), "<ver>"),
    ("temp random .tmp", re.compile(r"(\\temp\\)[a-z0-9]{8}\.tmp"), r"\1<rand>.tmp"),
    ("admin$ epoch", re.compile(r"(\\admin\$\\__)\d+(?:\.\d+)?"), r"\1<epoch>"),
]


def norm(s):
    if not s:
        return ""
    s = str(s).strip().lower()
    for name, rx, rep in NORM_RULES[1:]:
        s = rx.sub(rep, s)
    return s


def show_rules():
    print("normalization rules (applied in this order):")
    for name, rx, rep in NORM_RULES:
        print(f"  {name:18s} {rx.pattern if rx else '(str.lower)':70s} -> {rep if rep else ''}")


# ---------------------------------------------------------------- helpers
def parse_groups(items):
    groups = {}
    for it in items or []:
        if "=" not in it:
            sys.exit(f"--peer-group must be name=HOST1,HOST2 : {it}")
        name, hosts = it.split("=", 1)
        groups[name] = [h.strip().upper() for h in hosts.split(",") if h.strip()]
    return groups


def utc(s):
    return datetime.strptime(s.replace("Z", ""), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def window(args):
    if args.relative_days:
        to = datetime.now(timezone.utc).replace(second=0, microsecond=0)
        return to - timedelta(days=args.relative_days), to
    if not (args.from_ and args.to):
        sys.exit("give --from and --to, or --relative-days")
    return utc(args.from_), utc(args.to)


def short_ts(v):
    # indexer returns min/max as epoch millis (value) and value_as_string
    if v is None:
        return "-"
    try:
        return datetime.fromtimestamp(float(v) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return str(v)


# ---------------------------------------------------------------- indexer client
class Indexer:
    def __init__(self, args):
        self.base = os.environ.get("WAZUH_INDEXER", "https://10.10.10.50:9200").rstrip("/")
        user = os.environ.get("WAZUH_USER", "hunt_ro")
        if args.pass_file:
            with open(args.pass_file, encoding="utf-8") as fh:
                pw = fh.read().strip()
        else:
            pw = os.environ.get("WAZUH_PASS") or getpass.getpass(f"password for {user}: ")
        self.auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        if args.insecure:
            self.ctx = ssl._create_unverified_context()
        else:
            self.ctx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()

    def search(self, index, body):
        url = f"{self.base}/{index}/_search"
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": self.auth})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            sys.exit(f"indexer error {e.code}: {e.read().decode(errors='replace')[:600]}")
        except urllib.error.URLError as e:
            sys.exit(f"cannot reach {self.base}: {e.reason}")

    def composite(self, index, query, sources, subaggs=None, page=1000):
        """Yield every composite bucket, page by page."""
        after = None
        while True:
            comp = {"size": page, "sources": sources}
            if after:
                comp["after"] = after
            agg = {"composite": comp}
            if subaggs:
                agg["aggs"] = subaggs
            res = self.search(index, {"size": 0, "query": query, "aggs": {"c": agg}})
            c = res.get("aggregations", {}).get("c", {})
            for b in c.get("buckets", []):
                yield b
            after = c.get("after_key")
            if not after or not c.get("buckets"):
                break


def base_filter(provider, event_id, frm, to, hosts):
    f = [{"range": {"timestamp": {"gte": iso(frm), "lt": iso(to)}}}]
    if provider:
        f.append({"term": {"data.win.system.providerName": provider}})
    if event_id:
        f.append({"term": {"data.win.system.eventID": str(event_id)}})
    if hosts:
        f.append({"terms": {"agent.name": hosts}})
    return {"bool": {"filter": f}}


# ---------------------------------------------------------------- mode: tasks
VENDOR = re.compile(r"(microsoft|edge|onedrive|windows|google|adobe|update)", re.I)
HUMAN_AUTHOR = re.compile(r"^[a-z0-9._-]+\\[a-z0-9._$-]+$", re.I)
SCRIPT = re.compile(r"\.(cmd|bat|vbs|vbe|js|jse|wsf|wsh|hta|ps1)\b", re.I)
WRITABLE = re.compile(r"\\(programdata|users\\public|perflogs|windows\\temp|appdata)\\", re.I)


def iso_interval_seconds(s):
    m = re.match(r"^P(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$", s or "")
    if not m or not any(m.groups()):
        return None
    d, h, mi, se = (int(x) if x else 0 for x in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + se


def truthy(v):
    return str(v).strip().lower() == "true"


def mode_tasks(args):
    groups = parse_groups(args.peer_group)
    since = datetime.strptime(args.since, "%Y-%m-%d") if args.since else None
    rows = []
    for pattern in args.csv:
        for path in sorted(glob.glob(pattern)):
            with open(path, encoding="utf-8-sig", newline="") as fh:
                rows.extend(csv.DictReader(fh))
    if not rows:
        sys.exit("no rows read from --csv")
    if not groups:
        groups = {"all": sorted({r["Host"].upper() for r in rows})}

    out_rows = []
    for gname, ghosts in groups.items():
        grows = [r for r in rows if r["Host"].upper() in ghosts]
        present_hosts = sorted({r["Host"].upper() for r in grows})
        key_hosts = defaultdict(set)
        nostate_hosts = defaultdict(set)
        for r in grows:
            action = norm(r.get("Execute", "")) + (" " + norm(r.get("Arguments", "")) if r.get("Arguments") else "")
            if not r.get("Execute") and r.get("ComHandler"):
                action = "(com handler)"
            r["_action"] = action.strip()
            base = (norm(r["FullPath"]), r["_action"], (r.get("RunAs") or "").upper())
            r["_key"] = base if args.ignore_state else base + (r.get("State", ""),)
            r["_base"] = base
            key_hosts[r["_key"]].add(r["Host"].upper())
            nostate_hosts[base].add(r["Host"].upper())

        tail = [r for r in grows if len(key_hosts[r["_key"]]) <= args.max_prevalence]
        uniq = len(set(r["_action"] for r in grows))
        print(f"group {gname}: hosts={len(present_hosts)} tasks={len(grows)} unique_actions={uniq} "
              f"tail(prev<={args.max_prevalence})={len(tail)}")
        if len(present_hosts) < 2:
            print(f"group {gname}: single-host group, prevalence is meaningless; use 'new' and flags only")
        if not tail:
            continue
        print(f"{'prev':4s} {'host':5s} {'task':55s} {'action_norm':66s} {'runas':10s} {'author':15s} "
              f"{'created_utc':20s} {'repeat':7s} flags")
        for r in sorted(tail, key=lambda x: (len(key_hosts[x['_key']]), x["Host"], x["FullPath"])):
            flags = []
            created = r.get("FileCreatedUtc", "")
            try:
                if since and created and datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S") >= since:
                    flags.append("new")
            except ValueError:
                pass
            ex = r.get("Execute", "")
            if SCRIPT.search(ex):
                flags.append("script")
            if WRITABLE.search(ex) or WRITABLE.search(r.get("Arguments", "")):
                flags.append("programdata" if "programdata" in ex.lower() else "writable-path")
            author = (r.get("Author") or "").strip()
            if HUMAN_AUTHOR.match(author):
                if VENDOR.search(r["TaskName"]) and not re.match(r"(?i)onedrive (reporting|standalone update|startup) task-s-1-5-21-", r["TaskName"]):
                    flags.append("vendor-name")
                flags.append("human-author")
            secs = iso_interval_seconds(r.get("Repeat", ""))
            if secs is not None and secs < 1800:
                flags.append("frequent")
            if r["_action"] == "(com handler)":
                flags.append("com")
            if not args.ignore_state and len(nostate_hosts[r["_base"]]) > len(key_hosts[r["_key"]]):
                flags.append("state-diff")
            signer = r.get("ExecSigner", "")
            if signer.startswith("UNSIGNED"):
                flags.append("unsigned")
            if signer == "(file missing)":
                flags.append("missing")
            if not (truthy(r.get("InApi")) and truthy(r.get("InFile")) and truthy(r.get("InReg"))):
                flags.append("source-mismatch")
            if truthy(r.get("InReg")) and not truthy(r.get("SdPresent")):
                flags.append("SD-MISSING")
            print(f"{len(key_hosts[r['_key']]):<4d} {r['Host']:5s} {r['FullPath'][:55]:55s} {r['_action'][:66]:66s} "
                  f"{(r.get('RunAs') or '-')[:10]:10s} {(author or '-')[:15]:15s} {(created or '-')[:20]:20s} "
                  f"{(r.get('Repeat') or '-')[:7]:7s} {','.join(flags)}")
            out_rows.append((gname, r, flags))
    mism = [r for r in rows if not (truthy(r.get("InApi")) and truthy(r.get("InFile")) and truthy(r.get("InReg")))]
    nosd = [r for r in rows if truthy(r.get("InReg")) and not truthy(r.get("SdPresent"))]
    print(f"source mismatches (InApi/InFile/InReg not all True): {len(mism)}")
    print(f"SD missing (Tarrask pattern): {len(nosd)}")
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["group", "host", "task", "action_norm", "runas", "author", "created_utc", "repeat", "flags"])
            for g, r, flags in out_rows:
                w.writerow([g, r["Host"], r["FullPath"], r["_action"], r.get("RunAs", ""), r.get("Author", ""),
                            r.get("FileCreatedUtc", ""), r.get("Repeat", ""), ",".join(flags)])


# ---------------------------------------------------------------- mode: pairs
SVC = re.compile(r"\s-s\s+(\S+)", re.I)


def parent_key(parent_image, parent_cmd, with_cmd):
    p = norm(parent_image)
    if with_cmd and p.endswith("\\svchost.exe"):
        m = SVC.search(parent_cmd or "")
        p += f"[{m.group(1).lower()}]" if m else "[?]"
    return p


def collect_pairs(ix, args, frm, to, hosts):
    q = base_filter("Microsoft-Windows-Sysmon", 1, frm, to, hosts)
    sources = [{"parent": {"terms": {"field": "data.win.eventdata.parentImage", "missing_bucket": True}}},
               {"image": {"terms": {"field": "data.win.eventdata.image", "missing_bucket": True}}},
               {"host": {"terms": {"field": "agent.name"}}}]
    if args.with_parent_cmd:
        sources.insert(1, {"pcmd": {"terms": {"field": "data.win.eventdata.parentCommandLine", "missing_bucket": True}}})
    sub = {"first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}
    pairs = {}
    total = 0
    for b in ix.composite(args.index, q, sources, sub):
        k = b["key"]
        pk = parent_key(k.get("parent"), k.get("pcmd"), args.with_parent_cmd)
        ik = norm(k.get("image"))
        e = pairs.setdefault((pk, ik), {"hosts": defaultdict(int), "events": 0, "first": None, "last": None})
        e["hosts"][str(k["host"]).upper()] += b["doc_count"]
        e["events"] += b["doc_count"]
        total += b["doc_count"]
        f, l = b["first"]["value"], b["last"]["value"]
        if f is not None and (e["first"] is None or f < e["first"]):
            e["first"] = f
        if l is not None and (e["last"] is None or l > e["last"]):
            e["last"] = l
    return pairs, total


def mode_pairs(args):
    ix = Indexer(args)
    groups = parse_groups(args.peer_group)
    frm, to = window(args)
    hosts = sorted({h for hs in groups.values() for h in hs}) or None
    pairs, total = collect_pairs(ix, args, frm, to, hosts)
    print(f"window {iso(frm)} .. {iso(to)}  events={total}  pairs={len(pairs)}")

    baseline_keys = None
    if args.baseline_days:
        bfrm = frm - timedelta(days=args.baseline_days)
        bpairs, btotal = collect_pairs(ix, args, bfrm, frm, hosts)
        baseline_keys = set(bpairs)
        print(f"baseline {iso(bfrm)} .. {iso(frm)}  events={btotal}  pairs={len(bpairs)}")

    if not groups:
        groups = {"all": sorted({h for e in pairs.values() for h in e["hosts"]})}

    if args.children_of:
        want = norm(args.children_of)
        for gname, ghosts in groups.items():
            kids = []
            for (pk, ik), e in pairs.items():
                if pk.split("[")[0] != want and pk != want:
                    continue
                n = sum(c for h, c in e["hosts"].items() if h in ghosts)
                if n:
                    kids.append((n, ik, sorted(h for h in e["hosts"] if h in ghosts)))
            tot = sum(k[0] for k in kids)
            print(f"parent {want}  (group {gname}, {tot:,} children)")
            print(f"{'share':6s} {'events':6s} {'host(s)':10s} image")
            for n, ik, hs in sorted(kids, reverse=True)[: args.top]:
                print(f"{100.0 * n / tot:5.1f}% {n:<6d} {','.join(hs):10s} {ik}")
        return

    jl = open(args.jsonl_out, "a", encoding="utf-8") if args.jsonl_out else None
    tsv = open(args.out, "w", encoding="utf-8", newline="") if args.out else None
    if tsv:
        tsv.write("group\tprev\tevents\thosts\tparent\timage\tfirst_seen\tlast_seen\n")
    for gname, ghosts in groups.items():
        rows = []
        for (pk, ik), e in pairs.items():
            hs = sorted(h for h in e["hosts"] if h in ghosts)
            if not hs:
                continue
            if baseline_keys is not None and args.new_only and (pk, ik) in baseline_keys:
                continue
            ev = sum(e["hosts"][h] for h in hs)
            rows.append((len(hs), ev, hs, pk, ik, e["first"], e["last"]))
        tail = [r for r in rows if r[0] <= args.max_prevalence]
        label = "new" if args.new_only else f"tail(prev<={args.max_prevalence})"
        print(f"group {gname}: hosts={len(ghosts)}  unique_pairs={len(rows)}  {label}={len(tail)}")
        print(f"{'prev':4s} {'events':6s} {'host':5s} {'parent':42s} {'image':44s} {'first_seen':21s} last_seen")
        tail.sort(key=lambda r: (r[0], -r[1]))
        for i, (prev, ev, hs, pk, ik, f, l) in enumerate(tail):
            if i < args.top:
                print(f"{prev:<4d} {ev:<6d} {','.join(hs):5s} {pk[:42]:42s} {ik[:44]:44s} {short_ts(f):21s} {short_ts(l)}")
            if tsv:
                tsv.write(f"{gname}\t{prev}\t{ev}\t{','.join(hs)}\t{pk}\t{ik}\t{short_ts(f)}\t{short_ts(l)}\n")
            if jl:
                jl.write(json.dumps({"l301": {"type": "new_pair" if args.new_only else "rare_pair", "group": gname,
                                              "parent": pk, "image": ik, "hosts": ",".join(hs), "events": ev,
                                              "first_seen": short_ts(f), "last_seen": short_ts(l),
                                              "window_from": iso(frm), "window_to": iso(to)}}) + "\n")
        if len(tail) > args.top:
            print(f"...   ({len(tail) - args.top} more rows" + (f"; full list in {args.out})" if args.out else ")"))
    for fh in (jl, tsv):
        if fh:
            fh.close()


# ---------------------------------------------------------------- mode: relocated
SYSDIR = re.compile(r"^c:\\windows\\(system32|syswow64)\\[^\\]+$")


def mode_relocated(args):
    ix = Indexer(args)
    frm, to = window(args)
    q = base_filter("Microsoft-Windows-Sysmon", 1, frm, to, None)
    sources = [{"ofn": {"terms": {"field": "data.win.eventdata.originalFileName"}}},
               {"image": {"terms": {"field": "data.win.eventdata.image"}}},
               {"host": {"terms": {"field": "agent.name"}}}]
    seen = defaultdict(lambda: defaultdict(int))   # (ofn, dir) -> host -> count
    system_ofn = set()
    all_hosts = set()
    for b in ix.composite(args.index, q, sources):
        ofn = str(b["key"]["ofn"] or "").lower()
        img = (b["key"]["image"] or "").lower()
        host = str(b["key"]["host"]).upper()
        all_hosts.add(host)
        if not ofn or ofn == "?":
            continue
        if SYSDIR.match(img):
            system_ofn.add(ofn)
        d = norm(img.rsplit("\\", 1)[0])
        seen[(ofn, d)][host] += b["doc_count"]
    print(f"system OriginalFileNames learned from data: {len(system_ofn):,}")
    print(f"{'prev':4s} {'hosts':10s} {'originalFileName':18s} {'image_dir_norm':64s} events")
    rows = []
    for (ofn, d), hc in seen.items():
        if ofn not in system_ofn or re.match(r"^c:\\windows\\(system32|syswow64)$", d):
            continue
        rows.append((len(hc), sorted(hc), ofn, d, sum(hc.values())))
    for prev, hs, ofn, d, ev in sorted(rows, key=lambda r: (-r[0], r[2])):
        hlabel = "*" if set(hs) == all_hosts else ",".join(hs)
        print(f"{prev:<4d} {hlabel[:10]:10s} {ofn[:18]:18s} {d[:64]:64s} {ev}")


# ---------------------------------------------------------------- mode: field
def mode_field(args):
    ix = Indexer(args)
    frm, to = window(args)
    q = base_filter(None, None, frm, to, None)
    for t in args.term or []:
        k, v = t.split("=", 1)
        q["bool"]["filter"].append({"term": {k: v}})
    sources = [{"v": {"terms": {"field": args.field, "missing_bucket": True}}}, {"host": {"terms": {"field": "agent.name"}}}]
    acc = defaultdict(lambda: defaultdict(int))
    for b in ix.composite(args.index, q, sources):
        acc[norm(b["key"]["v"])][str(b["key"]["host"]).upper()] += b["doc_count"]
    print(f"{'prev':4s} {'events':8s} {'hosts':16s} value")
    for v, hc in sorted(acc.items(), key=lambda x: (len(x[1]), sum(x[1].values())))[: args.top]:
        print(f"{len(hc):<4d} {sum(hc.values()):<8d} {','.join(sorted(hc))[:16]:16s} {v}")


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="L3-01 stacking and long-tail analysis", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--show-rules", action="store_true", help="print the normalization rules and exit")
    sub = ap.add_subparsers(dest="mode")

    def common_ix(p):
        p.add_argument("--index", default="wazuh-archives-4.x-*")
        p.add_argument("--from", dest="from_", help="UTC, e.g. 2027-03-08T08:00:00Z")
        p.add_argument("--to", help="UTC, exclusive")
        p.add_argument("--relative-days", type=int, help="window = last N days up to now (for cron)")
        p.add_argument("--insecure", action="store_true", help="LAB ONLY: do not verify the indexer certificate")
        p.add_argument("--ca", help="CA file for the indexer certificate")
        p.add_argument("--pass-file", help="file with the password (chmod 600), for cron")
        p.add_argument("--top", type=int, default=50, help="rows to print (TSV/JSONL get all)")

    t = sub.add_parser("tasks", help="stack task inventory CSVs")
    t.add_argument("--csv", nargs="+", required=True, help="CSV files or globs from L3-01-Get-TaskInventory.ps1")
    t.add_argument("--peer-group", action="append", help="name=HOST1,HOST2 (repeatable)")
    t.add_argument("--since", help="YYYY-MM-DD; flag tasks whose XML file was created on/after this date as 'new'")
    t.add_argument("--max-prevalence", type=int, default=1)
    t.add_argument("--ignore-state", action="store_true", help="do not use State (Ready/Disabled) in the stack key")
    t.add_argument("--out", help="TSV with the tail rows")

    p = sub.add_parser("pairs", help="stack Sysmon 1 parent -> child pairs")
    common_ix(p)
    p.add_argument("--peer-group", action="append", help="name=HOST1,HOST2 (repeatable)")
    p.add_argument("--with-parent-cmd", action="store_true", help="add svchost service name (-s <svc>) to the parent key")
    p.add_argument("--max-prevalence", type=int, default=1)
    p.add_argument("--children-of", help="show the children of one parent with their share")
    p.add_argument("--baseline-days", type=int, help="also read N days before the window")
    p.add_argument("--new-only", action="store_true", help="with --baseline-days: only pairs absent from the baseline")
    p.add_argument("--out", help="TSV with all tail rows")
    p.add_argument("--jsonl-out", help="append one JSON line per tail/new row (for the Wazuh agent, rule 103112)")

    r = sub.add_parser("relocated", help="system binaries running outside System32/SysWOW64")
    common_ix(r)

    f = sub.add_parser("field", help="stack one keyword field by host prevalence")
    common_ix(f)
    f.add_argument("--field", required=True)
    f.add_argument("--term", action="append", help="extra exact filter field=value (repeatable)")

    args = ap.parse_args()
    if args.show_rules:
        show_rules()
        return
    if args.mode == "tasks":
        mode_tasks(args)
    elif args.mode == "pairs":
        if args.new_only and not args.baseline_days:
            sys.exit("--new-only needs --baseline-days")
        mode_pairs(args)
    elif args.mode == "relocated":
        mode_relocated(args)
    elif args.mode == "field":
        mode_field(args)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()

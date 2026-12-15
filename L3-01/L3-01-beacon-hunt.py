#!/usr/bin/env python3
"""
L3-01 : Threat hunting method - explainable beacon scoring over raw Zeek conn logs (hunt H-2027-003, PEAK M-ATH).

Where: ANL01 (10.10.10.40, chapter L2-05) or SRV-LNX01. Input: a copy of /nsm/zeek/logs/<day>/ from so01
(hash before and after the copy, chapter section 3.5). Reads conn*.log and conn*.log.gz recursively, JSON or TSV.

Score per (src, dst, dst_port, proto), only pairs with at least --min-conns connections:
  ts_score   = max(0, 1 - (MAD / median) / 0.5)      regularity of the intervals between connections
  size_score = share of connections whose orig_bytes is within +-10 % of the median orig_bytes
  cov_score  = hours with at least one connection / hours between first and last connection
  score      = 0.4 * ts_score + 0.3 * size_score + 0.3 * cov_score
MAD instead of standard deviation: one long gap (reboot, sleep, maintenance) does not destroy the regularity.
dst_prev = how many internal sources talk to the same dst:port/proto in the window. A real implant is usually on
one or two hosts; NTP, agents and update services are on many. The score orders the review; it is not a verdict.

This is not RITA. RITA (L2-05) is the second opinion; disagreement between the two is information.

Examples
  python3 L3-01-beacon-hunt.py --zeek /cases/hunt/H-2027-003/zeek --from 2027-03-08T08:00:00Z \
      --to 2027-03-15T08:00:00Z --scope egress --internal 10.10.10.0/24
  python3 L3-01-beacon-hunt.py --zeek ... --scope all --internal 10.10.10.0/24 --top 8 --allow 'udp/123->10.10.10.10'
  # nightly, for Wazuh rule 103120 (agent localfile, log_format json):
  python3 L3-01-beacon-hunt.py --zeek /cases/nightly/zeek --relative-days 7 --internal 10.10.10.0/24 \
      --allow-file /etc/l301/beacon-allow.txt --jsonl-out /var/log/l301/beacons.jsonl

Allowlist line format (file): [src ]proto/port->dst   # reason ; expires=YYYY-MM-DD
  e.g.  udp/123->10.10.10.10   # chrony to DC01 (L1-03 time design) ; expires=2027-09-30
  Expired lines are ignored with a warning: an allowlist without an end date is a permanent blind spot.

SENSITIVE: Zeek logs describe all LAN traffic. Keep copies inside the hunt folder; delete the tarball on so01.
Python 3.8+, standard library only. Not executed by the author.
"""
import argparse
import glob
import gzip
import ipaddress
import json
import math
import os
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone


def parse_ts(v):
    if v is None or v == "-":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        pass
    s = str(v).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def to_int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def iter_conn(root):
    files = sorted(set(glob.glob(os.path.join(root, "**", "conn*.log"), recursive=True) +
                       glob.glob(os.path.join(root, "**", "conn*.log.gz"), recursive=True)))
    if not files:
        sys.exit(f"no conn*.log[.gz] under {root}")
    for path in files:
        opener = gzip.open if path.endswith(".gz") else open
        fields = None
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                if line.startswith("{"):
                    try:
                        d = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    yield (parse_ts(d.get("ts")), d.get("id.orig_h"), d.get("id.resp_h"), to_int(d.get("id.resp_p")),
                           (d.get("proto") or "").lower(), to_int(d.get("orig_bytes")), to_int(d.get("resp_bytes")))
                elif line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                elif line.startswith("#"):
                    continue
                elif fields:
                    d = dict(zip(fields, line.rstrip("\n").split("\t")))
                    yield (parse_ts(d.get("ts")), d.get("id.orig_h"), d.get("id.resp_h"), to_int(d.get("id.resp_p")),
                           (d.get("proto") or "").lower(), to_int(d.get("orig_bytes")), to_int(d.get("resp_bytes")))


def load_allow(items, path):
    rules = list(items or [])
    if path:
        today = datetime.now(timezone.utc).date()
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                exp = None
                if "expires=" in raw:
                    try:
                        exp = datetime.strptime(raw.split("expires=", 1)[1].strip()[:10], "%Y-%m-%d").date()
                    except ValueError:
                        pass
                if exp and exp < today:
                    print(f"warning: allowlist entry expired {exp}: {line}", file=sys.stderr)
                    continue
                rules.append(line)
    parsed = []
    for r in rules:
        src = None
        if " " in r.strip():
            src, r = r.strip().split(None, 1)
        pp, dst = r.split("->", 1)
        proto, port = pp.split("/", 1)
        parsed.append((src, proto.lower(), int(port), dst.strip()))
    return parsed


def allowed(rules, src, dst, port, proto):
    for s, pr, po, d in rules:
        if pr == proto and po == port and d == dst and (s is None or s == src):
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description="L3-01 explainable beacon scoring over Zeek conn logs")
    ap.add_argument("--zeek", required=True, help="folder with Zeek logs (searched recursively)")
    ap.add_argument("--from", dest="from_", help="UTC, e.g. 2027-03-08T08:00:00Z")
    ap.add_argument("--to", help="UTC, exclusive")
    ap.add_argument("--relative-days", type=int, help="window = last N days up to now")
    ap.add_argument("--scope", choices=["egress", "internal", "all"], default="egress")
    ap.add_argument("--internal", action="append", default=[], help="internal CIDR (repeatable); default 10.10.10.0/24")
    ap.add_argument("--min-conns", type=int, default=24)
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--allow", action="append", help="allowlist entry [src ]proto/port->dst (repeatable)")
    ap.add_argument("--allow-file", help="allowlist file with reasons and expiry dates")
    ap.add_argument("--jsonl-out", help="append one JSON line per pair with score >= --json-min")
    ap.add_argument("--json-min", type=float, default=0.90)
    a = ap.parse_args()

    if a.relative_days:
        to = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        frm = to - timedelta(days=a.relative_days)
    elif a.from_ and a.to:
        frm = datetime.fromisoformat(a.from_.replace("Z", "+00:00"))
        to = datetime.fromisoformat(a.to.replace("Z", "+00:00"))
    else:
        sys.exit("give --from and --to, or --relative-days")
    t0, t1 = frm.timestamp(), to.timestamp()
    nets = [ipaddress.ip_network(c) for c in (a.internal or ["10.10.10.0/24"])]
    allow = load_allow(a.allow, a.allow_file)

    def is_int(ip):
        try:
            x = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(x in n for n in nets)

    pairs = defaultdict(list)            # key -> [(ts, orig_bytes, resp_bytes)]
    dst_sources = defaultdict(set)       # (dst, port, proto) -> {src}
    read = 0
    for ts, src, dst, port, proto, ob, rb in iter_conn(a.zeek):
        read += 1
        if ts is None or ts < t0 or ts >= t1 or not src or not dst:
            continue
        si, di = is_int(src), is_int(dst)
        if a.scope == "egress" and not (si and not di):
            continue
        if a.scope == "internal" and not (si and di):
            continue
        if a.scope == "all" and not si:
            continue
        if allowed(allow, src, dst, port, proto):
            continue
        pairs[(src, dst, port, proto)].append((ts, ob, rb))
        dst_sources[(dst, port, proto)].add(src)

    results = []
    for (src, dst, port, proto), conns in pairs.items():
        if len(conns) < a.min_conns:
            continue
        conns.sort()
        ts = [c[0] for c in conns]
        iv = [b - a_ for a_, b in zip(ts, ts[1:]) if b - a_ >= 0.5]
        if len(iv) < a.min_conns - 1:
            continue
        med = statistics.median(iv)
        if med <= 0:
            continue
        mad = statistics.median([abs(x - med) for x in iv])
        ratio = mad / med
        ts_score = max(0.0, 1.0 - ratio / 0.5)
        gaps = sum(1 for x in iv if x > 3 * med)
        ob = [c[1] for c in conns]
        mob = statistics.median(ob)
        if mob > 0:
            size_share = sum(1 for x in ob if abs(x - mob) <= 0.10 * mob) / len(ob)
        else:
            size_share = sum(1 for x in ob if x == 0) / len(ob)
        hours = {int(x // 3600) for x in ts}
        span = max(1, int(ts[-1] // 3600) - int(ts[0] // 3600) + 1)
        cov = len(hours) / span
        score = 0.4 * ts_score + 0.3 * size_share + 0.3 * cov
        results.append({
            "score": round(score, 2), "src": src, "dst": dst, "port": port, "proto": proto, "conns": len(conns),
            "hours": len(hours), "span_hours": span, "med_int": int(round(med)), "mad": int(round(mad)),
            "ratio": round(ratio, 3), "gaps": gaps, "size_share": round(size_share, 2), "med_orig": int(mob),
            "med_resp": int(statistics.median([c[2] for c in conns])),
            "dst_prev": len(dst_sources[(dst, port, proto)]),
        })

    results.sort(key=lambda r: (-r["score"], r["dst_prev"]))
    print(f"window {frm.strftime('%Y-%m-%dT%H:%M:%SZ')} .. {to.strftime('%Y-%m-%dT%H:%M:%SZ')}  "
          f"conns_read={read:,}  pairs_scored={len(results)}  min_conns={a.min_conns}  allowlist={len(allow)}")
    print(f"{'score':6s} {'src':13s} {'dst':12s} {'port':4s} {'proto':5s} {'conns':6s} {'hours':6s} {'med_int':8s} "
          f"{'mad':5s} {'mad/med':8s} {'gaps>3x':8s} {'size_share':11s} {'med_orig':9s} {'med_resp':9s} dst_prev")
    for r in results[: a.top]:
        print(f"{r['score']:<6.2f} {r['src']:13s} {r['dst']:12s} {r['port']:<4d} {r['proto']:5s} {r['conns']:<6d} "
              f"{r['hours']:<6d} {str(r['med_int']) + 's':8s} {str(r['mad']) + 's':5s} {r['ratio']:<8.3f} "
              f"{r['gaps']:<8d} {r['size_share']:<11.2f} {r['med_orig']:<9d} {r['med_resp']:<9d} {r['dst_prev']}")

    if a.jsonl_out:
        os.makedirs(os.path.dirname(a.jsonl_out) or ".", exist_ok=True)
        with open(a.jsonl_out, "a", encoding="utf-8") as fh:
            for r in results:
                if r["score"] < a.json_min:
                    continue
                o = {k: (f"{v:.2f}" if k == "score" else v) for k, v in r.items()}
                o["type"] = "beacon"
                o["window_from"] = frm.strftime("%Y-%m-%dT%H:%M:%SZ")
                o["window_to"] = to.strftime("%Y-%m-%dT%H:%M:%SZ")
                fh.write(json.dumps({"l301": o}) + "\n")


if __name__ == "__main__":
    main()

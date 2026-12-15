#!/usr/bin/env python3
"""
L2-05 : Network forensics - hunt helpers on Zeek JSON logs and flow CSV (no third-party modules).

Run it on an ANALYSIS host (ANL01 10.10.10.40, chapter L2-05 section 3.2), on a COPY of the evidence.
Never on the suspect host, never on so01 itself (the sensor is evidence and production).

Subcommands
  exfil  -z DIR            bytes leaving the home network per (orig_h, resp_h, port/proto), from conn.log,
                           plus "inbound sessions" where the internal responder sent the bytes (resp_bytes)
  beacon -z DIR            rhythm of connections per (orig_h, resp_h, port/proto): median interval, CV,
                           MAD, Bowley skew, size dispersion and a 0..1 score. A teaching version of the idea,
                           NOT the RITA algorithm (RITA adds duration/histogram subscores and threat modifiers).
  dns    -z DIR            per (client, base domain): queries, unique names, mean length, longest label,
                           mean Shannon entropy of the longest sub-label, query types (tunneling signs)
  long   -z DIR            long connections (duration >= --min-duration seconds), with start AND end time
  flows  -f CSV [-z DIR]   flow records (CSV of L2-05-flow-report.sh) per (src, dst, service port);
                           with -z, compares unique 5-tuples and bytes against Zeek conn.log
  pivot  -z DIR (--uid U | --ip IP) [--start ISO] [--end ISO]
                           every record of every log that has that uid / IP, in time order

Examples (ANL01, bash; evidence copied read-only to /cases/INC-2027-005/work):
  python3 L2-05-nethunt.py exfil  -z /cases/INC-2027-005/work/zeek
  python3 L2-05-nethunt.py beacon -z /cases/INC-2027-005/work/zeek --min-conns 10
  python3 L2-05-nethunt.py dns    -z /cases/INC-2027-005/work/zeek
  python3 L2-05-nethunt.py flows  -f /cases/INC-2027-005/work/flows/mikrotik-flows.csv -z /cases/INC-2027-005/work/zeek
  python3 L2-05-nethunt.py pivot  -z /cases/INC-2027-005/work/zeek --uid CsHk4Tq9WnR2bX7eLp

Input
  Zeek JSON (one object per line) - conn.log, dns.log, ssl.log, http.log, files.log, ssh.log; plain or .gz;
  rotated names like conn.03:00:00-04:00:00.log.gz are read too. "ts" may be epoch float or ISO 8601
  (Security Onion may write ISO; not verified for 2.4.211).
  Flow CSV header: ts_start,ts_end,duration_s,proto,src_ip,src_port,dst_ip,dst_port,tcp_flags,packets,bytes,
                   in_if,out_if,exporter

Read-only: the script only reads. Output goes to stdout; redirect it into the case work folder.
Evidence handling: Zeek logs contain internal names, users and URLs. CONFIDENTIAL.
Exit code: 0 ok, 2 usage / input error.
"""
import argparse
import csv
import glob
import gzip
import ipaddress
import json
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone


# ------------------------------------------------------------------ input
def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_ts(v):
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)          # nfdump text "2027-02-04 21:44:12.304" has no zone: treat as UTC
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except ValueError:
        return float(s)


def iso(ts, ms=False):
    d = datetime.fromtimestamp(ts, tz=timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if ms else d.strftime("%Y-%m-%dT%H:%M:%SZ")


def zeek_files(zdir, name):
    if not os.path.isdir(zdir):
        die(f"no such directory: {zdir}")
    pats = [f"{name}.log", f"{name}.log.gz", f"{name}.*.log", f"{name}.*.log.gz"]
    out = []
    for p in pats:
        out.extend(glob.glob(os.path.join(zdir, p)))
    return sorted(set(out))


def read_zeek(zdir, name):
    for path in zeek_files(zdir, name):
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line[0] != "{":
                    continue  # TSV headers or garbage: this helper reads JSON only
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                rec["_ts"] = parse_ts(rec.get("ts", 0))
                rec["_log"] = name
                yield rec


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


# ------------------------------------------------------------------ statistics
def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0.0
    return float(s[n // 2]) if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def nearest_rank(xs, p):
    s = sorted(xs)
    k = max(1, math.ceil(p * len(s)))
    return float(s[k - 1])


def bowley(xs):
    q1, q2, q3 = nearest_rank(xs, 0.25), median(xs), nearest_rank(xs, 0.75)
    return 0.0 if q3 == q1 else (q3 + q1 - 2 * q2) / (q3 - q1)


def mad(xs):
    m = median(xs)
    return median([abs(x - m) for x in xs])


def cv(xs):
    if not xs:
        return 0.0
    m = sum(xs) / len(xs)
    var = sum(x * x for x in xs) / len(xs) - m * m
    return math.sqrt(max(var, 0.0)) / m if m else 0.0


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


# ------------------------------------------------------------------ subcommands
def cmd_exfil(a):
    home = a.home
    out = defaultdict(lambda: [0, 0, 0, float("inf"), 0.0])  # conns, ob, rb, first, last
    inb = defaultdict(lambda: [0, 0, 0, float("inf")])
    for c in read_zeek(a.zeek, "conn"):
        o, r = c.get("id.orig_h", ""), c.get("id.resp_h", "")
        key = (o, r, f"{c.get('id.resp_p')}/{c.get('proto')}")
        ob, rb = int(c.get("orig_bytes") or 0), int(c.get("resp_bytes") or 0)
        if in_nets(o, home) and not in_nets(r, home):
            v = out[key]
            v[0] += 1; v[1] += ob; v[2] += rb
            v[3] = min(v[3], c["_ts"]); v[4] = max(v[4], c["_ts"])
        elif in_nets(r, home) and not in_nets(o, home):
            v = inb[key]
            v[0] += 1; v[1] += rb; v[2] += ob; v[3] = min(v[3], c["_ts"])
    print("== outbound: internal originator -> external responder (Zeek conn, payload bytes) ==")
    print(f"{'orig_h':<15} {'resp_h':<15} {'port/proto':<12} {'conns':>5} {'orig_bytes':>14} {'resp_bytes':>14}"
          f" {'ratio':>10}  {'first':<20}  {'last':<20}")
    total = 0
    for k, v in sorted(out.items(), key=lambda kv: -kv[1][1]):
        if v[1] < a.min_bytes:
            continue
        total += v[1]
        ratio = f"{v[1] / v[2]:.2f}" if v[2] else "inf"
        print(f"{k[0]:<15} {k[1]:<15} {k[2]:<12} {v[0]:>5} {v[1]:>14,} {v[2]:>14,} {ratio:>10}  {iso(v[3])}  {iso(v[4])}")
    print(f"total outbound payload bytes to external: {total:,}")
    print()
    print("== inbound: external originator -> internal responder (bytes sent BY the internal host = resp_bytes) ==")
    print(f"{'orig_h':<15} {'resp_h':<15} {'port/proto':<12} {'conns':>5} {'resp_bytes':>14} {'orig_bytes':>14}  first")
    for k, v in sorted(inb.items(), key=lambda kv: -kv[1][1]):
        if v[1] < a.min_bytes:
            continue
        print(f"{k[0]:<15} {k[1]:<15} {k[2]:<12} {v[0]:>5} {v[1]:>14,} {v[2]:>14,}  {iso(v[3])}")


def cmd_beacon(a):
    groups = defaultdict(list)
    for c in read_zeek(a.zeek, "conn"):
        if not a.all_proto and c.get("proto") != "tcp":
            continue
        o, r = c.get("id.orig_h", ""), c.get("id.resp_h", "")
        if not a.include_internal and in_nets(r, a.home):
            continue
        groups[(o, r, f"{c.get('id.resp_p')}/{c.get('proto')}")].append((c["_ts"], int(c.get("orig_bytes") or 0)))
    rows = []
    for k, v in groups.items():
        if len(v) < a.min_conns:
            continue
        v.sort()
        ts = [t for t, _ in v]
        iv = [b - x for x, b in zip(ts, ts[1:])]
        sizes = [s for _, s in v]
        med_i, med_b = median(iv), median(sizes)
        ts_mad = max(0.0, 1 - mad(iv) / med_i) if med_i else 0.0
        ts_skew = 1 - min(1.0, abs(bowley(iv)))
        ds_mad = max(0.0, 1 - mad(sizes) / med_b) if med_b else 0.0
        ds_skew = 1 - min(1.0, abs(bowley(sizes)))
        score = (ts_mad + ts_skew + ds_mad + ds_skew) / 4
        rows.append((score, len(v), k, med_i, cv(iv), mad(iv), bowley(iv), med_b, (ts[-1] - ts[0]) / 3600))
    print(f"{'orig_h':<15} {'resp_h':<15} {'port/proto':<12} {'conns':>5} {'med_int_s':>9} {'cv':>6} {'mad_s':>7}"
          f" {'bowley':>6} {'med_bytes':>11} {'span_h':>6} {'score':>6}")
    for r_ in sorted(rows, key=lambda x: (-round(x[0], 3), -x[1])):
        score, n, k, mi, c_, m_, bw, mb, span = r_
        print(f"{k[0]:<15} {k[1]:<15} {k[2]:<12} {n:>5} {mi:>9.1f} {c_:>6.3f} {m_:>7.1f} {bw:>6.2f} {int(mb):>11,}"
              f" {span:>6.2f} {score:>6.3f}")
    print(f"({len(rows)} pair(s) with >= {a.min_conns} connections; score = mean of 4 subscores, 1.0 = perfectly regular)")


def base_domain(q, depth):
    labels = q.rstrip(".").lower().split(".")
    return ".".join(labels[-depth:]) if len(labels) >= depth else q.lower(), labels[:-depth]


def cmd_dns(a):
    g = defaultdict(lambda: {"n": 0, "names": set(), "len": 0, "maxlab": 0, "ent": 0.0, "qt": Counter()})
    for d in read_zeek(a.zeek, "dns"):
        q = d.get("query")
        if not q:
            continue
        base, sub = base_domain(q, a.depth)
        v = g[(d.get("id.orig_h", ""), base)]
        v["n"] += 1
        v["names"].add(q.lower())
        v["len"] += len(q)
        longest = max(sub, key=len) if sub else ""
        v["maxlab"] = max(v["maxlab"], len(longest))
        v["ent"] += entropy(longest)
        v["qt"][d.get("qtype_name", "-")] += 1
    print(f"{'client':<15} {'base_domain':<26} {'queries':>7} {'unique':>6} {'avg_len':>7} {'max_label':>9}"
          f" {'avg_ent':>7}  qtypes")
    rows = sorted(g.items(), key=lambda kv: (-len(kv[1]["names"]), -kv[1]["n"], kv[0]))
    for (cl, base), v in rows:
        if len(v["names"]) < a.min_unique:
            continue
        qt = ",".join(f"{k}:{n}" for k, n in v["qt"].most_common())
        print(f"{cl:<15} {base:<26} {v['n']:>7} {len(v['names']):>6} {v['len'] / v['n']:>7.1f} {v['maxlab']:>9}"
              f" {v['ent'] / v['n']:>7.1f}  {qt}")


def cmd_long(a):
    print(f"{'start':<20}  {'end':<20}  {'duration_s':>11} {'orig_h':<15} {'resp_h':<15} {'port/proto':<12} state")
    rows = [c for c in read_zeek(a.zeek, "conn") if float(c.get("duration") or 0) >= a.min_duration]
    for c in sorted(rows, key=lambda x: -float(x.get("duration") or 0)):
        d = float(c["duration"])
        print(f"{iso(c['_ts']):<20}  {iso(c['_ts'] + d):<20}  {d:>11.3f} {c.get('id.orig_h',''):<15}"
              f" {c.get('id.resp_h',''):<15} {str(c.get('id.resp_p'))+'/'+str(c.get('proto')):<12} {c.get('conn_state','-')}")


def read_flows(path):
    if not os.path.isfile(path):
        die(f"no such file: {path}")
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            try:
                row["_ts"] = parse_ts(row["ts_start"])
                row["_te"] = parse_ts(row["ts_end"])
                row["_b"] = int(row["bytes"])
                row["_sp"], row["_dp"] = int(row["src_port"]), int(row["dst_port"])
            except (KeyError, ValueError):
                continue
            yield row


def tuple_key(a_ip, a_p, b_ip, b_p, proto):
    x, y = (a_ip, a_p), (b_ip, b_p)
    return (proto.lower(),) + (x + y if x <= y else y + x)


def cmd_flows(a):
    home = a.home
    agg = defaultdict(lambda: {"recs": 0, "bytes": 0, "first": float("inf"), "last": 0.0, "tuples": set(),
                               "tlist": {}})
    for f in read_flows(a.flows):
        s, d, pr = f["src_ip"], f["dst_ip"], f["proto"]
        if not in_nets(s, home) or (in_nets(d, home) and not a.include_internal):
            continue
        svc, role = (f["_dp"], "client") if f["_dp"] <= f["_sp"] else (f["_sp"], "server")
        v = agg[(s, d, f"{svc}/{pr}", role)]
        v["recs"] += 1; v["bytes"] += f["_b"]
        v["first"] = min(v["first"], f["_ts"]); v["last"] = max(v["last"], f["_te"])
        tk = tuple_key(s, f["_sp"], d, f["_dp"], pr)
        v["tuples"].add(tk)
        v["tlist"].setdefault(tk, f)
    print("== flows leaving the home network (src internal), per service port ==")
    print(f"{'src':<15} {'dst':<15} {'svc':<9} {'role':<6} {'records':>7} {'tuples':>6} {'bytes':>14}  "
          f"{'first':<24}  last_end")
    for k, v in sorted(agg.items(), key=lambda kv: -kv[1]["bytes"]):
        print(f"{k[0]:<15} {k[1]:<15} {k[2]:<9} {k[3]:<6} {v['recs']:>7} {len(v['tuples']):>6} {v['bytes']:>14,}  "
              f"{iso(v['first'], True):<24}  {iso(v['last'], True)}")
    if not a.zeek:
        return
    zt = {}
    zbytes = defaultdict(lambda: [0, 0])
    for c in read_zeek(a.zeek, "conn"):
        tk = tuple_key(c.get("id.orig_h", ""), int(c.get("id.orig_p") or 0), c.get("id.resp_h", ""),
                       int(c.get("id.resp_p") or 0), str(c.get("proto", "")))
        zt[tk] = c
    print()
    print("== flows vs Zeek (unique 5-tuples; bytes: flow IP bytes vs Zeek orig_ip_bytes / orig_bytes) ==")
    print(f"{'src':<15} {'dst':<15} {'svc':<9} {'flow_tuples':>11} {'zeek_tuples':>11} {'missing':>7} {'flow_bytes':>14}"
          f" {'zeek_ip_bytes':>14} {'zeek_bytes':>14}")
    missing_tcp = []
    for k, v in sorted(agg.items(), key=lambda kv: -kv[1]["bytes"]):
        found = [t for t in v["tuples"] if t in zt]
        zib = zb = 0
        for t in found:
            c = zt[t]
            mine = c.get("id.orig_h") == k[0]
            zib += int(c.get("orig_ip_bytes" if mine else "resp_ip_bytes") or 0)
            zb += int(c.get("orig_bytes" if mine else "resp_bytes") or 0)
        miss = len(v["tuples"]) - len(found)
        print(f"{k[0]:<15} {k[1]:<15} {k[2]:<9} {len(v['tuples']):>11} {len(found):>11} {miss:>7} {v['bytes']:>14,}"
              f" {zib:>14,} {zb:>14,}")
        if k[2].endswith("/TCP"):
            for t in v["tuples"]:
                if t not in zt:
                    f = v["tlist"][t]
                    missing_tcp.append((f["_ts"], f))
    if missing_tcp:
        print()
        print("== TCP flows with NO Zeek record (sensor gap? capture loss? different path?) ==")
        for _, f in sorted(missing_tcp, key=lambda x: x[0]):
            print(f"{iso(f['_ts'], True)}  {f['src_ip']}:{f['src_port']} -> {f['dst_ip']}:{f['dst_port']}"
                  f"  {f['proto']}  {int(f['bytes']):,} B  {f['packets']} pkts")


def cmd_pivot(a):
    if not a.uid and not a.ip:
        die("pivot needs --uid or --ip")
    lo = parse_ts(a.start) if a.start else float("-inf")
    hi = parse_ts(a.end) if a.end else float("inf")
    hits = []
    for log in ("conn", "dns", "http", "ssl", "files", "ssh"):
        for r in read_zeek(a.zeek, log):
            if not lo <= r["_ts"] <= hi:
                continue
            if a.uid and r.get("uid") != a.uid and a.uid not in (r.get("conn_uids") or []):
                continue
            if a.ip and a.ip not in (r.get("id.orig_h"), r.get("id.resp_h")):
                continue
            hits.append(r)
    for r in sorted(hits, key=lambda x: (x["_ts"], x["_log"])):
        log = r.pop("_log")
        ts = r.pop("_ts")
        r.pop("ts", None)
        print(f"{iso(ts, True)}  {log:<5} " + json.dumps(r, separators=(",", ":")))


def main():
    p = argparse.ArgumentParser(description="L2-05 network forensics hunt helpers (Zeek JSON + flow CSV)")
    p.add_argument("--home", default="10.10.10.0/24", help="comma-separated internal networks (default lab LAN)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("exfil"); s.add_argument("-z", "--zeek", required=True); s.add_argument("--min-bytes", type=int, default=0)
    s = sub.add_parser("beacon"); s.add_argument("-z", "--zeek", required=True)
    s.add_argument("--min-conns", type=int, default=10); s.add_argument("--all-proto", action="store_true")
    s.add_argument("--include-internal", action="store_true")
    s = sub.add_parser("dns"); s.add_argument("-z", "--zeek", required=True)
    s.add_argument("--depth", type=int, default=2, help="labels kept as base domain (2: example.test)")
    s.add_argument("--min-unique", type=int, default=1)
    s = sub.add_parser("long"); s.add_argument("-z", "--zeek", required=True); s.add_argument("--min-duration", type=float, default=3600)
    s = sub.add_parser("flows"); s.add_argument("-f", "--flows", required=True); s.add_argument("-z", "--zeek")
    s.add_argument("--include-internal", action="store_true")
    s = sub.add_parser("pivot"); s.add_argument("-z", "--zeek", required=True)
    s.add_argument("--uid"); s.add_argument("--ip"); s.add_argument("--start"); s.add_argument("--end")
    a = p.parse_args()
    try:
        a.home = [ipaddress.ip_network(x.strip()) for x in a.home.split(",")]
    except ValueError as e:
        die(f"bad --home: {e}")
    {"exfil": cmd_exfil, "beacon": cmd_beacon, "dns": cmd_dns, "long": cmd_long, "flows": cmd_flows,
     "pivot": cmd_pivot}[a.cmd](a)


if __name__ == "__main__":
    main()

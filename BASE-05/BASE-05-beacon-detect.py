#!/usr/bin/env python3
"""
BASE-05 : Traffic analysis for security
Find beacon candidates: connections from one source to one destination at regular intervals.

INPUTS (pick one)
  --pcap FILE        classic pcap or pcapng (Ethernet, 802.1Q, Linux SLL/SLL2, raw IPv4, BSD loopback).
                     Reads TCP SYNs (new connections), bytes per direction, TLS SNI, HTTP Host and DNS.
  --zeek-conn FILE   Zeek conn.log, TSV (default Zeek format) or JSON lines. Add --zeek-ssl FILE to label
                     connections with the TLS server_name from ssl.log (joined on uid).
  --tshark FILE      tab-separated tshark output, one line per new connection:
                       ts  src  dst  dport  [name]
                     Example (on the analysis host):
                       tshark -r cap.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields \
                              -E separator=/t -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport > syn.tsv
                     or, to get the SNI as a fifth column, use ClientHellos instead of SYNs:
                       tshark -r cap.pcap -Y "tls.handshake.type==1" -T fields -E separator=/t \
                              -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \
                              -e tls.handshake.extensions_server_name > hello.tsv

WHAT IT COMPUTES PER GROUP (default group: src, dst, dport; --group name uses src + SNI/Host/DNS name)
  n           number of connections
  median_s    median interval between connection starts (the "sleep")
  cv          coefficient of variation of the intervals (stdev / mean). 0 = metronome.
  jitter%     half of the 5th-95th percentile spread, as a percentage of the median
  skew        Bowley skewness of the intervals (0 = symmetric, typical of uniform jitter)
  size_disp   1 - MAD/median of the responder bytes (1 = every response has the same size); "-" if unknown
  score       mean of: regularity (1 - cv), symmetry (1 - |skew|), dispersion (1 - MAD/median of intervals),
              coverage (group time span / capture span) and size_disp when known. 0..1, higher = more beacon-like.

  The score ranks candidates. It does not decide anything. A backup agent, an NTP client or the Wazuh agent
  scores as high as a C2 beacon. The analyst decides with context: who, which process, which domain, since when.

DNS VIEW
  --dns (pcap input only) groups DNS queries by (client, query name). DNS intervals follow the record TTL
  and the client cache, not the beacon sleep. Read the chapter, section 2.9, before you interpret them.

EXAMPLES
  python3 BASE-05-beacon-detect.py --pcap BASE-05-sample-beacon.pcap
  python3 BASE-05-beacon-detect.py --pcap BASE-05-sample-beacon.pcap --group name --min-conns 8
  python3 BASE-05-beacon-detect.py --pcap BASE-05-sample-beacon.pcap --show 1
  python3 BASE-05-beacon-detect.py --pcap BASE-05-sample-beacon.pcap --dns
  python3 BASE-05-beacon-detect.py --zeek-conn conn.log --zeek-ssl ssl.log --csv out.csv

LIMITS (say these in your report)
  - Only connection STARTS are used. A beacon that keeps one TCP connection open (WebSocket, HTTP/2
    keep-alive) shows up as n=1 and is invisible here. Look at long connections separately.
  - IPv6 is counted and skipped. TCP over IPv4 only, plus DNS over UDP/IPv4.
  - The SNI parser expects the ClientHello in the first client segment (true for almost all clients today;
    post-quantum key shares can push a ClientHello over one segment, then the name is "-").
  - Short captures give few intervals. Fewer than ~10 intervals is anecdote, not statistics.

Standard library only. Python 3.8+.
NOT EXECUTED BY THE AUTHOR: written and reviewed by hand (Dec 2026) where scripts could not be run.
Run it on the sample PCAP first and compare with the chapter, section 4.4, before using it on real data.
"""

import argparse
import csv
import ipaddress
import json
import math
import statistics
import struct
import sys
from collections import defaultdict
from datetime import datetime, timezone

# ---------------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------------


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def quantile(sorted_vals, q):
    """Linear interpolation quantile on a sorted list."""
    if not sorted_vals:
        return float("nan")
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def mad(vals, med):
    return statistics.median([abs(v - med) for v in vals])


# ---------------------------------------------------------------------------------------------------
# packet parsing
# ---------------------------------------------------------------------------------------------------


def read_dns_name(buf, off, depth=0):
    labels = []
    jumped = False
    end = off
    guard = 0
    while True:
        guard += 1
        if guard > 128 or off >= len(buf):
            raise ValueError("bad dns name")
        ln = buf[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        labels.append(buf[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels).lower(), end


def parse_dns(payload):
    """Return (is_response, qname, [A addresses], [ttls]) or None."""
    if len(payload) < 12:
        return None
    _txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", payload[:12])
    if qd < 1:
        return None
    qname, off = read_dns_name(payload, 12)
    off += 4
    is_resp = bool(flags & 0x8000)
    addrs, ttls = [], []
    if is_resp:
        for _ in range(an):
            _n, off = read_dns_name(payload, off)
            rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
            off += 10
            if rtype == 1 and rdlen == 4:
                addrs.append(".".join(str(b) for b in payload[off:off + 4]))
                ttls.append(ttl)
            off += rdlen
    return is_resp, qname, addrs, ttls


def parse_sni(data):
    """Server name from a TLS ClientHello at the start of a TCP payload, else None."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9                       # record header (5) + handshake type (1) + length (3)
        p += 2 + 32                 # client_version + random
        p += 1 + data[p]            # session id
        (clen,) = struct.unpack("!H", data[p:p + 2])
        p += 2 + clen               # cipher suites
        p += 1 + data[p]            # compression methods
        (elen,) = struct.unpack("!H", data[p:p + 2])
        p += 2
        end = min(len(data), p + elen)
        while p + 4 <= end:
            etype, ln = struct.unpack("!HH", data[p:p + 4])
            p += 4
            if etype == 0 and ln >= 5:
                nlen = struct.unpack("!H", data[p + 3:p + 5])[0]
                return data[p + 5:p + 5 + nlen].decode("ascii", "replace").lower()
            p += ln
    except (IndexError, struct.error):
        return None
    return None


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http_host(data):
    if not data.startswith(HTTP_METHODS):
        return None
    head = data.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        if line[:5].lower() == b"host:":
            return line[5:].strip().decode("ascii", "replace").lower().split(":")[0]
    return None


def l3_from_link(linktype, frame):
    """Return (ethertype, l3 bytes) or (None, None)."""
    if linktype == 1:                               # Ethernet
        if len(frame) < 14:
            return None, None
        et = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(frame) >= off + 4:   # 802.1Q / QinQ
            et = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
        return et, frame[off:]
    if linktype == 113:                             # Linux cooked v1
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == 276:                             # Linux cooked v2
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    if linktype in (101, 12, 228):                  # raw IP
        if not frame:
            return None, None
        return (0x0800 if frame[0] >> 4 == 4 else 0x86DD), frame
    if linktype == 0:                               # BSD loopback
        fam = struct.unpack("<I", frame[:4])[0]
        return (0x0800 if fam == 2 else 0x86DD), frame[4:]
    return None, None


def iter_pcap(path):
    """Yield (ts, linktype, frame) from classic pcap or pcapng."""
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng(f)
            return
        gh = f.read(24)
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise SystemExit(f"{path}: not a pcap or pcapng file")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", gh[20:24])[0] & 0x0FFFFFFF
        div = 1e9 if nano else 1e6
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", rh)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / div, linktype, data


def _iter_pcapng(f):
    endian = "<"
    ifaces = []
    while True:
        bh = f.read(8)
        if len(bh) < 8:
            return
        btype_raw, blen_raw = bh[:4], bh[4:]
        if btype_raw == b"\x0a\x0d\x0d\x0a":                  # Section Header Block
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", blen_raw)[0]
            f.read(blen - 12)
            ifaces = []
            continue
        btype = struct.unpack(endian + "I", btype_raw)[0]
        blen = struct.unpack(endian + "I", blen_raw)[0]
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]                                       # trailing block length
        if btype == 1:                                         # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            tsres = 1e-6
            p = 8
            while p + 4 <= len(body):
                code, ln = struct.unpack(endian + "HH", body[p:p + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[p + 4]
                    tsres = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                p += 4 + ln + ((4 - ln % 4) % 4)
            ifaces.append((linktype, tsres))
        elif btype == 6:                                       # Enhanced Packet Block
            iface, tsh, tsl, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            linktype, tsres = ifaces[iface] if iface < len(ifaces) else (1, 1e-6)
            yield ((tsh << 32) | tsl) * tsres, linktype, body[20:20 + cap]


def load_pcap(path, want_dns):
    conns = []                 # dicts: ts, src, sport, dst, dport, orig_bytes, resp_bytes, name
    index = {}                 # (src, sport, dst, dport) -> conn
    dns_map = {}               # ip -> name (from A answers)
    dns_events = []            # (ts, client, qname)
    stats = defaultdict(int)
    first_ts = last_ts = None
    for ts, linktype, frame in iter_pcap(path):
        stats["frames"] += 1
        first_ts = ts if first_ts is None else first_ts
        last_ts = ts
        et, l3 = l3_from_link(linktype, frame)
        if et == 0x86DD:
            stats["ipv6_skipped"] += 1
            continue
        if et != 0x0800 or l3 is None or len(l3) < 20:
            stats["non_ipv4"] += 1
            continue
        ihl = (l3[0] & 0x0F) * 4
        proto = l3[9]
        frag = struct.unpack("!H", l3[6:8])[0] & 0x1FFF
        if frag:
            continue
        src = ".".join(str(b) for b in l3[12:16])
        dst = ".".join(str(b) for b in l3[16:20])
        total = struct.unpack("!H", l3[2:4])[0]
        l4 = l3[ihl:total] if total >= ihl else l3[ihl:]
        if proto == 6 and len(l4) >= 20:
            sport, dport = struct.unpack("!HH", l4[:4])
            off = (l4[12] >> 4) * 4
            flags = l4[13]
            payload = l4[off:]
            if flags & 0x02 and not flags & 0x10:              # SYN without ACK: a new connection
                prev = index.get((src, sport, dst, dport))
                if prev is not None and ts - prev["ts"] < 5:
                    stats["syn_retransmissions"] += 1           # same 4-tuple a moment ago: a retry
                    continue
                c = {"ts": ts, "src": src, "sport": sport, "dst": dst, "dport": dport,
                     "orig_bytes": 0, "resp_bytes": 0, "name": None, "first_payload_seen": False}
                conns.append(c)
                index[(src, sport, dst, dport)] = c
                continue
            if not payload:
                continue
            c = index.get((src, sport, dst, dport))
            if c is not None:
                c["orig_bytes"] += len(payload)
                if not c["first_payload_seen"]:
                    c["first_payload_seen"] = True
                    c["name"] = parse_sni(payload) or parse_http_host(payload)
                continue
            c = index.get((dst, dport, src, sport))
            if c is not None:
                c["resp_bytes"] += len(payload)
        elif proto == 17 and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            if 53 not in (sport, dport):
                continue
            try:
                parsed = parse_dns(l4[8:])
            except (ValueError, IndexError, struct.error):
                stats["dns_unparsed"] += 1
                continue
            if not parsed:
                continue
            is_resp, qname, addrs, _ttls = parsed
            if is_resp:
                for a in addrs:
                    dns_map[a] = qname
            elif want_dns:
                dns_events.append((ts, src, qname))
    for c in conns:
        if not c["name"]:
            c["name"] = dns_map.get(c["dst"])
    span = (last_ts - first_ts) if first_ts is not None else 0
    return conns, dns_events, span, stats


# ---------------------------------------------------------------------------------------------------
# Zeek and tshark inputs
# ---------------------------------------------------------------------------------------------------


def read_zeek(path):
    """Yield dicts from a Zeek log in TSV or JSON-lines format."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        fields = None
        sep = "\t"
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                yield json.loads(line)
                continue
            if line.startswith("#separator"):
                raw = line.split(" ", 1)[1]
                sep = raw.encode().decode("unicode_escape")
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#"):
                continue
            if fields:
                vals = line.split(sep)
                yield {k: (None if v in ("-", "(empty)") else v) for k, v in zip(fields, vals)}


def zeek_ts(value):
    """Zeek ts as epoch float. Default Zeek writes epoch seconds; some deployments (Security Onion is one
    candidate, check yours) write JSON logs with ISO 8601 strings such as 2026-12-15T09:04:31.402Z."""
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        s = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()


def load_zeek(conn_path, ssl_path, include_udp):
    names = {}
    if ssl_path:
        for r in read_zeek(ssl_path):
            if r.get("server_name"):
                names[r["uid"]] = r["server_name"].lower()
    conns = []
    tmin, tmax = None, None
    for r in read_zeek(conn_path):
        proto = r.get("proto")
        if proto != "tcp" and not (include_udp and proto == "udp"):
            continue
        try:
            ts = zeek_ts(r["ts"])
        except (KeyError, ValueError):
            continue                             # unparseable line: skip, do not crash on one bad record
        tmin = ts if tmin is None else min(tmin, ts)
        tmax = ts if tmax is None else max(tmax, ts)
        conns.append({
            "ts": ts, "src": r.get("id.orig_h"), "dst": r.get("id.resp_h"), "dport": int(r.get("id.resp_p") or 0),
            "orig_bytes": int(r["orig_bytes"]) if r.get("orig_bytes") not in (None, "") else None,
            "resp_bytes": int(r["resp_bytes"]) if r.get("resp_bytes") not in (None, "") else None,
            "name": names.get(r.get("uid")),
        })
    return conns, (tmax - tmin) if tmin is not None else 0


def load_tshark(path):
    conns = []
    tmin, tmax = None, None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            cols = line.rstrip("\n").split("\t")
            if len(cols) < 4:
                continue
            try:
                ts = float(cols[0])
                dport = int(cols[3].split(",")[0])
            except ValueError:
                continue                         # header line or empty field
            tmin = ts if tmin is None else min(tmin, ts)
            tmax = ts if tmax is None else max(tmax, ts)
            name = cols[4].strip().lower() if len(cols) > 4 and cols[4].strip() else None
            conns.append({"ts": ts, "src": cols[1], "dst": cols[2], "dport": dport,
                          "orig_bytes": None, "resp_bytes": None, "name": name})
    return conns, (tmax - tmin) if tmin is not None else 0


# ---------------------------------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------------------------------


def score_group(times, sizes, capture_span):
    times = sorted(times)
    iv = [b - a for a, b in zip(times, times[1:])]
    iv = [x for x in iv if x > 0.5]          # ignore near-simultaneous parallel connections
    if len(iv) < 2:
        return None
    mean = statistics.fmean(iv)
    med = statistics.median(iv)
    sd = statistics.pstdev(iv)
    cv = sd / mean if mean else float("inf")
    s = sorted(iv)
    q1, q2, q3 = quantile(s, 0.25), quantile(s, 0.5), quantile(s, 0.75)
    # Bowley skew is meaningless when the quartiles are within 1 % of the median (a metronome):
    # tiny clock noise would then swing it anywhere between -1 and 1. Treat that case as symmetric.
    skew = (q1 + q3 - 2 * q2) / (q3 - q1) if q2 and (q3 - q1) / q2 >= 0.01 else 0.0
    p5, p95 = quantile(s, 0.05), quantile(s, 0.95)
    jitter = (p95 - p5) / 2 / med * 100 if med else float("inf")
    iv_disp = max(0.0, 1 - mad(iv, med) / med) if med else 0.0
    regularity = max(0.0, 1 - min(cv, 1.0))
    symmetry = 1 - min(1.0, abs(skew))
    coverage = min(1.0, (times[-1] - times[0]) / capture_span) if capture_span else 0.0
    parts = [regularity, symmetry, iv_disp, coverage]
    size_disp = None
    sizes = [x for x in sizes if x is not None]
    if len(sizes) >= 3:
        smed = statistics.median(sizes)
        size_disp = max(0.0, 1 - mad(sizes, smed) / smed) if smed else 0.0
        parts.append(size_disp)
    return {
        "n": len(times), "first": times[0], "last": times[-1], "median_s": med, "mean_s": mean, "cv": cv,
        "jitter_pct": jitter, "skew": skew, "size_disp": size_disp, "score": sum(parts) / len(parts),
        "intervals": iv,
    }


def build_groups(conns, group_by):
    groups = defaultdict(lambda: {"times": [], "sizes": [], "names": defaultdict(int), "dsts": set()})
    for c in conns:
        if group_by == "name":
            if not c.get("name"):
                continue
            key = (c["src"], c["name"])
        else:
            key = (c["src"], f'{c["dst"]}:{c["dport"]}')
        g = groups[key]
        g["times"].append(c["ts"])
        g["sizes"].append(c.get("resp_bytes"))
        if c.get("name"):
            g["names"][c["name"]] += 1
        g["dsts"].add(f'{c["dst"]}:{c["dport"]}')
    return groups


def is_excluded(dst, excludes):
    host = dst.rsplit(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in excludes)


def histogram(iv, width=5):
    if not iv:
        return ""
    lo = math.floor(min(iv) / width) * width
    buckets = defaultdict(int)
    for x in iv:
        buckets[math.floor((x - lo) / width)] += 1
    peak = max(buckets.values())
    lines = []
    for b in range(0, max(buckets) + 1):
        cnt = buckets.get(b, 0)
        bar = "#" * max(0, round(cnt / peak * 40))
        lines.append(f"  {lo + b * width:7.1f}-{lo + (b + 1) * width:<7.1f}s {cnt:4d} {bar}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Rank beacon candidates by connection-interval regularity.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap")
    src.add_argument("--zeek-conn")
    src.add_argument("--tshark")
    ap.add_argument("--zeek-ssl", help="Zeek ssl.log, to label connections with server_name")
    ap.add_argument("--udp", action="store_true", help="Zeek input: include UDP flows")
    ap.add_argument("--group", choices=["dst", "name"], default="dst",
                    help="group by src+dst:port (default) or by src+SNI/Host/DNS name")
    ap.add_argument("--min-conns", type=int, default=10)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--exclude", action="append", default=[],
                    help="CIDR to exclude as destination, repeatable (e.g. --exclude 10.10.10.50/32)")
    ap.add_argument("--show", type=int, metavar="RANK", help="print the interval histogram of this rank")
    ap.add_argument("--dns", action="store_true", help="pcap input: rank DNS query periodicity per client+name")
    ap.add_argument("--csv", help="write all ranked groups to this CSV file")
    args = ap.parse_args()

    excludes = [ipaddress.ip_network(x, strict=False) for x in args.exclude]
    stats = {}
    dns_events = []
    if args.pcap:
        conns, dns_events, span, stats = load_pcap(args.pcap, args.dns)
    elif args.zeek_conn:
        conns, span = load_zeek(args.zeek_conn, args.zeek_ssl, args.udp)
    else:
        conns, span = load_tshark(args.tshark)

    if args.dns:
        if not args.pcap:
            sys.exit("--dns needs --pcap")
        conns = [{"ts": t, "src": s, "dst": q, "dport": 53, "resp_bytes": None, "name": q}
                 for t, s, q in dns_events]
        groups = build_groups(conns, "name")
    else:
        groups = build_groups(conns, args.group)

    rows = []
    for (s, d), g in groups.items():
        if len(g["times"]) < args.min_conns:
            continue
        if args.group == "dst" and not args.dns and is_excluded(d, excludes):
            continue
        r = score_group(g["times"], g["sizes"], span)
        if not r:
            continue
        name = max(g["names"], key=g["names"].get) if g["names"] else "-"
        r.update({"src": s, "dst": d if args.group == "dst" or args.dns else ",".join(sorted(g["dsts"])),
                  "name": name})
        rows.append(r)
    rows.sort(key=lambda r: r["score"], reverse=True)

    print(f"# input: {args.pcap or args.zeek_conn or args.tshark}   capture span: {span / 3600:.2f} h   "
          f"connections: {len(conns)}   groups >= {args.min_conns}: {len(rows)}")
    if stats:
        print("# frames: {frames}  ipv6 skipped: {v6}  non-IPv4: {nv4}  DNS unparsed: {du}".format(
            frames=stats.get("frames", 0), v6=stats.get("ipv6_skipped", 0), nv4=stats.get("non_ipv4", 0),
            du=stats.get("dns_unparsed", 0)))
    hdr = f'{"rank":>4} {"score":>5} {"src":<15} {"dst":<22} {"name":<32} {"n":>4} {"median_s":>8} ' \
          f'{"cv":>5} {"jitter%":>7} {"skew":>5} {"size_disp":>9}  first -> last (UTC)'
    print(hdr)
    for i, r in enumerate(rows[:args.top], 1):
        sd = f'{r["size_disp"]:.2f}' if r["size_disp"] is not None else "-"
        print(f'{i:>4} {r["score"]:5.2f} {r["src"]:<15} {r["dst"][:22]:<22} {r["name"][:32]:<32} {r["n"]:>4} '
              f'{r["median_s"]:8.1f} {r["cv"]:5.2f} {r["jitter_pct"]:7.1f} {r["skew"]:5.2f} {sd:>9}  '
              f'{iso(r["first"])} -> {iso(r["last"])}')

    if args.show:
        if 1 <= args.show <= len(rows):
            r = rows[args.show - 1]
            print(f'\n# intervals for rank {args.show}: {r["src"]} -> {r["dst"]} ({r["name"]}), '
                  f'{len(r["intervals"])} intervals, min {min(r["intervals"]):.1f}s max {max(r["intervals"]):.1f}s')
            print(histogram(r["intervals"]))
        else:
            print(f"# rank {args.show} does not exist")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["rank", "score", "src", "dst", "name", "n", "median_s", "mean_s", "cv", "jitter_pct",
                        "skew", "size_disp", "first_utc", "last_utc"])
            for i, r in enumerate(rows, 1):
                w.writerow([i, f'{r["score"]:.3f}', r["src"], r["dst"], r["name"], r["n"], f'{r["median_s"]:.2f}',
                            f'{r["mean_s"]:.2f}', f'{r["cv"]:.3f}', f'{r["jitter_pct"]:.1f}', f'{r["skew"]:.3f}',
                            "" if r["size_disp"] is None else f'{r["size_disp"]:.3f}', iso(r["first"]),
                            iso(r["last"])])
        print(f"# wrote {len(rows)} rows to {args.csv}")


if __name__ == "__main__":
    main()

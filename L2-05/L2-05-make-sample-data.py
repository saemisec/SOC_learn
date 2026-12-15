#!/usr/bin/env python3
"""
L2-05 : Network forensics - build the constructed evidence set of incident INC-2027-005.

What it writes (default: ./L2-05-INC-2027-005-evidence/):
  zeek/conn.log zeek/dns.log zeek/ssl.log zeek/http.log zeek/files.log zeek/ssh.log
      Zeek-style JSON lines, "ts" as epoch float (the Zeek JSON writer default).
  flows/mikrotik-flows.csv
      MikroTik IPFIX records of the same night in the CSV layout of L2-05-flow-report.sh:
      ts_start,ts_end,duration_s,proto,src_ip,src_port,dst_ip,dst_port,tcp_flags,packets,bytes,in_if,out_if,exporter
  SHA256SUMS
      sha256 of every file above (register the set with L2-01-New-EvidenceItem.ps1 like any evidence).

The data is CONSTRUCTED for training, not captured from a live lab.
Everything the chapter quotes (schedules, sizes, counts, fixed uids and ports, totals) is deterministic.
Only filler values come from a seeded RNG (uids of filler records, DNS client ports, hex payload labels,
DNS transaction ids, community_id follows from the 5-tuple). A rerun gives byte-identical files.

The story (chapter L2-05 section 4):
  - 2027-02-04 06:12:03Z  Wazuh agent session SRV-LNX01 -> 10.10.10.50:1514 starts; it ends 21:47:31Z.
  - 21:44:12Z  SSH 10.10.99.23 -> SRV-LNX01:22, auth success, 2848.611 s.
  - 21:49:05Z  HTTP GET http://10.10.99.23:8080/sync.tar.gz, curl/8.5.0, 1,843,771 bytes.
  - 21:52:10Z  TLS beacon to 10.10.99.23:443 (SNI api.pkg-mirror-cdn.test), 104 beacons, sleep 300 s, jitter
               +-30 s from a fixed 11-step pattern; DNS TTL 60 -> one A lookup before every beacon.
  - 02:06:40Z  beacon with a bigger answer (tasking); 02:07:02Z DNS TXT tunnel: 615 queries, one every 0.52 s,
               *.s7.t.cdn-telemetry-sync.test, SRV-LNX01 -> DC01, DC01 -> 10.10.99.41 (delegated NS).
  - 03:07:22Z  beacon with a bigger answer (tasking); 03:12:40Z HTTPS upload: 12 chunks every 218 s to
               10.10.99.41:443 (SNI upload.files-share-cdn.test), 11 x 5 MiB + 1 x 3 MiB of data.
  - 03:40:12Z-03:43:55Z  Zeek on so01 restarted: no Zeek record starts in this window (flows still exist).
  - MikroTik traffic-flow: active timeout 1m, inactive 15s, exporter 10.10.10.1, unidirectional records,
    only routed traffic (LAN <-> attacker segment) and router-originated traffic (output chain).

Usage (ANL01 or any host with Python 3.8+, standard library only):
  python3 L2-05-make-sample-data.py
  python3 L2-05-make-sample-data.py -o /cases/INC-2027-005/evidence/sample
Not executed in the writing environment: compare your SHA256SUMS run-to-run, not with a published value.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
import random
import struct
from datetime import datetime, timezone

SEED = 20270205
SRV, DC, WAZUH, MT = "10.10.10.30", "10.10.10.10", "10.10.10.50", "10.10.10.1"
WS01, WS02 = "10.10.10.21", "10.10.10.22"
C2, EXF = "10.10.99.23", "10.10.99.41"
C2_SNI, EXF_SNI = "api.pkg-mirror-cdn.test", "upload.files-share-cdn.test"
TUN_ZONE = "t.cdn-telemetry-sync.test"
HOME = ipaddress.ip_network("10.10.10.0/24")
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# fixed identifiers quoted in the chapter
UID = {
    "agent": "CqN8vW2xLr5Tb0YhKd", "ssh": "CmZ7pQ1sVe4Rk9LwXa", "http": "CbT5nH8kPw2Jx6QzRf",
    "beacon0": "CjR2wY7tLq9Kv3NbHs", "beacon47": "CxV6mL3qTz8Rw1PdJe", "beacon63": "CfK9tB4nWq2Xs7LmVy",
}
CHUNK_UIDS = ["CsHk4Tq9WnR2bX7eLp", "CwL8rT2kQv6Nz3YbMd", "CpX3mR7tVb1Kq8WzLs", "CkT6wN9pRz4Lv2QxBh",
              "CnB2vQ8kTx5Rm9LwPz", "CrW7tL3nXq6Kb1VzMp", "CtQ5kZ9wLm2Rx8NbVd", "CvN3pX6tRk9Lw2QzBm",
              "CyR8mT2wNq5Lx7KbVp", "CzK4tW9nRq3Lm6XbPv", "CdL7wQ2tNz8Rk5XmBv", "CgT9nR4wLq1Kx6VzMb"]
FUID = "FhR3kT8wLq2Nz6XbVm"
CHUNK_PORTS = [47122, 47136, 47158, 47171, 47190, 47206, 47219, 47233, 47250, 47264, 47281, 47297]


def T(s):
    fmt = "%Y-%m-%dT%H:%M:%S.%f" if "." in s else "%Y-%m-%dT%H:%M:%S"
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()


def iso_ms(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


GAP = (T("2027-02-05T03:40:12"), T("2027-02-05T03:43:55"))


def beacon_interval(i):
    """fixed jitter pattern: 270,312,288,330,306,282,324,300,276,318,294 (mean 300, repeats every 11)"""
    return 300 + 6 * (((7 * i) % 11) - 5)


def beacon_port(i):
    return 40000 + (i * 7919) % 20000


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.conn, self.dns, self.ssl, self.http, self.files, self.ssh, self.flows = [], [], [], [], [], [], []
        self.used_ports = set(CHUNK_PORTS) | {beacon_port(i) for i in range(200)} | {41022, 50214, 44871}

    def uid(self):
        return "C" + "".join(self.r.choice(B62) for _ in range(17))

    def eport(self):
        while True:
            p = self.r.randint(32768, 60999)
            if p not in self.used_ports:
                self.used_ports.add(p)
                return p

    @staticmethod
    def community_id(saddr, daddr, sport, dport, proto, seed=0):
        """Community ID v1, IPv4 TCP/UDP (spec: github.com/corelight/community-id-spec)."""
        s, d = ipaddress.ip_address(saddr).packed, ipaddress.ip_address(daddr).packed
        if (s, sport) > (d, dport):
            s, d, sport, dport = d, s, dport, sport
        blob = struct.pack("!H", seed) + s + d + struct.pack("!BB", proto, 0) + struct.pack("!HH", sport, dport)
        return "1:" + base64.b64encode(hashlib.sha1(blob).digest()).decode()

    @staticmethod
    def in_gap(ts):
        return GAP[0] <= ts < GAP[1]

    def tcp(self, ts, o, op, r, rp, dur, ob, rb, service=None, uid=None, state="SF", history="ShADadFf",
            flow=True, mss=1448):
        uid = uid or self.uid()
        opk = ob // mss + max(2, (rb // mss) // 2) + 3
        rpk = rb // mss + max(2, (ob // mss) // 2) + 2
        oip, rip = ob + 52 * opk, rb + 52 * rpk
        if not self.in_gap(ts):
            rec = {"ts": round(ts, 6), "uid": uid, "id.orig_h": o, "id.orig_p": op, "id.resp_h": r,
                   "id.resp_p": rp, "proto": "tcp"}
            if service:
                rec["service"] = service
            rec.update({"duration": round(dur, 6), "orig_bytes": ob, "resp_bytes": rb, "conn_state": state,
                        "local_orig": ipaddress.ip_address(o) in HOME, "local_resp": ipaddress.ip_address(r) in HOME,
                        "missed_bytes": 0, "history": history, "orig_pkts": opk, "orig_ip_bytes": oip,
                        "resp_pkts": rpk, "resp_ip_bytes": rip, "community_id": self.community_id(o, r, op, rp, 6)})
            self.conn.append(rec)
        if flow:
            self.flow(ts, dur, 6, o, op, r, rp, "SAPF", opk, oip)
            self.flow(ts + 0.0005, dur - 0.001, 6, r, rp, o, op, "SAPF", rpk, rip)
        return uid

    def udp(self, ts, o, op, r, rp, dur, ob, rb, service=None, flow=False):
        uid = self.uid()
        if not self.in_gap(ts):
            rec = {"ts": round(ts, 6), "uid": uid, "id.orig_h": o, "id.orig_p": op, "id.resp_h": r,
                   "id.resp_p": rp, "proto": "udp"}
            if service:
                rec["service"] = service
            rec.update({"duration": round(dur, 6), "orig_bytes": ob, "resp_bytes": rb, "conn_state": "SF",
                        "local_orig": ipaddress.ip_address(o) in HOME, "local_resp": ipaddress.ip_address(r) in HOME,
                        "missed_bytes": 0, "history": "Dd", "orig_pkts": 1, "orig_ip_bytes": ob + 28,
                        "resp_pkts": 1, "resp_ip_bytes": rb + 28, "community_id": self.community_id(o, r, op, rp, 17)})
            self.conn.append(rec)
        if flow:
            self.flow(ts, dur, 17, o, op, r, rp, "", 1, ob + 28)
            self.flow(ts + dur, 0.0, 17, r, rp, o, op, "", 1, rb + 28)
        return uid

    def flow(self, ts, dur, proto, s, sp, d, dp, flags, pkts, byts):
        """MikroTik IPFIX: routed (LAN<->attacker) or router-originated only; active timeout 60 s."""
        s_home, d_home = ipaddress.ip_address(s) in HOME, ipaddress.ip_address(d) in HOME
        if s == MT:
            in_if, out_if = 0, 2
        elif s_home and not d_home:
            in_if, out_if = 2, 3
        elif d_home and not s_home:
            in_if, out_if = 3, 2
        else:
            return  # east-west inside 10.10.10.0/24 never crosses the router
        if dur <= 60:
            self.flows.append([ts, ts + dur, proto, s, sp, d, dp, flags, pkts, byts, in_if, out_if])
            return
        n = int(dur // 60) + 1
        for i in range(n):
            a = ts + 60 * i
            b = min(ts + dur, a + 60)
            frac = (b - a) / dur
            fl = flags if i in (0, n - 1) else "AP"
            self.flows.append([a, b, proto, s, sp, d, dp, fl, max(1, int(pkts * frac)), max(52, int(byts * frac)),
                               in_if, out_if])

    def dns_q(self, ts, client, server, q, qtype, answers, ttl, rd=True, rtt=0.0012, flow=False):
        cport = self.eport()
        qlen = len(q) + 18
        rlen = qlen + sum(len(a) + 16 for a in answers)
        uid = self.udp(ts, client, cport, server, 53, rtt, qlen, rlen, "dns", flow=flow)
        if not self.in_gap(ts):
            self.dns.append({"ts": round(ts, 6), "uid": uid, "id.orig_h": client, "id.orig_p": cport,
                             "id.resp_h": server, "id.resp_p": 53, "proto": "udp",
                             "trans_id": self.r.randint(1, 65535), "rtt": rtt, "query": q, "qclass": 1,
                             "qclass_name": "C_INTERNET", "qtype": qtype, "qtype_name": {1: "A", 16: "TXT"}[qtype],
                             "rcode": 0, "rcode_name": "NOERROR", "AA": not rd, "TC": False, "RD": rd, "RA": rd,
                             "Z": 0, "answers": answers, "TTLs": [float(ttl)] * len(answers), "rejected": False})


def build(outdir):
    g = Gen(SEED)
    START, END = T("2027-02-04T21:00:00"), T("2027-02-05T06:30:00")

    # 0. background (east-west, Zeek only): WS01/WS02 -> DC01 DNS every 240 s, chrony SRV-LNX01 -> DC01 every 1024 s
    names = ["dc01.corp.internal", "_ldap._tcp.dc._msdcs.corp.internal", "wazuh.corp.internal",
             "ws01.corp.internal", "ws02.corp.internal", "srv-lnx01.corp.internal"]
    ips = [DC, DC, WAZUH, WS01, WS02, SRV]
    k = 0
    while START + 13.4 + 240 * k < END:
        g.dns_q(START + 13.4 + 240 * k, WS01 if k % 2 == 0 else WS02, DC, names[k % 6], 1, [ips[k % 6]], 3600,
                rtt=0.0008)
        k += 1
    k = 0
    while START + 41.0 + 1024 * k < END:
        g.udp(START + 41.0 + 1024 * k, SRV, 123, DC, 123, 0.0009, 48, 48, "ntp")
        k += 1

    # 1. Wazuh agent session (logged when it ENDS; ts = its start)
    a0, a1 = T("2027-02-04T06:12:03.118442"), T("2027-02-04T21:47:31.402881")
    g.tcp(a0, SRV, 41022, WAZUH, 1514, a1 - a0, 18442310, 2104552, uid=UID["agent"], flow=False)

    # 2. inbound SSH (routed: flows exist)
    s_ts = T("2027-02-04T21:44:12.304117")
    g.tcp(s_ts, C2, 50214, SRV, 22, 2848.611, 48212, 412880, "ssh", uid=UID["ssh"])
    g.ssh.append({"ts": round(s_ts, 6), "uid": UID["ssh"], "id.orig_h": C2, "id.orig_p": 50214, "id.resp_h": SRV,
                  "id.resp_p": 22, "version": 2, "auth_success": True, "auth_attempts": 1, "direction": "INBOUND",
                  "client": "SSH-2.0-OpenSSH_9.9p1 Debian-1", "server": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
                  "cipher_alg": "chacha20-poly1305@openssh.com", "mac_alg": "umac-64-etm@openssh.com",
                  "compression_alg": "none", "kex_alg": "mlkem768x25519-sha256", "host_key_alg": "ssh-ed25519"})

    # 3. tool download over clear-text HTTP
    h_ts, body = T("2027-02-04T21:49:05.771020"), 1843771
    g.tcp(h_ts, SRV, 44871, C2, 8080, 1.902, 96, body + 211, "http", uid=UID["http"])
    g.http.append({"ts": round(h_ts + 0.0011, 6), "uid": UID["http"], "id.orig_h": SRV, "id.orig_p": 44871,
                   "id.resp_h": C2, "id.resp_p": 8080, "trans_depth": 1, "method": "GET", "host": "10.10.99.23:8080",
                   "uri": "/sync.tar.gz", "version": "1.1", "user_agent": "curl/8.5.0", "request_body_len": 0,
                   "response_body_len": body, "status_code": 200, "status_msg": "OK", "tags": [],
                   "resp_fuids": [FUID], "resp_mime_types": ["application/x-gzip"]})
    g.files.append({"ts": round(h_ts + 0.0042, 6), "fuid": FUID, "uid": UID["http"], "id.orig_h": SRV,
                    "id.orig_p": 44871, "id.resp_h": C2, "id.resp_p": 8080, "source": "HTTP", "depth": 0,
                    "analyzers": ["MD5", "SHA1", "SHA256"], "mime_type": "application/x-gzip", "duration": 1.8951,
                    "is_orig": False, "seen_bytes": body, "total_bytes": body, "missing_bytes": 0,
                    "overflow_bytes": 0, "timedout": False, "md5": "5d1b0f6c8e2a4b7d9c3e1f0a2b4c6d8e",
                    "sha1": "8c2e4a6b8d0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c",
                    "sha256": "3b7e1c9a5d2f48e06a1c7b3d9e5f2a8c4b6d0e2f7a9c1b3d5e7f9a2c4e6b8d0f"})

    def resolve(ts, name, ip):
        """TTL 60 < every sleep: SRV-LNX01 asks DC01 before each connection, DC01 asks the NS 10.10.99.41."""
        g.dns_q(ts, SRV, DC, name, 1, [ip], 60, rtt=0.0021)
        g.dns_q(ts + 0.0003, DC, EXF, name, 1, [ip], 60, rd=False, rtt=0.0014, flow=True)

    # 4. beacon
    tasks = {1: (6120, None), 47: (9876, UID["beacon47"]), 63: (11204, UID["beacon63"])}
    bt, i = T("2027-02-04T21:52:10.448210"), 0
    while bt < END:
        resolve(bt - 0.004, C2_SNI, C2)
        rb, fixed_uid = tasks.get(i, (4310, None))
        if i == 0:
            fixed_uid = UID["beacon0"]
        u = g.tcp(bt, SRV, beacon_port(i), C2, 443, 0.24, 912, rb, "ssl", uid=fixed_uid)
        if not g.in_gap(bt):
            g.ssl.append({"ts": round(bt + 0.0009, 6), "uid": u, "id.orig_h": SRV, "id.orig_p": beacon_port(i),
                          "id.resp_h": C2, "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_256_GCM_SHA384",
                          "curve": "x25519", "server_name": C2_SNI, "resumed": False, "established": True})
        bt += beacon_interval(i)
        i += 1

    # 5. DNS TXT tunnel: 615 queries, 0.52 s apart, 30 bytes of encrypted-looking data per query (hex)
    qt = T("2027-02-05T02:07:02.219554")
    for seq in range(615):
        label = "".join(g.r.choice("0123456789abcdef") for _ in range(60))
        q = f"{label}.{seq:04x}.s7.{TUN_ZONE}"
        g.dns_q(qt, SRV, DC, q, 16, ["TXT 2 ok"], 0, rtt=0.0031)
        g.dns_q(qt + 0.0004, DC, EXF, q, 16, ["TXT 2 ok"], 0, rd=False, rtt=0.0017, flow=True)
        qt += 0.52

    # 6. HTTPS upload: 12 chunks, 218 s apart (CHR free licence 1 Mbit/s -> ~43 s per 5 MiB)
    c0 = T("2027-02-05T03:12:40.902114")
    for k in range(12):
        data = 5 * 1024 * 1024 if k < 11 else 3 * 1024 * 1024
        ob = data + (data // 16384 + 1) * 22 + 1630          # + TLS record overhead + handshake + HTTP headers
        dur = 43.118 if k < 11 else 25.904
        ct = c0 + 218 * k
        resolve(ct - 0.004, EXF_SNI, EXF)
        u = g.tcp(ct, SRV, CHUNK_PORTS[k], EXF, 443, dur, ob, 4388, "ssl", uid=CHUNK_UIDS[k])
        if not g.in_gap(ct):
            g.ssl.append({"ts": round(ct + 0.0011, 6), "uid": u, "id.orig_h": SRV, "id.orig_p": CHUNK_PORTS[k],
                          "id.resp_h": EXF, "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_256_GCM_SHA384",
                          "curve": "x25519", "server_name": EXF_SNI, "resumed": False, "established": True})

    # 7. router's own traffic (output chain): syslog heartbeat to Wazuh every 5 min (flows only)
    k = 0
    while START + 60 + 300 * k < END:
        g.flow(START + 60 + 300 * k, 0.0, 17, MT, 514, WAZUH, 514, "", 1, 112)
        k += 1

    write(outdir, g)


def write(outdir, g):
    zdir, fdir = os.path.join(outdir, "zeek"), os.path.join(outdir, "flows")
    os.makedirs(zdir, exist_ok=True)
    os.makedirs(fdir, exist_ok=True)
    written = []
    for name, rows in (("conn", g.conn), ("dns", g.dns), ("ssl", g.ssl), ("http", g.http), ("files", g.files),
                       ("ssh", g.ssh)):
        path = os.path.join(zdir, f"{name}.log")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for rec in sorted(rows, key=lambda x: x["ts"]):
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
        written.append(path)
    path = os.path.join(fdir, "mikrotik-flows.csv")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("ts_start,ts_end,duration_s,proto,src_ip,src_port,dst_ip,dst_port,tcp_flags,packets,bytes,"
                 "in_if,out_if,exporter\n")
        for a, b, pr, s, sp, d, dp, fl, pk, by, i, o in sorted(g.flows, key=lambda x: (x[0], x[3])):
            fh.write(f"{iso_ms(a)},{iso_ms(b)},{b - a:.3f},{'TCP' if pr == 6 else 'UDP'},{s},{sp},{d},{dp},"
                     f"{fl or '-'},{pk},{by},{i},{o},{MT}\n")
    written.append(path)
    with open(os.path.join(outdir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        for p in written:
            with open(p, "rb") as f:
                fh.write(f"{hashlib.sha256(f.read()).hexdigest()}  {os.path.relpath(p, outdir).replace(os.sep, '/')}\n")
    for p in written:
        with open(p, encoding="utf-8") as f:
            print(f"{sum(1 for _ in f):7d} lines  {os.path.relpath(p, outdir)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Build the constructed INC-2027-005 evidence set (chapter L2-05).")
    ap.add_argument("-o", "--outdir", default="L2-05-INC-2027-005-evidence")
    build(ap.parse_args().outdir)

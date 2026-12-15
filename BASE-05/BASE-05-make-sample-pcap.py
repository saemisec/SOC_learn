#!/usr/bin/env python3
"""
BASE-05 : Traffic analysis for security
Build the synthetic scenario PCAP for the chapter (section 4), with no third-party packages.

WHAT IT BUILDS
  Two hours of LAN traffic seen by the Security Onion sniffing port, 2026-12-15 09:00:00Z to 11:00:00Z
  (12:30 to 14:30 Tehran time, UTC+03:30):
    - normal web browsing from WS01 (10.10.10.21) and WS02 (10.10.10.22): DNS to DC01, then TLS 1.3
    - Wazuh agent keepalives from DC01, WS01, WS02 and SRV-LNX01 to 10.10.10.50:1514 (long-lived TCP)
    - a benign "backup agent" on SRV-LNX01 (10.10.10.30) that checks in every 300 s exactly
    - one host that downloads a script over plain HTTP and then beacons over TLS 1.2 to a lab domain
      with a 60 s sleep and 20 % jitter, served by the isolated attacker host 10.10.99.5
  The answer to the scenario is inside this file. Solve the scenario before you read the code below the
  "SCENARIO GROUND TRUTH" marker.

  Public-looking servers use the documentation ranges 203.0.113.0/24 and 198.51.100.0/24 (RFC 5737).
  Real domain names are paired with those fake addresses on purpose; the PCAP is synthetic.
  TLS payloads after the handshake are random bytes. Nothing in the PCAP is executable.
  The certificate in the TLS 1.2 handshake is a hand-built DER structure with a random key and a random
  signature. It parses in Wireshark but it does not validate, which is fine for a self-signed lab cert.

USAGE
  python3 BASE-05-make-sample-pcap.py                         # writes BASE-05-sample-beacon.pcap
  python3 BASE-05-make-sample-pcap.py -o /tmp/x.pcap --seed 7 # another, equally valid variant

  Same seed = byte-identical output. The chapter text was written against the default seed (20261215).

OUTPUT
  Classic libpcap, linktype 1 (Ethernet), microsecond timestamps. Opens in Wireshark, tshark, Zeek,
  Suricata (-r) and in BASE-05-beacon-detect.py.

Requirements: Python 3.9 or newer (uses random.randbytes). Standard library only.

NOT EXECUTED BY THE AUTHOR. This file was written and reviewed by hand in an environment where scripts
could not be run (Dec 2026). Before you use it in the scenario:
  1. run it, 2. open the output in Wireshark 4.6 / 5.0 and apply the filter  _ws.malformed || _ws.expert.severity == error
  3. expect zero packets. Anything else is a bug in this generator; fix it before you trust the scenario.
"""

import argparse
import hashlib
import random
import struct
from datetime import datetime, timezone

LINKTYPE_ETHERNET = 1
START = int(datetime(2026, 12, 15, 9, 0, 0, tzinfo=timezone.utc).timestamp())
END = START + 2 * 3600

# --- lab addressing (from the project instruction and BASE-02 / BASE-04) ---------------------------
DC01 = "10.10.10.10"
WS01 = "10.10.10.21"
WS02 = "10.10.10.22"
SRV_LNX01 = "10.10.10.30"
WAZUH = "10.10.10.50"
GATEWAY = "10.10.10.1"          # MikroTik LAN address, as assumed in BASE-04
ATTACKER = "10.10.99.5"

MACS = {
    DC01: "00:15:5d:0a:0a:0a",
    WS01: "00:15:5d:0a:0a:15",
    WS02: "00:15:5d:0a:0a:16",
    SRV_LNX01: "00:15:5d:0a:0a:1e",
    WAZUH: "00:15:5d:0a:0a:32",
    GATEWAY: "4c:5e:0c:10:10:01",
}

LAB_DOMAIN = "cdn-metrics-sync.test"
BACKUP_DOMAIN = "telemetry.backup-vendor.example"

DOMAINS = {
    "www.bing.com": "203.0.113.10",
    "login.microsoftonline.com": "203.0.113.11",
    "outlook.office.com": "203.0.113.12",
    "teams.microsoft.com": "203.0.113.13",
    "www.google.com": "198.51.100.20",
    "github.com": "198.51.100.21",
    "en.wikipedia.org": "198.51.100.22",
    "cdn.jsdelivr.net": "198.51.100.23",
    BACKUP_DOMAIN: "203.0.113.80",
    LAB_DOMAIN: ATTACKER,
}
BROWSING = ["www.bing.com", "login.microsoftonline.com", "outlook.office.com", "teams.microsoft.com",
            "www.google.com", "github.com", "en.wikipedia.org", "cdn.jsdelivr.net"]
BROWSING_WEIGHTS = [10, 6, 9, 8, 7, 4, 3, 5]


# ================================== low-level packet builders ======================================

def mac_bytes(mac):
    return bytes(int(x, 16) for x in mac.split(":"))


def ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def on_lan(ip):
    return ip.startswith("10.10.10.")


def l2_dst(dst_ip):
    return MACS[dst_ip] if on_lan(dst_ip) else MACS[GATEWAY]


def l2_src(src_ip):
    return MACS[src_ip] if on_lan(src_ip) else MACS[GATEWAY]


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


class IPState:
    """Per-host IP identification counter and TTL (Windows 128, Linux 64, router hop -1)."""

    def __init__(self):
        self.ident = {}

    def next_id(self, src):
        v = self.ident.get(src, random.randint(1000, 60000))
        self.ident[src] = (v + 1) & 0xFFFF
        return v


IPS = IPState()


def ttl_for(src):
    if src in (SRV_LNX01, WAZUH):
        return 64
    if src == ATTACKER:
        return 63            # Linux attacker host, one router hop (MikroTik) away
    if on_lan(src):
        return 128
    return 116               # an internet server some hops away


def ipv4(src, dst, proto, payload):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, IPS.next_id(src), 0x4000, ttl_for(src), proto, 0,
                      ip_bytes(src), ip_bytes(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + payload


def ether(src_ip, dst_ip, ip_packet):
    return mac_bytes(l2_dst(dst_ip)) + mac_bytes(l2_src(src_ip)) + b"\x08\x00" + ip_packet


def udp(src, sport, dst, dport, payload):
    length = 8 + len(payload)
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 17, length)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(pseudo + hdr + payload) or 0xFFFF
    hdr = struct.pack("!HHHH", sport, dport, length, csum)
    return ether(src, dst, ipv4(src, dst, 17, hdr + payload))


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def tcp(src, sport, dst, dport, seq, ack, flags, payload=b"", window=64240, syn_opts=False):
    opts = b""
    if syn_opts:
        # MSS 1460, NOP, window scale 8, NOP, NOP, SACK permitted
        opts = b"\x02\x04\x05\xb4" + b"\x01" + b"\x03\x03\x08" + b"\x01\x01" + b"\x04\x02"
    off = (20 + len(opts)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off << 4, flags,
                      window, 0, 0) + opts
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    csum = checksum(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
    return ether(src, dst, ipv4(src, dst, 6, hdr + payload))


class Capture:
    def __init__(self):
        self.packets = []

    def add(self, ts, frame):
        if START <= ts < END:
            self.packets.append((ts, frame))

    def write(self, path):
        self.packets.sort(key=lambda p: p[0])
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
            for ts, frame in self.packets:
                sec = int(ts)
                usec = int(round((ts - sec) * 1_000_000))
                if usec >= 1_000_000:
                    sec, usec = sec + 1, usec - 1_000_000
                f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
                f.write(frame)
        return len(self.packets)


class TcpConn:
    """A TCP connection that writes realistic packets into the capture."""

    MSS = 1460

    def __init__(self, cap, client, cport, server, sport, rtt):
        self.cap, self.c, self.cp, self.s, self.sp, self.rtt = cap, client, cport, server, sport, rtt
        self.cseq = random.randint(1, 2**32 - 1)
        self.sseq = random.randint(1, 2**32 - 1)

    def open(self, t):
        self.cap.add(t, tcp(self.c, self.cp, self.s, self.sp, self.cseq, 0, SYN, window=64240, syn_opts=True))
        self.cseq += 1
        t += self.rtt / 2
        self.cap.add(t, tcp(self.s, self.sp, self.c, self.cp, self.sseq, self.cseq, SYN | ACK, window=64240,
                            syn_opts=True))
        self.sseq += 1
        t += self.rtt / 2
        self.cap.add(t, tcp(self.c, self.cp, self.s, self.sp, self.cseq, self.sseq, ACK, window=1026))
        return t + 0.0002

    def send(self, t, from_client, data):
        """Send data in MSS-sized segments; the peer ACKs once at the end. Returns the time after the ACK."""
        for i in range(0, len(data), self.MSS):
            chunk = data[i:i + self.MSS]
            last = i + self.MSS >= len(data)
            flags = ACK | (PSH if last else 0)
            if from_client:
                self.cap.add(t, tcp(self.c, self.cp, self.s, self.sp, self.cseq, self.sseq, flags, chunk, 1026))
                self.cseq += len(chunk)
            else:
                self.cap.add(t, tcp(self.s, self.sp, self.c, self.cp, self.sseq, self.cseq, flags, chunk, 501))
                self.sseq += len(chunk)
            t += 0.00008
        t += self.rtt / 2
        if from_client:
            self.cap.add(t, tcp(self.s, self.sp, self.c, self.cp, self.sseq, self.cseq, ACK, window=501))
        else:
            self.cap.add(t, tcp(self.c, self.cp, self.s, self.sp, self.cseq, self.sseq, ACK, window=1026))
        return t + 0.0001

    def close(self, t, client_first=True):
        if client_first:
            a, ap, b, bp = self.c, self.cp, self.s, self.sp
            aseq, bseq = self.cseq, self.sseq
        else:
            a, ap, b, bp = self.s, self.sp, self.c, self.cp
            aseq, bseq = self.sseq, self.cseq
        self.cap.add(t, tcp(a, ap, b, bp, aseq, bseq, FIN | ACK))
        t += self.rtt / 2
        self.cap.add(t, tcp(b, bp, a, ap, bseq, aseq + 1, FIN | ACK))
        t += self.rtt / 2
        self.cap.add(t, tcp(a, ap, b, bp, aseq + 1, bseq + 1, ACK))
        return t


# ================================== DNS ===========================================================

def dns_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(txid, name, qtype=1):
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(txid, name, ip, ttl):
    q = dns_name(name) + struct.pack("!HH", 1, 1)
    ans = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + ip_bytes(ip)
    return struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + q + ans


class Resolver:
    """Client-side DNS cache: a host only asks DC01 again after the TTL has expired."""

    def __init__(self, cap, os_kind):
        self.cap, self.os_kind, self.cache = cap, os_kind, {}

    def resolve(self, t, host, name, ttl=300, use_cache=True):
        if use_cache and self.cache.get(name, 0) > t:
            return t
        sport = random.randint(49152, 65535) if self.os_kind == "windows" else random.randint(32768, 60999)
        txid = random.randint(0, 0xFFFF)
        self.cap.add(t, udp(host, sport, DC01, 53, dns_query(txid, name)))
        t += random.uniform(0.0008, 0.004)
        self.cap.add(t, udp(DC01, 53, host, sport, dns_response(txid, name, DOMAINS[name], ttl)))
        self.cache[name] = t + ttl
        return t + 0.0003


# ================================== TLS ===========================================================

GREASE = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA]


def ext(etype, body):
    return struct.pack("!HH", etype, len(body)) + body


def u16list(values):
    body = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(body)) + body


def sni_ext(name):
    n = name.encode()
    entry = b"\x00" + struct.pack("!H", len(n)) + n
    return ext(0x0000, struct.pack("!H", len(entry)) + entry)


def alpn_ext(protos):
    body = b"".join(bytes([len(p)]) + p.encode() for p in protos)
    return ext(0x0010, struct.pack("!H", len(body)) + body)


def handshake(htype, body):
    return bytes([htype]) + struct.pack("!I", len(body))[1:] + body


def record(ctype, body, version=0x0303):
    return struct.pack("!BHH", ctype, version, len(body)) + body


def client_hello(profile, sni):
    """Three client stacks, each with a stable cipher list and extension set (so JA4 stays stable)."""
    rnd = random.randbytes(32)
    sid = random.randbytes(32)
    if profile == "browser":
        g1, g2 = random.sample(GREASE, 2)
        ciphers = [g1, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
                   0x009C, 0x009D, 0x002F, 0x0035]
        exts = [
            sni_ext(sni),
            ext(0x0017, b""),
            ext(0xFF01, b"\x00"),
            ext(0x000A, u16list([g1, 0x001D, 0x0017, 0x0018])),
            ext(0x000B, b"\x01\x00"),
            ext(0x0023, b""),
            alpn_ext(["h2", "http/1.1"]),
            ext(0x0005, b"\x01\x00\x00\x00\x00"),
            ext(0x000D, u16list([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
            ext(0x0012, b""),
            ext(0x0033, struct.pack("!H", 2 + 2 + 32) + struct.pack("!HH", 0x001D, 32) + random.randbytes(32)),
            ext(0x002D, b"\x01\x01"),
            ext(0x002B, b"\x06" + struct.pack("!HHH", g2, 0x0304, 0x0303)),
            ext(0x001B, b"\x02\x00\x02"),
        ]
        # Chromium-based browsers permute the extension order on every connection (since Chrome 110).
        random.shuffle(exts)
        exts = [ext(g2, b"")] + exts + [ext(g1, b"\x00")]
    elif profile == "schannel12":
        # A Windows .NET Framework client forced to TLS 1.2 (PowerShell 5.1 with Tls12). No ALPN.
        ciphers = [0xC02C, 0xC02B, 0xC030, 0xC02F, 0xC024, 0xC023, 0xC028, 0xC027, 0xC00A, 0xC009, 0xC014,
                   0xC013, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x000A]
        exts = [
            sni_ext(sni),
            ext(0x0005, b"\x01\x00\x00\x00\x00"),
            ext(0x000A, u16list([0x001D, 0x0017, 0x0018])),
            ext(0x000B, b"\x01\x00"),
            ext(0x000D, u16list([0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202,
                                 0x0601, 0x0603])),
            ext(0x0023, b""),
            ext(0x0017, b""),
            ext(0xFF01, b"\x00"),
        ]
    elif profile == "openssl":
        # A Linux agent built on OpenSSL 3 / libcurl, HTTP/1.1 only.
        ciphers = [0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0x009F, 0xCCA9, 0xCCA8, 0xCCAA, 0xC02B, 0xC02F, 0x009E,
                   0xC024, 0xC028, 0x006B, 0xC023, 0xC027, 0x0067, 0xC00A, 0xC014, 0x0039, 0xC009, 0xC013, 0x0033,
                   0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x00FF]
        exts = [
            sni_ext(sni),
            ext(0x000B, b"\x03\x00\x01\x02"),
            ext(0x000A, u16list([0x001D, 0x0017, 0x001E, 0x0019, 0x0018])),
            ext(0x0023, b""),
            ext(0x0016, b""),
            ext(0x0017, b""),
            ext(0x000D, u16list([0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
                                 0x0601])),
            ext(0x002B, b"\x04" + struct.pack("!HH", 0x0304, 0x0303)),
            ext(0x002D, b"\x01\x01"),
            ext(0x0033, struct.pack("!H", 2 + 2 + 32) + struct.pack("!HH", 0x001D, 32) + random.randbytes(32)),
            alpn_ext(["http/1.1"]),
        ]
    else:
        raise ValueError(profile)
    body = struct.pack("!H", 0x0303) + rnd + bytes([len(sid)]) + sid
    body += u16list(ciphers) + b"\x01\x00"
    ext_bytes = b"".join(exts)
    body += struct.pack("!H", len(ext_bytes)) + ext_bytes
    return record(0x16, handshake(1, body), version=0x0301), sid


def server_hello_13(sid, cipher=0x1301):
    exts = ext(0x002B, b"\x03\x04") + ext(0x0033, struct.pack("!HH", 0x001D, 32) + random.randbytes(32))
    body = struct.pack("!H", 0x0303) + random.randbytes(32) + bytes([len(sid)]) + sid
    body += struct.pack("!HB", cipher, 0) + struct.pack("!H", len(exts)) + exts
    flight = record(0x16, handshake(2, body))
    flight += record(0x14, b"\x01")
    # EncryptedExtensions + Certificate + CertificateVerify + Finished, all encrypted in TLS 1.3
    flight += record(0x17, random.randbytes(random.randint(2600, 4200)))
    return flight


# ---- a hand-built self-signed X.509 certificate (DER) --------------------------------------------

def der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = b"\x81" + bytes([n])
    else:
        length = b"\x82" + struct.pack("!H", n)
    return bytes([tag]) + length + content


def der_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(enc)
    return der(0x06, out)


def der_int(value_bytes):
    if value_bytes[0] & 0x80:
        value_bytes = b"\x00" + value_bytes
    return der(0x02, value_bytes)


def cert_name(cn):
    return der(0x30, der(0x31, der(0x30, der_oid("2.5.4.3") + der(0x0C, cn.encode()))))


def build_cert(cn, not_before, not_after):
    sha256_rsa = der(0x30, der_oid("1.2.840.113549.1.1.11") + b"\x05\x00")
    serial = bytearray(random.randbytes(16))
    serial[0] &= 0x7F
    serial[0] |= 0x10
    modulus = bytearray(random.randbytes(256))
    modulus[0] |= 0x80
    rsa_pub = der(0x30, der_int(bytes(modulus)) + der_int(b"\x01\x00\x01"))
    spki = der(0x30, der(0x30, der_oid("1.2.840.113549.1.1.1") + b"\x05\x00") + der(0x03, b"\x00" + rsa_pub))
    san = der(0x30, der_oid("2.5.29.17") + der(0x04, der(0x30, der(0x82, cn.encode()))))
    bc = der(0x30, der_oid("2.5.29.19") + der(0x01, b"\xff") + der(0x04, der(0x30, der(0x01, b"\xff"))))
    tbs = der(0x30,
              der(0xA0, der_int(b"\x02")) +
              der_int(bytes(serial)) +
              sha256_rsa +
              cert_name(cn) +
              der(0x30, der(0x17, not_before.encode()) + der(0x17, not_after.encode())) +
              cert_name(cn) +
              spki +
              der(0xA3, der(0x30, san + bc)))
    return der(0x30, tbs + sha256_rsa + der(0x03, b"\x00" + random.randbytes(256)))


def server_flight_12(sid, cert_der):
    exts = ext(0xFF01, b"\x00") + ext(0x000B, b"\x03\x00\x01\x02") + ext(0x0017, b"")
    sh = struct.pack("!H", 0x0303) + random.randbytes(32) + bytes([len(sid)]) + sid
    sh += struct.pack("!HB", 0xC030, 0) + struct.pack("!H", len(exts)) + exts
    cert_entry = struct.pack("!I", len(cert_der))[1:] + cert_der
    cert_msg = struct.pack("!I", len(cert_entry))[1:] + cert_entry
    # ServerKeyExchange: named_curve x25519, 32-byte public key, rsa_pss_rsae_sha256 signature (random)
    ske = b"\x03" + struct.pack("!H", 0x001D) + b"\x20" + random.randbytes(32)
    ske += struct.pack("!HH", 0x0804, 256) + random.randbytes(256)
    msgs = handshake(2, sh) + handshake(11, cert_msg) + handshake(12, ske) + handshake(14, b"")
    return record(0x16, msgs)


def client_finish_12():
    cke = handshake(16, b"\x20" + random.randbytes(32))
    return record(0x16, cke) + record(0x14, b"\x01") + record(0x16, random.randbytes(40))


def server_finish_12():
    return record(0x14, b"\x01") + record(0x16, random.randbytes(40))


def app_data(size):
    """Encrypted application data, split into records of at most 16384 + 24 bytes (TLS limit is 2^14 + 2048)."""
    out = b""
    while size > 0:
        n = min(size, 16408)
        out += record(0x17, random.randbytes(n))
        size -= n
    return out


# ================================== traffic generators =============================================

def browse(cap, host, resolver, t_end):
    """Irregular human browsing: exponential gaps, bursts, different sites and sizes."""
    t = START + random.uniform(5, 90)
    while t < t_end:
        burst = random.randint(1, 4)
        for _ in range(burst):
            name = random.choices(BROWSING, BROWSING_WEIGHTS)[0]
            t = resolver.resolve(t, host, name)
            rtt = random.uniform(0.018, 0.060)
            conn = TcpConn(cap, host, random.randint(49152, 65535), DOMAINS[name], 443, rtt)
            tt = conn.open(t)
            hello, sid = client_hello("browser", name)
            tt = conn.send(tt, True, hello)
            tt = conn.send(tt, False, server_hello_13(sid))
            tt = conn.send(tt, True, record(0x14, b"\x01") + app_data(53))
            for _ in range(random.randint(1, 6)):
                tt = conn.send(tt + random.uniform(0.05, 3.0), True, app_data(random.randint(90, 900)))
                tt = conn.send(tt + random.uniform(0.01, 0.3), False, app_data(random.randint(400, 30000)))
            conn.close(tt + random.uniform(0.5, 25.0), client_first=random.random() < 0.6)
            t += random.uniform(0.05, 2.0)
        t += random.expovariate(1 / 75.0)


def wazuh_keepalive(cap, host, period=10.0):
    """Long-lived agent connection to 1514/tcp; the SYN happened before the capture window."""
    rtt = 0.0004
    conn = TcpConn(cap, host, random.randint(49152, 65535) if host != SRV_LNX01 else random.randint(32768, 60999),
                   WAZUH, 1514, rtt)
    t = START + random.uniform(0, period)
    while t < END:
        t2 = conn.send(t, True, random.randbytes(random.choice([88, 104, 120])))
        if random.random() < 0.08:  # occasional event batch
            conn.send(t2 + 0.2, True, random.randbytes(random.randint(300, 1800)))
        t += period + random.uniform(-0.003, 0.003)


def backup_agent(cap, resolver):
    """Benign, strictly periodic HTTPS check-in from SRV-LNX01 every 300 s."""
    t = START + 120.0
    while t < END:
        tt = resolver.resolve(t, SRV_LNX01, BACKUP_DOMAIN, ttl=60, use_cache=False)
        conn = TcpConn(cap, SRV_LNX01, random.randint(32768, 60999), DOMAINS[BACKUP_DOMAIN], 443, 0.042)
        tt = conn.open(tt)
        hello, sid = client_hello("openssl", BACKUP_DOMAIN)
        tt = conn.send(tt, True, hello)
        tt = conn.send(tt, False, server_hello_13(sid, cipher=0x1302))
        tt = conn.send(tt, True, record(0x14, b"\x01") + app_data(69))
        tt = conn.send(tt + 0.001, True, app_data(random.randint(410, 430)))
        tt = conn.send(tt + 0.05, False, app_data(random.randint(610, 640)))
        conn.close(tt + 0.01)
        t += 300.0 + random.uniform(-0.05, 0.05)


# ======================== SCENARIO GROUND TRUTH (spoiler below this line) =========================

STAGER_UA = "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.4202"
STAGER_BODY = (
    "# LAB-SIMULATION - BASE-05 stager placeholder. This text is not executed by anything in the PCAP.\n"
    "# In the lab, BASE-05-Start-LabBeacon.ps1 plays the role of the downloaded script.\n"
    "Write-Output 'LAB-SIMULATION: kb-check completed'\n"
).encode()


def lab_beacon(cap, resolver):
    host = WS02
    # 1) stager over plain HTTP: 09:04:12Z
    t = START + 4 * 60 + 12.183
    t = resolver.resolve(t, host, LAB_DOMAIN, ttl=300)
    conn = TcpConn(cap, host, random.randint(49152, 65535), ATTACKER, 80, 0.0011)
    tt = conn.open(t)
    req = ("GET /update/kb-check.ps1 HTTP/1.1\r\n"
           f"User-Agent: {STAGER_UA}\r\n"
           f"Host: {LAB_DOMAIN}\r\n"
           "Connection: Keep-Alive\r\n\r\n").encode()
    tt = conn.send(tt, True, req)
    resp = ("HTTP/1.0 200 OK\r\n"
            "Server: BaseHTTP/0.6 Python/3.13.9\r\n"
            "Date: Tue, 15 Dec 2026 09:04:12 GMT\r\n"
            "Content-Type: text/plain\r\n"
            f"Content-Length: {len(STAGER_BODY)}\r\n\r\n").encode() + STAGER_BODY
    tt = conn.send(tt + 0.0009, False, resp)
    conn.close(tt + 0.0005, client_first=False)   # HTTP/1.0 server closes first

    # 2) TLS 1.2 beacon: 60 s sleep, +/- 20 % jitter, new TCP connection each time
    cert = build_cert(LAB_DOMAIN, "261214081502Z", "271214081502Z")
    t = START + 4 * 60 + 31.402
    n = 0
    while t < END:
        n += 1
        tt = resolver.resolve(t, host, LAB_DOMAIN, ttl=300)
        conn = TcpConn(cap, host, random.randint(49152, 65535), ATTACKER, 443, 0.0011)
        tt = conn.open(tt)
        hello, sid = client_hello("schannel12", LAB_DOMAIN)
        tt = conn.send(tt, True, hello)
        tt = conn.send(tt + 0.0015, False, server_flight_12(sid, cert))
        tt = conn.send(tt + 0.0007, True, client_finish_12())
        tt = conn.send(tt + 0.0004, False, server_finish_12())
        tt = conn.send(tt + 0.0005, True, app_data(random.randint(196, 204)))
        size = 49152 + random.randint(0, 300) if n == 68 else random.randint(244, 252)
        tt = conn.send(tt + 0.0021, False, app_data(size))
        conn.close(tt + 0.0003)
        t += 60.0 * (1 + random.uniform(-0.2, 0.2))


def main():
    ap = argparse.ArgumentParser(description="Build the BASE-05 synthetic beacon PCAP.")
    ap.add_argument("-o", "--output", default="BASE-05-sample-beacon.pcap")
    ap.add_argument("--seed", type=int, default=20261215)
    args = ap.parse_args()
    random.seed(args.seed)
    cap = Capture()
    win01, win02, lnx = Resolver(cap, "windows"), Resolver(cap, "windows"), Resolver(cap, "linux")
    for h in (DC01, WS01, WS02, SRV_LNX01):
        wazuh_keepalive(cap, h)
    browse(cap, WS01, win01, END)
    browse(cap, WS02, win02, END)
    backup_agent(cap, lnx)
    lab_beacon(cap, win02)
    count = cap.write(args.output)
    with open(args.output, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"wrote {count} packets to {args.output}")
    print(f"sha256 {digest}")


if __name__ == "__main__":
    main()

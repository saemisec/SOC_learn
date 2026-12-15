#!/usr/bin/env python3
"""
L2-05 : Network forensics - lab receiver on the attacker VM (Kali, 10.10.99.5). LAB ONLY.

The counterpart of L2-05-netsim.sh. It gives the simulated traffic somewhere to land so the sensor sees complete
sessions. It is a SINK, not a C2 server: it never sends commands, and it never stores what it receives
(uploads are read and discarded; only sizes are logged). Python 3 standard library only.

Modes (run each in its own terminal, as root because the ports are < 1024):
  https : TLS on 10.10.99.5:443. GET /v1/poll -> small fixed JSON (the "no task" answer, constant size).
          POST /v1/up -> reads the body, discards it, logs the size, answers {"ok":1}.
  dns   : UDP 10.10.99.5:53, authoritative for t.l205lab.test (delegated by L2-05-Set-LabDnsZones.ps1).
          TXT query -> TXT "ok", TTL 0. Any other name -> REFUSED. Logs label length, not content.
  http  : plain HTTP on 10.10.99.5:8080, serves files from --dir (the carving exercise sample).

Setup on Kali (once):
  mkdir -p ~/l205/serve && cd ~/l205
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 \
      -subj "/CN=c2.l205lab.test" -addext "subjectAltName=DNS:c2.l205lab.test,DNS:up.l205lab.test"
  # a harmless sample for carving: text files only, no executables
  printf 'L205 carving sample\n' > serve/readme.txt && tar -czf serve/l205-sample.tar.gz -C serve readme.txt

Run:
  sudo python3 L2-05-lab-sink.py https --cert cert.pem --key key.pem
  sudo python3 L2-05-lab-sink.py dns
  sudo python3 L2-05-lab-sink.py http --dir ~/l205/serve
Not executed by the author. The attacker segment only reaches the LAN (L1-03); keep it that way.
"""
import argparse
import functools
import http.server
import json
import socket
import ssl
import struct
import sys
from datetime import datetime, timezone

BIND = "10.10.99.5"
TUN_ZONE = "t.l205lab.test"


def log(msg):
    print(f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]}Z {msg}", flush=True)


class SinkHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/v1/poll"):
            log(f"poll from {self.client_address[0]}:{self.client_address[1]} host={self.headers.get('Host')}")
            self._reply(200, {"t": 0, "sleep": 0})
        else:
            self._reply(404, {"e": 1})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        left = n
        while left > 0:                      # read and DISCARD
            chunk = self.rfile.read(min(65536, left))
            if not chunk:
                break
            left -= len(chunk)
        log(f"upload from {self.client_address[0]} path={self.path} bytes={n - left} (discarded)")
        self._reply(200, {"ok": 1})

    def log_message(self, fmt, *args):      # silence the default stderr access log; we log ourselves
        pass


def run_https(a):
    srv = http.server.ThreadingHTTPServer((a.bind, a.port), SinkHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log(f"https sink on {a.bind}:{a.port}")
    srv.serve_forever()


def run_http(a):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=a.dir)
    srv = http.server.ThreadingHTTPServer((a.bind, a.port), handler)
    log(f"http file server on {a.bind}:{a.port} dir={a.dir}")
    srv.serve_forever()


def parse_qname(data, off=12):
    labels = []
    while True:
        if off >= len(data):
            raise ValueError("truncated")
        ln = data[off]
        if ln == 0:
            return ".".join(labels), off + 1
        if ln & 0xC0:
            raise ValueError("compression in question not supported")
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln


def run_dns(a):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.bind, 53))
    log(f"dns sink on {a.bind}:53 for *.{TUN_ZONE}")
    while True:
        data, peer = s.recvfrom(1500)
        try:
            tid, flags, qd = struct.unpack("!HHH", data[:6])
            name, end = parse_qname(data)
            qtype, qclass = struct.unpack("!HH", data[end:end + 4])
        except (ValueError, struct.error):
            continue
        question = data[12:end + 4]
        rd = flags & 0x0100
        lname = name.lower()
        if lname.endswith("." + TUN_ZONE) and qtype == 16:
            txt = b"ok"
            answer = struct.pack("!HHHIH", 0xC00C, 16, 1, 0, len(txt) + 1) + bytes([len(txt)]) + txt
            hdr = struct.pack("!HHHHHH", tid, 0x8400 | rd, 1, 1, 0, 0)          # QR, AA, NOERROR
            s.sendto(hdr + question + answer, peer)
            first = lname.split(".")[0]
            log(f"dns TXT from {peer[0]} qname_len={len(name)} first_label_len={len(first)}")
        else:
            hdr = struct.pack("!HHHHHH", tid, 0x8005 | rd, 1, 0, 0, 0)          # QR, REFUSED
            s.sendto(hdr + question, peer)


def main():
    p = argparse.ArgumentParser(description="L2-05 lab sink (Kali 10.10.99.5)")
    sub = p.add_subparsers(dest="mode", required=True)
    h = sub.add_parser("https"); h.add_argument("--cert", required=True); h.add_argument("--key", required=True)
    h.add_argument("--port", type=int, default=443)
    d = sub.add_parser("dns")
    w = sub.add_parser("http"); w.add_argument("--dir", required=True); w.add_argument("--port", type=int, default=8080)
    for x in (h, d, w):
        x.add_argument("--bind", default=BIND)
    a = p.parse_args()
    if not a.bind.startswith("10.10.99."):
        sys.exit("refusing to bind outside the attacker segment 10.10.99.0/24")
    {"https": run_https, "dns": run_dns, "http": run_http}[a.mode](a)


if __name__ == "__main__":
    main()

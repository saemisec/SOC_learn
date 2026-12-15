#!/usr/bin/env python3
"""
BASE-05 : Traffic analysis for security
LAB-ONLY web listener for the beacon simulation. Runs on the isolated attacker host 10.10.99.5.

WHAT IT IS
  A plain Python http.server that answers the benign beacon from BASE-05-Start-LabBeacon.ps1 (on WS02).
  It does not send commands, does not run anything on the client and stores nothing but an access log.
  It exists so that the network traffic looks like a real beacon: a stager download over HTTP, then
  small, regular HTTPS check-ins, and one larger response, so you can practise on real packets.

WHAT IT SERVES
  http://<lab domain>:80/update/kb-check.ps1   a three-line text file marked LAB-SIMULATION (never executed)
  https://<lab domain>:443/api/v2/metrics      {"status":"ok","sleep":60}  (about 250 bytes on the wire)
  every --big-every requests to /api/v2/metrics, a ~48 KB response of padding text, to show what a
  "tasking" or data download looks like in sizes
  anything else                                 404

TLS
  TLS 1.2 only (maximum_version), so that the server certificate travels in clear text and you can read it
  in Wireshark. With TLS 1.3 the certificate is encrypted. That difference is the point of section 2.6.
  A self-signed certificate is created with openssl on first run:
    CN=<lab domain>, SAN DNS:<lab domain>, RSA 2048, 365 days.

USAGE (on 10.10.99.5, as root because ports 80 and 443 are privileged)
  sudo python3 BASE-05-lab-listener.py --bind 10.10.99.5 --domain cdn-metrics-sync.test
  sudo python3 BASE-05-lab-listener.py --bind 10.10.99.5 --big-every 60 --log /root/base05-access.log
  Stop with Ctrl+C. Delete ./base05-lab-cert.pem and ./base05-lab-key.pem when you are done.

SAFETY
  - Refuses to bind to anything outside private ranges. The project lab uses 10.10.99.5.
  - Never expose it to the internet. It is a lab prop, not a server.

Requirements: Python 3.8+, openssl in PATH (present on Kali). Standard library only.
NOT EXECUTED BY THE AUTHOR: written and reviewed by hand (Dec 2026). Test it in the lab with curl first:
  curl -s  http://10.10.99.5/update/kb-check.ps1 -H "Host: cdn-metrics-sync.test"
  curl -sk https://10.10.99.5/api/v2/metrics --resolve cdn-metrics-sync.test:443:10.10.99.5
"""

import argparse
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STAGER = (
    "# LAB-SIMULATION - BASE-05 stager placeholder. Nothing here is executed by the beacon simulator.\n"
    "# The real lab beacon is BASE-05-Start-LabBeacon.ps1, started by you on WS02.\n"
    "Write-Output 'LAB-SIMULATION: kb-check completed'\n"
).encode()

COUNTER = {"metrics": 0}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    # http.server default is HTTP/1.0, which also gives the classic "Server: BaseHTTP/0.6 Python/3.x" header.
    big_every = 0
    log_path = None

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/update/kb-check.ps1":
            self._send(200, STAGER, "text/plain")
        elif path == "/api/v2/metrics":
            with LOCK:
                COUNTER["metrics"] += 1
                n = COUNTER["metrics"]
            if self.big_every and n % self.big_every == 0:
                body = json.dumps({"status": "ok", "sleep": 60,
                                   "padding": "LAB-SIMULATION-PADDING-" * 2100}).encode()
            else:
                body = json.dumps({"status": "ok", "sleep": 60}).encode()
            self._send(200, body, "application/json")
        else:
            self._send(404, b"not found\n", "text/plain")

    def log_message(self, fmt, *args):
        line = "%s %s %s %s\n" % (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                                   self.client_address[0], self.headers.get("User-Agent", "-"), fmt % args)
        sys.stderr.write(line)
        if self.log_path:
            with LOCK, open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line)


def ensure_cert(domain, cert, key):
    if os.path.exists(cert) and os.path.exists(key):
        return
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
           "-keyout", key, "-out", cert, "-subj", f"/CN={domain}", "-addext", f"subjectAltName=DNS:{domain}"]
    subprocess.run(cmd, check=True)
    os.chmod(key, 0o600)


def serve(server):
    server.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="LAB-ONLY listener for the BASE-05 beacon simulation.")
    ap.add_argument("--bind", default="10.10.99.5")
    ap.add_argument("--domain", default="cdn-metrics-sync.test")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--https-port", type=int, default=443)
    ap.add_argument("--big-every", type=int, default=60, help="every Nth metrics request gets ~48 KB (0 = never)")
    ap.add_argument("--cert", default="base05-lab-cert.pem")
    ap.add_argument("--key", default="base05-lab-key.pem")
    ap.add_argument("--log", help="append the access log to this file too")
    args = ap.parse_args()

    if not ipaddress.ip_address(args.bind).is_private:
        sys.exit("refusing to bind to a non-private address; this is a lab prop")

    Handler.big_every = args.big_every
    Handler.log_path = args.log
    ensure_cert(args.domain, args.cert, args.key)

    http_srv = ThreadingHTTPServer((args.bind, args.http_port), Handler)
    https_srv = ThreadingHTTPServer((args.bind, args.https_port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)

    print(f"[*] LAB listener on {args.bind}: http {args.http_port}, https {args.https_port} (TLS 1.2), "
          f"domain {args.domain}. Ctrl+C to stop.")
    threading.Thread(target=serve, args=(http_srv,), daemon=True).start()
    try:
        serve(https_srv)
    except KeyboardInterrupt:
        print("\n[*] stopped")


if __name__ == "__main__":
    main()

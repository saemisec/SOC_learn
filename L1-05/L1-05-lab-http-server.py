#!/usr/bin/env python3
"""
L1-05 : Network security monitoring - lab "C2" HTTP responder for the T-1052 simulation.

Runs ONLY on the attacker VM (Kali, 10.10.99.5, isolated segment 10.10.99.0/24, L1-03).
It plays the external server that the simulated beacon on WS01 talks to (L1-05-Invoke-UaSimulation.ps1).
It is a plain text responder: it never sends code, commands or files. Nothing it returns is executed.

Endpoints (anything else -> 404):
  POST /cdn/v2/register     reads the body (host name, user, OS build from the lab VM), logs it,
                            answers {"id":"<short id>","sleep":60}
  GET  /cdn/v2/health?id=.. answers {"t":0}   ("no task") - the beacon only reads it and discards it

Why it looks like this : the chapter needs realistic network evidence (Suricata alert, Zeek conn/http/files,
PCAP) for a beacon with a registration step, without building anything harmful.
Server header is "nginx/1.24.0" so the PCAP does not say "Python"; real C2 servers also lie in headers,
which is exam question 12 in the chapter.

Safety guards:
  - refuses to start unless the bind address is inside 10.10.99.0/24
  - stops by itself after --minutes (default 120)
Run (Kali, root because of port 80):
  sudo python3 L1-05-lab-http-server.py --bind 10.10.99.5 --port 80 --minutes 120 | tee ~/l105-server.log
Confirm : from WS01  curl.exe -s -A test http://static-cdn-sync.test/cdn/v2/health   -> {"t":0}
          (that curl itself is lab-only; never do this against real adversary infrastructure)
Python 3.9+. Standard library only. Not executed by the author.
"""
import argparse
import ipaddress
import json
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAB_NET = ipaddress.ip_network("10.10.99.0/24")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    protocol_version = "HTTP/1.0"     # one request per TCP connection -> one Zeek conn line per beacon

    def version_string(self):         # Server header without the "Python/3.x" suffix
        return self.server_version

    def log_message(self, fmt, *args):  # one line per request, UTC, to stdout
        sys.stdout.write("%s %s %s\n" % (utc_now(), self.client_address[0], fmt % args))
        sys.stdout.flush()

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ua = self.headers.get("User-Agent", "-")
        if self.path.startswith("/cdn/v2/health"):
            self.log_message('GET %s ua="%s"', self.path, ua)
            self._send(200, b'{"t":0}')
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(min(length, 4096)) if length > 0 else b""
        if self.path.startswith("/cdn/v2/register"):
            self.log_message('REGISTER %s bytes=%d body=%r', self.path, len(body), body[:200])
            reply = {"id": secrets.token_hex(2), "sleep": 60}
            self._send(200, json.dumps(reply, separators=(",", ":")).encode())
        else:
            self._send(404, b"not found", "text/plain")


def main() -> int:
    ap = argparse.ArgumentParser(description="L1-05 lab C2 responder (text only, lab segment only)")
    ap.add_argument("--bind", default="10.10.99.5")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--minutes", type=int, default=120, help="auto-stop after N minutes")
    a = ap.parse_args()

    if ipaddress.ip_address(a.bind) not in LAB_NET:
        print(f"refusing to bind {a.bind}: not inside {LAB_NET} (attacker segment only)", file=sys.stderr)
        return 2

    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    timer = threading.Timer(a.minutes * 60, srv.shutdown)
    timer.daemon = True
    timer.start()
    print(f"{utc_now()} L1-05 lab responder on {a.bind}:{a.port}, auto-stop in {a.minutes} min", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        print(f"{utc_now()} stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

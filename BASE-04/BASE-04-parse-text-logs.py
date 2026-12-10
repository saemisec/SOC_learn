#!/usr/bin/env python3
"""
BASE-04 : Scripting for analysts
Regex parser for text logs: OpenSSH (auth.log), MikroTik firewall (remote syslog), and IOC extraction.

Why a script and not grep: named groups give you fields (user, ip, port) you can count, join and
export, and one compiled pattern is tested once and reused on millions of lines.

Formats it understands (one pattern per format, all in PATTERNS below):
  sshd     OpenSSH lines from /var/log/auth.log on SRV-LNX01 (Ubuntu 24.04, rsyslog RFC3339 timestamps).
           Matches "sshd[...]" and "sshd-session[...]" (OpenSSH 9.8+ logs from sshd-session; Ubuntu 24.04
           ships 9.6p1 and still logs as sshd).
  mikrotik RouterOS v7 firewall log lines (action=log) as received by rsyslog. The text after the
           log prefix ("in:... out:..., proto TCP (SYN), src:port->dst:port, len N") is what RouterOS
           writes; the header in front of it depends on your remote-logging settings, so the pattern
           does not anchor on it.
  --iocs   pull IPv4, domains, URLs, MD5/SHA1/SHA256 out of free text, including defanged forms
           (hxxp://, [.], (.), [:]). RFC1918 and documentation ranges are tagged, not dropped.

Usage (analysis VM or SRV-LNX01, Python 3.10+, stdlib only):
  python3 BASE-04-parse-text-logs.py BASE-04-sample-text-logs.log --summary
  python3 BASE-04-parse-text-logs.py /var/log/auth.log --format sshd --jsonl > ssh.jsonl
  sudo python3 BASE-04-parse-text-logs.py /var/log/auth.log.1 --format sshd --summary
  python3 BASE-04-parse-text-logs.py BASE-04-sample-iocs.txt --iocs
  zcat /var/log/auth.log.2.gz | python3 BASE-04-parse-text-logs.py - --format sshd --summary
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict

# Timestamps: RFC3339 from rsyslog on Ubuntu 24.04 ("2026-12-12T19:05:01.412233+00:00")
# or classic BSD syslog ("Dec 12 19:05:01"). Year is missing in the BSD form: say so in the report.
TS = r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})|[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})"
IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)"

PATTERNS = {
    "sshd": [
        ("ssh_failed", re.compile(
            TS + r"\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"
            r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
            r"(?P<invalid>invalid user )?(?P<user>\S*) from " + IP + r" port (?P<port>\d+)")),
        ("ssh_accepted", re.compile(
            TS + r"\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"
            r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
            r"(?P<user>\S+) from " + IP + r" port (?P<port>\d+)")),
        ("ssh_invalid_user", re.compile(
            TS + r"\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"
            r"Invalid user (?P<user>\S*) from " + IP + r" port (?P<port>\d+)")),
    ],
    "mikrotik": [
        ("fw_log", re.compile(
            TS + r"\s+(?P<host>\S+)\s+(?P<topics>firewall,\w+)\s+(?P<prefix>.*?)\s*"
            r"(?P<chain>input|forward|output|srcnat|dstnat|prerouting|postrouting): "
            r"in:(?P<in_if>\S+?) out:(?P<out_if>.+?),.*?"
            r"proto (?P<proto>[A-Z0-9]+)(?: \((?P<flags>[A-Z,]+)\))?, "
            r"(?P<src>[\d.]+)(?::(?P<sport>\d+))?->(?P<dst>[\d.]+)(?::(?P<dport>\d+))?")),
    ],
}

# --- IOC patterns. Refang first (hxxp -> http, [.] -> .), then match.
REFANG = [(re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
          (re.compile(r"\[:\]"), ":"), (re.compile(r"\[at\]", re.I), "@")]
IOC = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    # a short TLD list on purpose: a "match any TLD" pattern also matches file names like evil.exe
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                         r"(?:com|net|org|info|io|ru|cn|ir|xyz|top|biz|online|site|internal|local)\b", re.I),
}


RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def ip_tag(ip: str) -> str:
    """Tag an IP. Do not use is_private alone: Python also returns True for the documentation
    ranges (198.51.100.0/24 ...) and some special ranges, which is not what an analyst means."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a in n for n in RFC1918):
        return "rfc1918"
    if any(a in n for n in DOC_NETS):
        return "documentation"
    if a.is_global:
        return "public"
    return "special"  # loopback, link-local, CGNAT 100.64/10, multicast ...


def parse_lines(lines, fmt: str):
    groups = PATTERNS.keys() if fmt == "auto" else [fmt]
    for n, line in enumerate(lines, 1):
        for g in groups:
            for name, rx in PATTERNS[g]:
                m = rx.search(line)
                if m:
                    rec = {"line": n, "type": name, **{k: v for k, v in m.groupdict().items() if v is not None}}
                    if "invalid" in rec:
                        rec["invalid"] = True
                    yield rec
                    break
            else:
                continue
            break


def extract_iocs(text: str) -> dict:
    for rx, repl in REFANG:
        text = rx.sub(repl, text)
    found = defaultdict(set)
    for kind in ("url", "sha256", "sha1", "md5", "ipv4", "domain"):
        for m in IOC[kind].finditer(text):
            v = m.group(0).rstrip(".,);]")
            if kind in ("sha1", "md5") and any(v.lower() in h for h in found["sha256"] | found["sha1"]):
                continue  # a 32/40-hex run inside a longer hash is not a separate IOC
            found[kind].add(v.lower() if kind != "url" else v)
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description="Regex parser for sshd / MikroTik logs and IOC extraction (BASE-04)")
    ap.add_argument("file", help="text file, or - for stdin")
    ap.add_argument("--format", choices=["auto", "sshd", "mikrotik"], default="auto")
    ap.add_argument("--jsonl", action="store_true", help="print one JSON object per parsed line")
    ap.add_argument("--summary", action="store_true", help="counts per type, per user+ip, per src->dst:port")
    ap.add_argument("--iocs", action="store_true", help="extract IOCs instead of parsing log formats")
    args = ap.parse_args()

    fh = sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")
    with fh:
        if args.iocs:
            found = extract_iocs(fh.read())
            for kind in ("ipv4", "domain", "url", "md5", "sha1", "sha256"):
                for v in sorted(found.get(kind, ())):
                    tag = f"  [{ip_tag(v)}]" if kind == "ipv4" else ""
                    print(f"{kind:<7} {v}{tag}")
            return 0
        lines = fh.readlines()

    recs = list(parse_lines(lines, args.format))
    if args.jsonl or not args.summary:
        for r in recs:
            print(json.dumps(r, ensure_ascii=False))
    if args.summary:
        print(f"lines={len(lines)} parsed={len(recs)} unparsed={len(lines) - len(recs)}")
        print("by type: " + ", ".join(f"{k}={v}" for k, v in Counter(r["type"] for r in recs).most_common()))
        fails = Counter((r.get("user") or "<empty>", r["ip"]) for r in recs if r["type"] == "ssh_failed")
        if fails:
            print("\nSSH failures per user+ip:")
            for (u, ip), c in fails.most_common(15):
                inv = " (invalid user)" if any(r.get("invalid") and r.get("user") == u for r in recs) else ""
                print(f"  {c:>4}  {u:<16} {ip:<15} [{ip_tag(ip)}]{inv}")
        acc = [r for r in recs if r["type"] == "ssh_accepted"]
        bad_ips = {ip for (_, ip) in fails}
        for r in acc:
            if r["ip"] in bad_ips:
                print(f"\n!! accepted {r['method']} for {r['user']} from {r['ip']} at {r['ts']} AFTER failures from the same IP")
        fw = Counter((r["src"], r["dst"], r.get("dport", "-"), r["proto"], r["chain"]) for r in recs if r["type"] == "fw_log")
        if fw:
            print("\nMikroTik log: src -> dst:port (proto, chain)")
            for (s, d, p, pr, ch), c in fw.most_common(15):
                print(f"  {c:>4}  {s:<15} -> {d}:{p} ({pr}, {ch})")
        if any(len(r["ts"]) < 16 for r in recs):
            print("\nnote: some lines use BSD syslog time (no year, no time zone). Confirm the source's TZ before building a timeline.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
L3-07 : Automation and SOAR - pseudonymize SOC text before it goes to an AI assistant, and restore the
names in the assistant's answer afterwards (chapter sections 2.11 and 3.13).

This script does NOT call any AI service. It only prepares text. Which service may receive client data,
under which contract, is the data owner's decision (L3-07-ai-use-policy.md).

What it replaces (consistent: the same value always gets the same token inside one mapping file)
  USER_n     DOMAIN\\user, user@corp.internal local part, C:\\Users\\<name>\\, names from --names
  EMAIL_n    any e-mail address in an internal domain (--internal-domain, default corp.internal)
  HOST_n     lab host names (DC01, WS01, SRV-LNX01 ...), any *.corp.internal FQDN, names from --hosts
  IP_n       private, loopback, link-local and CGNAT IPv4 (RFC 1918, 127/8, 169.254/16, 100.64/10)
  SID_n      Windows SIDs S-1-5-21-...
  [SECRET]   values after password=, pwd=, token=, apikey=, api_key=, secret=, "Authorization:" and "Bearer"
What it keeps on purpose (they are the IOCs the analyst wants help with)
  public IPv4, external domains and URLs, file hashes. Use --redact-public to replace public IPv4 too.
  Think before you keep a URL: it can carry a victim's e-mail address or a session token.

Usage (SRV-LNX01 or the analyst workstation; never on the client's production hosts)
  python3 L3-07-ai-redact.py redact  --in case-42-timeline.txt --out case-42-redacted.txt --map case-42.map.json
  python3 L3-07-ai-redact.py restore --in ai-answer.txt        --out ai-answer-restored.txt --map case-42.map.json
  python3 L3-07-ai-redact.py report  --in case-42-redacted.txt
  python3 L3-07-ai-redact.py --self-test

The mapping file is the key back to the real names. It is sensitive data: mode 600, stays in the case
folder, never goes to the AI service, deleted with the case data.
Standard library only. Python 3.10+. Not executed in the writing environment: run --self-test first.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

LAB_HOSTS = ["DC01", "WS01", "WS02", "SRV-LNX01", "EX01", "ANL01", "VR01", "MISP01", "HIVE01", "SHUF01",
             "SYNC01", "FW01", "so01", "wazuh"]
PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10")]

RE_SECRET = re.compile(r"(?i)\b(password|passwd|pwd|token|apikey|api_key|secret)\s*[=:]\s*([^\s,;\"']+)")
RE_AUTH = re.compile(r"(?i)\b(Authorization\s*:\s*)(\S+(?:\s+\S+)?)")
RE_BEARER = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
RE_SID = re.compile(r"\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b")
RE_EMAIL = re.compile(r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
RE_DOMUSER = re.compile(r"\b([A-Za-z][A-Za-z0-9\-]{0,14})\\([A-Za-z0-9._\-$]{1,64})\b")
RE_PROFILE = re.compile(r"(?i)\b([A-Z]:\\Users\\)([^\\\s\"']+)")
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SKIP_PROFILE = {"public", "default", "default user", "all users"}
SKIP_DOMAIN_PREFIX = {"nt authority", "builtin", "font driver host", "window manager"}


class Mapper:
    def __init__(self, data: dict | None = None):
        self.fwd: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        if data:
            self.fwd = data.get("forward", {})
            self.counters = data.get("counters", {})

    def token(self, kind: str, value: str) -> str:
        key = f"{kind}:{value.lower()}"
        if key not in self.fwd:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            self.fwd[key] = f"{kind}_{self.counters[kind]}"
        return self.fwd[key]

    def reverse(self) -> dict[str, str]:
        rev = {}
        for key, tok in self.fwd.items():
            rev[tok] = key.split(":", 1)[1]
        return rev

    def dump(self) -> dict:
        return {"forward": self.fwd, "counters": self.counters,
                "note": "L3-07 pseudonymization map. SENSITIVE: never send to the AI service."}


def redact(text: str, m: Mapper, internal_domains: list[str], extra_hosts: list[str],
           names: list[str], redact_public: bool) -> tuple[str, dict]:
    stats: dict[str, int] = {}

    def bump(kind):
        stats[kind] = stats.get(kind, 0) + 1

    # 1. secrets first, so a token never survives inside another replacement
    def sec(mo):
        bump("SECRET")
        return f"{mo.group(1)}=[SECRET]"
    text = RE_SECRET.sub(sec, text)
    text = RE_AUTH.sub(lambda mo: (bump("SECRET"), mo.group(1) + "[SECRET]")[1], text)
    text = RE_BEARER.sub(lambda mo: (bump("SECRET"), mo.group(1) + "[SECRET]")[1], text)

    # 2. SIDs
    text = RE_SID.sub(lambda mo: (bump("SID"), m.token("SID", mo.group(0)))[1], text)

    # 3. internal e-mail addresses (external senders are IOCs and stay)
    idoms = [d.lower() for d in internal_domains]

    def mail(mo):
        dom = mo.group(2).lower()
        if any(dom == d or dom.endswith("." + d) for d in idoms):
            bump("EMAIL")
            return m.token("EMAIL", mo.group(0))
        return mo.group(0)
    text = RE_EMAIL.sub(mail, text)

    # 4. DOMAIN\user
    def domuser(mo):
        if mo.group(1).lower() in SKIP_DOMAIN_PREFIX:
            return mo.group(0)
        if mo.group(1).upper() in ("C", "D", "E"):    # drive letters, handled by profile paths
            return mo.group(0)
        bump("USER")
        return f"{mo.group(1)}\\{m.token('USER', mo.group(2))}"
    text = RE_DOMUSER.sub(domuser, text)

    # 5. profile paths
    def prof(mo):
        if mo.group(2).lower() in SKIP_PROFILE:
            return mo.group(0)
        bump("USER")
        return mo.group(1) + m.token("USER", mo.group(2))
    text = RE_PROFILE.sub(prof, text)

    # 6. explicit names (e.g. display names "Sara Rahimi") and hosts
    for n in sorted(set(names), key=len, reverse=True):
        if n:
            pat = re.compile(r"(?i)(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])")
            text, k = pat.subn(lambda mo: m.token("USER", n), text)
            stats["USER"] = stats.get("USER", 0) + k
    hosts = sorted(set(LAB_HOSTS + extra_hosts), key=len, reverse=True)
    for h in hosts:
        pat = re.compile(r"(?i)(?<![A-Za-z0-9_\-])" + re.escape(h) + r"(?:\.[A-Za-z0-9\-]+)*(?![A-Za-z0-9_\-])")

        def hostsub(mo, h=h):
            bump("HOST")
            return m.token("HOST", h)
        text = pat.sub(hostsub, text)
    for d in idoms:
        pat = re.compile(r"(?i)\b([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*)\." + re.escape(d) + r"\b")
        text = pat.sub(lambda mo: (bump("HOST"), m.token("HOST", mo.group(0)))[1], text)

    # 7. IPv4
    def ip(mo):
        try:
            a = ipaddress.ip_address(mo.group(0))
        except ValueError:
            return mo.group(0)
        if any(a in n for n in PRIVATE_NETS) or redact_public:
            bump("IP")
            return m.token("IP", mo.group(0))
        return mo.group(0)
    text = RE_IPV4.sub(ip, text)
    return text, stats


def restore(text: str, m: Mapper) -> str:
    rev = m.reverse()
    # longest token first: USER_12 before USER_1
    for tok in sorted(rev, key=len, reverse=True):
        text = re.sub(r"\b" + re.escape(tok) + r"\b", rev[tok], text)
    return text


def report(text: str, internal_domains: list[str]) -> list[str]:
    """Things that still look sensitive after redaction. A human reads this list before sending."""
    warn = []
    for ipm in RE_IPV4.finditer(text):
        try:
            a = ipaddress.ip_address(ipm.group(0))
            if any(a in n for n in PRIVATE_NETS):
                warn.append(f"private IP left: {ipm.group(0)}")
        except ValueError:
            pass
    for d in internal_domains:
        if d.lower() in text.lower():
            warn.append(f"internal domain string left: {d}")
    for h in LAB_HOSTS:
        if re.search(r"(?i)(?<![A-Za-z0-9_\-])" + re.escape(h) + r"(?![A-Za-z0-9_\-])", text):
            warn.append(f"host name left: {h}")
    if re.search(r"(?i)https?://\S*[?&](email|e|user|token|sig|code)=", text):
        warn.append("URL with a user/token parameter left: check before sending")
    if RE_SECRET.search(text.replace("[SECRET]", "")):
        warn.append("secret-looking key=value left")
    return warn


def self_test() -> int:
    sample = ("2027-08-17T09:41:12Z WS02 CORP\\s.rahimi ran C:\\Users\\s.rahimi\\Downloads\\x.iso "
              "src 10.10.10.22 -> 185.220.101.47 dc01.corp.internal s.rahimi@corp.internal "
              "billing@corp-internal-billing.com S-1-5-21-1111111111-2222222222-3333333333-1104 "
              "Authorization: Bearer abc.def.ghi password=Winter2027!")
    m = Mapper()
    red, stats = redact(sample, m, ["corp.internal"], [], [], False)
    ok = True
    for bad in ("s.rahimi", "10.10.10.22", "WS02", "dc01", "Winter2027", "abc.def", "S-1-5-21-1111111111"):
        if bad.lower() in red.lower():
            print(f"FAIL: '{bad}' survived: {red}")
            ok = False
    for keep in ("185.220.101.47", "billing@corp-internal-billing.com"):
        if keep not in red:
            print(f"FAIL: IOC '{keep}' was removed")
            ok = False
    back = restore(red, m)
    if "s.rahimi" not in back or "10.10.10.22" not in back:
        print(f"FAIL: restore did not bring names back: {back}")
        ok = False
    print("redacted:", red)
    print("stats   :", stats)
    print("self-test", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="L3-07 pseudonymize SOC text for an AI assistant (no network use)")
    ap.add_argument("mode", nargs="?", choices=["redact", "restore", "report"])
    ap.add_argument("--in", dest="inp", help="input text file ('-' for stdin)")
    ap.add_argument("--out", help="output file (default stdout)")
    ap.add_argument("--map", help="mapping JSON (created by redact, read by restore)")
    ap.add_argument("--internal-domain", action="append", default=None, help="repeatable; default corp.internal")
    ap.add_argument("--hosts", default="", help="comma-separated extra host names")
    ap.add_argument("--names", default="", help="comma-separated person names to replace (e.g. 'Sara Rahimi')")
    ap.add_argument("--redact-public", action="store_true", help="replace public IPv4 too")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()

    if a.self_test:
        return self_test()
    if not a.mode or not a.inp:
        ap.print_usage()
        return 2
    idoms = a.internal_domain or ["corp.internal"]
    text = sys.stdin.read() if a.inp == "-" else Path(a.inp).read_text(encoding="utf-8", errors="replace")

    if a.mode == "report":
        w = report(text, idoms)
        print("\n".join(w) if w else "nothing obvious left (a human still reads the text before sending)")
        return 1 if w else 0

    if not a.map:
        print("--map is required for redact and restore", file=sys.stderr)
        return 2
    mp = Path(a.map)
    if a.mode == "redact":
        m = Mapper(json.loads(mp.read_text(encoding="utf-8"))) if mp.exists() else Mapper()
        out, stats = redact(text, m, idoms, [h.strip() for h in a.hosts.split(",") if h.strip()],
                            [n.strip() for n in a.names.split(",") if n.strip()], a.redact_public)
        mp.write_text(json.dumps(m.dump(), indent=2), encoding="utf-8")
        try:
            os.chmod(mp, 0o600)
        except OSError:
            pass
        w = report(out, idoms)
        print(f"replaced: {stats}", file=sys.stderr)
        for x in w:
            print(f"WARNING: {x}", file=sys.stderr)
    else:
        if not mp.exists():
            print(f"mapping file {mp} not found", file=sys.stderr)
            return 2
        out = restore(text, Mapper(json.loads(mp.read_text(encoding="utf-8"))))

    if a.out:
        Path(a.out).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

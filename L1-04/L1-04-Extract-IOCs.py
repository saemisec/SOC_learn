#!/usr/bin/env python3
"""
L1-04 : Extract IOCs from a saved phishing email (header + body) for the ticket and for blocklists.

Defensive triage only. This script:
  - parses a .eml with the stdlib email module (no network, no code execution),
  - pulls sender/return-path/reply-to, Message-ID, subject, the Received chain and Authentication-Results,
  - extracts URLs, domains and IPv4 from the text/html parts WITHOUT fetching anything,
  - lists attachments with name, declared MIME type, size and SHA-256 (hash only; it never writes or runs
    the attachment),
  - prints everything DEFANGED (hxxp, [.]) so the output is safe to paste into tickets and chat.

It does NOT detonate, decode base64 payloads into files, open URLs, or mount containers. For dynamic
analysis use the isolated detonation VM (this chapter, section 3.6) or the full malware-analysis network
added in L2-07 (REMnux / FLARE-VM).

Run on SRV-LNX01 or the analyst workstation. The .eml is untrusted data: keep it in its own directory
and run the interpreter in isolated mode so a planted module beside it cannot be imported:

    python3 -I L1-04-Extract-IOCs.py /path/to/Invoice_INV-2026-0912.eml

Written against Python 3.12 (stdlib only). Not executed in the authoring environment.
"""
import sys
import re
import hashlib
from email import policy
from email.parser import BytesParser

URL_RE    = re.compile(r'\bhttps?://[^\s"\'<>)\]]+', re.IGNORECASE)
IPV4_RE   = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')
DOMAIN_RE = re.compile(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b', re.IGNORECASE)


def defang(value: str) -> str:
    value = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    value = re.sub(r'\.(?=[^\s]*\s*$)', '[.]', value, count=1) if False else value
    # defang every dot that is part of a host/url
    return value.replace(".", "[.]")


def defang_url(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def header_domain(value):
    if not value:
        return None
    m = re.search(r'<([^>]+)>', value)
    addr = m.group(1) if m else value
    m = re.search(r'[^@\s<>]+@([^@\s<>]+)', addr)
    return m.group(1).lower() if m else None


def main(path):
    with open(path, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    print("==================== L1-04 IOC extraction ====================")
    print(f"file         : {path}")
    print("\n--- identity ---")
    frm = str(msg.get("From", ""))
    rp  = str(msg.get("Return-Path", ""))
    rt  = str(msg.get("Reply-To", ""))
    print(f"From         : {frm}   (domain {header_domain(frm)})")
    print(f"Return-Path  : {rp}   (domain {header_domain(rp)})")
    print(f"Reply-To     : {rt}   (domain {header_domain(rt)})")
    print(f"Subject      : {msg.get('Subject','')}")
    print(f"Message-ID   : {msg.get('Message-ID','')}")
    print(f"Date         : {msg.get('Date','')}")

    print("\n--- Authentication-Results ---")
    ars = msg.get_all("Authentication-Results") or []
    if not ars:
        print("  none (SPF/DKIM/DMARC unknown - upstream did not stamp)")
    for a in ars:
        for mech in ("spf", "dkim", "dmarc", "compauth"):
            m = re.search(rf'\b{mech}=([a-z]+)', str(a), re.IGNORECASE)
            if m:
                print(f"  {mech:<9}: {m.group(1).lower()}")

    print("\n--- Received chain (earliest hop first) ---")
    received = msg.get_all("Received") or []
    for i, r in enumerate(reversed(received), 1):
        ip = IPV4_RE.search(str(r))
        one = re.sub(r"\s+", " ", str(r))[:160]
        print(f"  hop {i}: ip={ip.group(0) if ip else '-':<15} {one}")

    # Body text/html parts (do not render; just read bytes for pattern matching)
    urls, ips, domains = set(), set(), set()
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                text = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                text = payload.decode("utf-8", errors="replace")
            for u in URL_RE.findall(text):
                urls.add(u.rstrip('.,);'))
            for ip in IPV4_RE.findall(text):
                ips.add(ip)
            for d in DOMAIN_RE.findall(text):
                domains.add(d.lower())

    print("\n--- URLs (defanged) ---")
    for u in sorted(urls):
        print(f"  {defang_url(u)}")
    if not urls:
        print("  none found in text/html parts")

    url_hosts = set()
    for u in urls:
        m = re.search(r'https?://([^/:\s]+)', u, re.IGNORECASE)
        if m:
            url_hosts.add(m.group(1).lower())
    print("\n--- domains (defanged) ---")
    for d in sorted(domains | url_hosts):
        print(f"  {defang(d)}")

    print("\n--- IPv4 (defanged) ---")
    for ip in sorted(ips):
        print(f"  {ip.replace('.', '[.]')}")
    if not ips:
        print("  none found in body (check the Received chain above for the sending IP)")

    print("\n--- attachments (hash only; never written or run) ---")
    found = False
    for part in msg.iter_attachments():
        found = True
        name = part.get_filename() or "(no name)"
        data = part.get_payload(decode=True) or b""
        sha = hashlib.sha256(data).hexdigest()
        print(f"  name   : {name}")
        print(f"    type : {part.get_content_type()}")
        print(f"    size : {len(data)} bytes")
        print(f"    sha256: {sha}")
    if not found:
        print("  none (the payload may be an HTML-smuggling body, not a MIME attachment - inspect the HTML part)")

    print("==============================================================")
    print("Paste the defanged lines into the ticket IOCs section. Do NOT open any URL from your workstation.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 -I L1-04-Extract-IOCs.py <message.eml>", file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])

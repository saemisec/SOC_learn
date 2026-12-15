#!/usr/bin/env python3
"""
L1-07: decode PowerShell -EncodedCommand strings safely (static only, nothing is executed).

What it does
  1. Finds the -EncodedCommand argument in a command line (any accepted prefix: -e, -ec, -en, -enc, ...,
     with "-" or "/"), or takes a bare base64 string with --b64.
  2. Decodes base64 -> UTF-16LE text (that is what PowerShell expects for -EncodedCommand).
  3. Looks inside the result for more layers and decodes them too (max depth 5):
       [Convert]::FromBase64String('...')   -> tries UTF-16LE, then UTF-8
       GzipStream / DeflateStream around a FromBase64String blob -> decompresses
       a nested "powershell ... -enc <b64>" (e.g. inside a scheduled task argument)
  4. Prints every layer, then defanged IOCs (URLs, domains, IPv4) and keyword hits
     (download, execute, persistence, AMSI tampering, hidden window).

Input
  --cmdline "<full command line>"       one command line
  --b64 <base64>                         a bare -EncodedCommand value
  --file <path>                          text file, one command line per line
  --wazuh-json <path>                    Wazuh alerts.json (one JSON object per line); uses data.win.eventdata.commandLine

Where to run
  SRV-LNX01 (10.10.10.30) or the analyst workstation, Python 3.8+. Treat the input as untrusted data:
    python3 -I L1-07-decode-ps.py --cmdline "powershell.exe -nop -w hidden -enc JABuAD0A..."
  -I keeps Python from importing modules from the current folder (BASE-04, L1-04).

SENSITIVE DATA
  Decoded commands can hold credentials and internal names. Keep the output with the case. IOCs are printed
  defanged so they are not clickable when pasted into a ticket or chat.

Chapter L1-07, sections 3.3 and 4. Standard library only. Not executed in the writing environment.
"""
import argparse
import base64
import binascii
import gzip
import json
import re
import sys
import zlib

MAX_DEPTH = 5

ENC_ARG = re.compile(
    r"""(?ix)
    (?:^|\s)[-/–—]                      # - or / or en/em dash (all accepted by powershell.exe)
    e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?  # -e, -ec, -en ... -encodedcommand
    \s+["']?([A-Za-z0-9+/]{8,}={0,2})["']?
    """
)
FROM_B64 = re.compile(r"""(?i)FromBase64String\(\s*['"]([A-Za-z0-9+/=\s]{8,})['"]\s*\)""")
COMPRESSED = re.compile(r"(?i)(GzipStream|DeflateStream)")

URL = re.compile(r"(?i)\bhttps?://[^\s'\"<>()]+")
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN = re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|example|test|internal|local)\b")

KEYWORDS = {
    "download": r"(?i)(downloadstring|downloaddata|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|net\.webclient|start-bitstransfer)",
    "execute": r"(?i)(\biex\b|invoke-expression|\.invoke\(|start-process)",
    "persistence": r"(?i)(register-scheduledtask|new-scheduledtask|schtasks|currentversion\\run|new-service|sc\.exe\s+create|__eventfilter|commandlineeventconsumer)",
    "amsi_tamper": r"(?i)(amsi(initfailed|utils|context|scanbuffer)|amsi\.dll|'a?m'?\s*\+\s*'?si)",
    "defender_tamper": r"(?i)(set-mppreference|add-mppreference\s+-exclusion|disablerealtimemonitoring)",
    "hidden_window": r"(?i)(-w(indowstyle)?\s+h(idden)?\b|windowstyle\s*=\s*['\"]?hidden)",
}


def defang(s: str) -> str:
    return s.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def b64_bytes(s: str):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def to_text(raw: bytes, prefer_utf16: bool = True):
    """Return (encoding, text) or (None, None). UTF-16LE text has many zero bytes at odd offsets."""
    if raw is None:
        return None, None
    orders = ("utf-16-le", "utf-8") if prefer_utf16 else ("utf-8", "utf-16-le")
    for enc in orders:
        if enc == "utf-16-le":
            # ASCII text in UTF-16LE has a zero high byte for (almost) every character; UTF-8 bytes read as
            # UTF-16LE turn into "printable" CJK characters, so the printable test alone is not enough.
            hi = raw[1::2]
            if len(raw) % 2 or not hi or hi.count(0) / len(hi) < 0.8:
                continue
        try:
            txt = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in txt)
        if txt and printable / len(txt) > 0.95:
            return enc, txt
    return None, None


def try_decompress(raw: bytes):
    for name, fn in (("gzip", gzip.decompress), ("deflate", lambda b: zlib.decompress(b, -15)), ("zlib", zlib.decompress)):
        try:
            return name, fn(raw)
        except Exception:
            continue
    return None, None


def peel(text: str, depth: int, layers: list):
    """Find nested encodings inside text and append decoded layers."""
    if depth >= MAX_DEPTH:
        layers.append((depth, "stop", "max depth reached"))
        return
    for m in ENC_ARG.finditer(text):
        enc, txt = to_text(b64_bytes(m.group(1)), prefer_utf16=True)
        if txt:
            layers.append((depth + 1, f"nested -EncodedCommand ({enc})", txt))
            peel(txt, depth + 1, layers)
    for m in FROM_B64.finditer(text):
        raw = b64_bytes(m.group(1))
        if raw is None:
            continue
        if COMPRESSED.search(text):
            kind, out = try_decompress(raw)
            if out is not None:
                enc, txt = to_text(out, prefer_utf16=False)
                if txt:
                    layers.append((depth + 1, f"FromBase64String + {kind} ({enc})", txt))
                    peel(txt, depth + 1, layers)
                    continue
        enc, txt = to_text(raw, prefer_utf16=True)
        if txt:
            layers.append((depth + 1, f"FromBase64String ({enc})", txt))
            peel(txt, depth + 1, layers)
        else:
            layers.append((depth + 1, "FromBase64String (binary)", f"{len(raw)} bytes, first 16: {raw[:16].hex()}"))


def analyse(cmdline: str = None, b64: str = None):
    layers = []
    if b64:
        enc, txt = to_text(b64_bytes(b64), prefer_utf16=True)
        if not txt:
            return [(0, "error", "not valid base64 of UTF-16LE/UTF-8 text")]
        layers.append((1, f"-EncodedCommand ({enc})", txt))
        peel(txt, 1, layers)
        return layers
    layers.append((0, "command line", cmdline))
    found = False
    for m in ENC_ARG.finditer(cmdline):
        found = True
        enc, txt = to_text(b64_bytes(m.group(1)), prefer_utf16=True)
        if txt:
            layers.append((1, f"-EncodedCommand ({enc})", txt))
            peel(txt, 1, layers)
        else:
            layers.append((1, "-EncodedCommand", "could not decode (truncated in the log? wrong encoding?)"))
    if not found:
        peel(cmdline, 0, layers)
    return layers


def report(layers, out=sys.stdout):
    all_text = "\n".join(t for _, _, t in layers if isinstance(t, str))
    for depth, kind, txt in layers:
        print(f"--- layer {depth}: {kind} ---", file=out)
        print(txt, file=out)
    print("--- IOCs (defanged) ---", file=out)
    urls = sorted(set(URL.findall(all_text)))
    ips = sorted(set(IPV4.findall(all_text)))
    doms = sorted(set(d.lower() for d in DOMAIN.findall(all_text)) - {u.split('/')[2].lower() for u in urls if len(u.split('/')) > 2})
    for u in urls:
        print(f"  url    {defang(u)}", file=out)
    for d in doms:
        print(f"  domain {defang(d)}", file=out)
    for i in ips:
        print(f"  ipv4   {defang(i)}", file=out)
    if not (urls or ips or doms):
        print("  (none)", file=out)
    print("--- keyword hits ---", file=out)
    hits = [k for k, rx in KEYWORDS.items() if re.search(rx, all_text)]
    print("  " + (", ".join(hits) if hits else "(none)"), file=out)
    print("Reminder: decoded text is evidence, not a verdict. Confirm with 4104, Sysmon 3/22 and the process tree.", file=out)


def main():
    ap = argparse.ArgumentParser(description="L1-07 static decoder for PowerShell -EncodedCommand (never executes)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--cmdline")
    g.add_argument("--b64")
    g.add_argument("--file")
    g.add_argument("--wazuh-json")
    a = ap.parse_args()

    if a.cmdline or a.b64:
        report(analyse(cmdline=a.cmdline, b64=a.b64))
        return
    if a.file:
        with open(a.file, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if line:
                    print(f"\n===== line {n} =====")
                    report(analyse(cmdline=line))
        return
    with open(a.wazuh_json, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            cl = (((ev.get("data") or {}).get("win") or {}).get("eventdata") or {}).get("commandLine")
            if cl and ENC_ARG.search(cl):
                rule = ev.get("rule", {})
                print(f"\n===== {ev.get('timestamp')} agent={ev.get('agent', {}).get('name')} rule={rule.get('id')} =====")
                report(analyse(cmdline=cl))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
L2-07 : Malware triage - peel delivery layers WITHOUT executing anything.

Subcommands
  html  <file> --out DIR   Find large base64 strings in an HTML/JS file (HTML smuggling, T1027.006), decode
                           them, gunzip if the result is gzip, identify the type by magic bytes and write each
                           payload as <sha256[:16]>.bin (mode 0600) in DIR. Prints download="..." names and any
                           URLs in the page (defanged). Images (PNG/JPEG/GIF) are reported but not written.
  psenc <b64|@file>        Decode a PowerShell -EncodedCommand value (base64 over UTF-16LE) and print the text.
  b64   <b64|@file>        Decode base64 to text (UTF-8, fallback latin-1). Use for the next layer, e.g. the
                           argument of [Convert]::FromBase64String(...).
  Options for psenc/b64:   --defang   rewrite http(s):// to hxxp(s):// and dots in host names to [.]

Where : REMnux inside MAL-NET. Input is untrusted; run Python isolated and keep the script outside the case folder:

    python3 -I L2-07-unsmuggle.py html Invoice_2026_0912.html.bin --out ./extracted
    python3 -I L2-07-unsmuggle.py psenc @args.txt > layer1.txt
    python3 -I L2-07-unsmuggle.py b64 @layer2.b64 --defang > layer2.txt

Safety
  - Decoded payloads are written with a neutral .bin name and no execute bit. Nothing is run, mounted or opened.
  - gzip output is capped (MAX_OUT) to avoid decompression bombs.
  - This is the defensive counterpart of HTML smuggling. It does not and will not build smuggling pages.

Written against Python 3.12 (stdlib only). Not executed in the authoring environment.
"""
import argparse
import base64
import binascii
import gzip
import hashlib
import io
import os
import re
import sys
import zlib

MIN_B64 = 200
MAX_OUT = 200 * 1024 * 1024

B64_RE = re.compile(r'["\'`]([A-Za-z0-9+/\r\n\\]{%d,}={0,2})["\'`]' % MIN_B64)
DOWNLOAD_RE = re.compile(r'''download\s*[=:]\s*["']([^"']{1,200})["']''', re.IGNORECASE)
SAVEBLOB_RE = re.compile(r'''msSaveOrOpenBlob\s*\([^,]+,\s*["']([^"']{1,200})["']''', re.IGNORECASE)
URL_RE = re.compile(r'\bhttps?://[^\s"\'<>)\]]+', re.IGNORECASE)


def defang(text: str) -> str:
    text = re.sub(r'(?i)\bhttp(s?)://', r'hxxp\1://', text)
    # defang dots inside host-like tokens (a.b.tld) but not inside file names like isync.ps1 at path ends
    return re.sub(r'\b((?:[a-z0-9-]+\.)+)(com|net|org|info|biz|io|ru|cn|top|xyz|online|site|app|dev|test|local|internal)\b',
                  lambda m: m.group(1).replace('.', '[.]') + m.group(2), text, flags=re.IGNORECASE)


def identify(b: bytes) -> str:
    if b[:2] == b"MZ":
        return "PE (MZ)"
    if b[:4] == b"PK\x03\x04":
        return "zip-based (zip/docx/xlsx/jar)"
    if b[:2] == b"\x1f\x8b":
        return "gzip"
    if b[:4] == b"\xd0\xcf\x11\xe0":
        return "OLE (doc/xls/msi)"
    if b[:8] == b"\x4c\x00\x00\x00\x01\x14\x02\x00":
        return "LNK (shell link)"
    if len(b) > 0x8006 and b[0x8001:0x8006] == b"CD001":
        return "ISO 9660 (CD001 at 0x8001)"
    if b[:4] == b"%PDF":
        return "PDF"
    if b[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG image"
    if b[:3] == b"\xff\xd8\xff":
        return "JPEG image"
    if b[:4] in (b"GIF8",):
        return "GIF image"
    if b[:4] == b"7z\xbc\xaf":
        return "7z archive"
    if b[:4] == b"Rar!":
        return "RAR archive"
    if b[:8] == b"conectix" or b[:8] == b"vhdxfile":
        return "VHD/VHDX disk image"
    try:
        b[:200].decode("ascii")
        return "text"
    except UnicodeDecodeError:
        return "unknown binary"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def safe_gunzip(b: bytes) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(b)) as g:
        out = g.read(MAX_OUT + 1)
    if len(out) > MAX_OUT:
        raise ValueError("gzip output exceeds cap; refusing (possible bomb)")
    return out


def write_payload(outdir: str, data: bytes) -> str:
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, sha256(data)[:16] + ".bin")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def cmd_html(path: str, outdir: str) -> None:
    with open(path, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8", errors="replace")
    print(f"== L2-07 unsmuggle html : {os.path.basename(path)} ({len(raw)} bytes) ==")
    names = sorted(set(DOWNLOAD_RE.findall(text)) | set(SAVEBLOB_RE.findall(text)))
    print(f"download names in page : {', '.join(names) if names else 'none'}")
    urls = sorted(set(u.rstrip('.,);') for u in URL_RE.findall(text)))
    print(f"urls in page (defanged): {', '.join(defang(u) for u in urls) if urls else 'none'}")
    cands = list(B64_RE.finditer(text))
    print(f"base64 candidates      : {len(cands)} (min length {MIN_B64})\n")
    for i, m in enumerate(cands, 1):
        s = re.sub(r'[\r\n\\]', '', m.group(1))
        try:
            data = base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
        except (binascii.Error, ValueError) as e:
            print(f"[{i}] offset {m.start(1)}, {len(s)} chars -> not valid base64 ({e})")
            continue
        kind = identify(data)
        print(f"[{i}] offset {m.start(1)}, {len(s)} chars -> {len(data)} bytes, type {kind}")
        if kind.endswith("image"):
            print("    likely page decoration (logo); not written")
            continue
        if kind == "gzip":
            print(f"    sha256 {sha256(data)}")
            try:
                inner = safe_gunzip(data)
            except (OSError, EOFError, zlib.error, ValueError) as e:
                print(f"    gunzip failed: {e}; writing the gzip itself")
                print(f"    written: {write_payload(outdir, data)}  (mode 0600)")
                continue
            data, kind = inner, identify(inner)
            print(f"    gunzip -> {len(data)} bytes, type {kind}")
        print(f"    sha256 {sha256(data)}")
        if kind == "text":
            preview = data[:160].decode("utf-8", errors="replace").replace("\n", " ")
            print(f"    text preview (defanged): {defang(preview)}")
        print(f"    written: {write_payload(outdir, data)}  (mode 0600)")
    print("\nNext: identify each .bin (7z l for ISO, exiftool/LECmd for LNK, pe-triage for PE). Do not rename to the real")
    print("extension outside FLARE-VM.")


def read_arg(v: str) -> str:
    if v.startswith("@"):
        with open(v[1:], "r", encoding="utf-8", errors="replace") as fh:
            v = fh.read()
    return re.sub(r'\s+', '', v)


def cmd_psenc(v: str, do_defang: bool) -> None:
    s = read_arg(v)
    data = base64.b64decode(s + "=" * (-len(s) % 4))
    txt = data.decode("utf-16-le", errors="replace")
    print(defang(txt) if do_defang else txt)


def cmd_b64(v: str, do_defang: bool) -> None:
    s = read_arg(v)
    data = base64.b64decode(s + "=" * (-len(s) % 4))
    kind = identify(data)
    if kind not in ("text",):
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            print(f"[binary result: {kind}, {len(data)} bytes, sha256 {sha256(data)}] use 'html --out' style handling",
                  file=sys.stderr)
            sys.exit(3)
    txt = data.decode("utf-8", errors="replace")
    print(defang(txt) if do_defang else txt)


def main() -> None:
    ap = argparse.ArgumentParser(description="L2-07 peel delivery layers (no execution)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("html")
    h.add_argument("file")
    h.add_argument("--out", required=True)
    for name in ("psenc", "b64"):
        p = sub.add_parser(name)
        p.add_argument("value", help="base64 string or @file")
        p.add_argument("--defang", action="store_true")
    a = ap.parse_args()
    if a.cmd == "html":
        cmd_html(a.file, a.out)
    elif a.cmd == "psenc":
        cmd_psenc(a.value, a.defang)
    else:
        cmd_b64(a.value, a.defang)


if __name__ == "__main__":
    main()

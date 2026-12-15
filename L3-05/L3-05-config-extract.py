#!/usr/bin/env python3
"""
L3-05 : Advanced malware analysis - config extraction for the PMA training families (static, nothing executed).

Subcommands
  xorscan <file>                        brute-force single-byte XOR over every resource and section; report only
                                        results that look like a domain, URL or IPv4. A hypothesis generator.
  lab13 <file> [--key 0x3B] [--rsrc-id 101] [--hostname NAME]
                                        PMA Lab13-01 layout: C2 host XOR-encoded in a small RT_RCDATA resource,
                                        URL template "http://%s/%s/", UA, Base64(hostname[:12]) path.
  lab14 <file> [--pad a]                PMA Lab14 family (Lab14-01, unpacked Lab18-0x): ".../%s/%c.png" template,
                                        GUID/user format string, Base64 alphabet. Padding char is ANALYST-SUPPLIED.
  decode-beacon --scheme {b64,b64pad-a} [--pad C] PATH [PATH ...]
                                        turn beacon URI paths (proxy/Zeek http.log) back into the victim data.

Design rules (chapter 2.8, insight 6.5)
  - Every field says where it came from.
  - Validation: if the result does not look like what the family produces, exit code 2 ("unknown build").
    Never print a guess as config.

Where : REMnux in MAL-NET (sample files). decode-beacon needs no sample and may also run on ANL01 (L2-05)
        against exported URI lists.
        python3 -I ~/tools/L3-05-config-extract.py xorscan /cases/l305/Lab13-01.bin
        python3 -I ~/tools/L3-05-config-extract.py lab13 /cases/l305/Lab13-01.bin --hostname DESKTOP-FIN07
        python3 -I ~/tools/L3-05-config-extract.py lab14 /cases/t2155/A.bin --pad a
        python3 -I ~/tools/L3-05-config-extract.py decode-beacon --scheme b64 /REVTS1RPUC1GSU4w/
Needs : pefile. Python 3.12. NOT run in the authoring environment.
Data  : decode-beacon output contains client host names and user names (SENSITIVE DATA).
Exit  : 0 ok, 2 validation failed / unknown build, 1 usage or I/O error.
"""

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys

try:
    import pefile
except ImportError:
    sys.exit("pefile is missing: pip install --user pefile")

STD_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
TLDS = rb"(?:com|net|org|info|biz|io|co|ru|cn|top|xyz|online|site|club|pw|cc|tk|me|us|uk|de|ir|example|test|local|internal|lab)"
RE_DOMAIN = re.compile(rb"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,5}" + TLDS + rb"\b")
RE_URL = re.compile(rb"(?i)https?://[\x21-\x7e]{4,200}")
RE_IPV4 = re.compile(rb"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
RE_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
XOR_TABLES = [bytes(b ^ k for b in range(256)) for k in range(256)]


def sha256_file(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def load_pe(path: str):
    try:
        return pefile.PE(path)
    except pefile.PEFormatError as e:
        print(f"ERROR: not a valid PE: {e}", file=sys.stderr)
        sys.exit(1)


def resources(pe):
    """yield (label, file_offset, data) for every resource leaf."""
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return
    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        tname = str(t.name) if t.name is not None else pefile.RESOURCE_TYPE.get(t.struct.Id, str(t.struct.Id))
        for n in getattr(getattr(t, "directory", None), "entries", []):
            nid = str(n.name) if n.name is not None else str(n.struct.Id)
            for lang in getattr(getattr(n, "directory", None), "entries", []):
                rva, size = lang.data.struct.OffsetToData, lang.data.struct.Size
                try:
                    yield (f"resource {tname}/{nid}/{lang.struct.Id:#x}", t.struct.Id if t.name is None else None,
                           n.struct.Id if n.name is None else None, pe.get_offset_from_rva(rva),
                           pe.get_data(rva, size))
                except Exception:
                    continue


def printable_ratio(data: bytes) -> float:
    return sum(1 for b in data if 32 <= b < 127) / len(data) if data else 0.0


def ascii_strings(raw: bytes):
    return [m.group().decode("ascii") for m in RE_ASCII.finditer(raw)]


def find_b64_alphabets(raw: bytes):
    """64-char runs of distinct Base64 characters: the standard alphabet or a custom permutation."""
    out = []
    for m in re.finditer(rb"[A-Za-z0-9+/]{64}", raw):
        s = m.group()
        if len(set(s)) == 64:
            out.append(("standard" if s == STD_B64 else "custom", s.decode(), m.start()))
    return out


# ------------------------------------------------------------------------------------------------ xorscan
def cmd_xorscan(a) -> int:
    pe = load_pe(a.file)
    print(f"== L3-05 xorscan : {a.file} ==")
    print(f"candidates (single-byte XOR, min length {a.min}):")
    seen, n = set(), 0
    blobs = [(lbl, off, data, True) for (lbl, _t, _i, off, data) in resources(pe)]
    for s in pe.sections:
        data = s.get_data()
        if 0 < len(data) <= 4 * 1024 * 1024:
            sname = s.Name.rstrip(b"\x00").decode("latin-1")
            blobs.append(("section " + sname, s.PointerToRawData, data, False))
    for label, off, data, is_rsrc in blobs:
        for k in range(1, 256):
            dec = data.translate(XOR_TABLES[k])
            if is_rsrc and len(data) <= 512 and printable_ratio(dec.rstrip(b"\x00")) < 0.9:
                continue
            for rx, kind in ((RE_URL, "url"), (RE_DOMAIN, "domain"), (RE_IPV4, "ipv4")):
                for m in rx.finditer(dec):
                    val = m.group()
                    if len(val) < a.min:
                        continue
                    key = (label, k, val.lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    n += 1
                    print(f"  {label:<32} off {off + m.start():#010x}  len {len(val):<4} key {k:#04x}  -> "
                          f"{val.decode('latin-1')}   [{kind}]")
    print(f"{n} candidate(s). A candidate is a hypothesis: confirm the key and the routine in Ghidra.")
    return 0 if n else 2


# ------------------------------------------------------------------------------------------------ lab13
def cmd_lab13(a) -> int:
    pe = load_pe(a.file)
    raw = open(a.file, "rb").read()
    cands = [(lbl, tid, rid, off, data) for (lbl, tid, rid, off, data) in resources(pe)
             if tid == 10 and len(data) <= 512 and (a.rsrc_id is None or rid == a.rsrc_id)]
    c2, src = None, None
    for lbl, _tid, _rid, off, data in cands:
        keys = [a.key] if a.key is not None else range(1, 256)
        for k in keys:
            dec = data.translate(XOR_TABLES[k]).rstrip(b"\x00")
            m = RE_DOMAIN.fullmatch(dec) or RE_IPV4.fullmatch(dec)
            if m:
                c2 = dec.decode("ascii")
                src = f"{lbl}, file offset {off:#x}, {len(data)} bytes, XOR {k:#04x}"
                break
        if c2:
            break

    strs = ascii_strings(raw)
    tmpl = next((s for s in strs if re.fullmatch(r"https?://%s/%s/?", s)), None)
    ua = next((s for s in strs if s.startswith("Mozilla/")), None)
    alph = find_b64_alphabets(raw)

    problems = []
    if not c2:
        problems.append("no small RT_RCDATA resource decodes to a domain/IPv4")
    if not tmpl:
        problems.append("URL template http://%s/%s/ not found")
    if problems:
        print(f"ERROR: unknown build or not lab13 layout: {'; '.join(problems)}", file=sys.stderr)
        return 2

    cfg = {
        "extractor": "L3-05 lab13 v1",
        "file_sha256": sha256_file(a.file),
        "family": "PMA-Lab13-01 (training sample)",
        "c2_host": c2,
        "c2_source": src,
        "url_template": tmpl,
        "user_agent": ua or "not found as a plain string",
        "base64_alphabet": alph[0][0] if alph else "not found",
        "beacon_path": "base64(hostname[:12])",
        "beacon_interval_ms": "not extracted statically (Ghidra: Sleep argument)",
    }
    if alph and alph[0][0] == "custom":
        cfg["base64_custom_alphabet"] = alph[0][1]
    if a.hostname:
        part = base64.b64encode(a.hostname.encode()[:12]).decode()
        cfg["example_beacon_for_hostname"] = tmpl.replace("%s", c2, 1).replace("%s", part, 1)
    cfg["validation"] = "ok: c2_host looks like a domain; template has 2 placeholders; " + \
                        ("UA found" if ua else "UA NOT found")
    print(json.dumps(cfg, indent=2))
    return 0


# ------------------------------------------------------------------------------------------------ lab14
def cmd_lab14(a) -> int:
    raw = open(a.file, "rb").read()
    strs = ascii_strings(raw)
    tmpl = next((s for s in strs if re.search(r"https?://[^/\s]+/.*%s/%c\.png", s)), None)
    if not tmpl:
        print(f"ERROR: no lab14 URL template found in {a.file} (packed or unknown build).", file=sys.stderr)
        return 2
    host = re.match(r"https?://([^/]+)/", tmpl).group(1)
    fmt = next((s for s in strs if re.fullmatch(r"(?:%c%c:){5}%c%c-%s", s)), None)
    alph = find_b64_alphabets(raw)
    apis = [api for api in ("URLDownloadToCacheFileA", "GetCurrentHwProfileA", "GetUserNameA", "CreateProcessA")
            if api.encode() in raw]
    if not RE_DOMAIN.fullmatch(host.encode()) and not RE_IPV4.fullmatch(host.encode()):
        print(f"ERROR: template host '{host}' does not look like a domain/IPv4 (unknown build).", file=sys.stderr)
        return 2
    cfg = {
        "extractor": "L3-05 lab14 v1",
        "file_sha256": sha256_file(a.file),
        "family": "PMA-Lab14-01 (training sample)",
        "url_template": tmpl,
        "c2_host": host,
        "beacon_fields_format": fmt or "not found (verify in Ghidra)",
        "base64_alphabet": alph[0][0] if alph else "not found",
        "base64_padding": f"{a.pad} (analyst-supplied from Ghidra)" if a.pad else "unknown (supply --pad from Ghidra)",
        "filename_rule": "last character of the encoded path, plus .png",
        "download_api": "URLDownloadToCacheFileA" if "URLDownloadToCacheFileA" in apis else "not found",
        "apis_seen_as_strings": apis,
        "validation": "ok: template has %s and %c; host looks like a domain",
    }
    print(json.dumps(cfg, indent=2))
    return 0


# ------------------------------------------------------------------------------------------------ decode-beacon
def _b64_try(s: str):
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def cmd_decode(a) -> int:
    pad = a.pad or ("a" if a.scheme == "b64pad-a" else "=")
    rc = 0
    for path in a.paths:
        segs = [x for x in path.split("/") if x]
        if not segs:
            print(f"{path}  ->  (no path segment)")
            rc = 2
            continue
        enc = segs[0]
        cands = [enc]
        if pad != "=":
            if enc.endswith(pad * 2):
                cands.append(enc[:-2] + "==")
            if enc.endswith(pad):
                cands.append(enc[:-1] + "=")
        best = None
        for c in cands:
            d = _b64_try(c)
            if d is not None and printable_ratio(d) == 1.0:
                best = (c, d)
        if best is None:
            for c in cands:
                d = _b64_try(c)
                if d is not None:
                    best = (c, d)
                    break
        if best is None:
            print(f"{path}  ->  not valid base64 for scheme {a.scheme}")
            rc = 2
            continue
        label = "standard alphabet" if pad == "=" else f"pad '{pad}'"
        print(f"{path}  ->  {best[1]!r}   (base64, {label})")
        if len(segs) > 1 and segs[1].endswith(".png"):
            fname = segs[1][:-4]
            ok = fname == enc[-1:]
            print(f"  check: file name '{fname}' {'==' if ok else '!='} last char of encoded part '{enc[-1:]}' -> "
                  f"{'consistent' if ok else 'NOT consistent'} with lab14 template")
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="L3-05 config extraction (PMA training families)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("xorscan")
    p.add_argument("file")
    p.add_argument("--min", type=int, default=8)
    p = sub.add_parser("lab13")
    p.add_argument("file")
    p.add_argument("--key", type=lambda x: int(x, 0), default=None)
    p.add_argument("--rsrc-id", type=int, default=None)
    p.add_argument("--hostname")
    p = sub.add_parser("lab14")
    p.add_argument("file")
    p.add_argument("--pad", default=None)
    p = sub.add_parser("decode-beacon")
    p.add_argument("--scheme", choices=["b64", "b64pad-a"], default="b64")
    p.add_argument("--pad", default=None)
    p.add_argument("paths", nargs="+")
    a = ap.parse_args()
    return {"xorscan": cmd_xorscan, "lab13": cmd_lab13, "lab14": cmd_lab14, "decode-beacon": cmd_decode}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

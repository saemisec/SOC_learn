#!/usr/bin/env python3
"""
L2-07 : Malware triage - static PE triage for one file.

Reads a PE file with pefile and prints, without executing anything:
  - size, MD5, SHA1, SHA256, imphash
  - machine, EXE/DLL, subsystem, TimeDateStamp (forgeable), entry point and the section that holds it
  - Authenticode presence (security directory size only; it does NOT validate the signature)
  - overlay (data after the last section)
  - per-section virtual address, virtual size, raw size, Shannon entropy and R/W/X flags
  - imports by DLL (ordinals resolved by pefile where it can), exports
  - findings: packer hints, RWX sections, high entropy, suspicious API categories

Where : REMnux (pefile is installed there) inside MAL-NET. The sample is untrusted data: keep it in its own
        directory, keep this script elsewhere, and run Python in isolated mode:

    python3 -I L2-07-pe-triage.py /cases/pma/Lab01-02.exe
    python3 -I L2-07-pe-triage.py /cases/pma/Lab01-02.exe --json > lab0102.json

Thresholds (entropy > 7.2, "few imports" < 10) are rules of thumb, not standards.
Written against Python 3.12 and pefile 2023+. Not executed in the authoring environment.
"""
import argparse
import datetime
import hashlib
import json
import math
import sys

try:
    import pefile
except ImportError:
    print("pefile is not installed (it is on REMnux). pip install pefile in the build phase only.", file=sys.stderr)
    sys.exit(2)

MACHINES = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}
SUBSYSTEMS = {1: "native", 2: "GUI", 3: "console", 9: "WinCE GUI", 10: "EFI application"}

API_CATEGORIES = {
    "network": ["internetopen", "internetopenurl", "internetconnect", "httpopenrequest", "httpsendrequest",
                "urldownloadtofile", "wsastartup", "connect", "send", "recv", "winhttpopen", "winhttpsendrequest",
                "getaddrinfo", "gethostbyname"],
    "persist": ["regsetvalue", "regcreatekey", "createservice", "startservicectrldispatcher", "openscmanager",
                "changeserviceconfig"],
    "inject": ["openprocess", "virtualallocex", "writeprocessmemory", "createremotethread", "ntcreatethreadex",
               "queueuserapc", "setthreadcontext", "ntunmapviewofsection", "rtlcreateuserthread"],
    "loader": ["loadlibrary", "getprocaddress", "virtualprotect", "virtualalloc", "ldrloaddll"],
    "file": ["createfile", "writefile", "copyfile", "movefile", "deletefile", "findfirstfile", "findnextfile"],
    "process": ["createprocess", "shellexecute", "winexec"],
    "anti_analysis": ["isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstring",
                      "ntqueryinformationprocess", "gettickcount", "queryperformancecounter"],
    "crypto": ["cryptencrypt", "cryptdecrypt", "cryptacquirecontext", "bcryptencrypt", "bcryptdecrypt"],
    "credential": ["credenumerate", "lsaretrieveprivatedata", "cryptunprotectdata", "samconnect"],
}
PACKER_SECTION_NAMES = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".mpress1", ".mpress2",
                        ".nsp0", ".nsp1", "pec1", "pec2", ".themida", ".vmp0", ".vmp1"}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sec_name(s) -> str:
    return s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")


def sec_flags(s) -> str:
    c = s.Characteristics
    return " ".join(f for f, bit in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)) if c & bit) or "-"


def analyse(path: str) -> dict:
    with open(path, "rb") as fh:
        raw = fh.read()
    out = {
        "file": path,
        "size": len(raw),
        "md5": hashlib.md5(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "entropy_file": round(entropy(raw), 2),
        "findings": [],
    }
    if raw[:2] != b"MZ":
        out["error"] = "not a PE (no MZ). Use file/diec to identify it."
        return out
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except pefile.PEFormatError as e:
        out["error"] = f"PE parse error: {e}"
        return out

    fh_, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    out["machine"] = f"0x{fh_.Machine:x} ({MACHINES.get(fh_.Machine, 'other')})"
    out["pe_type"] = "PE32+" if oh.Magic == 0x20b else "PE32"
    out["kind"] = "DLL" if fh_.Characteristics & 0x2000 else "EXE"
    out["subsystem"] = f"{oh.Subsystem} ({SUBSYSTEMS.get(oh.Subsystem, 'other')})"
    ts = fh_.TimeDateStamp
    try:
        out["timestamp"] = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        out["timestamp"] = f"invalid (0x{ts:x})"
    try:
        out["imphash"] = pe.get_imphash() or "-"
    except Exception:
        out["imphash"] = "-"

    ep = oh.AddressOfEntryPoint
    ep_sec = None
    sections = []
    for i, s in enumerate(pe.sections):
        name = sec_name(s)
        ent = round(s.get_entropy(), 2)
        sections.append({"index": i, "name": name, "vaddr": f"0x{s.VirtualAddress:x}",
                         "vsize": f"0x{s.Misc_VirtualSize:x}", "rawsize": f"0x{s.SizeOfRawData:x}",
                         "entropy": ent, "flags": sec_flags(s)})
        if s.contains_rva(ep):
            ep_sec = (i, name)
    out["sections"] = sections
    out["entry_point"] = f"0x{ep:08X} in section {ep_sec[1] if ep_sec else '(none - outside all sections)'}"

    sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    out["signature"] = (f"present ({sec_dir.Size} bytes; NOT validated here - use sigcheck/osslsigncode)"
                        if sec_dir.Size else "none (security directory empty)")
    ov = pe.get_overlay_data_start_offset()
    out["overlay"] = (f"{len(raw) - ov} bytes at offset 0x{ov:x}, entropy {round(entropy(raw[ov:]), 2)}"
                      if ov else "none")

    imports, n_funcs = {}, 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("latin-1", errors="replace")
        names = []
        for imp in entry.imports:
            if imp.name:
                names.append(imp.name.decode("latin-1", errors="replace"))
            else:
                names.append(f"ordinal_{imp.ordinal}")
        imports[dll] = names
        n_funcs += len(names)
    out["imports"] = imports
    out["import_count"] = n_funcs
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exports.append(e.name.decode("latin-1", errors="replace") if e.name else f"ordinal_{e.ordinal}")
    out["exports"] = exports

    # ---------------- findings ----------------
    f = out["findings"]
    names_l = {s["name"].lower() for s in sections}
    hits = sorted(n for n in names_l if n in PACKER_SECTION_NAMES)
    if hits:
        f.append(f"[packer]      packer-like section names: {', '.join(hits)}")
    zero_raw = [s["name"] for s in sections if int(s["rawsize"], 16) == 0 and int(s["vsize"], 16) > 0]
    if zero_raw:
        f.append(f"[packer]      raw size 0 but virtual size > 0: {', '.join(zero_raw)}")
    if ep_sec and ep_sec[0] != 0:
        f.append(f"[packer]      entry point is not in the first section: {ep_sec[1]}")
    if not ep_sec:
        f.append("[packer]      entry point outside every section")
    flat = [fn.lower() for fns in imports.values() for fn in fns]
    has_loader = any(fn.startswith("loadlibrary") for fn in flat) and any(fn.startswith("getprocaddress") for fn in flat)
    if n_funcs < 10 and has_loader:
        f.append(f"[packer]      only {n_funcs} imported functions, with LoadLibrary/GetProcAddress")
    elif n_funcs < 5:
        f.append(f"[packer]      only {n_funcs} imported functions")
    for s in sections:
        if s["entropy"] > 7.2:
            f.append(f"[entropy]     section {s['name']} entropy {s['entropy']} (> 7.2: compressed or encrypted data)")
    rwx = [s["name"] for s in sections if "W" in s["flags"] and "X" in s["flags"]]
    if rwx:
        f.append(f"[rwx]         writable and executable section: {', '.join(rwx)}")
    for cat, keys in API_CATEGORIES.items():
        found = sorted({fn for fns in imports.values() for fn in fns
                        if any(fn.lower().rstrip("aw").startswith(k) or fn.lower().startswith(k) for k in keys)})
        if found and cat != "loader":
            f.append(f"[api:{cat}] {', '.join(found[:12])}{' ...' if len(found) > 12 else ''}")
    if any(d.lower() == "ws2_32.dll" and all(n.startswith("ordinal_") for n in fns) for d, fns in imports.items()):
        f.append("[import]      WS2_32.dll imported by ordinal only")
    if out["timestamp"].startswith("invalid") or ts == 0:
        f.append("[header]      TimeDateStamp is zero or invalid")
    else:
        year = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).year
        if year < 2000 or year > datetime.datetime.now(datetime.timezone.utc).year:
            f.append(f"[header]      TimeDateStamp year {year} is implausible (forged or zeroed)")

    packed = sum(1 for x in f if x.startswith("[packer]")) >= 2 or any(x.startswith("[entropy]") for x in f)
    out["hint"] = ("looks PACKED. Unpack (UPX: upx -d) or go dynamic. Imports are the stub's, not the payload's."
                   if packed else "no strong packing signs. Read imports and strings as they are.")
    return out


def print_text(o: dict) -> None:
    print(f"== L2-07 pe-triage : {o['file']} ==")
    print(f"size        : {o['size']} bytes")
    for k in ("md5", "sha1", "sha256"):
        print(f"{k:<12}: {o[k]}")
    if "error" in o:
        print(f"error       : {o['error']}")
        print(f"entropy     : whole file {o['entropy_file']}")
        return
    print(f"imphash     : {o['imphash']}")
    print(f"type        : {o['pe_type']}  machine={o['machine']}  {o['kind']}  subsystem={o['subsystem']}")
    print(f"timestamp   : {o['timestamp']}  [TimeDateStamp, forgeable]")
    print(f"entry point : {o['entry_point']}")
    print(f"signature   : {o['signature']}")
    print(f"overlay     : {o['overlay']}")
    print(f"entropy     : whole file {o['entropy_file']}")
    print("\nsections:")
    print(f"  {'name':<9} {'vaddr':<9} {'vsize':<9} {'rawsize':<9} {'entropy':<8} flags")
    for s in o["sections"]:
        print(f"  {s['name']:<9} {s['vaddr']:<9} {s['vsize']:<9} {s['rawsize']:<9} {s['entropy']:<8.2f} {s['flags']}")
    print(f"\nimports : {len(o['imports'])} DLLs, {o['import_count']} functions")
    for dll, fns in o["imports"].items():
        print(f"  {dll:<14} {', '.join(fns)}")
    if o["exports"]:
        print(f"\nexports : {', '.join(o['exports'][:40])}{' ...' if len(o['exports']) > 40 else ''}")
    print("\nfindings:")
    for x in o["findings"] or ["(none)"]:
        print(f"  {x}")
    print(f"hint        : {o['hint']}")


def main() -> None:
    ap = argparse.ArgumentParser(description="L2-07 static PE triage (never executes the sample)")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    a = ap.parse_args()
    o = analyse(a.path)
    if a.json:
        print(json.dumps(o, indent=2))
    else:
        print_text(o)


if __name__ == "__main__":
    main()

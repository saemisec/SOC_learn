#!/usr/bin/env python3
"""
L3-05 : Advanced malware analysis - deep PE inspection (static, nothing is executed).

Extends L2-07-pe-triage.py with: all data directories, Rich header (entries + hash), TLS callbacks,
resources with entropy / file offset / preview, overlay, debug (PDB path), exports, delay imports,
RVA -> VA -> file offset conversion, and findings aimed at reverse engineering.

Where : REMnux inside MAL-NET (L2-07). The sample is untrusted data:
        python3 -I ~/tools/L3-05-pe-deep.py /cases/l305/Lab13-01.bin
        python3 -I ~/tools/L3-05-pe-deep.py /cases/l305/Lab13-01.bin --rva 0x80A0
        python3 -I ~/tools/L3-05-pe-deep.py /cases/t2155/A.bin --json > A-pe.json
Needs : pefile (present on REMnux). Written for Python 3.12. NOT run in the authoring environment.
Data  : output may contain client file paths (PDB) and hashes; treat as case data.
"""

import argparse
import hashlib
import json
import math
import string
import sys

try:
    import pefile
except ImportError:
    sys.exit("pefile is missing: pip install --user pefile")

DIR_NAMES = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
             "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT",
             "DELAY_IMPORT", "CLR_RUNTIME", "RESERVED"]
SCN_EXEC, SCN_READ, SCN_WRITE = 0x20000000, 0x40000000, 0x80000000
KNOWN_MAGIC = {b"MZ": "PE", b"PK\x03\x04": "ZIP", b"\x89PNG": "PNG", b"GIF8": "GIF", b"\xff\xd8\xff": "JPEG",
               b"BM": "BMP", b"\x1f\x8b": "GZIP", b"7z\xbc\xaf": "7Z", b"Rar!": "RAR", b"%PDF": "PDF",
               b"\xd0\xcf\x11\xe0": "OLE", b"<?xml": "XML", b"\x00\x00\x01\x00": "ICO"}
PRINTABLE = set(bytes(string.printable, "ascii"))


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def printable_ratio(data: bytes) -> float:
    return sum(1 for b in data if b in PRINTABLE) / len(data) if data else 0.0


def magic_of(data: bytes) -> str:
    for m, name in KNOWN_MAGIC.items():
        if data.startswith(m):
            return name
    return ""


def sec_name(s) -> str:
    return s.Name.rstrip(b"\x00").decode("latin-1", "replace")


def sec_flags(s) -> str:
    c = s.Characteristics
    return ("R" if c & SCN_READ else "-") + ("W" if c & SCN_WRITE else "-") + ("X" if c & SCN_EXEC else "-")


def section_for_rva(pe, rva):
    for s in pe.sections:
        if s.contains_rva(rva):
            return s
    return None


def preview(data: bytes, n: int = 12) -> str:
    hexpart = " ".join(f"{b:02x}" for b in data[:n])
    txt = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:n])
    return f"{hexpart}  {txt}"


def rva_info(pe, rva: int) -> dict:
    s = section_for_rva(pe, rva)
    base = pe.OPTIONAL_HEADER.ImageBase
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        off = None
    return {"rva": rva, "va": base + rva, "file_offset": off, "section": sec_name(s) if s else None}


def read_ptr(pe, va: int, is64: bool):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    size = 8 if is64 else 4
    data = pe.get_data(rva, size)
    return int.from_bytes(data, "little")


def analyse(path: str) -> dict:
    raw = open(path, "rb").read()
    pe = pefile.PE(data=raw)
    oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
    is64 = oh.Magic == 0x20B
    r = {"file": path, "size": len(raw),
         "md5": hashlib.md5(raw).hexdigest(), "sha256": hashlib.sha256(raw).hexdigest()}
    try:
        r["imphash"] = pe.get_imphash()
    except Exception:
        r["imphash"] = None

    r["type"] = {"format": "PE32+" if is64 else "PE32", "machine": hex(fh.Machine),
                 "dll": bool(fh.Characteristics & 0x2000), "subsystem": oh.Subsystem}
    r["image_base"] = oh.ImageBase
    ep = oh.AddressOfEntryPoint
    eps = section_for_rva(pe, ep)
    r["entry_rva"] = ep
    r["entry_section"] = sec_name(eps) if eps else None
    r["size_of_image"] = oh.SizeOfImage
    r["dll_characteristics"] = oh.DllCharacteristics
    r["aslr"] = bool(oh.DllCharacteristics & 0x0040)
    r["nx"] = bool(oh.DllCharacteristics & 0x0100)
    r["checksum_header"] = oh.CheckSum
    r["timestamp"] = fh.TimeDateStamp

    # data directories
    dirs = []
    for i, d in enumerate(oh.DATA_DIRECTORY):
        if d.VirtualAddress or d.Size:
            name = DIR_NAMES[i] if i < len(DIR_NAMES) else str(i)
            loc = "file offset" if i == 4 else (sec_name(section_for_rva(pe, d.VirtualAddress))
                                                if section_for_rva(pe, d.VirtualAddress) else "outside sections")
            dirs.append({"index": i, "name": name, "rva": d.VirtualAddress, "size": d.Size, "in": loc})
    r["data_directories"] = dirs

    # sections
    secs = []
    for s in pe.sections:
        data = s.get_data()
        secs.append({"name": sec_name(s), "vaddr": s.VirtualAddress, "vsize": s.Misc_VirtualSize,
                     "raw_off": s.PointerToRawData, "rawsize": s.SizeOfRawData,
                     "entropy": round(entropy(data), 2), "flags": sec_flags(s),
                     "characteristics": s.Characteristics})
    r["sections"] = secs

    # rich header
    rich = {"present": False}
    try:
        rh = pe.parse_rich_header()
        if rh:
            vals = rh.get("values", [])
            entries = [{"comp_id": vals[i], "count": vals[i + 1]} for i in range(0, len(vals) - 1, 2)]
            rich = {"present": True, "entries": entries, "key": rh.get("key").hex() if rh.get("key") else None}
            try:
                rich["hash"] = pe.get_rich_header_hash()
            except Exception:
                rich["hash"] = None
    except Exception:
        pass
    r["rich"] = rich

    # TLS callbacks
    tls = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        try:
            for i in range(32):
                p = read_ptr(pe, cb_va + i * (8 if is64 else 4), is64)
                if p == 0:
                    break
                tls.append(p)
        except Exception:
            pass
    r["tls_callbacks"] = tls

    # imports (+ delay imports)
    imps, n_funcs = [], 0
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []):
            funcs = []
            for imp in entry.imports:
                name = imp.name.decode("latin-1") if imp.name else None
                if imp.import_by_ordinal:
                    funcs.append(f"{name} (ord {imp.ordinal})" if name else f"ord {imp.ordinal}")
                else:
                    funcs.append(name or "?")
            n_funcs += len(funcs)
            imps.append({"dll": entry.dll.decode("latin-1"), "delay": attr.endswith("DELAY_IMPORT"),
                         "functions": funcs})
    r["imports"] = imps
    r["import_count"] = n_funcs

    # exports
    exps = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exps.append({"ordinal": e.ordinal, "name": e.name.decode("latin-1") if e.name else None,
                         "forwarder": e.forwarder.decode("latin-1") if e.forwarder else None})
    r["exports"] = exps

    # resources
    res = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(t.name) if t.name is not None else pefile.RESOURCE_TYPE.get(t.struct.Id, str(t.struct.Id))
            if not hasattr(t, "directory"):
                continue
            for n in t.directory.entries:
                nid = str(n.name) if n.name is not None else str(n.struct.Id)
                if not hasattr(n, "directory"):
                    continue
                for lang in n.directory.entries:
                    rva, size = lang.data.struct.OffsetToData, lang.data.struct.Size
                    try:
                        data = pe.get_data(rva, size)
                        off = pe.get_offset_from_rva(rva)
                    except Exception:
                        data, off = b"", None
                    res.append({"type": tname, "type_id": t.struct.Id if t.name is None else None,
                                "id": nid, "lang": f"{lang.struct.Id:#06x}",
                                "rva": rva, "file_off": off, "size": size,
                                "entropy": round(entropy(data), 2), "magic": magic_of(data),
                                "printable": round(printable_ratio(data), 2), "preview": preview(data)})
    r["resources"] = res

    # overlay
    ov = pe.get_overlay_data_start_offset()
    if ov is not None and ov < len(raw):
        od = raw[ov:]
        r["overlay"] = {"offset": ov, "size": len(od), "entropy": round(entropy(od), 2), "magic": magic_of(od)}
    else:
        r["overlay"] = None

    # debug / PDB
    pdbs = []
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        pdb = getattr(getattr(d, "entry", None), "PdbFileName", None)
        if pdb:
            pdbs.append(pdb.rstrip(b"\x00").decode("latin-1", "replace"))
    r["pdb"] = pdbs

    r["clr"] = bool(len(oh.DATA_DIRECTORY) > 14 and oh.DATA_DIRECTORY[14].VirtualAddress)
    r["upx_marker"] = b"UPX!" in raw[:0x400]
    r["findings"] = findings(r)
    pe.close()
    return r


def findings(r: dict) -> list:
    f = []
    secs = r["sections"]
    names = [s["name"] for s in secs]
    allf = [fn for i in r["imports"] for fn in i["functions"]]
    lowf = [x.lower() for x in allf]

    # packer hints
    raw0x = [s["name"] for s in secs if s["rawsize"] == 0 and s["vsize"] > 0 and "X" in s["flags"]]
    if raw0x:
        f.append(("packer", f"raw size 0 but executable: {', '.join(raw0x)}"))
    if secs and r["entry_section"] and r["entry_section"] != secs[0]["name"]:
        f.append(("packer", f"entry point not in first section: {r['entry_section']}"))
    for s in secs:
        if s["entropy"] > 7.2 and s["rawsize"] > 0x200:
            f.append(("entropy", f"{s['name']} {s['entropy']}"))
        if "W" in s["flags"] and "X" in s["flags"]:
            f.append(("rwx", f"writable and executable section: {s['name']}"))
    if r["import_count"] <= 12 and any(x.startswith("getprocaddress") for x in lowf) \
            and any(x.startswith("loadlibrary") for x in lowf):
        f.append(("packer", f"only {r['import_count']} imported functions, with LoadLibrary/GetProcAddress"))
    if raw0x and not r["upx_marker"]:
        f.append(("packer", "no 'UPX!' marker in the headers although the layout is UPX-like"))

    # resources
    for res in r["resources"]:
        tag = f"{res['type']}/{res['id']}"
        if res["magic"] == "PE":
            f.append(("resource", f"{tag} starts with MZ: embedded PE"))
        elif res["size"] >= 4096 and res["entropy"] > 7.2 and not res["magic"]:
            f.append(("resource", f"{tag} {res['size']} bytes, entropy {res['entropy']}: encrypted/compressed blob"))
        elif res["type"] in ("RT_RCDATA", "10") and 8 <= res["size"] <= 512 and not res["magic"] \
                and res["printable"] >= 0.6:
            f.append(("resource", f"{tag} is {res['size']} bytes, not a known format, printable-ish: "
                                  f"candidate ENCODED CONFIG"))

    # APIs
    groups = {
        "api:rsrc": ("findresource", "loadresource", "lockresource"),
        "api:network": ("internetopen", "internetopenurl", "internetreadfile", "httpsendrequest", "winhttp",
                        "urldownloadto", "connect", "wsastartup", "send", "recv"),
        "api:recon": ("gethostname", "getcomputername", "getusername", "getcurrenthwprofile"),
        "api:inject": ("virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection"),
        "api:antidebug": ("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                          "outputdebugstring"),
        "api:timing": ("gettickcount", "queryperformancecounter"),
    }
    for tag, pats in groups.items():
        hits = sorted({a for a in allf if any(a.lower().startswith(p) for p in pats)})
        if hits:
            f.append((tag, ", ".join(hits[:8])))

    if r["tls_callbacks"]:
        f.append(("tls", f"{len(r['tls_callbacks'])} TLS callback(s): code runs BEFORE the entry point"))
    if r["overlay"]:
        o = r["overlay"]
        f.append(("overlay", f"{o['size']} bytes at {o['offset']:#x}, entropy {o['entropy']} {o['magic']}"))
    if r["clr"]:
        f.append(("dotnet", "CLR directory present: use dnSpyEx/ILSpy, not Ghidra"))
    if not r["aslr"]:
        f.append(("aslr", f"DYNAMIC_BASE off: addresses in the debugger will equal Ghidra "
                          f"({r['image_base']:#010x} base)"))
    if r["pdb"]:
        f.append(("pdb", f"PDB path(s): {'; '.join(r['pdb'])}  (pivot; forgeable)"))
    if not r["rich"].get("present"):
        f.append(("rich", "no Rich header (non-MSVC linker, stripped, or packer)"))
    return f


def hint(r: dict) -> str:
    packed = any(t == "packer" for t, _ in r["findings"])
    if packed:
        return "looks PACKED. Try a known unpacker; else run to OEP in x32dbg/x64dbg and dump with Scylla."
    if any(t == "resource" and "CONFIG" in m for t, m in r["findings"]):
        return "not packed (import count, entropy). Go to Ghidra: start from the resource and the network APIs."
    return "not obviously packed. Go to Ghidra from imports and strings."


def print_text(r: dict) -> None:
    print(f"== L3-05 pe-deep : {r['file']} ==")
    print(f"sha256        : {r['sha256']}")
    print(f"imphash       : {r['imphash']}")
    print(f"rich hash     : {r['rich'].get('hash') if r['rich'].get('present') else 'absent'}")
    t = r["type"]
    print(f"type          : {t['format']}  machine={t['machine']}  {'DLL' if t['dll'] else 'EXE'}  "
          f"subsystem={t['subsystem']}")
    print(f"image base    : {r['image_base']:#010x}   entry RVA {r['entry_rva']:#010x} in {r['entry_section']}   "
          f"size of image {r['size_of_image']:#x}")
    print(f"dll chars     : {r['dll_characteristics']:#06x}  [ASLR {'on' if r['aslr'] else 'off'}, "
          f"NX {'on' if r['nx'] else 'off'}]")
    print(f"checksum      : header {r['checksum_header']:#010x}")
    print(f"timestamp     : {r['timestamp']}  [forgeable]")
    print("\ndata directories (non-empty):")
    for d in r["data_directories"]:
        print(f"  [{d['index']:<2}] {d['name']:<12} rva {d['rva']:#010x} size {d['size']:#06x}  in {d['in']}")
    print("\nsections:")
    print(f"  {'name':<8} {'vaddr':<8} {'vsize':<8} {'raw_off':<8} {'rawsize':<8} {'entropy':<8} flags")
    for s in r["sections"]:
        print(f"  {s['name']:<8} {s['vaddr']:#06x}   {s['vsize']:#06x}   {s['raw_off']:#06x}   "
              f"{s['rawsize']:#06x}   {s['entropy']:<8} {s['flags']}")
    rich = r["rich"]
    print(f"\nrich header   : {len(rich.get('entries', []))} entries" if rich.get("present") else "\nrich header   : none")
    print(f"tls           : {', '.join(hex(x) for x in r['tls_callbacks']) if r['tls_callbacks'] else 'none'}")
    print(f"debug         : {'; '.join(r['pdb']) if r['pdb'] else 'none'}")
    o = r["overlay"]
    ov_txt = "{} bytes at {:#x}".format(o["size"], o["offset"]) if o else "none"
    print(f"overlay       : {ov_txt}")
    if r["resources"]:
        print("\nresources:")
        print(f"  {'type':<12} {'id':<5} {'lang':<6} {'rva':<10} {'file_off':<10} {'size':<6} {'entropy':<8} preview")
        for x in r["resources"]:
            fo = f"{x['file_off']:#010x}" if x["file_off"] is not None else "?"
            print(f"  {x['type']:<12} {x['id']:<5} {x['lang']:<6} {x['rva']:#010x} {fo:<10} {x['size']:<6} "
                  f"{x['entropy']:<8} {x['preview']}")
    print(f"\nimports : {len(r['imports'])} DLLs, {r['import_count']} functions")
    for i in r["imports"]:
        fl = ", ".join(i["functions"][:8]) + (", ..." if len(i["functions"]) > 8 else "")
        print(f"  {i['dll']:<13} {'(delay) ' if i['delay'] else ''}{fl}")
    if r["exports"]:
        print(f"exports : {len(r['exports'])}")
        for e in r["exports"][:10]:
            print(f"  #{e['ordinal']} {e['name']}{' -> ' + e['forwarder'] if e['forwarder'] else ''}")
    print("\nfindings:")
    for tag, msg in r["findings"]:
        print(f"  [{tag}]{' ' * max(1, 13 - len(tag))}{msg}")
    print(f"hint          : {hint(r)}")


def main() -> int:
    ap = argparse.ArgumentParser(description="L3-05 deep PE inspection (static)")
    ap.add_argument("file")
    ap.add_argument("--json", action="store_true", help="full result as JSON")
    ap.add_argument("--rva", help="convert an RVA (hex) to VA and file offset, then exit")
    a = ap.parse_args()
    try:
        if a.rva:
            pe = pefile.PE(a.file, fast_load=True)
            rva = int(a.rva, 16)
            i = rva_info(pe, rva)
            fo = f"{i['file_offset']:#010x}" if i["file_offset"] is not None else "not in file (virtual only)"
            print(f"rva {rva:#010x} -> va {i['va']:#010x} -> file offset {fo} (section {i['section']})")
            return 0
        r = analyse(a.file)
    except pefile.PEFormatError as e:
        print(f"ERROR: not a valid PE: {e}", file=sys.stderr)
        return 2
    if a.json:
        r["findings"] = [{"tag": t, "msg": m} for t, m in r["findings"]]
        print(json.dumps(r, indent=2, default=str))
    else:
        print_text(r)
    return 0


if __name__ == "__main__":
    sys.exit(main())

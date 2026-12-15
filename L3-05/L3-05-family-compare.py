#!/usr/bin/env python3
"""
L3-05 : Advanced malware analysis - "same family?" evidence table for two PE files (static, nothing executed).

Prints each piece of evidence with a STRENGTH (none/weak/medium/strong, chapter 2.12) and refuses to conclude
when one side looks packed: comparing a packer shell with real code is meaningless.

Where : REMnux in MAL-NET.
        python3 -I ~/tools/L3-05-family-compare.py /cases/t2155/A.bin /cases/t2155/B.bin
        python3 -I ~/tools/L3-05-family-compare.py /cases/t2155/A.bin /cases/t2155/B.unpacked.bin
        python3 -I ~/tools/L3-05-family-compare.py A.bin B.unpacked.bin --config A-config.json B-config.json
Needs : pefile. Optional: ppdeep (or ssdeep) and py-tlsh for fuzzy hashes; the column shows "-" without them.
        Python 3.12. NOT run in the authoring environment.
Data  : prints hashes and strings of case samples; treat as case data.
"""

import argparse
import hashlib
import json
import math
import re
import sys

try:
    import pefile
except ImportError:
    sys.exit("pefile is missing: pip install --user pefile")

try:
    import ppdeep as _ssdeep
except ImportError:
    try:
        import ssdeep as _ssdeep
    except ImportError:
        _ssdeep = None
try:
    import tlsh as _tlsh
except ImportError:
    _tlsh = None

SCN_EXEC = 0x20000000
RE_ASCII = re.compile(rb"[\x20-\x7e]{6,}")


def entropy(d: bytes) -> float:
    if not d:
        return 0.0
    c = [0] * 256
    for b in d:
        c[b] += 1
    n = len(d)
    return -sum((x / n) * math.log2(x / n) for x in c if x)


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if (a or b) else 0.0


class Sample:
    def __init__(self, path: str):
        self.path = path
        self.raw = open(path, "rb").read()
        self.pe = pefile.PE(data=self.raw)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        try:
            self.imphash = self.pe.get_imphash()
        except Exception:
            self.imphash = None
        self.rich = None
        try:
            if self.pe.parse_rich_header():
                self.rich = self.pe.get_rich_header_hash()
        except Exception:
            pass
        self.imports = set()
        self.dlls = set()
        for e in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = e.dll.decode("latin-1").lower()
            self.dlls.add(dll.upper().replace(".DLL", ""))
            for i in e.imports:
                fn = i.name.decode("latin-1") if i.name else f"ord{i.ordinal}"
                self.imports.add(f"{dll}!{fn}")
        self.strings = {m.group() for m in RE_ASCII.finditer(self.raw)}
        self.exec_name, self.exec_bytes = self._main_exec()
        self.packed_reasons = self._packing()

    def _main_exec(self):
        best = None
        for s in self.pe.sections:
            if not s.Characteristics & SCN_EXEC:
                continue
            d = s.get_data()
            if not d:
                continue
            score = (entropy(d) < 7.0, len(d))
            if best is None or score > best[0]:
                best = (score, s.Name.rstrip(b"\x00").decode("latin-1"), d)
        return (best[1], best[2]) if best else (None, b"")

    def _packing(self):
        r = []
        secs = self.pe.sections
        if any(s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0 and s.Characteristics & SCN_EXEC for s in secs):
            r.append("raw-0 exec section")
        ep = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if secs and not secs[0].contains_rva(ep):
            r.append("EP not in first section")
        if any(entropy(s.get_data()) > 7.2 and s.SizeOfRawData > 0x200 for s in secs):
            r.append("high entropy")
        if len(self.imports) <= 12 and any("getprocaddress" in x.lower() for x in self.imports):
            r.append("few imports + GetProcAddress")
        # a section that was raw-0 on disk but now carries code (Scylla dump) is NOT packed anymore
        return r if len(r) >= 2 else []


def shingles(d: bytes, k: int = 8, cap: int = 2 * 1024 * 1024) -> set:
    d = d[:cap].rstrip(b"\x00")
    return {d[i:i + k] for i in range(0, max(0, len(d) - k + 1))}


def identical_region(a: bytes, b: bytes):
    a2, b2 = a.rstrip(b"\x00"), b.rstrip(b"\x00")
    if len(a2) >= 256 and b.find(a2) >= 0:
        return f"A exec == B exec[{b.find(a2):#x}:{b.find(a2) + len(a2):#x}]"
    if len(b2) >= 256 and a.find(b2) >= 0:
        return f"B exec == A exec[{a.find(b2):#x}:{a.find(b2) + len(b2):#x}]"
    return None


def rare_shared(a: set, b: set, n: int = 5):
    shared = a & b
    rare = [s for s in shared if b"%" in s or b"http" in s.lower() or len(s) >= 24]
    return sorted(rare, key=len, reverse=True)[:n]


def row(name, val, strength, note):
    print(f"{name:<32} {val:<31} {strength:<10} {note}")


def main() -> int:
    ap = argparse.ArgumentParser(description="L3-05 same-family evidence for two PE files")
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--config", nargs=2, metavar=("A_JSON", "B_JSON"),
                    help="config JSON files from L3-05-config-extract.py to compare (file_sha256 ignored)")
    x = ap.parse_args()
    try:
        A, B = Sample(x.a), Sample(x.b)
    except pefile.PEFormatError as e:
        print(f"ERROR: not a valid PE: {e}", file=sys.stderr)
        return 1

    print("== L3-05 family-compare ==")
    print(f"A : {A.path}\nB : {B.path}\n")
    print(f"{'evidence':<32} {'A vs B':<31} {'strength':<10} note")
    row("sha256", "identical" if A.sha256 == B.sha256 else "different", "none" if A.sha256 != B.sha256 else "strong",
        "inequality proves nothing" if A.sha256 != B.sha256 else "same file")
    row("imphash", "identical" if A.imphash == B.imphash else "different", "weak",
        "packers and Scylla change imports/order")
    rich = ("identical" if A.rich == B.rich and A.rich else
            f"A={'present' if A.rich else 'absent'}  B={'present' if B.rich else 'absent'}"
            if not (A.rich and B.rich) else "different")
    row("rich header hash", rich, "weak", "build-machine hint; forgeable/stripped")
    if _ssdeep:
        try:
            score = _ssdeep.compare(_ssdeep.hash(A.raw), _ssdeep.hash(B.raw))
            row("ssdeep", str(score), "weak", "not meaningful if one side is packed")
        except Exception as e:
            row("ssdeep", "-", "weak", f"error: {e}")
    else:
        row("ssdeep", "-", "weak", "ppdeep/ssdeep not installed")
    if _tlsh:
        try:
            ha, hb = _tlsh.hash(A.raw), _tlsh.hash(B.raw)
            row("tlsh distance", str(_tlsh.diff(ha, hb)) if ha and hb and ha != "TNULL" and hb != "TNULL" else "-",
                "weak", "lower = closer; same caveat")
        except Exception as e:
            row("tlsh distance", "-", "weak", f"error: {e}")
    else:
        row("tlsh distance", "-", "weak", "py-tlsh not installed")
    ij = jaccard(A.imports, B.imports)
    row("import set (unordered) jaccard", f"{ij:.2f}", "medium",
        f"{len(A.imports & B.imports)} shared; A {len(A.imports)}, B {len(B.imports)}")
    row("shared DLLs", " ".join(sorted(A.dlls & B.dlls))[:31] or "-", "weak", "same DLL set is a hint only")
    sj = jaccard(A.strings, B.strings)
    row("string set jaccard (>=6 ascii)", f"{sj:.2f}", "medium", "")
    ej = jaccard(shingles(A.exec_bytes), shingles(B.exec_bytes))
    row("exec-section 8-gram jaccard", f"{ej:.2f}", "strong", f"A:{A.exec_name} vs B:{B.exec_name}; only if both unpacked")
    ident = identical_region(A.exec_bytes, B.exec_bytes)
    if ident:
        row("identical exec bytes", ident[:31], "strong", "byte-identical code region")
    rs = rare_shared(A.strings, B.strings)
    if rs:
        print(f"{'shared rare strings (sample)':<32} {rs[0].decode('latin-1')}")
        for s in rs[1:]:
            print(f"{'':<32} {s.decode('latin-1')}")
    pa = "YES (" + ", ".join(A.packed_reasons) + ")" if A.packed_reasons else "no"
    pb = "YES (" + ", ".join(B.packed_reasons) + ")" if B.packed_reasons else "no"
    print(f"{'packing hints':<32} A={pa}  B={pb}")

    cfg_same = None
    if x.config:
        ca, cb = (json.load(open(p)) for p in x.config)
        for c in (ca, cb):
            c.pop("file_sha256", None)
        cfg_same = ca == cb
        row("config (same extractor)", "identical" if cfg_same else "different", "strong",
            "algorithm + layout must match for the extractor to work")

    print()
    if A.packed_reasons or B.packed_reasons:
        print("summary : NOT COMPARABLE YET. A packed side was detected. Unpack it (or dump it from memory) "
              "and compare again.")
    elif ident or ej >= 0.8:
        print("summary : STRONG similarity on code. "
              + ("Likely same build repacked. " if ident else "")
              + "Confirm with config and function matching (Ghidra Version Tracking / BSim).")
    elif ij >= 0.9 and sj >= 0.6:
        print("summary : MEDIUM similarity (imports + strings). Code differs: compare functions in Ghidra.")
    else:
        print("summary : WEAK or no similarity on these features. Not proof of a different family "
              "(obfuscation, rewrite); check config and behaviour.")
    if cfg_same is False:
        print("note    : configs differ; a family can change config per build. Compare the config STRUCTURE.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

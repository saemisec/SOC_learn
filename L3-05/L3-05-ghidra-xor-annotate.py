# L3-05 : decode an XOR-encoded blob in the current program and annotate it (EOL comment + label).
# Single-byte or repeating multi-byte key. Reads program memory only; nothing is executed.
#
# GUI   : put the cursor on the blob (or select it) and run from Script Manager.
#         Asks for address, length and key (hex bytes, e.g. "3b" or "31 71 61 7a 32 77 73 78 33 65 64 63").
# Headless (Ghidra analyzeHeadless):
#         analyzeHeadless /cases/l305/ghidra L305 -import /cases/l305/Lab13-01.bin \
#             -scriptPath ~/tools -postScript L3-05-ghidra-xor-annotate.py 004080a0 32 3b
#
# Written to run under Jython (Python 2.7 syntax) and PyGhidra (Python 3): no f-strings, only the Ghidra
# FlatProgramAPI. If your Ghidra 12.x runs .py scripts with PyGhidra only, nothing changes; if it needs a
# runtime tag for PyGhidra, add it per your version's documentation (chapter 10.4).
# Where : REMnux (or FLARE-VM) inside MAL-NET. The Ghidra project contains the sample: it never leaves MAL-NET.
# NOT run in the authoring environment.
#
# @author SOC lab (L3-05)
# @category L3-05
# @menupath Tools.L3-05.XOR annotate

import re

from ghidra.program.model.symbol import SourceType


def parse_key(text):
    parts = re.findall(r"[0-9a-fA-F]{2}", text.replace("0x", ""))
    if not parts:
        raise ValueError("empty key")
    return [int(p, 16) for p in parts]


def get_params():
    args = list(getScriptArgs())
    if len(args) >= 3:
        addr = toAddr(args[0])
        length = int(args[1], 0)
        key = parse_key(args[2] if len(args) == 3 else " ".join(args[2:]))
        return addr, length, key
    if currentSelection is not None and not currentSelection.isEmpty():
        start = currentSelection.getMinAddress()
        length = int(currentSelection.getNumAddresses())
    else:
        start = currentAddress
        length = 32
    addr = askAddress("XOR annotate", "Start address of the encoded blob:")
    if addr is None:
        addr = start
    length = askInt("XOR annotate", "Length in bytes (selection/default: %d):" % length)
    key = parse_key(askString("XOR annotate", "Key as hex bytes (e.g. 3b):"))
    return addr, length, key


def main():
    addr, length, key = get_params()
    if length <= 0 or length > 0x10000:
        printerr("length out of range: %d" % length)
        return
    data = getBytes(addr, length)
    out = []
    for i in range(length):
        out.append((data[i] & 0xFF) ^ key[i % len(key)])
    raw = bytearray(out)
    text = "".join([chr(b) if 32 <= b < 127 else "." for b in raw])
    stripped = text.rstrip(".")
    key_txt = "".join(["%02x" % k for k in key])

    printable = sum(1 for b in raw if 32 <= b < 127) / float(len(raw))
    comment = "XOR 0x%s -> '%s'" % (key_txt, stripped)
    if printable < 0.8:
        comment += "  [LOW PRINTABLE RATIO %.2f: wrong key/length?]" % printable
    setEOLComment(addr, comment)

    safe = re.sub(r"[^A-Za-z0-9_]", "_", stripped)[:48].strip("_") or "blob"
    label = "CFG_XOR%s_%s" % (key_txt[:8].upper(), safe)
    try:
        createLabel(addr, label, True, SourceType.USER_DEFINED)
    except Exception:
        createLabel(addr, label, True)
    println("%s len=%d key=0x%s -> '%s'" % (addr, length, key_txt, stripped))
    println("label %s created, EOL comment set" % label)


main()

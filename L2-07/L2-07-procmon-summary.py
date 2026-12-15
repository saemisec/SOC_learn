#!/usr/bin/env python3
"""
L2-07 : Malware triage - summarise a Process Monitor CSV export.

What it does
  1. Builds the process tree of the sample from Procmon events:
       "Process Start"  Detail: "Parent PID: <n>, Command line: <...>, ..."   (row of the child itself)
       "Process Create" Detail: "PID: <n>, Command line: <...>"               (row of the parent)
     Root = the first process named --root, or the PID given with --root-pid.
  2. For every PID in the tree: files written, registry values set/deleted, network operations.
  3. For ANY process (not only the tree): writes to persistence locations. This catches work the OS does on the
     sample's behalf - the Task Scheduler service (svchost.exe) writes C:\\Windows\\System32\\Tasks\\<name>,
     services.exe writes HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>, WmiPrvSE handles WMI subscriptions.
     Rows are limited to the capture window, so record a clean capture (sample run only).

Export from Procmon (FLARE-VM): File > Save > "Events displayed using current filter", format CSV.
Default columns are expected: "Time of Day","Process Name","PID","Operation","Path","Result","Detail".
Filter only by Operation before saving (not by process name), otherwise step 3 has nothing to look at.

Where : REMnux or FLARE-VM (Python 3). The CSV is case data, not a sample, but it can contain attacker strings.

    python3 -I L2-07-procmon-summary.py lab0301-all.csv --root Lab03-01.exe
    python3 -I L2-07-procmon-summary.py t1040-all.csv --root-pid 6044

The Procmon Detail formats above are from Procmon 3.x/4.x exports and are listed as uncertain in chapter 10.4.
Written against Python 3.12 (stdlib only). Not executed in the authoring environment.
"""
import argparse
import collections
import csv
import re
import sys

PERSIST_PATTERNS = [
    r'\\Windows\\System32\\Tasks\\',
    r'\\Schedule\\TaskCache\\(Tree|Tasks)\\',
    r'\\CurrentVersion\\Run(Once)?(Ex)?\\',
    r'\\CurrentVersion\\Policies\\Explorer\\Run\\',
    r'\\Winlogon\\(Userinit|Shell|Notify)',
    r'\\CurrentControlSet\\Services\\',
    r'\\Start Menu\\Programs\\Startup\\',
    r'\\Image File Execution Options\\',
    r'\\CurrentVersion\\Windows\\(AppInit_DLLs|Load|Run)',
    r'\\Classes\\CLSID\\[^\\]+\\(InprocServer32|LocalServer32)',
    r'\\root\\subscription',
    r'\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders',
    r'\\Active Setup\\Installed Components\\',
]
PERSIST_RE = re.compile("|".join(PERSIST_PATTERNS), re.IGNORECASE)
WRITE_OPS = {"WriteFile", "SetRenameInformationFile", "SetDispositionInformationFile", "SetDispositionInformationEx"}
REG_OPS = {"RegSetValue", "RegCreateKey", "RegDeleteValue", "RegDeleteKey", "RegRenameKey"}
NET_PREFIX = ("TCP ", "UDP ")
NOISE_RE = re.compile(r'(__PSScriptPolicyTest_|\\Internet Settings\\|\\Prefetch\\|\\INetCache\\|\\Explorer\\RecentDocs)',
                      re.IGNORECASE)

PID_CMD_RE = re.compile(r'PID:\s*(\d+),\s*Command line:\s*(.*)$')
PARENT_RE = re.compile(r'Parent PID:\s*(\d+),\s*Command line:\s*(.*?)(?:,\s*Current directory:.*)?$')
FAKENET = re.compile(r'192\.0\.2\.\d+')
SRC_PORT_RE = re.compile(r'^([^:\s]+):\d+\s*->')


def load(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        sys.exit("empty CSV")
    need = {"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"}
    missing = need - set(rows[0].keys())
    if missing:
        sys.exit(f"CSV is missing columns {sorted(missing)} - export with the default Procmon columns")
    return rows


def build_tree(rows, root_name, root_pid):
    names, cmd, children = {}, {}, collections.defaultdict(list)
    root = None
    for r in rows:
        pid = r["PID"].strip()
        names.setdefault(pid, r["Process Name"])
        op, det = r["Operation"], r["Detail"]
        if op == "Process Start":
            m = PARENT_RE.match(det)
            if m:
                cmd.setdefault(pid, m.group(2).strip())
                if pid not in children[m.group(1)]:
                    children[m.group(1)].append(pid)
            if root is None and root_name and r["Process Name"].lower() == root_name.lower():
                root = pid
        elif op == "Process Create":
            m = PID_CMD_RE.match(det)
            if m:
                child = m.group(1)
                cmd.setdefault(child, m.group(2).strip())
                names.setdefault(child, r["Path"].split("\\")[-1] or "?")
                if child not in children[pid]:
                    children[pid].append(child)
    if root_pid:
        root = str(root_pid)
    if root is None:
        sys.exit(f"root process {root_name or root_pid} not found in the CSV")
    tree, stack = [], [(root, 0)]
    while stack:
        pid, depth = stack.pop()
        tree.append((pid, depth))
        for c in reversed(children.get(pid, [])):
            stack.append((c, depth + 1))
    return root, tree, names, cmd


def main():
    ap = argparse.ArgumentParser(description="L2-07 Procmon CSV summary")
    ap.add_argument("csv")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--root", help="process name of the sample, e.g. Lab03-01.exe")
    g.add_argument("--root-pid", type=int, help="PID of the sample's first process")
    ap.add_argument("--show-noise", action="store_true", help="do not hide known Windows/PowerShell noise")
    a = ap.parse_args()

    rows = load(a.csv)
    root, tree, names, cmd = build_tree(rows, a.root, a.root_pid)
    pids = {p for p, _ in tree}
    label = f"root: {a.root}" if a.root else f"root: PID {a.root_pid}"
    print(f"== L2-07 procmon-summary : {a.csv}  ({label}) ==")
    print(f"rows read: {len(rows)}   window: {rows[0]['Time of Day']} .. {rows[-1]['Time of Day']}\n")

    print("[process tree]")
    for pid, depth in tree:
        print(f"  {'  ' * depth}{names.get(pid, '?')} ({pid})  {cmd.get(pid, '')}")

    files = collections.Counter()
    regs = collections.OrderedDict()
    net = collections.Counter()
    persist = []
    for r in rows:
        pid, op, path, det = r["PID"].strip(), r["Operation"], r["Path"], r["Detail"]
        if r["Result"] not in ("SUCCESS", ""):
            continue
        noisy = bool(NOISE_RE.search(path)) and not a.show_noise
        if pid in pids:
            if op in WRITE_OPS and not noisy:
                files[(path, op)] += 1
            elif op in REG_OPS and not noisy:
                regs.setdefault((op, path), det)
            elif op.startswith(NET_PREFIX):
                # group by destination: replace the local source port with *
                net[(op, SRC_PORT_RE.sub(r'\1:* ->', path, count=1))] += 1
        if (op in WRITE_OPS or op in REG_OPS) and PERSIST_RE.search(path):
            persist.append((op, r["Process Name"], pid, path))

    print("\n[files written by the tree]")
    if not files:
        print("  (none)")
    for (path, op), n in sorted(files.items()):
        print(f"  {path:<80} {op} x{n}")

    print("\n[registry set by the tree]")
    if not regs:
        print("  (none outside known noise; use --show-noise to see everything)")
    for (op, path), det in regs.items():
        print(f"  {op:<13} {path}")
        if det:
            print(f"      {det[:200]}")

    print("\n[network by the tree]")
    if not net:
        print("  (none - remember DNS is sent by svchost.exe (Dnscache), not by the sample)")
    for (op, path), n in sorted(net.items()):
        print(f"  {op:<12} {path:<55} x{n}")

    print("\n[persistence locations touched by ANY process]")
    seen = set()
    for op, pname, pid, path in persist:
        if (op, pname, path) in seen:
            continue
        seen.add((op, pname, path))
        tag = "" if pid in pids else "   <- not in the sample's tree (service acting on its behalf?)"
        print(f"  {op:<12} {pname} ({pid})  {path}{tag}")
    if not persist:
        print("  (none)")

    if any(FAKENET.search(p) for (_, p) in net):
        print("\n[reminder] 192.0.2.0/24 is TEST-NET-1 used by FakeNet. Not an attacker IP. Do not put it in a blocklist.")


if __name__ == "__main__":
    main()

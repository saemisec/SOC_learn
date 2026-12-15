#!/usr/bin/env python3
"""
L1-06 : Threat intelligence for triage
L1-06-attack-id-audit.py - check every MITRE ATT&CK technique ID and every Sigma tactic tag in this handbook's
rule files against the official ATT&CK STIX bundle. Chapter section 3.5.

Why
  ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) and revoked many IDs
  (for example the T1562 family into T1685). A remap table from memory or a blog is how wrong IDs get into rules.
  This script reads the replacement of a revoked ID from the bundle's own "revoked-by" relationship.

Where it runs
  Your workstation, from the root of the project folder. Python 3 standard library only.
  Get the bundle first (chapter C1), e.g. enterprise-attack-20.1.json from github.com/mitre-attack/attack-stix-data.

What it scans
  .xml .yml .yaml .rules files in the given folders (and .md with --include-md). .bak files are ignored.
  - technique IDs: T1234, T1234.001, attack.t1234.001 (Sigma), .../techniques/T1234/001/ (URLs)
  - Sigma tactic tags: attack.<tactic-shortname>, e.g. attack.defense-evasion (underscores are normalised)

Statuses
  OK          the ID exists in the bundle and is neither revoked nor deprecated; current tactics in brackets
  REVOKED     replaced by another object; the replacement comes from the revoked-by relationship
  DEPRECATED  withdrawn without a replacement: remap by hand or drop the mapping
  UNKNOWN     not in this bundle: a typo, or an ID newer than the bundle
  OLD-TACTIC  a Sigma tactic tag that is not a tactic in this bundle. The suggestion comes from the tactics of the
              techniques found in the same rule (YAML document, or <rule> ... </rule> in XML)

Example
  python3 L1-06/L1-06-attack-id-audit.py --stix enterprise-attack-20.1.json BASE-01 BASE-02 L1-02 L1-03 L1-04 L1-05 L1-06

Exit codes: 0 nothing to fix, 1 at least one REVOKED / DEPRECATED / UNKNOWN / OLD-TACTIC, 2 usage error.
It only reads files. Fixing them is your change, with "remap to ATT&CK v<version>" in the commit message.
Not executed in the writing environment. The first run in your lab is its real test (chapter header).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

RULE_EXT = {".xml", ".yml", ".yaml", ".rules"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", "tmp"}
RE_TECH = re.compile(r"(?<![A-Za-z0-9])[Tt](\d{4})(?:[./](\d{3}))?(?![0-9])")
RE_TACTIC_TAG = re.compile(r"(?<![\w/.])attack\.([a-z][a-z_-]*[a-z])(?![\w.])")


def ext_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []) or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def tactics_of(obj: dict | None) -> list[str]:
    if not obj:
        return []
    return [p.get("phase_name") for p in obj.get("kill_chain_phases", []) or []
            if p.get("kill_chain_name") == "mitre-attack"]


class Bundle:
    def __init__(self, path: str):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("type") != "bundle" or not isinstance(data.get("objects"), list):
            raise ValueError(f"{path} is not a STIX bundle (did the download return an error page?)")
        objs = data["objects"]
        self.by_stix = {o.get("id"): o for o in objs}
        self.techniques: dict[str, list[dict]] = defaultdict(list)
        self.revoked_by: dict[str, str] = {}
        self.tactics: dict[str, tuple[str, str]] = {}
        self.label = "no x-mitre-collection object in the bundle"
        for o in objs:
            t = o.get("type")
            if t == "attack-pattern":
                eid = ext_id(o)
                if eid:
                    self.techniques[eid.upper()].append(o)
            elif t == "relationship" and o.get("relationship_type") == "revoked-by":
                self.revoked_by[o.get("source_ref")] = o.get("target_ref")
            elif t == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                self.tactics[o.get("x_mitre_shortname")] = (ext_id(o) or "?", o.get("name", "?"))
            elif t == "x-mitre-collection":
                self.label = f"{o.get('name', 'collection')} v{o.get('x_mitre_version', '?')}"

    def resolve(self, tid: str) -> tuple[str, dict | None]:
        objs = self.techniques.get(tid)
        if not objs:
            return "UNKNOWN", None
        live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
        if live:
            return "OK", live[0]
        revoked = [o for o in objs if o.get("revoked")]
        if revoked:
            target, seen = revoked[0], set()
            while target and target.get("revoked") and target.get("id") in self.revoked_by:
                if target["id"] in seen:          # defensive: a loop in the data
                    break
                seen.add(target["id"])
                target = self.by_stix.get(self.revoked_by[target["id"]])
            if target and not target.get("revoked"):
                return "REVOKED", target
            return "REVOKED", None
        return "DEPRECATED", objs[0]


def collect_files(paths: list[str], include_md: bool) -> list[Path]:
    exts = RULE_EXT | ({".md"} if include_md else set())
    files: list[Path] = []
    for p in paths:
        path = Path(p)
        if path.is_file():
            files.append(path)
            continue
        if not path.is_dir():
            sys.stderr.write(f"skip: {p} does not exist\n")
            continue
        for root, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for n in sorted(names):
                if Path(n).suffix.lower() in exts:
                    files.append(Path(root) / n)
    return files


def block_ids(path: Path, lines: list[str]) -> list[int]:
    """Group lines into rules: YAML documents, XML <rule> elements, otherwise one line per block."""
    ext = path.suffix.lower()
    ids = [0] * len(lines)
    if ext in (".yml", ".yaml"):
        b = 0
        for i, line in enumerate(lines):
            if re.match(r"^---\s*$", line):
                b += 1
            ids[i] = b
    elif ext == ".xml":
        b, inside = 0, False
        for i, line in enumerate(lines):
            if re.search(r"<rule\b", line):
                b += 1
                inside = True
            ids[i] = b if inside else -(i + 1)
            if "</rule>" in line:
                inside = False
    else:
        ids = [-(i + 1) for i in range(len(lines))]
    return ids


def fmt_name(name: str) -> str:
    return name if len(name) <= 33 else name[:30] + "..."


def main() -> int:
    ap = argparse.ArgumentParser(description="L1-06: audit ATT&CK IDs and Sigma tactic tags against a STIX bundle.")
    ap.add_argument("--stix", required=True, help="enterprise-attack-<version>.json")
    ap.add_argument("paths", nargs="+", help="folders or files to scan")
    ap.add_argument("--include-md", action="store_true", help="also scan chapter text (.md)")
    ap.add_argument("--problems-only", action="store_true", help="do not print OK lines")
    args = ap.parse_args()

    try:
        bundle = Bundle(args.stix)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"cannot load bundle: {exc}\n")
        return 2
    files = collect_files(args.paths, args.include_md)
    print(f"L1-06 attack-id-audit  stix={Path(args.stix).name}  ({bundle.label}, {len(files)} files scanned)")

    counts = defaultdict(int)
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            sys.stderr.write(f"skip: {path}: {exc}\n")
            continue
        rel = path.as_posix()
        ids = block_ids(path, lines)

        # pass 1: techniques per line, and the tactics each rule block already covers
        per_line: dict[int, list[tuple[str, str, dict | None]]] = {}
        block_tech: dict[int, dict[str, list[str]]] = defaultdict(dict)
        for i, line in enumerate(lines):
            found = []
            for m in RE_TECH.finditer(line):
                tid = f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
                if tid in [f[0] for f in found]:
                    continue
                status, obj = bundle.resolve(tid)
                found.append((tid, status, obj))
                if obj is not None and status in ("OK", "REVOKED"):
                    block_tech[ids[i]][ext_id(obj) or tid] = tactics_of(obj)
            if found:
                per_line[i] = found
        block_tags: dict[int, set[str]] = defaultdict(set)
        for i, line in enumerate(lines):
            for m in RE_TACTIC_TAG.finditer(line):
                tag = m.group(1).replace("_", "-")
                if tag in bundle.tactics:
                    block_tags[ids[i]].add(tag)

        # pass 2: print in line order
        for i, line in enumerate(lines):
            loc = f"{rel}:{i + 1}"
            for tid, status, obj in per_line.get(i, []):
                counts["ids"] += 1
                counts[status.lower()] += 1
                if status == "OK":
                    if not args.problems_only:
                        print(f"{'OK':<12}{loc:<36} {tid:<10} {fmt_name(obj.get('name', '?')):<36} "
                              f"[{', '.join(tactics_of(obj))}]")
                elif status == "REVOKED":
                    if obj is not None:
                        print(f"{'REVOKED':<12}{loc:<36} {tid:<10} -> {ext_id(obj)} {obj.get('name', '?')} "
                              f"[{', '.join(tactics_of(obj))}]")
                    else:
                        print(f"{'REVOKED':<12}{loc:<36} {tid:<10} -> no live replacement in this bundle")
                elif status == "DEPRECATED":
                    print(f"{'DEPRECATED':<12}{loc:<36} {tid:<10} {obj.get('name', '?')}  "
                          f"(no replacement: remap by hand or drop the mapping)")
                else:
                    print(f"{'UNKNOWN':<12}{loc:<36} {tid:<10} (not in this bundle: typo, or newer than the bundle)")
            for m in RE_TACTIC_TAG.finditer(line):
                raw_tag = m.group(1)
                tag = raw_tag.replace("_", "-")
                counts["tactic_tags"] += 1
                if tag in bundle.tactics:
                    continue
                counts["old"] += 1
                print(f"{'OLD-TACTIC':<12}{loc:<36} attack.{raw_tag}  (no such tactic in this bundle)")
                techs = block_tech.get(ids[i], {})
                if not techs:
                    print(" " * 12 + "no technique in the same rule to suggest from: map it by hand")
                    continue
                listed = ", ".join(f"{t} [{', '.join(tac)}]" for t, tac in techs.items())
                missing = []
                for tac in techs.values():
                    for t in tac:
                        if t not in block_tags.get(ids[i], set()) and t not in missing:
                            missing.append(t)
                suggestion = ", ".join(f"attack.{t}" for t in missing) or "nothing (the rule already has them)"
                print(" " * 12 + f"techniques in the same rule: {listed} -> suggest: {suggestion}")

    print(f"summary: ids={counts['ids']} ok={counts['ok']} revoked={counts['revoked']} "
          f"deprecated={counts['deprecated']} unknown={counts['unknown']}  "
          f"tactic-tags={counts['tactic_tags']} old={counts['old']}")
    problems = counts["revoked"] + counts["deprecated"] + counts["unknown"] + counts["old"]
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

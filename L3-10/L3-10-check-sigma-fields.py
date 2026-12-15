#!/usr/bin/env python3
"""
L3-10-check-sigma-fields.py : list Sigma fields that a pySigma processing pipeline does not map.

Why (ticket T-2303): sigma-cli converted a rule with ScriptBlockText through the L3-02 pipeline without an error.
The field had no mapping, kept its Sigma name, and the query matched nothing in the Wazuh index. The hunt
reported "0 hits, HIGH confidence". This script makes that failure loud, for CI.

What it checks, per rule:
  1. every field used in "detection" (modifiers after "|" are stripped) against the field_name_mapping
     transformations of the pipeline whose rule_conditions match the rule's logsource product/service
     (a transformation without rule_conditions applies to every rule);
     fields removed by a drop_detection_item transformation are accepted;
  2. (warning only) the logsource category/service has no add_condition transformation in the pipeline,
     so the converted query is not restricted to the right channel or event.

It reads YAML only. It does not import pySigma and does not reproduce every pipeline feature
(field_name_prefix_mapping, conditions other than logsource, placeholders are NOT evaluated: they are reported
as "not understood" so you check them by hand).

Run (SRV-LNX01, inside the ~/detections repo, Python 3.9+, PyYAML installed: python3 -m pip install pyyaml):
  python3 L3-10-check-sigma-fields.py --pipeline pipelines/L3-02-pysigma-wazuh-pipeline.yml rules/
  python3 L3-10-check-sigma-fields.py --pipeline pipelines/L3-02-pysigma-wazuh-pipeline.yml hunt/int-2027-019.yml

Exit code: 0 = every field mapped, 1 = at least one unmapped field, 2 = usage or parse error.
Confirm: on the T-2303 hunt copy it must print "ScriptBlockText" as UNMAPPED and exit 1.
Add to L3-02-ci.sh after "sigma check":  python3 L3-10-check-sigma-fields.py --pipeline "$PIPE" rules/ || exit 1

Not executed in the writing environment.
"""
import argparse
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.stderr.write("PyYAML is required: python3 -m pip install pyyaml\n")
    sys.exit(2)

# Keys inside "detection" that are not search identifiers
DETECTION_META = {"condition", "timeframe"}


def load_pipeline(path):
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "transformations" not in data:
        raise ValueError(f"{path}: no 'transformations' list (is this a pySigma pipeline?)")
    mappings = []        # (conditions, set_of_sigma_fields)
    dropped = []         # (conditions, set_of_fields)
    add_conditions = []  # list of logsource dicts that receive an add_condition
    not_understood = set()
    for t in data["transformations"]:
        ttype = t.get("type", "")
        conds = [c for c in (t.get("rule_conditions") or []) if c.get("type") == "logsource"]
        other = [c for c in (t.get("rule_conditions") or []) if c.get("type") != "logsource"]
        if other:
            not_understood.add(f"{t.get('id', '?')}: rule_conditions of type {sorted({c.get('type') for c in other})}")
        if ttype == "field_name_mapping":
            mappings.append((conds, set((t.get("mapping") or {}).keys())))
        elif ttype == "drop_detection_item":
            fields = set()
            for fc in t.get("field_name_conditions") or []:
                if fc.get("type") == "include_fields":
                    fields.update(fc.get("fields") or [])
            dropped.append((conds, fields))
        elif ttype == "add_condition":
            add_conditions.extend(conds or [{}])
        elif ttype in ("field_name_prefix_mapping", "field_name_prefix", "field_name_suffix"):
            not_understood.add(f"{t.get('id', '?')}: {ttype} (check fields by hand)")
    return mappings, dropped, add_conditions, not_understood


def cond_matches(conds, logsource):
    """A transformation applies if it has no logsource condition, or if one condition matches every key it names."""
    if not conds:
        return True
    for c in conds:
        keys = [k for k in ("product", "service", "category") if k in c]
        if all(logsource.get(k) == c[k] for k in keys):
            return True
    return False


def detection_fields(detection):
    fields = set()
    for key, value in (detection or {}).items():
        if key in DETECTION_META:
            continue
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, dict):
                for fname in item.keys():
                    fields.add(str(fname).split("|", 1)[0])
            # strings and numbers in a list are keyword searches: no field to map
    return fields


def iter_rule_files(paths):
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(list(p.rglob("*.yml")) + list(p.rglob("*.yaml")))
        else:
            yield p


def main():
    ap = argparse.ArgumentParser(description="List Sigma fields not mapped by a pySigma pipeline (L3-10, T-2303).")
    ap.add_argument("--pipeline", required=True, help="pySigma processing pipeline YAML (e.g. L3-02-pysigma-wazuh-pipeline.yml)")
    ap.add_argument("paths", nargs="+", help="Sigma rule files or folders")
    args = ap.parse_args()

    try:
        mappings, dropped, add_conditions, not_understood = load_pipeline(args.pipeline)
    except Exception as exc:  # noqa: BLE001 - report any parse problem and stop
        sys.stderr.write(f"ERROR pipeline: {exc}\n")
        return 2

    unmapped_total = 0
    rules_checked = 0
    for f in iter_rule_files(args.paths):
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"ERROR {f}: {exc}\n")
            return 2
        for doc in docs:
            if not isinstance(doc, dict) or "detection" not in doc:
                continue  # collection headers, correlation rules, empty documents
            rules_checked += 1
            ls = doc.get("logsource") or {}
            mapped = set()
            for conds, keys in mappings:
                if cond_matches(conds, ls):
                    mapped |= keys
            for conds, keys in dropped:
                if cond_matches(conds, ls):
                    mapped |= keys
            fields = detection_fields(doc["detection"])
            missing = sorted(fields - mapped)
            title = doc.get("title", "?")
            if missing:
                unmapped_total += len(missing)
                print(f"UNMAPPED  {f}  [{title}]  logsource={ls}  fields: {', '.join(missing)}")
            has_cond = any(cond_matches([c], ls) and any(k in c for k in ("category", "service")) for c in add_conditions if c)
            if (ls.get("category") or ls.get("service")) and not has_cond:
                print(f"WARNING   {f}  [{title}]  no add_condition in the pipeline for logsource {ls}: query is not restricted to the right channel/event")

    for item in sorted(not_understood):
        print(f"CHECK     pipeline transformation not evaluated by this script: {item}")
    print(f"rules checked: {rules_checked}   unmapped fields: {unmapped_total}")
    return 1 if unmapped_total else 0


if __name__ == "__main__":
    sys.exit(main())

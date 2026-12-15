#!/bin/bash
# L3-04 : DFIR at enterprise scale - process collected EVTX with Hayabusa and Chainsaw into CSVs the merge script
# can read. Chapter section 3.7. Run on ANL01 (10.10.10.40), the analysis host, NOT on the victim.
#
# Input : a directory of .evtx extracted from a Velociraptor Windows.Triage.Targets collection (one subfolder per
#         host keeps the Computer column meaningful).
# Output: <out>/<host>-hayabusa.csv and a Chainsaw CSV directory, UTC timestamps, ready for L3-04-merge-timeline.py.
#
# Version notes (checked for this chapter):
#   Hayabusa 4.x merged csv-timeline/json-timeline into ONE command: dfir-timeline. -t sets the output type
#   (csv default), -U outputs UTC (default is LOCAL time), -w skips the interactive wizard (scan all rules),
#   -p standard is the default profile. Written against Hayabusa 4.5.2. If you run <4.0, the command is
#   `hayabusa csv-timeline` instead; adjust below.
#   Chainsaw 2.18.x: `chainsaw hunt <dir> -s <sigma_dir> --mapping mappings/sigma-event-logs-all.yml -r <rules>
#   --csv --output <dir>`. --csv writes one CSV per detection group into the output directory.
# Not executed in the writing environment. Read before running. Needs: hayabusa, chainsaw on PATH.

set -euo pipefail
EVTX_ROOT="${1:-}"; OUT="${2:-./l304-timeline-out}"
SIGMA_DIR="${SIGMA_DIR:-$HOME/chainsaw/sigma}"
CHAINSAW_MAP="${CHAINSAW_MAP:-$HOME/chainsaw/mappings/sigma-event-logs-all.yml}"
CHAINSAW_RULES="${CHAINSAW_RULES:-$HOME/chainsaw/rules}"

die() { echo "ERROR: $*" >&2; exit 1; }
[ -n "$EVTX_ROOT" ] || { sed -n '2,12p' "$0"; exit 1; }
[ -d "$EVTX_ROOT" ] || die "not a directory: $EVTX_ROOT"
command -v hayabusa >/dev/null || die "hayabusa not on PATH"
mkdir -p "$OUT"

echo "[*] hayabusa version: $(hayabusa --version 2>/dev/null | head -n1 || echo unknown)"

# One Hayabusa CSV per host subfolder (so %Computer% groups cleanly). If EVTX_ROOT has no subfolders, treat it
# as a single host set.
shopt -s nullglob
subdirs=("$EVTX_ROOT"/*/)
if [ ${#subdirs[@]} -eq 0 ]; then subdirs=("$EVTX_ROOT/"); fi

for d in "${subdirs[@]}"; do
  host=$(basename "$d")
  csv="$OUT/${host}-hayabusa.csv"
  echo "[*] hayabusa dfir-timeline -> $csv"
  # -d directory, -o output, -t csv, -U UTC, -w no wizard (all rules), -p standard profile, -C overwrite
  hayabusa dfir-timeline -d "$d" -o "$csv" -t csv -U -w -p standard -C \
    || hayabusa csv-timeline -d "$d" -o "$csv" -U -w -p standard -C   # fallback for Hayabusa < 4.0
done

# Chainsaw: Sigma over the same tree (second opinion; different rule set and mapping).
if command -v chainsaw >/dev/null && [ -d "$SIGMA_DIR" ] && [ -f "$CHAINSAW_MAP" ]; then
  echo "[*] chainsaw hunt -> $OUT/chainsaw/"
  chainsaw hunt "$EVTX_ROOT" -s "$SIGMA_DIR" --mapping "$CHAINSAW_MAP" -r "$CHAINSAW_RULES" \
    --csv --output "$OUT/chainsaw" --timezone UTC || echo "[!] chainsaw run failed; continuing with Hayabusa only"
else
  echo "[!] chainsaw or its sigma/mapping not found; skipping (set SIGMA_DIR, CHAINSAW_MAP, CHAINSAW_RULES)"
fi

cat <<NEXT
[*] Done. Next:
  # merge Hayabusa + Chainsaw (+ plaso + Velociraptor exports) into one UTC timeline:
  python3 L3-04-merge-timeline.py \\
    -i hayabusa:$OUT/*-hayabusa.csv \\
    -i chainsaw:$OUT/chainsaw/*.csv \\
    --assume-tz UTC -o $OUT/super-timeline.csv
  # (Hayabusa was run with -U so its times are already UTC; --assume-tz only affects inputs that lack an offset.)
NEXT

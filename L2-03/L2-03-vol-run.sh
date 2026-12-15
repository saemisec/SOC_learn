#!/bin/bash
# L2-03 : Memory forensics
# Run windows.info plus the eight plugins of this chapter against a memory image in one pass, writing one
# CSV per plugin and a SHA256 manifest, so the analysis output has its own chain of custody (not just the
# image). Chapter L2-03 section 3.6.
#
# Where : the analysis station (SRV-LNX01 in this chapter), in the venv where volatility3 2.28.2 is installed.
# Usage :
#   L2-03-vol-run.sh <memory-image> <output-dir> [<suspect-pid>]
# Example :
#   L2-03-vol-run.sh /cases/INC-2027-003/evidence/WS01-mem-20270125T092010Z.elf /cases/INC-2027-003/analysis 6132
#
# If a suspect PID is given, malfind/dlllist/handles are scoped to it (faster, fewer false positives);
# otherwise they run system-wide.
#
# Notes:
#  - Uses the `vol` entry point. If yours is `vol.py` or `python -m volatility3`, set VOL below.
#  - Renderer is CSV (-r csv). The exact renderer value names can differ by version; check `vol -h`
#    (chapter section 10.4). If -r csv is rejected, try `-r pretty` and adjust.
#  - The malfind plugin full name is windows.malware.malfind in 2.28.2 (windows.malfind is a deprecated
#    alias). If your version only has the alias, set MALFIND below.
#  - NOT TESTED in the writing environment. Read before running.

set -u

VOL="${VOL:-vol}"
MALFIND="${MALFIND:-windows.malware.malfind}"

die() { echo "ERROR: $*" >&2; exit 1; }
command -v "$VOL" >/dev/null || die "$VOL not found. Activate the volatility3 venv or set VOL=."

IMG="${1:-}"; OUT="${2:-}"; PID="${3:-}"
[ -n "$IMG" ] && [ -n "$OUT" ] || { sed -n '2,20p' "$0"; exit 1; }
[ -r "$IMG" ] || die "image not readable: $IMG"
mkdir -p "$OUT" || die "cannot create $OUT"

run() {
  # run <label> <plugin> [extra args...]
  local label="$1"; shift
  local plugin="$1"; shift
  local csv="$OUT/${label}.csv"
  echo ">> $plugin $* -> $csv"
  if "$VOL" -q -r csv -f "$IMG" "$plugin" "$@" > "$csv" 2> "$OUT/${label}.err"; then
    echo "   ok ($(wc -l < "$csv") lines)"
  else
    echo "   FAILED (see $OUT/${label}.err)"
  fi
}

# PID-scoping args for the per-process plugins
PIDARG=()
[ -n "$PID" ] && PIDARG=(--pid "$PID")

# 1. always first: version + symbol sanity
run info     windows.info
# 2. process views
run pslist   windows.pslist
run psscan   windows.psscan
run pstree   windows.pstree
run cmdline  windows.cmdline
# 3. network (system-wide; ownership is the point)
run netscan  windows.netscan
# 4. injected code / modules / handles (scoped to the suspect PID if given)
run malfind  "$MALFIND" "${PIDARG[@]}"
run dlllist  windows.dlllist "${PIDARG[@]}"
run handles  windows.handles "${PIDARG[@]}"

# manifest with hashes of the image and every output
MAN="$OUT/manifest-sha256.txt"
{
  echo "# L2-03 vol-run manifest  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# image:"
  sha256sum "$IMG"
  echo "# outputs:"
  (cd "$OUT" && sha256sum ./*.csv 2>/dev/null)
} > "$MAN"

echo
echo "done. Outputs in $OUT. Manifest: $MAN"
echo "Register the manifest (and key CSVs) as evidence. Always eyeball info.csv first:"
echo "  NtBuildNumber must match the as-built (26100 for WS01), SystemTime must match acquisition time."

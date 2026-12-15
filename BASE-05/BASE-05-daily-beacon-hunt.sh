#!/usr/bin/env bash
# BASE-05 : Traffic analysis for security
# Daily beacon hunt: run BASE-05-beacon-detect.py over one day of Zeek conn/ssl logs and keep a ranked CSV.
# Chapter reference: section 10, addition 3.
#
# WHERE
#   On the analysis host SRV-LNX01, against a copy of the Zeek logs (preferred), or read-only on the
#   Security Onion sensor itself. Do not install Python tooling on the sensor just for this.
#
# USAGE
#   ./BASE-05-daily-beacon-hunt.sh <zeek-log-dir-for-one-day> <output-dir> [min-conns]
#   ./BASE-05-daily-beacon-hunt.sh /nsm/zeek/logs/2026-12-15 ~/hunts/beacon 20
#   ./BASE-05-daily-beacon-hunt.sh ~/cases/C032/zeek ~/hunts/beacon 10        # the chapter's PCAP output
#
# INPUT
#   A directory with conn*.log[.gz] and ssl*.log[.gz] files (rotated hourly files are fine).
#   Default Zeek TSV and JSON lines are both accepted by beacon-detect (ISO 8601 or epoch ts).
#   The Security Onion 2.4 path /nsm/zeek/logs/<date>/ is from memory and was NOT verified for every
#   2.4 release. Find yours with:  sudo ls /nsm/zeek/logs | tail
#
# OUTPUT
#   <output-dir>/beacon-<date-or-dirname>.csv   all ranked groups (CSV from --csv)
#   <output-dir>/beacon-<date-or-dirname>.txt   top 25 as text, for the shift handover
#   Exit code 0 even when candidates are found: the output is a hunting lead, not an alert.
#
# CRON EXAMPLE (SRV-LNX01, as the analyst user, 06:30 UTC every day, yesterday's logs copied by rsync)
#   30 6 * * * /home/analyst/BASE-05/BASE-05-daily-beacon-hunt.sh /data/zeek/$(date -u -d yesterday +\%F) /home/analyst/hunts/beacon 20
#
# SENSITIVE DATA: conn.log and ssl.log hold internal addresses and visited names. Keep the output dir 700.
# Limits: only connection starts are scored; long-lived connections are listed separately below.
# NOT EXECUTED BY THE AUTHOR (written by hand, Dec 2026). Test it on ~/cases/C032/zeek first.

set -euo pipefail

IN="${1:?usage: $0 <zeek-log-dir> <output-dir> [min-conns]}"
OUT="${2:?usage: $0 <zeek-log-dir> <output-dir> [min-conns]}"
MIN="${3:-20}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DETECT="$HERE/BASE-05-beacon-detect.py"

[ -d "$IN" ] || { echo "no such directory: $IN" >&2; exit 2; }
[ -f "$DETECT" ] || { echo "BASE-05-beacon-detect.py not found next to this script" >&2; exit 2; }

umask 077
mkdir -p "$OUT"
TAG="$(basename "$IN")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# concatenate rotated files; zcat -f handles both .gz and plain files
cat_logs() {
    local pattern="$1" target="$2"
    : > "$target"
    shopt -s nullglob
    local files=("$IN"/$pattern)
    shopt -u nullglob
    for f in "${files[@]}"; do
        zcat -f "$f" >> "$target"
    done
}

cat_logs 'conn*.log*' "$WORK/conn.log"
cat_logs 'ssl*.log*'  "$WORK/ssl.log"

if [ ! -s "$WORK/conn.log" ]; then
    echo "no conn*.log files in $IN" >&2
    exit 2
fi

SSL_ARG=()
[ -s "$WORK/ssl.log" ] && SSL_ARG=(--zeek-ssl "$WORK/ssl.log")

python3 "$DETECT" --zeek-conn "$WORK/conn.log" "${SSL_ARG[@]}" \
        --min-conns "$MIN" --top 25 --csv "$OUT/beacon-$TAG.csv" | tee "$OUT/beacon-$TAG.txt"

# blind spot of the interval method: connections that stay open for more than one hour
{
    echo
    echo "# long-lived TCP connections (> 3600 s), the beacon table cannot see these"
    if head -c1 "$WORK/conn.log" | grep -q '{'; then
        # JSON lines
        if command -v jq >/dev/null 2>&1; then
            jq -r 'select(.proto=="tcp" and ((.duration // 0) | tonumber) > 3600)
                   | [."id.orig_h", ."id.resp_h", (."id.resp_p"|tostring), (.duration|tostring)] | @tsv' "$WORK/conn.log" \
              | sort -t$'\t' -k4,4nr | head -25
        else
            echo "jq not installed: skipped"
        fi
    else
        awk -F'\t' '
            /^#fields/ { for (i = 2; i <= NF; i++) col[$i] = i - 1; next }
            /^#/ { next }
            $col["proto"] == "tcp" && $col["duration"] != "-" && $col["duration"] + 0 > 3600 {
                print $col["id.orig_h"] "\t" $col["id.resp_h"] "\t" $col["id.resp_p"] "\t" $col["duration"]
            }' "$WORK/conn.log" | sort -t$'\t' -k4,4nr | head -25
    fi
} | tee -a "$OUT/beacon-$TAG.txt"

echo "written: $OUT/beacon-$TAG.csv and $OUT/beacon-$TAG.txt" >&2

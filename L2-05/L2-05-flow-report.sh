#!/usr/bin/env bash
# L2-05 : Network forensics - flow evidence package for one host and one time window (nfdump on ANL01).
#
# Produces, in a NEW folder under the case:
#   <case>-flows-<host>-<start>-<end>.csv     every flow record of the host in the window (chapter CSV layout)
#   <case>-flows-<host>-summary.txt           top peers by bytes, top ports, outbound totals
#   <case>-flows-<host>-cmd.txt               the exact nfdump commands, nfdump version, collector settings
#   SHA256SUMS                                hashes of the three files above
# Then register the files with L2-01-New-EvidenceItem.ps1 (or record the hashes in the evidence log by hand).
#
# Usage (ANL01, bash, as a member of group analysts; reads /var/lib/nfcapd, writes only under -o):
#   ./L2-05-flow-report.sh -c INC-2027-005 -H 10.10.10.30 \
#        -s 2027/02/04.21:00:00 -e 2027/02/05.06:30:00 -o /cases/INC-2027-005/evidence
# Options:
#   -c case id   -H host IP   -s/-e window start/end (nfdump -t format YYYY/MM/dd.hh:mm:ss, UTC)
#   -d flow dir (default /var/lib/nfcapd/mikrotik)   -o output parent directory
#   -n internal net (default 10.10.10.0/24) for the "leaving the network" totals
#
# CSV layout (same as the chapter dataset): ts_start,ts_end,duration_s,proto,src_ip,src_port,dst_ip,dst_port,
#   tcp_flags,packets,bytes,in_if,out_if,exporter
# It is built with nfdump "-o csv:<tokens>". Token names (%ts %te %td %pr %sa %sp %da %dp %flg %pkt %byt %in %out
# %ra) are from the nfdump 1.7 man page summary and were NOT verified on a live system: run
#   nfdump -r <dir> -c 3 -o "csv:%ts,%te,%td,%pr,%sa,%sp,%da,%dp,%flg,%pkt,%byt,%in,%out,%ra"
# once and compare with "-o long" before trusting the file. Timestamps print in the collector's local time
# zone: ANL01 must run in UTC (timedatectl set-timezone UTC) or every row is shifted.
# Evidence handling: flow data shows who talked to whom. CONFIDENTIAL. Not executed by the author.
set -euo pipefail

CASE= HOST= START= END= OUT= FLOWDIR=/var/lib/nfcapd/mikrotik NET=10.10.10.0/24
while getopts "c:H:s:e:o:d:n:" o; do
  case "$o" in
    c) CASE=$OPTARG ;; H) HOST=$OPTARG ;; s) START=$OPTARG ;; e) END=$OPTARG ;;
    o) OUT=$OPTARG ;; d) FLOWDIR=$OPTARG ;; n) NET=$OPTARG ;;
    *) echo "bad option" >&2; exit 2 ;;
  esac
done
[[ -n $CASE && -n $HOST && -n $START && -n $END && -n $OUT ]] || { sed -n '12,18p' "$0"; exit 2; }
[[ $CASE =~ ^[A-Z]{2,6}-[0-9]{4}-[0-9]{3,5}$ ]] || { echo "case id format: INC-2027-005" >&2; exit 2; }
[[ $HOST =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "host must be an IPv4 address" >&2; exit 2; }
command -v nfdump >/dev/null || { echo "nfdump not installed" >&2; exit 2; }
[[ "$(date +%Z)" == "UTC" ]] || echo "WARNING: local time zone is $(date +%Z), not UTC - nfdump text times will be local" >&2

tag="$(echo "$START-$END" | tr -d '/:.' )"
dir="$OUT/${CASE}-flows-${HOST}-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$dir"
csv="$dir/${CASE}-flows-${HOST}-${tag}.csv"
sum="$dir/${CASE}-flows-${HOST}-summary.txt"
cmdf="$dir/${CASE}-flows-${HOST}-cmd.txt"
FMT='csv:%ts,%te,%td,%pr,%sa,%sp,%da,%dp,%flg,%pkt,%byt,%in,%out,%ra'
FILTER="host $HOST"

{
  echo "case: $CASE  host: $HOST  window(UTC): $START - $END"
  echo "collected: $(date -u +%Y-%m-%dT%H:%M:%SZ) by $(id -un) on $(hostname -f)"
  echo "nfdump: $(nfdump -V 2>&1 | head -n 1)"
  echo "collector: $(systemctl show -p ExecStart --value l205-nfcapd.service 2>/dev/null | head -c 300)"
  echo "cmd1: nfdump -r $FLOWDIR -t $START-$END -q -N -o '$FMT' '$FILTER'"
  echo "cmd2: nfdump -r $FLOWDIR -t $START-$END -N -s ip/bytes -n 20 '$FILTER'"
  echo "cmd3: nfdump -r $FLOWDIR -t $START-$END -N -A srcip,dstip,dstport -O bytes -n 20 'src ip $HOST and not dst net $NET'"
  echo "cmd4: nfdump -r $FLOWDIR -t $START-$END -N -A srcip,dstip,srcport -O bytes -n 20 'src ip $HOST and not dst net $NET and src port < 1024'"
} > "$cmdf"

echo "ts_start,ts_end,duration_s,proto,src_ip,src_port,dst_ip,dst_port,tcp_flags,packets,bytes,in_if,out_if,exporter" > "$csv"
nfdump -r "$FLOWDIR" -t "$START-$END" -q -N -o "$FMT" "$FILTER" | grep -v '^ts,' >> "$csv" || true

{
  echo "== top peers of $HOST by bytes (both directions) =="
  nfdump -r "$FLOWDIR" -t "$START-$END" -N -s ip/bytes -n 20 "$FILTER"
  echo
  echo "== $HOST as client, leaving $NET, aggregated per destination and port, by bytes =="
  nfdump -r "$FLOWDIR" -t "$START-$END" -N -A srcip,dstip,dstport -O bytes -n 20 "src ip $HOST and not dst net $NET"
  echo
  echo "== $HOST as server (src port < 1024), leaving $NET: data sent inside INBOUND sessions =="
  nfdump -r "$FLOWDIR" -t "$START-$END" -N -A srcip,dstip,srcport -O bytes -n 20 "src ip $HOST and not dst net $NET and src port < 1024"
} > "$sum" 2>&1

( cd "$dir" && sha256sum -- "$(basename "$csv")" "$(basename "$sum")" "$(basename "$cmdf")" > SHA256SUMS )
rows=$(( $(wc -l < "$csv") - 1 ))
echo "[L2-05] $rows flow records -> $csv"
echo "[L2-05] summary -> $sum"
cat "$dir/SHA256SUMS"
[[ $rows -gt 0 ]] || echo "WARNING: zero records. Wrong window, wrong time zone, or the collector was not running. Say so in the report." >&2

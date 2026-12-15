#!/usr/bin/env bash
# L1-05 : Network security monitoring - command-line pivot helper (alert -> Zeek -> PCAP).
#
# The Security Onion web UI (Alerts -> Correlate -> Hunt -> PCAP) is the primary path in the chapter.
# This script is the same pivot from a shell, for two cases:
#   zeek : on so01 (SSH to 10.10.10.60), straight on the raw Zeek JSON logs, when the UI is slow or you want
#          a text record for the ticket.
#   pcap : on SRV-LNX01 (analysis host, tshark + suricata from BASE-05), on a PCAP you downloaded from the
#          SO PCAP page. Summarises HTTP/DNS and re-runs Suricata offline with the L1-05 rules.
#
# Usage:
#   ./L1-05-nsm-pivot.sh zeek <zeek_log_dir> uid  CHk2wq3Lr8VnT0bJ5d
#   ./L1-05-nsm-pivot.sh zeek <zeek_log_dir> cid  '1:mS4nPZ7qkYfL0bW2cX9dEr1TgUo='
#   ./L1-05-nsm-pivot.sh zeek <zeek_log_dir> ip   10.10.99.5
#   ./L1-05-nsm-pivot.sh zeek <zeek_log_dir> name static-cdn-sync.test
#   ./L1-05-nsm-pivot.sh pcap t1052-ws01.pcap [rules_file]
# Examples of <zeek_log_dir> on SO 2.4 (path NOT verified by the author, see chapter 10):
#   /nsm/zeek/logs/2026-12-14      (rotated, *.log.gz)      /nsm/zeek/logs/current   (live, *.log)
#
# Needs: bash, jq, zcat (zeek mode); tshark 4.x, optional suricata 7/8 (pcap mode).
# Read-only on the evidence: never writes into the log directory; pcap mode writes to a new mktemp dir.
# Evidence handling: Zeek logs and PCAP contain user data. Copy outputs only into the ticket evidence folder.
# Not executed by the author.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1"; }

zeek_mode() {
  local dir="$1" kind="$2" val="$3"
  [[ -d "$dir" ]] || die "no such directory: $dir"
  need jq
  local filter
  case "$kind" in
    uid)  filter="(.uid==\$v) or ((.conn_uids // [])|index(\$v)) or ((.uids // [])|index(\$v))" ;;
    cid)  filter='.community_id==$v' ;;
    ip)   filter='(.["id.orig_h"]==$v) or (.["id.resp_h"]==$v)' ;;
    name) filter='((.query // "")|ascii_downcase|endswith($v)) or ((.host // "")|ascii_downcase|endswith($v)) or ((.server_name // "")|ascii_downcase|endswith($v))' ;;
    *) die "kind must be uid|cid|ip|name" ;;
  esac
  for log in conn dns http ssl files; do
    shopt -s nullglob
    local files=( "$dir"/"$log".*log* "$dir"/"$log".log )
    shopt -u nullglob
    [[ ${#files[@]} -gt 0 ]] || continue
    echo "===== $log ====="
    case "$log" in
      conn)  cols='[.ts,.uid,.["id.orig_h"],.["id.orig_p"],.["id.resp_h"],.["id.resp_p"],.proto,(.service//"-"),(.duration//"-"),(.orig_bytes//"-"),(.resp_bytes//"-"),.conn_state,(.history//"-"),(.community_id//"-")]' ;;
      dns)   cols='[.ts,.uid,.["id.orig_h"],.["id.resp_h"],(.query//"-"),(.qtype_name//"-"),(.rcode_name//"-"),((.answers//[])|join(","))]' ;;
      http)  cols='[.ts,.uid,.["id.orig_h"],.["id.resp_h"],(.method//"-"),(.host//"-"),(.uri//"-"),(.user_agent//"-"),(.request_body_len//0),(.status_code//"-"),(.response_body_len//0),((.resp_mime_types//[])|join(","))]' ;;
      ssl)   cols='[.ts,.uid,.["id.orig_h"],.["id.resp_h"],(.server_name//"-"),(.version//"-"),(.established//"-"),(.ja3//"-")]' ;;
      files) cols='[.ts,.fuid,(.uid//"-"),(.source//"-"),(.is_orig//"-"),(.mime_type//"-"),(.seen_bytes//0),(.sha256//.sha1//.md5//"-")]' ;;
    esac
    zcat -f -- "${files[@]}" 2>/dev/null \
      | jq -r --arg v "$val" "select(try ($filter) catch false) | $cols | map(tostring) | @tsv" \
      | sort | uniq
  done
}

pcap_mode() {
  local pcap="$1" rules="${2:-$(dirname "$0")/L1-05-suricata.rules}"
  [[ -f "$pcap" ]] || die "no such file: $pcap"
  need tshark
  sha256sum -- "$pcap"
  echo "===== TCP conversations (top 15) ====="
  tshark -n -q -r "$pcap" -z conv,tcp | head -n 22
  echo "===== HTTP requests (UTC) ====="
  tshark -n -r "$pcap" -t ud -Y http.request -T fields -E separator=$'\t' \
    -e frame.time_epoch -e tcp.stream -e ip.src -e ip.dst -e http.request.method -e http.host \
    -e http.request.uri -e http.user_agent -e http.content_length
  echo "===== HTTP responses ====="
  tshark -n -r "$pcap" -Y http.response -T fields -E separator=$'\t' \
    -e frame.time_epoch -e tcp.stream -e ip.src -e http.response.code -e http.server \
    -e http.content_type -e http.content_length
  echo "===== DNS queries ====="
  tshark -n -r "$pcap" -Y 'dns.flags.response==0' -T fields -E separator=$'\t' \
    -e frame.time_epoch -e ip.src -e ip.dst -e dns.qry.name | sort -k4 | uniq -c -f3 | sort -rn | head -n 20
  if command -v suricata >/dev/null 2>&1 && [[ -f "$rules" ]]; then
    local out; out="$(mktemp -d /tmp/l105-suri.XXXXXX)"
    # -k none: PCAP from a SPAN/mirror often has bad checksums (offload); without it packets may be ignored
    suricata -r "$pcap" -S "$rules" -k none -l "$out" >/dev/null 2>&1 || echo "suricata returned non-zero, see $out"
    echo "===== Suricata offline alerts ($rules) ====="
    if [[ -s "$out/eve.json" ]]; then
      need jq
      jq -r 'select(.event_type=="alert")|[.alert.signature_id,.alert.signature,.src_ip,.dest_ip]|@tsv' "$out/eve.json" \
        | sort | uniq -c | sort -rn
    fi
    echo "(output dir: $out)"
  else
    echo "suricata or rules file not found; skipping offline replay"
  fi
}

[[ $# -ge 2 ]] || die "usage: $0 zeek <dir> <uid|cid|ip|name> <value> | $0 pcap <file> [rules]"
case "$1" in
  zeek) [[ $# -eq 4 ]] || die "zeek mode needs: <dir> <kind> <value>"; zeek_mode "$2" "$3" "$4" ;;
  pcap) pcap_mode "$2" "${3:-}" ;;
  *) die "first argument must be zeek or pcap" ;;
esac

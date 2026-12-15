#!/usr/bin/env bash
# BASE-05 : Traffic analysis for security
# First-pass triage of a PCAP with tshark: the same views the chapter builds by hand, in one run.
#
# USAGE (on SRV-LNX01 or any Linux analysis host with Wireshark CLI tools installed)
#   ./BASE-05-tshark-triage.sh <file.pcap|pcapng> [output-dir]
#   ./BASE-05-tshark-triage.sh BASE-05-sample-beacon.pcap ~/cases/C032/pcap-triage
#
# INSTALL (Ubuntu 24.04): sudo apt install tshark   (answer "No" to non-root capture; we only read files)
#
# OUTPUT (all plain text / TSV, ready for sort | uniq -c, jq, Python or a report appendix)
#   00-capinfos.txt            file metadata: first/last packet, duration, packet count, file hash
#   01-protocol-hierarchy.txt  -z io,phs
#   02-conv-ip.txt             -z conv,ip   (who talks to whom, bytes, duration)
#   03-conv-tcp.txt            -z conv,tcp
#   04-dns-queries.tsv         epoch, client, query name, query type
#   05-dns-top-names.txt       query names by count (stacking)
#   06-dns-answers.tsv         name, A answers, TTL
#   07-http-requests.tsv       time, client, server, method, host, uri, user-agent
#   08-http-user-agents.txt    user-agents by count
#   09-tls-client-hello.tsv    epoch, client, server, port, SNI, JA4, JA3
#   10-tls-sni-top.txt         SNI by count
#   11-tls-ja4-by-host.txt     distinct (JA4, client) pairs: a JA4 seen on one host only is worth a look
#   12-tls-server-hello.tsv    server, port, chosen version, cipher, JA3S
#   13-tls-certs.tsv           server, subject/issuer strings, validity, SAN (TLS 1.2 and older only)
#   14-syn.tsv                 epoch, src, dst, dport for every new TCP connection (input for beacon-detect)
#   15-expert.txt              -z expert (malformed packets, retransmissions, resets)
#   objects-http/              files exported with --export-objects http, plus SHA-256 list
#
# Field names are from the Wireshark display filter reference for 4.6 / 5.0 (checked Dec 2026).
# tls.handshake.ja4 needs Wireshark 4.2 or newer; on older versions that column is empty.
# x509 field names (x509sat.*, x509af.*, x509ce.*) were not checked against the reference: confirm with
#   tshark -G fields | grep -E 'x509(sat|af|ce)\.(uTF8String|printableString|utcTime|dNSName)'
#
# The script only reads the PCAP. It treats the PCAP as evidence: it hashes it first and never writes to it.
# A client PCAP contains client data (internal names, users, maybe credentials in clear text protocols).
# Keep the output directory inside the case folder and handle it like the PCAP itself.
#
# NOT EXECUTED BY THE AUTHOR: written and reviewed by hand (Dec 2026). Run it on the sample PCAP first.

set -euo pipefail

PCAP="${1:?usage: $0 <file.pcap> [output-dir]}"
OUT="${2:-./pcap-triage-$(date -u +%Y%m%dT%H%M%SZ)}"

command -v tshark >/dev/null || { echo "tshark not found (sudo apt install tshark)" >&2; exit 1; }
[ -r "$PCAP" ] || { echo "cannot read $PCAP" >&2; exit 1; }
mkdir -p "$OUT/objects-http"

T() { tshark -n -r "$PCAP" "$@"; }    # -n: no name resolution (no DNS lookups leave the analysis host)

echo "[*] 00 capinfos + hash"
{
  sha256sum "$PCAP"
  if command -v capinfos >/dev/null; then capinfos -a -e -u -c -s "$PCAP"; fi
} > "$OUT/00-capinfos.txt"

echo "[*] 01-03 statistics"
T -q -z io,phs  > "$OUT/01-protocol-hierarchy.txt"
T -q -z conv,ip > "$OUT/02-conv-ip.txt"
T -q -z conv,tcp > "$OUT/03-conv-tcp.txt"

echo "[*] 04-06 DNS"
T -Y "dns.flags.response == 0" -T fields -E separator=/t \
  -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type > "$OUT/04-dns-queries.tsv"
cut -f3 "$OUT/04-dns-queries.tsv" | sort | uniq -c | sort -rn > "$OUT/05-dns-top-names.txt"
T -Y "dns.flags.response == 1 && dns.a" -T fields -E separator=/t \
  -e dns.qry.name -e dns.a -e dns.resp.ttl | sort -u > "$OUT/06-dns-answers.tsv"

echo "[*] 07-08 HTTP"
T -Y "http.request" -T fields -E separator=/t \
  -e frame.time_epoch -e ip.src -e ip.dst -e http.request.method -e http.host -e http.request.uri \
  -e http.user_agent > "$OUT/07-http-requests.tsv"
cut -f7 "$OUT/07-http-requests.tsv" | sort | uniq -c | sort -rn > "$OUT/08-http-user-agents.txt"

echo "[*] 09-13 TLS"
T -Y "tls.handshake.type == 1" -T fields -E separator=/t \
  -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \
  -e tls.handshake.extensions_server_name -e tls.handshake.ja4 -e tls.handshake.ja3 > "$OUT/09-tls-client-hello.tsv"
cut -f5 "$OUT/09-tls-client-hello.tsv" | sort | uniq -c | sort -rn > "$OUT/10-tls-sni-top.txt"
awk -F'\t' '{print $6 "\t" $2}' "$OUT/09-tls-client-hello.tsv" | sort | uniq -c | sort -k2,2 -k1,1rn \
  > "$OUT/11-tls-ja4-by-host.txt"
T -Y "tls.handshake.type == 2" -T fields -E separator=/t \
  -e ip.src -e tcp.srcport -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite \
  -e tls.handshake.ja3s | sort | uniq -c | sort -rn > "$OUT/12-tls-server-hello.tsv"
T -Y "tls.handshake.type == 11" -T fields -E separator=/t \
  -e ip.src -e tcp.srcport -e x509sat.uTF8String -e x509sat.printableString -e x509af.utcTime \
  -e x509ce.dNSName | sort | uniq -c | sort -rn > "$OUT/13-tls-certs.tsv"

echo "[*] 14 new TCP connections"
T -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -E separator=/t \
  -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport > "$OUT/14-syn.tsv"

echo "[*] 15 expert info"
T -q -z expert > "$OUT/15-expert.txt"

echo "[*] objects: HTTP"
T -q --export-objects "http,$OUT/objects-http" >/dev/null
( cd "$OUT/objects-http" && find . -type f -exec sha256sum {} + > ../objects-http.sha256 ) || true

echo "[+] done: $OUT"
echo "    next: python3 BASE-05-beacon-detect.py --tshark $OUT/14-syn.tsv"
echo "    or:   python3 BASE-05-beacon-detect.py --pcap $PCAP --group name"

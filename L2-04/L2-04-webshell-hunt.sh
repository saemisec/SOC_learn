#!/bin/bash
# L2-04 : Linux forensics and incident response
# Hunt for web shells in a web root: score every server-side script file by WHERE it is, WHO owns it,
# WHEN it was born, and WHAT it contains, then count how often it was requested in the access logs.
# DEFENSIVE. Read-only: it never executes, modifies or moves the files it inspects.
#
# Where : the analysis station, against a read-only mounted image (chapter section 3.9),
#         or on a live server as part of triage (then the host's grep/stat are not trusted, see 2.10).
# Usage :
#   L2-04-webshell-hunt.sh -r <web root> [-l <apache/nginx log dir>] [-s <YYYY-MM-DD>] [-o <out.tsv>]
#     -r   web root to scan, e.g. /mnt/l204/root/var/www
#     -l   directory with access logs (access.log, access.log.1, *.gz), e.g. /mnt/l204/root/var/log/apache2
#     -s   "since" date: files born or changed on/after it get extra points (e.g. 2027-01-25)
#     -o   write the TSV here as well (default: stdout only)
# Example :
#   bash L2-04-webshell-hunt.sh -r /mnt/l204/root/var/www -l /mnt/l204/root/var/log/apache2 -s 2027-01-25
#
# Score (higher = look first). Points are additive; the reasons column says which ones applied.
#   upload_dir    +3  path contains an upload/media/files/tmp/cache style directory
#   owner_www     +2  owned by the web server account (www-data, apache, nginx, http)
#   new           +2  birth or ctime on/after -s
#   exec_func     +1  contains a command-execution or eval-style function
#   param_input   +1  contains request input ($_GET, $_POST, $_REQUEST, $_COOKIE, $_SERVER['HTTP_...'])
#   obfuscation   +2  long base64 blob, gzinflate/str_rot13/base64_decode chains, chr() chains
#   hidden        +1  file or a parent directory starts with a dot
#   double_ext    +1  name like x.jpg.php or x.php.jpg
#   small_exec    +1  under 4 KB and has exec_func + param_input (typical one-purpose shell)
#   file_upload_handler (0) informational: the file handles uploads (the likely entry point, not a shell)
#
# The score is a triage order, not a verdict. A legitimate admin tool scores high; an obfuscated shell
# without the keywords scores low. Confirm every candidate with the access log, the file times and
# process telemetry (chapter 3.7). YARA rules with the same idea: L2-04-webshell.yar.
#
# Evidence handling: the output holds paths and client IPs (personal data). CONFIDENTIAL.
# NOT executed in the writing environment. Read before use. Needs GNU coreutils/grep/find (stat -c %W for birth).

set -u
ROOT=""; LOGDIR=""; SINCE=""; OUTF=""
while getopts "r:l:s:o:h" opt; do
  case "$opt" in
    r) ROOT="$OPTARG" ;; l) LOGDIR="$OPTARG" ;; s) SINCE="$OPTARG" ;; o) OUTF="$OPTARG" ;;
    *) sed -n '2,36p' "$0"; exit 1 ;;
  esac
done
[ -n "$ROOT" ] && [ -d "$ROOT" ] || { sed -n '2,36p' "$0"; exit 1; }

SINCE_EPOCH=0
if [ -n "$SINCE" ]; then
  SINCE_EPOCH=$(date -u -d "$SINCE" +%s 2>/dev/null) || { echo "bad -s date: $SINCE" >&2; exit 1; }
fi

# all access log lines once, decompressed, into a temp file (read-only on the source)
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
: > "$TMP/access.log"
if [ -n "$LOGDIR" ] && [ -d "$LOGDIR" ]; then
  for f in "$LOGDIR"/*access*; do
    [ -f "$f" ] || continue
    case "$f" in *.gz) zcat -- "$f" ;; *) cat -- "$f" ;; esac
  done >> "$TMP/access.log" 2>/dev/null
fi

EXEC_RE='\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|assert|eval|create_function)[[:space:]]*\(|`[^`]*\$_(GET|POST|REQUEST)'
INPUT_RE='\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\[.HTTP_'
OBF_RE='(gzinflate|gzuncompress|str_rot13|base64_decode)[[:space:]]*\([[:space:]]*(gzinflate|gzuncompress|str_rot13|base64_decode)|[A-Za-z0-9+/]{400,}={0,2}|(chr\([0-9]+\)[[:space:]]*\.[[:space:]]*){8,}'
UPLOAD_HANDLER_RE='move_uploaded_file[[:space:]]*\('

emit() { if [ -n "$OUTF" ]; then tee -a "$OUTF"; else cat; fi; }
[ -n "$OUTF" ] && : > "$OUTF"

{
  printf 'score\tpath\towner\tbirth\tctime\thits\tips\treasons\n'
  find "$ROOT" -xdev -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' \
       -o -iname '*.inc' -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' \
       -o -iname '*.cgi' -o -iname '*.pl' -o -iname '*.py' -o -iname '*.sh' -o -iname '*.php.*' \) -print0 2>/dev/null |
  while IFS= read -r -d '' f; do
    score=0; reasons=""
    add() { score=$((score + $1)); reasons="${reasons:+$reasons,}$2"; }
    rel=${f#"$ROOT"}
    owner=$(stat -c %U -- "$f" 2>/dev/null)
    birth=$(stat -c %W -- "$f" 2>/dev/null); ctime=$(stat -c %Z -- "$f" 2>/dev/null)
    size=$(stat -c %s -- "$f" 2>/dev/null)
    echo "$rel" | grep -Eiq '/(upload|uploads|files|media|images?|img|tmp|temp|cache|attachments?|userfiles?)/' && add 3 upload_dir
    case "$owner" in www-data|apache|nginx|http|wwwrun) add 2 owner_www ;; esac
    if [ "$SINCE_EPOCH" -gt 0 ]; then
      if { [ "${birth:-0}" -gt 0 ] && [ "$birth" -ge "$SINCE_EPOCH" ]; } || [ "${ctime:-0}" -ge "$SINCE_EPOCH" ]; then add 2 new; fi
    fi
    hasexec=0; hasinput=0
    grep -Eq "$EXEC_RE" -- "$f" 2>/dev/null && { add 1 exec_func; hasexec=1; }
    grep -Eq "$INPUT_RE" -- "$f" 2>/dev/null && { add 1 param_input; hasinput=1; }
    grep -Eq "$OBF_RE" -- "$f" 2>/dev/null && add 2 obfuscation
    echo "$rel" | grep -q '/\.' && add 1 hidden
    echo "${f##*/}" | grep -Eiq '\.(jpe?g|png|gif|txt|pdf)\.(php[0-9]?|phtml)$|\.(php[0-9]?|phtml)\.[a-z]+$' && add 1 double_ext
    [ "${size:-99999}" -lt 4096 ] && [ $hasexec -eq 1 ] && [ $hasinput -eq 1 ] && add 1 small_exec
    grep -Eq "$UPLOAD_HANDLER_RE" -- "$f" 2>/dev/null && reasons="${reasons:+$reasons,}file_upload_handler"
    # access log hits on the file name (URL path ends with the name, optionally with a query string)
    base=${f##*/}
    hits=0; ips="-"
    if [ -s "$TMP/access.log" ]; then
      esc=$(printf '%s' "$base" | sed 's/[.[\*^$/]/\\&/g')
      hits=$(grep -Ec "\"[A-Z]+ [^ \"]*/${esc}([?# ]|\")" "$TMP/access.log")
      if [ "$hits" -gt 0 ]; then
        n=$(grep -E "\"[A-Z]+ [^ \"]*/${esc}([?# ]|\")" "$TMP/access.log" | awk '{print $1}' | sort -u | wc -l)
        if [ "$n" -le 3 ]; then
          ips=$(grep -E "\"[A-Z]+ [^ \"]*/${esc}([?# ]|\")" "$TMP/access.log" | awk '{print $1}' | sort -u | paste -sd' ')
        else
          ips="$n ips"
        fi
      fi
    fi
    fmt() { [ "${1:-0}" -gt 0 ] && date -u -d "@$1" +%Y-%m-%dT%H:%M:%S || echo "-"; }
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$score" "$f" "$owner" "$(fmt "$birth")" "$(fmt "$ctime")" "$hits" "$ips" "${reasons:--}"
  done | sort -t$'\t' -k1,1nr -k6,6nr
} | emit

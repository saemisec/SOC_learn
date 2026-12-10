#!/usr/bin/env bash
# BASE-02 : Linux for defenders
# Live process triage from /proc, without installing anything. Read-only unless --collect is used.
#
# Where : SRV-LNX01 (or any Linux host), as root (without root, other users' exe/environ/fd are unreadable).
# Modes :
#   BASE-02-proc-triage.sh                 scan all processes, print flagged ones and the top 5 by CPU
#   BASE-02-proc-triage.sh -p 3115         full report for one PID
#   BASE-02-proc-triage.sh -p 3115 --collect /root/ir/SRV-LNX01-20261210
#                                          also copy evidence (exe via /proc, cmdline, environ, maps,
#                                          status, fd list, cgroup) with a SHA-256 manifest, BEFORE you kill anything
#   BASE-02-proc-triage.sh --wazuh         one line per finding with a BASE02_* marker, for Wazuh command
#                                          monitoring (rules 100230-100234 in BASE-02-wazuh-rules.xml)
# Options:
#   --cpu N   high CPU threshold in percent (default 80). ps %CPU is the average over the process lifetime,
#             not the current value: a miner that runs all the time shows about 100 per busy core.
#
# Flags it raises:
#   FAKE_KTHREAD  name or argv[0] looks like a kernel thread "[...]" but the process has an executable
#                 (real kernel threads have no exe link, an empty cmdline and PPID 2)
#   DELETED_EXE   /proc/PID/exe ends with " (deleted)"
#   TMP_EXE       executable under /tmp, /var/tmp, /dev/shm or inside a hidden directory
#   LD_PRELOAD    LD_PRELOAD present in the process environment
#   HIGHCPU       %CPU >= threshold
#
# SENSITIVE DATA: environ and cmdline can contain passwords, tokens and client data. --collect stores them.
# Keep the evidence directory on an encrypted, access-controlled location and treat it as client data.
#
# Tested on Ubuntu 24.04 (bash 5.2, procps-ng 4.0.4) in Dec 2026. Uses only bash, coreutils, procps and ss.

set -u
LC_ALL=C
export LC_ALL

CPU_MAX=80
PID_ONE=''
COLLECT=''
WAZUH=0

while [ $# -gt 0 ]; do
    case "$1" in
        -p)        PID_ONE="${2:?}"; shift ;;
        --collect) COLLECT="${2:?}"; shift ;;
        --wazuh)   WAZUH=1 ;;
        --cpu)     CPU_MAX="${2:?}"; shift ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 1 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || echo "warning: not root, many fields will be empty" >&2

# ---------- helpers ----------
is_kthread() {   # $1 = pid. Kernel threads: kthreadd (PID 2) and its children, no exe link, empty cmdline.
    local p=$1 ppid
    [ "$p" = 2 ] && return 0
    ppid=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
    [ "$ppid" = 2 ] || return 1
    [ -s "/proc/$p/cmdline" ] && return 1
    readlink "/proc/$p/exe" >/dev/null 2>&1 && return 1
    return 0
}

name_of_uid() {  # numeric uid -> name, or the number if there is no passwd entry
    local n
    n=$(getent passwd "$1" 2>/dev/null | cut -d: -f1)
    printf '%s' "${n:-$1}"
}
argv0_of() { { tr '\0' '\n' < "/proc/$1/cmdline"; } 2>/dev/null | head -n 1; }
cmdline_of() { { tr '\0' ' ' < "/proc/$1/cmdline"; } 2>/dev/null | sed 's/ $//'; }
unit_of() {      # cgroup v2 path, shortened to the unit or scope name
    local cg
    cg=$(awk -F: '$1=="0"{print $3}' "/proc/$1/cgroup" 2>/dev/null)
    [ -n "$cg" ] || cg=$(awk -F: '$2 ~ /name=systemd/{print $3}' "/proc/$1/cgroup" 2>/dev/null)
    printf '%s' "${cg##*/}"
}
user_of() {
    local uid
    uid=$(awk '/^Uid:/{print $2}' "/proc/$1/status" 2>/dev/null)
    name_of_uid "$uid"
}
auid_of() {
    local a
    a=$(cat "/proc/$1/loginuid" 2>/dev/null)
    if [ "$a" = 4294967295 ]; then printf 'unset'; else name_of_uid "$a"; fi
}
starttime_of() { ps -o lstart= -p "$1" 2>/dev/null | sed 's/^ *//'; }
has_preload() { { tr '\0' '\n' < "/proc/$1/environ"; } 2>/dev/null | grep -q '^LD_PRELOAD='; }
pkg_owner() {    # owner package of a path, trying the /usr-merge alias too
    local f=$1 alt
    case "$f" in /usr/*) alt="${f#/usr}" ;; *) alt="/usr$f" ;; esac
    if command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -S "$f" 2>/dev/null | head -n1 | cut -d: -f1 && return 0
        dpkg-query -S "$alt" 2>/dev/null | head -n1 | cut -d: -f1 && return 0
    elif command -v rpm >/dev/null 2>&1; then
        rpm -qf "$f" 2>/dev/null | grep -v 'not owned' && return 0
    fi
    printf 'NOT-OWNED-BY-ANY-PACKAGE'
}

declare -A PCPU
while read -r pid pc; do PCPU[$pid]=$pc; done < <(ps -eo pid=,pcpu=)

flags_of() {     # prints space-separated flags for one pid
    local p=$1 exe comm a0 f=''
    exe=$(readlink "/proc/$p/exe" 2>/dev/null)
    comm=$(cat "/proc/$p/comm" 2>/dev/null)
    a0=$(argv0_of "$p")
    if [ -n "$exe" ]; then
        case "$a0" in \[*\]) f="$f FAKE_KTHREAD" ;; esac
        case "$comm" in kworker*|kswapd*|ksoftirqd*|kthreadd|migration*|kdevtmpfs*|khugepaged|kcompactd*)
            case "$f" in *FAKE_KTHREAD*) ;; *) f="$f FAKE_KTHREAD" ;; esac ;;
        esac
        case "$exe" in *' (deleted)') f="$f DELETED_EXE" ;; esac
        case "$exe" in /tmp/*|/var/tmp/*|/dev/shm/*|*/.*/*) f="$f TMP_EXE" ;; esac
    fi
    has_preload "$p" && f="$f LD_PRELOAD"
    awk -v c="${PCPU[$p]:-0}" -v m="$CPU_MAX" 'BEGIN{exit !(c+0 >= m+0)}' && f="$f HIGHCPU"
    printf '%s' "${f# }"
}

# ---------- single PID report ----------
report_pid() {
    local p=$1 exe
    [ -d "/proc/$p" ] || { echo "no such process: $p" >&2; exit 1; }
    if is_kthread "$p"; then echo "PID $p is a real kernel thread (PPID 2, no exe, empty cmdline)."; return; fi
    exe=$(readlink "/proc/$p/exe" 2>/dev/null)
    echo "=== PID $p   flags: $(flags_of "$p")"
    printf '%-10s %s\n' comm "$(cat "/proc/$p/comm" 2>/dev/null)" \
        argv0 "$(argv0_of "$p")" cmdline "$(cmdline_of "$p")" exe "$exe" \
        cwd "$(readlink "/proc/$p/cwd" 2>/dev/null)" user "$(user_of "$p")" auid "$(auid_of "$p")" \
        session "$(cat "/proc/$p/sessionid" 2>/dev/null)" ppid "$(awk '/^PPid:/{print $2}' "/proc/$p/status")" \
        started "$(starttime_of "$p")" cpu% "${PCPU[$p]:-?}" unit "$(unit_of "$p")"
    echo "--- parent chain"
    local q=$p n=0
    while [ "$q" -gt 1 ] 2>/dev/null && [ $n -lt 15 ]; do
        q=$(awk '/^PPid:/{print $2}' "/proc/$q/status" 2>/dev/null) || break
        [ -n "$q" ] || break
        printf '  %-7s %-16s %s\n' "$q" "$(cat "/proc/$q/comm" 2>/dev/null)" "$(cmdline_of "$q" | cut -c1-120)"
        n=$((n+1))
    done
    echo "--- children"
    pgrep -P "$p" -a 2>/dev/null || echo "  (none)"
    echo "--- open files and sockets (fd)"
    ls -l "/proc/$p/fd" 2>/dev/null | awk 'NR>1{print "  "$9" -> "$11" "$12}'
    echo "--- network (ss)"
    ss -tunap 2>/dev/null | grep -F "pid=$p," || echo "  (no sockets)"
    echo "--- selected environment (may contain secrets)"
    { tr '\0' '\n' < "/proc/$p/environ"; } 2>/dev/null \
        | grep -E '^(SUDO_[A-Z]+|SSH_CONNECTION|SSH_CLIENT|USER|LOGNAME|HOME|PWD|LD_PRELOAD|LD_LIBRARY_PATH|INVOCATION_ID|JOURNAL_STREAM|SYSTEMD_EXEC_PID)=' \
        | sed 's/^/  /'
    echo "--- mapped files (unique)"
    awk '$6 ~ /^\// {print "  "$6, $7}' "/proc/$p/maps" 2>/dev/null | sort -u | head -n 20
    echo "--- executable"
    if [ -n "$exe" ]; then
        printf '  sha256   %s\n' "$(sha256sum "/proc/$p/exe" 2>/dev/null | cut -d' ' -f1)"
        case "$exe" in
            *' (deleted)') echo "  package  (file deleted from disk; hash above is from the running image via /proc/$p/exe)" ;;
            *) printf '  package  %s\n' "$(pkg_owner "$exe")" ;;
        esac
    fi
}

collect_pid() {
    local p=$1 d=$2
    mkdir -p "$d" && chmod 0700 "$d"
    local base="$d/pid$p"
    cp "/proc/$p/exe" "$base.exe.bin" 2>/dev/null
    for f in cmdline environ maps status cgroup loginuid sessionid stat; do
        cp "/proc/$p/$f" "$base.$f" 2>/dev/null
    done
    ls -l "/proc/$p/fd" > "$base.fd.txt" 2>/dev/null
    readlink "/proc/$p/exe" > "$base.exe-link.txt" 2>/dev/null
    readlink "/proc/$p/cwd" > "$base.cwd-link.txt" 2>/dev/null
    ss -tunap 2>/dev/null | grep -F "pid=$p," > "$base.ss.txt"
    report_pid "$p" > "$base.report.txt" 2>&1
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$base.collected-utc.txt"
    ( cd "$d" && sha256sum pid"$p".* > "pid$p.SHA256SUMS" )
    chmod 0600 "$d"/pid"$p".*
    echo "evidence written to $d (manifest pid$p.SHA256SUMS)"
}

# ---------- scan mode ----------
scan_all() {
    local p f
    [ "$WAZUH" -eq 1 ] || printf '%-7s %-6s %-10s %-6s %-16s %-28s %s\n' PID PPID USER CPU% COMM FLAGS "EXE | ARGV0 | UNIT"
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        [ "$p" = "$$" ] && continue
        is_kthread "$p" && continue
        f=$(flags_of "$p")
        [ -n "$f" ] || continue
        if [ "$WAZUH" -eq 1 ]; then
            for one in $f; do
                printf 'BASE02_%s pid=%s user=%s pcpu=%s comm=%s exe=%s argv0=%s unit=%s\n' \
                    "$one" "$p" "$(user_of "$p")" "${PCPU[$p]:-0}" "$(cat "/proc/$p/comm" 2>/dev/null)" \
                    "$(readlink "/proc/$p/exe" 2>/dev/null | tr ' ' '_')" "$(argv0_of "$p" | tr ' ' '_' | cut -c1-60)" "$(unit_of "$p")"
            done
        else
            printf '%-7s %-6s %-10s %-6s %-16s %-28s %s | %s | %s\n' "$p" \
                "$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)" "$(user_of "$p")" "${PCPU[$p]:-0}" \
                "$(cat "/proc/$p/comm" 2>/dev/null)" "$f" "$(readlink "/proc/$p/exe" 2>/dev/null)" \
                "$(argv0_of "$p" | cut -c1-40)" "$(unit_of "$p")"
        fi
    done
    if [ "$WAZUH" -eq 0 ]; then
        echo
        echo "Top 5 by %CPU (lifetime average):"
        ps -eo pid,ppid,user,pcpu,etime,comm,args --sort=-pcpu | head -n 6
    fi
}

if [ -n "$PID_ONE" ]; then
    report_pid "$PID_ONE"
    [ -n "$COLLECT" ] && collect_pid "$PID_ONE" "$COLLECT"
else
    scan_all
fi
exit 0

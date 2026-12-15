#!/bin/sh
# L2-04 : Linux forensics and incident response
# Live response collector for a suspect Linux host. DEFENSIVE, READ-ONLY on the suspect system.
#
# Design rules (chapter L2-04, sections 2.2, 2.10 and 3.6):
#   - Run it with a STATIC busybox from read-only media, not with the host's bash:
#       /media/irtools/busybox sh /media/irtools/L2-04-live-response.sh -c INC-2027-004 -o /mnt/ir-out -b /media/irtools/busybox
#     The host's bash, ps, ls, cat, ss ... are dynamically linked. An entry in /etc/ld.so.preload is
#     loaded into every one of them and can filter what they print. A static binary never goes through ld.so.
#   - Where it matters, the script collects the same fact twice: bb_* (static busybox, or direct /proc reads)
#     and sys_* (host tools). A difference between the two is a finding in itself.
#   - Everything is written below the output directory. Nothing is written on the suspect file system.
#     The script refuses an output directory on the same device as / unless --force is given.
#   - Order follows volatility: system and clock, network, processes, sessions, then the more stable data.
#   - Memory is NOT acquired here. Take it first, from outside the VM (L2-03-acquire-memory.sh),
#     because this script itself changes memory.
#
# Usage (root):
#   busybox sh L2-04-live-response.sh -c <CASE-ID> -o <output dir> [-b <static busybox>]
#                                     [--days N] [--verify-packages] [--no-journal] [--force]
#     -c   case ID, e.g. INC-2027-004 (used in folder names)
#     -o   output directory on a SEPARATE disk or network mount
#     -b   path to a statically linked busybox (strongly recommended)
#     --days N             window for "recent files" and the journal text export (default 14)
#     --verify-packages    run dpkg --verify / rpm -Va (slow, minutes)
#     --no-journal         do not copy /var/log/journal (can be large); a text export is still made
#     --force              allow output on the root file system (you destroy unallocated space; avoid)
#
# Output: <out>/<CASE>_<host>_<UTC>/ with numbered folders, commands.tsv (every command, exit code, time),
#         collection.log, MANIFEST.sha256, and <folder>.tar.gz plus <folder>.tar.gz.sha256 next to it.
#
# Sensitive data: shadow, environ of every process (may hold passwords, tokens, DB credentials),
#   shell histories, web and auth logs with personal data. Classify the archive as
#   CONFIDENTIAL-PERSONAL-DATA (L2-01 evidence log) and store it encrypted.
#
# Tested: NOT executed in the writing environment. Written for Ubuntu 24.04 (dpkg) with fallbacks for
#   RHEL-family (rpm). Read it, then test on a lab VM before the first real use. Exit code 0 on completion,
#   1 on a setup error. Individual command failures are recorded in commands.tsv and do not stop the run.

set -u

CASE=""; OUT=""; BB=""; DAYS=14; VERIFY_PKG=0; NO_JOURNAL=0; FORCE=0

usage() { sed -n '2,40p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -c) CASE="${2:-}"; shift 2 ;;
    -o) OUT="${2:-}"; shift 2 ;;
    -b) BB="${2:-}"; shift 2 ;;
    --days) DAYS="${2:-14}"; shift 2 ;;
    --verify-packages) VERIFY_PKG=1; shift ;;
    --no-journal) NO_JOURNAL=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

# ---------------------------------------------------------------- helpers
# bb : run a tool from the static busybox if given, else the host's tool (then it is NOT trusted).
bb() { if [ -n "$BB" ]; then "$BB" "$@"; else "$@"; fi; }
have() { command -v "$1" >/dev/null 2>&1; }
utc() { bb date -u +%Y-%m-%dT%H:%M:%SZ; }

die() { echo "[L2-04] ERROR: $*" >&2; exit 1; }

[ -n "$CASE" ] && [ -n "$OUT" ] || { usage; exit 1; }
case "$CASE" in *[!A-Za-z0-9-]*) die "case id: letters, digits and '-' only" ;; esac
case "$DAYS" in ''|*[!0-9]*) die "--days must be a number" ;; esac
[ "$(bb id -u)" = "0" ] || die "run as root"
if [ -n "$BB" ]; then
  [ -x "$BB" ] || die "busybox not executable: $BB"
fi
[ -d "$OUT" ] || die "output directory does not exist: $OUT"

# output must be on another device than /
DEV_OUT=$(bb stat -c %d "$OUT")
DEV_ROOT=$(bb stat -c %d /)
if [ "$DEV_OUT" = "$DEV_ROOT" ] && [ "$FORCE" -ne 1 ]; then
  die "output $OUT is on the root file system (device $DEV_OUT). Use a separate disk or --force"
fi

HOST=$(bb hostname 2>/dev/null || bb cat /proc/sys/kernel/hostname)
TS=$(bb date -u +%Y%m%dT%H%M%SZ)
NAME="${CASE}_${HOST}_${TS}"
D="$OUT/$NAME"
bb mkdir -p "$D" || die "cannot create $D"
for s in 01_system 02_network 03_processes 04_sessions 05_accounts 06_persistence 07_files 08_logs 09_packages; do
  bb mkdir -p "$D/$s"
done

log() { echo "[L2-04] $*"; echo "$(utc) $*" >> "$D/collection.log"; }

# run <file relative to $D> <command...> : stdout+stderr to file, command and rc to commands.tsv
run() {
  _f="$1"; shift
  "$@" > "$D/$_f" 2>&1
  _rc=$?
  printf '%s\t%s\t%s\t%s\n' "$(utc)" "$_rc" "$_f" "$*" >> "$D/commands.tsv"
  return 0
}
# sysrun : same, only if the host tool exists; the file name should start with sys_
sysrun() {
  _f="$1"; _t="$2"
  if have "$_t"; then run "$@"; else
    printf '%s\t%s\t%s\t%s\n' "$(utc)" "NA" "$_f" "$_t not present" >> "$D/commands.tsv"
  fi
}

# package owner of one path (dpkg, with the usr-merge fallback; or rpm). Prints owner or NONE.
pkg_owner() {
  _p="$1"
  if have dpkg-query; then
    _o=$(dpkg-query -S "$_p" 2>/dev/null | bb head -n 1 | bb cut -d: -f1)
    if [ -z "$_o" ]; then
      case "$_p" in
        /usr/*) _o=$(dpkg-query -S "${_p#/usr}" 2>/dev/null | bb head -n 1 | bb cut -d: -f1) ;;
        *)      _o=$(dpkg-query -S "/usr$_p" 2>/dev/null | bb head -n 1 | bb cut -d: -f1) ;;
      esac
    fi
  elif have rpm; then
    _o=$(rpm -qf "$_p" 2>/dev/null | bb grep -v 'not owned' | bb head -n 1)
  else
    _o="UNKNOWN(no package manager)"
  fi
  [ -n "$_o" ] && echo "$_o" || echo "NONE"
}

printf 'utc\trc\toutput\tcommand\n' > "$D/commands.tsv"
log "case $CASE host $HOST start $(utc)"
log "output $D (device $DEV_OUT, root fs $DEV_ROOT) $([ "$DEV_OUT" = "$DEV_ROOT" ] && echo FORCED || echo OK)"
[ -n "$BB" ] && log "static tool: $BB" || log "WARN no static busybox given: all bb_* files come from HOST tools and are NOT trusted"
{
  echo "case=$CASE"; echo "host=$HOST"; echo "started_utc=$(utc)"
  echo "collector_uid=$(bb id -u)"; echo "busybox=${BB:-none}"
  [ -n "$BB" ] && echo "busybox_sha256=$(bb sha256sum "$BB" | bb cut -d' ' -f1)"
  echo "script_sha256=$(bb sha256sum "$0" | bb cut -d' ' -f1)"
} > "$D/00_collection_info.txt"

# ---------------------------------------------------------------- 01 system
run 01_system/bb_date.txt bb date -u
run 01_system/bb_uptime.txt bb cat /proc/uptime
run 01_system/bb_uname.txt bb uname -a
run 01_system/bb_proc_version.txt bb cat /proc/version
run 01_system/bb_cmdline.txt bb cat /proc/cmdline
run 01_system/bb_os-release.txt bb cat /etc/os-release
run 01_system/bb_mounts.txt bb cat /proc/mounts
run 01_system/bb_df.txt bb df -k
run 01_system/bb_tainted.txt bb cat /proc/sys/kernel/tainted
run 01_system/bb_proc_modules.txt bb cat /proc/modules
# modules visible in /sys/module but not in /proc/modules (built-ins have no initstate file)
{
  for m in /sys/module/*; do [ -f "$m/initstate" ] && echo "${m##*/}"; done | bb sort > "$D/01_system/sysmodule_loaded.txt"
  bb cut -d' ' -f1 /proc/modules | bb sort > "$D/01_system/procmodules_names.txt"
  echo "# in /sys/module (initstate) but not in /proc/modules:"
  bb comm -23 "$D/01_system/sysmodule_loaded.txt" "$D/01_system/procmodules_names.txt"
} > "$D/01_system/module_compare.txt" 2>&1
sysrun 01_system/sys_lsmod.txt lsmod
sysrun 01_system/sys_timedatectl.txt timedatectl
sysrun 01_system/sys_chronyc_tracking.txt chronyc tracking
log "01 system ........ done"

# ---------------------------------------------------------------- 02 network
for f in tcp tcp6 udp udp6 unix raw; do
  [ -r "/proc/net/$f" ] && run "02_network/bb_proc_net_$f.txt" bb cat "/proc/net/$f"
done
if [ -n "$BB" ]; then
  run 02_network/bb_netstat.txt bb netstat -tunapW
else
  run 02_network/bb_netstat.txt echo "no static busybox"
fi
sysrun 02_network/sys_ss_tcp.txt ss -tanpe
sysrun 02_network/sys_ss_udp.txt ss -uanpe
sysrun 02_network/sys_ip_addr.txt ip addr
sysrun 02_network/sys_ip_route.txt ip route
sysrun 02_network/sys_ip_neigh.txt ip neigh
sysrun 02_network/sys_iptables-save.txt iptables-save
sysrun 02_network/sys_nft.txt nft list ruleset
run 02_network/bb_hosts.txt bb cat /etc/hosts
run 02_network/bb_resolv.txt bb cat /etc/resolv.conf
N_SS=$( [ -f "$D/02_network/sys_ss_tcp.txt" ] && bb tail -n +2 "$D/02_network/sys_ss_tcp.txt" | bb wc -l || echo NA)
N_BB=$(bb grep -c '^tcp' "$D/02_network/bb_netstat.txt" 2>/dev/null || echo NA)
log "02 network ....... done  (sys_ss $N_SS tcp sockets, bb_netstat $N_BB tcp sockets)"

# ---------------------------------------------------------------- 03 processes
P="$D/03_processes"
listproc() { for d in /proc/[0-9]*; do echo "${d#/proc/}"; done | bb sort; }
listproc > "$P/proc_pids_a.txt"
if have ps; then ps -e -o pid= | bb tr -d ' ' | bb sort > "$P/sys_ps_pids.txt"; else : > "$P/sys_ps_pids.txt"; fi
if [ -n "$BB" ]; then bb ps | bb awk 'NR>1 {print $1}' | bb sort > "$P/bb_ps_pids.txt"; else : > "$P/bb_ps_pids.txt"; fi
listproc > "$P/proc_pids_b.txt"
sysrun 03_processes/sys_ps_auxwwf.txt ps auxwwf
sysrun 03_processes/sys_ps_lstart.txt ps -eo pid,ppid,uid,lstart,args
[ -n "$BB" ] && run 03_processes/bb_ps.txt bb ps

# PIDs present in /proc before AND after, but missing from the host's ps: candidates for hiding.
bb comm -12 "$P/proc_pids_a.txt" "$P/proc_pids_b.txt" > "$P/proc_pids_stable.txt"
bb comm -23 "$P/proc_pids_stable.txt" "$P/sys_ps_pids.txt" > "$P/hidden_candidates.txt"
{
  printf 'pid\tin_proc\tin_sys_ps\tin_bb_ps\texe\tppid\tuid\n'
  while read -r p; do
    [ -d "/proc/$p" ] || continue
    inbb=no; bb grep -qx "$p" "$P/bb_ps_pids.txt" && inbb=yes
    exe=$(bb readlink "/proc/$p/exe" 2>/dev/null || echo "-")
    ppid=$(bb awk '/^PPid:/ {print $2}' "/proc/$p/status" 2>/dev/null)
    uid=$(bb awk '/^Uid:/ {print $2}' "/proc/$p/status" 2>/dev/null)
    printf '%s\tyes\tno\t%s\t%s\t%s\t%s\n' "$p" "$inbb" "$exe" "$ppid" "$uid"
  done < "$P/hidden_candidates.txt"
} > "$P/hidden_pid_check.txt"

N_PROC=$(bb wc -l < "$P/proc_pids_a.txt"); N_SYS=$(bb wc -l < "$P/sys_ps_pids.txt"); N_BBP=$(bb wc -l < "$P/bb_ps_pids.txt")

# per-process detail
printf 'pid\tppid\tuid\tloginuid\texe\tdeleted\tcgroup\tcmdline\n' > "$P/processes.tsv"
: > "$P/ld_preload_env.txt"
: > "$P/all_maps_libs.txt"
for p in $(bb cat "$P/proc_pids_a.txt"); do
  [ -d "/proc/$p" ] || continue
  exe=$(bb readlink "/proc/$p/exe" 2>/dev/null)
  [ -z "$exe" ] && continue                       # kernel thread or gone
  pd="$P/$p"; bb mkdir -p "$pd"
  bb cat "/proc/$p/status"  > "$pd/status.txt" 2>/dev/null
  bb cat "/proc/$p/maps"    > "$pd/maps.bb.txt" 2>/dev/null
  bb cat "/proc/$p/cgroup"  > "$pd/cgroup.txt" 2>/dev/null
  bb tr '\0' '\n' < "/proc/$p/environ" > "$pd/environ.txt" 2>/dev/null     # SENSITIVE
  bb tr '\0' ' '  < "/proc/$p/cmdline" > "$pd/cmdline.txt" 2>/dev/null
  bb ls -l "/proc/$p/fd" > "$pd/fd.txt" 2>/dev/null
  bb readlink "/proc/$p/cwd" > "$pd/cwd.txt" 2>/dev/null
  bb sha256sum "/proc/$p/exe" > "$pd/exe.sha256" 2>/dev/null
  deleted=no
  case "$exe" in *" (deleted)") deleted=yes; bb cp "/proc/$p/exe" "$pd/exe_deleted.bin" 2>/dev/null ;; esac
  # open files that were deleted from disk: recover the content while the handle exists (cap 512 MB)
  bb grep ' (deleted)$' "$pd/fd.txt" 2>/dev/null | while read -r line; do
    fdn=$(echo "$line" | bb awk '{for(i=1;i<=NF;i++) if ($i=="->") {print $(i-1); exit}}')
    [ -n "$fdn" ] && bb head -c 536870912 "/proc/$p/fd/$fdn" > "$pd/recovered_fd_$fdn.bin" 2>/dev/null
  done
  bb grep -q '^LD_PRELOAD=' "$pd/environ.txt" 2>/dev/null && echo "$p $(bb grep '^LD_PRELOAD=' "$pd/environ.txt")" >> "$P/ld_preload_env.txt"
  bb awk '$6 ~ /\.so/ {print $6}' "$pd/maps.bb.txt" 2>/dev/null | bb sort -u >> "$P/all_maps_libs.txt"
  ppid=$(bb awk '/^PPid:/ {print $2}' "$pd/status.txt"); uid=$(bb awk '/^Uid:/ {print $2}' "$pd/status.txt")
  luid=$(bb cat "/proc/$p/loginuid" 2>/dev/null)
  cg=$(bb tail -n 1 "$pd/cgroup.txt" 2>/dev/null | bb cut -d: -f3)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$p" "$ppid" "$uid" "$luid" "$exe" "$deleted" "$cg" "$(bb head -c 300 "$pd/cmdline.txt")" >> "$P/processes.tsv"
done

# libraries mapped by processes: how many processes map each, and who owns it
bb sort "$P/all_maps_libs.txt" | bb uniq -c | bb sort -rn > "$P/maps_lib_counts.txt"
{
  printf 'processes\tlibrary\towner\n'
  bb awk '{print $1"\t"$2}' "$P/maps_lib_counts.txt" | while IFS="$(printf '\t')" read -r c lib; do
    printf '%s\t%s\t%s\n' "$c" "$lib" "$(pkg_owner "$lib")"
  done
} > "$P/maps_libs_owners.tsv"
bb awk -F'\t' 'NR>1 && $3=="NONE"' "$P/maps_libs_owners.tsv" > "$P/maps_libs_unowned.tsv"

log "03 processes ..... done  (/proc $N_PROC pids, sys_ps $N_SYS pids, bb_ps $N_BBP pids)"
N_HID=$(bb tail -n +2 "$P/hidden_pid_check.txt" | bb wc -l)
[ "$N_HID" -gt 0 ] && log "WARN pid count differs: $N_HID pid(s) in /proc (twice) but not in sys ps -> see 03_processes/hidden_pid_check.txt"
[ -s "$P/ld_preload_env.txt" ] && log "WARN process(es) with LD_PRELOAD in environment -> 03_processes/ld_preload_env.txt"
[ -s "$P/maps_libs_unowned.tsv" ] && log "WARN mapped libraries owned by no package -> 03_processes/maps_libs_unowned.tsv"

# ---------------------------------------------------------------- 04 sessions
[ -n "$BB" ] && run 04_sessions/bb_who.txt bb who
sysrun 04_sessions/sys_who.txt who -a
sysrun 04_sessions/sys_w.txt w
sysrun 04_sessions/sys_last.txt last -F -w -x
sysrun 04_sessions/sys_lastb.txt lastb -F -w
sysrun 04_sessions/sys_lastlog.txt lastlog
sysrun 04_sessions/sys_loginctl.txt loginctl list-sessions --no-pager
[ -d /var/lib/wtmpdb ] && sysrun 04_sessions/sys_wtmpdb.txt wtmpdb last
for f in /var/run/utmp /run/utmp; do [ -f "$f" ] && bb cp "$f" "$D/04_sessions/utmp.bin" && break; done
log "04 sessions ...... done"

# ---------------------------------------------------------------- 05 accounts and SSH
A="$D/05_accounts"
for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers; do
  [ -f "$f" ] && bb cp "$f" "$A/${f##*/}.txt"          # shadow and gshadow: SENSITIVE
done
[ -d /etc/sudoers.d ] && bb tar -C / -cf "$A/sudoers.d.tar" etc/sudoers.d 2>/dev/null
# sshd configuration only; host PRIVATE keys are deliberately not copied
[ -d /etc/ssh ] && bb tar -C / -cf "$A/etc_ssh_config.tar" etc/ssh/sshd_config $( [ -d /etc/ssh/sshd_config.d ] && echo etc/ssh/sshd_config.d ) 2>/dev/null
sysrun 05_accounts/sys_sshd_T.txt sshd -T
bb awk -F: '$3==0 {print}' /etc/passwd > "$A/uid0_accounts.txt"

# authorized_keys for EVERY account in /etc/passwd (service accounts such as www-data included),
# plus any non-default AuthorizedKeysFile from sshd -T.
EXTRA_AKF=$(bb awk '$1=="authorizedkeysfile" {for(i=2;i<=NF;i++) print $i}' "$A/sys_sshd_T.txt" 2>/dev/null)
bb mkdir -p "$A/keys" "$A/history"
printf 'file\tline\ttype\tfingerprint\tcomment\toptions\tmtime\tctime\tbirth\n' > "$A/authorized_keys_all.tsv"
N_AK=0
bb awk -F: '{print $1":"$6}' /etc/passwd | while IFS=: read -r user home; do
  [ -n "$home" ] && [ -d "$home" ] || continue
  cands="$home/.ssh/authorized_keys $home/.ssh/authorized_keys2"
  for a in $EXTRA_AKF; do
    case "$a" in /*) c="$a" ;; *) c="$home/$a" ;; esac
    c=$(echo "$c" | bb sed "s#%h#$home#g; s#%u#$user#g; s#%%#%#g")
    cands="$cands $c"
  done
  for k in $(echo "$cands" | bb tr ' ' '\n' | bb sort -u); do
    [ -f "$k" ] || continue
    safe=$(echo "$k" | bb tr '/' '_')
    bb cp "$k" "$A/keys/$user$safe"
    times=$(bb stat -c '%y|%z' "$k")
    birth=$( (have stat && stat -c '%w' "$k") 2>/dev/null || echo "-")
    n=0
    while IFS= read -r line || [ -n "$line" ]; do
      n=$((n+1))
      case "$line" in ''|'#'*) continue ;; esac
      opts="-"
      case "$line" in ssh-*|ecdsa-*|sk-*) : ;; *) opts=$(echo "$line" | bb awk '{print $1}') ;; esac
      fp="-"; typ="-"; cmt="-"
      if have ssh-keygen; then
        echo "$line" > "$D/.tmpkey"
        out=$(ssh-keygen -l -f "$D/.tmpkey" 2>/dev/null)
        if [ -n "$out" ]; then
          fp=$(echo "$out" | bb awk '{print $2}')
          typ=$(echo "$out" | bb awk '{print $NF}' | bb tr -d '()')
          cmt=$(echo "$out" | bb awk '{$1="";$2="";$NF=""; sub(/^ +/,""); sub(/ +$/,""); print}')
        fi
      fi
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$k" "$n" "$typ" "$fp" "${cmt:--}" "$opts" "${times%%|*}" "${times##*|}" "$birth" >> "$A/authorized_keys_all.tsv"
    done < "$k"
  done
  # shell and tool histories (SENSITIVE), with their times
  for h in .bash_history .zsh_history .sh_history .ash_history .python_history .mysql_history .psql_history .lesshst .viminfo; do
    [ -f "$home/$h" ] || continue
    bb mkdir -p "$A/history/$user"
    bb cp "$home/$h" "$A/history/$user/$h"
    echo "$home/$h $(bb stat -c 'size=%s mtime=%y ctime=%z' "$home/$h")" >> "$A/history/history_times.txt"
  done
done
bb rm -f "$D/.tmpkey"
N_AK=$(bb ls "$A/keys" | bb wc -l)
log "05 accounts/ssh .. done  (authorized_keys files: $N_AK)"

# ---------------------------------------------------------------- 06 persistence
S="$D/06_persistence"
for t in etc/crontab etc/cron.d etc/cron.hourly etc/cron.daily etc/cron.weekly etc/cron.monthly etc/anacrontab \
         var/spool/cron var/spool/at etc/systemd/system etc/systemd/user run/systemd/system etc/rc.local etc/init.d \
         etc/profile etc/profile.d etc/bash.bashrc etc/bashrc etc/environment etc/udev/rules.d etc/update-motd.d \
         etc/pam.d etc/ld.so.conf etc/ld.so.conf.d etc/ld.so.preload; do
  [ -e "/$t" ] && echo "$t"
done > "$S/collected_paths.txt"
bb tar -C / -czf "$S/persistence_files.tar.gz" $(bb cat "$S/collected_paths.txt") 2>"$S/persistence_tar_errors.txt"

# user-level systemd units and shell init files of every account
bb awk -F: '{print $6}' /etc/passwd | bb sort -u | while read -r home; do
  for f in .config/systemd/user .bashrc .profile .bash_profile .bash_login .bash_logout .zshrc; do
    [ -e "$home/$f" ] && echo "${home#/}/$f"
  done
done > "$S/user_init_paths.txt"
[ -s "$S/user_init_paths.txt" ] && bb tar -C / -czf "$S/user_init_files.tar.gz" $(bb cat "$S/user_init_paths.txt") 2>/dev/null
[ -d /var/lib/systemd/linger ] && bb ls -la /var/lib/systemd/linger > "$S/linger.txt" 2>&1

sysrun 06_persistence/sys_unit_files.txt systemctl list-unit-files --no-pager
sysrun 06_persistence/sys_units_all.txt systemctl list-units --all --no-pager
sysrun 06_persistence/sys_timers.txt systemctl list-timers --all --no-pager
sysrun 06_persistence/sys_systemd_delta.txt systemd-delta --no-pager
sysrun 06_persistence/sys_atq.txt atq

# unit files in /etc/systemd/system that belong to no package
{
  printf 'unit_file\towner\tmtime\tctime\n'
  bb find /etc/systemd/system -type f 2>/dev/null | while read -r u; do
    printf '%s\t%s\t%s\n' "$u" "$(pkg_owner "$u")" "$(bb stat -c '%y	%z' "$u")"
  done
} > "$S/units_owner.tsv"

# /etc/ld.so.preload : static read and host read, compared
if [ -e /etc/ld.so.preload ]; then
  bb cat /etc/ld.so.preload > "$S/ld.so.preload.bb.txt" 2>&1
  cat /etc/ld.so.preload > "$S/ld.so.preload.sys.txt" 2>&1
  bb stat /etc/ld.so.preload > "$S/ld.so.preload.stat.txt" 2>&1
  {
    bb grep -v '^[[:space:]]*#' "$S/ld.so.preload.bb.txt" | bb tr ' :' '\n\n' | bb grep . | while read -r lib; do
      echo "$lib -> $(pkg_owner "$lib")"
      [ -f "$lib" ] && bb sha256sum "$lib"
    done
  } > "$S/preload_owner.txt"
  N_PL=$(bb grep -vc '^[[:space:]]*\(#\|$\)' "$S/ld.so.preload.bb.txt")
  log "WARN /etc/ld.so.preload present ($N_PL line(s)) -> 06_persistence/ld.so.preload.bb.txt"
  if ! bb cmp -s "$S/ld.so.preload.bb.txt" "$S/ld.so.preload.sys.txt"; then
    log "WARN host 'cat' and static 'cat' disagree on /etc/ld.so.preload: host tools are being filtered"
  fi
fi

# root cron jobs whose target files are not owned by root or are group/world writable
{
  printf 'source\tline\ttarget\towner\tmode\tmtime\tctime\tfinding\n'
  check_target() {    # $1 source file, $2 line number, $3 command text
    for tok in $3; do
      case "$tok" in /*) : ;; *) continue ;; esac
      tok=${tok%%;*}; tok=${tok%%\"*}; tok=${tok%%\'*}
      [ -f "$tok" ] || continue
      own=$(bb stat -c %U "$tok"); mode=$(bb stat -c %a "$tok")
      tm=$(bb stat -c '%y	%z' "$tok")
      ow=${mode#"${mode%?}"}; _m2=${mode%?}; gw=${_m2#"${_m2%?}"}   # last digit = other, previous = group
      finding=ok
      [ "$own" != "root" ] && finding="OWNER_NOT_ROOT"
      case "$gw" in 2|3|6|7) finding="$finding,GROUP_WRITABLE" ;; esac
      case "$ow" in 2|3|6|7) finding="$finding,WORLD_WRITABLE" ;; esac
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$tok" "$own" "$mode" "$tm" "$finding"
    done
  }
  for cf in /etc/crontab /etc/cron.d/*; do
    [ -f "$cf" ] || continue
    n=0
    while IFS= read -r l || [ -n "$l" ]; do
      n=$((n+1))
      case "$l" in ''|'#'*|[[:space:]]'#'*) continue ;; esac
      # environment lines (NAME=value) have no schedule fields; job lines start with @ or a digit or '*'
      case "$l" in @*|[0-9*]*) : ;; *) continue ;; esac
      case "$l" in
        @*) usr=$(echo "$l" | bb awk '{print $2}'); cmd=$(echo "$l" | bb cut -d' ' -f3-) ;;
        *)  usr=$(echo "$l" | bb awk '{print $6}'); cmd=$(echo "$l" | bb awk '{for(i=7;i<=NF;i++) printf "%s ", $i}') ;;
      esac
      [ "$usr" = "root" ] && check_target "$cf" "$n" "$cmd"
    done < "$cf"
  done
  for rc in /var/spool/cron/crontabs/root /var/spool/cron/root; do
    [ -f "$rc" ] || continue
    n=0
    while IFS= read -r l || [ -n "$l" ]; do
      n=$((n+1))
      case "$l" in ''|'#'*) continue ;; esac
      case "$l" in @*) cmd=$(echo "$l" | bb cut -d' ' -f2-) ;; *) cmd=$(echo "$l" | bb awk '{for(i=6;i<=NF;i++) printf "%s ", $i}') ;; esac
      check_target "$rc" "$n" "$cmd"
    done < "$rc"
  done
} > "$S/cron_target_owners.txt" 2>&1
bb grep -q -E 'OWNER_NOT_ROOT|WRITABLE' "$S/cron_target_owners.txt" && \
  log "WARN root cron job runs a file not owned by root or writable by others -> 06_persistence/cron_target_owners.txt"
log "06 persistence ... done"

# ---------------------------------------------------------------- 07 files
F="$D/07_files"
RECENT_DIRS="/etc /usr /opt /srv /var/www /var/spool /var/tmp /tmp /dev/shm /root /home"
if have find; then
  # GNU find on the host (needed for -printf). Host tool: compare suspicious hits with bb stat.
  { printf 'ctime\tmtime\towner\tmode\tsize\tpath\n'
    find $RECENT_DIRS -xdev -ctime "-$DAYS" -printf '%C+\t%T+\t%u\t%m\t%s\t%p\n' 2>/dev/null | bb sort
  } > "$F/sys_recent_ctime_${DAYS}d.tsv"
  { printf 'path\tsize\towner\tmtime\tctime\tbirth\n'
    find /var/www /srv -xdev -type f 2>/dev/null | while read -r w; do
      stat -c '%n	%s	%U	%y	%z	%w' "$w" 2>/dev/null
    done
  } > "$F/webroot_stat.tsv"
  find / -xdev -type f -perm -4000 -printf '%C+\t%u\t%m\t%p\n' 2>/dev/null | bb sort > "$F/sys_suid_files.tsv"
fi
# temp locations: static listing and hashes of executables
for t in /tmp /var/tmp /dev/shm; do
  [ -d "$t" ] && bb ls -laR "$t" > "$F/bb_ls_$(echo "$t" | bb tr '/' '_').txt" 2>&1
done
bb find /tmp /var/tmp /dev/shm -type f -perm -u+x 2>/dev/null | while read -r x; do bb sha256sum "$x"; done > "$F/bb_tmp_executables.sha256"
log "07 files ......... done"

# ---------------------------------------------------------------- 08 logs
L="$D/08_logs"
if have tar; then
  if [ "$NO_JOURNAL" -eq 1 ]; then
    tar -C / -czSf "$L/varlog.tar.gz" --exclude=var/log/journal var/log 2>"$L/varlog_tar_errors.txt"
  else
    tar -C / -czSf "$L/varlog.tar.gz" var/log 2>"$L/varlog_tar_errors.txt"
  fi
else
  bb tar -C / -czf "$L/varlog.tar.gz" var/log 2>"$L/varlog_tar_errors.txt"
fi
for w in apache2 nginx httpd; do
  [ -d "/var/log/$w" ] && bb cp -a "/var/log/$w" "$L/$w"
done
sysrun 08_logs/sys_journal_${DAYS}d.txt journalctl --utc -o short-iso-precise --no-pager --since "-${DAYS}d"
sysrun 08_logs/sys_journal_boots.txt journalctl --list-boots --no-pager
log "08 logs .......... done"

# ---------------------------------------------------------------- 09 packages
if [ "$VERIFY_PKG" -eq 1 ]; then
  if have dpkg; then run 09_packages/sys_dpkg_verify.txt dpkg --verify
  elif have rpm; then run 09_packages/sys_rpm_Va.txt rpm -Va
  fi
  log "09 packages ...... done (remember: the local md5 database can be tampered with)"
else
  log "09 packages ...... skipped (use --verify-packages)"
fi
sysrun 09_packages/sys_dpkg_l.txt dpkg -l

# ---------------------------------------------------------------- manifest and archive
echo "finished_utc=$(utc)" >> "$D/00_collection_info.txt"
( cd "$D" && bb find . -type f ! -name MANIFEST.sha256 | bb sort | while read -r f; do bb sha256sum "$f"; done ) > "$D/MANIFEST.sha256"
( cd "$OUT" && bb tar -czf "$NAME.tar.gz" "$NAME" )
( cd "$OUT" && bb sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
log "archive $OUT/$NAME.tar.gz"
log "sha256 $(bb cut -d' ' -f1 "$OUT/$NAME.tar.gz.sha256")"
log "end $(utc)"
exit 0

#!/usr/bin/env bash
# BASE-02 : Linux for defenders
# Read-only sweep of common Linux persistence locations, for Debian/Ubuntu and RHEL-family hosts.
#
# Where : SRV-LNX01 (or any Linux host you are authorised to examine), as root.
# Usage : BASE-02-hunt-persistence.sh [--days 30] [--no-pkg] [--verify-packages] | tee /root/ir/SRV-LNX01-persistence.txt
#   --days N            files changed in the last N days are reported as RECENT (default 30)
#   --no-pkg            skip package-ownership checks (faster, but you lose the best signal)
#   --verify-packages   also run "dpkg --verify" or "rpm -Va" (slow; lists files that differ from the package)
#
# Output lines: [HIGH] / [MED] / [INFO] <area> : <detail>
#   HIGH  strong indicator, investigate now
#   MED   unusual, needs context (who, when, ticket)
#   INFO  inventory you should read once per host to know its baseline
#
# The script changes nothing. It does not follow symlinks out of the scanned directories.
# Everything it prints can include client data (user names, hosts, commands). Treat the output as evidence.
#
# ATT&CK v20.1 areas covered: T1543.002 systemd service, T1053.006 systemd timers, T1053.003 cron,
# T1053.002 at, T1098.004 SSH authorized keys, T1136.001 local account, T1548.003 sudo,
# T1546.004 shell configuration, T1574.006 ld.so.preload, T1037.004 rc scripts, T1546.017 udev rules,
# T1556.003 PAM, T1547.006 kernel modules, T1222.002 immutable files.
#
# Tested on Ubuntu 24.04 in Dec 2026 (without a running systemd, so the systemctl parts were not exercised there).

set -u
LC_ALL=C
export LC_ALL

DAYS=30
PKG=1
VERIFY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --days)            DAYS="${2:?}"; shift ;;
        --no-pkg)          PKG=0 ;;
        --verify-packages) VERIFY=1 ;;
        -h|--help)         sed -n '2,26p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 1 ;;
    esac
    shift
done
[ "$(id -u)" -eq 0 ] || echo "warning: not root, results will be incomplete" >&2

FAMILY=unknown
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *" debian "*|*" ubuntu "*) FAMILY=debian ;;
        *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*) FAMILY=rhel ;;
    esac
fi

out()  { printf '[%s] %s : %s\n' "$1" "$2" "$3"; }
hdr()  { printf '\n==== %s\n' "$1"; }
recent() { [ -n "$(find "$1" -maxdepth 0 -mtime "-$DAYS" 2>/dev/null)" ]; }
mtime() { stat -c '%y' "$1" 2>/dev/null | cut -d. -f1; }

pkg_owner() {    # prints the owning package and returns 0, or returns 1. Tries the /usr-merge alias as well.
    local f=$1 alt o=''
    [ "$PKG" -eq 1 ] || { printf 'skipped'; return 0; }
    case "$f" in /usr/*) alt="${f#/usr}" ;; *) alt="/usr$f" ;; esac
    if [ "$FAMILY" = debian ]; then
        o=$(dpkg-query -S "$f" 2>/dev/null | head -n1 | cut -d: -f1)
        [ -n "$o" ] || o=$(dpkg-query -S "$alt" 2>/dev/null | head -n1 | cut -d: -f1)
    elif [ "$FAMILY" = rhel ]; then
        o=$(rpm -qf "$f" 2>/dev/null | grep -v 'not owned' | head -n1)
    fi
    [ -n "$o" ] || return 1
    printf '%s' "$o"
}

# Strings that are rarely legitimate inside a persistence definition
SUSP='(/tmp/|/var/tmp/|/dev/shm/|(^|[[:space:]/;|&=])(curl|wget|nc|ncat|socat|chattr)[[:space:]]|base64|\|[[:space:]]*(ba)?sh|bash -i|/dev/tcp/|python[0-9.]* -c|perl -e|xmrig|stratum)'
# Hidden directories in an Exec line or a cron command (not used for shell init files: $HOME/.local is normal there)
HIDDEN='/\.[^/ %]+/'

check_text_file() {  # $1 area, $2 file: suspicious tokens and recent change
    local area=$1 f=$2 hit owner
    [ -f "$f" ] || return 0
    hit=$(grep -E -n -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -E "$SUSP" | head -n 3)
    if owner=$(pkg_owner "$f"); then
        # package file: a known-good version exists; content changes show up in --verify-packages
        [ -n "$hit" ] && out MED "$area" "$f (package $owner) contains: $(echo "$hit" | tr '\n' ' ' | cut -c1-160)"
        recent "$f" && out INFO "$area" "$f (package $owner) changed recently ($(mtime "$f"))"
    else
        [ -n "$hit" ] && out HIGH "$area" "$f suspicious content: $(echo "$hit" | tr '\n' ' ' | cut -c1-200)"
        recent "$f" && out MED "$area" "$f changed recently ($(mtime "$f"))"
    fi
    return 0
}

# ------------------------------------------------------------------
hdr "host"
out INFO host "$(hostname) family=$FAMILY ${PRETTY_NAME:-} kernel=$(uname -r) now=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# ------------------------------------------------------------------
hdr "systemd units (T1543.002, T1053.006)"
UNIT_DIRS="/etc/systemd/system /run/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system /etc/systemd/user /usr/lib/systemd/user"
[ -L /lib ] || UNIT_DIRS="$UNIT_DIRS /lib/systemd/system"
for h in /root $(awk -F: '$6 ~ /^\/home\// {print $6}' /etc/passwd); do
    [ -d "$h/.config/systemd/user" ] && UNIT_DIRS="$UNIT_DIRS $h/.config/systemd/user"
done
for d in $UNIT_DIRS; do
    [ -d "$d" ] || continue
    find "$d" -maxdepth 2 \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf' \) -type f 2>/dev/null |
    while read -r u; do
        owner=$(pkg_owner "$u") || owner=''
        execs=$(grep -E '^[[:space:]]*(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)=' "$u" 2>/dev/null | tr '\n' ' ' | cut -c1-220)
        if [ -z "$owner" ]; then
            # first ExecStart binary, without systemd prefixes such as - @ ! + :
            bin=$(grep -E -m1 '^[[:space:]]*ExecStart=' "$u" 2>/dev/null | sed -E 's/^[[:space:]]*ExecStart=[-@!+:]*//' | awk '{print $1}')
            if echo "$execs" | grep -Eq "$SUSP|$HIDDEN"; then
                out HIGH unit "$u (no package) $execs"
            elif [ -n "$bin" ] && [ -e "$bin" ] && [ "$PKG" -eq 1 ] && ! pkg_owner "$bin" >/dev/null; then
                out HIGH unit "$u (no package) runs $bin, which no package owns either (changed $(mtime "$bin"))"
            else
                out MED unit "$u (no package, changed $(mtime "$u")) $execs"
            fi
        else
            # package-owned unit: content changes are caught by --verify-packages; report recent changes
            recent "$u" && out INFO unit "$u (package $owner) changed recently ($(mtime "$u"))"
        fi
    done
done
# enablement symlinks that point to units no package owns
find /etc/systemd/system -path '*.wants/*' -type l 2>/dev/null | while read -r l; do
    t=$(readlink -f "$l")
    [ -e "$t" ] || { out MED unit-link "$l -> $t (target missing)"; continue; }
    pkg_owner "$t" >/dev/null || out MED unit-link "$l -> $t (target not owned by a package)"
done
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    out INFO timers "$(systemctl list-timers --all --no-pager --no-legend 2>/dev/null | awk '{print $(NF-1)}' | tr '\n' ' ')"
    systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' |
    while read -r s; do
        fp=$(systemctl show -p FragmentPath --value "$s" 2>/dev/null)
        [ -n "$fp" ] || continue
        pkg_owner "$fp" >/dev/null || out MED running-unit "$s is running from $fp (no package)"
    done
    if command -v systemd-delta >/dev/null 2>&1; then
        systemd-delta --no-pager --type=overridden,extended 2>/dev/null | grep -E '^\[(OVERRIDDEN|EXTENDED)\]' |
            while read -r line; do out INFO unit-override "$line"; done
    fi
else
    out INFO systemd "systemd not running here; skipped systemctl checks"
fi

# ------------------------------------------------------------------
hdr "cron and at (T1053.003, T1053.002)"
for f in /etc/crontab /etc/anacrontab; do check_text_file cron "$f"; done
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        [ -f "$f" ] || continue
        if ! pkg_owner "$f" >/dev/null; then
            out MED cron "$f not owned by a package (changed $(mtime "$f"))"
        fi
        check_text_file cron "$f"
    done
done
# user crontabs: Debian/Ubuntu /var/spool/cron/crontabs/<user>, RHEL /var/spool/cron/<user>
for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$f" ] || continue
    entries=$(grep -E -v '^[[:space:]]*(#|$)' "$f" 2>/dev/null | tr '\n' ';' | cut -c1-220)
    [ -n "$entries" ] || continue
    if echo "$entries" | grep -Eq "$SUSP|$HIDDEN"; then lvl=HIGH; else lvl=MED; fi
    out "$lvl" crontab "$f (user $(basename "$f"), changed $(mtime "$f")): $entries"
    # the program each entry runs: field 6 for "m h dom mon dow cmd", field 2 for "@reboot cmd"
    grep -E -v '^[[:space:]]*(#|$|[A-Za-z_]+=)' "$f" 2>/dev/null |
        awk '{ if ($1 ~ /^@/) print $2; else print $6 }' | sort -u | while read -r b; do
        case "$b" in /*) ;; *) continue ;; esac
        [ -e "$b" ] && [ "$PKG" -eq 1 ] && ! pkg_owner "$b" >/dev/null &&
            out HIGH crontab "$f runs $b, which no package owns (changed $(mtime "$b"))"
    done
done
for d in /var/spool/cron/atjobs /var/spool/at; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do [ -f "$f" ] && out MED at-job "$f (changed $(mtime "$f"))"; done
done

# ------------------------------------------------------------------
hdr "SSH (T1098.004)"
if command -v sshd >/dev/null 2>&1; then
    akf=$(sshd -T 2>/dev/null | awk '$1=="authorizedkeysfile"{ $1=""; print }')
    out INFO sshd "authorizedkeysfile:${akf:- (sshd -T failed)}"
    echo "$akf" | grep -Eq '^ *\.ssh/authorized_keys( \.ssh/authorized_keys2)? *$' ||
        out MED sshd "AuthorizedKeysFile is not the default; check where keys are really read from"
    sshd -T 2>/dev/null | awk '$1=="permitrootlogin" || $1=="passwordauthentication" || $1=="authorizedkeyscommand"{print}' |
        while read -r k v; do out INFO sshd "$k $v"; done
fi
awk -F: '($3==0 || $3>=1000) && $6!="" {print $1":"$6}' /etc/passwd | while IFS=: read -r u h; do
    for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
        [ -f "$f" ] || continue
        n=$(grep -E -c -v '^[[:space:]]*(#|$)' "$f" 2>/dev/null)
        lvl=INFO; recent "$f" && lvl=MED
        out "$lvl" authorized_keys "$f user=$u keys=$n changed=$(mtime "$f")"
        grep -E -v '^[[:space:]]*(#|$)' "$f" 2>/dev/null | while read -r line; do
            case "$line" in
                command=*|*',command='*|from=*|*environment=*) out MED authorized_keys "$f has options: $(echo "$line" | cut -c1-80)" ;;
            esac
            out INFO authorized_keys "$f key comment: $(echo "$line" | awk '{print $NF}')"
        done
    done
done

# ------------------------------------------------------------------
hdr "accounts and sudo (T1136.001, T1548.003)"
awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | while read -r u; do out HIGH account "UID 0 account besides root: $u"; done
awk -F: '$2=="" {print $1}' /etc/shadow 2>/dev/null | while read -r u; do out HIGH account "empty password hash: $u"; done
awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1" uid="$3" shell="$7}' /etc/passwd |
    while read -r l; do out INFO login-shell "$l"; done
today=$(( $(date +%s) / 86400 ))
awk -F: -v t="$today" -v d="$DAYS" '$2 ~ /^\$/ && $3 ~ /^[0-9]+$/ && t-$3 <= d {print $1" password changed "t-$3" days ago"}' /etc/shadow 2>/dev/null |
    while read -r l; do out MED account "$l"; done
for g in sudo wheel admin; do
    m=$(getent group "$g" | cut -d: -f4)
    [ -n "$m" ] && out INFO group "$g: $m"
done
for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    grep -E -v '^[[:space:]]*(#|$|Defaults)' "$f" 2>/dev/null | grep -E 'NOPASSWD|ALL' | while read -r l; do
        case "$l" in *NOPASSWD*) out MED sudoers "$f: $l" ;; *) out INFO sudoers "$f: $l" ;; esac
    done
    recent "$f" && out MED sudoers "$f changed recently ($(mtime "$f"))"
done

# ------------------------------------------------------------------
hdr "shell startup files (T1546.004)"
for f in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/profile.d/*; do check_text_file shell-init "$f"; done
awk -F: '($3==0 || $3>=1000) && $6!="" {print $6}' /etc/passwd | sort -u | while read -r h; do
    for f in .bashrc .profile .bash_profile .bash_login .bash_logout .zshrc; do check_text_file shell-init "$h/$f"; done
done

# ------------------------------------------------------------------
hdr "dynamic linker preload (T1574.006)"
if [ -s /etc/ld.so.preload ]; then
    out HIGH preload "/etc/ld.so.preload is not empty: $(tr '\n' ' ' < /etc/ld.so.preload)"
else
    out INFO preload "/etc/ld.so.preload absent or empty"
fi
grep -Hs 'LD_PRELOAD' /etc/environment /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc 2>/dev/null |
    while read -r l; do out HIGH preload "$l"; done

# ------------------------------------------------------------------
hdr "rc scripts, motd, udev (T1037.004, T1546.017)"
[ -f /etc/rc.local ] && { out MED rc.local "exists (changed $(mtime /etc/rc.local))"; check_text_file rc.local /etc/rc.local; }
for f in /etc/init.d/*; do
    [ -f "$f" ] || continue
    pkg_owner "$f" >/dev/null || out MED init.d "$f not owned by a package"
done
if [ -d /etc/update-motd.d ]; then   # Debian/Ubuntu: run as root by pam_motd at every interactive SSH login
    for f in /etc/update-motd.d/*; do
        [ -f "$f" ] || continue
        pkg_owner "$f" >/dev/null || out MED motd "$f not owned by a package (runs as root at each SSH login)"
        check_text_file motd "$f"
    done
fi
for f in /etc/udev/rules.d/*.rules; do
    [ -f "$f" ] || continue
    if grep -Eq 'RUN\+?=' "$f"; then
        pkg_owner "$f" >/dev/null || out MED udev "$f has RUN= and no package: $(grep -E -o 'RUN\+?="[^"]*"' "$f" | head -n2 | tr '\n' ' ')"
    fi
done

# ------------------------------------------------------------------
hdr "PAM (T1556.003)"
for d in /usr/lib/x86_64-linux-gnu/security /lib/x86_64-linux-gnu/security /usr/lib64/security /lib64/security; do
    [ -d "$d" ] || continue
    [ -L "$d" ] && continue
    for f in "$d"/*.so; do
        [ -f "$f" ] || continue
        pkg_owner "$f" >/dev/null || out HIGH pam "$f not owned by a package"
    done
done
for f in /etc/pam.d/*; do check_text_file pam "$f"; done
grep -Hn -E '^[^#]*pam_exec\.so' /etc/pam.d/* 2>/dev/null | while read -r l; do out MED pam "pam_exec in use: $l"; done

# ------------------------------------------------------------------
hdr "kernel modules (T1547.006)"
out INFO kernel "tainted=$(cat /proc/sys/kernel/tainted 2>/dev/null)"
grep -E '\((O|E|OE|P|PO|POE)\)' /proc/modules 2>/dev/null | awk '{print $1}' | while read -r m; do
    out MED module "out-of-tree or unsigned module loaded: $m"
done

# ------------------------------------------------------------------
hdr "immutable or append-only files (T1222.002)"
for d in /etc /usr/lib/systemd /usr/local /var/tmp /tmp /root/.ssh; do
    [ -d "$d" ] || continue
    # flag string looks like ----i---------e-------; lowercase i = immutable, a = append-only
    lsattr -R -a "$d" 2>/dev/null | awk 'NF==2 && $1 ~ /^[-a-zA-Z]+$/ && $1 ~ /[ia]/ && $2 !~ /\/\.\.?$/ {print $1" "$2}' | head -n 50 |
        while read -r a f; do out HIGH immutable "$f flags=$a"; done
done

# ------------------------------------------------------------------
hdr "binaries outside packages in system paths"
for d in /usr/local/bin /usr/local/sbin /usr/lib/systemd /usr/bin /usr/sbin; do
    [ -d "$d" ] || continue
    find "$d" -maxdepth 1 -type f -mtime "-$DAYS" 2>/dev/null | while read -r f; do
        pkg_owner "$f" >/dev/null || out HIGH binary "$f recently changed and not owned by a package ($(mtime "$f"))"
    done
done

# ------------------------------------------------------------------
if [ "$VERIFY" -eq 1 ]; then
    hdr "package verification"
    if [ "$FAMILY" = debian ]; then
        # " c " marks a configuration file: admins edit those, so they are MED; any other changed file is HIGH
        # "missing" files under doc/man/locale are normal on minimized images (dpkg path-exclude)
        dpkg --verify 2>/dev/null | grep -E -v '^missing +/usr/share/(doc|man|locale|info|lintian)/' | while read -r l; do
            case "$l" in *' c /'*) out MED dpkg-verify "$l" ;; *) out HIGH dpkg-verify "$l" ;; esac
        done
    elif [ "$FAMILY" = rhel ]; then
        rpm -Va 2>/dev/null | while read -r l; do
            case "$l" in *' c /'*) out MED rpm-verify "$l" ;; *) out HIGH rpm-verify "$l" ;; esac
        done
    fi
fi

printf '\nDone. HIGH lines first: grep "^\\[HIGH\\]" on this output.\n'

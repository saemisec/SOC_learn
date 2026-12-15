#!/usr/bin/env python3
"""
L2-04 : Linux forensics and incident response
Build ONE mini-timeline CSV for a Linux host from a read-only mounted image (or an extracted live response
archive), limited to a time window. Same idea and column style as L2-02-merge-timeline.py (Windows).

Sources (each optional; the script reports what it found and how many rows each gave):
  body     Sleuth Kit body file from "fls -r -m / <device>"  (MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime)
           One row per distinct timestamp per file, with MACB letters like mactime.
  apache   <root>/var/log/apache2/access.log*  (combined format, .gz supported)
  nginx    <root>/var/log/nginx/access.log*    (combined format)
  auth     <root>/var/log/auth.log* and <root>/var/log/secure*   (RFC 3339 or classic syslog time)
  cron     <root>/var/log/syslog* and <root>/var/log/cron*       (only CRON, crontab and systemd start/stop lines)
  audit    <root>/var/log/audit/audit.log*  grouped by event serial; EXECVE events and keyed events
  wtmp     <root>/var/log/wtmp via "utmpdump" if installed (login, logout, boot)
  history  shell histories that contain "#<epoch>" lines (HISTTIMEFORMAT was set); untimed histories are listed
           in the run summary only, because a line without a time cannot be placed on a timeline

Where : the analysis station (chapter L2-04 section 4.3), Python 3.8+, standard library only.
Usage :
  python3 L2-04-build-timeline.py --root /mnt/l204/root --body fs-body.txt \
      --start 2027-02-01T03:00:00Z --end 2027-02-01T04:10:00Z --host SRV-LNX01 --out timeline.csv \
      [--no-atime] [--keyword thumb_2041 --keyword 10.10.99.5] [--year 2027]

Columns:
  TimeUtc      ISO 8601 UTC with microseconds when the source has them
  Source       body | apache | nginx | auth | cron | audit | wtmp | history
  Type         MACB letters for body rows; record type or program for the others
  TimeMeaning  what this timestamp means. READ IT before concluding anything. A birth time is "inode created
               on this file system", not "attacker created the content"; an access-log time is "request received".
  Host, User, Event, Detail, SourceFile

Keyword filter: a row is kept if any column contains any keyword (case-insensitive). Without keywords every row
in the window is kept. Audit EXECVE rows and auth rows are always kept inside the window, because "who did what"
is half of the question.

The output is CONFIDENTIAL: it holds user names, IPs, commands and paths. Store it with the case.
NOT executed in the writing environment. Read it before the first run. Exit code 0 on success, 2 on bad arguments.
"""
import argparse
import csv
import glob
import gzip
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

AUDIT_KEEP_KEYS = None   # None = keep every keyed event; set by --audit-keys


def parse_iso(value):
    value = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not ISO 8601: {value}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def open_any(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def files(root, pattern):
    return sorted(p for p in glob.glob(os.path.join(root, pattern)) if os.path.isfile(p))


class Collector:
    def __init__(self, start, end, host, keywords, root):
        self.start, self.end, self.host = start, end, host
        self.keywords = [k.lower() for k in keywords]
        self.root = root
        self.rows = []
        self.counts = {}

    def rel(self, path):
        try:
            return os.path.relpath(path, self.root)
        except ValueError:
            return path

    def add(self, dt, source, typ, meaning, user, event, detail, srcfile, force=False):
        if dt is None or dt < self.start or dt > self.end:
            return
        row = [iso(dt), source, typ, meaning, self.host, user or "-", event, detail or "-", srcfile]
        if self.keywords and not force:
            text = " ".join(row).lower()
            if not any(k in text for k in self.keywords):
                return
        self.rows.append(row)
        self.counts[source] = self.counts.get(source, 0) + 1


# ------------------------------------------------------------------ body file (Sleuth Kit 3.x format)
def read_body(c, body, no_atime):
    meaning = {"m": "content modified (mtime)", "a": "accessed (atime; relatime: weak)",
               "c": "inode changed (ctime)", "b": "inode born on this file system (crtime)"}
    with open(body, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("|")
            if len(parts) < 11:
                continue
            name, inode, mode, uid, size = parts[1], parts[2], parts[3], parts[4], parts[6]
            times = {}
            # body 3.x field order: atime=7, mtime=8, ctime=9, crtime=10
            stamp = {"a": parts[7], "m": parts[8], "c": parts[9], "b": parts[10]}
            for letter, raw in stamp.items():
                if letter == "a" and no_atime:
                    continue
                try:
                    sec = float(raw)
                except ValueError:
                    continue
                if sec <= 0:
                    continue
                times.setdefault(sec, []).append(letter)
            for sec, letters in times.items():
                dt = datetime.fromtimestamp(sec, tz=timezone.utc)
                macb = "".join(l if l in letters else "." for l in "macb")
                mean = "; ".join(meaning[l] for l in "macb" if l in letters)
                c.add(dt, "body", macb, mean, f"uid {uid}", name,
                      f"inode {inode} mode {mode} size {size}", c.rel(body))


# ------------------------------------------------------------------ web access logs (combined)
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def read_access(c, pattern, label):
    for path in files(c.root, pattern):
        with open_any(path) as fh:
            for line in fh:
                m = ACCESS_RE.match(line)
                if not m:
                    continue
                try:
                    dt = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
                except ValueError:
                    continue
                c.add(dt, label, "request", "request received by the web server (start of request)",
                      m.group("user"), f'{m.group("ip")} {m.group("req")}',
                      f'status {m.group("status")} bytes {m.group("size")} ua "{(m.group("ua") or "-")[:80]}"',
                      c.rel(path))


# ------------------------------------------------------------------ syslog-style files
RFC3339_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z))\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s?(.*)$")
CLASSIC_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s?(.*)$")


def parse_syslog_line(line, year):
    m = RFC3339_RE.match(line)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1).replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            return None
        return dt, m.group(3).strip(), m.group(4) or "-", m.group(5), "host clock, RFC 3339 with offset"
    m = CLASSIC_RE.match(line)
    if m and m.group(1) in MONTHS:
        dt = datetime(year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                      int(m.group(5)), tzinfo=timezone.utc)
        return dt, m.group(7).strip(), m.group(8) or "-", m.group(9), "host clock, NO year/zone in source (assumed UTC, year given)"
    return None


USER_RE = re.compile(r"(?:for (?:invalid user )?|user[= ])(\S+?)(?:\(|\s|$)")


def read_auth(c, year):
    for pattern in ("var/log/auth.log*", "var/log/secure*"):
        for path in files(c.root, pattern):
            with open_any(path) as fh:
                for line in fh:
                    p = parse_syslog_line(line.rstrip("\n"), year)
                    if not p:
                        continue
                    dt, prog, pid, msg, mean = p
                    um = USER_RE.search(msg)
                    c.add(dt, "auth", prog, "log line written (" + mean + ")", um.group(1) if um else "-",
                          f"{prog}[{pid}]: {msg[:200]}", "-", c.rel(path), force=True)


def read_cron(c, year):
    for pattern in ("var/log/syslog*", "var/log/cron*", "var/log/messages*"):
        for path in files(c.root, pattern):
            with open_any(path) as fh:
                for line in fh:
                    p = parse_syslog_line(line.rstrip("\n"), year)
                    if not p:
                        continue
                    dt, prog, pid, msg, mean = p
                    keep = prog in ("CRON", "crond", "crontab", "anacron") or (
                        prog == "systemd" and re.search(r"\b(Started|Stopped|Reloading|Reloaded|Created slice)\b", msg))
                    if not keep:
                        continue
                    meaning = "cron job started" if prog in ("CRON", "crond") and "CMD" in msg else "log line written (" + mean + ")"
                    um = re.match(r"\((\S+)\)", msg)
                    c.add(dt, "cron", prog, meaning, um.group(1) if um else "-",
                          f"{prog}[{pid}]: {msg[:200]}", "-", c.rel(path))


# ------------------------------------------------------------------ auditd
AUDIT_HDR_RE = re.compile(r"^type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s?(.*)$")
KV_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def decode_arg(raw, quoted):
    if quoted is not None:
        return quoted
    if re.fullmatch(r"[0-9A-Fa-f]+", raw) and len(raw) % 2 == 0 and raw not in ("0",):
        try:
            return bytes.fromhex(raw).decode("utf-8", errors="replace").replace("\x00", " ")
        except ValueError:
            return raw
    return raw


def read_audit(c):
    events = {}
    for path in files(c.root, "var/log/audit/audit.log*"):
        with open_any(path) as fh:
            for line in fh:
                m = AUDIT_HDR_RE.match(line.strip())
                if not m:
                    continue
                typ, sec, ms, serial, rest = m.groups()
                key = (sec, serial)
                ev = events.setdefault(key, {"sec": int(sec), "ms": int(ms), "types": [], "f": {}, "args": {},
                                             "paths": [], "file": c.rel(path)})
                ev["types"].append(typ)
                for k, full, quoted in KV_RE.findall(rest):
                    if typ == "EXECVE" and re.fullmatch(r"a\d+", k):
                        ev["args"][int(k[1:])] = decode_arg(full, quoted if full.startswith('"') else None)
                    elif typ == "PATH" and k == "name":
                        ev["paths"].append(quoted if full.startswith('"') else decode_arg(full, None))
                    elif typ in ("SYSCALL", "CWD", "USER_LOGIN", "USER_START", "USER_END", "USER_AUTH",
                                 "CRED_ACQ", "SERVICE_START", "SERVICE_STOP"):
                        ev["f"].setdefault(k, quoted if full.startswith('"') else full)
    for ev in events.values():
        f = ev["f"]
        key = f.get("key", "(none)")
        dt = datetime.fromtimestamp(ev["sec"] + ev["ms"] / 1000.0, tz=timezone.utc)
        has_exec = "EXECVE" in ev["types"]
        if not has_exec and key in ("(null)", "(none)") and not any(
                t.startswith("USER_") or t.startswith("SERVICE_") for t in ev["types"]):
            continue
        if AUDIT_KEEP_KEYS is not None and key not in AUDIT_KEEP_KEYS and not has_exec:
            continue
        user = f"uid {f.get('uid', '-')} auid {f.get('auid', '-')} ses {f.get('ses', '-')}"
        if has_exec:
            argv = " ".join(ev["args"][i] for i in sorted(ev["args"]))
            event = f"execve {argv[:240]}"
            meaning = "process executed (execve returned)"
        else:
            event = f"{'/'.join(sorted(set(ev['types'])))} {' '.join(ev['paths'])[:200]}"
            meaning = "audited syscall or user event"
        detail = (f"key {key} exe {f.get('exe', '-')} pid {f.get('pid', '-')} ppid {f.get('ppid', '-')} "
                  f"tty {f.get('tty', '-')} cwd {f.get('cwd', '-')}")
        c.add(dt, "audit", ",".join(sorted(set(ev["types"])))[:40], meaning, user, event, detail, ev["file"],
              force=has_exec)


# ------------------------------------------------------------------ wtmp via utmpdump
UTMPDUMP_RE = re.compile(r"^\[(\d+)\]\s+\[(\d+)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+\[([^\]]*)\]")
UTMP_TYPES = {"1": "RUN_LVL", "2": "BOOT_TIME", "5": "INIT_PROCESS", "6": "LOGIN_PROCESS",
              "7": "USER_PROCESS (login)", "8": "DEAD_PROCESS (logout)"}


def read_wtmp(c):
    path = os.path.join(c.root, "var/log/wtmp")
    if not os.path.isfile(path):
        return
    tool = shutil.which("utmpdump")
    if not tool:
        print("[timeline] wtmp      utmpdump not installed: skipped", file=sys.stderr)
        return
    out = subprocess.run([tool, path], capture_output=True, text=True, errors="replace").stdout
    for line in out.splitlines():
        m = UTMPDUMP_RE.match(line)
        if not m:
            continue
        typ, pid, _id, user, tty, host, addr, ts = (g.strip() for g in m.groups())
        ts = ts.replace(",", ".")
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            continue
        c.add(dt, "wtmp", UTMP_TYPES.get(typ, typ), "session record written (pty sessions only)",
              user or "-", f"{UTMP_TYPES.get(typ, typ)} {tty} from {host or addr or '-'}", f"pid {pid}",
              c.rel(path), force=True)


# ------------------------------------------------------------------ timed shell history
def read_history(c, summary):
    homes = set()
    passwd = os.path.join(c.root, "etc/passwd")
    if os.path.isfile(passwd):
        with open(passwd, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split(":")
                if len(parts) >= 6 and parts[5].startswith("/"):
                    homes.add((parts[0], parts[5]))
    for user, home in sorted(homes):
        for name in (".bash_history", ".zsh_history"):
            path = os.path.join(c.root, home.lstrip("/"), name)
            if not os.path.isfile(path):
                continue
            timed, current = 0, None
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    mt = re.fullmatch(r"#(\d{9,11})", line) or re.match(r"^: (\d{9,11}):\d+;(.*)$", line)
                    if mt and line.startswith("#"):
                        current = datetime.fromtimestamp(int(mt.group(1)), tz=timezone.utc)
                        continue
                    if mt and line.startswith(": "):
                        c.add(datetime.fromtimestamp(int(mt.group(1)), tz=timezone.utc), "history", name,
                              "command start time recorded by zsh", user, mt.group(2)[:240], "-", c.rel(path))
                        timed += 1
                        continue
                    if current is not None:
                        c.add(current, "history", name, "time recorded by bash HISTTIMEFORMAT (command entered)",
                              user, line[:240], "-", c.rel(path))
                        timed += 1
                        current = None
            st = os.stat(path)
            summary.append(f"{c.rel(path)}: {timed} timed lines; file mtime "
                           f"{iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))} (= last shell exit that wrote it)")


def main():
    global AUDIT_KEEP_KEYS
    ap = argparse.ArgumentParser(description="Linux mini-timeline from a mounted image")
    ap.add_argument("--root", required=True, help="root of the mounted image or extracted collection")
    ap.add_argument("--body", help="Sleuth Kit body file (fls -r -m /)")
    ap.add_argument("--start", required=True, type=parse_iso)
    ap.add_argument("--end", required=True, type=parse_iso)
    ap.add_argument("--host", default="-")
    ap.add_argument("--out", required=True)
    ap.add_argument("--keyword", action="append", default=[])
    ap.add_argument("--no-atime", action="store_true", help="drop atime from body rows (relatime makes it noisy)")
    ap.add_argument("--year", type=int, help="year for syslog lines without a year (default: year of --start)")
    ap.add_argument("--audit-keys", help="comma list of audit keys to keep (EXECVE always kept)")
    a = ap.parse_args()
    if a.end <= a.start:
        print("ERROR: --end must be after --start", file=sys.stderr)
        return 2
    if not os.path.isdir(a.root):
        print(f"ERROR: not a directory: {a.root}", file=sys.stderr)
        return 2
    if a.audit_keys:
        AUDIT_KEEP_KEYS = set(k.strip() for k in a.audit_keys.split(",") if k.strip())
    year = a.year or a.start.year

    c = Collector(a.start, a.end, a.host, a.keyword, a.root)
    summary = []
    if a.body:
        read_body(c, a.body, a.no_atime)
    read_access(c, "var/log/apache2/access.log*", "apache")
    read_access(c, "var/log/nginx/access.log*", "nginx")
    read_auth(c, year)
    read_cron(c, year)
    read_audit(c)
    read_wtmp(c)
    read_history(c, summary)

    c.rows.sort(key=lambda r: (r[0], r[1]))
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeUtc", "Source", "Type", "TimeMeaning", "Host", "User", "Event", "Detail", "SourceFile"])
        w.writerows(c.rows)

    for src in ("body", "apache", "nginx", "auth", "cron", "audit", "wtmp", "history"):
        print(f"[timeline] {src:<9} {c.counts.get(src, 0):>6} rows in window")
    for s in summary:
        print(f"[timeline] history   {s}")
    print(f"[timeline] wrote {len(c.rows)} rows -> {a.out}")
    print("[timeline] a source with 0 rows is a question (not collected? rotated? wiped?), not a proof of absence")
    return 0


if __name__ == "__main__":
    sys.exit(main())

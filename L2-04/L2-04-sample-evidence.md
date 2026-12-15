# L2-04 : Sample evidence for INC-2027-004 (constructed)

> Everything in this file is CONSTRUCTED for training. Nothing was captured from a live lab or a real incident.
> It is the single source of truth for the case used in chapter L2-04. Later chapters (L2-10, L2-11) that refer to
> INC-2027-004 reuse these values exactly. If one must change, change it here and in the chapter at the same time.
> Times are UTC. Tehran is UTC+03:30, no DST. Incident day: Monday 2027-02-01. Epoch 2027-02-01T00:00:00Z = 1801440000.
> Classification if this were client data: CONFIDENTIAL, TLP:AMBER+STRICT. Several items hold personal data.
> No attacker tooling is included. Lines show what defenders see, not how to reproduce the attack.

## 1. Identifiers

| Item | Value |
|---|---|
| Incident | INC-2027-004 (lab numbering; unrelated to the fictional company case INC-2027-004 in L2-01 section 4) |
| Ticket | T-2040 |
| Severity | P2 declared 03:46:00, raised to P1 03:49:30 |
| Tier 1 | s.karimi |
| Tier 2 / incident lead | b.tehrani |
| IT operations | t0.admin |
| Victim | SRV-LNX01, 10.10.10.30, VM 130, Wazuh agent 003, Ubuntu 24.04, hostname srv-lnx01 |
| Source | 10.10.99.5 (lab attacker segment), MAC bc:24:11:63:99:05 |
| Vulnerable application | /var/www/html/portal/ (upload form /portal/upload.php, no file-type check, uploads stored in /var/www/html/portal/uploads/ with PHP enabled) |
| Pre-existing misconfiguration | /etc/cron.d/portal-backup runs /opt/portal/backup.sh every 5 minutes as root; backup.sh owner www-data, mode 0775 |
| Snapshots | pre_L204_20270201 (VM 130, before the exercise), post_L204_20270201 (VM 130 with RAM, 03:52:30) |
| ATT&CK | v20.1 |

## 2. Attacker lane

| # | Time | Event | Source |
|---|---|---|---|
| A1 | 03:11:02 | first request GET / from 10.10.99.5 | access.log, MikroTik ATK-SEG |
| A2 | 03:16:47 | GET /portal/upload.php | access.log |
| A3 | 03:17:58 | POST /portal/upload.php; /var/www/html/portal/uploads/thumb_2041.php born (owner www-data, 1187 bytes, inode 1311740) | access.log, inode times |
| A4 | 03:18:40 | sh (pid 4472, ppid 4471 apache2 worker) then id (pid 4473), uid 33 | audit, alert 102400 |
| A5 | 03:18:52 | uname -a (pid 4476) | audit |
| A6 | 03:19:31 | cat /etc/cron.d/portal-backup (pid 4480) | audit |
| A7 | 03:24:05 | curl from http://10.10.99.5:8000/u (pid 4519); /var/tmp/.X11-cache/u born, owner www-data, 18432 bytes | audit, inode times, Zeek http.log |
| A8 | 03:26:12 | /opt/portal/backup.sh appended by uid 33 (mtime and ctime 03:26:12; birth 2026-11-03 09:41:05) | audit key l204_opt, alert 102420 |
| A9 | 03:30:01 | CRON[5287] runs /opt/portal/backup.sh as root; /bin/sh -c pid 5288 | syslog, audit |
| A10 | 03:31:01 | line 2 appended to /root/.ssh/authorized_keys by bash pid 5291 (ppid 5288) | audit key base02_ssh, alerts 100209, 100240 |
| A11 | 03:32:11 | /usr/local/sbin/systemd-journal-sync born; touch -r /usr/sbin/sshd sets mtime 2026-11-14 07:12:40 | inode times, audit, alert 102430 |
| A12 | 03:32:40 | /etc/systemd/system/systemd-journal-sync.service; symlink in multi-user.target.wants at 03:32:41 | alert 100206, inode times |
| A13 | 03:32:42 | systemd: Started systemd-journal-sync.service; main PID 5302 | journal |
| A14 | 03:32:42 | PID 5302 first connection to 10.10.99.5:8000, then every 300 s | Zeek conn.log |
| A15 | 03:33:03 | /usr/lib/x86_64-linux-gnu/libsysd.so.1 (16384 bytes) and /etc/ld.so.preload born | alert 100213, inode times |
| A16 | 03:41:07 | Accepted publickey for root from 10.10.99.5 port 51544, key line 2, session 41 | auth.log, alert 100222, wtmp |
| A17 | 03:41:15 | w | audit ses=41 |
| A18 | 03:42:02 | cat /etc/shadow | audit ses=41, alert 102432 |
| A19 | 03:44:30 | tar czf /tmp/.p.tgz /var/www/html/portal/data (about 40 MB on disk) | audit ses=41 |
| A20 | 03:46:51-03:49:05 | /usr/lib/openssh/sftp-server; about 41 MB from server to client | audit, alert 102431, Zeek conn.log |
| A21 | 03:49:12 | rm -f /tmp/.p.tgz | audit ses=41 |
| A22 | 03:54:48 | kill -9 of the session's own bash; session closed; no history written | audit, auth.log, wtmp |
| A23 | 03:57:42 | beacon from PID 5302 to 10.10.99.5:8000 dropped, prefix INC-2027-004 | MikroTik |

## 3. Response lane

| Time | Action | Who |
|---|---|---|
| 03:18:40 | alert 102400, ticket T-2040 | Wazuh |
| 03:22:10 | ack | s.karimi |
| 03:31:00 | verdict true positive, escalation | s.karimi |
| 03:46:00 | INC-2027-004 declared, P2 | b.tehrani |
| 03:49:30 | P1 | b.tehrani |
| 03:52:30 | snapshot post_L204_20270201 with RAM | b.tehrani |
| 03:53:16 | memory dump SRV-LNX01-mem-20270201T035316Z.elf | b.tehrani |
| 03:55:30 | MikroTik drop rules for 10.10.99.5, both directions, prefix INC-2027-004 | b.tehrani |
| 03:58:10 | console login (Proxmox noVNC) as analyst; password treated as burned | b.tehrani |
| 04:00:02-04:06:41 | live response, archive INC-2027-004_srv-lnx01_20270201T040002Z.tar.gz (sha256 b81e40c7d2a93f56...) | b.tehrani |
| 04:22:10 | disk image SRV-LNX01-scsi0-post_L204_20270201-20270201T042210Z.raw | b.tehrani |
| 04:40-04:52 | Wazuh, Zeek, MikroTik exports | b.tehrani |
| 05:10 | rollback VM 130 to pre_L204_20270201 (becomes the analysis station) | t0.admin |

## 4. Log lines

### 4.1 Apache access log (combined), /var/log/apache2/access.log

```text
10.10.99.5 - - [01/Feb/2027:03:11:02 +0000] "GET / HTTP/1.1" 200 3138 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:11:09 +0000] "GET /portal/ HTTP/1.1" 200 1822 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:16:47 +0000] "GET /portal/upload.php HTTP/1.1" 200 1034 "http://10.10.10.30/portal/" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:17:58 +0000] "POST /portal/upload.php HTTP/1.1" 200 412 "http://10.10.10.30/portal/upload.php" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:18:40 +0000] "GET /portal/uploads/thumb_2041.php?a=1 HTTP/1.1" 200 54 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:18:52 +0000] "GET /portal/uploads/thumb_2041.php?a=2 HTTP/1.1" 200 131 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:19:31 +0000] "GET /portal/uploads/thumb_2041.php?a=5 HTTP/1.1" 200 88 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:24:05 +0000] "GET /portal/uploads/thumb_2041.php?a=6 HTTP/1.1" 200 0 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:26:12 +0000] "GET /portal/uploads/thumb_2041.php?a=7 HTTP/1.1" 200 0 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
```

Five requests to thumb_2041.php in total (A4 to A8). Legitimate traffic from 10.10.10.21 and 10.10.10.22 in the same hour is omitted here.

### 4.2 auth.log, /var/log/auth.log (rsyslog, RFC 3339)

```text
2027-02-01T03:41:07.552190+00:00 srv-lnx01 sshd[5120]: Accepted publickey for root from 10.10.99.5 port 51544 ssh2: ED25519 SHA256:pQ7v0dK3mN2xR8sT1uW4yZ6aB9cE5fG2hJ8kL3nM0oP
2027-02-01T03:41:07.561004+00:00 srv-lnx01 sshd[5120]: pam_unix(sshd:session): session opened for user root(uid=0) by root(uid=0)
2027-02-01T03:41:07.598433+00:00 srv-lnx01 systemd-logind[701]: New session 41 of user root.
2027-02-01T03:54:48.117402+00:00 srv-lnx01 sshd[5120]: pam_unix(sshd:session): session closed for user root
2027-02-01T03:54:48.130215+00:00 srv-lnx01 systemd-logind[701]: Session 41 logged out. Waiting for processes to exit.
2027-02-01T03:58:10.402771+00:00 srv-lnx01 login[5611]: pam_unix(login:session): session opened for user analyst(uid=1001) by LOGIN(uid=0)
```

The last line is the responder (console, tty1). It must not be confused with the attacker.

### 4.3 syslog, cron and systemd

```text
2027-02-01T03:25:01.209118+00:00 srv-lnx01 CRON[4533]: (root) CMD (/opt/portal/backup.sh >/dev/null 2>&1)
2027-02-01T03:30:01.311842+00:00 srv-lnx01 CRON[5287]: (root) CMD (/opt/portal/backup.sh >/dev/null 2>&1)
2027-02-01T03:32:42.004519+00:00 srv-lnx01 systemd[1]: Started systemd-journal-sync.service - Journal Sync Helper.
2027-02-01T03:35:01.198330+00:00 srv-lnx01 CRON[5340]: (root) CMD (/opt/portal/backup.sh >/dev/null 2>&1)
```

/etc/cron.d/portal-backup (unchanged since 2026-11-03):

```text
*/5 * * * * root /opt/portal/backup.sh >/dev/null 2>&1
```

### 4.4 audit.log (selected records, raw)

```text
type=SYSCALL msg=audit(1801451920.418:91233): arch=c000003e syscall=59 success=yes exit=0 a0=55e1c2b0a4d0 a1=55e1c2b0a510 a2=55e1c2b0a528 a3=0 items=2 ppid=4471 pid=4472 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm="sh" exe="/usr/bin/dash" subj=unconfined key="base02_exec"
type=EXECVE msg=audit(1801451920.418:91233): argc=3 a0="sh" a1="-c" a2="id"
type=SYSCALL msg=audit(1801451920.421:91234): arch=c000003e syscall=59 success=yes exit=0 a0=5612a8c3e0f8 a1=5612a8c3e0b0 a2=5612a8c3e0c0 a3=0 items=2 ppid=4472 pid=4473 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm="id" exe="/usr/bin/id" subj=unconfined key="base02_exec"
type=EXECVE msg=audit(1801451920.421:91234): argc=1 a0="id"
type=CWD msg=audit(1801451920.421:91234): cwd="/var/www/html/portal/uploads"
type=SYSCALL msg=audit(1801452372.007:91502): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=5598d1e04a30 a2=441 a3=1b6 items=2 ppid=4561 pid=4562 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm="sh" exe="/usr/bin/dash" subj=unconfined key="l204_opt"
type=PATH msg=audit(1801452372.007:91502): item=1 name="/opt/portal/backup.sh" inode=1182041 dev=fd:00 mode=0100775 ouid=33 ogid=33 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=SYSCALL msg=audit(1801452661.402:91877): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d0c3a1f2b0 a2=441 a3=1b6 items=2 ppid=5288 pid=5291 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="bash" exe="/usr/bin/bash" subj=unconfined key="base02_ssh"
type=PATH msg=audit(1801452661.402:91877): item=1 name="/root/.ssh/authorized_keys" inode=393302 dev=fd:00 mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=EXECVE msg=audit(1801452731.884:91950): argc=4 a0="touch" a1="-r" a2="/usr/sbin/sshd" a3="/usr/local/sbin/systemd-journal-sync"
type=EXECVE msg=audit(1801453322.731:92355): argc=2 a0="cat" a1="/etc/shadow"
type=SYSCALL msg=audit(1801453322.731:92355): arch=c000003e syscall=59 success=yes exit=0 a0=55c7a0e1b2c0 a1=55c7a0e1b300 a2=55c7a0e1d870 a3=0 items=2 ppid=5131 pid=5196 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=41 comm="cat" exe="/usr/bin/cat" subj=unconfined key="base02_exec"
```

Notes:
- syscall=59 is execve on x86_64; 257 is openat. ausearch -i shows the names.
- a2=441 on openat: O_WRONLY|O_CREAT|O_APPEND.
- Session 41 records: auid=0, ses=41, tty=pts0. Records before 03:41 from the web shell and cron: auid unset, ses unset, tty (none).
- pid 5131 is the bash of session 41 (killed with signal 9 at 03:54:48).

### 4.5 wtmp (last -F -w -x -f, excerpt)

```text
analyst  tty1                          Mon Feb  1 03:58:10 2027   still logged in
root     pts/0        10.10.99.5       Mon Feb  1 03:41:07 2027 - Mon Feb  1 03:54:48 2027  (00:13)
t0.admin pts/0        10.10.10.21      Thu Jan 28 15:51:20 2027 - Thu Jan 28 16:04:55 2027  (00:13)
```

The web shell, curl and cron activity create no wtmp records (no pty, no login).

### 4.6 Zeek on so01 (tab-separated, columns shortened)

```text
#conn.log  ts                 uid                 id.orig_h    id.orig_p id.resp_h   id.resp_p proto service duration orig_bytes resp_bytes conn_state
1801451462.104318  CaL0p2sV7rQ8wB3mN1  10.10.99.5   50322  10.10.10.30  80  tcp  http  4.211      612     3388      SF
1801452245.021177  Cx7kQ2mN9pL4tR8sB2  10.10.10.30  44108  10.10.99.5   8000 tcp  http  0.083      151     18620     SF
1801452762.311904  CpB3nQ8vT1mK6rX2wZ  10.10.10.30  44310  10.10.99.5   8000 tcp  http  0.041      163     214       SF
1801453267.402155  Cs9mR4tN2wQ7pL1xV5  10.10.99.5   51544  10.10.10.30  22  tcp  ssh   820.715    48211   43091377  SF

#http.log  ts                 uid                 id.orig_h    id.resp_h   id.resp_p method host              uri  status_code resp_body_len
1801452245.021177  Cx7kQ2mN9pL4tR8sB2  10.10.10.30  10.10.99.5  8000 GET    10.10.99.5:8000   /u   200  18432
```

- The SSH connection (A16 to A22): 820.7 s from 03:41:07 to 03:54:48; resp_bytes 43,091,377 (about 41 MB) from server to client, most of it between 03:46:51 and 03:49:05.
- Beacon connections from 10.10.10.30 to 10.10.99.5:8000: 03:32:42, 03:37:42, 03:42:42, 03:47:42, 03:52:42 (allowed), 03:57:42 (dropped at MikroTik, no Zeek SF record; only S0).

### 4.7 MikroTik

```text
Feb  1 03:11:02 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto TCP (SYN), 10.10.99.5:50322->10.10.10.30:80, len 60
Feb  1 03:41:07 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto TCP (SYN), 10.10.99.5:51544->10.10.10.30:22, len 60
Feb  1 03:57:42 MikroTik firewall,info INC-2027-004 forward: in:ether2 out:ether3, connection-state:new src-mac bc:24:11:0a:01:30, proto TCP (SYN), 10.10.10.30:44702->10.10.99.5:8000, len 60
```

Containment rules (03:55:30):

```text
/ip firewall filter add chain=forward src-address=10.10.99.5 action=drop log=yes log-prefix="INC-2027-004" place-before=0 comment="INC-2027-004 ingress"
/ip firewall filter add chain=forward dst-address=10.10.99.5 action=drop log=yes log-prefix="INC-2027-004" place-before=0 comment="INC-2027-004 egress"
```

The MAC bc:24:11:0a:01:30 for SRV-LNX01 is a constructed example.

## 5. Wazuh alerts (agent 003 SRV-LNX01)

| Time | Rule | Level | Summary |
|---|---|---|---|
| 03:18:40 | 102400 | 12 | web server user (uid 33) executed /usr/bin/id (ppid 4472) |
| 03:18:52 | 102400 | 12 | /usr/bin/uname |
| 03:19:31 | 102400 | 12 | /usr/bin/cat |
| 03:24:05 | 102401 | 13 | transfer tool /usr/bin/curl |
| 03:26:12 | 102420 | 12 | web server user modified /opt/portal/backup.sh |
| 03:31:01 | 100209 | 12 | root authorized_keys modified by /usr/bin/bash (auid 4294967295) |
| 03:31:01 | 100240 | 10 | authorized_keys added or modified (FIM) |
| 03:32:11 | 102425 | 10 | file written in /usr/local/sbin |
| 03:32:11 | 102430 | 10 | touch with reference argument |
| 03:32:40 | 100206 | 10 | write to a systemd persistence location |
| 03:33:03 | 102427 | 12 | file written in the system library directory |
| 03:33:03 | 100213 | 13 | /etc/ld.so.preload written |
| 03:41:07 | 100222 | 10 | direct SSH login as root from 10.10.99.5 |
| 03:42:02 | 102432 | 12 | /etc/shadow read by /usr/bin/cat |
| 03:46:51 | 102431 | 8 | SFTP subsystem in a root session |

Rules 102410 (new script in web root) and 102412 (request to a script in an upload directory) did NOT exist at the time of the incident:
the web root was not under FIM and the Apache log was not collected. Those are the "should have caught it earlier" findings (chapter 4.3, step 5).
Rule 102400 depends on BASE-02 rule 100200, which is level 3 in the lab.

## 6. File times on the image (stat, UTC)

| Path | Owner | Size | mtime | ctime | birth |
|---|---|---|---|---|---|
| /var/www/html/portal/uploads/thumb_2041.php | www-data | 1187 | 2027-02-01 03:17:58 | 2027-02-01 03:17:58 | 2027-02-01 03:17:58 |
| /var/www/html/portal/upload.php | root | 2210 | 2026-11-03 09:40:12 | 2026-11-03 09:40:12 | 2026-11-03 09:40:12 |
| /var/tmp/.X11-cache/u | www-data | 18432 | 2027-02-01 03:24:05 | 2027-02-01 03:24:05 | 2027-02-01 03:24:05 |
| /opt/portal/backup.sh | www-data | 702 | 2027-02-01 03:26:12 | 2027-02-01 03:26:12 | 2026-11-03 09:41:05 |
| /root/.ssh/authorized_keys | root | 186 | 2027-02-01 03:31:01 | 2027-02-01 03:31:01 | 2026-12-05 10:44:19 |
| /usr/local/sbin/systemd-journal-sync | root | 18432 | 2026-11-14 07:12:40 | 2027-02-01 03:32:11 | 2027-02-01 03:32:11 |
| /usr/sbin/sshd | root | (package) | 2026-11-14 07:12:40 | (package install) | (package install) |
| /etc/systemd/system/systemd-journal-sync.service | root | 352 | 2027-02-01 03:32:40 | 2027-02-01 03:32:40 | 2027-02-01 03:32:40 |
| /usr/lib/x86_64-linux-gnu/libsysd.so.1 | root | 16384 | 2027-02-01 03:33:03 | 2027-02-01 03:33:03 | 2027-02-01 03:33:03 |
| /etc/ld.so.preload | root | 39 | 2027-02-01 03:33:03 | 2027-02-01 03:33:03 | 2027-02-01 03:33:03 |
| /root/.bash_history | root | 2911 | 2027-01-28 16:04:55 | 2027-01-28 16:04:55 | 2026-12-05 10:12:31 |

/var/tmp/.X11-cache/u and /usr/local/sbin/systemd-journal-sync have the same size and the same SHA256 (1f3c9a20b7e4d815...): the downloaded file was copied into place.

## 7. authorized_keys of root

| Line | Type | Fingerprint | Comment |
|---|---|---|---|
| 1 | ED25519 | SHA256:Yk2fH8sL0aT6qV3wX9zB1cD4eF7gJ2kM5nP8rS0uW3y | t0.admin@WS01 (legitimate, since lab build 2026-12-05) |
| 2 | ED25519 | SHA256:pQ7v0dK3mN2xR8sT1uW4yZ6aB9cE5fG2hJ8kL3nM0oP | deploy@build01 (attacker; no host build01 exists) |

## 8. Live response findings (archive 20270201T040002Z)

| File | Finding |
|---|---|
| 03_processes/hidden_pid_check.txt | PID 5302, exe /usr/local/sbin/systemd-journal-sync, ppid 1, uid 0: in /proc and busybox ps, missing from host ps |
| 06_persistence/ld.so.preload.bb.txt | /usr/lib/x86_64-linux-gnu/libsysd.so.1 |
| 06_persistence/ld.so.preload.sys.txt | empty (host cat filtered) |
| 06_persistence/preload_owner.txt | libsysd.so.1 -> NONE |
| 06_persistence/cron_target_owners.txt | /etc/cron.d/portal-backup line 1 -> /opt/portal/backup.sh owner www-data mode 775: OWNER_NOT_ROOT,GROUP_WRITABLE |
| 03_processes/maps_libs_unowned.tsv | 112 processes map /usr/lib/x86_64-linux-gnu/libsysd.so.1, owner NONE |
| 02_network/bb_netstat.txt | no established connection of PID 5302 at collection time (beacon is short and every 300 s; network already cut) |
| 01_system/sys_chronyc_tracking.txt | System time 0.000004121 seconds fast of NTP time |

## 9. Evidence register (INC-2027-004-evidence-log.csv, summary)

| Item | Registered | Source | Description | Size (bytes) | SHA256 (first 16) |
|---|---|---|---|---|---|
| E-001 | 03:54:20 | SRV-LNX01 (VM 130) | note: memory dump 03:53:16 and snapshot post_L204_20270201 | 512 | 6a0e3b9d41c27f85 |
| E-002 | 04:12:30 | SRV-LNX01 | note: live response archive 20270201T040002Z (archive sha256 b81e40c7d2a93f56...) | 238 | c3f1e07a9d5b2864 |
| E-003 | 04:31:05 | SRV-LNX01 | note: disk image scsi0 from post_L204_20270201 | 1,904 | 0d7b52e9f8a143c6 |
| E-004 | 04:40:10 | wazuh | alerts and archives of agent 003, 03:00 to 04:40 | 1,288,410 | 94e2a6c0b17f3d58 |
| E-005 | 04:48:55 | so01 | Zeek conn, http, ssh for 10.10.99.5, 03:00 to 04:10 | 61,377 | 2b8c9d40e61a75f3 |
| E-006 | 04:52:30 | MikroTik | /log print for 10.10.99.5 | 3,912 | e57a10c4b9d2f836 |

Sensitivity: E-002, E-003 and E-004 are CONFIDENTIAL-PERSONAL-DATA (portal user data, password hashes, environment secrets).

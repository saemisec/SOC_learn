# L2-09 : Client-B remediation plan (sample deliverable)

> نمونه‌ی پرشده‌ی تحویلی به مشتری، برای سناریوی فصل L2-09 بخش 4. توضیح هر تصمیم در همان بخش است.
> ‏Client-B ساختگی است. ‏IP‌های عمومی از RFC 5737 ‏(198.51.100.0/24 و 203.0.113.0/24). همه‌ی عددها با `L2-09-prioritize.py` و سه فایل CSV همین پوشه سازگارند و با دست حساب شده‌اند.
> متن تحویلی انگلیسی است تا با ticket و ابزار مشتری یکی باشد. بخش 1 برای مدیریت است. برای مدیر فارسی‌زبان همان را فارسی بنویس.
> ‏**داده‌ی حساس** : نسخه‌ی واقعی این سند فهرست راه‌های نفوذ به مشتری است. ‏TLP:AMBER، فقط برای گیرنده‌های نام‌برده، در پوشه‌ی کنترل‌شده، نه email عادی.

```text
CLIENT-B  VULNERABILITY REMEDIATION PLAN                                  TLP:AMBER  CONFIDENTIAL
Scan               : authenticated, 2027-02-24, scanner appliance inside the Client-B network (authorization letter on file)
Plan version       : 1.0, 2027-02-26
Prepared by        : MSSP SOC analyst
Recipients         : CEO, IT manager, ADM-W (Windows admin), ADM-N (network and Linux admin)
SLA clock start    : Saturday 2027-02-27 (report accepted)
Decision model     : chapter L2-09 section 2.9 (KEV + exposure + EPSS + CVSS + asset criticality), agreed in the contract
SLA                : P1 3 days | P2 14 days | P3 60 days | P4 90 days | NA closed with evidence
Threat intel date  : KEV catalog 2026.12.11, EPSS 2026-12-12 (book snapshot; refresh before a real report)
```

## 1. Management summary

```text
WHAT WE FOUND
  200 findings on 87 assets. The scanner labels 66 of them "Critical".
  Only 3 can be used from the Internet today by attackers who are known to use them:
    - the main firewall / VPN (B-FW-EDGE)
    - the branch 2 router (B-RTR-BR2), management port open to the Internet
    - the website reverse proxy (B-PROXY1), can be taken offline
  These 3 are fixed by Tuesday 2 March. For the firewall and the router we also check whether someone
  already used the weakness. If we find evidence, we open an incident and call you the same day.

WHAT NEXT WEEK DOES
  14 actions in total. 11 of them are done next week (Saturday 27 February to Thursday 4 March) with about half of
  the time of the two admins. They resolve 160 of the 200 findings (159 fixed, 1 confirmed not applicable).
  Thursday 4 March we rescan and send you the result.

WHAT REMAINS (40 findings) AND THE DECISIONS WE NEED FROM YOU
  1. 25 Windows 10 PCs no longer receive security updates (end of support October 2025).
     Decision: replacement / upgrade budget. Proposed deadline 30 June 2027. Until then: exception EXC-2027-101.
  2. The backup server runs an unsupported operating system (CentOS 7).
     In a ransomware attack, backup is the first target after the domain controller.
     Decision: approve the rebuild. Deadline 28 April 2027. Until then: exception EXC-2027-102.
  3. The old accounting server (Windows Server 2008 R2, vendor no longer exists).
     Decision: migrate the data or keep it read-only and isolated. Deadline 28 April 2027. Exception EXC-2027-103.
  The other 13 findings (device firmware, SMB signing, expired certificates) are planned within their SLA (by 28 April
  and 28 May) and do not need a decision from you.

RISK IN ONE LINE
  After next week, no known-exploited weakness stays open on any Internet-facing service.
```

## 2. Method and numbers

```text
Data used        : findings (200 rows), asset inventory (87 rows: owner, exposure, criticality), KEV + EPSS per CVE (18 CVEs)
Analyst checks   : exposure per service confirmed by an external scan on 2027-02-25 (only 203.0.113.10:443,
                   203.0.113.20:22, 203.0.113.25:443 and 198.51.100.30:8291 reachable); SSH on B-WEB1 and B-PROXY1 is
                   NOT Internet-facing (6 findings set to internal); applicability reviewed (1 not applicable, 7 to verify)
Login coverage   : authenticated login successful on all Windows and Linux assets in scope (consolidation results)

                     risk-based (this plan)          CVSS only (scanner view)
                     P1      3                        Critical  66
                     P2     79                        High     122
                     P3    110                        Medium    12
                     P4      7                        Low        0
                     NA      1

Due dates        : P1 2027-03-02 | P2 2027-03-13 | P3 2027-04-28 | P4 2027-05-28
Grouping         : 200 findings -> 18 rows: 14 actions, 3 projects, 1 not applicable
```

## 3. Action plan

| # | Action (fix_id) | Priority | Findings / hosts | Owner | Effort | Due | When |
|---|---|---|---|---|---|---|---|
| A1 | PANOS-HOTFIX + forensic triage | P1 | 1 / 1 | ADM-N + SOC | 3 h | 2027-03-02 | Sat 27 Feb, evening window |
| A2 | ROS-UPGRADE, BR2 first + forensic triage | P1 | 3 / 3 | ADM-N + SOC | 4 h | 2027-03-02 | Sun 28 Feb |
| A3 | NGINX-H2 | P1 | 1 / 1 | ADM-N | 1 h | 2027-03-02 | Sat 27 Feb |
| A4 | APP1-LOG4J | P2 | 1 / 1 | ADM-N | 2 h | 2027-03-13 | Mon 1 Mar |
| A5 | APP1-TOMCAT | P2 | 1 / 1 | ADM-N | 1 h | 2027-03-13 | Mon 1 Mar |
| A6 | LEGACY1-PATCH-ISOLATE | P2 | 2 / 1 | ADM-W | 3 h | 2027-03-13 | Sat 27 Feb |
| A7 | UBU2204-FULL-UPGRADE | P2 | 30 / 6 | ADM-N | 5 h | 2027-03-13 | Tue 2 and Wed 3 Mar |
| A8 | WIN10-LAST-CU | P2 | 50 / 25 | ADM-W | 6 h | 2027-03-13 | Mon 1 (pilot 5) and Tue 2 Mar (20) |
| A9 | 7ZIP-UPGRADE | P2 | 60 / 30 | ADM-W | 2.5 h | 2027-03-13 | Sun 28 Feb |
| A10 | SNMP-COMMUNITY | P3 | 8 / 8 | ADM-W with ADM-N | 2 h | 2027-04-28 | Wed 3 Mar (quick win) |
| A11 | PRN-DEFAULT-CREDS | P3 | 2 / 2 | ADM-W | 1 h | 2027-04-28 | Wed 3 Mar (quick win) |
| A12 | DEV-TLS | P3 | 7 / 7 | ADM-N with ADM-W | vendor firmware | 2027-04-28 | after this week |
| A13 | SMB-SIGNING | P3 | 3 / 3 | ADM-W | 2 h + client test | 2027-04-28 (ERP1), 2027-05-28 (others) | after this week |
| A14 | CERT-REPLACE | P4 | 3 / 3 | ADM-N | 1.5 h | 2027-05-28 | after this week |
| PRJ-1 | PRJ-WIN11 | P3 | 25 / 25 | ADM-W, budget | weeks | EXC-2027-101, 2027-06-30 | project |
| PRJ-2 | PRJ-BKP1-REBUILD | P3 | 1 / 1 | ADM-N | days | 2027-04-28 | project |
| PRJ-3 | PRJ-LEGACY1-DECOM | P3 | 1 / 1 | ADM-W, accounting owner | months | decision 2027-04-28 | project |
| NA | PHP-4577-NA | NA | 1 / 1 | analyst | 0.25 h | – | closed with evidence |

```text
CAPACITY THIS WEEK (about 17.5 h per admin = 5 days x 7 h x 50 %; Thursday is for verification)
  ADM-N : A1 3 + A3 1 + A2 4 + A4 2 + A5 1 + A7 5            = 16.0 h   buffer 1.5 h
  ADM-W : A6 3 + A9 2.5 + A8 6 + A10 2 + A11 1                = 14.5 h   buffer 3.0 h
  SOC   : forensic triage for A1 and A2 (not counted in admin time), rescan and delta on Thursday

DAY BY DAY
  Sat 27 Feb  ADM-N A1 (evening window, after SOC evidence collection), A3     ADM-W A6
  Sun 28 Feb  ADM-N A2: BR2 first (after SOC evidence collection), then BR1, BR3     ADM-W A9
  Mon 01 Mar  ADM-N A4, A5                                                      ADM-W A8 pilot, 5 PCs
  Tue 02 Mar  ADM-N A7: B-MON1, B-WEB1, B-PROXY1                                 ADM-W A8 rollout, 20 PCs
  Wed 03 Mar  ADM-N A7: B-APP1, B-DB1 (evening), B-SFTP1                         ADM-W A10, A11
  Thu 04 Mar  SOC authenticated rescan with the same targets, config and credentials; delta report to IT manager
```

## 4. Action details

```text
A1  PANOS-HOTFIX                                     B-FW-EDGE (203.0.113.10), CVE-2024-3400, KEV, P1, triage
    Before  : SOC collects the tech support file and logs as the vendor advisory describes, and checks the
              indicators of compromise listed there. CONFIDENTIAL: the file contains the full firewall configuration.
              Configuration backup.
    Change  : install the hotfix the advisory names for the exact 10.2.x release. Evening window (VPN interruption).
    Rollback: previous PAN-OS image stays on the device.
    If evidence of compromise: incident (IR process), device reset per vendor guidance, rotate every secret on the
              device (admin, VPN, LDAP bind, certificates' private keys), end all VPN sessions.
    Verify  : version after hotfix; SOC triage note; rescan.

A2  ROS-UPGRADE                                      B-RTR-BR2 (198.51.100.30) first, then BR1, BR3; CVE-2018-14847, KEV
    Before  : SOC on BR2: /user print detail, /user active print, /system scheduler print detail,
              /system script print detail, /ip socks print, /ip proxy print, /ip dns static print, /file print,
              /export file=br2-pre-20270228. CONFIDENTIAL.
    Change  : 1. /ip service set winbox address=10.22.0.0/24 (now, before the upgrade; BR1 10.21.0.0/24, BR3 10.23.0.0/24)
              2. upgrade along the vendor's supported path from 6.40 (check the changelog first)
              3. change the password of every router user; also wherever the same password is reused
    Rollback: /export and binary backup taken before the upgrade.
    Verify  : /system resource print (version), /ip service print (Winbox LAN only), external nmap 198.51.100.30:8291
              filtered, date of password change in the ticket.

A3  NGINX-H2                                         B-PROXY1 (203.0.113.25:443), CVE-2023-44487, KEV, impact DoS only
    Change  : Ubuntu security update of the nginx packages. Banner stays "nginx/1.18.0 (Ubuntu)" (backport).
    Verify  : dpkg -l nginx nginx-common ; apt-get changelog nginx | grep CVE-2023-44487 ; authenticated rescan.

A4  APP1-LOG4J                                       B-APP1, CVE-2021-44228, KEV, internal
    Change  : vendor update of the reporting application if available. Otherwise Apache's documented mitigation:
              remove org/apache/logging/log4j/core/lookup/JndiLookup.class from log4j-core (backup the jar first),
              and block outbound LDAP/RMI from B-APP1 at the firewall.
    SOC     : search the available Tomcat and proxy logs for "${jndi:" patterns. Empty result = "nothing found in the
              logs we have", not "safe" (log retention is limited; obfuscated variants exist).
    Verify  : unzip -l <jar> | grep -c JndiLookup = 0, or the new application version; rescan.

A5  APP1-TOMCAT                                      B-APP1, CVE-2025-24813, KEV, applicability unverified
    Check   : grep -n -A1 '<param-name>readonly</param-name>' conf/web.xml
              If absent or true, not exploitable: record it.
    Change  : upgrade to the latest Tomcat 9.0.x in any case.
    Verify  : bin/version.sh ; rescan.

A6  LEGACY1-PATCH-ISOLATE                            B-LEGACY1, CVE-2019-0708 + CVE-2017-0144, KEV, internal
    Before  : full backup / snapshot (application vendor no longer exists).
    Change  : install the Microsoft updates for Windows Server 2008 R2 for both CVEs (Microsoft Update Catalog);
              internal firewall ACL: RDP and SMB only from the jump host and the servers the application needs;
              Network Level Authentication on.
    Verify  : Get-HotFix ; ACL test from a client (445 and 3389 not reachable) ; rescan. F006 (EOL) stays -> PRJ-3.

A7  UBU2204-FULL-UPGRADE                             B-SFTP1, B-WEB1, B-PROXY1, B-APP1, B-DB1, B-MON1
    Change  : apt-get update ; apt list --upgradable (keep the list) ; apt-get upgrade ; reboot (kernel CVE-2024-1086,
              glibc CVE-2023-4911). B-APP1 and B-DB1 in the evening window.
    Interim : if B-SFTP1 slips, "LoginGraceTime 0" in sshd_config as the OpenSSH advisory describes for CVE-2024-6387
              (temporary: risk of connection exhaustion).
    Verify  : uname -r shows the new kernel ; dpkg -l openssh-server libc6 ; rescan.

A8  WIN10-LAST-CU                                    B-WS001..B-WS025, CVE-2025-29824 (KEV) + CVE-2024-38063
    Change  : approve the last public cumulative update for Windows 10 (October 2025) in WSUS for the Windows 10 group.
              Pilot 5 PCs Monday, the other 20 Tuesday.
    Note    : Extended Security Updates are the official way to receive later fixes; buying them may not be possible
              for Client-B (sanctions). The plan does not depend on it -> PRJ-1.
    Verify  : WSUS report ; rescan.

A9  7ZIP-UPGRADE                                     B-WS011..B-WS040, CVE-2025-0411 (KEV) + CVE-2024-11477
    Change  : current 7-Zip MSI from the official site, deployed by GPO software installation. 7-Zip has no auto-update.
    Verify  : registry Uninstall key shows the new version and no old entry ; rescan.

A10 SNMP-COMMUNITY                                   B-SW1..B-SW4, B-PRN1..B-PRN4 (161/udp)
    Change  : replace community "public" (SNMPv3 where supported) AND update B-MON1 (Zabbix) in the same change,
              otherwise monitoring breaks and someone restores "public".
    Verify  : snmpwalk -v2c -c public -t 2 -r 1 <device> sysDescr from a normal client -> Timeout ; Zabbix still green.

A11 PRN-DEFAULT-CREDS                                B-PRN1, B-PRN3 (80/tcp)
    Change  : change the administrator password; restrict the scan-to-folder domain account to its target folder only.
    Verify  : login with the default password fails ; scan-to-folder still works.

NA  PHP-4577-NA                                      B-WEB1, CVE-2024-4577 (QoD 30, banner)
    Evidence: the vulnerability affects PHP-CGI on Windows only. B-WEB1 is Ubuntu with php-fpm
              (uname -a ; systemctl status php8.1-fpm). Override in the scanner with this reason and the ticket number.
```

## 5. Open items, compensating controls and exceptions

| Item | Findings | Compensating control (tested how) | Monitoring | Expiry / deadline | Signed by |
|---|---|---|---|---|---|
| EXC-2027-101 Windows 10 EOL (PRJ-1) | 25 | last CU (A8, WSUS report); workstation firewall blocks SMB and RDP between clients (test from one client to another); Defender signatures current; no local admin for users | SOC: logons between workstations, Defender alerts | 2027-06-30 | CEO (risk owner) |
| EXC-2027-102 CentOS 7 on B-BKP1 (PRJ-2) | 1 | backup VLAN reachable only from servers (test from a client: no route); one offline or immutable copy (restore test) | SOC: any logon to B-BKP1 outside backup jobs | 2027-04-28 | CEO |
| EXC-2027-103 Server 2008 R2 B-LEGACY1 (PRJ-3) | 1 | A6: patches, ACL, NLA (test from a client) | SOC: RDP/SMB to B-LEGACY1 from any host not in the ACL | 2027-04-28 | CEO and accounting owner |
| A12 DEV-TLS | 7 | iLO already in the management VLAN; B-UPS1 reachable from the user VLAN by mistake: ACL if ADM-N has time this week | – | 2027-04-28 | within SLA, no exception |
| A13 SMB-SIGNING | 3 | test with ERP clients first | – | 2027-04-28 / 2027-05-28 | within SLA |
| A14 CERT-REPLACE | 3 | – | – | 2027-05-28 | within SLA |

Exception numbers are from the Client-B register. Form: `L2-09-vm-policy-template.md`. The person who must fix an item never signs its exception.

## 6. Verification

```text
Thursday 2027-03-04, authenticated rescan, same targets / scan config / credentials as 2027-02-24.
Step 1 : check login consolidation for every host. A host without login cannot show "Gone".
Step 2 : delta report against 2027-02-24.

Expected delta
  Gone  159   A1 1, A2 3, A3 1, A4 1, A5 1, A6 2, A7 30, A8 50, A9 60, A10 8, A11 2
  Same   41   PRJ-WIN11 25, DEV-TLS 7, SMB-SIGNING 3, CERT-REPLACE 3, F006 (LEGACY1 EOL), F040 (BKP1 EOL),
              F042 (not applicable, closed by override)
  New     ?   anything published since 2027-02-24 (check the scanner feed date first)

Result for 200 findings: 159 fixed, 1 not applicable with evidence, 40 open with a project, an exception or an SLA date.

Host evidence per action: see section 4 "Verify". "Done" in the ticket is not evidence.
```

```text
END-OF-WEEK METRICS (for the monthly report)
  P1 closed within SLA               : 3 of 3
  P2 closed within SLA               : 79 of 79 (if the rescan confirms)
  KEV open on Internet-facing service: 0
  KEV open in total                  : 0 (F042 is a KEV CVE but not applicable, closed with evidence)
  Assets scanned with successful login: 100 % of Windows and Linux assets in scope
  Exceptions open                    : 3, all with expiry and risk-owner signature
```

## 7. Approvals

```text
Plan accepted by IT manager   : ____________________   date ________
Exceptions signed by CEO      : EXC-2027-101 ____  EXC-2027-102 ____  EXC-2027-103 ____
Emergency changes A1, A2, A3  : approved in advance by IT manager, reviewed after the fact (emergency change process)
Next scan                     : 2027-03-24 (monthly), external view quarterly
```

# L2-10 : Case facts for INC-2027-006 (the incident of chapter L2-06)

> Why this file exists : chapter L2-10 writes the reports for "the incident reconstructed in L2-06".
> When L2-10 was written, L2-06 was not on disk yet (the queue runs L2-10 first).
> So L2-10 fixed the case facts below, on top of the lab that already exists (L1-03 as-built, the BASE-03 vulnerable
> lab objects, the L2-01 process and evidence tooling).
> Rule for L2-06 and L2-11 : reuse these facts exactly. If L2-06 must change one, change it here and in the two
> report files of L2-10 at the same time.
> Everything here is constructed for training. Nothing was captured from a live lab.
> All times are UTC. Tehran is UTC+03:30, no DST. Incident day : Tuesday 2027-02-09.
> Classification : in the lab, none. Written as if it were client data : CONFIDENTIAL, TLP:AMBER+STRICT.

## 1. Identifiers

| Item | Value |
|---|---|
| Incident ID | INC-2027-006 |
| Ticket | T-2060 |
| Final severity | P1 (declared P2 at 09:52:00, raised to P1 at 09:58:00) |
| Playbook | none specific existed. PB-01 (L2-01) was used as far as it fits; it is explicitly not for privileged accounts |
| Tier 1 analyst | s.karimi |
| Tier 2 handler and incident lead | b.tehrani |
| IT operations | t0.admin |
| Analyst workstation in this case | WS02 (CORP\it.admin), case folder C:\Cases\INC-2027-006, copied to SRV-LNX01 /cases/INC-2027-006 |
| ATT&CK version | v20.1 |
| Snapshots | pre_L206_20270209 (all VMs, before the simulation), post_L206_20270209 (VM 110, with RAM, 09:59:40) |

## 2. Assets and accounts

| Name | Role | Address / detail |
|---|---|---|
| DC01 | only domain controller, VM 110, agent 001 | 10.10.10.10, Windows Server 2022 build 20348 |
| WS01 | workstation of m.ahmadi, VM 121, agent 002 | 10.10.10.21 |
| WS02 | analyst workstation in this case, VM 122, agent 004 | 10.10.10.22 |
| MikroTik | router between LAN and 10.10.99.0/24 | 10.10.10.1 / 10.10.99.1, log prefix ATK-SEG |
| wazuh | SIEM | 10.10.10.50 |
| so01 | Zeek / Suricata sensor | 10.10.10.60 |
| unmanaged device | attacker source (the lab attacker VM; its hostname KALI does not appear in the Kerberos events of this case) | 10.10.99.5, MAC bc:24:11:63:99:05 |
| CORP\m.ahmadi | standard user, starting credential of the attacker | OU=CorpUsers |
| CORP\svc-sql | service account from BASE-03-Setup-VulnLab.ps1 | SPN MSSQLSvc/sql01.corp.internal:1433, RC4 issuable, weak password, GenericAll over IT-Admins. Host sql01 does not exist : the SPN is orphaned |
| CORP\IT-Admins | custom global group from BASE-03 | member of Domain Admins (dangerous nesting) |

Precondition : BASE-03-Setup-VulnLab.ps1 has been run on DC01, and DC01 still issues RC4 (0x17) service tickets for svc-sql.
On a DC that enforces AES-only after the 2026 RC4 changes (BASE-03 section 3.6), the 4769 below would look different.

## 3. Attack chain (attacker lane)

| # | Time (UTC) | Event | Source of the fact | ATT&CK |
|---|---|---|---|---|
| A1 | 09:12:38 | 10.10.99.5:51000 -> 10.10.10.10:389, new connection (LDAP). Query content is not logged | MikroTik ATK-SEG, Zeek conn.log | T1087.002 |
| A2 | 09:12:40 | 4768 on DC01 : TGT for m.ahmadi from ::ffff:10.10.99.5, pre-auth type 2, etype 0x12, result 0x0 | DC01 Security | T1078.002 |
| A3 | 09:12:44 | 4769 on DC01 : service ticket for svc-sql requested by m.ahmadi@CORP.INTERNAL, client ::ffff:10.10.99.5 port 51002, ticket options 0x40810010, ticket encryption type 0x17, failure code 0x0. EventRecordID 418834 | DC01 Security | T1558.003 |
| A4 | 09:12:45 | Wazuh alert, rule 100300 (level 12), ticket T-2060 | Wazuh | – |
| A5 | 09:12:44 to 09:41:07 | no attacker telemetry for 28 min 23 s. Inferred : offline password cracking | inference | T1110.002 |
| A6 | 09:41:07 | 4768 on DC01 : TGT for svc-sql from ::ffff:10.10.99.5, result 0x0. First use of svc-sql from any address in the 30 days of SIEM data | DC01 Security | T1078.002 |
| A7 | 09:41:09 | 4624 type 3 on DC01 : svc-sql from 10.10.99.5, logon ID 0x2f41a7 | DC01 Security | T1078.002 |
| A8 | 09:43:12 | 4728 on DC01 : svc-sql added to global group IT-Admins by svc-sql (subject logon ID 0x2f41a7). EventRecordID 419102. 5136 at the same second. Rule 100304 did not fire (it matches built-in privileged RIDs only) | DC01 Security | T1098.007 |
| A9 | 09:44:02 | 4768 on DC01 : new TGT for svc-sql from 10.10.99.5 | DC01 Security | T1078.002 |
| A10 | 09:46:18 | 4624 type 3 on DC01 : svc-sql from 10.10.99.5, logon ID 0x30c5e2, followed by 4672 (special privileges) for the same logon ID | DC01 Security | T1021.002 |
| A11 | 09:46:21 | 7045 on DC01 : service XkTqLmZw installed, start type demand, account LocalSystem, image path starts with %COMSPEC% /Q /c echo. EventRecordID 20417 (System). Sysmon 1 : cmd.exe, parent services.exe, user NT AUTHORITY\SYSTEM | DC01 System, Sysmon | T1569.002, T1543.003 |
| A12 | 09:46:21 | command : whoami /groups | DC01 Sysmon 1 | T1033 |
| A13 | 09:47:05 | command : net group "Domain Admins" /domain | DC01 Sysmon 1 | T1069.002 |
| A14 | 09:48:30 | command : nltest /dclist:corp.internal | DC01 Sysmon 1 | T1018 |
| A15 | 09:50:12 | command : net user /domain | DC01 Sysmon 1 | T1087.002 |
| A16 | 09:54:47 | command : dir C:\Windows\NTDS | DC01 Sysmon 1 | T1083 |
| A17 | 09:58:41 | command : vssadmin list shadows. Last attacker command | DC01 Sysmon 1 | T1083 |
| A18 | 10:04:30 | SMB connection 10.10.99.5 -> 10.10.10.10:445 (open since 09:46:18) cut by the MikroTik drop rule | MikroTik, Zeek conn.log | – |
| A19 | 10:08:14 | new SYN 10.10.99.5:51388 -> 10.10.10.10:445 dropped and logged with prefix INC-2027-006 | MikroTik | – |

Each remote command created one service : six 7045 events, six random 8-letter names.

| Time (UTC) | System EventRecordID | Service name |
|---|---|---|
| 09:46:21 | 20417 | XkTqLmZw |
| 09:47:05 | 20419 | PbRnGhYd |
| 09:48:30 | 20422 | MwLzKqTs |
| 09:50:12 | 20424 | HdVcXnJf |
| 09:54:47 | 20427 | QtZbWrLm |
| 09:58:41 | 20430 | CfNsYgKp |

The tool is not identified. The pattern is consistent with public remote-execution tooling that drives the Service Control Manager over SMB.

Zeek conn.log for the SMB connection : ts 09:46:18.211, uid CkT9pq2mVx8Lr4bN1, 10.10.99.5:51120 -> 10.10.10.10:445, duration 1092.3 s (to 10:04:30), orig_bytes 61,204, resp_bytes 148,377. dce_rpc.log : endpoint svcctl only. No drsuapi.
Exact event times used in the chapter : 4769 at 09:12:44.318 (alert timestamp 09:12:45.102), 4728 at 09:43:12.640, first 7045 at 09:46:21.207.
Evidence file names (under C:\Cases\INC-2027-006\evidence) : DC01-vm110-snapshot-ref-20270209T095940Z.txt, DC01-liveresponse-20270209T100110Z.txt, DC01-Security-20270209T100230Z.evtx, DC01-System-20270209T100238Z.evtx, DC01-Sysmon-20270209T100246Z.evtx, DC01-ad-state-20270209T100320Z.txt, mikrotik-log-20270209T100350Z.txt, wazuh-alerts-20270209T090000Z-102000Z.json, so01-zeek-20270209T090000Z-101000Z.tar.gz, WS01-triage-20270209T111000Z.zip, interview-m.ahmadi-20270209T114000Z.pdf.
ntds.dit on DC01, measured 10:40 : 27,262,976 bytes.

## 4. What was looked for and not found

| Question | Where it was checked | Window | Result |
|---|---|---|---|
| DCSync by a non-DC account (4662 with replication GUIDs) | DC01 Security, rule 100303 | 2027-01-10 to 2027-02-09 10:20 | none |
| drsuapi traffic from 10.10.99.5 | Zeek dce_rpc.log | 09:00 to 10:10 | none |
| Shadow copy creation, ntdsutil, copy of ntds.dit | DC01 Sysmon 1, 4688 | 09:41 to 10:06 | none (only "vssadmin list shadows") |
| New accounts (4720), password resets by svc-sql (4724) | DC01 Security | 09:41 to 10:06 | none |
| Scheduled tasks (4698), services left behind | DC01 Security, live response | 09:41 to 10:06 | none. All six services were deleted by the attacker's tool |
| GPO changes (5136 on groupPolicyContainer) | DC01 Security | 09:41 to 10:06 | none |
| Logons of svc-sql or from 10.10.99.5 to other hosts | Wazuh, all agents | 30 days | none besides DC01 |
| Failed logons from 10.10.99.5 (4625, 4771) | Wazuh | 30 days | none. The password of m.ahmadi was already known to the attacker |
| Access to LSASS memory on DC01 | Sysmon event 10 | – | NOT COLLECTED on DC01. Blind spot |

## 5. Response lane

| Time (UTC) | Action | Who |
|---|---|---|
| 09:12:45 | alert 100300, ticket T-2060 | Wazuh |
| 09:21:30 | ack | s.karimi |
| 09:33 | phone call to m.ahmadi, no answer | s.karimi |
| 09:40 | m.ahmadi reached by phone : "not me, I have been on WS01 since 08:31" | s.karimi |
| 09:42:00 | verdict : true positive | s.karimi |
| 09:44:00 | escalation to Tier 2 | s.karimi |
| 09:52:00 | incident declared, INC-2027-006, P2 | b.tehrani |
| 09:55 | scope query on 10.10.99.5 shows A6 to A11 | b.tehrani |
| 09:58:00 | severity raised to P1 | b.tehrani |
| 09:59 | phone call to the IT manager | b.tehrani |
| 09:59:40 | snapshot of VM 110 with RAM | b.tehrani |
| 10:01:10 to 10:03:50 | live response, log exports, AD state, router log | b.tehrani |
| 10:03 | phone call to m.ahmadi : account will be disabled | s.karimi |
| 10:04:30 | MikroTik drop rule for 10.10.99.5, log prefix INC-2027-006, place-before=0 | b.tehrani |
| 10:05:10 | Disable-ADAccount svc-sql (4725 at 10:05:11) | t0.admin |
| 10:05:20 | Disable-ADAccount m.ahmadi (4725 at 10:05:21) | t0.admin |
| 10:05:40 | svc-sql removed from IT-Admins (4729 at 10:05:41) | t0.admin |
| 10:06:00 | Close-SmbSession on DC01. Containment complete | t0.admin |
| 10:08:14 | proof : blocked attempt logged | MikroTik |
| 10:15 | management briefed by phone. Written notice 10:25 | b.tehrani |
| 11:10 to 11:45 | WS01 triage and interview of m.ahmadi | b.tehrani |
| 11:32 | SPN removed from svc-sql. Account stays disabled | t0.admin |
| 11:35 | GenericAll ACE of svc-sql on IT-Admins removed | t0.admin |
| 11:36 | IT-Admins removed from Domain Admins | t0.admin |
| 12:10 | password of m.ahmadi reset in person. Re-enabled 12:15 | t0.admin |
| 14:30 | krbtgt reset, first | t0.admin |
| 15:00 to 15:20 | passwords of t0.admin, Administrator, it.admin and DSRM reset | t0.admin |
| 2027-02-10 14:45 | krbtgt reset, second | t0.admin |
| 2027-02-15 10:00 | lessons-learned meeting | all |
| 2027-02-16 08:10 | evidence verified, 11 items OK | b.tehrani |
| 2027-02-16 | final report v1.0 and executive summary v1.0 | b.tehrani |

## 6. Timings

| Metric | From | To | Value |
|---|---|---|---|
| Detection | first activity 09:12:38 | alert 09:12:45 | 7 s |
| TTA | alert 09:12:45 | ack 09:21:30 | 8 min 45 s (P2 limit 30 min) |
| TTT | alert 09:12:45 | verdict 09:42:00 | 29 min 15 s (P2 limit 60 min) |
| Declaration | alert 09:12:45 | declared 09:52:00 | 39 min 15 s |
| TTC | alert 09:12:45 | containment complete 10:06:00 | 53 min 15 s |
| Attacker presence | first activity 09:12:38 | network cut 10:04:30 | 51 min 52 s |
| Domain Admin level access | logon with the new membership 09:46:18 | network cut 10:04:30 | 18 min 12 s |
| Cracking window | ticket 09:12:44 | first use of svc-sql 09:41:07 | at most 28 min 23 s |

## 7. Evidence register (summary of INC-2027-006-evidence-log.csv)

| Item | Registered (UTC) | Source | Description | Size (bytes) | SHA256 (first 16) |
|---|---|---|---|---|---|
| E-001 | 10:00:20 | DC01 (VM 110) | reference note for snapshot post_L206_20270209 with RAM, taken 09:59:40 | 428 | 4be1907fa2c3d85e |
| E-002 | 10:01:45 | DC01 | live response taken 10:01:10 : SMB sessions, processes, services, connections | 52,871 | 9a03c6e41d7f2b58 |
| E-003 | 10:02:34 | DC01 | full export of the Security log | 134,283,264 | c15d8e02b94a7f36 |
| E-004 | 10:02:41 | DC01 | full export of the System log | 20,975,616 | 07fa3b6d15c9e842 |
| E-005 | 10:02:50 | DC01 | full export of Microsoft-Windows-Sysmon/Operational | 67,174,400 | e8b2740a6c1d9f53 |
| E-006 | 10:03:25 | DC01 | AD state before any change : members of IT-Admins and Domain Admins, ACL of IT-Admins, attributes of svc-sql | 9,614 | 3d6f0a81e7b452c9 |
| E-007 | 10:03:55 | MikroTik | /log print for 10.10.99.5 | 6,240 | b70c19d5e83a2f64 |
| E-008 | 10:22:10 | wazuh | alerts and events 09:00 to 10:20 related to 10.10.99.5, m.ahmadi, svc-sql | 912,455 | 52a8e3f09b6c1d47 |
| E-009 | 10:31:30 | so01 | Zeek conn, kerberos, dce_rpc, smb_mapping logs for 10.10.99.5, 09:00 to 10:10 | 148,902 | f4196b2c0d8e7a35 |
| E-010 | 11:12:40 | WS01 | triage collection : Security and Sysmon exports, process list | 31,850,496 | 6c0e85d2a17b4f93 |
| E-011 | 11:45:15 | interview | signed note of the interview with m.ahmadi | 2,318 | a92d47c6f05b1e38 |

Sensitivity : all CONFIDENTIAL. E-002, E-003, E-005, E-008, E-010 and E-011 hold personal data of employees (CONFIDENTIAL-PERSONAL-DATA).
Retention agreed for the exercise : until 2027-08-16, then destruction with a custody row.

## 8. Root cause as stated in the report

1. Technical cause, confirmed : a service account (svc-sql) with a guessable password, an SPN and RC4 tickets, so its password could be cracked offline by any domain user.
2. Technical cause, confirmed : svc-sql had GenericAll over IT-Admins, and IT-Admins was nested into Domain Admins. One cracked password was a path to Domain Admin.
3. Contributing, confirmed : the account was orphaned (sql01 does not exist) and nobody owned it.
4. Contributing, confirmed : 10.10.99.0/24 is routed to the DC with no restriction on Kerberos, LDAP and SMB.
5. Not determined : how the attacker obtained the password of m.ahmadi. No failed logons in 30 days, WS01 triage clean.
6. Not determined : who controls the device at 10.10.99.5 and how it was connected.

## 9. Open recommendations at report time

R-01 rebuild the domain controller role on a clean server (new DC, move FSMO roles, demote and rebuild DC01). Open, owner IT manager, due 2027-03-12.
R-02 inventory of every account with an SPN; gMSA or 25+ character random passwords; AES only. Open, due 2027-03-01.
R-03 review of nested membership and ACLs of every group with a path to Domain Admins. Open, due 2027-03-01.
R-04 restrict 10.10.99.0/24 : only what is needed, nothing to the DC by default. Open, due 2027-02-23.
R-05 detection : group changes on custom privileged groups, service installation on a DC, first-time use of a service account. Owner SOC, due 2027-02-26 (rules belong to L2-06).
R-06 playbook PB-02 for Kerberoasting : the roasted account is protected first, before the user is reached. Owner SOC, due 2027-02-26.
R-07 collect Sysmon ProcessAccess for lsass.exe on the DC. Owner SOC, due 2027-02-26.
R-08 find how the password of m.ahmadi leaked; password policy and MFA review. Open, due 2027-03-01.

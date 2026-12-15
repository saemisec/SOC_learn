# VendorX Threat Research — SR-2027-14

> **FICTIONAL TRAINING DOCUMENT (L3-06).** VendorX, VX-217 and "SyncHarvest" do not exist. Every IP address is from the RFC 5737 documentation ranges, every domain uses the RFC 2606 `.example` TLD, and every hash is made up. Do not search for these values on public services. The report is written the way real vendor reports are written, including two typical flaws that the chapter asks you to find.

**TLP:CLEAR** · Published Tuesday 2027-07-13 · Version 1.0
Machine-readable: MISP event (`L3-06-misp-event-VX217.json`), STIX 2.1 bundle (`L3-06-stix-bundle-VX217.json`)

## Executive summary

Since April 2027 VendorX has responded to three intrusions that we attribute to an activity group we track as **VX-217**. The group sends HR and payroll themed e-mails ("bonus policy", "H1 bonus statement") to mid-size distribution and professional-services companies in the Middle East that run Microsoft Exchange on-premises. The e-mails deliver a small batch/PowerShell implant we call **DeviceSync**. After initial access, the operators move to other Windows hosts over SMB and to Linux servers over SSH with passwords found on the first host, then stage finance and HR documents and upload them to a commercial cloud-storage service.

We assess with moderate confidence that VX-217 is financially motivated. Activity peaks around mid-year bonus payments.

## Victimology

| Victim | Sector | Region | Exchange | Initial access | Dwell time |
|---|---|---|---|---|---|
| A | Logistics / distribution | Gulf | on-prem | 2027-04-22 | 9 days |
| B | Professional services | Levant | on-prem | 2027-05-14 | 4 days |
| C | Distribution | Gulf | on-prem | 2027-06-03 | 21 days |

## Delivery

An HTML attachment (`Bonus_Policy_2027.html`, `H1_Bonus_Statement.html`) uses HTML smuggling to drop an ISO image. The ISO contains a single LNK file (`Q2_Bonus_Policy.lnk`, `H1_Bonus_Statement.lnk`). Opening the LNK starts `cmd.exe`, which writes the implant to `%LOCALAPPDATA%\DeviceSync\` and creates the scheduled task.

## DeviceSync implant

| Version | Seen | File | Network | Persistence |
|---|---|---|---|---|
| 2.1 | April–June 2027 (victims A, B) | `devsync.cmd` | `curl.exe -sk -A "DeviceSync/2.1 (+health)"` to HTTPS C2 | task `\DeviceSyncHealth`, every 10 minutes, runs as SYSTEM |
| 2.3 | since June 2027 (victim C) | `devsync.ps1` | `Invoke-WebRequest -UserAgent "DeviceSync/2.3 (+health)"` | task `\DeviceSyncUpdate`, every 10 minutes, runs as SYSTEM, `powershell -NoP -W Hidden -File ...` |
| Linux | victims A, C | `~/.config/devsync/devsync.sh` | `curl` with the same user agent | per-user crontab |

Each build embeds the victim's C2 address, so file hashes and C2 infrastructure differ per victim. Before beaconing, the implant checks connectivity by resolving a well-known Microsoft connectivity-check host name.

We have not observed DeviceSync for sale on criminal forums.

## Post-compromise activity

- Remote copy of the implant to other workstations over the `C$` share and creation of the same task remotely.
- Search for credentials in text files on the first host (`*.txt`, `*.ini` in the user profile).
- SSH logins with passwords to Linux service accounts, then the Linux variant in the account's crontab.
- Staging of `*.xlsx`, `*.pdf` and `*.docx` from finance and HR shares to `C:\ProgramData\DeviceSync\cache\`, compression, upload to a cloud-storage service.

## ATT&CK mapping (vendor version)

T1566.001, T1027.006, T1204.002, T1059.003, T1059.001, T1053.005, T1036.005, T1071.001, T1573, T1021.002, T1021.004, T1078.003, T1053.003, T1552.001, T1074.001, T1567.002.

## Indicators

| Type | Value | Note |
|---|---|---|
| ip-dst | 203.0.113.41 | 2.1 C2 (A, B) |
| ip-dst | 203.0.113.77 | 2.3 C2 (C) |
| ip-dst | 198.51.100.140 | staging relay |
| domain | sync-health.example | 2.1 C2 |
| domain | devicesync-cdn.example | 2.3 C2 |
| domain | payroll-portal.example | landing page |
| domain | www.msftconnecttest.com | network indicator |
| sha256 | 3b9e4f710c2ad856e47f91b35a6c0d28f1e93b7a4c58d2069ab3e71f2d6c08e5 | devsync.cmd (A) |
| sha256 | 7d21c9a4e85f0b361a4c7e92d03b68f5c2e7a4195f80d3b6e19a4c2708b5f3d1 | devsync.cmd (B) |
| sha256 | a06e3d58f2b91c476d0a8e35b7c42f193e58a0d6c91f7b2405d8e6a3f47b2c90 | devsync.ps1 (C) |
| sha256 | c58f1a073d9e6b24f0a7c35e81d24b9f6a03e8c52f7d91b4e8c46a30d5b19f72 | H1_Bonus_Statement.iso |
| user-agent | DeviceSync/2.1 (+health) | 2.1 beacon |
| user-agent | DeviceSync/2.3 (+health) | 2.3 beacon |
| task | \DeviceSyncHealth | 2.1 |
| task | \DeviceSyncUpdate | 2.3 |
| file | devsync.cmd, devsync.ps1, devsync.sh | implant scripts |
| file | Q2_Bonus_Policy.lnk, H1_Bonus_Statement.lnk | lure LNK |

## Detection opportunities

- Scheduled task created with a 10-minute repetition that runs a file from a user profile as SYSTEM.
- PowerShell script blocks (4104) containing a fixed product-like user agent.
- Linux: new per-user crontab entries that run `curl` from a hidden folder in `$HOME`.
- Large HTTPS uploads from workstations to cloud storage outside business hours.

## Assessment and confidence

- The three intrusions share tooling, task names, lure themes and post-compromise tradecraft: high confidence that they are one activity group.
- Financial motivation: moderate confidence (data stolen is finance/HR; no espionage-type collection seen).
- Possible overlap with a cluster another vendor reported in 2026: low confidence; no shared infrastructure.

---
*Two flaws for the reader (L3-06 section 4): one "indicator" is a Windows NCSI host name that every Windows machine queries; one ATT&CK ID was assigned with an older naming habit (task masquerading is T1036.004 in ATT&CK v20.1).*

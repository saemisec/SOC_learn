# SOC_learn

A study handbook for the path from SOC Tier 1 to SOC Tier 3 (blue team).
Chapter text is in Persian; technical terms stay in English.

## Layout

Every chapter has its own folder, named by chapter ID.
The chapter text and all the files it references live together in that folder.

```text
BASE-01/
  BASE-01-windows-internals-for-defenders.md   chapter text (Persian)
  BASE-01-sigma-rules.yml                      Sigma rules
  BASE-01-wazuh-rules.xml                      Wazuh custom rules
  BASE-01-wazuh-agent-windows-channels.xml     Wazuh agent config
  BASE-01-Set-AuditPolicy.ps1                  scripts
  ...
```

Rules for adding a chapter:

- Create a folder named after the chapter ID, for example `L2-06/`.
- Put the chapter file in it, named `<ID>-<short-english-title>.md`.
- Put every rule, script and config the chapter references in the same folder.
- Start every file name with the chapter ID, for example `L3-02-sigma-rules.yml` or `L1-02-sysmon-config.xml`.
- Chapter text refers to its files as `<ID>/<file name>`.

## Chapters

| ID | Title | Folder |
|---|---|---|
| BASE-01 | Windows internals for defenders | `BASE-01/` |
| BASE-02 | Linux for defenders | `BASE-02/` |
| BASE-03 | Active Directory from the attacker's view | `BASE-03/` |
| BASE-04 | Scripting for analysts | `BASE-04/` |

## Standard lab

Built in chapter L1-03.

| Item | Value |
|---|---|
| Domain | `corp.internal` |
| Domain controller | `DC01` at `10.10.10.10` |
| Windows clients | `WS01` at `10.10.10.21`, `WS02` at `10.10.10.22` (Windows 11 24H2, set in BASE-03) |
| Linux server | `SRV-LNX01` at `10.10.10.30` (Ubuntu Server 24.04 LTS, hostname `srv-lnx01`, set in BASE-02) |
| Wazuh manager | `10.10.10.50` |
| Security Onion sensor | `10.10.10.60` |
| Wazuh agent IDs | DC01 `001`, WS01 `002`, SRV-LNX01 `003`, WS02 `004` (set in BASE-04) |
| MikroTik LAN gateway | `10.10.10.1` (attacker segment on ether3, LAN on ether2, set in BASE-04 sample logs) |
| Attacker segment | `10.10.99.0/24` (isolated), example attacker host `10.10.99.5` |

All attack simulations run only inside this isolated lab.

Chapter-specific ID ranges, so rules from different chapters never collide:

| Chapter | Wazuh rule IDs | Suricata SIDs |
|---|---|---|
| BASE-01 | 100100-100121 (used) | none |
| BASE-02 | 100200-100249 | 1020001-1020009 |
| BASE-03 | 100300-100349 | none |
| BASE-04 | 100400-100449 | none |

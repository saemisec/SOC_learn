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

## Standard lab

Built in chapter L1-03.

| Item | Value |
|---|---|
| Domain | `corp.internal` |
| Domain controller | `DC01` at `10.10.10.10` |
| Windows clients | `WS01`, `WS02` |
| Linux server | `SRV-LNX01` |
| Wazuh manager | `10.10.10.50` |
| Security Onion sensor | `10.10.10.60` |
| Attacker segment | `10.10.99.0/24` (isolated) |

All attack simulations run only inside this isolated lab.

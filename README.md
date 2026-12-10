# SOC_learn

A study handbook for the path from SOC Tier 1 to SOC Tier 3 (blue team).
Chapter text is in Persian; technical terms stay in English.

## Layout

| Folder | What goes there | Example |
|---|---|---|
| `chapters/` | One Markdown file per chapter | `chapters/BASE-01-windows-internals-for-defenders.md` |
| `rules/sigma/` | Sigma rules, one file per chapter | `rules/sigma/BASE-01-sigma-rules.yml` |
| `rules/wazuh/` | Wazuh custom rules and logtest samples | `rules/wazuh/BASE-01-wazuh-rules.xml` |
| `rules/yara/`, `rules/suricata/` | YARA and Suricata rules | `rules/suricata/L2-04-suricata.rules` |
| `scripts/` | PowerShell, Python and Bash scripts | `scripts/BASE-01-Set-AuditPolicy.ps1` |
| `configs/` | Sysmon, Wazuh agent, Velociraptor and other configs | `configs/BASE-01-wazuh-agent-windows-channels.xml` |

Every file name starts with the chapter ID that introduced it.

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

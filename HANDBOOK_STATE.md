# Handbook state and lab ledger — SOC

Read this file first in every session. Updated at the end of every chapter (CLAUDE.md, RUNNER MODE, step 7).

## Lab version
- Per the instruction: AD domain corp.internal, Wazuh 4.x, Security Onion 2.4, Sysmon. Tool and ATT&CK versions are chosen and stated in the chapter that first uses them; record them below so later chapters match.

## Lab-defining chapters
- L1-03 builds the standard lab. Every chapter after L1-03 needs L1-03 on disk. BASE chapters and L1-01, L1-02 need nothing. Some chapters were produced online and are not on disk yet; move them to `SOC\<ID>\` before running.

## Standard lab names (from the instruction; keep identical everywhere)
| Name | Role | Address |
|---|---|---|
| corp.internal | AD domain | – |
| DC01 | domain controller | 10.10.10.10 |
| WS01, WS02 | Windows clients | – |
| SRV-LNX01 | Linux server | – |
| Wazuh manager | SIEM | 10.10.10.50 |
| Security Onion | sensor | 10.10.10.60 |
| attacker segment | isolated | 10.10.99.0/24 |

## Ledger for chapters written from now on
Append one block per chapter: `### <ID>` then tools added (and the chapter adding each), versions (Windows build, Sysmon schema, Wazuh, ATT&CK), rule and script file names, addresses introduced, and the uncertain details.

### L1-04
- Tools added: EX01 = Exchange Server SE (Windows Server 2022, 10.10.10.15, Wazuh agent 005) — added by L1-04 as the mail/message-tracking host; detonation segment vmbr3 + detonation VM with FakeNet-NG 3.5 (isolated, like attacker seg) — added by L1-04 (full malware-analysis net with REMnux/FLARE-VM is still L2-07); static tooling oletools 0.60.2; swaks (test mail generation).
- Telemetry added: collect channel `Microsoft-Windows-VHDMP/Operational` in the `windows` agent group (ISO/IMG/VHD mount; VHDMP EventID 1=mount, 2=unmount, 12=image path).
- Versions: Windows 11 24H2 / Server 2022, Sysmon 15.x schema 4.9x, Wazuh 4.14.11, Security Onion 2.4.211, Exchange Server SE, ATT&CK v20.1. DMARCbis = RFC 9989/9990/9991 (May 2026, replaced RFC 7489).
- ATT&CK IDs used: T1566.001, T1566.002, T1204.002, T1027.006 (HTML Smuggling, TA0005 Stealth), T1553.005 (MotW Bypass, TA0112 Defense Impairment).
- Rule/script files: L1-04-wazuh-rules.xml (IDs 101400-101499), L1-04-sigma-rules.yml, L1-04-suricata-phishing.rules (SIDs 1130010-1130019), L1-04-Analyze-EmailHeader.ps1, L1-04-Get-PhishingScope.ps1, L1-04-Remove-PhishingMessage.ps1, L1-04-Extract-IOCs.py, L1-04-iocs.csv, L1-04-detonation-runbook.md.
- Addresses introduced: EX01 10.10.10.15; detonation bridge vmbr3 (no physical port, no host IP).
- Scenario/evidence to keep consistent: ticket T-1040, 2026-12-10, user s.rahimi on WS02; Message-ID <a1b2c3d4e5f6a7b8@corp-internal-billing.com>; sender IP 185.220.101.47; domains corp-internal-billing.com, corp-invoice-portal.com, cdn-invoices.net; attachment Invoice_2026_0912.html -> Invoice_2026_0912.iso -> INVOICE.lnk.
- Uncertain details: see L1-04 section 10.4 (VHDMP field path in Wazuh, Sysmon ev22 parent 61650, compliance cmdlets on SE trial, A-R stamping assumption, MotW-on-ISO behavior per build).

### L3-04
- Tools added: VR01 = Velociraptor server (Ubuntu Server 24.04, 10.10.10.45, VM 145; optional Wazuh agent 009) — added by L3-04; Velociraptor 0.77.4 clients on DC01, WS01, WS02, SRV-LNX01, ANL01 (Windows service "Velociraptor", C:\Program Files\Velociraptor; Linux velociraptor_client unit); Hayabusa 4.5.2, Chainsaw 2.18.1, plaso 20261027 on ANL01.
- Deployment visibility: install scripts write an Application event source `L304VRDeploy` (ID 100 OK / 101 FAIL), shipped by the existing windows agent group (like L1-03 L103SysmonDeploy). MSI repacked on VR01 and placed in \\DC01\Deploy$\Velociraptor\ (Domain Admins write only).
- Versions: Velociraptor 0.77.4 (prev 0.76.7; use 0.77.3+ for CVEs), Hayabusa 4.5.2 (dfir-timeline replaced csv-timeline/json-timeline in 4.0; default output is LOCAL time, use -U), Chainsaw 2.18.1, plaso 20261027. Lab baseline unchanged: Wazuh 4.14.11, Security Onion 2.4.211, Sysmon 15.21 schema 4.91, Windows 11 24H2 / Server 2022, ATT&CK v20.1.
- ATT&CK IDs used: T1566, T1204.002, T1059.003, T1053.005, T1036.004, T1071.001, T1573, T1021.002, T1021.004, T1078.003, T1053.003, T1562.001, T1489, T1587.001.
- Rule/script files: L3-04-wazuh-rules.xml (IDs 103400, 103401, 103410, 103411, 103420, 103430), L3-04-sigma-rules.yml, L3-04-install-vr01.sh, L3-04-Install-VelociraptorClient.ps1, L3-04-install-vr-client-linux.sh, L3-04-artifact-hash-sweep.yaml (Custom.Lab.Generic.HashSweep), L3-04-artifact-linux-authlog.yaml (Custom.Lab.Linux.AuthLogSearch), L3-04-devsync.yar, L3-04-hunt-pack.vql, L3-04-collector-spec.yaml, L3-04-run-hayabusa.sh, L3-04-merge-timeline.py, L3-04-scope-matrix.py, L3-04-scope-findings-sample.csv, L3-04-Invoke-IncidentSeed.ps1 (trace-only), L3-04-incident-seed-linux.sh (trace-only).
- Addresses introduced: VR01 10.10.10.45 (VM 145). DNS zone l304lab.test on DC01 -> sync/hr-portal 10.10.99.5 (scenario, removed in cleanup).
- Scenario/evidence to keep consistent: ticket T-2141, 2027-06-17; beacon devsync.cmd (Windows, %LOCALAPPDATA%\DeviceSync) + devsync.sh (Linux, ~/.config/devsync); task \DeviceSyncHealth every 10 min; C2 sync.l304lab.test -> 10.10.99.5; UA "DeviceSync/2.1 (+health)"; affected WS02->WS01->SRV-LNX01, DC01 targeted-not-compromised.
- Left out (defensive scope): the weaponised lateral chain itself (MotW .lnk auto-run, remote C$ copy, remote task creation, credential theft). Seeds are trace-only; the chain is described in telemetry terms only (section 4.1).
- Uncertain details: see L3-04 section 10.4 (config wizard wording, user-add role names, .deb/MSI repack exact names, KapeFiles vs Triage.Targets artifact name, hunt-result column names, Hayabusa alias acceptance, Wazuh parents 60009/80700 INFERRED, Python scripts not executed).

## Chapter index (generated by tools\update-index.ps1; do not edit by hand)
<!-- INDEX:START -->

<!-- INDEX:END -->

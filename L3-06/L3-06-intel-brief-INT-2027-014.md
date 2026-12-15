# TLP:AMBER

**INT-2027-014**  ·  2027-07-14 13:20 UTC  ·  Lab scenario, chapter L3-06 (constructed; VendorX, VX-217 and all indicators are fictional)

| To | From | Answers | Valid until |
|---|---|---|---|
| IT manager, board | SOC (Tier 3) | RFI INT-2027-014 (links PIR-01, PIR-04) | 2027-08-13 or a new VX-217 report |

TLP:AMBER: share inside the company and with the board only. Sharing with the insurer or legal counsel is the IT manager's decision.

## BLUF

We were very likely hit by this campaign's tool on 17 June (incident T-2141, contained the same day).
We see no sign that the attackers are active in our network now, but we cannot rule it out fully (gaps below).

## Key judgements

| # | Judgement | Likelihood | Confidence |
|---|---|---|---|
| J1 | The tool in T-2141 is the "DeviceSync" tool in VendorX's report | almost certain (95-99%) | high |
| J2 | T-2141 was part of the same campaign (VX-217) | likely (55-80%) | moderate |
| J3 | The attackers are active in our network now | unlikely (20-45%) | moderate |
| J4 | We will be targeted again in the next 30 days | likely (55-80%) | moderate |

J2: same tool, lure and methods; different servers, which the report says is normal for this group.
The only evidence that separates "same group" from "someone else using the same tool" is a vendor claim that the tool is not sold publicly. That is why confidence stays moderate.

## Why it matters to us

Our profile matches the targets (regional distribution company, on-prem Exchange).
The mid-year bonus period, which the lures use, is now.
A newer version of the tool (June) is not yet covered by our detection.

## Evidence (summary)

- 5 identical tool markers between the report and T-2141 (our threat-intel platform matched them automatically).
- No report servers or files in our logs: 21 days of raw events, 90 days of alerts, network logs since 29 May.
- No tool files or tasks on 5 of 6 servers and workstations (fleet scan today, 10:30-11:30).

## Recommended actions

| # | Action | Owner | Due |
|---|---|---|---|
| A1 | New detections for the June version | SOC | 2027-07-15 |
| A2 | Disable password logins on Linux servers. This is how the attackers moved in June | IT | 2027-07-21 |
| A3 | Extend endpoint visibility to the mail server | IT, SOC | 2027-07-21 |
| A5 | HR warning about bonus e-mails before payment | HR, IT | 2027-07-16 |
| A6 | Decide raw-log retention (21 days today) with legal | IT manager | 2027-07-30 |
| A7 | Approve sharing anonymised methods with VendorX | IT manager | on approval |

## Gaps and limits

The mail server has no endpoint agent.
The SIEM has no rule for the Linux variant.
Raw logs older than 23 June are gone, so the June incident is known only from its case file and 90 days of alerts.

## Sources

- VendorX SR-2027-14, 13 Jul 2027 (B: usually reliable; claims rated 2-4).
- Two news items repeat VendorX and are not independent.
- Our incident T-2141 and our own logs (A1).

Appendix (technical team only, TLP:AMBER): IOC list and queries in `/cases/INT-2027-014/`.

---

## Internal notes (not sent; for the SOC ticket)

| Item | Note |
|---|---|
| A4 | Wazuh or auditd rule for new user crontab and `curl` with a fixed user-agent on Linux. SOC (detection), 2027-07-28 |
| A8 | Review this brief after 30 days or on a new VX-217 report. SOC (CTI), 2027-08-13 |
| MISP | Events 2533 (T-2141, distribution 0, tlp:amber+strict), 2541 (VendorX, 20 attributes). Sighting type 1 (false positive) on `www.msftconnecttest.com` in 2541 |
| Coverage | archives from 2027-06-23, alerts from 2027-04-15, Zeek from 2027-05-29, Velociraptor hunts H.L306A/B/C 5 of 6 hosts (EX01 not covered) |
| Register | Feedback line for INT-2027-014 in `L3-06-pir-register.csv` after the board meeting |

# TLP:AMBER

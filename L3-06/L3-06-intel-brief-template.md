# Intel brief template (L3-06)

> One page. Write the BLUF first and the rest after it. Delete every line in `> ...` before sending.
> No IPs, hashes, host names or user names in the main text. They go in the technical appendix, with its own TLP.

---

**TLP:<CLEAR | GREEN | AMBER | AMBER+STRICT | RED>**  ·  **INT-YYYY-NNN**  ·  YYYY-MM-DD HH:MM UTC

| To | From | Answers | Valid until |
|---|---|---|---|
| <consumer, e.g. IT manager, board> | SOC (Tier 3 / CTI) | <RFI or PIR id, e.g. RFI INT-YYYY-NNN, PIR-01> | <date> or <event that makes it stale> |

## BLUF

> Two sentences. Answer the question that was asked, in the consumer's words. Not stronger than the key judgements.

<What happened / what is true for us.> <What we recommend or what decision is needed.>

## Key judgements

> One line each. Likelihood with the ICD 203 phrase AND its range. Confidence separately (low / moderate / high) with a short reason.

| # | Judgement | Likelihood | Confidence | Main reason |
|---|---|---|---|---|
| J1 | <statement> | <almost certain (95-99%)> | <high> | <one line> |
| J2 | <statement> | <likely (55-80%)> | <moderate> | <one line> |
| J3 | <statement> | <unlikely (20-45%)> | <moderate> | <one line> |

## Why it matters to us

> Relevance, not a summary of the source. Profile match, exposure, timing, what our controls do and do not cover.

<two to four lines>

## Evidence (summary)

> What was checked, where, and the coverage window of each check. "No sign" always comes with "in which data, since when".

- <check 1>: <result>, <window>
- <check 2>: <result>, <window>
- <check 3>: <result>, <window>

## Recommended actions

> Each action has an owner and a due date. Only actions the consumer must know or decide; internal SOC tasks go in the ticket.

| # | Action | Owner | Due |
|---|---|---|---|
| A1 | <action> | <team or role> | <date> |
| A2 | <action> | <team or role> | <date> |
| A3 | <decision needed from the consumer> | <consumer> | <date> |

## Gaps and limits

> From tool output, not from memory: coverage lines, hosts without agents, missing rules, retention.

<two to four lines>

## Sources

> Each source with its Admiralty rating; claims rated separately where it matters. Say when two sources are really one (circular reporting).

- <source 1>, <date> (<A-F>: <reliability words>; claims rated <1-6>)
- <source 2>, <date> (<rating>; <independent / repeats source 1>)
- Our own telemetry and case <id> (<rating>)

Technical appendix (technical team only, <TLP>): <case path>

**TLP:<same as header>**

---

## Estimative language (ICD 203, 2015 table)

| Phrase | Alternative | Range |
|---|---|---|
| almost no chance | remote | 01-05% |
| very unlikely | highly improbable | 05-20% |
| unlikely | improbable | 20-45% |
| roughly even chance | roughly even odds | 45-55% |
| likely | probable | 55-80% |
| very likely | highly probable | 80-95% |
| almost certain | nearly certain | 95-99% |

Confidence is about the evidence and the analysis (sources, gaps, assumptions), not about the probability.
"Likely, with moderate confidence" is correct. "Highly confident it is likely" mixes the two.

## Checklist before sending

| Check | Done |
|---|---|
| BLUF answers the question in two sentences | ☐ |
| Every judgement has likelihood + range and confidence, separately | ☐ |
| Every "no sign" has a data source and a window | ☐ |
| Every action has an owner and a due date | ☐ |
| Gaps come from tool output | ☐ |
| Every source has an Admiralty rating; circular reporting marked | ☐ |
| No internal IPs, hashes, host or user names in the main text | ☐ |
| TLP in header and footer, matching the audience | ☐ |
| Validity date or the event that makes it stale | ☐ |
| Logged in `L3-06-pir-register.csv` with a feedback line to fill later | ☐ |

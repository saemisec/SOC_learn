# Execution claims table : template

Chapter L2-02, section 4.3. One table per question of the form "did X run, when, under which account".
Fill it before you write a single sentence of the report. The report sentences are generated from this table, never the other way round.

Classification: CONFIDENTIAL. The table holds user names, paths and times of a named employee.
Keep it in the case folder (`C:\Cases\<case>\notes\`), not in mail or chat.

## Header

| Field | Value |
|---|---|
| Case / ticket | INC-YYYY-NNN / T-NNNN |
| Host, OS build | e.g. WS01, Windows 11 24H2 build 26100 |
| Question (verbatim from the requester) | – |
| Requester and purpose | e.g. legal, possible disciplinary decision |
| Evidence items used | E-NNN, E-NNN |
| Tool versions | PECmd x.y, AmcacheParser x.y, ... (from parse-log.txt) |
| Time zone of every time below | UTC |
| Prepared by / reviewed by | – / – |

## Claims

Confidence scale:
- High: at least two artifacts with independent writing mechanisms agree, and nothing contradicts them.
- Medium: one strong artifact, or an inference from several artifacts that do not record the fact directly.
- Low: one weak or indirect artifact.
- Not established: no artifact can answer it (e.g. the person at the keyboard).

| # | Claim (one fact only) | Artifact and file (CSV, row or key) | What the timestamp means | Independent mechanisms (count and names) | Contradicting or missing evidence | Confidence | What would raise or lower it |
|---|---|---|---|---|---|---|---|
| C1 | The file existed at <path> from <t1> to <t2> | $MFT entry, USN rows, Amcache | $SI/$FN created, USN FileCreate/FileDelete, key last write | – | – | – | – |
| C2 | The file is <identity> (hash, product) | Amcache SHA1, reference hash | – | – | – | – | – |
| C3 | It executed N times, at <times> | Prefetch, USN (.pf create), PCA, UserAssist, network | run times inside .pf, NTFS time, Explorer launch | – | – | – | – |
| C4 | Run at <t> was in the session of account <A> | UserAssist (NTUSER of A), BAM (SID of A), SRUM | value data time, BAM last activity, SRUM interval end | – | – | – | – |
| C5 | ... | – | – | – | – | – | – |
| Cn | Person at the keyboard | none on disk | – | – | – | Not established | interviews, badge, CCTV, who knows the password |

## Absences checked

Write every artifact you looked at that had NO entry, and why that absence does or does not matter.

| Artifact | Result | Why absent (known cause) | Weight |
|---|---|---|---|
| Shimcache | no entry | collected from a running host; on-disk cache is from the last shutdown | none |
| LNK / Recent | no entry for the .exe | executables do not create Recent LNK files | none |
| PCA | one entry, not two | PCA records Explorer launches only | supports "second run not from Explorer" |
| SRUM | – | – | – |

## Anti-forensics seen

| Time (UTC) | What | Artifact that shows it | Artifacts it destroyed or made unreliable |
|---|---|---|---|
| – | e.g. Security log cleared (1102) | Security.evtx, Prefetch WEVTUTIL.EXE | 4624/4648/4800 before that time |

## Report sentences

One sentence per claim, in the client's language, with the evidence ID and the confidence word.
Then one paragraph "Not established" and one paragraph "Limits".
Check every time in the sentences against this table before sending.

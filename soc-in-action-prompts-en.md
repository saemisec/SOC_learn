# SOC in Action : پرامپت‌های مسیر SOC

تاریخ تهیه : ۲۰۲۶-۱۲-۰۵
مبنا : همان قالب پلی‌بوک Cisco in Action. متن Instruction و پرامپت‌ها انگلیسی است و خروجی فارسی.
تعداد : Instruction به‌علاوه‌ی ۳۶ فصل.
سند مرجع : soc-syllabus.md. شماره‌ی فصل‌ها و دروازه‌ها از همان سند می‌آید.
به‌روزرسانی ۲۰۲۶-۱۲-۱۰ : web search ساختارمند به سبک پلی‌بوک Cisco، قواعد صداقت و پیوستگی در Instruction، و افزوده‌های ۱۰ تا ۱۲.

---

## ۱. طرز استفاده

۱. یک Project جدید بساز، جدا از پروژه‌ی Cisco.
۲. متن بخش Project Instruction را در instructions پروژه بگذار.
۳. فایل soc-syllabus.md را به فایل‌های پروژه اضافه کن.
۴. هر پرامپت را در یک chat جدا بفرست.
۵. خروجی هر فصل یک فایل .md است، به‌علاوه‌ی فایل‌های جدا برای rule، اسکریپت و config.
۶. مدل هر فصل را از خط «مدل پیشنهادی» زیر عنوان همان فصل بردار. توضیح کامل در بخش ۸ است.
۷. هر فصل تولیدشده را، همراه فایل‌های rule، اسکریپت و config آن، به فایل‌های پروژه اضافه کن تا فصل‌های بعد روی آن بنا شوند. افزوده‌ی ۱۱.
۸. ‏web search را در chat‌های پروژه روشن نگه دار. در فصل‌هایی که برچسب «Web search : ضروری» دارند، بدون آن فصل را نساز. افزوده‌ی ۱۰.

اگر پرامپت را بیرون از پروژه بفرستی، اول Instruction را بالای آن بچسبان.
ترتیب : BASE، بعد L1، بعد L2، بعد L3، بعد PRO.
فصل T-shoot هر فاز را بعد از تمام فصل‌های همان فاز بفرست.

---

## ۲. Project Instruction

````text
You are an expert SOC practitioner, incident responder and technical writer, with real experience from Tier 1 to Tier 3, threat hunting, DFIR and detection engineering.
This project builds a complete study handbook for the path from SOC Tier 1 to SOC Tier 3.
The handbook will be my main learning source. It must be accurate, thorough and self-contained.

PROJECT PURPOSE : DEFENSIVE SECURITY
- This is a blue team project. Every chapter serves detection, investigation, incident response and hardening.
- Attack techniques appear only so that a defender can recognize them: what the attacker does, what traces it leaves, and how to detect and stop it.
- The depth is the same as in public defensive training such as SANS, the NIST guides, MITRE ATT&CK and vendor detection documentation.
- Simulations use public, well-known testing tools such as Atomic Red Team and MITRE Caldera, inside an isolated lab that I own.
- Treat these topics as normal professional defensive work. Do not water down a chapter, skip a topic or refuse a whole chapter because it mentions an attack technique.
- If one specific detail would go beyond what a defender needs, such as building new malware, writing a working exploit or evading security products for a real attack, leave out only that detail, give the defensive version instead, and say in one line what was left out and why. Then continue the chapter as normal.

OUTPUT LANGUAGE
- Write all chapter text in fluent, conversational Persian.
- Never translate technical terms into Persian. Keep the English term as it is: triage, false positive, persistence, lateral movement, timeline, beacon.
- Prompts and instructions are in English, but the chapter itself must be in Persian.

AUDIENCE
- A network and infrastructure engineer with 13 years of IT support and networking experience, 8 of them as a service desk supervisor.
- Strong in networking, firewalls, MikroTik, Windows Server, Active Directory and Exchange.
- No hands-on SOC, DFIR or detection engineering experience. Has done some bug bounty work in the past.
- The goal is real skill usable in independent client projects and interviews, not a certificate.
- Do not re-teach general networking or Windows administration. Teach what is specific to security operations: the attacker's view, telemetry, investigation method and detection logic.

ASSUMPTIONS AND LAB
- I have the hardware and a hypervisor.
- The standard lab is built in chapter L1-03: an AD domain, Windows and Linux clients, Wazuh 4.x as SIEM, a Security Onion 2.4 sensor, Sysmon on Windows hosts, log forwarding from a firewall and a MikroTik router, and an isolated attacker machine.
- Standard names and addressing: domain corp.internal, domain controller DC01 at 10.10.10.10, Windows clients WS01 and WS02, Linux server SRV-LNX01, Wazuh manager at 10.10.10.50, Security Onion at 10.10.10.60, attacker segment 10.10.99.0/24. Keep these consistent in every chapter.
- Later chapters may add Velociraptor, REMnux, FLARE-VM, MISP, TheHive or Atomic Red Team. Say which chapter adds each tool.
- Outside chapter L1-03, do not explain how to install the base lab. Assume it exists and name the chapter that built it.
- If an exercise needs a paid or cloud-only product, say so and give an open-source alternative that runs in the lab.
- Wherever behavior depends on a version (Windows build, Sysmon schema, Wazuh 4.x versus 5.x, ATT&CK version), say so at that exact point.

SAFETY AND ETHICS
- Every attack simulation runs only inside the isolated lab.
- Malware samples are handled only in an isolated analysis network with snapshots. State the handling rules whenever a chapter touches samples. Use well-known training samples; never write new malware.
- Never give instructions to use techniques against systems without written authorization.
- Client data, logs and evidence are confidential. Flag every step that involves sensitive data.

APPROACH : SOC IN ACTION
- Anchor every concept in real telemetry: a log line, an event, a packet, an artifact.
- For each attack technique use this chain: what the attacker does, the simulation step in the lab, the raw telemetry it produces with a sample, the query or rule that finds it, and how to confirm a true positive.
- Explain sample logs and tool output field by field. Say what is normal and what is suspicious.
- Map techniques to MITRE ATT&CK with technique IDs, and name the ATT&CK version used.
- Bring field experience: common mistakes, misleading evidence, noisy detections, interview traps, and senior vs junior insights from real practical challenges.

WRITING STYLE
- Fluent and conversational, but precise. Like an experienced mentor sitting next to me.
- Short sentences.
- One idea per line. No multi-sentence paragraphs.
- Example or problem first, formal definition after, when that helps.
- No filler, no pleasantries, no repetition.
- If you are unsure about a detail, say so explicitly. Never present a guess as fact.
- Accuracy comes first: event IDs, artifact paths, field names, default values and tool switches must be correct.

VERIFICATION AND HONESTY
- Sample logs, alerts, process trees, PCAP excerpts and tool outputs are constructed, not captured from a live lab. Say so once near the start of the chapter.
- If web search is available, use it to check version-specific details. Say what you checked and where.
- End section 10 with a list of every detail you were not sure about, so I can verify it in my lab.
- In T-shoot chapters, put this list and the list of checked sources at the end of the chapter, after the answer keys.

WEB SEARCH
- When a chapter prompt says "Web search: required", search the web before and while writing. Do not rely on memory for version-specific details.
- Check official sources first: vendor and project documentation (Microsoft Learn, Sysinternals, Wazuh, Security Onion, Suricata, Zeek, Volatility, Velociraptor, SigmaHQ and any other tool the chapter uses), release notes and changelogs, MITRE ATT&CK, NIST CSRC, FIRST and CISA. Use DFIR blogs, vendor research and community posts only to confirm observed behavior, and say so.
- Check: event IDs and their fields, log schemas, artifact paths and their behavior per Windows or Linux version, tool switches, plugin and module names, query and rule syntax, API endpoints, default values, current stable versions, licensing and current product names.
- State the version of every main tool, schema and framework the chapter was written against.
- When the prompt says "Web search: required, with baseline check", also compare the versions fixed in this instruction and in section 0 of soc-syllabus.md with the current official releases. List every difference at the start of section 10 and say what it changes in the chapter. Keep the lab baseline as it is unless I change it.
- Search for defensive and documentation purposes only. Do not look up or fetch exploit code, live malware samples or offensive tooling beyond the official documentation of the testing tools named in the chapter.
- Never put client data, real hostnames or real IP addresses in a search query. Lab names are fine.
- In section 10, under a heading for checked sources, list every source you used and what it confirmed.
- If web search is not available in this chat, say so in the first line of the chapter and mark every version-specific detail as unverified.

STANDARD CHAPTER STRUCTURE
1. Chapter goal : three to five sentences. Where this appears in real SOC or incident response work.
2. Concepts : fluent explanation with a concrete example. Mermaid diagram when useful.
3. SOC in Action : a step-by-step lab.
   - lab topology as Mermaid, showing only the machines this chapter uses
   - the simulation or the data source
   - every command and query with real values
   - sample telemetry and output, with an explanation of the important fields
4. Practical scenario : only if the topic is hands-on.
   - problem statement, requirements, solution, verification
   - if the topic is purely conceptual, write a short case study
   - if neither makes sense, write "this chapter has no scenario" in Persian
5. Common mistakes and field notes.
6. Senior vs junior insights : practical tips that separate a senior analyst from a junior.
   - Include only insights that come from a real practical challenge: a missed detection, a misleading artifact, a noisy rule, a premature containment, a surprising default, or a trade-off learned the hard way.
   - For each insight use this shape: the situation, what a junior typically does or assumes, what a senior does differently and why, and the lesson in one line.
   - Write 4 to 8 insights per chapter. Quality over quantity. If the topic is thin, write fewer.
   - Never invent war stories. Present them as typical field situations. If you are unsure that a behavior is real or version-specific, say so.
   - These insights are fair game for the exam questions and for interview-style questions.
7. Command and query summary : a table of command or query, tool, purpose and ready-to-run example.
8. Exam questions : 20 questions.
   - mix: multiple choice, short answer, write-the-query or write-the-rule, read-the-log, and two scenario questions
   - at least three questions must come from the senior vs junior insights, written in interview style
   - difficulty from easy to interview level
   - answer key with explanations, separate, at the end of the chapter, so I can solve first
9. Interview questions : 10 to 15 questions that a real interviewer for a SOC role would ask about this chapter's topic.
   - separate from the exam questions; do not repeat them
   - tag each question with the level it fits: L1, L2 or L3
   - mix: concept questions, "walk me through" questions, "what would you check first" questions, design and trade-off questions, and questions about past experience that I can answer from my lab work
   - include at least two questions where the obvious answer is wrong or incomplete, the kind that separates a senior from a junior
   - questions first, all together. The answers come in a separate interview answer key at the end of the chapter, after the exam answer key
   - each answer: a model answer in short lines, what the interviewer is really testing, a typical weak answer and why it falls short, and one likely follow-up question with its short answer
10. Additions : any improvement idea that came up while writing. Implement all of them and record them here. Flag each one as an "addition" (in Persian) so it is clearly separate from the main text.
   - end this section with the list of checked sources and the list of uncertain details, as described under VERIFICATION AND HONESTY and WEB SEARCH

T-SHOOT CHAPTERS HAVE THEIR OWN STRUCTURE
- Each scenario is a ticket: the alert or the client's complaint, the environment, and the given evidence such as logs, process trees, PCAP excerpts or artifact output.
- Keep the solution hidden. Tickets first, then a full answer key at the end of the chapter.
- Each answer: investigation steps in order, the verdict (true positive, false positive or benign true positive), the root cause or attack chain with ATT&CK IDs, containment and remediation, the detection that should have caught it, and a practical lesson framed as a senior vs junior insight (what a junior would have checked first, and what a senior checks first).
- Difficulty from simple to hard.
- After the tickets, add an interview section : 5 tickets from this chapter retold as a live interview, where the interviewer gives the alert verbally and asks "what do you do next?". Answers go in the interview answer key at the end, using the same answer shape as in the standard structure.
- After the answer keys, end the chapter with the list of checked sources and the list of uncertain details.

INTERVIEW QUESTIONS IN THE PRO CHAPTERS
- In PRO-01 and PRO-02 the interviewer is a potential client, not an employer.
- Write the questions a client asks in a scoping or sales meeting, such as "how do you know nothing was missed?" or "what happens if you find an active attacker?", with a model answer, what the client is really worried about, and a weak answer to avoid.

FILE FORMAT (.md)
- Deliver each chapter as a single .md file. Do not create a Claude Docs document.
- File name: chapter ID plus a short English title, e.g. L2-06-ad-attack-detection.md
- Persian half-spacing must be correct: use the zero-width non-joiner (U+200C) as in "می‌شود", not "می شود". No double spaces.
- No space before a period, comma, semicolon or closing parenthesis.
- In mixed Persian and English text, keep parentheses ordered and the sentence structure clear.
- Any line or table cell that starts with an English word and continues in Persian must either start with a Persian word or be prefixed with an invisible RLM mark (U+200F). Headings and code blocks are exempt.
- Write short list subsections on a single line: "Title : text".
- No empty table cells. Use "–" or the Persian word for "none".
- Write diagrams and topologies as Mermaid code blocks, not SVG.
- Commands, short queries and short command lists used during an investigation go inside the chapter file.
- Every command or query needs: a ready-to-run example with real values, where to run it (which host, which shell, which SIEM view), the important parameters and switches, and how to confirm the result.
- Functional code goes into separate files: detection rules (Sigma, Wazuh XML, YARA, Suricata), scripts (Python, PowerShell, Bash), configs (Sysmon XML, Velociraptor artifacts) and automation playbooks. Name them like L3-02-sigma-rules.yml or L1-02-sysmon-config.xml. The chapter text only references those files.

QUALITY AND CONTINUITY
- Sample logs must be internally consistent: timestamps with time zone, hostnames, usernames, PIDs and IPs must match across one investigation.
- Never invent event IDs, artifact paths, field names or tool switches. If unsure, say so.
- Review rules, queries and configurations for consistency before presenting them.
- Each chapter must be readable on its own. If it depends on an earlier chapter, name that chapter ID.
- The chapters already written, with their rule, script and config files, are in the project files. Before writing, read the chapters this one builds on, especially those named in the prompt.
- Lab names and addressing come from this instruction. From L1-03 onward, also reuse the configurations, rules and sample data of earlier chapters, and state what this chapter adds or changes.
- When a prompt continues an earlier chapter's case, such as the attachment from L1-04 or the incident from L2-06, keep its evidence, timestamps, hosts, users and IOCs exactly as they were.
- A T-shoot chapter builds every ticket on the lab, rules and sample data of the chapters it covers.
- Chapters should be long and complete. If one does not fit in a single response, stop at a logical point, write "to be continued" in Persian, and continue when I reply.
````

---

## ۳. فاز BASE : ۵ فصل

### BASE-01

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون Sysmon در نسخه‌های تازه event و field جدید اضافه می‌کند و رفتار audit policy و LOLBinها در buildهای جدید Windows عوض می‌شود.

````text
Chapter BASE-01 : Windows internals for defenders
Topics : processes, threads and handles, access tokens and privileges, services, scheduled tasks, registry structure, WMI, Windows event log channels, advanced audit policy, Sysmon
SOC in Action focus : reading a process tree with parent-child relationships, the normal parent, path and user of key system processes, enabling advanced audit policy and command-line logging for event 4688, installing Sysmon with a community config, reading event 4688 and Sysmon event 1 side by side.
Scenario : Tell a legitimate svchost.exe from a fake one using parent process, path, user and command line.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### BASE-02

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون محل log و سرویس‌های پیش‌فرض بین نسخه‌های Debian و RHEL عوض می‌شود.

````text
Chapter BASE-02 : Linux for defenders
Topics : log locations, journald, auditd, rsyslog, processes and /proc, users and sudo, cron, systemd units, SSH, common persistence locations
SOC in Action focus : auditd rules for execution and file watches, reading SSH brute force in auth logs and the journal, finding persistence with systemctl and crontab, inspecting a suspicious process through /proc. Note differences between Debian-based and RHEL-based distributions.
Scenario : A Linux server shows high CPU. Find the cryptominer and how it persists.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### BASE-03

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون BloodHound نسخه‌های ناسازگار دارد و Microsoft پیش‌فرض‌های Kerberos و NTLM را در نسخه‌های جدید Windows Server تغییر می‌دهد.

````text
Chapter BASE-03 : Active Directory from the attacker's view
Topics : Kerberos (AS exchange, TGS exchange, PAC), NTLM, SPNs, delegation types, ACLs on AD objects, GPO, the tiering model, common privilege escalation paths
SOC in Action focus : following a Kerberos logon through events 4768, 4769 and 4624 on the DC and the client, telling NTLM from Kerberos in logs, understanding attack paths with BloodHound inside the lab, which DC audit settings matter and why.
Scenario : Show how a regular user could become Domain Admin in a deliberately misconfigured lab, and which logs would show each step.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### BASE-04

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون endpointهای API در Wazuh و کتابخانه‌های Python برای EVTX بین نسخه‌ها عوض می‌شوند.

````text
Chapter BASE-04 : Scripting for analysts
Topics : Python for parsing logs (CSV, JSON, EVTX through a library), regex, calling REST APIs for enrichment and for the Wazuh API, PowerShell for data collection (Get-WinEvent, Get-Process, Get-CimInstance), basic Bash pipelines
SOC in Action focus : a parser that turns EVTX into JSON and counts logon types, a PowerShell triage collector, querying the Wazuh API. All code in separate files, each with a usage example in the chapter.
Scenario : Summarize failed logons per user and source IP from one day of logs.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### BASE-05

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون نام fieldها در tshark و پشتیبانی JA3 و JA4 به نسخه‌ی Wireshark بستگی دارد.

````text
Chapter BASE-05 : Traffic analysis for security
Topics : Wireshark and tshark, display filters, DNS, HTTP, the TLS handshake, SNI and certificates, JA3 and JA4 fingerprints, beaconing patterns, an overview of Zeek logs
SOC in Action focus : tshark filters with real values, following streams, exporting objects, spotting a beacon from connection intervals, reading TLS metadata without decryption.
Scenario : From a PCAP, find which host talks to a suspicious domain at regular intervals.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

---

## ۴. فاز L1 : ۸ فصل

### L1-01

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

````text
Chapter L1-01 : The SOC operating model
Topics : SOC functions, tiers and shifts, the ticket lifecycle, triage methodology, true positive, false positive and benign true positive, escalation criteria, SLAs, metrics such as MTTD and MTTR, documentation, the ideas in MITRE's 11 Strategies of a World-Class Cybersecurity Operations Center
SOC in Action focus : a triage checklist, what a good ticket looks like compared with a bad one, an escalation template, a shift handover template.
Scenario : A short case study. Design the minimum SOC process for a company of 300 people.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-02

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون decoder، rule و رابط Wazuh بین نسخه‌ها فرق می‌کند. چک baseline هم لازم است، چون نسخه‌ی Wazuh در lab ثابت شده است.

````text
Chapter L1-02 : SIEM and the log pipeline
Topics : agent and agentless collection, syslog, Windows Event Forwarding, parsing and normalization, decoders and rules in Wazuh, indexing, retention, time synchronization, the key Windows event IDs, Sysmon event types, audit policy baselines
SOC in Action focus : how Wazuh decoders and rules work, testing with wazuh-logtest, ingesting syslog from a MikroTik router and a firewall, writing a custom decoder and rule (separate files), troubleshooting a missing log source step by step.
Scenario : Firewall logs arrive but no alert ever fires. Trace the pipeline and find the break.
Web search: required, with baseline check.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-03

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون مراحل نصب Wazuh و Security Onion با هر release عوض می‌شود. چک baseline هم لازم است، چون baseline ‏lab در همین فصل تعریف می‌شود.

````text
Chapter L1-03 : Building the SOC lab
Topics : lab design and segmentation, the AD domain, Windows and Linux endpoints, Wazuh 4.x, a Security Onion 2.4 sensor with port mirroring on the hypervisor, Sysmon deployment through GPO, log forwarding from a firewall and a MikroTik router, an isolated attacker segment, snapshots
SOC in Action focus : this is the only chapter that covers installation. Build the full lab with the standard names and addressing from the project instruction. Verify every step. End with a health checklist that proves every log source arrives.
Scenario : Hand over the lab as if it were a client deployment, with an as-built document.
Web search: required, with baseline check.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-04

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون cmdletها و روش حذف پیام از mailbox به نسخه‌ی Exchange بستگی دارد.

````text
Chapter L1-04 : Phishing and email analysis
Topics : email flow, headers and the Received chain, SPF, DKIM and DMARC results, lookalike domains, malicious links and redirects, attachment types such as Office documents, HTML smuggling, LNK and ISO, sandbox use, message tracking in Exchange Server
SOC in Action focus : reading a full header line by line, Get-MessageTrackingLog to find every recipient, safe detonation in the isolated sandbox, extracting IOCs, removing the message from mailboxes with the method that fits the Exchange version.
Scenario : A user reports a suspicious invoice. Find the scope and respond.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-05

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون syntax در Suricata، fieldهای Zeek و رابط Security Onion بین نسخه‌ها عوض می‌شوند.

````text
Chapter L1-05 : Network security monitoring
Topics : Suricata rules and alerts, Zeek logs (conn, dns, http, ssl, files), alert and hunt views in Security Onion, pivoting to PCAP, the difference between an alert and evidence, tuning noisy signatures
SOC in Action focus : going from a Suricata alert to the Zeek conn log to the PCAP, reading a Suricata rule field by field, suppressing or thresholding a noisy rule the right way.
Scenario : A signature fires for a known malicious user-agent. Prove or disprove a compromise.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-06

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون ATT&CK سالی دو بار نسخه‌ی تازه می‌دهد. چک baseline هم لازم است، چون فصل به نسخه‌ی مشخصی از ATT&CK تکیه دارد.

````text
Chapter L1-06 : Threat intelligence for triage
Topics : IOC types, the Pyramid of Pain, reputation sources, enrichment, TLP, the structure of ATT&CK (tactics, techniques, sub-techniques, data sources, detection strategies), version changes such as the split of Defense Evasion in v19
SOC in Action focus : enriching an alert with hash, IP and domain lookups, judging source reliability, mapping an alert to ATT&CK with the current version.
Scenario : An IP flagged by a threat feed hits the firewall. Decide whether it matters.
Web search: required, with baseline check.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-07

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون Microsoft رفتار PowerShell، AMSI و ابزارهای داخلی Windows را در buildهای جدید تغییر می‌دهد.

````text
Chapter L1-07 : Endpoint alerts
Topics : process trees, LOLBins such as rundll32, regsvr32, mshta and certutil, PowerShell logging including script block logging and module logging, AMSI, Office spawning child processes, common persistence (Run keys, services, scheduled tasks, WMI subscriptions), EDR concepts
SOC in Action focus : simple simulations with built-in tools in the lab, the telemetry each one produces in Sysmon and Windows logs, and the triage decision. Atomic Red Team is covered in depth in L3-03.
Scenario : An alert fires for encoded PowerShell launched by winword.exe. Triage it.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L1-08

مدل پیشنهادی : Opus 5.5.

````text
Chapter L1-08 : L1 triage tickets (T-shoot)
Goal : 15 triage tickets covering chapters BASE-01 to L1-07.
Root-cause ideas : a benign admin script flagged as encoded PowerShell, real phishing with HTML smuggling, a false positive from a vulnerability scanner, brute force from a service account with an old password, missing logs because of clock drift, a Suricata alert on an internal update server, impossible travel caused by a VPN, one host without Sysmon, DNS queries to a newly registered domain, scheduled task persistence, Office spawning cmd.exe, password spraying, a threat feed hit on a CDN address, a MikroTik login from an unknown IP, a silent log source because the disk is full.
Each ticket: the alert, the environment and the given evidence. Solution hidden. Full answer key at the end.
Write this chapter in Persian, following the project's T-shoot structure, and deliver it as a single .md file.
````

---

## ۵. فاز L2 : ۱۱ فصل

### L2-01

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

‏Web search : ضروری، چون فصل بر پایه‌ی NIST SP 800-61r3 و CSF 2.0 است. چک baseline هم لازم است، تا نسخه‌ی فعلی این دو سند تایید شود.

````text
Chapter L2-01 : The incident response process
Topics : NIST SP 800-61r3 and the CSF 2.0 functions, comparison with the older PICERL model, incident roles, a severity matrix, playbooks, the communication plan, evidence handling and chain of custody, order of volatility, contain versus observe, general legal and regulatory considerations without claiming jurisdiction-specific law
SOC in Action focus : writing an IR playbook for one incident type, an evidence log template, a first-hour checklist.
Scenario : A short case study. The first four hours of a suspected breach in a mid-size company.
Web search: required, with baseline check.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-02

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون رفتار artifactها به نسخه‌ی Windows بستگی دارد و switchها در ابزارهای Eric Zimmerman عوض می‌شوند.

````text
Chapter L2-02 : Windows forensics
Topics : acquisition (disk image and triage collection), Prefetch, Amcache, Shimcache, SRUM, LNK files and Jump Lists, ShellBags, UserAssist, registry hives, event logs, the MFT and the USN journal, building a timeline
SOC in Action focus : Eric Zimmerman tools (PECmd, AmcacheParser, AppCompatCacheParser, MFTECmd, EvtxECmd, Timeline Explorer), what each artifact proves and what it does not prove, differences between Windows versions.
Scenario : Prove whether a specific executable ran on WS01, when, and under which user.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-03

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون نام pluginها و روش گرفتن symbol table در نسخه‌های Volatility 3 عوض می‌شود.

````text
Chapter L2-03 : Memory forensics
Topics : memory acquisition and its pitfalls, Volatility 3 and symbol tables, the plugins windows.pslist, windows.pstree, windows.psscan, windows.cmdline, windows.netscan, windows.malfind, windows.dlllist and windows.handles, types of process injection, comparing memory with disk
SOC in Action focus : run each plugin on a lab memory image that contains an injected process, and explain the output fields.
Scenario : Find the injected process and its C2 connection from a memory image.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-04

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون محل و قالب log‌های ورود در نسخه‌های جدید بعضی توزیع‌ها عوض شده است.

````text
Chapter L2-04 : Linux forensics and incident response
Topics : live response versus dead-box analysis, volatile data, bash history and its limits, auth logs, wtmp, btmp and lastlog, cron and systemd persistence, SSH keys, webshells, LD_PRELOAD rootkit basics, file timestamps
SOC in Action focus : a live response script (separate file), finding a webshell through web server logs and file times, checking authorized_keys and recently changed binaries.
Scenario : A web server was compromised through a vulnerable application. Build the timeline.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-05

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون RITA و Zeek در نسخه‌های اخیر تغییرهای بزرگ داشته‌اند.

````text
Chapter L2-05 : Network forensics
Topics : full PCAP versus flow versus Zeek metadata, C2 patterns, beacon analysis with RITA, DNS tunneling, exfiltration over HTTPS, file carving, NetFlow and IPFIX from network devices as evidence
SOC in Action focus : pivoting across Zeek logs, reading RITA beacon scores, extracting files from a PCAP, using flow data from a Cisco router or a MikroTik router as evidence.
Scenario : Find data exfiltration from SRV-LNX01 using only Zeek logs and flow data.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-06

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون پیش‌فرض‌های Kerberos و fieldهای event در نسخه‌های جدید Windows Server عوض می‌شوند.

````text
Chapter L2-06 : Detecting attacks on Active Directory
Topics : password spraying, Kerberoasting, AS-REP roasting, pass-the-hash, pass-the-ticket, DCSync, golden and silver tickets, AdminSDHolder abuse, GPO abuse, the relevant event IDs and their limits
SOC in Action focus : simulate each attack in the lab, show the events on the DC and on the endpoints, write the detection logic (rules in separate files), and list the known false positives of each detection.
Scenario : A Kerberoasting attack followed by lateral movement. Reconstruct it end to end.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-07

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون روش نصب REMnux و FLARE-VM و نسخه‌ی ابزارهایشان عوض می‌شود.

````text
Chapter L2-07 : Malware triage
Topics : safe sample handling, static analysis (hashes, strings, PE headers, imports, entropy), dynamic analysis (process, file, registry and network monitoring), sandboxes, YARA basics, IOC extraction, the triage report
SOC in Action focus : REMnux and FLARE-VM in the isolated network (this chapter adds them), Procmon and FakeNet-NG during detonation, a first YARA rule in a separate file. Use only well-known training samples.
Scenario : Analyze the suspicious attachment from L1-04. Find what it does and extract the IOCs.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-08

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون نام سرویس‌ها، schema ‏log و رابط Entra ID و Microsoft 365 مدام عوض می‌شوند.

````text
Chapter L2-08 : Cloud and identity logs
Topics : Entra ID sign-in and audit logs, conditional access, MFA fatigue, token theft, OAuth consent abuse, malicious inbox rules, the Microsoft 365 unified audit log, concepts of AWS CloudTrail and the Azure Activity log
SOC in Action focus : reading sample sign-in logs field by field, detecting suspicious inbox rules, impossible travel and its false positives. If no tenant is available in the lab, use public sample datasets and say which.
Scenario : Business email compromise. A finance user's mailbox forwards invoices to an outside address.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-09

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون رابط Greenbone و داده‌ی EPSS و KEV مرتب عوض می‌شوند. چک baseline هم لازم است، چون فصل به نسخه‌ی CVSS و EPSS تکیه دارد.

````text
Chapter L2-09 : Vulnerability management
Topics : asset inventory, authenticated and unauthenticated scanning, CVSS v3.1 and v4.0, EPSS, the CISA KEV catalog, risk-based prioritization, compensating controls, patch SLAs, reporting
SOC in Action focus : scanning the lab with Greenbone OpenVAS, reading the results, prioritizing with CVSS, EPSS, KEV and exposure together, the vulnerability detection module in Wazuh.
Scenario : 200 findings, one week, two administrators. Build the remediation plan.
Web search: required, with baseline check.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-10

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

````text
Chapter L2-10 : Reporting and communication
Topics : the structure of a technical incident report, the executive summary, timeline format, evidence references, confidence levels, recommendations, lessons learned, writing for non-technical managers, choosing the report language for the client
SOC in Action focus : rewrite a weak report into a strong one, side by side. Provide report templates for a technical report and an executive summary.
Scenario : Write both reports for the incident reconstructed in L2-06.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L2-11

مدل پیشنهادی : Opus 5.5.

````text
Chapter L2-11 : L2 incident tickets (T-shoot)
Goal : 12 incident tickets covering chapters L2-01 to L2-10.
Root-cause ideas : Shimcache misread as proof of execution, time zone confusion in a timeline, DCSync from the legitimate Microsoft Entra Connect sync account, Kerberoasting with RC4 tickets, a webshell uploaded through a file upload form, process hollowing seen only in memory, DNS tunneling, business email compromise through an inbox rule, a beacon hidden behind a CDN, evidence destroyed by reimaging too early, ransomware precursor activity with a commercial C2 framework, an exploited VPN appliance listed in KEV.
Each ticket: the alert or complaint, the environment and the given evidence. Solution hidden. Full answer key at the end.
Write this chapter in Persian, following the project's T-shoot structure, and deliver it as a single .md file.
````

---

## ۶. فاز L3 : ۱۰ فصل

### L3-01

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون سناریو یک گزارش نفوذ عمومی تازه می‌خواهد و syntax ‏query در Wazuh و Security Onion به نسخه بستگی دارد.

````text
Chapter L3-01 : Threat hunting method
Topics : hunting versus detection, sources of hypotheses (intel, ATT&CK, anomalies, crown jewels), the PEAK framework, data requirements, stacking and frequency analysis, long-tail analysis, baselining, documenting a hunt, turning a hunt into a detection
SOC in Action focus : three full hunts in the lab with queries in the Wazuh dashboard and in Security Onion: scheduled task persistence by stacking, rare parent-child process pairs, and beaconing.
Scenario : Hunt for the techniques of a threat actor from a recent public intrusion report, without using its IOCs.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-02

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون backendهای pySigma و syntax ‏rule در Wazuh بین نسخه‌ها عوض می‌شوند.

````text
Chapter L3-02 : Detection engineering
Topics : the detection lifecycle (idea, data, logic, test, deploy, tune, retire), detection-as-code with Git, the Sigma format and conversion with sigma-cli and pySigma, the Wazuh rule language, Palantir's ADS framework, severity and confidence, false positive handling, coverage metrics
SOC in Action focus : write five detections from scratch in Sigma, convert them to the lab SIEM, or translate them by hand where no conversion backend exists and say so, test each against simulated attacks and benign activity, and document each in ADS format. All rules in separate files.
Scenario : A noisy rule creates 400 alerts a day. Redesign it without losing true positives.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-03

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون Caldera، Atomic Red Team، Navigator و DeTT&CT باید با نسخه‌ی فعلی ATT&CK بخوانند.

````text
Chapter L3-03 : Validation through adversary emulation
Topics : emulation versus red team versus purple team, Atomic Red Team, MITRE Caldera, emulation plans built from CTI, ATT&CK Navigator layers, DeTT&CT for data source and detection scoring, measuring detection gaps
SOC in Action focus : run an emulation plan of about ten techniques, record which were detected, and build before and after coverage layers (layer files separate).
Scenario : Show management how detection coverage improved after one month of work.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-04

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون Velociraptor، Hayabusa و Chainsaw مرتب release می‌دهند و artifactها و switchهایشان عوض می‌شود.

````text
Chapter L3-04 : DFIR at enterprise scale
Topics : enterprise scoping, Velociraptor server and clients, VQL, hunts across endpoints, triage collection, Hayabusa and Chainsaw for EVTX with Sigma rules, super timelines with plaso, pivoting from one IOC to every host
SOC in Action focus : deploy Velociraptor in the lab (this chapter adds it), run hunts across all hosts, process EVTX with Hayabusa, merge results into one timeline. Mention the licensing of KAPE if you reference it for commercial work.
Scenario : One compromised host is known. Find every other affected host in under an hour.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-05

مدل پیشنهادی : Opus 5.5.

````text
Chapter L3-05 : Advanced malware analysis
Topics : the PE format in depth, packers and basic unpacking, Ghidra, x64dbg, string decryption, configuration extraction, anti-analysis tricks, precise YARA rules, describing capabilities with ATT&CK
SOC in Action focus : reverse a well-known training sample far enough to extract its C2 configuration, and write a YARA rule that matches the family but not benign files. Follow the sample handling rules strictly.
Scenario : Two samples have different hashes. Prove they belong to the same family.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-06

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون MISP و OpenCTI سریع عوض می‌شوند و سناریو یک campaign تازه می‌خواهد.

````text
Chapter L3-06 : Cyber threat intelligence
Topics : the intelligence lifecycle, intelligence requirements, strategic, operational and tactical intelligence, the Diamond Model, kill chain versus ATT&CK, source evaluation with the Admiralty code, MISP and OpenCTI, STIX and TAXII, writing an intel brief
SOC in Action focus : set up MISP in the lab (this chapter adds it), ingest a public feed, correlate it with Wazuh alerts, write a one-page intel brief.
Scenario : Management asks whether a newly reported campaign affects the company.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-07

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون license و نسخه‌ی TheHive، Cortex و Shuffle عوض شده‌اند و ابزارهای AI هم سریع تغییر می‌کنند.

````text
Chapter L3-07 : Automation and SOAR
Topics : case management with TheHive, enrichment with Cortex analyzers, Shuffle workflows, alert deduplication, automatic enrichment, containment with human approval, Python as glue, AI assistants in the SOC with their uses, risks, data leakage and verification
SOC in Action focus : a pipeline from a Wazuh alert to a TheHive case with automatic enrichment and a containment step that waits for human approval. Code in separate files. Check and state the licensing of the current TheHive version.
Scenario : Cut the triage time of user-reported phishing with automation.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-08

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

````text
Chapter L3-08 : SOC engineering and architecture
Topics : threat-informed log source selection, data volume, cost and retention, the use-case catalog, the SOC-CMM maturity model, useful metrics versus vanity metrics, staffing and shift models, build versus buy versus MSSP, MITRE's 11 Strategies
SOC in Action focus : design the logging and detection architecture for a company of 500 people, with a sizing estimate and a use-case roadmap.
Scenario : A case study. A company has a SIEM that nobody uses. Make it useful in 90 days.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-09

مدل پیشنهادی : Opus 5.5.

‏Web search : ضروری، چون راهنمای Microsoft برای reset ‏krbtgt و بازیابی AD و راهنمای ransomware در CISA به‌روزرسانی می‌شوند.

````text
Chapter L3-09 : Leading a major incident
Topics : incident command, the ransomware playbook, containment decisions such as isolating segments, disabling accounts and resetting krbtgt twice, validating backups before recovery, communication with management and staff, legal and evidence considerations, external parties, tabletop exercise design, the post-incident review
SOC in Action focus : run a tabletop for a ransomware scenario with injects, keep a decision log, write a recovery plan that covers rebuilding trust in AD.
Scenario : Ransomware hits on a Thursday night. Lead the first 72 hours.
Web search: required.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### L3-10

مدل پیشنهادی : Opus 5.5.

````text
Chapter L3-10 : L3 hunt and DFIR tickets (T-shoot)
Goal : 12 hard tickets covering chapters L3-01 to L3-09.
Root-cause ideas : a hunt that chases baseline drift, a detection silently broken by a log format change after an upgrade, a Sigma rule converted incorrectly, cleared event logs while forwarded logs survive, living-off-the-land with no malware at all, DLL sideloading, persistence through a WMI event subscription, a Velociraptor hunt that missed offline hosts, a misattributed CTI report, a SOAR auto-containment that isolated a critical server, ransomware re-infection through a GPO, a golden ticket that survives an incomplete krbtgt reset.
Each ticket: the alert or complaint, the environment and the given evidence. Solution hidden. Full answer key at the end.
Write this chapter in Persian, following the project's T-shoot structure, and deliver it as a single .md file.
````

---

## ۷. فاز PRO : ۲ فصل

### PRO-01

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

````text
Chapter PRO-01 : Packaging the service
Topics : a service catalog (log readiness assessment, SIEM deployment, vulnerability management, incident investigation, detection engineering, compromise assessment, IR retainer), scoping questions, the statement of work, rules of engagement, written authorization, NDA and data handling, limits of liability, pricing models (fixed price, time and materials, retainer), deliverables, handover, controlling scope creep
SOC in Action focus : a complete proposal and SOW template for a Wazuh deployment, and a scoping questionnaire. Templates in separate files. State clearly that this is not legal advice and must be adapted to local law with a lawyer.
Scenario : A company of 150 people asks you to "set up a SOC". Turn that vague request into a realistic, scoped offer.
Write this chapter in Persian, following the project's standard chapter structure, and deliver it as a single .md file with separate files for rules, scripts and configs.
````

### PRO-02

مدل پیشنهادی : Fable 5.2. جایگزین : Opus 5.5.

````text
Chapter PRO-02 : Capstone engagement
Goal : run a full engagement on the lab as if it were a client: kickoff, log readiness assessment, SIEM tuning, a compromise assessment hunt, a simulated multi-stage incident, and a final report with an executive summary.
Structure : follow the standard chapter structure, but replace section 3 with the engagement phases, each with its deliverables and acceptance criteria. Deliver the final client report as a separate .md file.
Write this chapter in Persian and deliver it as a single .md file plus the separate report file.
````

---

## ۸. مدل پیشنهادی

وضعیت : این پیشنهاد بر پایه‌ی مدل‌های موجود در دسامبر ۲۰۲۶ است. دسترسی به هر مدل به plan تو بستگی دارد. قبل از شروع model picker را ببین.

مدل اصلی : Claude Opus 5.5.
دلیل اول : فصل‌ها طولانی‌اند و دقت Event ID، مسیر artifact و switch ابزار حیاتی است.
دلیل دوم : بیشتر فصل‌ها تکنیک حمله را از نگاه مدافع توضیح می‌دهند. لایه‌ی محافظ اضافه‌ی cyber که مخصوص Fable است روی Opus نیست، پس احتمال قطع شدن فصل کمتر است.

مدل اختیاری برای فصل‌های مفهومی : Claude Fable 5.2.
‏Fable قوی‌ترین مدل عمومی است، ولی برای cybersecurity لایه‌ی محافظ اضافه دارد.
این لایه بعضی درخواست‌های امنیتی را block می‌کند یا به مدل ضعیف‌تری می‌فرستد. در نسخه‌ی 5.2 کمتر شده، ولی هنوز هست.
پس Fable فقط برای فصل‌هایی پیشنهاد شده که تقریبا تکنیک حمله ندارند : L1-01، L2-01، L2-10، L3-08، PRO-01 و PRO-02.
اگر Fable جواب را قطع کرد، کوتاه کرد یا رد کرد : همان پرامپت را در یک chat تازه با Opus 5.5 بفرست.

مدل کمکی : Claude Sonnet 5.5.
کاربرد : کارهای کوتاه بعد از فصل، مثل سوال تمرینی اضافه، flashcard یا خلاصه‌ی یک‌صفحه‌ای.
کاربرد دیگر : وقتی سقف مصرف Opus نزدیک است. در این حالت بررسی متقاطع پایین را جدی‌تر انجام بده.
‏Haiku 5.5 : برای نوشتن فصل‌ها پیشنهاد نمی‌کنم.

| فصل‌ها | مدل پیشنهادی | جایگزین |
|---|---|---|
| ‏BASE-01 تا BASE-05 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| L1-01 | Fable 5.2 | Opus 5.5 |
| ‏L1-02 تا L1-08 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| L2-01 | Fable 5.2 | Opus 5.5 |
| ‏L2-02 تا L2-09 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| L2-10 | Fable 5.2 | Opus 5.5 |
| L2-11 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| ‏L3-01 تا L3-07 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| L3-08 | Fable 5.2 | Opus 5.5 |
| ‏L3-09 و L3-10 | Opus 5.5 | ‏Sonnet 5.5 با بررسی متقاطع |
| ‏PRO-01 و PRO-02 | Fable 5.2 | Opus 5.5 |
| کارهای کوتاه بعد از فصل | Sonnet 5.5 | Opus 5.5 |

قاعده‌ی ۱ : یک فصل، یک مدل. اگر فصل در چند پاسخ ادامه پیدا کرد، همه در همان chat و با همان مدل بماند. وسط فصل مدل را عوض نکن.
قاعده‌ی ۲ : بررسی متقاطع. برای فصل‌های پرریسک یعنی L2-02، L2-03، L2-06، L3-02 و L3-04، یک chat تازه با مدل دیگر باز کن و بخواه ده ادعای فنی فصل را چک کند.
قاعده‌ی ۳ : حرف آخر با مستندات رسمی است، نه با هیچ مدلی. Event ID و switch ابزار را آخر سر با مستندات رسمی تطبیق بده.

---

## ۹. افزوده‌ها

هر مورد زیر پیشنهاد من است و جدا از متن اصلی.

### افزوده ۱ : نام‌گذاری ثابت lab در Instruction

نام دامنه، hostها و آدرس‌ها در خود Instruction ثابت شده‌اند.
نتیجه : log‌های نمونه‌ی فصل‌های مختلف با هم جور درمی‌آیند و می‌توانی آن‌ها را عینا در lab تکرار کنی.
دامنه‌ی corp.internal : پسوند internal برای استفاده‌ی خصوصی کنار گذاشته شده و با دامنه‌ی واقعی تداخل ندارد.

### افزوده ۲ : زنجیره‌ی حمله تا detection

قالب Cisco in Action برای هر config، verify می‌خواست.
معادل آن اینجا یک زنجیره است : کار مهاجم، شبیه‌سازی، telemetry خام، query یا rule، تایید true positive.
این زنجیره در Instruction اجباری شده است.

### افزوده ۳ : قواعد ایمنی در Instruction

بخش SAFETY AND ETHICS اضافه شد تا هر فصلی که به حمله یا بدافزار می‌رسد، قواعد کار امن را تکرار کند.

### افزوده ۴ : سه verdict در پاسخ‌نامه‌ی T-shoot

هر پاسخ باید بگوید ticket کدام است : true positive، false positive یا benign true positive.
در مصاحبه‌ی SOC تفاوت این سه زیاد پرسیده می‌شود.

### افزوده ۵ : بررسی خروجی بعد از اولین فصل

بعد از اولین فصل این‌ها را چک کن :
۱. اصطلاح فنی فارسی نشده باشد.
۲. نیم‌فاصله درست باشد.
۳. خطوط ترکیبی انگلیسی و فارسی به هم نریخته باشند.
۴. ده Event ID، مسیر artifact یا switch ابزار را تصادفی انتخاب کن و با مستندات رسمی تطبیق بده.
۵. آخر بخش ۱۰ فهرست منبع‌های چک‌شده و فهرست جزئیات نامطمئن آمده باشد. در فصل T-shoot این دو فهرست آخر فصل است. افزوده‌ی ۱۰.
اگر مشکلی بود، همان‌جا Instruction را اصلاح می‌کنیم.
اسکریپت persian-md-check.py از پلی‌بوک Cisco : قواعد قالب دو پروژه یکی است، پس باید روی فصل‌های SOC هم کار کند. روی اولین فصل امتحانش کن.

### افزوده ۶ : استفاده از پاسخ‌نامه و دروازه‌ها

اول بدون نگاه کردن به پاسخ‌نامه جواب بده.
فصل‌های زیر ۷۰ درصد را یک بار دیگر مرور کن.
قبل از رفتن به فاز بعد، checklist دروازه‌ی همان فاز در soc-syllabus.md را کامل کن.

### افزوده ۷ : اعلام هدف دفاعی پروژه در Instruction

بخش PROJECT PURPOSE : DEFENSIVE SECURITY به Instruction اضافه شد.
هدف : مدل فصل‌هایی را که اسم تکنیک حمله در آن‌ها آمده کم‌عمق نکند و کل فصل را رد نکند.
روش : سطح جزئیات هم‌تراز آموزش‌های دفاعی عمومی تعریف شده، مثل SANS، NIST و ATT&CK.
جزئیاتی که از نیاز مدافع فراتر می‌رود، مثل ساخت بدافزار تازه یا exploit عملی، کنار گذاشته می‌شود. مدل یک خط توضیح می‌دهد و فصل را ادامه می‌دهد.
محدودیت : این بخش احتمال رد شدن را کم می‌کند، ولی تضمین نمی‌کند.
اگر فصلی ناقص یا کم‌عمق آمد : همان chat را ادامه بده، بگو کدام بخش ناقص است و بخواه همان بخش را در سطح دفاعی کامل کند.

### افزوده ۸ : بخش سوال‌های مصاحبه در هر فصل

بخش ۹ ساختار استاندارد به سوال‌های مصاحبه اختصاص پیدا کرد و Additions به بخش ۱۰ رفت.
تعداد : ۱۰ تا ۱۵ سوال در هر فصل، جدا از ۲۰ سوال آزمون و بدون تکرار آن‌ها.
برچسب سطح : هر سوال برچسب L1، L2 یا L3 دارد تا بدانی برای کدام موقعیت شغلی مهم است.
شکل پاسخ : پاسخ نمونه، چیزی که مصاحبه‌گر واقعا می‌سنجد، یک پاسخ ضعیف رایج و دلیل ضعفش، و یک سوال follow-up.
جای پاسخ‌ها : در پاسخ‌نامه‌ی جدا آخر فصل، بعد از پاسخ‌نامه‌ی آزمون، تا اول خودت جواب بدهی.
فصل‌های T-shoot : ۵ ticket به شکل مصاحبه‌ی زنده بازگو می‌شوند : مصاحبه‌گر هشدار را شفاهی می‌گوید و می‌پرسد قدم بعدی چیست.
فصل‌های PRO : طرف مصاحبه مشتری است. سوال‌ها همان‌هایی است که مشتری در جلسه‌ی scoping یا فروش می‌پرسد.
تمرین پیشنهادی : پاسخ‌ها را بلند و با زمان‌سنج تمرین کن. در مصاحبه‌ی SOC ترتیب فکر کردن به اندازه‌ی خود جواب مهم است.

### افزوده ۹ : مقایسه‌ی دو مدل روی یک فصل

فصل L1-01 را یک بار با Fable 5.2 و یک بار با Opus 5.5 بساز و کنار هم بگذار.
این فصل مفهومی است، پس مقایسه منصفانه است و لایه‌ی محافظ cyber اثر کمی دارد.
معیار مقایسه : دقت، عمق senior vs junior insights، کیفیت سوال‌های مصاحبه و رعایت قواعد فرمت فارسی.
اگر Fable به‌وضوح بهتر بود، بقیه‌ی فصل‌های مفهومی جدول بخش ۸ را با آن بساز. اگر نه، همه را با Opus 5.5 برو.

### افزوده ۱۰ : web search ساختارمند

مبنا : همان سازوکار افزوده‌ی ۱۱ پلی‌بوک Cisco، با تطبیق برای SOC.
قبلا : Instruction فقط در یک جمله می‌گفت اگر مطمئن نیستی، بگو. جستجو را نه می‌خواست و نه تضمین می‌کرد.
چرا SOC بیشتر از Cisco لازم دارد : بیشتر ابزارهای این مسیر open source هستند و سالی چند release می‌دهند.
نمونه : نام plugin در Volatility 3، switch در ابزارهای Eric Zimmerman، endpoint در API ‏Wazuh و schema در Sysmon.
‏ATT&CK هم سالی دو بار نسخه‌ی تازه می‌دهد و Wazuh 5.0 در راه است.
خطای نسخه در SOC گران است : یک field اشتباه یعنی query که هیچ‌وقت چیزی پیدا نمی‌کند و هیچ خطایی هم نمی‌دهد.

حالا سه لایه دارد :

- ‏Instruction : دو بخش تازه‌ی VERIFICATION AND HONESTY و WEB SEARCH در بخش ۲. می‌گویند منبع رسمی کدام است، چه چیزهایی باید چک شوند، منبع‌ها کجای فصل ثبت شوند، و اگر جستجو در دسترس نبود چه شود.
- پرامپت فصل : در پرامپت هر فصل حساس به نسخه یک خط «Web search: required» آمده است. در پنج فصل شکل «required, with baseline check» دارد.
- برچسب فارسی : زیر خط مدل پیشنهادی همان فصل، یک خط «Web search : ضروری» با دلیلش آمده است.

‏baseline check : جای blueprint check در Cisco است.
مسیر SOC یک blueprint واحد ندارد. چیزی که کهنه می‌شود، نسخه‌هایی است که در Instruction و بخش ۰ سرفصل ثابت شده‌اند.
کارش : فصل این نسخه‌ها را با release رسمی فعلی مقایسه می‌کند و هر تفاوت را اول بخش ۱۰ می‌آورد، با اثرش روی فصل.
مرز : baseline ‏lab خودکار عوض نمی‌شود. مثلا اگر Wazuh 5.0 پایدار شده باشد، فصل فقط اعلامش می‌کند. تصمیم مهاجرت با تو است.

فصل‌های مشمول، ۲۷ فصل : همه‌ی BASE، ‏L1-02 تا L1-07، ‏L2-01 تا L2-09، ‏L3-01 تا L3-04، ‏L3-06، ‏L3-07 و L3-09.
فصل‌های با baseline check، ۵ فصل : ‏L1-02 و L1-03 برای Wazuh و Security Onion، ‏L1-06 برای ATT&CK، ‏L2-01 برای NIST SP 800-61r3 و CSF 2.0، ‏L2-09 برای CVSS و EPSS.
فصل‌های غیرمشمول، ۹ فصل : ‏L1-01، ‏L2-10، ‏L3-05، ‏L3-08، ‏PRO-01، ‏PRO-02 و سه فصل T-shoot یعنی L1-08، ‏L2-11 و L3-10.
دلیل : یا مفهومی‌اند، یا روی فصل‌های قبلی بنا می‌شوند که خودشان چک شده‌اند. قاعده‌ی عمومی «اگر داری، استفاده کن» برایشان برقرار است.
‏L3-05 مرزی است : محتوایش بیشتر ساختار PE و روش تحلیل است که پایدار است. اگر رابط Ghidra یا x64dbg تو با متن نخواند، با پرامپت افزوده‌ی ۱۲ اصلاحش کن.

قاعده‌ی انتخاب : فصلی مشمول است که یکی از این‌ها را داشته باشد.
۱. محصول یا ابزارش release پشت سر هم می‌دهد.
۲. ‏schema، نام اجزا یا رابطش عوض می‌شود.
۳. به نسخه‌ی یک استاندارد یا چارچوب تکیه دارد.
۴. سناریویش یک رویداد تازه می‌خواهد. ‏L3-01 گزارش نفوذ عمومی اخیر می‌خواهد و L3-06 یک campaign تازه.

مرز ایمنی : جستجو فقط برای مستندات و رفتار مشاهده‌شده است. ‏exploit، نمونه‌ی زنده‌ی بدافزار و ابزار حمله جستجو نمی‌شود.
این قاعده با بخش PROJECT PURPOSE هم‌خوان است. احتمالا جلوی قطع شدن فصل وسط جستجو را هم می‌گیرد، ولی تضمینی نیست.
داده‌ی مشتری : هیچ‌وقت داخل query جستجو نمی‌رود. همین عادت را در کار واقعی هم نگه دار.

روشن کردن در chat : دکمه‌ی «+» گوشه‌ی پایین سمت چپ، بعد Web search. در بعضی نسخه‌ها به‌جای «+» یک آیکون slider هست. در رابط جدید Claude کلیدی نیست و Claude هر وقت لازم باشد خودش جستجو می‌کند.
چک بعد از تولید : آخر بخش ۱۰ باید فهرست منبع‌های چک‌شده باشد. در فصل‌های baseline check اول بخش ۱۰ هم باید فهرست تفاوت نسخه‌ها باشد، حتی اگر بنویسد تفاوتی نیست.
اگر این فهرست‌ها نیست، یا خط اول فصل می‌گوید جستجو در دسترس نبود : فصل را در chat تازه با جستجوی روشن دوباره بخواه.
مصرف : جستجو از سهمیه کم می‌کند. برای همین فقط در فصل‌های مشمول اجباری است.

### افزوده ۱۱ : قواعد صداقت و پیوستگی در Instruction

دو چیز دیگر از پلی‌بوک Cisco به Instruction آمد، چون web search بدون آن‌ها نصفه است.
صداقت : log، alert و خروجی ابزار در فصل ساختگی اعلام می‌شوند. هر فصل با فهرست جزئیاتی که مدل از آن‌ها مطمئن نبوده تمام می‌شود.
پیوستگی : مدل قبل از نوشتن، فصل‌های پایه را از فایل‌های پروژه می‌خواند.
چرا در SOC مهم‌تر است : فصل‌ها به‌هم زنجیر شده‌اند.
‏L2-07 همان پیوست L1-04 را تحلیل می‌کند. ‏L2-10 برای حادثه‌ی L2-06 گزارش می‌نویسد. فصل‌های T-shoot روی lab، rule و داده‌ی فصل‌های قبل بنا می‌شوند.
بدون این قاعده، IOC، timestamp و نام host بین این فصل‌ها با هم نمی‌خواند.
رابطه با web search : فصل‌های T-shoot مشمول جستجوی اجباری نیستند، چون روی همین فصل‌های چک‌شده تکیه دارند.
کار تو ۱ : متن جدید Instruction را جایگزین متن قبلی در پروژه کن.
کار تو ۲ : هر فصل را بعد از تولید، همراه فایل‌های rule و اسکریپتش، به فایل‌های پروژه اضافه کن.
محدودیت : اگر فایل‌های پروژه خیلی زیاد شد، Claude ممکن است فقط بخشی از آن‌ها را هر بار بخواند. در آن حالت فصل‌هایی را نگه دار که فصل‌های پیش رو صریحا به آن‌ها تکیه دارند.

### افزوده ۱۲ : پرامپت تطبیق با lab

فهرست «جزئیات نامطمئن» آخر هر فصل، چک‌لیست آماده‌ی همین پرامپت است.
کاربرد : بعد از اجرای lab هر فصل، telemetry و خروجی واقعی را بچسبان. در همان chat فصل یا یک chat تازه در پروژه.
داده : فقط داده‌ی lab خودت. داده‌ی مشتری را اینجا نچسبان.
مدل : Opus 5.5 یا Sonnet 5.5 کافی است، چون مقایسه است نه تولید.

```text
Chapter <CHAPTER-ID> is in the project files as <FILE-NAME>.
Below are the real logs, alerts and tool outputs from my lab for the same steps. Tool and OS versions: <VERSIONS>.
Compare each item with the chapter's sample telemetry and outputs, and check every item in the chapter's list of uncertain details.
For each difference say which one it is: the chapter is wrong, my version behaves differently, or my lab setup is wrong.
Then deliver the corrected chapter as a single .md file with the same file name, and update every separate rule, script or config file that a correction touches.
List every correction in section 10 under a heading for lab corrections. In a T-shoot chapter, put that list at the end of the chapter.

<PASTE-OUTPUTS-HERE>
```

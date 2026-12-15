# L1-01 : Ticket template

> قالب خالی ticket برای triage. نمونه‌ی پرشده در بخش 3.6 فصل L1-01 است.
> همه‌ی زمان‌ها به UTC. اگر زمان محلی هم می‌نویسی، offset را کنارش بگذار.
> داده‌ی مشتری محرمانه است. password، token و محتوای شخصی را در ticket نگذار.

```text
Ticket ID        :
Title            : <rule or behaviour> on <host> - <user or source>
Severity         : P1 | P2 | P3 | P4        (initial -> final, with reason if changed)
Status           : New | In Triage | Escalated | Closed
Analyst / shift  :
Alert time (UTC) :
Ack time (UTC)   :
Verdict time(UTC):

1. SUMMARY (one or two lines: who, what, where, when, outcome)

2. ALERT
   Rule ID / name / level :
   Log source             :
   Why it fired           :

3. CONTEXT
   Host   (role, owner, criticality, segment) :
   User   (role, privilege)                   :
   Source / destination                       :
   Approved change or test in this window     : yes (ref) | no | not checked

4. EVIDENCE (each line: UTC time, source, what it shows)
   -
   -
   Queries used (copy-paste ready) :
   -

5. ANALYSIS
   Did the activity really happen :
   Did it succeed                 :
   Scope (other hosts / users)    :
   ATT&CK (version)               :

6. VERDICT
   True Positive | Benign True Positive | False Positive | Undetermined
   Reason in one line :

7. ACTIONS
   Taken (who, when UTC)  :
   Recommended            :
   Escalated to / at      :
   Tuning / root-cause request (for recurring FP or BTP) :

8. NOT CHECKED / OPEN QUESTIONS
   -

9. IOCs
   -
```

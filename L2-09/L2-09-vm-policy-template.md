# L2-09 : Vulnerability management policy and exception template

> قالب یک سیاست vulnerability management برای یک مشتری کوچک تا متوسط، به‌علاوه‌ی فرم استثنا و فرم گزارش ماهانه.
> توضیح هر بند : فصل L2-09 بخش‌های 2.8 تا 2.11. نمونه‌ی پرشده : `L2-09-client-b-remediation-plan.md`.
> عددها (EPSS ‏0.1، CVSS ‏7 و 9، SLA ‏3، 14، 60 و 90 روز) طراحی این کتاب‌اند، نه استاندارد. برای هر مشتری با مالک ریسک او توافق کن و همان را در قرارداد بنویس.
> متن قالب انگلیسی است تا با ticket و ابزار یکی باشد. برای مدیریت فارسی‌زبان همان ساختار را فارسی بنویس.
> طبقه‌بندی هر نسخه‌ی پرشده : CONFIDENTIAL. فهرست آسیب‌پذیری‌های باز یک مشتری، نقشه‌ی حمله به اوست.

## 1. Policy

```text
VULNERABILITY MANAGEMENT POLICY                     <Client>   version <n>   owner <name, role>

1. Scope
   In scope   : every asset in the asset inventory (<system of record>), all networks <list>, cloud tenants <list>.
   Out of scope (with reason and owner) : <list>
   An asset not in the inventory is a finding in itself (category "unknown asset").

2. Roles
   Risk owner (accepts risk, signs exceptions)  : <name, role>       - never the person who must fix it
   Vulnerability manager (scans, prioritizes)   : <name>
   Asset owners (fix within SLA)                : per asset in the inventory
   SOC (monitors exploitation of open items)    : <team>

3. Discovery
   Asset discovery          : weekly, three sources reconciled (directory, agents, network discovery)
   Authenticated scan        : <weekly/monthly>, all servers and workstations; credentials in a vault, scanner
                               account monitored (logon only from the scanner IP, only in the scan window)
   Unauthenticated scan      : monthly from inside; quarterly from outside (Internet view of public IPs)
   Agent-based inventory     : continuous (e.g. Wazuh Vulnerability Detection), where agents exist
   Out-of-band intelligence  : CISA KEV checked every working day; vendor advisories for edge devices

4. Prioritization (first match wins; details: decision table, chapter L2-09 section 2.9)
   NA  not applicable, proven with evidence                    -> close, keep evidence
   P1  KEV and the vulnerable service is reachable from the Internet
   P2  KEV, or Internet-reachable with EPSS >= 0.1 or CVSS >= 9.0
   P3  CVSS >= 7.0 or EPSS >= 0.1
   P4  everything else
   Modifiers: restricted segment and not KEV -1 level; asset criticality 4 +1 level (never into P1).
   Exposure = reachability of the vulnerable service, not of the host. Local vectors (AV:L) need a foothold.

5. Remediation SLA (calendar days from the date the finding is accepted)
   P1   3 days, plus forensic triage if KEV and total-control impact (was it already exploited?)
   P2  14 days
   P3  60 days
   P4  90 days or next maintenance cycle
   Missed SLA -> automatic escalation to the risk owner. Not "auto-accept".

6. Remediation options, in order of preference
   1. Fix (patch, upgrade, configuration change) and verify by rescan (authenticated) or by agent "Solved".
   2. Mitigate (compensating control) + exception with expiry, while the fix is prepared.
   3. Accept (exception) - risk owner signature, compensating control, expiry, review date.
   4. Remove the asset or the service.

7. Verification
   An item is closed only by evidence: authenticated rescan result "Gone", agent status "Solved",
   or a documented configuration check. "Ticket closed by admin" is not evidence.

8. Metrics (monthly)
   Coverage: % of inventory assets scanned authenticated in the period; % of authenticated scans that logged in.
   SLA: % of P1/P2 closed within SLA; median days to remediate per priority.
   Exposure: open KEV items (count and oldest age); Internet-facing open P1/P2.
   Backlog: open items per priority, trend over 6 months; exceptions open and expired.
   Never report "number of vulnerabilities fixed" alone: it rewards fixing easy, irrelevant items.
```

## 2. Exception (risk acceptance) form

```text
EXCEPTION <EXC-YYYY-NNN>                                   TLP:AMBER   status <draft|approved|expired|closed>

Finding(s)          : <finding IDs / fix_id>  <CVE>  <hosts>
Priority / SLA      : <P?>  due <date>
Why not fixed now   : <technical or business reason, one paragraph>
Compensating control: <what exactly, where configured>
How the control is verified : <command, rule, scan or test, and who runs it how often>
Detection while open: <SIEM rule / alert that would show exploitation attempts>
Residual risk       : <one sentence a manager understands>
Expiry              : <date, max 90 days for P1/P2, max 180 days for P3/P4>
Fix plan            : <project, owner, target date>
Requested by        : <name, date>        Approved by (risk owner) : <name, role, date>
Review log          : <date, reviewer, still valid? yes/no, note>
```

## 3. Monthly report skeleton

```text
VULNERABILITY MANAGEMENT REPORT   <Client>   <month>   TLP:AMBER

1. Executive summary (5 lines max)
   - Top risk this month, in business words.
   - KEV items open: <n> (Internet-facing <n>); oldest <days>.
   - SLA performance: P1 <x/y>, P2 <x/y>.
   - Coverage: <n>% of assets scanned with credentials; gaps: <list>.
   - Decisions needed from management: <list>.
2. What changed since last month (delta: new, fixed, still open)
3. Actions for next month (fix_id, owner, due)
4. Exceptions (new, expiring, expired)
5. Coverage and data quality (failed logins of the scanner, unknown assets, stale agents)
Appendix: full finding list (CSV), method and scoring model version, scan configuration.
```

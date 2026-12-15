# L2-07 : Malware triage report template

> همراه فصل L2-07، بخش 2.10. نمونه‌ی پرشده : گزارش T-2104 در بخش 4.3، گام A12.
> قاعده‌ها : همه‌ی URL، دامنه و IP ‏defang. زمان‌ها UTC. هر ادعا یک منبع دارد (static، dynamic، telemetry). بخش 11 هرگز خالی نمی‌ماند.
> طبقه‌بندی پیش‌فرض : TLP:AMBER. گزارش و پیوست‌ها داده‌ی حساس مشتری‌اند.

```text
MALWARE TRIAGE REPORT                                             TLP:<CLEAR|GREEN|AMBER|RED>
Ticket      : <T-xxxx> (linked: <INC / ticket ids>)
Analyst     : <role, date>, <environment: e.g. MAL-NET REMnux v8 VM 170, FLARE-VM VM 171>
Time box    : <static N min, dynamic N min>   Escalated to L3: <yes/no, why>
Sample      : <original file name> (<where it came from>)
SHA256      : <sha256>
Custody     : <source path/host> -> <transfer method> -> <analysis host>. Hash re-verified <where, when>.

1. SUMMARY AND VERDICT
   <MALICIOUS | SUSPICIOUS | BENIGN | UNDETERMINED>. <one sentence why>.
   <3-6 lines: what it does, in order, in plain language>
   <one line: did it happen on a real host? evidence id>

2. SAMPLE IDENTITY (one line per layer)
   <name>   <size> B   sha256 <...>   md5 <...>   <real type by magic bytes>

3. ENVIRONMENT AND LIMITS
   <OS/build, user and integrity, network simulation and its config, how the sample entered (MotW or not)>
   <what the environment could not show>

4. STATIC FINDINGS
   <type, packer, header anomalies, section entropy, imports by capability, strings, layers decoded>
   <what is NOT in the sample (e.g. no credential access in stage 1)>

5. DYNAMIC FINDINGS (<date time UTC>)
   <process tree with PIDs and command lines (defanged)>
   <files written, registry set, network requests, mutexes, services/tasks - and WHO wrote them>

6. ATT&CK (<version>)
   <IDs, observed vs capability-only marked separately>

7. IOCs (defanged; full list <file.csv>)
   <type | value | source | confidence>
   NOT IOCs: <sandbox artefacts, e.g. FakeNet IPs, placeholder downloads>

8. DETECTION
   YARA  : <rule names, positive and negative test result>
   SIEM  : <rule ids, logtest result>
   Hunt  : <queries and result across the environment, time range>

9. ANSWER TO THE REQUESTER
   <restate the question; answer it with a confidence word: confirmed / likely / unlikely / unknown>

10. RECOMMENDATIONS
   <containment, eradication, detection deployment, process changes; owner and date if known>

11. WHAT WE DO NOT KNOW
   <every open question and why it is open (not recovered, not observed, out of time box)>
```

واژه‌های اطمینان را یکسان به کار ببر :

| واژه | یعنی |
|---|---|
| ‏observed | در این تحلیل دیده شد (dynamic یا telemetry) |
| ‏capability | در کد یا static هست، اجرا دیده نشد |
| ‏confirmed | با دو منبع مستقل (مثلاً sandbox و telemetry ‏host) |
| ‏likely / unlikely | استنتاج با دلیل نوشته‌شده |
| ‏unknown | داده نداریم؛ دلیلش در بخش 11 |

چک‌لیست قبل از ارسال :

- [ ] ‏hash نمونه با منبع اصلی مقایسه شد و custody کامل است.
- [ ] همه‌ی URL و IP ‏defang است.
- [ ] هیچ IP یا فایل ساخته‌ی sandbox در IOC‌ها نیست.
- [ ] هر rule تست مثبت و منفی دارد.
- [ ] سؤال درخواست‌کننده در بخش 9 صریح جواب داده شده.
- [ ] بخش 11 پر است.
- [ ] نمونه از هیچ‌جا جز case vault و MAL-NET قابل دسترس نیست، و MAL-NET ‏rollback شد.

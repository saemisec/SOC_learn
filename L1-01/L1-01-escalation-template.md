# L1-01 : Escalation template

> قالب خالی escalate از Tier 1 به Tier 2 یا به incident lead. نمونه‌ی پرشده در بخش 3.7 فصل L1-01 است.
> قاعده : گیرنده باید بدون باز کردن SIEM بفهمد چه شده، چرا مهم است و از او چه می‌خواهی.
> برای P1 اول تلفن بزن، بعد همین متن را بفرست.

```text
ESCALATION  <ticket ID>   <severity>
To / From / Time (UTC) :

1. WHAT HAPPENED (two lines max, facts only)

2. WHY IT MATTERS (asset criticality, privilege, evidence of success)

3. EVIDENCE (UTC time | source | fact)
   -
   -

4. WHAT I CHECKED
   -

5. WHAT I DID NOT CHECK / DO NOT KNOW
   -

6. ACTIONS ALREADY TAKEN (who, when, reversible or not)
   -

7. WHAT I NEED FROM YOU (decision, approval, deeper analysis)
   -

8. RECOMMENDED NEXT STEPS
   -

9. IOCs AND PIVOTS (IP, user, host, hash, query)
   -

Next update due (UTC) :
Contact               :
```

## معیارهای escalate

| وضعیت | به چه کسی | چطور |
|---|---|---|
| ‏True Positive تأییدشده با هر severity | ‏Tier 2 | ‏ticket به‌علاوه‌ی پیام |
| ‏P1 یا هر مورد در فهرست escalate فوری | ‏Tier 2 و incident lead | تلفن، بعد ticket |
| سقف زمان triage تمام شد و verdict نداری | ‏Tier 2 | ‏ticket با verdict موقت Undetermined |
| اقدام لازم خارج از اختیار Tier 1 است | ‏Tier 2 یا SOC lead | ‏ticket با درخواست تأیید |
| داده‌ی شخصی، مالی یا الزام قانونی درگیر است | ‏SOC lead | تلفن، بعد ticket |

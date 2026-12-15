# L2-01 : Incident communication templates

> چهار قالب پیام برای یک حادثه : اعلام، به‌روزرسانی، اطلاع به مدیریت و حقوقی، بستن.
> نمونه‌ی پرشده : بخش 3.10 فصل L2-01.
> قاعده‌ی اول : هر پیام سه چیز را جدا می‌کند : آنچه می‌دانیم، آنچه نمی‌دانیم، آنچه حدس می‌زنیم.
> قاعده‌ی دوم : پیام را از کانالی بفرست که مهاجم نمی‌خواند.
> قاعده‌ی سوم : هر پیام یک برچسب TLP دارد (L1-06 بخش 2.10). پیش‌فرض حادثه‌ی باز : TLP:AMBER+STRICT.
> متن قالب‌ها انگلیسی است تا با ticket و ابزار یکی باشد. برای مدیریت فارسی‌زبان همان ساختار را فارسی بنویس.

## قالب 1 : اعلام حادثه

```text
INCIDENT DECLARED   <INC ID>   <severity>   TLP:AMBER+STRICT
Declared (UTC) : <time> by <incident lead>
Channel        : <where updates will be posted>

WHAT WE KNOW (facts with time and source)
 -
WHAT WE DO NOT KNOW YET
 -
ACTIONS TAKEN SO FAR (who, when, reversible?)
 -
WHAT WE NEED FROM YOU
 -
DO NOT : reboot, reimage, reset passwords or contact the affected user by email without the incident lead.
Next update (UTC) : <time>
```

## قالب 2 : به‌روزرسانی دوره‌ای

```text
UPDATE #<n>   <INC ID>   <severity, changed or unchanged>   TLP:AMBER+STRICT
Time (UTC) : <time>

STATUS   : investigating | contained | eradicating | recovering | monitoring
SCOPE    : hosts <list> | accounts <list> | data <known / unknown>
NEW SINCE LAST UPDATE
 -
STILL UNKNOWN
 -
DECISIONS NEEDED (owner, deadline)
 -
Next update (UTC) : <time>
```

## قالب 3 : اطلاع به مدیریت و حقوقی

```text
MANAGEMENT NOTICE   <INC ID>   TLP:AMBER+STRICT
Time (UTC) : <time>

1. In one sentence, what happened, in business terms.
2. What is affected : systems, services, and the kind of data that may be involved
   (personal, financial, contractual). Say "may" unless it is confirmed.
3. When we became aware (UTC) : <time>.  This time matters for notification deadlines.
4. What is contained and what is not.
5. What we do not know, and when we expect to know.
6. Decisions we need : external notification, regulator, insurer, law enforcement, customers.
   These decisions belong to management and legal counsel, not to the SOC.
7. Next briefing (UTC) : <time>.
```

## قالب 4 : بستن

```text
INCIDENT CLOSED   <INC ID>   final severity <Px>   TLP:AMBER
Closed (UTC) : <time> by <incident lead>

SUMMARY (five lines max)
TIMELINE : first activity <time> | detected <time> | declared <time> | contained <time> | recovered <time>
ROOT CAUSE : <known / not determined, and why>
SCOPE AT CLOSE : hosts, accounts, data
EVIDENCE : <n> items, verified <time>, retention until <date>
OPEN ACTIONS : <action | owner | due date>
LESSONS-LEARNED MEETING : <date>
```

## فهرست تماس

این جدول قبل از حادثه پر می‌شود، نه وسط آن. یک نسخه‌ی کاغذی هم نگه دار.

| نقش | نام | تلفن | کانال جایگزین | جانشین |
|---|---|---|---|---|
| ‏incident lead | ____ | ____ | ____ | ____ |
| مدیر IT | ____ | ____ | ____ | ____ |
| مدیریت ارشد | ____ | ____ | ____ | ____ |
| مشاور حقوقی | ____ | ____ | ____ | ____ |
| روابط عمومی | ____ | ____ | ____ | ____ |
| منابع انسانی | ____ | ____ | ____ | ____ |
| ‏ISP، ‏MSSP، بیمه‌گر | ____ | ____ | ____ | ____ |

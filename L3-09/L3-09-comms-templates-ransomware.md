# L3-09 : قالب‌های ارتباطی ransomware و حادثه‌ی بزرگ

> مکمل `L2-01-comms-templates.md`. آن چهار قالب (اعلام، به‌روزرسانی، اطلاع به مدیریت و حقوقی، بستن) سر جایشان هستند. این‌جا قالب‌هایی است که فقط حادثه‌ی بزرگ لازم دارد.
> نمونه‌ی پرشده : بخش 4 فصل L3-09، حادثه‌ی INC-2027-012.
> قاعده‌ی اول : پیام بیرونی، پیام به کارکنان و هر جمله درباره‌ی داده‌ی شخصی، قبل از ارسال از حقوقی می‌گذرد.
> قاعده‌ی دوم : کانال. وقتی AD در دست مهاجم است، mail و چت دامنه را خوانده‌شده فرض کن.
> قاعده‌ی سوم : سه ستون. می‌دانیم، نمی‌دانیم، بعدی کی. حدس را در ستون اول ننویس.
> قالب‌های فنی و مدیریتی انگلیسی‌اند تا با ticket یکی باشند. پیام کارکنان و اسکریپت service desk فارسی‌اند چون مخاطبشان فارسی‌زبان است.
> من وکیل نیستم. هیچ متنی در این فایل مشاوره‌ی حقوقی نیست.

## قالب 5 : اولین تماس IC با مدیریت ارشد (تلفن، حداکثر 5 دقیقه)

```text
INC <ID>  P1  TLP:AMBER+STRICT   call at <UTC> / <local>
1. WHAT HAPPENED (one sentence): files on <systems> are being encrypted; we treat it as a ransomware attack.
2. WHAT WE DID: <stopped/paused systems>, <cut external connections>. Business effect: <what does not work now>.
3. WHAT WE KNOW:   - ...  (max 3, each with time and source)
4. WHAT WE DO NOT KNOW YET: whether data was copied out; how they got in; how many systems.
5. WHAT I NEED FROM YOU NOW: <decision, e.g. accept full outage until morning> / <call legal counsel> / <find the insurance policy>.
6. DO NOT: discuss on email or company chat; contact the attacker; promise anything to customers.
7. NEXT CALL: <UTC> / <local>, even if nothing new.
```

## قالب 6 : به‌روزرسانی دوره‌ای مدیریت (battle rhythm)

```text
INC <ID>  UPDATE #<n>  <UTC>  TLP:AMBER+STRICT   decision log: <entries>, last hash <16 hex>, verify OK
STATUS    : <containment / scoping / recovery>   severity P1 since <UTC>
BUSINESS  : what works / what does not / expected next milestone (with confidence: high, medium, low)
FACTS (new since last update)
 -
OPEN QUESTIONS
 -
DECISIONS NEEDED FROM MANAGEMENT (with deadline)
 - D-?? <decision>, options, our recommendation, by <UTC>
RISKS
 - e.g. data publication deadline <UTC>; staff arrival Saturday 04:30Z
NEXT UPDATE : <UTC>
```

## قالب 7 : پیام کوتاه به همه‌ی کارکنان (SMS یا زنجیره‌ی تلفن)

```text
همکاران عزیز،
سیستم‌های شرکت از پنجشنبه شب دچار حادثه‌ی امنیتی شده‌اند و تیم فنی روی آن کار می‌کند.
لطفاً تا پیام بعدی :
- کامپیوتر شرکت را روشن نکنید و به شبکه‌ی شرکت وصل نشوید.
- برای کار شرکت از ایمیل شخصی یا پیام‌رسان شخصی استفاده نکنید.
- به هر تماس یا پیامی که از طرف «پشتیبانی» رمز یا کد می‌خواهد، جواب ندهید و آن را به <نام و شماره‌ی مشخص> خبر دهید.
- درباره‌ی این موضوع با کسی بیرون از شرکت، از جمله در شبکه‌های اجتماعی، صحبت نکنید.
شنبه ساعت <ساعت محلی> در <محل> جمع شوید. رمز جدید هر نفر حضوری و با کارت شناسایی داده می‌شود.
پیام بعدی : <زمان محلی>.
<نام مدیرعامل>
```

نکته‌ها :
- اسم «ransomware»، نام گروه، مبلغ یا «داده‌ی شما لو رفته» در این پیام نمی‌آید. این پیام برای عمل کردن است، نه برای خبر.
- پیام از شماره‌ی شناخته‌شده‌ی شرکت می‌رود. مهاجم‌ها گاهی بعد از رمزگذاری به کارکنان پیام جعلی «پشتیبانی» می‌دهند.

## قالب 8 : اسکریپت service desk در روزهای حادثه

```text
اگر کاربر زنگ زد :
1. «ما در حال رسیدگی به یک حادثه هستیم. لطفاً کامپیوترتان را روشن نکنید.»
2. هیچ حسابی را فعال نکن و هیچ رمزی را تلفنی عوض نکن. حساب‌هایی که Description آن‌ها با [IR HOLD شروع می‌شود فقط با دستور IC.
3. نام، شماره، مشکل و زمان را در فرم کاغذی یا فایل جدا بنویس. نه در سیستم ticket دامنه.
4. اگر کاربر گفت «کسی از طرف شما زنگ زد و رمز خواست» : فوراً به technical lead خبر بده.
5. هیچ اطلاعاتی درباره‌ی حادثه نده. «تیم امنیت اطلاع‌رسانی می‌کند.»
```

## قالب 9 : holding statement بیرونی (فقط با تأیید CEO و حقوقی)

```text
On <date>, <Company> identified a cybersecurity incident affecting some of its IT systems.
We took immediate steps to contain it, engaged incident response specialists, and are working to restore
operations safely. Our investigation is ongoing. If we determine that personal information was affected,
we will notify the people concerned and the relevant authorities as required.
For questions: <single contact>.
```

چیزهایی که در holding statement نمی‌آید : «هیچ داده‌ای دیده نشده»، «حمله‌ی پیشرفته‌ی دولتی»، «مشکل فنی»، تخمین زمان بازگشت بدون اطمینان، نام گروه مهاجم.

## قالب 10 : اولین اطلاع به بیمه (حقوقی می‌فرستد)

```text
Policy number      : <...>
Insured            : <Company>
Contact            : <legal counsel>, <phone>
Discovery (UTC)    : <date time>, how discovered: <alert / user report>
Nature             : suspected ransomware with possible data exfiltration
Systems affected   : <count and type, no hostnames in the first notice unless asked>
Actions taken      : containment started <UTC>; evidence preserved (VM memory snapshots, logs); IR team engaged: <name>
Contact with threat actor : none
Requests           : confirmation of approved IR vendor; breach coach; conditions on negotiation and payment
```

## قالب 11 : گزارش به پلیس یا CERT ملی (حقوقی تصمیم می‌گیرد، IC محتوا را آماده می‌کند)

```text
Organisation, sector, size, contact
Timeline (UTC): first known activity, discovery, containment
Observed TTPs (ATT&CK v20.1 IDs) and IOCs approved for sharing (TLP:AMBER unless agreed otherwise)
Ransom note: file name, contact method, actor name as written in the note (no interaction performed)
Data impact: known / suspected, categories (no personal records in the report)
Requests: decryptor availability, related cases, guidance
```

‏IOC‌ها فقط بعد از تصمیم درباره‌ی TLP (L1-06 بخش 2.10). نمونه‌ی log با داده‌ی شخصی در گزارش نمی‌رود.

## قالب 12 : یادداشت تحویل شیفت IC

```text
HANDOVER  INC <ID>  from <name> to <name>  at <UTC>
1. Current status in one sentence
2. Open decisions (IDs), who owns each, deadline
3. Running actions (IDs), expected result and time
4. Next management update: <UTC>, what was promised last time
5. People waiting for a call back
6. Things I am worried about but have not confirmed
7. Decision log: entries <n>, last hash <16 hex>, verify OK
Handover confirmed by receiver at <UTC>
```

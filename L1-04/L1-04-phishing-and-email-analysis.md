# L1-04 : Phishing and email analysis

> نسخه‌ها و مرجع‌های این فصل : ویندوزها Windows 11 24H2 (build 26100) و Windows Server 2022 (همان L1-03)، Sysmon 15.x با schema 4.9x، Wazuh 4.14.11، Security Onion 2.4.211، Exchange Server Subscription Edition (SE) روی EX01 به‌عنوان افزوده‌ی این فصل، oletools 0.60.2، swaks نسخه‌ی 2024، FakeNet-NG 3.5، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود. مقایسه‌ی baseline با نسخه‌های رسمی و فهرست منابع چک‌شده در بخش 10 است. مهم‌ترین نکته‌ی نسخه‌ای : DMARCbis در مه 2026 به‌صورت RFC 9989/9990/9991 منتشر شد و جای RFC 7489 را گرفت؛ در بخش 2.4 به آن اشاره می‌کنیم.
> نمونه‌ها ساختگی هستند : همه‌ی header‌ها، log‌ها، خروجی message tracking، process tree‌ها و خروجی ابزارها برای آموزش ساخته شده‌اند و از یک lab زنده گرفته نشده‌اند. با هم و با فصل‌های BASE-01 تا L1-03 سازگارند.
> اسکریپت‌ها و config‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ نمونه‌ها : پنجشنبه 10 دسامبر 2026. یعنی بعد از تحویل lab در L1-03 (6 دسامبر) و بعد از پرونده‌ی T-1027 در L1-01 (7 دسامبر).
> پیش‌نیاز : L1-01 (triage، ticket، severity، escalation)، L1-02 (pipeline و rule‌ها)، L1-03 (lab استاندارد، canary، Sysmon با GPO، Security Onion). ‏BASE-01 (Sysmon و audit).
> این فصل یک host جدید به lab اضافه می‌کند : EX01، یک Exchange Server SE در 10.10.10.15 با agent 005. نصب پایه را توضیح نمی‌دهیم (آن کار L1-03 بود)؛ فقط می‌گوییم چه چیزی اضافه شد و چه telemetry می‌دهد. جزئیات در بخش 3.1 و در as-built.
> فایل‌های همراه در پوشه‌ی `L1-04/` :
> `L1-04-wazuh-rules.xml`، `L1-04-sigma-rules.yml`، `L1-04-suricata-phishing.rules`، `L1-04-Analyze-EmailHeader.ps1`، `L1-04-Get-PhishingScope.ps1`، `L1-04-Remove-PhishingMessage.ps1`، `L1-04-Extract-IOCs.py`، `L1-04-iocs.csv`، `L1-04-detonation-runbook.md`.

## 1. هدف فصل

‏phishing هنوز شماره‌ی یک راه ورود مهاجم به یک سازمان است.
بیشتر حادثه‌هایی که در Tier 1 می‌بینی، از یک email شروع می‌شوند : یک فاکتور جعلی، یک لینک جعلی، یک attachment که نباید باز می‌شد.
در این فصل یاد می‌گیری یک email مشکوک را مثل یک تحلیل‌گر بخوانی : از header و زنجیره‌ی Received تا نتیجه‌ی SPF، DKIM و DMARC، از لینک و redirect تا attachment و روش‌های جدید مثل HTML smuggling و ISO و LNK.
بعد یاد می‌گیری دامنه‌ی واقعه را پیدا کنی : با Get-MessageTrackingLog در Exchange ببینی چند نفر این email را گرفتند، نمونه را در یک sandbox ایزوله بی‌خطر detonate کنی، IOC‌ها را بیرون بکشی، و message را با روشی که به نسخه‌ی Exchange می‌خورد از mailbox‌ها حذف کنی.
در کار واقعی این دقیقاً همان کاری است که یک Tier 1 یا Tier 2 در «phishing response» انجام می‌دهد، و بخش 3 و 4 همان ticketِ «کاربر یک فاکتور مشکوک گزارش کرد» را از ابتدا تا پاسخ می‌برد.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : فاکتوری که می‌گوید فوری

ساعت 09:05 UTC روز 10 دسامبر، کاربر `s.rahimi` روی WS02 یک email را forward می‌کند به صندوق phishing report و می‌نویسد «این فاکتور را نمی‌شناسم، درست است؟».
‏subject این است : `Overdue invoice INV-2026-0912 - action required`.
فرستنده در Outlook نشان داده می‌شود : `Corp Internal | Billing`.
متن می‌گوید فاکتور عقب‌افتاده است و یک دکمه‌ی «View invoice» دارد.

‏junior چه می‌کند؟ روی دکمه کلیک می‌کند تا ببیند «واقعاً چیست».
این بزرگ‌ترین اشتباه ممکن است : کلیک، همان کاری است که مهاجم می‌خواهد، و از workstation تحلیل‌گر که دسترسی‌های بیشتری دارد انجام می‌شود.

تحلیل‌گر درست، سه سؤال را به ترتیب می‌پرسد :
- این email واقعاً از جایی که ادعا می‌کند آمده؟ (‏header، SPF، DKIM، DMARC)
- اگر کلیک یا باز شدن اتفاق بیفتد، چه می‌شود؟ (‏لینک، attachment، در sandbox)
- چند نفر دیگر این را گرفتند و چند نفر بازش کردند؟ (‏message tracking، telemetry host)

بقیه‌ی این فصل همین سه سؤال است.
و هیچ‌کدام با کلیک روی دکمه جواب داده نمی‌شود.

### 2.2 جریان یک email و جایی که مدافع نگاه می‌کند

قبل از خواندن header باید بدانی email از کجا به کجا می‌رود.

```mermaid
flowchart LR
  ATTACKER["فرستنده‌ی مهاجم<br/>MUA یا اسکریپت"] --> SMTP1["MTA مبدا<br/>اولین IP واقعی"]
  SMTP1 --> EDGE["edge/gateway سازمان<br/>آنتی‌اسپم، بررسی SPF/DKIM/DMARC"]
  EDGE --> EX["Exchange transport<br/>EX01 : routing، rule‌ها"]
  EX --> STORE["mailbox کاربر<br/>Information Store"]
  STORE --> MUA["Outlook روی WS02<br/>کاربر می‌بیند و کلیک می‌کند"]
```

چهار جای کلیدی که telemetry می‌دهند :
- ‏gateway/edge : نتیجه‌ی SPF، DKIM، DMARC را به header اضافه می‌کند (`Authentication-Results`). اگر محصول جدا داری، log آن هم هست.
- ‏Exchange transport (EX01) : ‏message tracking log. هر hop یک event دارد (RECEIVE، DELIVER، FAIL…). این منبع «چه کسی گرفت» است.
- ‏mailbox : خودِ message. از این‌جا raw header و attachment را می‌گیری و در صورت لزوم حذف می‌کنی.
- ‏host کاربر : اگر کلیک یا باز شدن اتفاق افتاد، Sysmon و Security log روی WS02 اثرش را دارند، و Security Onion ترافیک خروجی را.

نکته‌ای که junior جا می‌اندازد : header را فقط mailbox و gateway دارند. message tracking، header کامل را نگه نمی‌دارد. پس برای تحلیل header باید خودِ message را از mailbox بگیری (بخش 3.3).

### 2.3 خواندن header و زنجیره‌ی Received

‏header همان «پاکت و مُهرهای» email است.
بدنه را کاربر می‌نویسد؛ header را سرورها در مسیر اضافه می‌کنند.
مهاجم بدنه و حتی field‌های `From` و `Subject` را کامل کنترل می‌کند. آن‌چه کنترل نمی‌کند، مُهری است که سرورهای مورد اعتماد تو اضافه می‌کنند.

چند field که همیشه می‌خوانی :

| ‏header | چه می‌گوید | تله |
|---|---|---|
| ‏`From` | چیزی که کاربر در Outlook می‌بیند | کامل جعل‌شدنی. display name و آدرس هر دو دلخواه مهاجم‌اند |
| ‏`Return-Path` (envelope from) | آدرسی که bounce به آن می‌رود؛ پایه‌ی بررسی SPF | ممکن است با From فرق کند. این خودش علامت نیست، ولی اگر با From هم‌راستا نباشد و DMARC هم fail باشد، مهم است |
| ‏`Reply-To` | جایی که جواب می‌رود | اگر با From فرق کند و به یک دامنه‌ی ناشناس برود، علامت کلاسیک BEC است |
| ‏`Message-ID` | شناسه‌ی یکتای message | برای پیدا کردن همین message در message tracking بهترین کلید است |
| ‏`Received` | هر سرور در مسیر یک خط اضافه می‌کند | از پایین به بالا بخوان : پایین‌ترین، اولین hop است |
| ‏`Authentication-Results` | نتیجه‌ی SPF/DKIM/DMARC که gateway تو گذاشته | فقط به نسخه‌ای اعتماد کن که سرور خودت نوشته، نه نسخه‌ای که از بیرون آمده |

قاعده‌ی طلایی زنجیره‌ی Received : از پایین بخوان.
هر سرور خط خودش را **بالای** خط‌های قبلی اضافه می‌کند.
پس پایین‌ترین `Received` اولین (قدیمی‌ترین) hop است، و بالاترین، آخرین سرور قبل از mailbox تو.

مهاجم می‌تواند خط‌های Received جعلی **پایینِ** زنجیره بگذارد (چون آن‌ها قبل از ورود به زیرساخت تو اضافه شده‌اند).
اما نمی‌تواند خط‌هایی را که سرورهای خودت اضافه می‌کنند جعل کند.
پس «اولین hop قابل اعتماد» = پایین‌ترین Received ای که یکی از سرورهای شناخته‌شده‌ی خودت نوشته. آدرس IP ای که در همان hop «from» آمده، بهترین نامزد برای IP واقعی فرستنده است.

نمونه‌ی یک زنجیره (ساختگی، از همین سناریو؛ از پایین بخوان) :

```text
Received: from EX01.corp.internal (10.10.10.15) by store (10.10.10.15)
    with Microsoft SMTP Server; Thu, 10 Dec 2026 09:00:12 +0000        <- hop 4 : داخل خودت، آخرین
Received: from edge.corp.internal (10.10.10.2) by EX01.corp.internal (10.10.10.15)
    with ESMTP; Thu, 10 Dec 2026 09:00:11 +0000                        <- hop 3 : edge تو به EX01
Received: from mail.corp-internal-billing.com (185.220.101.47)
    by edge.corp.internal (10.10.10.2) with ESMTPS; Thu, 10 Dec 2026 09:00:10 +0000  <- hop 2 : اولین hop قابل اعتماد
Received: from localhost (unknown [10.0.0.9])
    by mail.corp-internal-billing.com; Thu, 10 Dec 2026 08:58:00 +0000  <- hop 1 : جعلی‌شدنی، به آن اعتماد نکن
```

تحلیل : اولین hop قابل اعتماد، hop 2 است (جایی که edge خودت message را از بیرون گرفت). IP واقعی فرستنده `185.220.101.47` است، و دامنه‌ای که خودش را معرفی کرده `mail.corp-internal-billing.com` است، نه `corp.internal`. همین‌جا بوی جعل می‌آید.
اسکریپت `L1-04-Analyze-EmailHeader.ps1` همین کار را مکانیزه می‌کند : زنجیره را از پایین مرتب می‌کند و IP هر hop را بیرون می‌کشد.

### 2.4 SPF، DKIM و DMARC : سه چیز که نباید قاطی شوند

این سه، مهم‌ترین ابزار مدافع برای پاسخ به سؤال «واقعاً از آن دامنه آمده؟» هستند.
قاطی کردنشان رایج‌ترین اشتباه junior است.

| مکانیزم | چه چیزی را چک می‌کند | روی کدام هویت | fail یعنی |
|---|---|---|---|
| ‏SPF | آیا IP فرستنده مجاز است برای دامنه‌ی `Return-Path`؟ | ‏envelope from (MAIL FROM) | این IP برای ارسال از آن دامنه ثبت نشده. اما SPF دامنه‌ی `From` ای را که کاربر می‌بیند چک نمی‌کند |
| ‏DKIM | آیا امضای رمزنگاری message با کلید عمومی دامنه (`d=`) جور است؟ | دامنه‌ی `d=` در امضا | message دستکاری شده یا امضا با کلید آن دامنه نیست. ولی یک دامنه‌ی مهاجم می‌تواند message خودش را درست امضا کند؛ DKIM ‏pass به‌تنهایی یعنی «دست‌نخورده»، نه «قابل‌اعتماد» |
| ‏DMARC | آیا دامنه‌ی `From` ای که کاربر می‌بیند با SPF **یا** DKIM هم‌راستا (aligned) است؟ و اگر نه، سیاست دامنه چیست؟ | دامنه‌ی `From` قابل‌مشاهده | این message به نام دامنه‌ای فرستاده شده که نه SPF و نه DKIM آن را پشتیبانی نمی‌کند. سیاست `p=reject` یا `p=quarantine` می‌گوید با آن چه کنند |

نکته‌ی کلیدی که همه‌چیز را روشن می‌کند : **DMARC همان حلقه‌ی گمشده است**.
‏SPF روی `Return-Path` کار می‌کند، نه روی `From`. ‏DKIM روی `d=` کار می‌کند، نه لزوماً روی `From`.
مهاجم می‌تواند یک دامنه‌ی خودش بسازد، برایش SPF و DKIM درست بگذارد، و همه pass شوند. اما `From` که به کاربر نشان داده می‌شود، `corp.internal` نیست؛ یک دامنه‌ی lookalike است.
‏DMARC دقیقاً همین را می‌گیرد : الزام می‌کند که دامنه‌ی `From` با هویتِ authenticated هم‌راستا باشد.

در سناریوی ما همین اتفاق می‌افتد. ببین `Authentication-Results` چه می‌گوید (ساختگی) :

```text
Authentication-Results: edge.corp.internal;
    spf=pass (sender IP is 185.220.101.47) smtp.mailfrom=billing@corp-internal-billing.com;
    dkim=pass header.d=corp-internal-billing.com;
    dmarc=pass (p=none) header.from=corp-internal-billing.com
```

ببین چه اتفاقی افتاده : SPF ‏pass، DKIM ‏pass، DMARC هم pass.
‏junior این را می‌بیند و می‌گوید «همه سبز، پس email سالم است». غلط.
همه برای دامنه‌ی `corp-internal-billing.com` سبزند، چون مهاجم آن دامنه را خودش دارد و درست پیکربندی کرده.
دامنه‌ی `From` که کاربر می‌بیند `corp-internal-billing.com` است، نه `corp.internal`.
اینجا email از یک دامنه‌ی lookalike با auth درست آمده. ‏DMARC ‏pass چون با هویت همان دامنه‌ی جعلی هم‌راستاست.
درس : «همه pass» فقط می‌گوید «این message واقعاً از این دامنه آمده». این‌که این دامنه آنی نیست که کاربر فکر می‌کند، کار چشم و مغز تو است، نه SPF.

حالت دیگری که مهاجم مستقیم `corp.internal` را جعل کند :

```text
Authentication-Results: edge.corp.internal;
    spf=fail smtp.mailfrom=billing@corp.internal;
    dkim=none;
    dmarc=fail (p=reject) header.from=corp.internal
```

اینجا DMARC ‏fail با `p=reject` است. اگر سیاست و gateway درست کار کنند، این message اصلاً به mailbox نمی‌رسد یا به quarantine می‌رود. نرسیدن همین‌ها به inbox، خودش یک کنترل است.

افزوده‌ی نسخه‌ای (DMARCbis) : در مه 2026 سه RFC جدید منتشر شد — RFC 9989 (پروتکل اصلی)، 9990 (گزارش aggregate)، 9991 (گزارش failure) — که جای RFC 7489 را گرفت. شناسه هنوز `v=DMARC1` است و رکوردهای قبلی کار می‌کنند. تغییرهای مهم : تگ‌های `pct`، `rf` و `ri` منسوخ شدند، تگ‌های `np` (سیاست برای زیردامنه‌های موجودنداشته) و `psd` اضافه شدند، و به‌جای Public Suffix List از «DNS Tree Walk» استفاده می‌شود. برای کار Tier 1 روزمره، خواندن نتیجه فرقی نکرده؛ ولی اگر رکورد DMARC یک دامنه را بررسی می‌کنی، این تگ‌های جدید را بشناس.

### 2.5 دامنه‌ی lookalike و ترفندهای فرستنده

مهاجم سه راه رایج برای این‌که فرستنده «آشنا» به نظر برسد دارد :

- ‏display name spoofing : آدرس واقعی یک دامنه‌ی بی‌ربط است، ولی display name را `Corp Internal | Billing` می‌گذارد. در موبایل اغلب فقط display name دیده می‌شود. این ساده‌ترین و رایج‌ترین است و هیچ auth ای را fail نمی‌کند.
- ‏lookalike / cousin domain : یک دامنه‌ی واقعی که شبیه دامنه‌ی هدف است. `corp-internal-billing.com` به‌جای `corp.internal`. چون دامنه‌ی مهاجم است، SPF/DKIM/DMARC همه pass می‌شوند (سناریوی ما).
- ‏homoglyph / IDN : حرف‌هایی که شبیه‌اند. `corp-internaI.com` با I بزرگ به‌جای l کوچک، یا حروف یونیکد غیرلاتین. در Punycode به `xn--...` تبدیل می‌شوند. اگر دامنه‌ای در header به شکل `xn--` دیدی، همیشه decode کن.

روش مدافع : دامنه‌ی `From` را کاراکتر به کاراکتر با دامنه‌ی واقعی مقایسه کن. به display name اصلاً اعتماد نکن. اگر دامنه تازه register شده (در سناریو، `corp-invoice-portal.com` سه روز قبل)، این یک علامت قوی است؛ سن دامنه را از WHOIS یا سرویس threat intel می‌گیری (نه از خود lab).

### 2.6 لینک، redirect و صفحه‌ی فرود

لینک در email تقریباً هیچ‌وقت همان چیزی نیست که نوشته شده.

- متن لینک `View invoice` است؛ مقصد واقعی در `href` است. همیشه مقصد را بخوان، نه متن را.
- ‏redirect زنجیره‌ای : لینک اول به یک سرویس معتبر (redirector، لینک کوتاه، سرویس ابری) می‌رود، بعد به صفحه‌ی مهاجم. مهاجم از دامنه‌ی معتبر به‌عنوان «پله» استفاده می‌کند تا از فیلترها رد شود.
- ‏open redirect : سوءاستفاده از یک پارامتر redirect در یک سایت واقعی : `https://trusted.example/r?u=https://phish`. دامنه‌ی اول واقعی است و همین کاربر و بعضی فیلترها را گول می‌زند.
- صفحه‌ی فرود : یا جمع‌آوری credential (صفحه‌ی login جعلی)، یا دانلود payload.

روش امن برای دیدن مقصد بدون کلیک :
- ‏`href` را از HTML بخوان (اسکریپت `L1-04-Extract-IOCs.py` این کار را می‌کند و همه را defang می‌کند).
- دامنه را در یک سرویس تحلیل URL ایزوله بررسی کن، نه از مرورگر خودت.
- هرگز لینک را از workstation دامنه باز نکن. اگر باید رفتارش را ببینی، در sandbox (بخش 2.9 و runbook).
- در تمام ticket و chat لینک را defang کن : `hxxps://corp-invoice-portal[.]com/inv/INV-2026-0912`.

تله‌ی مهم : پیش‌نمایش لینک (link preview) در بعضی کلاینت‌ها خودش یک GET به سرور مهاجم می‌زند. یعنی «فقط نگاه کردن» هم می‌تواند یک callout بسازد و به مهاجم بگوید این آدرس زنده است. پس از خود کلاینت هم برای «نگاه» استفاده نکن.

### 2.7 attachment‌ها : از Office تا ISO و LNK

تاریخچه‌ی کوتاهی که باید بدانی، چون طرز فکر مهاجم را توضیح می‌دهد :

- سال‌ها، راه اصلی، ‏macro در فایل Office بود (`.docm`، `.xlsm`). کاربر «Enable Content» می‌زد و macro اجرا می‌شد.
- در 2022 مایکروسافت اجرای macro اینترنتی را به‌صورت پیش‌فرض بلاک کرد : اگر فایل Office از اینترنت آمده باشد (یعنی Mark of the Web داشته باشد)، macro بدون دخالت زیاد اجرا نمی‌شود. این در Access، Excel، PowerPoint، Visio و Word اعمال شد و فقط روی فایل‌های روی NTFS با MotW کار می‌کند.
- مهاجم‌ها جابه‌جا شدند : به‌جای macro، به سمت **container‌ها** رفتند — `ISO`، `IMG`، `VHD(X)` — و فایل‌های `LNK`، `HTA`، `JS`.

چرا container؟ به‌خاطر **Mark of the Web**.
‏MotW یک برچسب (یک Alternate Data Stream به نام `Zone.Identifier`) است که ویندوز روی فایل‌های دانلودشده از اینترنت می‌گذارد. Office و SmartScreen از همین برچسب می‌فهمند فایل از بیرون آمده و احتیاط می‌کنند.
مشکل تاریخی : وقتی یک ISO را mount می‌کردی، فایل‌های داخلش MotW را **به ارث نمی‌بردند**. پس یک `.lnk` یا `.exe` داخل ISO «تمیز» به نظر می‌رسید.
در به‌روزرسانی نوامبر 2022 مایکروسافت این را برای ISO تا حدی اصلاح کرد (مرتبط با CVE-2022-41091) تا MotW به محتوای ISO هم برسد؛ و استفاده از ISO بعد از آن افت کرد. اما این موضوع نسخه‌به‌نسخه فرق می‌کند و هنوز روش رایجی است، پس به‌عنوان مدافع باید mount را ببینی.

انواع attachment که باید بشناسی :

| نوع | چرا خطرناک | اثر تشخیصی |
|---|---|---|
| ‏Office با macro (`.docm`، `.xlsm`) | اجرای کد با macro | ‏process فرزند از `winword.exe`/`excel.exe` (مثلاً PowerShell). بلاک macro اینترنتی این را کم کرده |
| ‏ISO/IMG/VHD(X) | container که MotW را دور می‌زند | ‏mount شدن image (لاگ VHDMP، Event 1)، و اجرای فایل از یک drive letter جدید |
| ‏LNK | shortcut که یک interpreter را با آرگومان مخرب صدا می‌زند | ‏Sysmon Event 1 : parent ‏`explorer.exe`، image ‏`powershell.exe`/`cmd.exe` با `-enc`/`-w hidden` |
| ‏HTML (smuggling) | فایل HTML که payload را در خودِ مرورگر می‌سازد | پایین‌تر، بخش جدا |
| ‏OneNote (`.one`) با فایل جاسازی‌شده | دور زدن بلاک macro با فایل embedded | ‏process فرزند از `onenote.exe`. مایکروسافت بعداً جاسازی بعضی نوع‌ها را بلاک کرد |
| ‏script (`.js`، `.vbs`، `.wsf`، `.hta`) | اجرای مستقیم با WSH/mshta | ‏image ‏`wscript.exe`/`cscript.exe`/`mshta.exe` |

### 2.8 HTML smuggling : payload ای که در مرورگر ساخته می‌شود

این یکی ارزش بخش جدا را دارد، چون زیرکانه است و در ATT&CK ‏v20.1 شناسه‌ی خودش را دارد : **T1027.006 HTML Smuggling** (زیر Obfuscated Files or Information، در tactic ‏Stealth یعنی TA0005؛ در v20 نام tactic قدیمی Defense Evasion به Stealth تغییر کرده).

ایده : attachment یک فایل `.html` بی‌خطر به نظر است. وقتی باز می‌شود، JavaScript داخلش یک Blob می‌سازد (مثلاً از یک رشته‌ی base64) و با یک anchor با ویژگی `download` آن را به‌عنوان فایل روی دیسک «می‌سازد».
نکته‌ی زیرکانه : payload هیچ‌وقت از شبکه دانلود نمی‌شود؛ در خودِ مرورگر از داده‌ی داخل HTML ساخته می‌شود. پس فیلترهای شبکه و gateway که محتوای دانلود را اسکن می‌کنند، چیزی نمی‌بینند.

چرا این برای مدافع مهم است :
- ‏gateway فقط یک HTML می‌بیند، نه یک `.iso` یا `.exe`. پس ممکن است رد شود.
- اثر، روی **host** است، نه در شبکه : فایل ساخته‌شده در `Downloads` ظاهر می‌شود و بعد باز می‌شود.
- پس تشخیص اصلی سمت endpoint است : فایلی که در Downloads ساخته می‌شود و بعد با mshta/wscript یا mount باز می‌شود (rule‌های 101411 و 101410 در فایل Wazuh).

در سناریوی ما، `Invoice_2026_0912.html` یک `Invoice_2026_0912.iso` در Downloads می‌سازد؛ کاربر آن را mount می‌کند؛ داخلش یک `INVOICE.lnk` است که PowerShell را با `-w hidden -enc ...` صدا می‌زند. زنجیره‌ی کامل delivery تا detonation همین است.

```mermaid
flowchart TB
  A["attachment: Invoice_2026_0912.html<br/>T1566.001"] --> B["باز شدن در مرورگر<br/>JS یک Blob می‌سازد"]
  B --> C["Invoice_2026_0912.iso در Downloads<br/>T1027.006 HTML Smuggling"]
  C --> D["کاربر ISO را mount می‌کند<br/>VHDMP Event 1، بدون MotW داخل<br/>T1553.005"]
  D --> E["INVOICE.lnk داخل ISO<br/>double-click، parent explorer.exe"]
  E --> F["powershell -w hidden -enc ...<br/>T1204.002"]
  F --> G["callout به cdn-invoices.net<br/>Suricata، Sysmon Event 3/22"]
```

### 2.9 sandbox و detonation امن

گاهی باید رفتار واقعی را ببینی، نه فقط static.
‏sandbox یعنی یک محیط ایزوله که نمونه را در آن اجرا می‌کنی و رفتارش را ثبت می‌کنی، بدون این‌که به چیز واقعی آسیب بزند.

سه گزینه :
- سرویس آنلاین (مثل سرویس‌های عمومی sandbox) : سریع، ولی نمونه را آپلود می‌کنی. **هرگز** نمونه‌ای که می‌تواند داده‌ی مشتری داشته باشد (مثلاً یک document داخلی آلوده) را آپلود نکن؛ همان نشت داده است. برای یک HTML عمومی phishing اشکال کمتری دارد، ولی باز هم سیاست سازمان را رعایت کن.
- ‏sandbox خودمیزبان (self-hosted) : پیچیده‌تر، ولی داده بیرون نمی‌رود.
- ‏detonation VM دستی ایزوله : یک VM با snapshot، بدون route به LAN و اینترنت، با FakeNet-NG که DNS و همه‌ی پورت‌ها را جعل و log می‌کند. این روش این فصل است (فایل `L1-04-detonation-runbook.md`).

قاعده‌های ایمنی (از L1-03 بخش 2.10، اینجا برای نمونه هم صدق می‌کند) :
- نمونه فقط در sandbox ایزوله، با snapshot قبل و rollback بعد.
- ‏detonation VM به LAN و اینترنت وصل نیست. FakeNet همه‌چیز را جعل می‌کند؛ هیچ اتصال واقعی به زیرساخت مهاجم نمی‌زنی.
- نمونه را روی هیچ host دامنه یا ابزار SOC اجرا نکن.
- شبکه‌ی کامل تحلیل بدافزار (REMnux و FLARE-VM) را L2-07 اضافه می‌کند؛ این فصل فقط یک detonation VM سبک دارد.
- چیزی که این فصل عمداً ندارد : ساخت بدافزار، نوشتن exploit کارآمد، یا روش دور زدن یک محصول امنیتی برای حمله‌ی واقعی. ما فقط رفتار نمونه‌ی آموزشی را مشاهده و detect می‌کنیم؛ نسخه‌ی مدافع همین است.

### 2.10 message tracking در Exchange : «چند نفر گرفتند؟»

وقتی یک email مخرب تأیید شد، مهم‌ترین سؤال Tier این است : **چند نفر دیگر آن را گرفتند، و چند نفر بازش کردند؟**
جواب «چه کسی گرفت» در message tracking log ‏Exchange است.

`Get-MessageTrackingLog` فقط on-premises است و روی Exchange 2010 تا 2019 و SE کار می‌کند.
هر message در هر hop یک رکورد با یک `EventId` می‌سازد. مهم‌ترین‌ها :

| ‏EventId | یعنی | برای scope یعنی |
|---|---|---|
| ‏RECEIVE | ‏transport ‏message را گرفت | وارد سازمان شد |
| ‏DELIVER | به یک mailbox تحویل شد (source اغلب STOREDRIVER) | **الان در mailbox آن کاربر است**. این فهرست، فهرست حذف است |
| ‏FAIL | تحویل شکست خورد | به آن کاربر نرسید |
| ‏DEFER | تحویل به تعویق افتاد | هنوز در صف |
| ‏DROP | بدون NDR کنار گذاشته شد (مثلاً spam) | به inbox نرسید |
| ‏REDIRECT | به گیرنده‌ی دیگری هدایت شد | مسیر را دنبال کن |

بهترین کلید جست‌وجو `Message-ID` است : دقیق و مستقل از سرور. اگر نداری، با `Sender` + `MessageSubject` (زیررشته‌ای) + بازه‌ی زمانی جست‌وجو کن.
دو نکته‌ی مهم که در scope اشتباه می‌شود :
- ‏`ResultSize` پیش‌فرض 1000 است. یک موج بزرگ ممکن است بی‌صدا بریده شود. در اسکریپت `L1-04-Get-PhishingScope.ps1` روی `Unlimited` گذاشته‌ایم.
- هر سرور transport لاگ خودش را دارد. باید همه‌ی سرورها را جست‌وجو کنی، نه یکی. اسکریپت این کار را با `Get-TransportService` می‌کند.

زمان : پارامترهای `Start` و `End` از قالب تاریخ محلی سیستم استفاده می‌کنند، ولی field زمان در خودِ log ‏UTC است. برای ابهام‌نداشتن، در اسکریپت `[datetime]` صریح می‌دهیم.

> افزوده (مرتبط با cloud) : در Exchange Online این کار با `Get-MessageTrace` و `Get-MessageTraceV2` انجام می‌شود (تا 90 روز تاریخچه). این cmdlet‌ها cloud-only هستند و روی EX01 ‏on-prem ما نیستند. برای lab ما که on-prem است، همان `Get-MessageTrackingLog` درست است.

### 2.11 حذف message و مسیری که به نسخه می‌خورد

بعد از این‌که scope را گرفتی، باید message را از mailbox‌ها حذف کنی. دو راه روی Exchange ‏on-prem (2016/2019/SE) :

- روش ۱، compliance search purge (توصیه‌شده) : ‏`New-ComplianceSearch` → `Start-ComplianceSearch` → `New-ComplianceSearchAction -Purge -PurgeType SoftDelete`. حذف نرم، قابل بازیابی تا پایان retention (می‌رود به Recoverable Items). نقش لازم : Mailbox Search (گروه Discovery Management). محدودیت : حداکثر ۱۰ آیتم در هر mailbox در هر purge؛ اگر بیشتر ماند، دوباره اجرا کن.
- روش ۲، `Search-Mailbox -DeleteContent` (قدیمی) : حذف دائمی از mailbox مبدا. هنوز on-prem هست (در cloud منسوخ شده). نقش لازم : Mailbox Import Export. فقط وقتی استفاده کن که compliance search در دسترس نیست، و همیشه اول `-EstimateResultOnly` یا `-LogOnly` بزن.

قاعده‌ی DFIR که junior جا می‌اندازد : **قبل از حذف، یک نسخه برای پرونده نگه دار**.
حذف یک containment است. اگر اصلِ message را نگه نداری، شاهد را از دست داده‌ای. در سناریو، چون `s.rahimi` اصل را forward کرده و تو آن را به‌عنوان `.eml` ذخیره کرده‌ای، نسخه داری. اگر نه، اول با compliance search یک کپی به یک discovery mailbox بگیر، بعد purge کن.
هر حذف را در ticket با «چه کسی، چه زمانی UTC» ثبت کن (بخش ACTIONS قالب L1-01).

اسکریپت `L1-04-Remove-PhishingMessage.ps1` روش ۱ را پیش‌فرض می‌گذارد و بدون `-Execute` فقط تخمین می‌زند (dry run). همیشه اول dry run.

## 3. SOC in Action

### 3.1 توپولوژی این فصل و چیزی که اضافه می‌شود

این فصل فقط ماشین‌هایی را که لازم دارد نشان می‌دهد.

```mermaid
flowchart LR
  subgraph LAN["corp.internal : 10.10.10.0/24"]
    EDGE["edge/gateway<br/>روی FW01 یا SRV-LNX01<br/>SPF/DKIM/DMARC، A-R"]
    EX["EX01 (افزوده‌ی این فصل)<br/>Exchange Server SE<br/>10.10.10.15، agent 005"]
    WS2["WS02<br/>s.rahimi، 10.10.10.22"]
    WZ["Wazuh<br/>10.10.10.50"]
    SO["Security Onion<br/>10.10.10.60"]
    LNX["SRV-LNX01<br/>10.10.10.30<br/>تحلیل header/IOC"]
  end
  subgraph DET["detonation segment : vmbr3 (ایزوله، افزوده)"]
    DV["detonation VM<br/>+ FakeNet-NG 3.5"]
  end
  EDGE --> EX --> WS2
  EX -->|"agent 005: message tracking, transport"| WZ
  WS2 -->|"agent 004: Sysmon, Security, VHDMP"| WZ
  LAN -. "OVS mirror" .-> SO
  WS2 -. "نمونه با دیسک یک‌طرفه" .-> DV
```

چه چیزی این فصل به lab اضافه می‌کند (ثبت در as-built) :

| افزوده | چیست | چرا |
|---|---|---|
| ‏EX01 | ‏Exchange Server SE روی Windows Server 2022، 10.10.10.15، agent 005 | منبع message tracking و mailbox. بدون آن سناریوی phishing response ناقص است |
| ‏channel ‏VHDMP | ‏`Microsoft-Windows-VHDMP/Operational` در agent.conf گروه `windows` | تا mount شدن ISO/IMG دیده شود (rule 101401) |
| ‏detonation segment | ‏`vmbr3` بدون پورت فیزیکی و بدون IP روی host، یک detonation VM با FakeNet-NG 3.5 | اجرای امن نمونه. مثل attacker segment ایزوله |
| ‏rule‌های L1-04 | `L1-04-wazuh-rules.xml` (101400-101499)، Sigma، Suricata (1130010-1130019) | تشخیص زنجیره‌ی delivery تا detonation |

> فرض (automation، بدون پرسش) : lab پایه فرض می‌شود که از قبل یک مسیر ورودی mail دارد که `Authentication-Results` را stamp می‌کند (edge روی FW01، یا یک gateway سبک مثل rspamd روی SRV-LNX01). اگر در lab خودت چنین چیزی نداری، همان نتیجه را می‌توانی با یک relay ساده و افزودن SPF/DKIM/DMARC در DNS داخلی بسازی؛ ولی چون نصب mail gateway خارج از scope این فصل است، فرض می‌کنیم header از قبل A-R دارد. EX01 خودش هم با Sender ID agent می‌تواند SPF را ارزیابی کند.

> نمونه‌ها ساختگی‌اند. همه‌ی header‌ها، خروجی message tracking و process tree‌های زیر برای آموزش ساخته شده‌اند و درون یک پرونده با هم سازگارند (زمان‌ها، hostها، userها، PIDها، IPها).

### 3.2 سناریوی داده : موج phishing فاکتور

خط زمانی پرونده (UTC، 10 دسامبر 2026) :

| زمان | اتفاق |
|---|---|
| 08:58 | موج email از `185.220.101.47` به edge می‌رسد |
| 09:00 | ‏EX01 به چند mailbox تحویل می‌دهد (DELIVER) |
| 09:01 | ‏s.rahimi روی WS02 ‏attachment را باز می‌کند؛ `Invoice_2026_0912.iso` در Downloads ساخته می‌شود |
| 09:02 | ‏s.rahimi ‏ISO را mount و `INVOICE.lnk` را double-click می‌کند |
| 09:03 | ‏PowerShell با `-w hidden -enc` اجرا می‌شود و به `cdn-invoices.net` وصل می‌شود |
| 09:05 | ‏s.rahimi شک می‌کند و email را گزارش می‌کند |
| 09:12 | ‏ticket ‏T-1040 باز می‌شود |

### 3.3 گام ۱ : گرفتن raw header و خود message

اول اصلِ message را با header کامل بگیر. سه راه :
- کاربر message را به‌صورت attachment (نه inline) forward کند. بهترین، چون header دست‌نخورده می‌ماند.
- از خود Outlook : باز کردن message، File → Properties، کادر Internet headers (فقط header، نه attachment).
- از Exchange با export (زیر). برای تحلیل، یک کپی `.eml` در پوشه‌ی پرونده ذخیره کن.

export امن یک کپی از EX01 (بدون باز کردن attachment)، با compliance search به یک discovery mailbox :

```powershell
# روی EX01، Exchange Management Shell. فقط کپی برای شاهد؛ هیچ چیز حذف نمی‌شود.
New-ComplianceSearch -Name "L1-04-evidence-INV0912" `
  -ExchangeLocation "s.rahimi@corp.internal" `
  -ContentMatchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com'
Start-ComplianceSearch -Identity "L1-04-evidence-INV0912"
# بعد از Completed : کپی به یک mailbox نگهداری شاهد (نه purge)
New-ComplianceSearchAction -SearchName "L1-04-evidence-INV0912" `
  -Export -Format FxStream
```

> نکته : اگر کاربر اصل را forward کرده، همان `.eml` کافی است و لازم نیست export کنی. شاهد را از همان‌جا بردار.

### 3.4 گام ۲ : تحلیل header

روی SRV-LNX01 یا workstation تحلیل‌گر، با PowerShell 7 :

```powershell
pwsh ./L1-04-Analyze-EmailHeader.ps1 -Path ./Invoice_INV-2026-0912.eml
```

خروجی (ساختگی، خلاصه) :

```text
==================== L1-04 header summary ====================
--- identity headers ---
From        : Corp Internal | Billing <billing@corp-internal-billing.com>
  -> domain : corp-internal-billing.com
Reply-To    : billing-reply@mailbox-corp.com  (domain mailbox-corp.com)
Return-Path : bounce@corp-internal-billing.com (domain corp-internal-billing.com)
Subject     : Overdue invoice INV-2026-0912 - action required
Message-ID  : <a1b2c3d4e5f6a7b8@corp-internal-billing.com>

--- alignment ---
From vs Return-Path (SPF alignment basis) : aligned
Reply-To points to a DIFFERENT domain than From : mailbox-corp.com

--- Authentication-Results ---
  spf      : pass
  dkim     : pass
  dmarc    : pass
  dkim d=  : corp-internal-billing.com

--- Received chain (earliest hop first) ---
  hop 1: ip=10.0.0.9         time=Thu, 10 Dec 2026 08:58:00 +0000
  hop 2: ip=185.220.101.47   time=Thu, 10 Dec 2026 09:00:10 +0000
  hop 3: ip=10.10.10.2       time=Thu, 10 Dec 2026 09:00:11 +0000
  hop 4: ip=10.10.10.15      time=Thu, 10 Dec 2026 09:00:12 +0000
```

تفسیر field به field :
- ‏`From` دامنه‌اش `corp-internal-billing.com` است، نه `corp.internal`. دامنه‌ی lookalike. این مهم‌ترین یافته است.
- ‏SPF/DKIM/DMARC همه pass — ولی برای **دامنه‌ی جعلی**. همان تله‌ی بخش 2.4. «همه سبز» این‌جا یعنی مهاجم دامنه‌اش را درست پیکربندی کرده، نه این‌که email از corp.internal است.
- ‏`Reply-To` به یک دامنه‌ی سومِ ناشناس (`mailbox-corp.com`) می‌رود. علامت کلاسیک؛ جواب کاربر به جای دیگری می‌رود.
- اولین hop قابل اعتماد hop 2 است (جایی که edge تو — 10.10.10.2 — message را از بیرون گرفت). IP واقعی فرستنده `185.220.101.47` است. hop 1 با `10.0.0.9` جعلی و بی‌ارزش است.

verdict مقدماتی header : جعل هویت با دامنه‌ی lookalike. email مخرب است، نه داخلی.

### 3.5 گام ۳ : static analysis نمونه (بدون اجرا)

روی SRV-LNX01، با Python ایزوله (نمونه داده‌ی untrusted است) :

```bash
# نمونه در پوشه‌ی جدا و جدا از اسکریپت‌ها؛ interpreter در حالت ایزوله
python3 -I L1-04-Extract-IOCs.py /cases/T-1040/Invoice_INV-2026-0912.eml
```

خروجی (ساختگی، خلاصه) — همه‌چیز defang‌شده :

```text
--- URLs (defanged) ---
  hxxps://corp-invoice-portal[.]com/inv/INV-2026-0912
--- domains (defanged) ---
  corp-internal-billing[.]com
  corp-invoice-portal[.]com
--- IPv4 (defanged) ---
  (none in body; sending IP 185[.]220[.]101[.]47 from Received hop 2)
--- attachments (hash only; never written or run) ---
  name   : Invoice_2026_0912.html
    type : text/html
    size : 48213 bytes
    sha256: 3f1a9c2e7b4d6a8e0c5f2d1b9a7e4c6d8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c
```

اگر attachment یک Office بود، static analysis با oletools 0.60.2 :

```bash
# فقط روی یک نمونه، در محیط ایزوله. olevba macro را استخراج و نشانه‌ها را flag می‌کند، بدون اجرا.
olevba --decode /cases/T-1040/sample.docm
oleid /cases/T-1040/sample.docm
```

‏olevba رشته‌های مشکوک (Auto_Open، Shell، powershell، URLها) را با برچسب IOC/Suspicious نشان می‌دهد. این static است؛ هیچ macro ای اجرا نمی‌شود.
برای HTML smuggling، در خود HTML دنبال این‌ها بگرد : رشته‌ی بزرگ base64، ساخت `Blob`، یک anchor با `download`، و `msSaveOrOpenBlob`. این الگو یعنی فایل در مرورگر ساخته می‌شود (بخش 2.8).

در این پرونده، static کافی است برای verdict مخرب. اگر لازم بود رفتار اجرا را ببینی، detonation (گام ۴).

### 3.6 گام ۴ : detonation امن (اختیاری، طبق runbook)

اگر باید مقصد C2 و فایل‌های نوشته‌شده را ببینی، نمونه را در detonation VM اجرا کن. خلاصه‌ی گام‌ها (کامل در `L1-04-detonation-runbook.md`) :

1. ‏snapshot تمیز : `qm snapshot <vmid> clean_det` از قبل.
2. ‏FakeNet-NG 3.5 را روی VM روشن کن؛ DNS و همه‌ی پورت‌ها را جعل و log می‌کند.
3. نمونه را اجرا کن، 2 تا 5 دقیقه صبر کن.
4. از FakeNet بخوان چه دامنه‌هایی query شد و چه URLها. از Sysmon روی VM ‏process tree، file writes و DNS را بخوان.
5. ‏IOC جدید را defang و به `L1-04-iocs.csv` اضافه کن.
6. ‏rollback : `bash L1-03-pve-snapshots.sh rollback clean_det`.

خروجی FakeNet (ساختگی) نشان می‌دهد PowerShell به `cdn-invoices.net` روی 443 وصل شده و یک GET به `/stage2/a.bin` زده — همان IOC مرحله‌ی دوم.
هیچ اتصال واقعی به اینترنت نزدی؛ همه را FakeNet جعل کرد.

### 3.7 گام ۵ : telemetry روی host قربانی (WS02)

حالا ببین روی WS02 چه اثری ماند. در Wazuh (Threat Hunting / Discover) :

```text
# همه‌ی فعالیت WS02 در پنجره‌ی حادثه
agent.name:WS02 and (rule.id:(101401 or 101410 or 101411 or 101412 or 101415 or 101420 or 101421))
```

نمونه‌ی alert‌ها (ساختگی، به ترتیب زمان) :

```text
09:01:47Z  rule 101401 level 5   WS02  disk image mounted (VHDMP EventID 1) - Invoice_2026_0912.iso
09:02:05Z  rule 101410 level 10  WS02  execution from a mounted volume: E:\INVOICE.lnk (parent explorer.exe)
09:03:11Z  rule 101412 level 12  WS02  LNK/interpreter chain with evasion flags: powershell.exe -w hidden -enc <base64>
09:03:11Z  rule 101415 level 14  WS02  phishing container detonation chain (mount -> execution -> evasive interpreter)
09:03:12Z  rule 101421 level 13  WS02  process command line contains a phishing IOC: ...cdn-invoices.net...
```

process tree (ساختگی) از Sysmon روی WS02 :

```text
explorer.exe (PID 4120, s.rahimi)
└─ powershell.exe (PID 7312)  CommandLine: powershell.exe -w hidden -nop -enc SQBFAFgA...
   └─ (Event 3) اتصال به cdn-invoices.net:443
   └─ (Event 22) DNS query: cdn-invoices.net
```

خواندن field‌ها :
- ‏VHDMP Event 1 : ثابت می‌کند ISO ‏mount شد. مسیر فایل در Event 12 همان channel است.
- ‏parent ‏`explorer.exe` + image روی drive letter جدید (`E:\`) : یعنی کاربر از داخل ISO اجرا کرد (rule 101410).
- ‏`-w hidden -enc` : پنجره مخفی و command رمزشده. برای کار اداری عادی تقریباً هیچ‌وقت لازم نیست. رشته‌ی base64 را decode کن (در sandbox یا با `-EncodedCommand` معکوس) تا command واقعی را ببینی.
- ‏Event 3/22 به `cdn-invoices.net` : callout مرحله‌ی دوم. همین در Suricata هم باید alert بدهد (SID 1130011).

در Security Onion (Hunt) — سمت شبکه :

```text
destination.ip:10.10.10.22 OR source.ip:10.10.10.22
# یا مستقیم IOC
dns.query.name:"cdn-invoices.net" OR tls.server_name:"cdn-invoices.net"
```

اگر alert ‏1130011 را دیدی، callout در شبکه هم تأیید شد. اگر Sysmon ‏Event 3 هست ولی Suricata چیزی ندارد، یعنی یا mirror آن جریان را نگرفته یا TLS SNI نبوده — همان تست east-west فصل L1-03.

### 3.8 گام ۶ : scope با message tracking

روی EX01 ‏(Exchange Management Shell) :

```powershell
.\L1-04-Get-PhishingScope.ps1 `
  -MessageId '<a1b2c3d4e5f6a7b8@corp-internal-billing.com>' `
  -Start (Get-Date '2026-12-10T08:00:00Z') -End (Get-Date '2026-12-10T12:00:00Z')
```

خروجی (ساختگی، خلاصه) :

```text
==== recipient outcomes ====
  f.sultani@corp.internal              RECEIVE -> DELIVER
  j.nazari@corp.internal               RECEIVE -> DELIVER
  m.ahmadi@corp.internal               RECEIVE -> DELIVER
  s.rahimi@corp.internal               RECEIVE -> DELIVER
  finance-team@corp.internal           RECEIVE -> EXPAND -> DELIVER (dist list)
  k.rezaei@corp.internal               RECEIVE -> FAIL (mailbox full)

Distinct recipients seen      : 6
Recipients with DELIVER (in mailbox now, need removal) : 5
```

خواندن :
- پنج نفر message را در mailbox دارند (DELIVER). این فهرست حذف است.
- ‏`finance-team` یک distribution list است که EXPAND شده؛ باید اعضایش را هم جدا بررسی کنی (آیا به همه رسید؟).
- ‏k.rezaei با FAIL نرسید؛ لازم نیست حذف شود، ولی در ticket بنویس.
- چرا message tracking و نه فقط search mailbox؟ چون DELIVER دقیقاً می‌گوید «الان در mailbox است»، در حالی که یک search ممکن است message‌هایی را که کاربر خودش پاک کرده هم بیاورد.

خروجی کامل در CSV ذخیره می‌شود تا به گام حذف بدهی.

### 3.9 گام ۷ : حذف message با روش درست

اول dry run (بدون `-Execute`) :

```powershell
.\L1-04-Remove-PhishingMessage.ps1 `
  -SearchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com AND received:2026-12-10'
```

خروجی تخمین نشان می‌دهد ۵ mailbox هر کدام ۱ آیتم. چون زیر ۱۰ آیتم در هر mailbox است، یک purge کافی است.
بعد از بازبینی ticket و تأیید این‌که شاهد ذخیره شده :

```powershell
.\L1-04-Remove-PhishingMessage.ps1 `
  -SearchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com AND received:2026-12-10' `
  -Execute
```

این روش ۱ (compliance purge، SoftDelete) را اجرا می‌کند : message به Recoverable Items می‌رود و قابل بازیابی است.
اگر Exchange تو compliance search نداشت، روش ۲ :

```powershell
.\L1-04-Remove-PhishingMessage.ps1 -Method SearchMailbox `
  -SearchQuery 'subject:"INV-2026-0912" AND from:billing@corp-internal-billing.com' -Execute
```

روش ۲ حذف دائمی است؛ فقط وقتی که مجبوری. هر دو را در ticket با زمان UTC و نام اجراکننده ثبت کن.

### 3.10 گام ۸ : جمع‌بندی IOC و blocklist

‏IOC‌های تأییدشده (از `L1-04-iocs.csv`) :
- دامنه‌ها : `corp-internal-billing.com`، `corp-invoice-portal.com`، `cdn-invoices.net`.
- ‏IP فرستنده : `185.220.101.47`.
- ‏Message-ID، subject، hash نمونه.

اقدام‌ها :
- دامنه‌ها را در DNS داخلی sinkhole کن یا در gateway بلاک کن (در lab : rule ‏Suricata و در صورت وجود، block روی edge).
- یک transport rule در EX01 برای بلاک/قرنطینه‌ی موج‌های بعدی از این دامنه.
- ‏rule‌های Suricata محلی (`L1-04-suricata-phishing.rules`، SID 1130010-1130015) را روی so01 فعال کن.
- ‏IOC‌ها را در فصل‌های بعد به MISP (L3-06) خواهی داد؛ فعلاً در CSV پرونده.

## 4. سناریوی عملی : ticket کامل T-1040

این همان پرونده‌ی بخش 3 است، اما این بار در قالب ticket فصل L1-01، از ابتدا تا پاسخ. صورت مسئله، خواسته، حل و راستی‌آزمایی.

### 4.1 صورت مسئله

کاربر `s.rahimi` روی WS02 یک «فاکتور عقب‌افتاده» را گزارش می‌کند. باید تعیین کنی مخرب است یا نه، دامنه‌ی حادثه را پیدا کنی، و پاسخ بدهی. مهاجم فعال است یا نه را هم باید بگویی.

### 4.2 خواسته‌ها

- ‏verdict با شاهد : true positive / false positive / benign.
- ‏scope : چند نفر گرفتند، چند نفر بازش کردند.
- ‏containment : حذف message، بلاک IOC، رسیدگی به host آلوده.
- ‏severity درست و escalation اگر لازم.

### 4.3 حل : ticket پرشده

```text
Ticket ID        : T-1040
Title            : Phishing invoice (lookalike domain) delivered to 5 users; 1 host detonated payload
Severity         : P2 -> P1 (raised: confirmed execution + C2 callout on WS02)
Status           : Escalated
Analyst / shift  : s.karimi / day
Alert time (UTC) : 2026-12-10T09:05:00Z   (user report)
Ack time (UTC)   : 2026-12-10T09:12:00Z
Verdict time(UTC): 2026-12-10T09:34:00Z

1. SUMMARY
   کاربر s.rahimi یک فاکتور جعلی از دامنه‌ی lookalike corp-internal-billing.com گزارش کرد.
   attachment یک HTML smuggling بود که یک ISO ساخت؛ کاربر mount و اجرا کرد؛ PowerShell به
   cdn-invoices.net وصل شد. 5 نفر message را گرفتند، فقط WS02 اجرا کرد.

2. ALERT
   Rule ID / name : 101415 phishing container detonation chain (L1-04)
   Log source     : Sysmon + VHDMP (WS02, agent 004), تأیید شبکه Suricata 1130011 (so01)
   Why it fired   : mount ISO سپس اجرا از volume سپس powershell با -w hidden -enc در 120 ثانیه

3. CONTEXT
   Host  : WS02 (کلاینت، s.rahimi، عادی، segment LAN)
   User  : s.rahimi (کاربر عادی، بدون privilege دامنه)
   Src/Dst: فرستنده 185.220.101.47 -> edge -> EX01 -> 5 mailbox؛ WS02 -> cdn-invoices.net:443
   Approved change: no

4. EVIDENCE
   - 09:00:12Z  message tracking: DELIVER به s.rahimi و 4 نفر دیگر (Message-ID <a1b2...8>)
   - 09:01:47Z  WS02 VHDMP Event 1: Invoice_2026_0912.iso mounted (rule 101401)
   - 09:02:05Z  WS02 Sysmon Event 1: E:\INVOICE.lnk via explorer.exe (rule 101410)
   - 09:03:11Z  WS02 Sysmon Event 1: powershell.exe -w hidden -nop -enc ... (rule 101412/101415)
   - 09:03:12Z  WS02 Sysmon Event 3/22: cdn-invoices.net:443 (rule 101421, Suricata 1130011)
   Queries used:
   - agent.name:WS02 and rule.id:(101401 or 101410 or 101412 or 101415 or 101421)
   - (Exchange) Get-MessageTrackingLog -MessageId '<a1b2c3d4e5f6a7b8@corp-internal-billing.com>'

5. ANALYSIS
   Did it happen : بله. header جعل lookalike، SPF/DKIM/DMARC برای دامنه‌ی جعلی pass.
   Did it succeed: بله روی WS02 (اجرا + callout). روی ۴ mailbox دیگر فقط تحویل، بدون شواهد اجرا.
   Scope         : 5 گیرنده DELIVER (s.rahimi, m.ahmadi, f.sultani, j.nazari, finance-team)،
                   1 FAIL (k.rezaei). فقط WS02 detonate کرد.
   ATT&CK (v20.1): T1566.001 (attachment), T1027.006 (HTML smuggling), T1553.005 (MotW bypass),
                   T1204.002 (user execution), T1566.002 (link در body).

6. VERDICT
   True Positive.
   Reason: جعل هویت با دامنه‌ی lookalike + اجرای تأییدشده‌ی payload و C2 callout روی WS02.

7. ACTIONS
   Taken:
   - 09:20Z  s.karimi: شاهد (.eml) در case vault T-1040 ذخیره شد (قبل از هر حذف).
   - 09:24Z  s.karimi: WS02 از شبکه ایزوله شد (host containment)، snapshot post گرفته شد.
   - 09:28Z  it.admin: message با compliance purge (SoftDelete) از 5 mailbox حذف شد.
   - 09:30Z  it.admin: 3 دامنه در DNS داخلی sinkhole و در edge بلاک شد؛ Suricata rule‌ها فعال.
   Recommended:
   - reset credential s.rahimi (محتاطانه)، بررسی کامل WS02 برای persistence (L2).
   - آموزش کوتاه گیرنده‌ها؛ پیگیری اعضای finance-team.
   Escalated to / at: Tier 2 / 09:34Z (host با اجرای تأییدشده و C2).

8. NOT CHECKED / OPEN QUESTIONS
   - آیا PowerShell پس از callout چیزی نصب کرد؟ (کار Tier 2 روی WS02)
   - آیا اعضای finance-team همه گرفتند؟ EXPAND را دنبال کن.

9. IOCs
   - domain: corp-internal-billing[.]com, corp-invoice-portal[.]com, cdn-invoices[.]net
   - ip: 185[.]220[.]101[.]47
   - sha256: 3f1a9c2e...6b8c (Invoice_2026_0912.html)
   - message-id: <a1b2c3d4e5f6a7b8@corp-internal-billing.com>
```

### 4.4 راستی‌آزمایی

- ‏verdict با شاهد host و شبکه پشتیبانی می‌شود (نه فقط یک alert).
- ‏scope از message tracking آمده، نه حدس. فهرست DELIVER = فهرست حذف.
- بعد از حذف، یک جست‌وجوی تأییدی که دیگر message در mailbox‌ها نیست (`-EstimateResultOnly` باید صفر بدهد).
- ‏WS02 ایزوله و snapshot شد؛ شاهد قبل از حذف ذخیره شد.
- ‏severity درست بالا رفت : P2 (phishing تحویل‌شده) به P1 (اجرا + C2 روی host). با ماتریس L1-01 بخش 2.9 سازگار است.

### 4.5 خلاصه‌ی روش (phishing response در یک نگاه)

```mermaid
flowchart TB
  R["گزارش کاربر"] --> H["raw header بگیر، نکلیک"]
  H --> A["header: From/Received/A-R را بخوان"]
  A --> S["static نمونه (olevba/extract)"]
  S --> D{"رفتار اجرا لازم است؟"}
  D -->|بله| DET["detonation امن (FakeNet)"]
  D -->|نه| V["verdict"]
  DET --> V
  V --> SC["scope: message tracking"]
  SC --> C["containment: حذف + بلاک IOC + host"]
  C --> ESC["severity و escalation"]
```

## 5. اشتباه‌های رایج و نکته‌های میدانی

- کلیک روی لینک «فقط برای دیدن». همان callout را می‌سازی و به مهاجم می‌گویی آدرس زنده است. حتی link preview کلاینت هم یک GET می‌زند.
- اعتماد به «همه سبز» در Authentication-Results. ‏pass فقط می‌گوید message واقعاً از آن دامنه آمده؛ نمی‌گوید آن دامنه آشناست. دامنه‌ی `From` را کاراکتر به کاراکتر چک کن.
- قاطی کردن SPF و DMARC. ‏SPF روی `Return-Path` است، DMARC روی `From` قابل‌مشاهده. یک مهاجم با دامنه‌ی خودش هر دو را pass می‌کند.
- خواندن Received از بالا. از پایین بخوان؛ پایین‌ترین hop اولین است. و به hop‌های پایین‌تر از اولین سرور خودت اعتماد نکن، جعل‌شدنی‌اند.
- اعتماد به display name یا حتی به آدرس در موبایل. موبایل اغلب فقط display name را نشان می‌دهد.
- فراموش کردن `ResultSize`. پیش‌فرض 1000؛ یک موج بزرگ بی‌صدا بریده می‌شود. همیشه Unlimited برای scope.
- جست‌وجوی message tracking فقط روی یک سرور. هر transport server لاگ خودش را دارد.
- حذف قبل از نگه داشتن شاهد. حذف یک containment است؛ اصل message را اول ذخیره کن.
- حذف دائمی وقتی لازم نبود. روش compliance purge ‏SoftDelete قابل بازگشت است؛ Search-Mailbox -DeleteContent نیست. اول dry run.
- فراموش کردن اعضای distribution list. ‏EXPAND یعنی به اعضا رسید؛ آن‌ها را جدا بشمار.
- آپلود نمونه‌ی حاوی داده‌ی مشتری به sandbox عمومی. همان نشت داده است؛ سیاست را رعایت کن.
- اجرای نمونه روی workstation تحلیل‌گر یا host دامنه. فقط detonation VM ایزوله با snapshot.
- گرفتن IP فرستنده از hop اشتباه. IP واقعی، از اولین hop قابل‌اعتماد است، نه از هر خط Received که IP دارد.
- defang نکردن IOC در ticket و chat. یک لینک زنده در ticket را یک همکار بعداً کلیک می‌کند.
- باز کردن `.eml` با کلاینت mail برای «خواندن». کلاینت ممکن است remote content را لود کند. با ابزار متنی/اسکریپت بخوان.

## 6. بینش‌های senior در برابر junior

### 6.1 «همه pass، پس سالم است»

موقعیت : ‏Authentication-Results می‌گوید spf=pass، dkim=pass، dmarc=pass.
‏junior : نتیجه می‌گیرد email معتبر است و ticket را می‌بندد.
‏senior : می‌پرسد «pass برای کدام دامنه؟». می‌بیند دامنه‌ی `From` یک lookalike است و auth برای همان دامنه‌ی جعلی pass شده. auth هویت را اثبات می‌کند، نه نیت را.
درس : ‏DMARC ‏pass یعنی message از دامنه‌ی `From` آمده؛ این‌که آن دامنه آشناست، کار چشم توست.

### 6.2 IP واقعی از کدام hop

موقعیت : زنجیره‌ی Received چند خط با IP دارد.
‏junior : اولین IP ای را که می‌بیند (بالاترین یا هر کدام) به‌عنوان فرستنده برمی‌دارد.
‏senior : از پایین می‌خواند، اولین hop ای را که یکی از سرورهای خودش نوشته پیدا می‌کند، و IP «from» همان hop را برمی‌دارد. خط‌های پایین‌تر جعل‌شدنی‌اند.
درس : فقط به مُهری اعتماد کن که زیرساخت خودت زده.

### 6.3 کلیک برای «اطمینان»

موقعیت : می‌خواهی ببینی لینک واقعاً کجا می‌رود.
‏junior : از مرورگر workstation روی لینک کلیک می‌کند یا hover می‌کند تا preview بیاید.
‏senior : ‏href را از HTML می‌خواند، دامنه را در سرویس ایزوله بررسی می‌کند، و اگر رفتار لازم است در sandbox detonate می‌کند. هیچ‌وقت از host خودش.
درس : «نگاه کردن» به یک URL زنده خودش یک اقدام است؛ از جای درست انجامش بده.

### 6.4 scope از جای درست

موقعیت : باید بگویی چند نفر این email را دارند.
‏junior : یک search mailbox می‌زند و تعداد نتایج را گزارش می‌کند.
‏senior : از message tracking و EventId ‏DELIVER استفاده می‌کند، چون DELIVER دقیقاً «الان در mailbox است» را می‌گوید، و distribution list‌ها (EXPAND) و FAIL‌ها را جدا می‌کند. search mailbox ممکن است پاک‌شده‌ها را هم بیاورد و ResultSize هم ببُرد.
درس : scope یک عدد نیست؛ یک فهرست با وضعیت تحویل هر گیرنده است.

### 6.5 حذف، بدون از دست دادن شاهد

موقعیت : می‌خواهی message را از همه‌ی mailbox‌ها پاک کنی.
‏junior : فوراً `Search-Mailbox -DeleteContent` می‌زند تا «تمام شود».
‏senior : اول یک کپی برای پرونده نگه می‌دارد، بعد با compliance purge ‏SoftDelete حذف می‌کند (قابل بازگشت)، و هر اقدام را با زمان UTC ثبت می‌کند. حذف دائمی را فقط وقتی لازم است.
درس : حذف یک اقدام containment است، نه نظافت؛ شاهد و قابل‌بازگشت‌بودن مهم‌اند.

### 6.6 attachment ‏«تمیز» که نیست

موقعیت : attachment یک ISO است و آنتی‌ویروس چیزی نگفته.
‏junior : چون AV ساکت است، بی‌خطر فرضش می‌کند.
‏senior : می‌داند ISO یک container است که MotW را دور می‌زند و AV اغلب محتوای داخل mount را دیر می‌بیند. mount را در telemetry (VHDMP Event 1) و اجرای فرزند از drive جدید را دنبال می‌کند.
درس : سکوت AV روی یک container یعنی «هنوز اجرا نشده»، نه «بی‌خطر».

### 6.7 عجله در containment، یا تأخیر در آن

موقعیت : host ‏WS02 payload را اجرا کرده و به C2 وصل شده.
‏junior : یا بلافاصله reimage می‌کند (شاهد RAM و persistence از بین می‌رود)، یا منتظر می‌ماند تا «مطمئن شود».
‏senior : host را از شبکه ایزوله می‌کند تا C2 قطع شود، ولی قبل از خاموش کردن یک snapshot با RAM می‌گیرد (شاهد memory، L2-03)، بعد تحلیل عمیق. قطع شبکه فوری است؛ پاک کردن بعد از جمع‌آوری شاهد.
درس : containment یعنی قطع دسترسی مهاجم، نه نابود کردن شاهد.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کار | مثال آماده |
|---|---|---|---|
| ‏`L1-04-Analyze-EmailHeader.ps1` | ‏PowerShell 7 | تحلیل header و Received | `pwsh ./L1-04-Analyze-EmailHeader.ps1 -Path ./msg.eml` |
| ‏`L1-04-Extract-IOCs.py` | ‏Python 3 | ‏IOC از .eml، defang‌شده | `python3 -I L1-04-Extract-IOCs.py ./msg.eml` |
| ‏`olevba` | ‏oletools 0.60.2 | ‏macro استاتیک | `olevba --decode ./sample.docm` |
| ‏`oleid` | ‏oletools | نشانه‌های فایل OLE | `oleid ./sample.docm` |
| ‏`Get-MessageTrackingLog` | ‏Exchange SE، EMS | رکوردهای مسیر message | `Get-MessageTrackingLog -MessageId '<a1b2...8>' -ResultSize Unlimited` |
| ‏`L1-04-Get-PhishingScope.ps1` | ‏EMS روی EX01 | ‏scope همه‌ی گیرنده‌ها | `.\L1-04-Get-PhishingScope.ps1 -MessageId '<a1b2...8>' -Start (Get-Date '2026-12-10T08:00Z') -End (Get-Date '2026-12-10T12:00Z')` |
| ‏compliance purge | ‏EMS | حذف قابل‌بازگشت | `New-ComplianceSearchAction -SearchName X -Purge -PurgeType SoftDelete` |
| ‏`L1-04-Remove-PhishingMessage.ps1` | ‏EMS روی EX01 | حذف با روش درست، dry run پیش‌فرض | `.\L1-04-Remove-PhishingMessage.ps1 -SearchQuery '...' -Execute` |
| ‏`Search-Mailbox -DeleteContent` | ‏EMS (قدیمی) | حذف دائمی | `Search-Mailbox -Identity u -SearchQuery '...' -DeleteContent -Force` |
| ‏Wazuh DQL زنجیره | ‏Wazuh | فعالیت host قربانی | `agent.name:WS02 and rule.id:(101401 or 101410 or 101412 or 101415 or 101421)` |
| ‏VHDMP mount | ‏Wazuh DQL | ‏mount ‏ISO/IMG | `data.win.system.providerName:"Microsoft-Windows-VHDMP" and data.win.system.eventID:1` |
| ‏Hunt IOC شبکه | ‏Security Onion | ‏callout | `dns.query.name:"cdn-invoices.net" OR tls.server_name:"cdn-invoices.net"` |
| ‏FakeNet-NG | detonation VM | جعل DNS/سرور و log | `fakenet` (طبق runbook، روی VM ایزوله) |
| ‏defang دستی | هر ویرایشگر | امن کردن IOC در ticket | `hxxps://corp-invoice-portal[.]com` |

نماد `|` در مثال‌های DQL جداکننده‌ی منطقی نیست؛ همان‌طور که نوشته شده در نوار جست‌وجو بگذار.

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» بعد از بخش 10 آمده‌اند. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای، آسان)** : زنجیره‌ی Received را از کدام سمت می‌خوانی تا اولین hop را پیدا کنی؟
الف) از بالا؛ بالاترین خط اولین hop است.
ب) از پایین؛ پایین‌ترین خط اولین (قدیمی‌ترین) hop است.
ج) ترتیب مهم نیست.
د) بر اساس زمان هر خط، صرف‌نظر از جای آن.

**سؤال 2 (چندگزینه‌ای، آسان)** : ‏SPF کدام هویت را بررسی می‌کند؟
الف) دامنه‌ی `From` قابل‌مشاهده.
ب) دامنه‌ی `Return-Path` (envelope from).
ج) دامنه‌ی `d=` در امضای DKIM.
د) ‏`Reply-To`.

**سؤال 3 (پاسخ کوتاه)** : چرا «spf=pass و dkim=pass و dmarc=pass» به‌تنهایی نمی‌گوید email قابل اعتماد است؟ یک جمله.

**سؤال 4 (پاسخ کوتاه)** : تفاوت دقیق چیزی که DMARC چک می‌کند با چیزی که SPF چک می‌کند چیست؟

**سؤال 5 (چندگزینه‌ای، متوسط)** : مهاجم یک HTML attachment می‌فرستد که در مرورگر یک ISO می‌سازد. چرا gateway شبکه ممکن است چیزی نبیند؟
الف) چون HTML رمزنگاری‌شده است.
ب) چون payload از شبکه دانلود نمی‌شود، در خودِ مرورگر از داده‌ی داخل HTML ساخته می‌شود.
ج) چون gateway ‏HTML را اسکن نمی‌کند.
د) چون ISO همیشه مجاز است.

**سؤال 6 (چندگزینه‌ای، متوسط)** : چرا مهاجم‌ها از container مثل ISO استفاده می‌کنند؟
الف) چون فشرده‌تر است.
ب) چون فایل‌های داخل یک ISO ‏mount‌شده ممکن است Mark of the Web را به ارث نبرند و کنترل‌های مبتنی بر MotW دور زده شوند.
ج) چون Exchange فقط ISO را تحویل می‌دهد.
د) چون ISO قابل امضا با DKIM است.

**سؤال 7 (خواندن log)** : این خط را روی WS02 می‌بینی :

```text
09:03:11Z  rule 101412 level 12  WS02  powershell.exe -w hidden -nop -enc SQBFAFgA...  parent=explorer.exe
```

سه نشانه‌ی مشکوک را نام ببر و بگو قدم بعدی چیست.

**سؤال 8 (نوشتن query)** : یک query در Exchange Management Shell بنویس که همه‌ی گیرنده‌های یک message را با Message-ID مشخص، بدون بریده شدن، از همه‌ی transport server‌ها پیدا کند.

**سؤال 9 (نوشتن rule / query)** : یک Wazuh DQL بنویس که mount شدن یک ISO/IMG را از channel ‏VHDMP روی هر host نشان دهد.

**سؤال 10 (چندگزینه‌ای، متوسط)** : کدام EventId در message tracking می‌گوید message «الان در mailbox کاربر است»؟
الف) RECEIVE
ب) DELIVER
ج) DEFER
د) DROP

**سؤال 11 (پاسخ کوتاه)** : چرا قبل از حذف یک phishing message باید یک کپی نگه داری، و کدام روش حذف قابل بازگشت است؟

**سؤال 12 (پاسخ کوتاه)** : دامنه‌ی `From` به شکل `xn--...` است. این چیست و چه می‌کنی؟

**سؤال 13 (مصاحبه‌ای، از بینش 6.1)** : همکارت می‌گوید «DMARC ‏pass است، پس email واقعی است، ticket را ببند». جواب تو چیست؟

**سؤال 14 (مصاحبه‌ای، از بینش 6.3)** : می‌خواهی مطمئن شوی لینک کجا می‌رود. مرحله به مرحله چه می‌کنی که امن باشد؟

**سؤال 15 (مصاحبه‌ای، از بینش 6.4)** : چطور دقیقاً می‌گویی چند نفر این phishing را گرفتند و چرا search mailbox کافی نیست؟

**سؤال 16 (خواندن header)** : این را در header می‌بینی :

```text
From: Corp Internal | Billing <billing@corp-internal-billing.com>
Reply-To: billing-reply@mailbox-corp.com
Authentication-Results: edge.corp.internal; spf=pass dkim=pass dmarc=pass header.from=corp-internal-billing.com
```

دو یافته‌ی مشکوک را نام ببر.

**سؤال 17 (چندگزینه‌ای، متوسط)** : ‏`Reply-To` یک دامنه‌ی متفاوت از `From` و از هر دامنه‌ی سازمان دارد. این بیشتر به کدام می‌خورد؟
الف) یک خطای پیکربندی بی‌خطر همیشگی.
ب) نشانه‌ی رایج BEC / جمع‌آوری پاسخ به یک دامنه‌ی مهاجم.
ج) یعنی DKIM شکسته است.
د) یعنی SPF ‏pass نشده.

**سؤال 18 (پاسخ کوتاه)** : چرا نمونه‌ای که ممکن است داده‌ی مشتری داشته باشد را به یک sandbox عمومی آپلود نمی‌کنی؟ جایگزین چیست؟

**سؤال 19 (سناریو)** : یک موج phishing به 400 کاربر رسیده. اسکریپت scope فقط ~1000 رکورد برمی‌گرداند و تو شک داری که ناقص است. علت محتمل چیست و چطور درستش می‌کنی؟

**سؤال 20 (سناریو)** : ‏Sysmon روی WS02 ‏Event 3 به یک دامنه‌ی مخرب نشان می‌دهد، ولی Security Onion هیچ alert ای برای آن callout ندارد. دو دلیل محتمل بگو و چطور هر کدام را رد یا تأیید می‌کنی.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل. جدا از سؤال‌های آزمون.

1. ‏[L1] جریان یک email را از فرستنده تا inbox کاربر توضیح بده و بگو مدافع در هر نقطه چه telemetry دارد.
2. ‏[L1] تفاوت SPF، DKIM و DMARC را در یک دقیقه بگو. هر کدام کدام هویت را چک می‌کنند؟
3. ‏[L1] یک کاربر یک email مشکوک گزارش می‌کند. اولین کاری که می‌کنی چیست، و چه کاری هرگز نمی‌کنی؟
4. ‏[L2] «walk me through» : یک header کامل به تو می‌دهم. چطور IP واقعی فرستنده را پیدا می‌کنی؟
5. ‏[L2] ‏HTML smuggling چیست و چرا کنترل‌های شبکه را دور می‌زند؟ کجا آن را می‌گیری؟
6. ‏[L2] چرا مهاجم‌ها از macro به سمت ISO و LNK رفتند؟ این برای تشخیص تو چه معنایی دارد؟
7. ‏[L2] یک phishing تأیید شد. چطور scope را تعیین می‌کنی و با چه ابزاری؟
8. ‏[L2] message را می‌خواهی از mailbox‌ها حذف کنی. چه روشی، و چه چیزی را قبل از حذف رعایت می‌کنی؟
9. ‏[L2] «what would you check first» : alert می‌گوید یک host یک ISO را mount کرده. اول چه نگاه می‌کنی؟
10. ‏[L3] یک email که SPF، DKIM و DMARC همه pass هستند، چطور می‌تواند هنوز phishing باشد؟ (اینجا جواب بدیهی ناقص است.)
11. ‏[L3] طراحی کن : برای یک سازمان، یک فرایند phishing response از گزارش کاربر تا بستن، با نقش‌ها و ابزارها.
12. ‏[L3] یک کاربر می‌گوید «فقط روی لینک کلیک کردم و بستم». چطور تعیین می‌کنی چیزی اجرا شده یا نه؟ (جواب «اگر چیزی دانلود نشده پس امن است» ناقص است.)
13. ‏[L2] از تجربه‌ی lab خودت : یک email را چطور از header تا verdict و scope تحلیل کردی؟
14. ‏[L3] تفاوت containment یک host آلوده‌ی phishing با پاک کردن فوری آن چیست، و چرا ترتیب مهم است؟
15. ‏[L2] یک گیرنده یک distribution list است. چرا این scope را پیچیده می‌کند و چه می‌کنی؟

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با نسخه‌های رسمی فعلی

تاریخ بررسی : 11 دسامبر 2026. ‏baseline ‏lab همان می‌ماند؛ فقط اثر تفاوت‌ها گفته شده.

| مورد | ‏baseline پروژه | وضعیت رسمی فعلی | اثر روی این فصل |
|---|---|---|---|
| ‏Exchange | تعریف‌نشده؛ مخاطب تجربه‌ی Exchange دارد | ‏Exchange Server SE نسخه‌ی پشتیبانی‌شده‌ی on-prem است (2016 و 2019 به EOL نزدیک/رسیده‌اند). طبق منابع، CU1 برای SE تا اواخر 2026 هنوز قطعی GA نشده بود؛ به‌روزرسانی‌ها به‌شکل SU و HU می‌آیند. OS‌های پشتیبانی : Windows Server 2019/2022/2025؛ نیازمند .NET 4.8/4.8.1. نسخه‌ی trial بدون product key تا 180 روز | این فصل EX01 را Exchange SE روی Windows Server 2022 فرض می‌کند. `Get-MessageTrackingLog` و `Search-Mailbox` روی SE هستند (on-prem only). برای lab، نسخه‌ی trial کافی است |
| ‏Get-MessageTrace(V2) | – | ‏`Get-MessageTrace` و `Get-MessageTraceV2` فقط cloud (Exchange Online) هستند، تا 90 روز تاریخچه | روی EX01 ‏on-prem نیستند؛ ما `Get-MessageTrackingLog` را استفاده می‌کنیم. فقط به‌عنوان افزوده ذکر شد |
| ‏MITRE ATT&CK | ‏v20 | ‏v20.1 (5 نوامبر 2026) | این فصل با v20.1. شناسه‌ها : T1566.001/.002، T1204.002، T1027.006 (HTML Smuggling، tactic ‏Stealth/TA0005)، T1553.005 (Mark-of-the-Web Bypass، tactic ‏Defense Impairment/TA0112) |
| ‏DMARC | ‏RFC 7489 | ‏DMARCbis در مه 2026 : RFC 9989/9990/9991 جای 7489 را گرفت. `v=DMARC1` همان است؛ تگ‌های pct/rf/ri منسوخ، np/psd اضافه، DNS Tree Walk به‌جای PSL | بخش 2.4 به‌روز شد. خواندن نتیجه برای Tier 1 فرقی نکرده |
| ‏Office macro | – | از 2022 اجرای macro اینترنتی پیش‌فرض بلاک (Access/Excel/PowerPoint/Visio/Word، فقط روی NTFS با MotW) | بخش 2.7 : علت کوچ مهاجم‌ها به container و LNK |
| ‏MotW / ISO | – | به‌روزرسانی نوامبر 2022 (مرتبط با CVE-2022-41091) MotW را به محتوای ISO ‏mount‌شده هم رساند؛ استفاده از ISO افت کرد ولی هنوز رایج است | بخش 2.7/2.8 : mount را با channel ‏VHDMP ببین |
| ‏oletools | – | ‏0.60.2 (ژوئیه 2024 طبق منابع؛ نسخه‌ی جدیدتر پیدا نشد) | ابزار static این فصل برای Office |
| ‏FakeNet-NG | – | ‏3.5 طبق aggregator‌ها (صفحه‌ی releases رسمی را مستقیم تأیید نکردم) | ابزار جعل شبکه در detonation VM |
| ‏swaks | – | نسخه‌ی 2024 : از 20231105 دیگر حدس نمی‌زند؛ برای فایل باید `@` پیش از مسیر بگذاری | اگر برای تولید نمونه‌ی تست در lab از swaks استفاده می‌کنی |

### 10.2 افزوده‌های این فصل

- افزوده : ‏EX01 (Exchange Server SE) به lab اضافه شد، 10.10.10.15، agent 005. دلیل : بدون منبع message tracking و mailbox، phishing response ناقص است. یک ردیف به as-built و یک ردیف به health checklist اضافه کن (مثل بقیه‌ی host‌ها، یک canary ساده : یک email تست با subject یکتا و دنبال کردن DELIVER در message tracking).
- افزوده : جمع‌آوری channel ‏`Microsoft-Windows-VHDMP/Operational` در گروه `windows`. دلیل : بدون آن mount شدن ISO/IMG/VHD دیده نمی‌شود، و این امروز مسیر اصلی تحویل payload است.
- افزوده : ‏detonation segment (`vmbr3`) و یک detonation VM با FakeNet-NG 3.5، ایزوله مثل attacker segment. دلیل : نمونه باید جایی اجرا شود که به LAN و اینترنت راه ندارد. شبکه‌ی کامل تحلیل بدافزار را L2-07 می‌سازد؛ این یک نسخه‌ی سبک است.
- افزوده : اسکریپت‌های `L1-04-Analyze-EmailHeader.ps1`، `L1-04-Extract-IOCs.py`، `L1-04-Get-PhishingScope.ps1`، `L1-04-Remove-PhishingMessage.ps1`. دلیل : کارهای مکانیکی (مرتب‌کردن Received، استخراج و defang ‏IOC، scope بدون بریدگی، حذف با dry run پیش‌فرض) زیر فشار زمان اشتباه می‌شوند.
- افزوده : rule‌های Wazuh (101400-101499)، Sigma و Suricata (1130010-1130019) برای زنجیره‌ی delivery تا detonation. دلیل : تشخیص باید هم سمت host و هم سمت شبکه باشد.
- افزوده : قاعده‌ی «شاهد قبل از حذف» و ترجیح compliance purge ‏SoftDelete بر Search-Mailbox -DeleteContent. دلیل : حذف یک containment است، نه نظافت.
- افزوده : همه‌ی IOC‌ها در خروجی ابزارها و در ticket defang می‌شوند. دلیل : یک لینک زنده در ticket را یک همکار بعداً کلیک می‌کند.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏learn.microsoft.com، Message tracking | مسیر پیش‌فرض log (`%ExchangeInstallPath%TransportRoles\Logs\MessageTracking`)، prefix‌ها (MSGTRK/MSGTRKMA/MSGTRKMD/MSGTRKMS)، فهرست کامل EventId (RECEIVE، DELIVER، FAIL، DEFER، DROP، EXPAND، REDIRECT، AGENTINFO، HARECEIVE، HAREDIRECT…)، field‌ها و Source‌ها (STOREDRIVER، SMTP، AGENT…) |
| ‏learn.microsoft.com، Get-MessageTrackingLog | on-prem only؛ applies to 2010-2019 و SE؛ ResultSize پیش‌فرض 1000؛ Start/End با قالب تاریخ محلی، field زمان UTC؛ پارامترها شامل Server، Source، NetworkMessageId (اخیرها فقط 2016+/SE) |
| ‏learn.microsoft.com، Search-Mailbox | on-prem only؛ applies to SE؛ ‏-DeleteContent نیازمند نقش Mailbox Import Export؛ منسوخ‌شدن فقط در cloud؛ -EstimateResultOnly/-LogOnly/-LogLevel Full؛ محدودیت 10000 نتیجه در هر mailbox |
| ‏learn.microsoft.com، Delete messages (eDiscovery) | روش توصیه‌شده برای 2016/2019/SE : New-ComplianceSearch سپس New-ComplianceSearchAction -Purge؛ محدودیت 10 آیتم در هر mailbox؛ نقش Mailbox Search |
| ‏learn.microsoft.com، New-ComplianceSearchAction | ‏-Purge روی on-prem (SE) پشتیبانی می‌شود؛ PurgeType : SoftDelete و HardDelete (HardDelete فقط cloud)؛ 10 آیتم در هر mailbox؛ تا 50000 mailbox در یک search |
| ‏learn.microsoft.com، Get-MessageTraceV2 | cloud-only؛ تا 90 روز؛ خروجی UTC؛ روی on-prem SE نیست |
| ‏attack.mitre.org، T1027.006 / T1553.005 / T1566.001 / T1566.002 / T1204.002 | نام و tactic هر تکنیک؛ T1027.006 زیر Stealth (TA0005)؛ T1553.005 زیر Defense Impairment (TA0112)؛ سایت «ATT&CK content v20.1» |
| ‏learn.microsoft.com، internet-macros-blocked | بلاک پیش‌فرض macro اینترنتی از 2022، پنج app، وابسته به MotW روی NTFS |
| ‏MSRC/NVD/Red Canary/Zscaler/bleepingcomputer | ‏CVE-2022-41091 و این‌که به‌روزرسانی نوامبر 2022 MotW را به محتوای ISO رساند؛ افت استفاده از ISO. (منابع وبلاگی، فقط برای تأیید رفتار) |
| ‏dmarc.org و Security Boulevard/Red Sift | ‏DMARCbis = RFC 9989/9990/9991، مه 2026، جایگزین RFC 7489؛ تگ‌های np/psd، منسوخ‌شدن pct/rf/ri، DNS Tree Walk |
| ‏pypi/ecosyste.ms (oletools)، newreleases.io (FakeNet-NG)، manpage swaks | نسخه‌ها : oletools 0.60.2، FakeNet-NG 3.5، رفتار `@` در swaks 2024 |
| ‏docs.rspamd.com، milter_headers | روش stamp کردن Authentication-Results اگر در lab از rspamd به‌عنوان gateway استفاده شود (اختیاری) |
| ‏Velociraptor ISOMount artifact، PSGumshoe | ‏VHDMP ‏EventID‌ها : 1 (mount)، 2 (unmount)، 12 (نوع/مسیر image) |

### 10.4 موارد نامطمئن برای تأیید در lab

1. ‏rule داخلی Wazuh 4.14.11 برای Sysmon Event 22 (فرض `61650`). با `wazuh-logtest -v` روی یک رویداد DNS واقعی تأیید کن که این parent است و child ما (101420) زودتر توسط یک rule داخلی دیگر shadow نمی‌شود.
2. ‏path دقیق field برای channel ‏VHDMP در Wazuh (`data.win.system.providerName` و این‌که eventID به‌عنوان رشته می‌آید). با logtest API و log_format eventchannel تست کن.
3. این‌که agent ‏Wazuh پس از افزودن `<localfile>` برای `Microsoft-Windows-VHDMP/Operational` بدون خطا این channel را می‌خواند (نام دقیق channel و دسترسی).
4. رفتار دقیق rule 101410 : regex مسیر drive letter و این‌که فایل‌های قانونی روی درایوهای شبکه/USB چقدر false positive می‌سازند. در lab خودت tune کن.
5. این‌که `Get-MessageTrackingLog` روی Exchange SE دقیقاً همان EventId‌ها و field‌ها را برمی‌گرداند که مستندات 2016/2019 می‌گویند (به‌احتمال زیاد بله، ولی روی نسخه‌ی نصب‌شده‌ی خودت تأیید کن).
6. تعارض مستندات درباره‌ی «10000» : صفحه‌ی Search-Mailbox می‌گوید تا 10000 نتیجه در هر mailbox؛ صفحه‌ی delete-messages می‌گوید حداکثر 10000 mailbox در یک search. هر دو را در محیط خودت بسنج.
7. در دسترس بودن compliance search cmdlet‌ها (`New-ComplianceSearch`) روی Exchange SE ‏on-prem و این‌که نقش Mailbox Search به‌درستی اختصاص یافته. روی بعضی نصب‌ها نیازمند پیکربندی In-Place eDiscovery/Compliance است.
8. این‌که نسخه‌ی trial ‏Exchange SE بدون product key همه‌ی این cmdlet‌ها را می‌دهد (message tracking و compliance). طبق منابع، trial مثل Standard کار می‌کند، ولی تأیید کن.
9. رفتار stamp کردن `Authentication-Results` : در lab ما فرض شد یک edge/gateway این را می‌گذارد. اگر فقط EX01 داری، باید Sender ID agent یا یک transport agent/gateway (مثلا rspamd) را فعال کنی تا این header ساخته شود. مسیر دقیق را خودت بساز.
10. این‌که به‌روزرسانی MotW برای ISO در build فعلی Windows 11 24H2 دقیقاً چطور رفتار می‌کند (آیا همه‌ی فایل‌های داخل ISO ‏MotW می‌گیرند یا موارد خاص). این نسخه‌به‌نسخه فرق دارد؛ در lab تست کن.
11. نسخه‌ی دقیق و صفحه‌ی releases رسمی FakeNet-NG (3.5 از aggregator؛ GitHub را مستقیم تأیید نکردم) و این‌که روی Windows 11 در حالت پیش‌فرض همه‌ی ترافیک محلی را می‌گیرد.
12. وضعیت GA و شماره‌ی CU/SU جاری Exchange Server SE در زمان ساخت lab تو (در حال تغییر است).
13. شکل دقیق خروجی `Get-MessageTrackingLog` برای رکورد EXPAND یک distribution list و این‌که اعضا در همان رکورد می‌آیند یا باید جدا resolve شوند.
14. ‏SID‌های Suricata محلی (1130010-1130015) با ruleset فعلی SO تداخل نداشته باشند و روش افزودن local rule در نسخه‌ی SO 2.4 تو (همان مورد نامطمئن L1-03).

## پاسخ‌نامه‌ی آزمون

**پاسخ 1 : ب.** از پایین؛ هر سرور خط خودش را بالای بقیه اضافه می‌کند، پس پایین‌ترین قدیمی‌ترین است.

**پاسخ 2 : ب.** ‏SPF آدرس `Return-Path` (envelope from) را با IP فرستنده می‌سنجد، نه `From` قابل‌مشاهده را.

**پاسخ 3 :** چون pass فقط ثابت می‌کند message واقعاً از دامنه‌ی `From` آمده و دست‌نخورده است؛ اگر آن دامنه خودِ دامنه‌ی مهاجم (lookalike) باشد، همه pass می‌شوند و باز هم phishing است.

**پاسخ 4 :** ‏SPF فقط چک می‌کند IP فرستنده برای دامنه‌ی `Return-Path` مجاز است. DMARC چک می‌کند دامنه‌ی `From` قابل‌مشاهده با SPF **یا** DKIM هم‌راستا (aligned) باشد و سیاست دامنه را اعمال می‌کند. یعنی DMARC همان هویتی را محافظت می‌کند که کاربر می‌بیند.

**پاسخ 5 : ب.** ‏payload در خودِ مرورگر از داده‌ی داخل HTML (مثلاً base64 و Blob) ساخته می‌شود؛ هیچ دانلودی از شبکه رخ نمی‌دهد که gateway اسکنش کند. این همان HTML smuggling (T1027.006) است.

**پاسخ 6 : ب.** فایل‌های داخل یک ISO ‏mount‌شده ممکن است MotW را به ارث نبرند، پس Office/SmartScreen که به MotW تکیه می‌کنند دور زده می‌شوند (T1553.005).

**پاسخ 7 :** سه نشانه : `-w hidden` (پنجره مخفی)، `-enc` (command رمزشده‌ی base64)، و parent ‏`explorer.exe` یعنی کاربر دستی اجرا کرده (double-click). قدم بعدی : رشته‌ی base64 را در محیط امن decode کن تا command واقعی را ببینی، host را ایزوله کن، و دنبال callout/persistence بگرد.

**پاسخ 8 :**
```powershell
Get-TransportService | ForEach-Object {
  Get-MessageTrackingLog -Server $_.Name `
    -MessageId '<a1b2c3d4e5f6a7b8@corp-internal-billing.com>' -ResultSize Unlimited
}
```
نکته‌ها : همه‌ی سرورها، و `ResultSize Unlimited` تا بریده نشود.

**پاسخ 9 :**
```text
data.win.system.providerName:"Microsoft-Windows-VHDMP" and data.win.system.eventID:1
```
(در Wazuh با rule 101401 هم همین را level 5 علامت می‌زند.)

**پاسخ 10 : ب.** ‏DELIVER یعنی به mailbox تحویل شد (source اغلب STOREDRIVER)؛ همان فهرست حذف است.

**پاسخ 11 :** چون حذف یک containment است و اصل message شاهد است؛ اگر نگهش نداری شاهد را از دست می‌دهی. روش قابل بازگشت : compliance purge با `PurgeType SoftDelete` (می‌رود به Recoverable Items). `Search-Mailbox -DeleteContent` دائمی است.

**پاسخ 12 :** ‏`xn--` یعنی دامنه IDN/Punycode است (ممکن است homoglyph باشد). آن را decode کن تا کاراکترهای واقعی یونیکد را ببینی و با دامنه‌ی واقعی مقایسه کن؛ احتمالاً lookalike است.

**پاسخ 13 :** ‏DMARC ‏pass فقط می‌گوید از دامنه‌ی `From` آمده. باید خود دامنه‌ی `From` را بررسی کنم؛ اگر lookalike باشد (مثل این مورد)، email مخرب است با وجود pass. ticket را نمی‌بندم تا دامنه و محتوا را چک کنم.

**پاسخ 14 :** ‏href را از HTML می‌خوانم (نه کلیک، نه hover در کلاینت چون preview هم GET می‌زند)؛ آن را defang می‌کنم؛ دامنه را در سرویس تحلیل URL ایزوله بررسی می‌کنم؛ اگر رفتار اجرا لازم است در detonation VM با FakeNet. هرگز از host خودم باز نمی‌کنم.

**پاسخ 15 :** از message tracking و EventId ‏DELIVER استفاده می‌کنم تا دقیقاً بدانم چه کسی message را در mailbox دارد، و EXPAND (distribution list) و FAIL را جدا می‌کنم. search mailbox کافی نیست چون ممکن است پاک‌شده‌ها را هم بیاورد، وضعیت تحویل را نمی‌گوید، و با ResultSize می‌بُرد.

**پاسخ 16 :** یکی : دامنه‌ی `From` ‏(`corp-internal-billing.com`) lookalike است، نه `corp.internal`؛ auth برای همان دامنه‌ی جعلی pass شده. دو : `Reply-To` به یک دامنه‌ی سومِ ناشناس (`mailbox-corp.com`) می‌رود — نشانه‌ی جمع‌آوری پاسخ.

**پاسخ 17 : ب.** ‏Reply-To به دامنه‌ی غریبه نشانه‌ی رایج BEC است؛ جواب کاربر به مهاجم می‌رود.

**پاسخ 18 :** چون آپلود یعنی خروج داده از سازمان (نشت داده)؛ یک document داخلی آلوده ممکن است محتوای حساس داشته باشد. جایگزین : sandbox خودمیزبان یا detonation VM ایزوله‌ی داخلی (این فصل، FakeNet).

**پاسخ 19 :** علت محتمل : `ResultSize` پیش‌فرض 1000 رکورد را بریده. درست‌کردن : `-ResultSize Unlimited` و جست‌وجو روی همه‌ی transport server‌ها (`Get-TransportService`)، و ترجیحاً با Message-ID دقیق به‌جای subject.

**پاسخ 20 :** دلیل ۱ : ‏mirror آن جریان را نگرفته (مثلاً east-west که از SPAN رد نمی‌شود، یا offload). رد/تأیید : یک جریان east-west شناخته‌شده را در SO جست‌وجو کن (تست L1-03)، و `tcpdump` روی sensor بزن. دلیل ۲ : ترافیک TLS بود و SNI نبود/رمزشده، یا rule ‏Suricata برای آن IOC فعال نبود. رد/تأیید : در Zeek ‏conn.log همان اتصال را پیدا کن (حتی بدون rule)، و فعال‌بودن SID محلی (1130010-1130015) را چک کن.

## پاسخ‌نامه‌ی مصاحبه

هر پاسخ : مدل کوتاه، چیزی که مصاحبه‌گر می‌سنجد، پاسخ ضعیف، و یک follow-up با جواب کوتاه.

### 1. ‏[L1] جریان email و telemetry

مدل : فرستنده → MTA مبدا → gateway/edge (SPF/DKIM/DMARC، A-R) → Exchange transport (routing، message tracking) → mailbox → کلاینت. telemetry : gateway نتیجه‌ی auth؛ Exchange message tracking (چه کسی گرفت)؛ mailbox خودِ header و attachment؛ host قربانی Sysmon/Security؛ sensor ترافیک خروجی.
می‌سنجد : آیا نقشه‌ی ذهنی مسیر و منابع داده را داری.
پاسخ ضعیف : «می‌آید به inbox». بدون نقاط telemetry؛ یعنی نمی‌داند کجا باید نگاه کند.
follow-up : header را از کجا می‌گیری؟ → از mailbox یا gateway، نه از message tracking.

### 2. ‏[L1] SPF/DKIM/DMARC

مدل : SPF ← IP مجاز برای `Return-Path`؛ DKIM ← امضای دامنه‌ی `d=`؛ DMARC ← هم‌راستایی `From` با SPF یا DKIM و اعمال سیاست.
می‌سنجد : آیا هر سه را از هم جدا می‌فهمی.
پاسخ ضعیف : «هر سه چک می‌کنند email واقعی است». مبهم؛ هویت هر کدام را نمی‌داند.
follow-up : کدام هویتی را محافظت می‌کند که کاربر می‌بیند؟ → DMARC.

### 3. ‏[L1] اولین کار با گزارش کاربر

مدل : raw header را بگیر (forward به‌صورت attachment)، هرگز کلیک نکن، نمونه را در پوشه‌ی جدا ذخیره کن، شروع به تحلیل header کن.
می‌سنجد : انضباط ایمنی و ترتیب درست.
پاسخ ضعیف : «لینک را باز می‌کنم ببینم چیست». خطرناک‌ترین کار.
follow-up : چرا hover هم کافی نیست؟ → preview ممکن است GET بزند.

### 4. ‏[L2] پیدا کردن IP واقعی فرستنده

مدل : زنجیره‌ی Received را از پایین بخوان، اولین hop ای که سرور خودت نوشته را پیدا کن، IP «from» همان hop را بردار؛ خط‌های پایین‌تر جعل‌شدنی‌اند.
می‌سنجد : آیا می‌دانی کجای زنجیره قابل اعتماد است.
پاسخ ضعیف : «اولین IP را برمی‌دارم». ممکن است جعلی باشد.
follow-up : چرا به hop‌های زیر اولین سرور خودت اعتماد نمی‌کنی؟ → مهاجم آن‌ها را قبل از ورود اضافه کرده.

### 5. ‏[L2] HTML smuggling

مدل : attachment یک HTML است که payload را در مرورگر از داده‌ی داخلی (base64/Blob، anchor download) می‌سازد؛ چون دانلودی از شبکه نیست، gateway چیزی نمی‌بیند. تشخیص سمت endpoint : فایل ساخته‌شده در Downloads و باز شدنش.
می‌سنجد : فهم چرایی دور زدن کنترل شبکه و جای درست تشخیص.
پاسخ ضعیف : «یک ویروس در HTML». مکانیزم و محل تشخیص را نمی‌داند.
follow-up : کدام Sysmon event کمک می‌کند؟ → Event 11 (file create) و 1 (اجرای mshta/wscript روی فایل Downloads).

### 6. ‏[L2] کوچ از macro به ISO/LNK

مدل : بعد از بلاک پیش‌فرض macro اینترنتی (2022، وابسته به MotW)، مهاجم به container رفت که MotW را دور می‌زد و به LNK/HTA. برای تشخیص : دیگر فقط به فرزند Office نگاه نکن؛ mount شدن image (VHDMP) و اجرای فرزند از drive جدید و LNK→interpreter را ببین.
می‌سنجد : آیا تکامل تکنیک و اثرش بر تشخیص را می‌فهمی.
پاسخ ضعیف : «macro بلاک شده پس امن است». جابه‌جایی مهاجم را ندیده.
follow-up : چرا ISO استفاده‌اش افت کرد؟ → به‌روزرسانی نوامبر 2022 MotW را به محتوای ISO رساند.

### 7. ‏[L2] تعیین scope

مدل : با Message-ID در message tracking روی همه‌ی transport server‌ها، ResultSize Unlimited؛ فهرست DELIVER = گیرنده‌هایی که الان دارند؛ EXPAND و FAIL را جدا کن.
می‌سنجد : ابزار درست و دقت در «گرفتن» در برابر «تحویل».
پاسخ ضعیف : «یک search می‌زنم و تعداد را می‌گویم». وضعیت تحویل و بریدگی را نمی‌بیند.
follow-up : چرا Message-ID بهتر از subject است؟ → دقیق و مستقل از سرور؛ subject زیررشته‌ای و پر‌خطاست.

### 8. ‏[L2] حذف message

مدل : اول شاهد را نگه دار، بعد compliance purge ‏SoftDelete (قابل بازگشت، 10 آیتم/mailbox، دوباره اگر ماند)، هر اقدام با زمان UTC ثبت شود؛ Search-Mailbox -DeleteContent فقط وقتی compliance نیست.
می‌سنجد : انضباط DFIR و شناخت روش‌های نسخه.
پاسخ ضعیف : «DeleteContent می‌زنم». دائمی و بدون شاهد.
follow-up : کجا می‌رود بعد از SoftDelete؟ → Recoverable Items تا پایان retention.

### 9. ‏[L2] اول چه نگاه می‌کنی وقتی host یک ISO mount کرده

مدل : VHDMP Event 1 (چه image، مسیر)، بعد Sysmon : چه process ای از drive جدید با parent explorer اجرا شد، بعد commandline آن (powershell -enc؟)، بعد Event 3/22 برای callout.
می‌سنجد : ترتیب تحقیق از mount تا اجرا تا شبکه.
پاسخ ضعیف : «host را reimage می‌کنم». قبل از فهمیدن و بدون شاهد.
follow-up : mount به‌تنهایی حادثه است؟ → نه، تا اجرای مشکوک دنبالش نیاید؛ level پایین برای correlation.

### 10. ‏[L3] همه pass ولی هنوز phishing (جواب بدیهی ناقص)

مدل : auth هویت `From` را اثبات می‌کند، نه اعتماد را. اگر دامنه‌ی `From` خودِ دامنه‌ی مهاجم (lookalike/cousin) باشد، همه pass‌اند. همچنین display name spoofing و حساب داخلی compromise‌شده (که واقعاً از دامنه‌ی خودی auth می‌شود) هم pass می‌دهند.
می‌سنجد : آیا فراتر از «سبز = خوب» می‌روی.
پاسخ ضعیف : «اگر pass است پس معتبر است». همان تله.
follow-up : یک حساب داخلی hijack‌شده چه؟ → auth ‏pass می‌دهد چون واقعاً از دامنه‌ی خودی است؛ باید به رفتار نگاه کنی نه فقط auth.

### 11. ‏[L3] طراحی فرایند phishing response

مدل : صندوق گزارش و دکمه‌ی report در کلاینت؛ triage (header، static، در صورت لزوم detonation)؛ scope با message tracking؛ containment (حذف، بلاک IOC، host)؛ ثبت IOC و اشتراک (MISP بعداً)؛ metric و آموزش کاربر. نقش‌ها : Tier 1 triage، Tier 2 host/incident، IT برای حذف و بلاک.
می‌سنجد : دید فرایندی و نقش‌ها.
پاسخ ضعیف : فقط «email را پاک می‌کنیم». بدون scope، شاهد، IOC، metric.
follow-up : چطور می‌فهمی فرایند کار می‌کند؟ → زمان گزارش تا حذف، درصد کاربرانی که گزارش دادند نه کلیک کردند.

### 12. ‏[L3] «فقط کلیک کردم و بستم» (جواب بدیهی ناقص)

مدل : نبودِ دانلود یعنی امن نیست؛ کلیک می‌تواند credential را در صفحه‌ی جعلی لو داده باشد، یا HTML smuggling بی‌سروصدا فایل ساخته باشد، یا لینک drive-by بوده. چک : Sysmon روی host (فایل جدید در Downloads، اجرای mshta/powershell)، Security Onion برای callout، و اگر صفحه‌ی login بود، reset credential و بررسی logon بعدی.
می‌سنجد : آیا فرض «دانلود نشد پس امن است» را رد می‌کنی.
پاسخ ضعیف : «چیزی دانلود نشده پس مشکلی نیست».
follow-up : اگر صفحه‌ی login بود؟ → credential را عوض‌شده فرض کن و logon‌های بعدی را بررسی کن.

### 13. ‏[L2] تجربه‌ی lab (قابل جواب از کار خودت)

مدل : یک نمونه را forward کردم، header را با اسکریپت خواندم (lookalike در From، Reply-To غریبه، IP واقعی از اولین hop قابل‌اعتماد)، static با extract/olevba، scope با Get-MessageTrackingLog (DELIVER)، verdict و حذف با compliance purge.
می‌سنجد : آیا واقعاً دست به کار شده‌ای.
پاسخ ضعیف : تعریف نظری بدون ابزار و بدون مقدار مشخص.
follow-up : سخت‌ترین قسمت چه بود؟ → تشخیص lookalike که همه‌ی auth را pass می‌کرد.

### 14. ‏[L3] containment در برابر پاک کردن فوری

مدل : containment یعنی قطع دسترسی مهاجم (ایزوله‌ی شبکه)؛ پاک کردن فوری (reimage) شاهد RAM و persistence را نابود می‌کند. ترتیب درست : ایزوله کن، snapshot با RAM بگیر، تحلیل کن، بعد پاک کن.
می‌سنجد : فهم تعادل بین توقف حمله و حفظ شاهد.
پاسخ ضعیف : «فوراً reimage». شاهد را از دست می‌دهد.
follow-up : چرا snapshot قبل از خاموش کردن؟ → RAM شاهد است و با خاموش شدن می‌رود.

### 15. ‏[L2] گیرنده‌ی distribution list

مدل : DL یک آدرس است ولی به چند mailbox باز (EXPAND) می‌شود؛ scope واقعی اعضای DL است، نه یک گیرنده. باید عضویت DL را resolve کنی و تحویل به هر عضو را چک کنی؛ حذف هم باید همه‌ی آن mailbox‌ها را پوشش دهد.
می‌سنجد : دقت در scope پشت یک آدرس گروهی.
پاسخ ضعیف : «یک گیرنده، یک نفر». عضوها را نمی‌بیند.
follow-up : از کجا عضوها را می‌گیری؟ → `Get-DistributionGroupMember`، و رکورد EXPAND در message tracking.

### لیست منابع و موارد نامطمئن

منابع چک‌شده و موارد نامطمئن این فصل در بخش‌های 10.3 و 10.4 بالا آمده‌اند.

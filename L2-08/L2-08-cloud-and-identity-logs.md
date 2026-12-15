# L2-08 : Cloud and identity logs

> فصل L2-08 از مسیر Tier 1 تا Tier 3. پیش‌نیاز : L1-02 ‏(خط لوله‌ی log و decoder و rule در Wazuh)، L1-03 ‏(lab استاندارد)، L1-04 ‏(تحلیل phishing و message tracking)، L2-01 ‏(فرایند IR، evidence log و PB-01). مکمل : L2-10 که قالب گزارش این حادثه را دارد، و L3-02 که Sigma را عمیق باز می‌کند.
> ‏Web search در این فصل انجام شد (13 دسامبر 2026). منابع و آنچه تأیید کردند در بخش 10.3 است. هر جزئیاتی که تأیید نشد، همان‌جا گفته شده و در بخش 10.4 فهرست شده.
> نمونه‌ها ساختگی هستند : همه‌ی sign-in log‌ها، audit log‌ها، رکوردهای unified audit log، رکوردهای CloudTrail و Azure Activity، خروجی دستورها و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از tenant زنده گرفته نشده‌اند. با هم سازگارند و در فایل `L2-08-sample-cloud-logs.jsonl` جمع شده‌اند.
> ‏IP‌ها از رنج‌های مستندسازی RFC 5737 هستند (`192.0.2.0/24`، `198.51.100.0/24`، `203.0.113.0/24`) و IPv6 از `2001:db8::/32`. ‏ASN‌ها از رنج مستندسازی RFC 5398 هستند. این آدرس‌ها در دنیای واقعی موقعیت جغرافیایی ندارند؛ شهر و کشور هر رکورد را خودم برای سناریو گذاشته‌ام. دامنه‌ها زیر `.example` هستند که برای مستندسازی رزرو شده.
> نسخه‌هایی که فصل بر اساسشان نوشته شده : ‏Microsoft Entra ID (رابط و schema دسامبر 2026، Graph ‏v1.0 و جاهایی که گفته شده beta)، ‏Microsoft Purview Audit ‏(Standard و Premium)، ‏Exchange Online PowerShell ‏(ExchangeOnlineManagement 3.x)، ‏Microsoft Graph PowerShell SDK ‏2.x، ‏Microsoft Extractor Suite ‏4.1.0، ‏Wazuh 4.14.11 ‏(as-built ‏L1-03)، ‏AWS CloudTrail ‏(record ‏eventVersion 1.10 در نمونه‌ها)، ‏Azure Activity log ‏(schema ‏Azure Monitor)، ‏MITRE ATT&CK v20.1، ‏Sigma با correlation ‏(spec ‏2.0).
> زمان‌ها همه UTC. دفتر مشتری ساختگی در دبی است (UTC+04:00). تهران UTC+03:30.
> تاریخ‌ها : تمرین‌های بخش 3 با رکوردهای 22 تا 28 فوریه 2027. حادثه‌ی بخش 4 ‏(INC-2027-007) از چهارشنبه 24 فوریه 2027 شروع می‌شود و سه‌شنبه 2 مارس 2027 کشف و مهار می‌شود.
> فایل‌های همراه در پوشه‌ی `L2-08/` :
> `L2-08-sample-cloud-logs.jsonl`، `L2-08-cloud-hunt.py`، `L2-08-hunt-config.json`، `L2-08-replay-to-wazuh.py`، `L2-08-wazuh-localfile.xml`، `L2-08-wazuh-rules.xml`، `L2-08-sigma-rules.yml`، `L2-08-kql-queries.kql`، `L2-08-Get-BECTriage.ps1`، `L2-08-playbook-bec.md`.

فرض‌هایی که خودم گرفتم و در فصل ثابت نگه داشتم :

- ‏lab فصل L1-03 هیچ tenant ‏Microsoft 365، Entra ID، AWS یا Azure ندارد. دلیل اول : طبق صفحه‌ی رسمی Microsoft، همه‌ی Microsoft Online Services در ایران در دسترس نیستند. دلیل دوم : tenant آزمایشی رایگان دیگر برای همه در دسترس نیست. پس تمرین‌ها روی سه منبع است : فایل ساختگی همین فصل، دیتاست عمومی Splunk ‏attack_data برای inbox rule، و دیتاست عمومی CloudTrail سایت flaws.cloud. هر کدام را در بخش 3.1 گفته‌ام.
- در روایت این فصل، سازمان lab ‏(`corp.internal`) یک tenant ‏Microsoft 365 با دامنه‌ی ایمیل `corp.example` دارد. هویت hybrid است : کاربرها از AD روی DC01 با Entra Connect Sync و password hash sync به Entra ID می‌روند. سرور Entra Connect بیرون از lab فرض شده.
- ‏mailbox‌های واحد مالی از ژانویه‌ی 2027 به Exchange Online منتقل شده‌اند. بقیه هنوز روی EX01 ‏(Exchange Server SE، فصل L1-04) هستند.
- ‏tenant لایسنس Entra ID P1 دارد، نه P2. برای همین فیلدهای risk در sign-in log مقدار `hidden` دارند. این عمداً است : بیشتر مشتری‌های کوچک دقیقاً همین وضع را دارند.
- کاربرهای تازه‌ی این فصل : `n.jafari` ‏(حساب‌های پرداختنی، finance)، `h.sadeghi` ‏(مدیر مالی)، `k.nouri` ‏(کارمند سابق). ‏`m.ahmadi` و `s.rahimi` همان کاربرهای L1-03 هستند. ‏`s.karimi` ‏(Tier 1) و `b.tehrani` ‏(handler و incident lead) همان نقش‌های L2-01 را دارند. ‏`b.tehrani` برای کار ادمین cloud حساب جدای `adm.b.tehrani@corp.example` دارد.
- ‏Wazuh از راه یک فایل replay روی SRV-LNX01 داده‌ی cloud را می‌خواند (agent 003). این فرمت replay مال همین فصل است، نه فرمت ماژول‌های office365 و ms-graph خود Wazuh. بخش 3.11 می‌گوید با tenant واقعی چه چیزی عوض می‌شود.
- شماره‌ی حادثه INC-2027-007 و ticket آن T-2071 است. ‏playbook این فصل PB-03 است (PB-01 در L2-01، PB-02 در L2-06).

> ‏**ایمنی و اخلاق** : این فصل هیچ حمله‌ای را روی هیچ tenant اجرا نمی‌کند. هیچ ابزار phishing، هیچ proxy ‏AiTM و هیچ اسکریپت سرقت توکن در آن نیست. تکنیک‌ها فقط تا حدی توضیح داده می‌شوند که بدانی چه ردی می‌گذارند. اگر روزی در tenant مشتری شبیه‌سازی کردی (مثلاً با ابزارهای رسمی attack simulation خود Microsoft)، فقط با مجوز کتبی و scope مکتوب.
> چیزهایی که عمداً حذف شده‌اند : (1) راه‌اندازی یا پیکربندی کیت‌های AiTM. دلیل : مدافع برای تشخیص به آن نیاز ندارد؛ رد آن در sign-in log کامل در فصل هست. (2) دستور گرفتن توکن با device code یا دزدیدن cookie. دلیل : همان. نسخه‌ی دفاعی، یعنی خواندن این رخدادها در log، کامل آمده.
> ‏**داده‌ی حساس** : sign-in log، UAL و message trace مشتری پر از داده‌ی شخصی است : نام، IP خانه، موضوع ایمیل، گاهی متن ایمیل. هر جا فصل به چنین داده‌ای می‌رسد، با برچسب «داده‌ی حساس» علامت خورده است. log مشتری را هرگز به سرویس عمومی، از جمله سرویس‌های AI، نده.

## 1. هدف فصل

تا این‌جا هر چه دیدی روی ماشین و شبکه‌ی خودت بود : 4624 روی DC، Sysmon روی WS01، Zeek روی so01.
در بیشتر سازمان‌های امروز، مهاجم اصلاً به شبکه‌ی داخلی نمی‌آید. یک password و یک session cookie برایش کافی است تا از هر جای دنیا وارد mailbox مدیر مالی شود.
این فصل یاد می‌دهد log‌های هویت و cloud را مثل 4624 بخوانی : sign-in log و audit log در Entra ID، unified audit log در Microsoft 365، و مفاهیم CloudTrail در AWS و Activity log در Azure.
بعد سه الگوی رایج را از روی همین log‌ها پیدا می‌کنی : MFA fatigue، سرقت توکن، و سوءاستفاده از OAuth consent، و یاد می‌گیری impossible travel کی واقعی است و کی نیست.
در پایان یک business email compromise کامل را از اولین ایمیل phishing تا حذف آخرین inbox rule بازسازی و مهار می‌کنی.
در کار واقعی، BEC یکی از پرتکرارترین ticket‌های L2 در سازمان‌های کوچک و متوسط است، و در مصاحبه‌ی SOC تقریباً همیشه یک سؤال درباره‌ی sign-in log یا inbox rule می‌آید.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

سه‌شنبه 2 مارس 2027، ساعت 09:05.
مدیر مالی، `h.sadeghi`، طبق رویه‌ی شرکت برای یک تغییر شماره حساب به شرکت Pars Logistics زنگ می‌زند. شماره را از قرارداد برداشته، نه از ایمیل.
طرف می‌گوید : «ما شماره حساب عوض نکرده‌ایم. راستی، چرا جواب فاکتورهای هفته‌ی پیش را ندادید؟».
ساعت 09:18 ‏service desk یک ticket باز می‌کند : T-2071.

‏junior چه می‌کند؟ ایمیل جعلی را باز می‌کند، می‌بیند از دامنه‌ی `parslogistlcs.example` آمده (یک «l» جای «i»)، دامنه را block می‌کند و ticket را می‌بندد : «phishing، بلاک شد».
سؤالی که نپرسید : مهاجم از کجا می‌دانست فاکتور INV-2027-0318 دقیقاً چه مبلغی دارد و در جواب کدام thread باید بنویسد؟

تحلیل‌گر درست این سؤال‌ها را به ترتیب می‌پرسد :
- مهاجم داخل mailbox کسی بوده؟ از کی؟
- با چه چیزی وارد شده؟ password؟ session cookie؟ یک app ‏OAuth؟
- چه چیزی جا گذاشته که بعد از عوض شدن password هم کار کند؟ inbox rule؟ روش MFA؟ consent؟
- چه داده‌ای بیرون رفته و به چه کسی باید خبر داد؟
- چرا هیچ alert ای نیامد؟

جواب هیچ‌کدام روی endpoint نیست. همه‌اش در log‌های cloud است، و بقیه‌ی فصل یاد می‌دهد کجا و چطور.

### 2.2 هویت، مرز تازه است

تو AD و Exchange را خوب می‌شناسی. پس از همان‌جا پل می‌زنیم.

| در on-prem که بلدی | معادل در Microsoft cloud | تفاوت مهم |
|---|---|---|
| ‏4624 و 4625 روی DC | ‏Entra sign-in log | هر ورود یک رکورد غنی است : IP، ASN، کشور، device، app، نتیجه‌ی MFA و Conditional Access |
| ‏4768 و 4769 (TGT و service ticket) | ‏sign-in غیرتعاملی (refresh token و PRT) | حجمش ده‌ها برابر sign-in تعاملی است و replay توکن همین‌جا دیده می‌شود |
| ‏4720، 4738، 4728 (تغییر حساب و گروه) | ‏Entra audit log | ثبت روش MFA، consent به app، تغییر نقش همه این‌جاست |
| ‏message tracking در Exchange (L1-04) | ‏message trace در Exchange Online | ‏retention کوتاه، دستور جدا |
| ‏mailbox audit و admin audit در Exchange | ‏unified audit log (UAL) در Purview | همه‌ی workload‌ها در یک جا : Exchange، SharePoint، Teams، Entra |
| ‏GPO و ACL روی object | ‏Conditional Access و role در Entra | ‏Conditional Access بعد از احراز هویت تصمیم می‌گیرد، نه جای آن |
| ‏Kerberos ticket روی ماشین | ‏access token، refresh token، session cookie | توکن روی هر ماشینی کار می‌کند، مگر این‌که به device بسته شده باشد |

جمله‌ای که باید در ذهنت بماند : در cloud، کسی که توکن را دارد، همان کاربر است.
‏password فقط راه گرفتن اولین توکن است. MFA هم فقط راه گرفتن اولین توکن است. بعد از آن، توکن دست به دست می‌شود.

### 2.3 نقشه‌ی log‌ها

```mermaid
flowchart LR
  subgraph ENTRA["Microsoft Entra ID : صفحه‌ی هویت"]
    SI["sign-in logs<br/>تعاملی، غیرتعاملی،<br/>service principal، managed identity"]
    AU["audit logs<br/>کاربر، گروه، app، روش MFA، consent"]
    RISK["Identity Protection<br/>risk detection (P2)"]
  end
  subgraph M365["Microsoft 365 : داده"]
    UAL["unified audit log<br/>Purview Audit"]
    MT["message trace<br/>Exchange Online"]
  end
  subgraph AZ["Azure : منابع"]
    ACT["Activity log<br/>control plane"]
  end
  subgraph AWS["AWS"]
    CT["CloudTrail"]
  end
  SI --> SIEM["SIEM<br/>Wazuh 10.10.10.50"]
  AU --> SIEM
  UAL --> SIEM
  ACT --> SIEM
  CT --> SIEM
  SI -. "کپی رخداد ورود<br/>در UAL" .-> UAL
```

| منبع | چه چیزی دارد | ‏retention پیش‌فرض | راه رساندن به SIEM |
|---|---|---|---|
| ‏Entra sign-in | هر احراز هویت | ‏7 روز در Free، 30 روز در P1 و P2 | ‏Graph ‏`auditLogs/signIns` (حداقل یک لایسنس P1 یا P2 لازم است)، diagnostic setting به Log Analytics یا storage، ماژول ms-graph در Wazuh |
| ‏Entra audit | تغییر در directory | ‏7 روز در Free، 30 روز در P1 و P2 | ‏Graph ‏`auditLogs/directoryAudits`، diagnostic setting، و کپی آن در UAL ‏(Audit.AzureActiveDirectory) |
| ‏Identity Protection | ‏risk detection | وابسته به لایسنس؛ جزئیات کامل فقط P2 | ‏Graph ‏`identityProtection/riskDetections` |
| ‏unified audit log | ‏Exchange، SharePoint، OneDrive، Teams، Entra و بیشتر | ‏180 روز در Audit Standard، یک سال در Audit Premium | ‏Office 365 Management Activity API (ماژول office365 در Wazuh)، Graph ‏AuditLogQuery، جست‌وجوی پورتال Purview |
| ‏message trace | مسیر ایمیل | کوتاه‌مدت (عدد دقیق را برای tenant خودت چک کن) | فقط PowerShell یا پورتال؛ برای SIEM معمولاً export دوره‌ای |
| ‏Azure Activity | عملیات روی منابع Azure | ‏90 روز در خود Azure | ‏diagnostic setting، ‏azure-logs در Wazuh |
| ‏AWS CloudTrail | ‏API call‌ها در حساب AWS | ‏event history ‏90 روز برای management event | ‏trail به S3، ماژول aws-s3 در Wazuh |

سه نکته‌ی میدانی از همین جدول :
- ‏retention ‏sign-in log در Free فقط 7 روز است. اگر مشتری Free است و شش روز بعد زنگ زد، فردا هیچ شاهدی نداری. اولین کارت جمع کردن log است، نه تحلیل.
- ارتقای لایسنس گذشته را برنمی‌گرداند. طبق Microsoft Learn، بعد از ارتقا از Free به P1، فقط داده‌ای که هنوز در همان 7 روز بوده در دسترس است.
- ‏UAL فقط چیزی را دارد که audit شده. Microsoft در اکتبر 2023 بعد از حادثه‌ی Storm-0558 چند رخداد مهم مثل `MailItemsAccessed` و `Send` را به Audit Standard آورد و retention پیش‌فرض را به 180 روز رساند. log‌های قبل از 17 اکتبر 2023 همان 90 روز را داشتند.

### 2.4 انواع sign-in

‏Entra چهار نوع sign-in را جدا ثبت می‌کند :

| نوع | یعنی | مثال |
|---|---|---|
| ‏interactive user | کاربر خودش چیزی وارد کرده : password، تأیید push، passkey | باز کردن office.com و ورود |
| ‏non-interactive user | ‏client به‌جای کاربر با توکن قبلی توکن تازه گرفته | ‏Outlook هر ساعت با refresh token یا PRT ‏access token تازه می‌گیرد |
| ‏service principal | یک app با هویت خودش (client secret یا certificate) | یک اسکریپت backup که به Graph وصل می‌شود |
| ‏managed identity | هویت مدیریت‌شده‌ی یک منبع Azure | یک VM که Key Vault را می‌خواند |

‏junior فقط sign-in تعاملی را نگاه می‌کند، چون پیش‌فرض پورتال همین است.
مهاجمی که cookie یا refresh token دزدیده، بیشتر عمرش در sign-in غیرتعاملی است. در حادثه‌ی بخش 4، بعد از اولین ورود، همه‌ی دسترسی‌های شش روزه‌ی مهاجم non-interactive بود.

### 2.5 ‏Conditional Access

‏Conditional Access موتور سیاست Entra است : «اگر این کاربر، از این مکان، با این device، به این app، با این ریسک وارد شد، این شرط را بخواه یا block کن».
مهم : CA بعد از احراز هویت اول اجرا می‌شود. یعنی password درست بوده و بعد CA تصمیم می‌گیرد MFA بخواهد، device سازگار بخواهد یا block کند.

در sign-in log سه چیز از CA می‌بینی :
- ‏`conditionalAccessStatus` : ‏`success` ‏(policy‌ها اعمال شدند و شرط برآورده شد)، `failure` ‏(یک policy ورود را block کرد یا شرطش برآورده نشد)، `notApplied` ‏(هیچ policy ای شامل این ورود نشد).
- ‏`appliedConditionalAccessPolicies` : نتیجه‌ی هر policy جدا. خواندن این آرایه از Graph دسترسی جدا می‌خواهد (`Policy.Read.ConditionalAccess`)؛ بدون آن، Graph این فیلد را حذف می‌کند.
- کد خطا : 53003 معمولاً یعنی CA ورود را block کرد. (این کد را در منبع رسمی مستقیم تأیید نکردم؛ بخش 10.4.)

‏`notApplied` برای یک ورود موفق از کشور غریبه یک یافته است، نه یک جزئیات. یعنی سیاست‌ها این مسیر را نمی‌پوشانند.
حفره‌های رایج CA در مشتری‌ها : حساب‌های break-glass و سرویس که از همه‌ی policy‌ها exclude شده‌اند، «trusted location» ‏ای که کل رنج یک ISP را گرفته، و policy‌هایی که هنوز در حالت report-only مانده‌اند.

### 2.6 ‏MFA و MFA fatigue

‏MFA fatigue یعنی مهاجم password را دارد و آن‌قدر push می‌فرستد تا کاربر خسته شود و تأیید کند، یا تلفنی خودش را «IT» معرفی کند و بخواهد تأیید کند.
‏ATT&CK : ‏T1621 ‏(Multi-Factor Authentication Request Generation).

اولین نتیجه‌ی میدانی : MFA fatigue یعنی password لو رفته. حتی اگر هیچ push ای تأیید نشده باشد.
در sign-in log، هر تلاش یک رکورد با خطای 500121 است، و در `authenticationDetails` گام password با `Correct password` موفق است.

‏Microsoft برای push در Authenticator ‏number matching را اجباری کرده : کاربر باید عددی را که روی صفحه‌ی ورود است در app وارد کند.
این fatigue ساده را سخت کرده، چون کاربری که جلوی صفحه‌ی ورود نیست عدد را ندارد. ولی دو چیز را حل نکرده :
- مهاجم تلفنی عدد را به کاربر می‌دهد.
- ‏AiTM : کاربر خودش جلوی صفحه‌ی ورود (جعلی) نشسته، عدد را می‌بیند و درست وارد می‌کند. number matching در برابر AiTM هیچ کاری نمی‌کند.

دفاع واقعی روش‌های مقاوم در برابر phishing است : passkey ‏(FIDO2)، Windows Hello for Business و certificate. این روش‌ها به دامنه‌ی واقعی بسته‌اند و روی صفحه‌ی جعلی کار نمی‌کنند.
نشانه‌ی خوب در log : کاربر روی push ناخواسته «report» زده. این یک رکورد audit با نام `Suspicious activity reported` می‌سازد و قوی‌ترین شاهد سری است.

### 2.7 سرقت توکن

اول، توکن‌ها :

| توکن | چیست | عمر پیش‌فرض |
|---|---|---|
| ‏access token | مجوز کوتاه برای یک resource، مثلاً Exchange Online | یک ساعت برای کلاینت بدون CAE؛ کلاینت CAE-aware تا 28 ساعت |
| ‏refresh token | گرفتن access token تازه بدون ورود دوباره | ‏90 روز در بیشتر حالت‌ها، 24 ساعت برای single-page app؛ قابل تنظیم نیست و با هر استفاده جایگزین می‌شود |
| ‏Primary Refresh Token ‏(PRT) | توکن SSO روی device ‏join‌شده به Entra | به device بسته است (TPM) |
| ‏session cookie ‏(ESTSAUTH و مشابه) | ‏session مرورگر با login.microsoftonline.com | تا وقتی session معتبر است |

عددهای جدول از صفحه‌های refresh token و CAE در Microsoft Learn است. عدد «تصادفی 60 تا 90 دقیقه» که در بعضی نوشته‌ها هست را در منبع رسمی فعلی پیدا نکردم.

سه راه رایج سرقت توکن، از نگاه log :

‏AiTM ‏(adversary-in-the-middle) : صفحه‌ی phishing یک proxy معکوس جلوی صفحه‌ی واقعی Microsoft است. کاربر password و MFA را درست انجام می‌دهد. proxy ‏session cookie را برمی‌دارد.
رد در log : ورود تعاملی موفق با MFA کامل، ولی از IP یک hosting provider، با user agent خود کاربر (proxy آن را عبور می‌دهد)، و بدون deviceId حتی اگر لپ‌تاپ کاربر join‌شده است.
بعد از چند دقیقه همان `sessionId` از IP دیگری می‌آید و MFA این بار با `MFA requirement satisfied by claim in the token` برآورده شده.
‏ATT&CK : ‏T1557 ‏(AiTM)، T1539 ‏(Steal Web Session Cookie)، T1550.004 ‏(Use Alternate Authentication Material: Web Session Cookie).

‏device code phishing : مهاجم یک device code می‌گیرد و به کاربر می‌گوید آن را در صفحه‌ی واقعی Microsoft وارد کند. کاربر روی دامنه‌ی واقعی و با MFA واقعی ورود را کامل می‌کند، و توکن به دست مهاجم می‌رسد.
رد در log : ‏`authenticationProtocol` برابر `deviceCode` و بعد استفاده از همان session از IP و user agent دیگری. ‏ATT&CK : ‏T1528 ‏(Steal Application Access Token).

سرقت از endpoint : بدافزار infostealer ‏cookie‌های مرورگر را می‌دزدد. رد اولیه روی endpoint است (L2-07)، و رد بعدی همان الگوی session از چند origin.

دفاع‌ها و محدودیت‌هایشان :
- ‏revoke : ‏`Revoke-MgUserSignInSession` ‏refresh token‌ها و session cookie‌ها را باطل می‌کند. access token‌های صادرشده تا انقضا معتبرند، مگر سرویس CAE-aware باشد.
- ‏CAE ‏(Continuous Access Evaluation) : سرویس‌هایی مثل Exchange Online و SharePoint رخدادهای بحرانی مثل غیرفعال شدن حساب، تغییر password و revoke را تقریباً بلافاصله اعمال می‌کنند.
- ‏Token Protection در Conditional Access : فقط توکن‌های بسته به device را قبول می‌کند. طبق Microsoft Learn روی Windows ‏GA است و اجرای آن لایسنس P2 می‌خواهد. وضعیت macOS و iOS در منابعی که دیدم یکدست نبود؛ برای مرورگر هیچ محافظتی ندارد.

### 2.8 سوءاستفاده از OAuth consent

مثال : کاربر یک لینک «امضای PDF» باز می‌کند. یک صفحه‌ی واقعی Microsoft می‌آید : «QuickPDF Sign می‌خواهد ایمیل‌های شما را بخواند و ارسال کند، حتی وقتی آنلاین نیستید». کاربر Accept می‌زند.
هیچ password ای لو نرفته. هیچ MFA ای دور زده نشده. یک app با refresh token خودش حالا به mailbox دسترسی دارد.

‏delegated permission یعنی app به نام کاربر کار می‌کند (Mail.Read روی mailbox همان کاربر).
‏application permission یعنی app با هویت خودش و معمولاً روی همه‌ی tenant کار می‌کند. این را فقط ادمین می‌تواند consent کند.
‏`offline_access` یعنی app ‏refresh token می‌گیرد : دسترسی ماندگار.

چرا خطرناک است : reset ‏password این دسترسی را قطع نمی‌کند. باید grant حذف شود.
رد در Entra audit log : ‏`Add service principal` ‏(اولین بار که app در tenant دیده می‌شود)، `Add delegated permission grant` و `Consent to application`، با scope‌ها در `ConsentAction.Permissions`.
رد در UAL : ‏`MailItemsAccessed` با `AppId` همان app و IP زیرساخت app.
‏ATT&CK : ‏T1528 ‏(Steal Application Access Token) برای گرفتن consent، و T1550.001 ‏(Application Access Token) برای استفاده.

تغییر مهم 2025 : Microsoft یک policy ‏consent با مدیریت خودش به tenant‌هایی که تنظیم پیش‌فرض داشتند اضافه کرد. از حدود ژوئیه و اوت 2025 کاربر دیگر نمی‌تواند به app شخص ثالث برای `Files.Read.All`، `Files.ReadWrite.All`، `Sites.Read.All` و `Sites.ReadWrite.All` consent بدهد. اواخر 2025 همین رویکرد به چند permission ‏Exchange و Teams هم رسید.
این‌که دقیقاً کدام permission‌های mail در این فهرست تازه‌اند را از منبع رسمی تأیید نکردم (بخش 10.4). نتیجه‌ی عملی : در tenant مشتری خودت تنظیم consent را ببین، فرض نکن.
‏consent‌های قبل از این تغییر لغو نشده‌اند. یک بازبینی grant‌های قدیمی در هر پروژه‌ی مشتری ارزش دارد.

### 2.9 ‏inbox rule و BEC

‏BEC معمولاً این مراحل را دارد :

```mermaid
flowchart LR
  P["phishing<br/>T1566.002"] --> AT["AiTM یا password<br/>T1557، T1078.004"]
  AT --> R["replay توکن<br/>T1550.004"]
  R --> PER["persistence<br/>روش MFA تازه T1098.005<br/>یا OAuth T1528"]
  PER --> RULE["inbox rule<br/>forward : T1114.003<br/>hide : T1564.008"]
  RULE --> READ["خواندن ایمیل<br/>T1114.002"]
  READ --> FRAUD["ایمیل مالی جعلی<br/>T1534، T1656"]
  FRAUD --> PAY["پرداخت به حساب مهاجم<br/>T1657"]
```

سه جایی که ایمیل می‌تواند بی‌صدا بیرون برود :

| مکانیزم | چه کسی می‌تواند | رد در UAL | ‏ATT&CK |
|---|---|---|---|
| ‏inbox rule ‏(ForwardTo، RedirectTo، ForwardAsAttachmentTo) | خود کاربر، یعنی هر کس session او را دارد | ‏`New-InboxRule`، `Set-InboxRule` (از OWA یا PowerShell)، `UpdateInboxRules` (از Outlook دسکتاپ) | T1114.003 |
| ‏forwarding در سطح mailbox ‏(ForwardingSmtpAddress) | کاربر از تنظیمات OWA، یا ادمین | ‏`Set-Mailbox` | T1114.003 |
| ‏transport rule ‏(BlindCopyTo، RedirectMessageTo) | فقط ادمین Exchange | ‏`New-TransportRule`، `Set-TransportRule` | T1114.003 |

و rule‌های مخفی‌کننده :
- انتقال ایمیل‌های یک فرستنده به پوشه‌هایی که کسی باز نمی‌کند : `RSS Feeds`، `Conversation History`، `Archive`.
- ‏`MarkAsRead` تا اعلان نیاید.
- ‏`DeleteMessage` برای پاک کردن جواب‌های طرف حساب یا هشدارهای امنیتی.
- نام بی‌معنی مثل `.` یا `..` تا در فهرست rule‌ها به چشم نیاید.
‏ATT&CK : ‏T1564.008 ‏(Email Hiding Rules). در v20.1 زیر tactic ‏Stealth ‏(TA0005)، چون بعد از تقسیم Defense Evasion در v19 مخفی‌کاری به Stealth رفت.

یک کنترل سازمانی مهم : در Exchange Online، ‏outbound spam policy پیش‌فرض forwarding خودکار به بیرون را block می‌کند (`AutoForwardingMode` روی حالت Automatic که یعنی خاموش).
در این حالت rule ساخته می‌شود ولی ایمیل بیرون نمی‌رود، و کاربر NDR می‌گیرد. متن NDR معمولاً با کد 5.7.520 است (متن دقیق را تأیید نکردم).
یعنی : اگر forwarding مهاجم واقعاً کار کرده، یکی این کنترل را برای آن کاربر یا گروه باز کرده. این خودش یک یافته‌ی ریشه‌ای است. در حادثه‌ی بخش 4 دقیقاً همین شد.

### 2.10 ‏unified audit log

‏UAL یک انبار مشترک برای رخدادهای Microsoft 365 است. هر رکورد یک `AuditData` به شکل JSON دارد.

| فیلد | معنی | نکته |
|---|---|---|
| ‏`CreationTime` | زمان رخداد | ‏UTC، بدون Z در انتهای رشته |
| ‏`RecordType` | نوع رکورد | مثلاً 1 = ‏ExchangeAdmin (cmdlet‌ها مثل New-InboxRule)، 2 = ‏ExchangeItem، 15 = ‏AzureActiveDirectoryStsLogon، 50 = ‏ExchangeItemAggregated ‏(MailItemsAccessed). شماره‌ها را از مرجع schema تأیید کن |
| ‏`Operation` | چه شد | ‏`New-InboxRule`، `MailItemsAccessed`، `UserLoggedIn` |
| ‏`UserId` | چه کسی | برای کار ادمین، حساب ادمین است، نه صاحب mailbox |
| ‏`ClientIP` یا `ClientIPAddress` | از کجا | در بعضی record type‌ها پورت هم دارد : `198.51.100.23:50412` |
| ‏`Parameters` | پارامترهای cmdlet | آرایه‌ی `{Name, Value}`؛ جزئیات rule این‌جاست |
| ‏`AppAccessContext` | ‏session و توکن | ‏`AADSessionId` و `UniqueTokenId` : پل بین UAL و sign-in log |

‏`AppAccessContext.AADSessionId` مهم‌ترین فیلد این جدول در تحقیق توکن است. با آن ثابت می‌کنی rule را همان session ای ساخته که از IP مهاجم آمده. (حضور این فیلد در همه‌ی record type‌ها را تأیید نکردم.)

دسترسی : پورتال Purview، `Search-UnifiedAuditLog` در Exchange Online PowerShell، Office 365 Management Activity API، و Graph ‏AuditLogQuery.
خبر مهم : Microsoft در اکتبر 2026 ‏(Message Center ‏MC1505599) بازنشستگی `Search-UnifiedAuditLog` را اعلام کرد. مهاجرت به Graph ‏AuditLogQuery باید قبل از 15 اکتبر 2027 انجام شود. جست‌وجوی پورتال Purview تحت تأثیر نیست.
‏AuditLogQuery ناهمگام است : یک job می‌سازی، وضعیتش را چک می‌کنی، بعد رکوردها را می‌گیری.

تأخیر : رکورد UAL بلافاصله نمی‌آید. معمولاً چند ده دقیقه، گاهی چند ساعت. Microsoft زمان تضمین‌شده نمی‌دهد. «هنوز چیزی در UAL نیست» ده دقیقه بعد از حادثه یعنی «هنوز»، نه «هیچ».

### 2.11 مفاهیم AWS CloudTrail

‏CloudTrail هر API call در حساب AWS را ثبت می‌کند : چه کسی، کی، از کجا، چه چیزی خواست و جواب چه بود.
سه دسته رخداد : management event ‏(تغییر در پیکربندی، پیش‌فرض ثبت می‌شود)، data event ‏(خواندن object در S3، اجرای Lambda؛ باید روشن شود و هزینه دارد)، و Insights event ‏(حجم غیرعادی API).
‏event history ‏90 روز management event را رایگان نگه می‌دارد. برای نگهداری بیشتر و ارسال به SIEM یک trail به S3 لازم است.

| فیلد | معنی |
|---|---|
| ‏`eventTime` | زمان، UTC |
| ‏`eventSource` | سرویس : `iam.amazonaws.com`، `signin.amazonaws.com` |
| ‏`eventName` | ‏API : ‏`CreateAccessKey`، `ConsoleLogin`، `StopLogging` |
| ‏`userIdentity` | ‏`type` ‏(IAMUser، AssumedRole، Root)، `arn`، `accessKeyId` |
| ‏`sourceIPAddress` | ‏IP یا نام سرویس AWS |
| ‏`errorCode` | فقط اگر شکست خورده : `AccessDenied` |
| ‏`requestParameters`، `responseElements` | ورودی و خروجی |
| ‏`additionalEventData` | برای ConsoleLogin : ‏`MFAUsed` |

دو نکته : ورود root در `us-east-1` ثبت می‌شود، نه region ای که کاربر انتخاب کرده. و موج `AccessDenied` از یک principal معمولاً یعنی کسی دارد دسترسی‌هایش را امتحان می‌کند.

### 2.12 مفاهیم Azure Activity log

سه صفحه را با هم قاطی نکن :
- ‏Entra ID : هویت. چه کسی وارد شد، چه کسی به گروه اضافه شد.
- ‏Microsoft 365 : داده. چه کسی mailbox را خواند.
- ‏Azure Resource Manager : منابع. چه کسی VM ساخت، چه کسی role داد. این همان Activity log است.

‏Activity log هر عملیات control plane روی subscription را دارد. دسته‌ها : Administrative، Security، ServiceHealth، Alert، Recommendation، Policy و چند دسته‌ی دیگر.
فیلدهای کلیدی : `caller`، `operationName.value` ‏(مثلاً `Microsoft.Authorization/roleAssignments/write`)، `status.value`، `resourceId`، `httpRequest.clientIpAddress`، `correlationId`.
هر عملیات write معمولاً دو رکورد دارد : شروع و نتیجه. شمارش بدون این نکته دو برابر می‌شود.
سه عملیاتی که SOC باید همیشه ببیند : `roleAssignments/write` ‏(T1098.003)، `virtualMachines/runCommand/action` ‏(اجرای کد داخل VM از control plane، T1651) و `diagnosticSettings/delete` ‏(قطع log به SIEM).

### 2.13 نگاشت به ATT&CK v20.1

| تکنیک | ‏ID | ‏tactic | رد اصلی در این فصل |
|---|---|---|---|
| ‏Spearphishing Link | T1566.002 | ‏Initial Access | ‏message trace، ایمیل phishing |
| ‏Adversary-in-the-Middle | T1557 | ‏Credential Access | ‏sign-in تعاملی از hosting، بدون deviceId |
| ‏Steal Web Session Cookie | T1539 | ‏Credential Access | همان |
| ‏Web Session Cookie | T1550.004 | ‏Lateral Movement، Stealth | ‏`sessionId` از چند origin، MFA با claim |
| ‏Valid Accounts: Cloud Accounts | T1078.004 | ‏Initial Access، Persistence | ورود موفق |
| ‏MFA Request Generation | T1621 | ‏Credential Access | چند 500121، `Suspicious activity reported` |
| ‏Steal Application Access Token | T1528 | ‏Credential Access | ‏consent، device code |
| ‏Application Access Token | T1550.001 | ‏Lateral Movement، Stealth | ‏MailItemsAccessed با AppId |
| ‏Device Registration | T1098.005 | ‏Persistence | ‏`User registered security info` |
| ‏Additional Cloud Credentials | T1098.001 | ‏Persistence | ‏CreateAccessKey، credential روی app |
| ‏Additional Cloud Roles | T1098.003 | ‏Persistence | ‏roleAssignments/write |
| ‏Email Forwarding Rule | T1114.003 | ‏Collection | ‏New-InboxRule با ForwardTo، Set-Mailbox |
| ‏Email Hiding Rules | T1564.008 | ‏Stealth | ‏rule با MoveToFolder، DeleteMessage |
| ‏Remote Email Collection | T1114.002 | ‏Collection | ‏MailItemsAccessed |
| ‏Internal Spearphishing | T1534 | ‏Lateral Movement | ایمیل از mailbox قربانی به همکاران |
| ‏Impersonation | T1656 | ‏Stealth | ایمیل جعلی تغییر حساب |
| ‏Financial Theft | T1657 | ‏Impact | پرداخت |
| ‏Cloud Administration Command | T1651 | ‏Execution | ‏runCommand |
| ‏Disable or Modify Tools | T1685 | ‏Defense Impairment ‏(TA0112) | ‏StopLogging، حذف diagnostic setting |

دو هشدار نسخه :
- قبل از v19 خاموش کردن log ابری T1562.008 بود. از v19، ‏T1685 جای T1562 را گرفت. یک منبع v20 می‌گوید زیرتکنیک‌های T1685 دستکاری log ابری را هم دارند، ولی شماره‌ی دقیق آن زیرتکنیک را تأیید نکردم. برای همین rule‌ها T1685 والد را می‌نویسند.
- ‏tactic دقیق T1550.004 و T1550.001 بعد از تقسیم v19 را روی سایت ATT&CK چک نکردم. جدول Stealth نوشته، چون بخش مخفی‌کاری Defense Evasion به Stealth رفته. قبل از گزارش رسمی چک کن.

## 3. SOC in Action

### 3.1 وضعیت lab و منابع داده

‏lab فصل L1-03 هیچ tenant ابری ندارد. دلیلش را در فرض‌های بالای فصل گفتم.
پس این بخش روی سه منبع داده کار می‌کند :

| منبع | چه چیزی | کجا استفاده می‌شود | وضعیت |
|---|---|---|---|
| ‏`L2-08-sample-cloud-logs.jsonl` | ‏43 رکورد ساختگی : sign-in، directory audit، UAL، CloudTrail، Azure Activity. هر رکورد یک `tag` دارد : `INC-2027-007` یا `LAB-3.x` | بخش‌های 3.3 تا 3.10 و بخش 4 | ساختگی، با هم سازگار |
| ‏Splunk ‏attack_data، رکورد «O365 Email Forwarding Rule Created» | ‏log ‏`o365:management:activity` تولیدشده با ابزار msInvader در محیط Splunk Attack Range، زیر `datasets/attack_techniques/T1114.003/` در مخزن attack_data | بخش 3.9 | عمومی، تولیدشده در محیط آزمایشی Splunk |
| دیتاست CloudTrail سایت flaws.cloud | ‏log‌های واقعی و ناشناس‌شده‌ی حساب AWS یک سایت آموزشی حمله، منتشرشده توسط Scott Piper ‏(Summit Route)، حدود 1.9 میلیون رخداد طبق یک گزارش ثانویه | بخش 3.10 | عمومی؛ آدرس دانلود را از منبع ثانویه گرفتم، قبل از استفاده چک کن |

قاعده‌ی دانلود دیتاست : هر دیتاست در یک پوشه‌ی تازه و خالی زیر `/cases/lab-datasets/` روی SRV-LNX01. اسکریپت‌ها را از آن پوشه اجرا نکن. این‌ها فقط JSON هستند، ولی عادت درست را از همین‌جا بساز.

```mermaid
flowchart LR
  subgraph LAB["lab ‏L1-03، LAN 10.10.10.0/24"]
    SRV["SRV-LNX01<br/>10.10.10.30<br/>agent 003<br/>replay + hunt"]
    WZ["wazuh<br/>10.10.10.50<br/>rule‌های 1028xx"]
    WS["WS02<br/>10.10.10.22<br/>dashboard"]
  end
  CLOUD["tenant ‏corp.example<br/>Entra، Exchange Online، Purview<br/>(بیرون از lab، فقط در روایت)"]
  DS["دیتاست‌های عمومی<br/>attack_data، flaws.cloud"]
  CLOUD -. "در lab : فایل ساختگی" .-> SRV
  DS -. "دانلود یک‌بار، با VM جدا" .-> SRV
  SRV -- "1514/tcp" --> WZ
  WS -- "https" --> WZ
```

دانلود : ‏LAN ‏lab بیرون از پنجره‌ی build اینترنت ندارد (as-built L1-03، ردیف 4). دیتاست را با ماشین جدا بگیر، hash بگیر و با `scp` به SRV-LNX01 ببر، همان قاعده‌ای که as-built برای ابزارها گذاشته.

### 3.2 آماده‌سازی

قبل از هر تغییر روی manager یک snapshot بگیر. روی host ‏Proxmox :

```bash
qm snapshot 150 pre_L208_20270301 --description "before L2-08 rules"
```

پارامترها : `150` شناسه‌ی VM ‏wazuh در as-built است. بدون `--vmstate`، چون RAM لازم نیست.
تأیید : `qm listsnapshot 150` نام snapshot را نشان می‌دهد.

فایل‌ها را از ایستگاه تحلیل‌گر به SRV-LNX01 ببر (WS02، PowerShell) :

```powershell
scp .\L2-08\L2-08-* analyst@10.10.10.30:/opt/l208/
```

پیش‌نیاز : پوشه‌ی `/opt/l208` روی SRV-LNX01 با مالکیت `analyst` (`sudo install -d -o analyst /opt/l208`).
تأیید : `ls -l /opt/l208` روی SRV-LNX01 یازده فایل نشان می‌دهد.

روی wazuh ‏(10.10.10.50، root)، rule‌ها و CDB list‌ها را نصب کن. دستورها کامل در سرصفحه‌ی `L2-08-wazuh-rules.xml` هستند. خلاصه :

```bash
mkdir -p /var/ossec/etc/lists/l208
printf '64500:hosting-doc\n64501:hosting-doc\n64502:hosting-doc\n' > /var/ossec/etc/lists/l208/l208-hosting-asn
printf '203.0.113.77:INC-2027-007\n198.51.100.23:INC-2027-007\n' > /var/ossec/etc/lists/l208/l208-ioc-ip
touch /var/ossec/etc/lists/l208/l208-contained-users
chown -R wazuh:wazuh /var/ossec/etc/lists/l208
# سه خط <list> را داخل بلوک <ruleset> موجود در ossec.conf اضافه کن
cp /tmp/L2-08-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L2-08-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L2-08-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

پارامترها : ‏`wazuh-analysisd -t` فقط پیکربندی را تست می‌کند. اگر خطا داد، restart نکن.
تأیید : خروجی `-t` بدون خطا است و `grep -c 'rule id="1028' /var/ossec/etc/rules/L2-08-wazuh-rules.xml` عدد 37 می‌دهد.
لیست contained هنوز خالی است. عمداً. در بخش 4 بعد از containment پر می‌شود.

روی SRV-LNX01 ‏(root) فایل replay را بساز و به agent بگو بخواندش. بلوک کامل در بخش A فایل `L2-08-wazuh-localfile.xml` است :

```bash
mkdir -p /var/log/l208 && touch /var/log/l208/cloud-replay.json && chmod 640 /var/log/l208/cloud-replay.json
# بلوک <localfile> با log_format json را داخل <ossec_config> در /var/ossec/etc/ossec.conf بگذار
systemctl restart wazuh-agent
grep "cloud-replay.json" /var/ossec/logs/ossec.log | tail -1
```

تأیید : خط آخر شامل `Analyzing file: '/var/log/l208/cloud-replay.json'` است.

### 3.3 ‏replay و logtest

دو راه داری. اول logtest : هر رکورد را به موتور rule می‌دهد، بدون این‌که alert ذخیره شود. برای تست rule همین درست است.

```bash
cd /opt/l208
WAZUH_API_USER=wazuh-wui WAZUH_API_PASS='<از vault ‏SOC-LAB>' \
  python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --logtest https://10.10.10.50:55000
```

کجا : SRV-LNX01، bash، کاربر analyst.
پارامترها : `--logtest` آدرس API ‏manager است. اسکریپت یک session ‏logtest برای کل فایل نگه می‌دارد تا rule ‏frequency ‏(102821) بتواند بشمارد. `-I` یعنی Python فایل‌های پوشه‌ی جاری را import نکند.
‏password : مثل L2-06، از vault. هرگز در history نگذار؛ اگر گذاشتی، `history -d` کن.

خروجی مورد انتظار (ساختگی : در محیط نگارش اجرا نشد؛ ستون rule از روی منطق rule‌ها و ترتیبشان در فایل استخراج شده). چند ردیف مهم :

```text
S01 n.jafari normal PRT sign-in from the Duba rule 102800  lvl 2   L2-08: Entra sign-in n.jafari@corp.example from 192.0.2.10 result 0
S02 AiTM proxy sign-in. User completed passw rule 102822  lvl 10  L2-08: successful sign-in for n.jafari@corp.example from hosting AS64501 203.0.113.77 Amsterdam NL, interactive true
S03 stolen session cookie replayed from the  rule 102823  lvl 12  L2-08: possible session cookie / token replay for n.jafari@corp.example from hosting AS64502 198.51.100.23, session 7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845
A02 attacker's authenticator app is now a re rule 102833  lvl 8   L2-08: n.jafari@corp.example registered a new MFA method from 198.51.100.23: User registered Authenticator App with Notification and Code. ...
U02 forwarding rule created in Outlook on th rule 102810  lvl 12  L2-08: inbox rule ".." FORWARDS mail of n.jafari@corp.example to external ap.archive@mailbox-secure.example (from 198.51.100.23)
U03 hiding rule: genuine vendor mail goes to rule 102814  lvl 10  L2-08: inbox rule "..." in n.jafari@corp.example moves mail to "RSS Feeds" (from 198.51.100.23)
U04 attacker reads mail (aggregated record)  rule 102840  lvl 12  L2-08: cloud event from incident IOC IP 198.51.100.23: ual user n.jafari@corp.example
L05                                          rule 102821  lvl 10  L2-08: possible MFA fatigue against m.ahmadi@corp.example: 5+ MFA prompts not completed in 15 min, last from 192.0.2.44
A11 the user pressed 'report' on the push. T rule 102834  lvl 10  L2-08: m.ahmadi@corp.example REPORTED an MFA prompt as suspicious (from 192.0.2.44). ...
L11 25 minutes later from 'Frankfurt': this  rule 102800  lvl 2   L2-08: Entra sign-in s.rahimi@corp.example from 192.0.2.200 result 0
A22 user consent with mail read/send and off rule 102831  lvl 12  L2-08: RISKY consent by s.rahimi@corp.example to "QuickPDF Sign": "[] => [[Id: kQ8x, ... Scope: User.Read Mail.Read Mail.Send offline_access, ...
U31 benign: IT forwards a departed employee' rule 102818  lvl 5   L2-08: mailbox k.nouri forwarding set to smtp:h.sadeghi@corp.example by adm.b.tehrani@corp.example (internal; confirm change ticket)
C04 defense impairment: the trail is stopped rule 102860  lvl 12  L2-08: CloudTrail logging changed: StopLogging on arn:aws:cloudtrail:eu-central-1:111122223333:trail/org-trail by ops-legacy from 198.51.100.23
```

چه چیزی را از این جدول یاد بگیری :
- ‏S02 ‏(ورود AiTM) فقط به‌خاطر ASN ‏hosting سطح 10 گرفت. اگر proxy مهاجم روی یک IP مسکونی بود، این ورود هیچ alert ای نمی‌داد. ‏ASN لیست است، نه حقیقت.
- ‏S03 سطح 12 گرفت، چون دو نشانه با هم آمدند : MFA با claim و ASN ‏hosting.
- ‏U04 به rule حجم (102847) نرسید، چون 38 قلم زیر آستانه‌ی 100 است. فقط IOC آن را گرفت، یعنی بعد از این‌که IP مهاجم را می‌دانستی.
- ‏L11 ‏(ورود s.rahimi از فرانکفورت) هیچ alert ای نداد. درست است : Wazuh فاصله‌ی جغرافیایی را حساب نمی‌کند. impossible travel کار اسکریپت hunt یا SIEM ای با این قابلیت است (بخش 3.6).
- ‏L06، ششمین شکست MFA، بسته به این‌که Wazuh بعد از اولین fire شمارنده را چطور نگه می‌دارد، ممکن است دوباره 102821 یا 102820 بگیرد. در lab خودت ببین (بخش 10.4).

اگر یک ردیف «got» دیگری داشت، مثل L2-06 رفتار کن : rule برنده را بخوان. اگر rule داخلی Wazuh است، shadowing است (L1-02 بخش 2.6).

راه دوم، ingest واقعی برای دیدن alert در dashboard :

```bash
sudo python3 -I L2-08-replay-to-wazuh.py --in L2-08-sample-cloud-logs.jsonl --out /var/log/l208/cloud-replay.json --delay 0.5
```

کجا : SRV-LNX01، با sudo، چون فایل مال root است.
تأیید : در dashboard، Threat Hunting، ‏`rule.groups:l208` با بازه‌ی «Last 15 minutes».
نکته‌ی زمان : ‏`timestamp` ‏alert زمان ingest است، نه زمان رخداد. زمان واقعی در `data.l208.event_time` و `data.signin.createdDateTime` است. در ماژول‌های واقعی office365 و ms-graph هم همین است : alert زمان رسیدن به Wazuh را دارد.

### 3.4 خواندن sign-in log فیلد به فیلد

این رکورد S02 از فایل نمونه است، کمی کوتاه‌شده. ورودی است که از صفحه‌ی AiTM گذشت.
داده‌ی حساس : در پروژه‌ی واقعی این رکورد IP و user agent کاربر را دارد.

```json
{
  "id": "8e4b2f61-1c7d-4e5a-b903-2d6f8a1c4b02",
  "createdDateTime": "2027-02-24T06:52:03Z",
  "userPrincipalName": "n.jafari@corp.example",
  "appId": "4765445b-32c6-49b0-83e6-1d93765276ca",
  "appDisplayName": "OfficeHome",
  "ipAddress": "203.0.113.77",
  "autonomousSystemNumber": 64501,
  "clientAppUsed": "Browser",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0",
  "correlationId": "7a2c9e40-5b1d-4f6e-8a3c-9d0e1f2a3b02",
  "sessionId": "7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845",
  "isInteractive": true,
  "conditionalAccessStatus": "success",
  "authenticationRequirement": "multiFactorAuthentication",
  "riskLevelDuringSignIn": "hidden",
  "status": { "errorCode": 0, "additionalDetails": "MFA requirement satisfied by strong authentication" },
  "deviceDetail": { "deviceId": "", "operatingSystem": "Windows10", "browser": "Edge 145.0.0",
                    "isCompliant": false, "isManaged": false, "trustType": "" },
  "location": { "city": "Amsterdam", "countryOrRegion": "NL",
                "geoCoordinates": { "latitude": 52.3676, "longitude": 4.9041 } },
  "authenticationDetails": [
    { "authenticationStepDateTime": "2027-02-24T06:51:41Z", "authenticationMethod": "Password",
      "succeeded": true, "authenticationStepResultDetail": "Correct password" },
    { "authenticationStepDateTime": "2027-02-24T06:52:01Z", "authenticationMethod": "Mobile app notification",
      "succeeded": true, "authenticationStepResultDetail": "MFA successfully completed" } ],
  "appliedConditionalAccessPolicies": [
    { "displayName": "CA01 Require MFA for all users", "result": "success" },
    { "displayName": "CA05 Require compliant device for admin roles", "result": "notApplied" } ]
}
```

| فیلد | مقدار در S02 | معنی | عادی | مشکوک |
|---|---|---|---|---|
| ‏`createdDateTime` | 06:52:03Z | زمان ورود، UTC | – | – |
| ‏`appDisplayName` و `appId` | ‏OfficeHome | ‏app ای که کاربر واردش شد | ‏OfficeHome برای office.com عادی است | ‏OfficeHome در گزارش‌های AiTM زیاد دیده می‌شود، چون صفحه‌ی phishing ‏office.com را proxy می‌کند. به‌تنهایی هیچ معنایی ندارد |
| ‏`ipAddress` و `autonomousSystemNumber` | ‏203.0.113.77، AS64501 | از کجا | ‏ISP دفتر، ISP خانه، اپراتور موبایل | ‏ASN یک hosting provider برای کاربر finance |
| ‏`userAgent` | ‏Edge روی Windows | مرورگر | همان مرورگر همیشگی کاربر | اینجا همان مرورگر کاربر است، چون proxy ‏AiTM آن را عبور می‌دهد. پس «UA عادی بود» چیزی را رد نمی‌کند |
| ‏`isInteractive` | ‏true | کاربر چیزی وارد کرد | – | – |
| ‏`sessionId` | ‏7c2e9d41… | شناسه‌ی session ‏Entra | یک session از یک device | همان session بعداً از IP دیگر (S03) |
| ‏`correlationId` | ‏7a2c9e40… | گره زدن گام‌های یک جریان ورود | – | با audit‌ها و UAL همان جریان پیوند می‌خورد |
| ‏`conditionalAccessStatus` | ‏success | ‏CA اعمال شد و شرطش برآورده شد | – | ‏success یعنی «MFA خواست و گرفت»، نه «امن بود» |
| ‏`appliedConditionalAccessPolicies` | ‏CA01 ‏success، CA05 ‏notApplied | نتیجه‌ی هر policy | – | هیچ policy ای device سازگار را برای کاربر عادی نمی‌خواهد. همین حفره است |
| ‏`authenticationRequirement` | ‏multiFactorAuthentication | سخت‌ترین سطحی که لازم بود | – | – |
| ‏`authenticationDetails` | ‏password درست، push موفق | گام‌های واقعی | – | ‏MFA کامل و موفق. AiTM همین شکل را دارد |
| ‏`deviceDetail` | ‏deviceId خالی، isCompliant false | ‏device | ‏FIN-LT07، hybrid joined، compliant (S01) | لپ‌تاپ کاربر join‌شده است، ولی این ورود هیچ device ای ندارد |
| ‏`location` | ‏Amsterdam، NL | مکان تخمینی از IP | دبی | یک ساعت بعد از ورود از دبی |
| ‏`riskLevelDuringSignIn` | ‏hidden | ‏risk ‏Identity Protection | – | ‏hidden یعنی tenant ‏P2 ندارد، نه «بی‌خطر» |
| ‏`status.errorCode` | 0 | نتیجه | – | ورود موفق |

حالا سه رکورد را کنار هم بگذار :

| – | ‏S01 ‏(عادی) | ‏S02 ‏(AiTM) | ‏S03 ‏(replay) |
|---|---|---|---|
| زمان | 05:48:10 | 06:52:03 | 06:58:40 |
| ‏IP و ASN | ‏192.0.2.10، AS64496 | ‏203.0.113.77، AS64501 | ‏198.51.100.23، AS64502 |
| مکان | ‏Dubai، AE | ‏Amsterdam، NL | ‏Frankfurt، DE |
| ‏device | ‏FIN-LT07، compliant | هیچ | هیچ |
| ‏user agent | ‏Outlook دسکتاپ | ‏Edge روی Windows | ‏Chrome روی Linux |
| ‏sessionId | ‏a1f3c9e2… | ‏7c2e9d41… | ‏7c2e9d41… |
| ‏MFA | ‏PRT، تک‌عاملی | ‏password و push، موفق | ‏`Previously satisfied` : ‏`MFA requirement satisfied by claim in the token` |
| نوع | غیرتعاملی، PRT | تعاملی | تعاملی |

جمله‌ی کلیدی : S03 هیچ password و هیچ push ای ندارد، ولی از نظر Entra کاملاً MFA‌دار است. چون MFA در S02 انجام شده و claim آن در cookie همراه session آمده.
این دقیقاً امضای replay ‏session cookie بعد از AiTM است : همان sessionId، ASN دیگر، device خالی، و MFA با claim.
(رفتار دقیق رشته‌های `Previously satisfied` در ورود replay را از گزارش‌های DFIR و توضیح Microsoft درباره‌ی AiTM می‌دانم، نه از یک سند schema؛ بخش 10.4.)

کدهای خطای پرکاربرد :

| کد | معنی | در تحقیق |
|---|---|---|
| 0 | موفق | – |
| 50126 | ‏username یا password نادرست | ‏password spraying اگر روی چند حساب از یک IP باشد |
| 50053 | حساب قفل شده (smart lockout) یا IP مخرب | حمله‌ی حدس password |
| 50057 | حساب غیرفعال است | بعد از containment : مهاجم هنوز تلاش می‌کند |
| 50074 و 50076 | ‏MFA لازم است (چالش MFA) | اگر بعد از آن هیچ ورود موفقی نیست، password لو رفته و MFA جلویش را گرفته |
| 500121 | ‏MFA کامل نشد : رد شد، جواب داده نشد یا timeout | پایه‌ی MFA fatigue |
| 50140 | ‏prompt ‏«Keep me signed in» | خطا نیست. نادیده بگیر |
| 53003 | ‏Conditional Access ورود را block کرد | ‏policy کار کرد؛ چه کسی و از کجا؟ |
| 50173 | ‏grant باطل شده، توکن تازه لازم است | بعد از revoke : refresh token دزدیده‌شده دیگر کار نمی‌کند |

کدهای 50126، 50057، 500121 و 50140 را با Microsoft Learn و صفحه‌ی troubleshooting تطبیق دادم. معنی 50074، 50076، 50053، 53003 و 50173 را از حافظه و منابع ثانویه نوشته‌ام و در بخش 10.4 هستند.
قاعده‌ی Microsoft : کد را همیشه در ابزار رسمی lookup خطا (login.microsoftonline.com/error) چک کن، چون کدها عوض می‌شوند.

‏query‌ها در Wazuh dashboard ‏(Threat Hunting، Events) :

```text
data.l208.source:signIns and data.l208.user:"n.jafari@corp.example"
data.l208.source:signIns and data.signin.sessionId:"7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845"
data.l208.source:signIns and data.signin.status.errorCode:0 and not data.signin.ipAddress:"192.0.2.10"
```

تأیید : ‏query دوم هفت ورود موفق و یک ناموفق (S10) نشان می‌دهد : یک session، دو کشور.
این query‌ها رکوردهای سطح 2 را هم نشان می‌دهند فقط اگر archive روشن باشد. در lab ‏L1-02، ‏`log_alert_level` برابر 3 است، پس رخدادهای سطح 2 فقط در archive هستند. یا موقتاً سطح parent را به 3 ببر، یا از اسکریپت hunt استفاده کن.

### 3.5 ‏MFA fatigue

شبیه‌سازی : در lab tenant نداریم. رکوردهای LAB-3.4 حالت زیر را نشان می‌دهند : مهاجم password ‏`m.ahmadi` را دارد و از 192.0.2.44 ‏(استانبول در روایت) شش بار در 8 دقیقه وارد می‌شود. کاربر بار ششم «report» می‌زند.

یک رکورد (L01)، فقط فیلدهای مهم :

```json
{
  "createdDateTime": "2027-02-26T19:10:02Z",
  "userPrincipalName": "m.ahmadi@corp.example",
  "ipAddress": "192.0.2.44",
  "status": { "errorCode": 500121, "failureReason": "Authentication failed during strong authentication request.",
              "additionalDetails": "The user didn't complete the MFA prompt." },
  "conditionalAccessStatus": "failure",
  "authenticationDetails": [
    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" },
    { "authenticationMethod": "Mobile app notification", "succeeded": false,
      "authenticationStepResultDetail": "MFA denied; user declined the authentication" } ]
}
```

خواندن :
- ‏`Correct password` : گام اول موفق. password در دست مهاجم است. این مهم‌ترین خط رکورد است.
- ‏`MFA denied; user declined the authentication` یا `user did not respond to mobile app notification` : کاربر رد کرد یا جواب نداد. هر دو را در سری دیدی. متن دقیق این رشته‌ها در tenant‌ها ممکن است کمی فرق کند (بخش 10.4).
- ‏`conditionalAccessStatus: failure` : ‏CA ‏MFA خواست و نگرفت.
- ساعت 19:10 ‏UTC یعنی 23:10 به وقت دبی. کاربر خواب بوده یا در خانه.

و رکورد audit که کاربر ساخت (A11) :

```json
{
  "activityDisplayName": "Suspicious activity reported",
  "activityDateTime": "2027-02-26T19:18:20Z",
  "loggedByService": "Authentication Methods",
  "initiatedBy": { "user": { "userPrincipalName": "m.ahmadi@corp.example", "ipAddress": "192.0.2.44" } },
  "additionalDetails": [ { "key": "AuthenticationMethod", "value": "PhoneAppNotification" } ]
}
```

یک نکته‌ی گیج‌کننده : `ipAddress` در این رکورد IP مهاجم است، نه IP تلفن کاربر. رخداد به جریان ورود مهاجم گره خورده. (این را از ساختار رکورد استنباط کرده‌ام و در بخش 10.4 است.)
نام دقیق `loggedByService` و `category` این رکورد را در سند رسمی پیدا نکردم؛ نام activity را rule‌های Elastic تأیید می‌کنند.

تشخیص :
- ‏Wazuh : ‏102820 برای هر 500121، ‏102821 برای پنج بار در 15 دقیقه با `same_field` روی UPN، ‏102834 برای report.
- ‏Sigma : دو rule آخر بخش entra در `L2-08-sigma-rules.yml`، با correlation از نوع `event_count`.
- ‏KQL : ‏Q3 در `L2-08-kql-queries.kql`، که موفقیت بعدی از همان IP را هم پیدا می‌کند.
- ‏hunt :

```bash
python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json --user m.ahmadi@corp.example
```

خروجی مورد انتظار (اجرا نشده؛ خط‌ها کوتاه شده) :

```text
2027-02-26T19:10:02Z  high     MFA_FATIGUE           m.ahmadi@corp.example    6 x [500121] from ['192.0.2.44'] 2027-02-26T19:10:02Z..2027-02-26T19:18:07Z; password correct: yes; success from same IP within 1h: no; user reported: yes 2027-02-26T19:18:20Z
2027-02-27T12:02:33Z  high     DEVICE_CODE           m.ahmadi@corp.example    device code sign-in to Microsoft Office from 192.0.2.10; same session then used from hosting 203.0.113.140 ua='python-requests/2.32.3'
...
```

(خط دوم مال بخش 3.7 است؛ فیلتر `--user` همه‌ی یافته‌های این کاربر را نشان می‌دهد.)

تأیید true positive :
1. با کاربر تلفنی حرف بزن : «ساعت 23:10 دبی چیزی را تأیید یا رد کردی؟».
2. ورود موفقی از 192.0.2.44 یا ASN آن بعد از سری هست؟ این‌جا نه.
3. همان IP روی حساب‌های دیگر هم 500121 یا 50126 دارد؟ اگر بله، کارزار است، نه هدف تکی.
4. ‏verdict : ‏true positive برای سرقت password، بدون دسترسی. اقدام : reset ‏password، revoke ‏session، بررسی منبع لو رفتن (phishing قبلی؟ reuse؟). حساب لازم نیست کامل مهار شود، ولی password باید عوض شود.

### 3.6 ‏impossible travel و false positive‌هایش

تعریف : دو ورود موفق یک کاربر، از دو جای دور، با فاصله‌ی زمانی‌ای که هیچ هواپیمایی پرش نمی‌کند.
محاسبه : فاصله‌ی دایره‌ی بزرگ (haversine) تقسیم بر فاصله‌ی زمانی. آستانه‌ی رایج 800 تا 1000 کیلومتر در ساعت. اسکریپت این فصل 900 را با حداقل فاصله‌ی 500 کیلومتر به کار می‌برد.

‏Entra خودش دو تشخیص نزدیک دارد، هر دو offline و premium :
- ‏Atypical travel با `riskEventType` ‏`unlikelyTravel` در Identity Protection.
- ‏Impossible travel با `riskEventType` ‏`impossibleTravel`، که منبع آن Microsoft Defender for Cloud Apps است.
هر دو جزئیات کامل را فقط به P2 نشان می‌دهند. tenant ‏P1 فقط «Additional risk detected» می‌بیند. پس در بیشتر مشتری‌های کوچک، محاسبه را خودت باید انجام بدهی.

اجرای hunt روی کل فایل نمونه :

```bash
python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json
```

خروجی مورد انتظار برای IMPOSSIBLE_TRAVEL (اجرا نشده؛ فاصله‌ها با haversine دستی حساب شده و ممکن است در رقم آخر فرق کند) :

```text
2027-02-24T06:52:03Z  high  IMPOSSIBLE_TRAVEL  n.jafari@corp.example  Dubai,AE 192.0.2.10 2027-02-24T05:48:10Z -> Amsterdam,NL 203.0.113.77 2027-02-24T06:52:03Z : 5160 km in 64 min = 4846 km/h. suspicious: hosting ASN 203.0.113.77
2027-02-24T07:21:30Z  high  IMPOSSIBLE_TRAVEL  n.jafari@corp.example  Frankfurt am Main,DE 198.51.100.23 2027-02-24T07:05:11Z -> Dubai,AE 192.0.2.10 2027-02-24T07:21:30Z : 4834 km in 16 min = 17777 km/h. suspicious: hosting ASN 198.51.100.23
2027-02-25T06:24:48Z  info  IMPOSSIBLE_TRAVEL  s.rahimi@corp.example  Dubai,AE 192.0.2.10 2027-02-25T06:00:12Z -> Frankfurt am Main,DE 192.0.2.200 2027-02-25T06:24:48Z : 4834 km in 25 min = 11790 km/h. likely FP: 192.0.2.10 is known egress (Dubai office internet egress); 192.0.2.200 is known egress (company SSE/VPN egress, Frankfurt PoP); same compliant device 4d5e6f70
2027-02-25T09:15:00Z  info  IMPOSSIBLE_TRAVEL  s.rahimi@corp.example  Frankfurt am Main,DE 192.0.2.200 2027-02-25T06:24:48Z -> Abu Dhabi,AE 2001:db8:4f:1::25 2027-02-25T09:15:00Z : 4835 km in 170 min = 1704 km/h. likely FP: 192.0.2.200 is known egress (company SSE/VPN egress, Frankfurt PoP); 2001:db8:4f:1::25 is a mobile carrier ASN 64498 (geolocation is coarse)
2027-02-27T12:05:10Z  high  IMPOSSIBLE_TRAVEL  m.ahmadi@corp.example  Dubai,AE 192.0.2.10 2027-02-27T12:02:33Z -> Singapore,SG 203.0.113.140 2027-02-27T12:05:10Z : 5838 km in 3 min = 133868 km/h. suspicious: hosting ASN 203.0.113.140
2027-03-02T13:34:50Z  high  IMPOSSIBLE_TRAVEL  n.jafari@corp.example  Frankfurt am Main,DE 198.51.100.23 2027-03-02T09:47:55Z -> Dubai,AE 192.0.2.10 2027-03-02T13:34:50Z : 4834 km in 227 min = 1278 km/h. suspicious: hosting ASN 198.51.100.23
```

خواندن خط سوم (s.rahimi) : ‏4834 کیلومتر در 25 دقیقه. روی کاغذ غیرممکن. ولی :
- ‏192.0.2.200 خروجی SSE/VPN خود شرکت در PoP فرانکفورت است. کاربر VPN را روشن کرد.
- ‏device همان WS02 است، compliant، با همان deviceId.
- ‏sessionId همان session ورود صبح است (e8f7a6b5…)، یعنی توکن روی همان دستگاه ماند و فقط مسیر شبکه عوض شد.
‏verdict : ‏false positive. دلیل را در ticket بنویس : «egress شناخته‌شده‌ی VPN، همان device سازگار».

خط چهارم : موبایل s.rahimi با IPv6 اپراتور، که geolocation آن را ابوظبی می‌گذارد. فاصله‌ی واقعی دبی تا ابوظبی حدود 125 کیلومتر است؛ ولی چون ورود قبلی از فرانکفورت (VPN) بود، جفت سفر غیرممکن ساخت. false positive دوم، و درسش : یک FP زنجیره‌ای FP بعدی را هم می‌سازد.

سه خط n.jafari : هر سه به ASN ‏hosting ختم شده‌اند. خط آخر جالب است : مهاجم در فرانکفورت ساعت 09:47 و کاربر واقعی بعد از recovery در دبی ساعت 13:34. impossible travel در این‌جا «دو نفر» را نشان می‌دهد، نه «یک نفر که سفر کرد».

‏false positive‌های رایج impossible travel، به ترتیب تجربه‌ی میدانی :

| علت | نشانه در log | چطور رد کنی |
|---|---|---|
| ‏VPN یا SSE شرکت | ‏IP در فهرست egress، همان device و session | فهرست egress را در config و SIEM نگه دار |
| ‏VPN شخصی یا تجاری کاربر | ‏ASN یک ارائه‌دهنده‌ی VPN، device سازگار | با کاربر چک کن؛ policy را اعمال کن |
| ‏geolocation اپراتور موبایل | ‏ASN اپراتور، IPv6، شهر مرکز اپراتور | ‏ASN موبایل را در config علامت بزن |
| ‏IPv4 و IPv6 همزمان | دو IP از یک ISP، دو مکان تخمینی | ‏ASN یکی است؛ فاصله را با احتیاط بخوان |
| سرویس ابری به نام کاربر | ‏non-interactive، app شخص ثالث، IP مرکز داده | ‏appId را بشناس؛ این مورد گاهی خودش یافته است (consent) |
| ‏IP بدون مکان یا با مکان پیش‌فرض کشور | مختصات مرکز کشور | فاصله را نادیده بگیر، به ASN تکیه کن |

قاعده‌ی تصمیم : impossible travel یک trigger است، نه verdict. ‏verdict از device، session، ASN و رفتار بعدی می‌آید.
سؤال بعدی همیشه این است : «بعد از ورود دوم چه شد؟». ‏inbox rule؟ روش MFA؟ consent؟ اگر هیچ، احتمال FP بالا می‌رود.

### 3.7 سرقت توکن : session از چند origin و device code

تشخیص اصلی سرقت توکن در این فصل : یک `sessionId` از بیش از یک ASN یا کشور.

```bash
python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json | grep SESSION_MULTI_ORIGIN
```

خروجی مورد انتظار (اجرا نشده) :

```text
2027-02-24T06:52:03Z  high  SESSION_MULTI_ORIGIN  n.jafari@corp.example  sessionId 7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845 used from 2 origins: 203.0.113.77/AS64501/NL/no-device | 198.51.100.23/AS64502/DE/no-device; 7 successful sign-ins 2027-02-24T06:52:03Z..2027-03-02T09:47:55Z; MFA satisfied by claim in the token (replay pattern)
2027-02-25T06:00:12Z  info  SESSION_MULTI_ORIGIN  s.rahimi@corp.example  sessionId e8f7a6b5-1c2d-4e3f-9a4b-5c6d7e8f9a31 used from 2 origins: 192.0.2.10/AS64496/AE | 192.0.2.200/AS64497/DE; 2 successful sign-ins ...; only known egress points on one compliant device: likely FP
2027-02-27T12:02:33Z  high  SESSION_MULTI_ORIGIN  m.ahmadi@corp.example  sessionId 0a9b8c7d-3e4f-4a5b-8c6d-7e8f9a0b1c41 used from 2 origins: 192.0.2.10/AS64496/AE/no-device | 203.0.113.140/AS64501/SG/no-device; 2 successful sign-ins ...
```

خط اول : هفت ورود موفق در شش روز با یک session، از دو ASN ‏hosting، هیچ‌کدام با device. هیچ‌کدام از دفتر نیست.
خط دوم : همان FP بخش 3.6، این بار در قالب session. اسکریپت آن را `info` گذاشت چون همه‌ی origin‌ها egress شناخته‌شده‌اند و device یکی و compliant است.

‏device code (LAB-3.6). دو رکورد L14 و L15 :

| فیلد | ‏L14 | ‏L15 |
|---|---|---|
| زمان | 12:02:33 | 12:05:10 |
| ‏IP | ‏192.0.2.10 ‏(دفتر) | ‏203.0.113.140 ‏(hosting، سنگاپور در روایت) |
| ‏`authenticationProtocol` | ‏`deviceCode` | ‏`none` |
| ‏`isInteractive` | ‏true | ‏false |
| ‏`userAgent` | ‏Chrome کاربر | ‏`python-requests/2.32.3` |
| ‏`resourceDisplayName` | ‏Microsoft Graph | ‏Microsoft Graph |
| ‏`sessionId` | ‏0a9b8c7d… | ‏0a9b8c7d… |

خواندن : کاربر در دفتر یک کد را روی صفحه‌ی واقعی Microsoft وارد کرد و MFA را کامل کرد (L14). سه دقیقه بعد یک اسکریپت Python از مرکز داده با همان session به Graph وصل شد (L15).
این‌که رکورد تعاملی device code ‏IP کاربر را نشان می‌دهد یا IP درخواست‌کننده‌ی کد را، از مستندات تأیید نکردم. در نمونه IP کاربر گذاشته‌ام، و ردیف غیرتعاملی IP مهاجم را دارد. در tenant خودت با یک تست مجاز ببین (بخش 10.4).
تشخیص : Wazuh ‏102824، Sigma ‏«Entra ID Device Code Authentication»، KQL ‏Q7.
کنترل : در Conditional Access می‌شود جریان device code را برای همه جز گروه مشخص block کرد (authentication flows). جزئیات رابط را در tenant ببین.

تأیید true positive برای سرقت توکن :
1. همان session از دو ASN یا دو کشور، و حداقل یکی بدون device؟
2. ‏MFA در ورود دوم با claim برآورده شده؟
3. بعد از ورود دوم چه شد : rule، روش MFA، خواندن ایمیل؟ (بخش 4)
4. کاربر در آن زمان در یک صفحه‌ی ورود بوده؟ (ایمیل یا لینک مشکوک در message trace)

### 3.8 ‏OAuth consent

سه رکورد LAB-3.7 را به ترتیب بخوان.

‏A21، ساعت 11:40:20 : ‏`Add service principal` برای «QuickPDF Sign». یعنی این app تا این لحظه در tenant نبوده. ‏`AppOwnerOrganizationId` یک tenant دیگر است و `ReplyUrls` به `auth.quickpdf-sign.example` می‌رود.

‏A22، یک ثانیه بعد : ‏`Consent to application`. مهم‌ترین بخش آن :

```json
"modifiedProperties": [
  { "displayName": "ConsentContext.IsAdminConsent", "newValue": "\"False\"" },
  { "displayName": "ConsentContext.OnBehalfOfAll",  "newValue": "\"False\"" },
  { "displayName": "ConsentAction.Permissions",
    "newValue": "\"[] => [[Id: kQ8x, ClientId: 1e2f3a4b-..., PrincipalId: c7d81e33-..., ResourceId: 2a3b4c5d-..., ConsentType: Principal, Scope: User.Read Mail.Read Mail.Send offline_access, ...]]; \"" }
]
```

| بخش | معنی |
|---|---|
| ‏`IsAdminConsent: False` | کاربر عادی consent داد، فقط برای خودش |
| ‏`OnBehalfOfAll: False` | نه برای کل سازمان |
| ‏`ConsentType: Principal` | ‏grant فقط برای این principal ‏(s.rahimi) |
| ‏`Scope` | ‏`Mail.Read Mail.Send offline_access` : خواندن و فرستادن ایمیل، با refresh token ماندگار |

قالب رشته‌ی `ConsentAction.Permissions` را بر اساس نمونه‌های دیده‌شده ساخته‌ام؛ قالب دقیق در tenant‌ها کمی فرق می‌کند (بخش 10.4). regex‌های rule روی «Scope:» و نام scope کار می‌کنند و به جزئیات قالب حساس نیستند.

‏U21، دوازده دقیقه بعد : ‏`MailItemsAccessed` روی mailbox ‏s.rahimi، با `AppId` و `ClientAppId` برابر شناسه‌ی app، از 203.0.113.140، با `ClientInfoString` ‏REST.
یعنی app ایمیل را از زیرساخت خودش و با توکن کاربر خواند. کاربر حالا می‌تواند لپ‌تاپش را خاموش کند؛ app ادامه می‌دهد.

‏tenant ساختگی این فصل consent کاربر را برای همه‌ی app‌ها باز گذاشته (تنظیم قدیمی، قبل از policy ‏Microsoft-managed). در tenant‌های با تنظیم پیش‌فرض بعد از 2025 این consent ممکن بود به «Need admin approval» بخورد. بخش 2.8 را ببین.

تشخیص : Wazuh ‏102830 و فرزندش 102831، Sigma «User Consent to Application With Mail or Tenant-Wide File Scopes»، KQL ‏Q5، و یافته‌ی `OAUTH_CONSENT` در اسکریپت hunt.
پاسخ : ‏grant را حذف کن (`Remove-MgOauth2PermissionGrant`)، service principal را غیرفعال کن، و ببین app به چه ایمیل‌هایی رسید (MailItemsAccessed با همان AppId). reset ‏password کافی نیست.
پیشگیری : ‏user consent فقط برای app‌های publisher تأییدشده و permission‌های کم‌اثر، یا خاموش با admin consent workflow.

### 3.9 ‏inbox rule

‏U02 از فایل نمونه، کوتاه‌شده :

```json
{
  "CreationTime": "2027-02-24T07:09:44",
  "Operation": "New-InboxRule",
  "RecordType": 1,
  "ResultStatus": "True",
  "Workload": "Exchange",
  "UserId": "n.jafari@corp.example",
  "ClientIP": "198.51.100.23:50412",
  "ObjectId": "n.jafari\\..",
  "Parameters": [
    { "Name": "AlwaysDeleteOutlookRulesBlob", "Value": "False" },
    { "Name": "Force", "Value": "False" },
    { "Name": "Name", "Value": ".." },
    { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;remittance;bank details" },
    { "Name": "ForwardTo", "Value": "ap.archive@mailbox-secure.example" },
    { "Name": "StopProcessingRules", "Value": "True" } ],
  "AppAccessContext": { "AADSessionId": "7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845", "UniqueTokenId": "Lx2bN8cWf0kP4jRt6YeA5m" }
}
```

| فیلد | معنی | چرا مهم است |
|---|---|---|
| ‏`Operation: New-InboxRule` | ‏rule از OWA یا PowerShell ساخته شد | از Outlook دسکتاپ `UpdateInboxRules` می‌آمد |
| ‏`UserId` | کاربری که rule را ساخت | خود کاربر است. «کاربر خودش ساخته» یعنی «session کاربر ساخته» |
| ‏`ClientIP` | ‏198.51.100.23 با پورت | همان IP ورود S03. پورت را برای join با sign-in حذف کن |
| ‏`Name: ".."` | نام بی‌معنی | عادت BEC؛ در فهرست rule‌ها دیده نمی‌شود |
| ‏`SubjectOrBodyContainsWords` | کلمه‌های مالی | فقط ایمیل‌های پرداخت را می‌خواهد، تا حجم forward کم و بی‌صدا باشد |
| ‏`ForwardTo` | آدرس بیرونی | ‏T1114.003 |
| ‏`StopProcessingRules: True` | ‏rule‌های بعدی اجرا نمی‌شوند | ‏rule‌های امنیتی یا آرشیو کاربر را دور می‌زند |
| ‏`AppAccessContext.AADSessionId` | ‏session ‏Entra | همان sessionId ‏S02 و S03. اثبات این‌که rule را session مهاجم ساخت |

‏U03، دو دقیقه بعد : rule ‏«...» با `From: billing@parslogistics.example` ‏(دامنه‌ی واقعی طرف حساب)، `MoveToFolder: RSS Feeds`، `MarkAsRead: True`.
یعنی : جواب‌های واقعی Pars Logistics به RSS Feeds می‌روند و خوانده‌شده علامت می‌خورند. کاربر نمی‌بیند که طرف حساب واقعی چیزی متفاوت گفته. ‏T1564.008.

‏U32، مقایسه با یک rule عادی از Outlook دسکتاپ (h.sadeghi، «Newsletters») : ‏`UpdateInboxRules`، ‏`RecordType` 2، و جزئیات در `OperationProperties` با `RuleName`، `RuleCondition` و `RuleActions`.
‏SIEM ای که فقط `New-InboxRule` را نگاه کند، rule‌های Outlook دسکتاپ را نمی‌بیند. راهنمای Microsoft برای جست‌وجوی rule‌ها هم در مثال‌هایش فقط `New-InboxRule`، `Set-InboxRule` و `Remove-InboxRule` را فیلتر می‌کند.
قالب دقیق `OperationProperties` در UpdateInboxRules را تأیید نکردم (بخش 10.4).

‏U31، یک BTP : ادمین ساعت 09:30 روز 22 فوریه forwarding ‏mailbox کارمند سابق `k.nouri` را به `h.sadeghi` گذاشت. مقصد داخلی، ادمین شناخته‌شده، از IP دفتر. rule ‏102818 سطح 5 داد، نه 12. ‏verdict ‏benign true positive : رخداد واقعی و مجاز. ticket ‏change را پیدا کن و ضمیمه کن.

اجرای hunt برای rule‌ها :

```bash
python3 -I L2-08-cloud-hunt.py --bundle L2-08-sample-cloud-logs.jsonl --config L2-08-hunt-config.json | grep -E 'INBOX_RULE|MAILBOX_FORWARDING'
```

خروجی مورد انتظار (اجرا نشده) :

```text
2027-02-22T09:30:12Z  info  MAILBOX_FORWARDING  adm.b.tehrani@corp.example  Set-Mailbox k.nouri forwarding to h.sadeghi@corp.example (DeliverToMailboxAndForward=True); internal, confirm the change ticket
2027-02-23T10:02:44Z  low   INBOX_RULE          h.sadeghi@corp.example      UpdateInboxRules 'Newsletters' score 0: no suspicious property
2027-02-24T07:09:44Z  high  INBOX_RULE          n.jafari@corp.example       New-InboxRule '..' score 8: external forward/redirect to ap.archive@mailbox-secure.example; finance keywords: invoice,payment,remittance,bank; meaningless rule name '..'; created from 198.51.100.23, an IP seen in sign-ins from a hosting ASN; AADSessionId 7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845
2027-02-24T07:11:02Z  high  INBOX_RULE          n.jafari@corp.example       New-InboxRule '...' score 7: moves to 'RSS Feeds'; marks as read; meaningless rule name '...'; hides mail from billing@parslogistics.example; created from 198.51.100.23, an IP seen in sign-ins from a hosting ASN; AADSessionId 7c2e9d41-58ab-4f0e-b3c6-2a91d0e7f845
```

امتیازدهی اسکریپت : forward بیرونی 3، حذف 2، پوشه‌ی مشکوک 2، نام بی‌معنی 2، IP ‏hosting 2، mark as read 1، کلمه‌ی مالی 1. ‏5 به بالا high. وزن‌ها پیشنهاد من است، نه استاندارد. با داده‌ی مشتری tune کن.

تمرین با دیتاست عمومی : رکورد «O365 Email Forwarding Rule Created» در research.splunk.com/attack_data آدرس فایل log را نشان می‌دهد (زیر `datasets/attack_techniques/T1114.003/` در مخزن GitHub ‏splunk/attack_data). مسیر دقیق فایل را از همان صفحه بردار؛ مخزن از Git LFS استفاده می‌کند و لینک raw باید به فایل واقعی اشاره کند، نه به pointer.
روی ماشین دانلود، بعد روی SRV-LNX01 :

```bash
mkdir -p /cases/lab-datasets/attack_data-T1114.003 && cd /cases/lab-datasets/attack_data-T1114.003
# فایل را این‌جا کپی کن، بعد :
sha256sum * > SHA256SUMS
head -c 300 *.log; echo
jq -c 'select(.Operation=="New-InboxRule" or .Operation=="Set-InboxRule") | {CreationTime, UserId, ClientIP, Operation, P: [.Parameters[]? | {(.Name): .Value}] | add}' *.log
```

پارامترها : ‏`jq -c` هر رکورد را یک خط چاپ می‌کند. `[.Parameters[]? | {(.Name): .Value}] | add` آرایه‌ی Name/Value را به یک object تبدیل می‌کند؛ همان کاری که اسکریپت replay می‌کند.
تأیید : حداقل یک خط با `ForwardTo` یا `ForwardingSmtpAddress` می‌بینی. اگر `head` چیزی شبیه `version https://git-lfs.github.com/spec/v1` نشان داد، pointer ‏LFS دانلود کرده‌ای، نه داده.
اگر فایل JSON Lines نبود (یک آرایه بود)، `jq -c '.[] | select(...)'` بزن.
بعد همان فایل را به اسکریپت hunt بده : `python3 -I /opt/l208/L2-08-cloud-hunt.py --ual <file> --config /opt/l208/L2-08-hunt-config.json`. ‏`org_domains` را به دامنه‌ی آن دیتاست تغییر بده، وگرنه همه‌ی مقصدها «بیرونی» حساب می‌شوند.
شکل دقیق رکوردهای این دیتاست را باز نکرده‌ام. اگر کلید `Parameters` نداشت، با `jq 'keys'` روی یک رکورد ساختار را ببین.

### 3.10 ‏CloudTrail و Azure Activity

‏AWS، چهار رکورد LAB-3.8 به ترتیب زمان (2027-02-28) :

| زمان | ‏eventName | خواندن |
|---|---|---|
| 21:04:17 | ‏`ConsoleLogin`، `MFAUsed: No`، `ConsoleLogin: Success` | کاربر IAM قدیمی `ops-legacy` بدون MFA وارد کنسول شد، از 198.51.100.23 |
| 21:05:30 | ‏`ListUsers`، `errorCode: AccessDenied` | ‏recon؛ کاربر حق خواندن IAM ندارد |
| 21:06:02 | ‏`CreateAccessKey` برای `ops-legacy` | ‏persistence : کلید بلندمدت که با عوض کردن password کنسول از بین نمی‌رود (T1098.001) |
| 21:07:45 | ‏`StopLogging` روی `org-trail` در eu-central-1، با همان کلید تازه و `aws-cli` | تضعیف دفاع (T1685) : از این لحظه trail ساکت است |

دو نکته‌ی خواندن :
- ‏`userIdentity.accessKeyId` در رکورد چهارم `AKIA…` است، همان کلیدی که در رکورد سوم ساخته شد. ‏`ASIA…` کلید موقت session کنسول بود. این زنجیره را با accessKeyId ببند.
- ‏IP ‏198.51.100.23 همان IP حادثه‌ی بخش 4 است. در دنیای واقعی دیدن یک IP در دو cloud معمولاً تصادف نیست، ولی در این فایل فقط برای تمرین گذاشته‌ام.

‏jq روی دیتاست flaws.cloud. آدرس دانلود را یک گزارش ثانویه `summitroute.com` گفته و آرشیو 20 فایل JSON فشرده دارد. قبل از استفاده از منبع اصلی چک کن.

```bash
mkdir -p /cases/lab-datasets/flaws && cd /cases/lab-datasets/flaws
# آرشیو را این‌جا کپی و باز کن، بعد :
sha256sum *.json.gz > SHA256SUMS
zcat *.json.gz | jq -c '.Records[]' > all.jsonl
wc -l all.jsonl
jq -r '.eventName' all.jsonl | sort | uniq -c | sort -rn | head -20
jq -r 'select(.errorCode=="AccessDenied") | [.sourceIPAddress, .userIdentity.arn // .userIdentity.type] | @tsv' all.jsonl | sort | uniq -c | sort -rn | head
jq -c 'select(.eventName=="ConsoleLogin") | {eventTime, sourceIPAddress, u: .userIdentity.arn, mfa: .additionalEventData.MFAUsed, r: .responseElements.ConsoleLogin}' all.jsonl | head
jq -c 'select(.eventName|test("^(StopLogging|DeleteTrail|CreateAccessKey|PutBucketPolicy|AttachUserPolicy)$")) | {eventTime, eventName, sourceIPAddress, u: .userIdentity.arn}' all.jsonl | head -50
```

پارامترها : هر فایل CloudTrail یک object با آرایه‌ی `Records` است؛ `.Records[]` آن را باز می‌کند. `// .userIdentity.type` برای رخدادهایی است که `arn` ندارند.
تأیید : ‏`wc -l` یک عدد در حد میلیون می‌دهد (اگر گزارش ثانویه درست باشد). خروجی سوم IP‌هایی را نشان می‌دهد که بیشترین AccessDenied را دارند؛ این‌ها شروع hunt هستند.
داده ناشناس‌شده است. نام‌ها و IP‌ها با ابزار wernicke عوض شده‌اند ولی ثبات دارند : یک IP همه‌جا همان IP است.

‏Azure، سه رکورد LAB-3.9 :

```json
{ "caller": "ops.automation@corp.example",
  "operationName": { "value": "Microsoft.Compute/virtualMachines/runCommand/action", "localizedValue": "Run Command on Virtual Machine" },
  "category": { "value": "Administrative" }, "status": { "value": "Succeeded" },
  "resourceId": "/subscriptions/aaaabbbb-cccc-4ddd-8eee-ffff00001111/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/VM-APP01",
  "httpRequest": { "clientIpAddress": "198.51.100.23", "method": "POST" },
  "eventTimestamp": "2027-02-28T22:14:40Z" }
```

| زمان | عملیات | چرا مهم |
|---|---|---|
| 22:10:05 | ‏`roleAssignments/write` در scope ‏subscription، با RoleDefinitionId نقش Owner | ‏persistence و privilege : یک principal ‏Owner کل subscription شد (T1098.003) |
| 22:14:40 | ‏`runCommand/action` روی VM-APP01 | اجرای اسکریپت داخل VM با SYSTEM یا root، بدون هیچ اتصال شبکه‌ای به VM (T1651) |
| 22:20:11 | ‏`diagnosticSettings/delete` با نام `to-siem` | ‏log‌های subscription دیگر به SIEM نمی‌رسند (T1685) |

نکته : ‏runCommand در Activity log فقط می‌گوید «اجرا شد». خود اسکریپت این‌جا نیست. باید روی خود VM دنبالش بگردی (روی Windows در لاگ‌های extension، روی Linux در log‌های agent؛ مسیر دقیق را در مستند Run Command ببین).
شناسه‌ی `8e3af657-a8ff-443c-a75c-2fe8c4bcb635` را از حافظه به نقش داخلی Owner نسبت داده‌ام (بخش 10.4).

### 3.11 با tenant واقعی : چه چیزی عوض می‌شود

این بخش برای پروژه‌ی مشتری است. در lab قابل اجرا نیست.

جمع‌آوری مداوم به Wazuh (manager، ‏ossec.conf، بخش B فایل `L2-08-wazuh-localfile.xml`) :
- ماژول `office365` : ‏UAL از Management Activity API. subscription‌ها : `Audit.AzureActiveDirectory`، `Audit.Exchange`، `Audit.SharePoint`، `Audit.General`، `DLP.All`. بدون `Audit.Exchange` هیچ inbox rule ای نمی‌بینی.
- ماژول `ms-graph` ‏(از Wazuh 4.6) : منبع `auditLogs` با relationship ‏`signIns`، و منبع `security` با `alerts_v2` و `incidents`. طبق گزارش یک نویسنده‌ی مستقل، ruleset ‏4.14.7 برای signIns هیچ rule فرزندی ندارد و همه را parent ‏99500 می‌گیرد. یعنی بدون rule خودت، sign-in‌ها بی‌صدا ذخیره می‌شوند.
- در 4.14.x دو مشکل گزارش شده : `only_future_events` فقط روی tenant اول اعمال می‌شود، و بعد از یک URI ردشده یک بازه دوباره فرستاده می‌شود (اصلاح برای 4.14.12 اعلام شده). یعنی duplicate داری؛ روی `id` ‏dedupe کن.
- ‏wodle ‏`aws-s3` برای CloudTrail و `azure-logs` برای Activity log.
- بعد از فعال کردن هر ماژول، rule‌های این فصل را re-point کن (سرصفحه‌ی `L2-08-wazuh-rules.xml`) و با `wazuh-logtest` روی یک رکورد واقعی تست کن. نام فیلدها، شکل آرایه‌ها و parent‌های داخلی را فرض نکن.

جمع‌آوری یک‌باره برای یک حادثه :
- ‏`L2-08-Get-BECTriage.ps1` : فقط خواندن. inbox rule‌ها با `-IncludeHidden`، forwarding، permission‌ها، policy ‏outbound، transport rule‌ها، روش‌های MFA، grant‌های OAuth، sign-in تعاملی (v1.0) و غیرتعاملی (beta)، directory audit و UAL.
- ‏Microsoft Extractor Suite ‏(Invictus IR، نسخه‌ی 4.1.0 در PowerShell Gallery) : ‏`Get-UAL`، `Get-GraphEntraSignInLogs`، `Get-MessageTraceLog` و ده‌ها cmdlet دیگر. ابزار متن‌باز رایج در DFIR برای M365. نام cmdletها بین نسخه‌ها عوض شده؛ اسکریپت‌های قدیمی را با نسخه‌ی فعلی تطبیق بده.
- خروجی هر دو را به `L2-08-cloud-hunt.py` بده. اسکریپت Graph JSON، JSON Lines و CSV ‏Purview را می‌خواند.

مجوزها و لایسنس، خلاصه :

| کار | مجوز یا نقش | لایسنس |
|---|---|---|
| ‏sign-in از Graph | ‏`AuditLog.Read.All`؛ برای جزئیات CA ‏`Policy.Read.ConditionalAccess` | حداقل یک P1 یا P2 در tenant |
| ‏risk detection کامل | ‏`IdentityRiskEvent.Read.All` | ‏P2 برای جزئیات |
| ‏UAL ‏(cmdlet) | نقش View-Only Audit Logs | ‏Audit Standard در اغلب لایسنس‌های enterprise |
| ‏UAL ‏(AuditLogQuery) | ‏`AuditLogsQuery.Read.All` یا مجوزهای جدا برای هر سرویس (منبع ثانویه) | همان |
| ‏Management Activity API | ‏`ActivityFeed.Read` روی Office 365 Management APIs | همان |

جایگزین متن‌باز برای محصولات پولی : Sentinel و Defender XDR پولی و فقط ابری‌اند. معادل در این کتاب : Wazuh با ماژول‌های بالا برای پایش، و Extractor Suite به‌علاوه‌ی اسکریپت hunt این فصل برای تحقیق. KQL‌ها در `L2-08-kql-queries.kql` برای مشتری‌ای است که Sentinel دارد.

## 4. سناریوی عملی : INC-2027-007، ‏forward شدن فاکتورها

همه‌ی نام‌ها، IP‌ها، مبالغ و رخدادها ساختگی‌اند. tenant ‏`corp.example` روایت است و در lab وجود ندارد. رکوردها در فایل نمونه با tag ‏`INC-2027-007` هستند و هر کاری که در بخش 3 کردی روی آن‌ها هم جواب می‌دهد.

### 4.1 مسئله

سه‌شنبه 2027-03-02، ساعت 09:05 ‏UTC ‏(13:05 دبی).
‏`h.sadeghi`، مدیر مالی، روی ایمیلی از «Pars Logistics» کار می‌کند : شماره حساب جدید برای فاکتور INV-2027-0318، مبلغ 48,600 یورو. ایمیل در ادامه‌ی همان thread واقعی فاکتورهای ماه قبل آمده.
طبق روال مالی، با شماره‌ی تلفن داخل قرارداد به طرف حساب زنگ می‌زند. جواب : «ما هیچ شماره حسابی را عوض نکرده‌ایم.»
ساعت 09:18 ‏ticket ‏T-2071 باز می‌شود : «ایمیل جعلی با thread واقعی. ‏n.jafari ‏(حساب‌های پرداختنی) هم در thread است.»

### 4.2 نیازمندی‌ها

- مشخص کن mailbox ‏`n.jafari` در دست کس دیگری هست یا نه. اگر هست، از کی.
- جلوی خروج ایمیل بیشتر را بگیر، بدون از دست دادن evidence.
- فهرست ایمیل‌هایی که بیرون رفته یا خوانده شده را برای حقوقی آماده کن. داده‌ی حساس : شامل فاکتورها، شماره حساب‌ها و نام طرف حساب‌ها.
- پرداخت را متوقف کن.
- ریشه و حفره‌های تشخیص را پیدا کن.
- با PB-03 ‏(`L2-08-playbook-bec.md`) کار کن و انحراف‌ها را بنویس.

### 4.3 راه‌حل

#### گام A : تأیید (s.karimi، Tier 1، 09:24)

‏s.karimi ‏ticket را برمی‌دارد. ایمیل جعلی از `accounts@parslogistlcs.example` آمده، با «l» به‌جای «i». پس ایمیل از mailbox ‏n.jafari فرستاده نشده. ولی مهاجم thread واقعی را داشته. این سؤال را می‌سازد : thread را از کجا آورده؟

اولین نگاه به rule‌های n.jafari. ‏s.karimi نقش View-Only Recipients دارد و `Get-InboxRule` را می‌زند (Exchange Online PowerShell، ایستگاه تحلیل‌گر) :

```powershell
Connect-ExchangeOnline -UserPrincipalName s.karimi@corp.example
Get-InboxRule -Mailbox n.jafari@corp.example -IncludeHidden |
  Select-Object Name, Enabled, Priority, From, SubjectOrBodyContainsWords, ForwardTo, MoveToFolder, MarkAsRead, StopProcessingRules |
  Format-List
```

پارامترها : ‏`-IncludeHidden` ‏rule‌هایی را که Outlook نشان نمی‌دهد هم برمی‌گرداند. بدون آن rule‌های مخفی‌شده را نمی‌بینی.
تأیید : خروجی سه rule دارد. یکی «Archive from manager» مال خود کاربر است. دو تای دیگر این‌ها :

```text
Name                       : ..
Enabled                    : True
Priority                   : 1
From                       :
SubjectOrBodyContainsWords : {invoice, payment, remittance, bank details}
ForwardTo                  : {"ap.archive@mailbox-secure.example" [SMTP:ap.archive@mailbox-secure.example]}
MoveToFolder               :
MarkAsRead                 : False
StopProcessingRules        : True

Name                       : ...
Enabled                    : True
Priority                   : 2
From                       : {"billing@parslogistics.example" [SMTP:billing@parslogistics.example]}
SubjectOrBodyContainsWords :
ForwardTo                  :
MoveToFolder               : n.jafari:\RSS Feeds
MarkAsRead                 : True
StopProcessingRules        : False
```

(خروجی ساختگی است. قالب نمایش آدرس‌ها در `ForwardTo` و `From` در نسخه‌های ماژول کمی فرق می‌کند.)

‏s.karimi طبق A4 به n.jafari تلفن می‌زند، روی خط داخلی دفتر، نه Teams : «این rule‌ها را خودت ساختی؟» جواب : «نه.»
‏verdict ‏A5 : ‏true positive. ساعت 09:31 به b.tehrani ‏escalate می‌کند. چون ایمیل مالی جعلی ارسال شده و احتمال افشای داده هست، طبق جدول severity، ‏P1.
ساعت 09:38، ‏b.tehrani حادثه‌ی INC-2027-007 را اعلام می‌کند. مدیر مالی پرداخت INV-2027-0318 را از 09:05 متوقف کرده بود؛ گام D8 عملاً انجام شده است.

#### گام C قبل از B : evidence اول

انحراف آگاهانه از ترتیب playbook : ‏rule ‏forward هنوز فعال است. ‏b.tehrani تصمیم می‌گیرد C را جلوتر از تحلیل کامل B ببرد، چون قاعده‌ی 30 دقیقه‌ی بخش C می‌گوید forward فعال یعنی هر دقیقه ایمیل بیشتر بیرون.
این تصمیم در ticket ثبت می‌شود.

ساعت 09:50، از ایستگاه تحلیل‌گر WS02، با حساب ادمین جدا :

```powershell
.\L2-08\L2-08-Get-BECTriage.ps1 -UserPrincipalName n.jafari@corp.example -CaseId INC-2027-007 `
    -CaseRoot D:\Cases\INC-2027-007 -Start '2027-02-01T00:00:00Z' -End '2027-03-02T10:00:00Z' `
    -UseAuditLogQuery -EvidenceScript .\L2-01\L2-01-New-EvidenceItem.ps1 -CollectedBy b.tehrani
```

کجا : ‏WS02، PowerShell 7، روی volume رمزشده‌ی case (L2-01 بخش 2.9).
پارامترها : ‏`-Start` را از اول فوریه گذاشت، نه از 30 روز قبل، چون phishing ممکن است زودتر بوده باشد. `-UseAuditLogQuery` ‏API جدید UAL است؛ در اکتبر 2026 هنوز cmdlet قدیمی کار می‌کند، ولی بهتر است عادت را عوض کنی.
تأیید : پیام `Manifest:` در آخر، exit code صفر، و یک خط در evidence log برای هر فایل JSON.
داده‌ی حساس : پوشه‌ی `D:\Cases\INC-2027-007\evidence\cloud\` شامل موضوع ایمیل‌ها، IP‌ها و نام‌هاست. بیرون از volume رمزشده کپی نکن.

‏UAL ‏AuditLogQuery غیرهمزمان است. در مستند Microsoft زمان آماده شدن query مشخص نیست و به حجم بستگی دارد. اسکریپت poll می‌کند. این بار حدود 12 دقیقه طول کشید (ساختگی)، پس جمع‌آوری ساعت حدود 10:02 تمام شد.

هم‌زمان message trace برای ایمیل‌هایی که بیرون رفته‌اند (Exchange Online PowerShell) :

```powershell
Get-MessageTraceV2 -SenderAddress n.jafari@corp.example -StartDate '2027-02-24T00:00:00Z' -EndDate '2027-03-02T10:00:00Z' -ResultSize 5000 |
  Where-Object { $_.RecipientAddress -notlike '*@corp.example' } |
  Select-Object Received, SenderAddress, RecipientAddress, Subject, Status, MessageTraceId, Size |
  Export-Csv D:\Cases\INC-2027-007\evidence\cloud\n.jafari-msgtrace-outbound.csv -NoTypeInformation -Encoding utf8
```

پارامترها : ‏`Get-MessageTraceV2` جایگزین `Get-MessageTrace` قدیمی است. از حافظه : هر query حداکثر 10 روز را پوشش می‌دهد و داده تا 90 روز عقب در دسترس است. این‌جا 7 روز است. این cmdlet را در این فصل جست‌وجو نکردم و جزئیاتش در 2025 عوض شد؛ پس اعداد در بخش 10.4 هستند.
تأیید : ‏CSV ‏11 ردیف دارد :

```text
Received              RecipientAddress                     Subject                                         Status
2027-02-24 09:12:05   ap.archive@mailbox-secure.example    FW: Remittance advice 2027-02-24               Delivered
2027-02-24 13:40:51   ap.archive@mailbox-secure.example    FW: Invoice INV-2027-0291                      Delivered
...
2027-02-28 10:03:22   ap.archive@mailbox-secure.example    FW: Pars Logistics - Invoice INV-2027-0318     Delivered
2027-03-01 07:55:09   ap.archive@mailbox-secure.example    FW: RE: Pars Logistics - Invoice INV-2027-0318 Delivered
```

(ساختگی.) ردیف 02-28 دقیقاً فاکتوری است که ایمیل جعلی 03-01 روی آن سوار شد. مهاجم thread را از همین‌جا داشت.
‏`MessageTraceId` هر ردیف را برای گزارش حقوقی نگه دار؛ با آن می‌شود جزئیات تحویل را بعداً پیدا کرد.
‏forward با ForwardTo به‌صورت یک پیام تازه از طرف کاربر ثبت می‌شود و موضوعش «FW:» دارد. در ‏`RedirectTo`، فرستنده‌ی اصلی حفظ می‌شود و پیام شکل forward ندارد. پس فیلتر روی «FW:» همه‌ی حالت‌ها را نمی‌گیرد. روی گیرنده‌ی بیرونی فیلتر کن.

#### گام D : ‏containment ‏(10:07 تا 10:22)

‏b.tehrani با حساب `adm.b.tehrani@corp.example` و `t0.admin` روی AD :

| زمان UTC | گام | دستور و کجا | نتیجه |
|---|---|---|---|
| 10:07:10 | ‏D1 | ‏DC01، ‏`t0.admin` : ‏`Disable-ADAccount -Identity n.jafari` | حساب در AD غیرفعال |
| 10:07:40 | ‏D1 | سرور Entra Connect : ‏`Start-ADSyncSyncCycle -PolicyType Delta` | ‏sync شروع شد |
| 10:09:30 | ‏D1 | ‏`Get-MgUser -UserId n.jafari@corp.example -Property accountEnabled` | ‏`AccountEnabled : False` در Entra |
| 10:11:20 | ‏D2 | ‏`Revoke-MgUserSignInSession -UserId n.jafari@corp.example` | ‏`True` |
| 10:13:40 | ‏D3 | ‏`Remove-InboxRule -Mailbox n.jafari@corp.example -Identity '..' -Confirm:$false` | ‏rule اول حذف شد (U05 در فایل نمونه) |
| 10:13:52 | ‏D3 | همان برای `'...'` | ‏rule دوم حذف شد |
| 10:14:05 | – | ‏S10 : مهاجم از 198.51.100.23 | ‏`50057`، حساب غیرفعال |
| 10:15:10 | ‏D4 | ‏named location ‏«INC-2027-007 block» با 203.0.113.77/32 و 198.51.100.23/32، و policy ‏block برای همه‌ی کاربران | ‏policy فعال |
| 10:16:00 | ‏D5 | ‏`Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod` برای Authenticator ‏«Pixel 7» که در A02 ثبت شده بود | فقط روش اصلی کاربر ماند |
| 10:17:00 | ‏D6 | ‏`Get-MgUserOauth2PermissionGrant -UserId n.jafari@corp.example` | هیچ grant غیرعادی؛ D6 لازم نشد |
| 10:18:00 | ‏D7 | ‏`Set-HostedOutboundSpamFilterPolicy -Identity Finance-External-Forward -AutoForwardingMode Off` | با تأیید b.tehrani به‌عنوان lead |
| 10:20:05 | ‏F2 زودتر | ‏DC01 : ‏reset ‏password ‏n.jafari | ‏D5 تمام شده بود؛ شرط F2 برقرار |
| 10:22:00 | ‏D9 | ‏wazuh : ‏`n.jafari@corp.example:INC-2027-007` در `l208-contained-users`، restart ‏manager | ‏rule‌های 102826 و 102827 فعال برای این کاربر |
| 10:31:12 | – | ‏S11 : مهاجم دوباره، تعاملی | ‏`50057`؛ ‏alert ‏102827 سطح 8 |

ترتیب را دقیق ببین :
- ‏D1 قبل از D2، چون revoke فقط refresh token و session را باطل می‌کند؛ access token ‏Exchange تا انقضا معتبر است، مگر سرویس CAE-aware رخداد حساب غیرفعال را زودتر اعمال کند.
- ‏D3 بعد از C، چون بعد از `Remove-InboxRule` حالت فعلی rule فقط در خروجی C1 هست.
- ‏reset ‏password بعد از D5، چون مهاجم روش MFA خودش را داشت.
- شکاف 10:09:30 تا 10:11:20 : حساب غیرفعال بود، ولی session‌ها هنوز revoke نشده بودند. S10 در 10:14:05 بعد از هر دو آمد. در شاهدها اثری از استفاده‌ی موفق مهاجم در این شکاف نیست، ولی MailItemsAccessed را برای این بازه چک کن، چون UAL تا چند ساعت دیر می‌رسد.

دستور ارسال به list (wazuh، root) :

```bash
echo 'n.jafari@corp.example:INC-2027-007' >> /var/ossec/etc/lists/l208/l208-contained-users
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

تأیید : در lab همین را با replay ‏S10 و S11 ببین : قبل از این خط 102840 می‌گیرند، بعد از آن 102827.

```bash
python3 -I /opt/l208/L2-08-replay-to-wazuh.py --in /opt/l208/L2-08-sample-cloud-logs.jsonl --tag INC-2027-007 --logtest https://10.10.10.50:55000 | grep -E '^S1[01]|^S12'
```

خروجی مورد انتظار بعد از اضافه کردن کاربر (اجرا نشده) :

```text
S10 attacker retries after containment: acc rule 102827  lvl 8   L2-08: sign-in attempt for CONTAINED user n.jafari@corp.example from 198.51.100.23, error 50057
S11 attacker tries interactive sign-in: blo rule 102827  lvl 8   L2-08: sign-in attempt for CONTAINED user n.jafari@corp.example from 198.51.100.23, error 50057
S12 user back after recovery from the offic rule 102826  lvl 14  L2-08: CONTAINED user n.jafari@corp.example signed in successfully from 192.0.2.10 (AE) app Microsoft Office
```

(متن ستون اول از فیلد `note` فایل نمونه است و ممکن است با این‌جا کمی فرق کند.)

‏S12 مهم است. کاربر واقعی بعد از recovery وارد شد و rule ‏102826 سطح 14 داد. درست است : rule نمی‌داند recovery انجام شده.
تیم این را از قبل می‌دانست. ‏F3 را با حضور IT انجام داد، alert ‏S12 را با IP دفتر و device ‏FIN-LT07 تطبیق داد، به‌عنوان «انتظار می‌رفت» بست، و بعد کاربر را از list برداشت.
اگر کاربر را در list نگه داری، هر ورودش alert ‏critical می‌دهد. اگر خیلی زود برداری، ورود موفق مهاجم بعد از recovery را با این rule نمی‌بینی. نگه‌داری 14 روزه‌ی F5 را با rule‌های 102822، 102823 و IOC ‏(102840) انجام بده، نه با list.

#### گام B : ‏scope (بعد از containment)

با evidence جمع‌شده و اسکریپت hunt :

```bash
cd /cases/INC-2027-007/evidence/cloud
python3 -I /opt/l208/L2-08-cloud-hunt.py --signins n.jafari-signins-interactive-*.json --audits n.jafari-directoryAudits-*.json \
    --ual n.jafari-ual-*.json --config /opt/l208/L2-08-hunt-config.json --json /cases/INC-2027-007/analysis/hunt-findings.json
```

در lab همان را با `--bundle` و `--tag` روی فایل نمونه بزن :

```bash
python3 -I /opt/l208/L2-08-cloud-hunt.py --bundle /opt/l208/L2-08-sample-cloud-logs.jsonl --tag INC-2027-007 --config /opt/l208/L2-08-hunt-config.json
python3 -I /opt/l208/L2-08-cloud-hunt.py --bundle /opt/l208/L2-08-sample-cloud-logs.jsonl --tag INC-2027-007 --config /opt/l208/L2-08-hunt-config.json --timeline n.jafari@corp.example
```

پارامترها : هر `--signins` یک فایل است. اگر glob چند فایل داد، یکی‌شان کن یا اسکریپت را چند بار بزن. نام فایل‌ها را از manifest بردار؛ الگوی بالا فرض است.
داده‌ی حساس : `--json` یافته‌ها را با UPN و IP می‌نویسد. داخل پوشه‌ی case نگه دار.
تأیید : هفت یافته (جدول بخش 3.6 و 3.9 با فیلتر tag) : دو IMPOSSIBLE_TRAVEL برای 24 فوریه و یکی برای 2 مارس، یک SESSION_MULTI_ORIGIN، یک MFA_METHOD_REGISTERED، دو INBOX_RULE.
خروجی `--timeline` (اجرا نشده، کوتاه‌شده) :

```text
2027-02-24T05:48:10Z  SIGNIN OK 192.0.2.10 AS64496 Dubai,AE app=Microsoft Office non-int sess=a1f3c9e2 dev=9a8b7c6d
2027-02-24T06:52:03Z  SIGNIN OK 203.0.113.77 AS64501 Amsterdam,NL app=OfficeHome int sess=7c2e9d41 dev=-
2027-02-24T06:58:40Z  SIGNIN OK 198.51.100.23 AS64502 Frankfurt am Main,DE app=OfficeHome int sess=7c2e9d41 dev=-
2027-02-24T07:03:15Z  AUDIT  User started security info registration (success) from 198.51.100.23
2027-02-24T07:03:52Z  AUDIT  User registered security info (success) from 198.51.100.23
2027-02-24T07:05:11Z  SIGNIN OK 198.51.100.23 AS64502 Frankfurt am Main,DE app=OfficeHome non-int sess=7c2e9d41 dev=-
2027-02-24T07:09:44Z  UAL    New-InboxRule by n.jafari@corp.example from 198.51.100.23 {"Name": "..", "SubjectOrBodyContainsWords": "invoice;payment;remittance;bank details", "ForwardTo": "ap.archive@mailbox-secure.example"}
2027-02-24T07:11:02Z  UAL    New-InboxRule by n.jafari@corp.example from 198.51.100.23 {"Name": "...", "From": "billing@parslogistics.example", "MoveToFolder": "RSS Feeds"}
2027-02-24T07:14:30Z  UAL    MailItemsAccessed by n.jafari@corp.example from 198.51.100.23 {"MailAccessType": "Bind"} count=38
2027-02-24T07:21:30Z  SIGNIN OK 192.0.2.10 AS64496 Dubai,AE app=Microsoft Office non-int sess=a1f3c9e2 dev=9a8b7c6d
...
2027-03-02T09:47:55Z  SIGNIN OK 198.51.100.23 AS64502 Frankfurt am Main,DE app=OfficeHome non-int sess=7c2e9d41 dev=-
2027-03-02T10:13:40Z  UAL    Remove-InboxRule by adm.b.tehrani@corp.example from 192.0.2.10 {"Identity": "n.jafari\\.."}
2027-03-02T10:14:05Z  SIGNIN ERR50057 198.51.100.23 AS64502 Frankfurt am Main,DE app=OfficeHome non-int sess=7c2e9d41 dev=-
2027-03-02T10:31:12Z  SIGNIN ERR50057 198.51.100.23 AS64502 Frankfurt am Main,DE app=OfficeHome int sess=7c2e9d41 dev=-
2027-03-02T13:34:50Z  SIGNIN OK 192.0.2.10 AS64496 Dubai,AE app=Microsoft Office int sess=... dev=9a8b7c6d
```

جواب سؤال‌های B :

| # | سؤال | جواب | شاهد |
|---|---|---|---|
| B1 | اولین ورود مشکوک | 2027-02-24 06:52:03، ‏AiTM از 203.0.113.77 | ‏S02 |
| B2 | ‏phishing ورودی | ‏06:41:12 از `accounts@parslogistlcs.example`، موضوع «Statement of account – February»، لینک `https://docs.parslogistlcs.example/s/9f2k`. به n.jafari و h.sadeghi رسید. ‏h.sadeghi کلیک نکرد : هیچ ورودی از IP‌های مهاجم ندارد | ‏message trace، فصل L1-04، hunt بدون `--user` |
| B3 | ‏IP‌ها روی کاربران دیگر | نه | ‏rule ‏102840 فقط برای n.jafari؛ hunt بدون فیلتر |
| B4 | داده‌ی بیرون‌رفته | ‏11 ایمیل forward شده (فاکتور، remittance، یک تأییدیه‌ی بانکی). به‌علاوه‌ی MailItemsAccessed : 38 قلم در 24 فوریه و قلم‌های بیشتر در session‌های بعدی | ‏message trace، UAL |
| B5 | ارسال از mailbox | نه. ‏UAL هیچ `Send` ای از IP مهاجم ندارد. ایمیل جعلی از دامنه‌ی lookalike آمد | ‏UAL |
| B6 | ‏persistence | ‏Authenticator روی «Pixel 7» در 07:03:52 (A02). ‏OAuth : هیچ | ‏directory audits، grant‌ها |
| B7 | پرداخت | ‏INV-2027-0318 متوقف. هیچ پرداختی به حساب جدید انجام نشد | ‏finance |

درباره‌ی B4 یک نکته‌ی مهم : MailItemsAccessed در Audit Standard ثبت می‌شود، ولی رکوردش aggregated است. یعنی «38 قلم در یک بازه» و نه لزوماً فهرست تک‌تک پیام‌ها در یک رکورد. برای فهرست کامل باید `InternetMessageId`‌های داخل `Folders` و `FolderItems` را باز کنی (رکورد U04 در فایل نمونه) :

```bash
jq -r 'select(.tag=="INC-2027-007" and .record.Operation=="MailItemsAccessed") | .record.Folders[] | .Path as $p | .FolderItems[] | [$p, .InternetMessageId, .SizeInBytes] | @tsv' /opt/l208/L2-08-sample-cloud-logs.jsonl
```

تأیید : هر خط یک پیام با پوشه و Message-ID است. این فهرست، همراه با message trace، ورودی گزارش حقوقی است. داده‌ی حساس.
جزئیات throttling این رخداد را در مستند Microsoft ببین : وقتی حجم خیلی زیاد باشد، ثبت برای مدتی متوقف و رکورد خلاصه نوشته می‌شود (بخش 10.4).

#### گام F : ‏recovery

| زمان | گام | توضیح |
|---|---|---|
| 10:20:05 | ‏F2 | ‏reset ‏password در AD (بعد از D5) |
| 13:10 | ‏F2 | ثبت دوباره‌ی Authenticator روی گوشی کاربر، با حضور IT در دفتر |
| 13:30 | ‏F3 | ‏`Enable-ADAccount` و sync |
| 13:34:50 | – | ‏S12، ورود کاربر از دفتر؛ alert ‏102826 به‌عنوان «انتظار می‌رفت» بسته شد، کاربر از list برداشته شد |
| 03-02 تا 03-04 | ‏F4 | اطلاع به Pars Logistics از شماره‌ی قرارداد، و به بانک. حقوقی درباره‌ی 11 ایمیل افشاشده اقدام کرد |
| 03-02 تا 03-16 | ‏F5 | پایش 14 روزه با rule‌های IOC و hosting |

### 4.4 تأیید

شش ادعای E، هر کدام با شاهد :

| # | ادعا | دستور | نتیجه‌ی مورد انتظار |
|---|---|---|---|
| E1 | حساب غیرفعال بود | ‏`Get-MgUser -UserId n.jafari@corp.example -Property accountEnabled,signInSessionsValidFromDateTime \| Format-List AccountEnabled,SignInSessionsValidFromDateTime` | ‏`AccountEnabled : False` |
| E2 | ‏session‌ها باطل شدند | همان دستور | ‏`SignInSessionsValidFromDateTime : 3/2/2027 10:11:20 AM` یا مشابه، بعد از زمان D2 |
| E3 | ‏rule و forwarding نمانده | ‏`Get-InboxRule -Mailbox n.jafari@corp.example -IncludeHidden`؛ ‏`Get-Mailbox n.jafari@corp.example \| Format-List ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward` | فقط «Archive from manager»؛ هر دو forwarding خالی |
| E4 | ‏SIEM تلاش‌ها را می‌بیند | ‏DQL : ‏`rule.id:102827 and data.l208.user:"n.jafari@corp.example"` | ‏S11 در 10:31:12 |
| E5 | هیچ ورود موفق مهاجم | ‏DQL : ‏`rule.id:102826` بعد از 10:22 | فقط S12 از 192.0.2.10 |
| E6 | ‏forward بیرونی تازه‌ای نرفت | همان `Get-MessageTraceV2` با `-StartDate '2027-03-02T10:13:00Z'` | خالی |

یک تأیید اضافه، بیرون از playbook : همان rule‌ها در mailbox‌های دیگر هم هست؟

```powershell
Get-Mailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox | ForEach-Object {
  Get-InboxRule -Mailbox $_.UserPrincipalName -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo -or $_.DeleteMessage -or $_.MoveToFolder -match 'RSS|Archive|Conversation History' } |
    Select-Object MailboxOwnerId, Name, ForwardTo, RedirectTo, MoveToFolder, DeleteMessage }
```

کجا : ‏Exchange Online PowerShell، با نقش View-Only Recipients.
تأیید : فقط rule‌های شناخته‌شده. در tenant بزرگ این حلقه کند است و به throttling می‌خورد. برای چند هزار mailbox، UAL را برای `New-InboxRule`، `Set-InboxRule` و `UpdateInboxRules` در 90 روز بگرد، نه حالت فعلی همه را.
داده‌ی حساس : خروجی شامل rule‌های شخصی همه‌ی کارکنان است.

### 4.5 ریشه، زنجیره‌ی ATT&CK و حفره‌های تشخیص

```mermaid
sequenceDiagram
  participant P as دامنه‌ی lookalike<br/>parslogistlcs.example
  participant U as n.jafari<br/>FIN-LT07
  participant X as AiTM proxy<br/>203.0.113.77
  participant E as Entra و Exchange Online
  participant A as مهاجم<br/>198.51.100.23
  P->>U: 02-24 06:41 ایمیل phishing
  U->>X: 06:51 لینک، password، تأیید push
  X->>E: 06:51:41 تا 06:52:03 relay ورود
  E-->>X: session cookie
  X-->>A: cookie
  A->>E: 06:58:40 replay، MFA با claim
  A->>E: 07:03 ثبت Authenticator خودش
  A->>E: 07:09 و 07:11 دو inbox rule
  E-->>A: 02-24 تا 03-01 یازده ایمیل forward
  P->>U: 03-01 08:15 ایمیل جعلی تغییر حساب
  Note over U,E: 03-02 09:05 تماس با طرف حساب، 09:38 حادثه
```

زنجیره (ATT&CK ‏Enterprise v20.1) :

| مرحله | تکنیک | شاهد |
|---|---|---|
| ‏Initial Access | ‏T1566.002 Spearphishing Link | ‏message trace، 06:41:12 |
| ‏Credential Access | ‏T1557 Adversary-in-the-Middle | ‏S02 : ‏password و push موفق از ASN ‏hosting، بدون device |
| ‏Credential Access | ‏T1539 Steal Web Session Cookie | ‏S03 با همان sessionId |
| ‏Stealth و Lateral Movement | ‏T1550.004 Use Alternate Authentication Material: Web Session Cookie | ‏S03 : ‏`MFA requirement satisfied by claim in the token` |
| ‏Initial Access و Persistence | ‏T1078.004 Valid Accounts: Cloud Accounts | ‏S03 تا S09 |
| ‏Persistence | ‏T1098.005 Account Manipulation: Device Registration | ‏A02 |
| ‏Collection | ‏T1114.003 Email Forwarding Rule | ‏U02 |
| ‏Stealth | ‏T1564.008 Email Hiding Rules | ‏U03 |
| ‏Collection | ‏T1114.002 Remote Email Collection | ‏U04 |
| ‏Defense Evasion قدیمی و Stealth در v20 | ‏T1656 Impersonation | ایمیل 03-01 از دامنه‌ی lookalike |
| ‏Impact | ‏T1657 Financial Theft (تلاش) | ‏INV-2027-0318، متوقف شد |

دو نکته‌ی نگاشت : T1098.005 در ATT&CK برای «ثبت device» است و ثبت روش MFA را هم در توضیحاتش آورده؛ این نگاشت رایج است ولی بعضی تیم‌ها T1556.006 ‏(Modify Authentication Process: Multi-Factor Authentication) را ترجیح می‌دهند. ‏tactic دقیق T1656 در v20.1 را جداگانه تأیید نکردم (بخش 10.4).

ریشه، به ترتیب اهمیت :
1. ‏MFA کاربر finance ‏push بود، با number matching. number matching جلوی MFA fatigue را می‌گیرد، نه AiTM : کاربر عدد را از صفحه‌ی جعلی می‌خواند و در گوشی وارد می‌کند، چون صفحه‌ی جعلی عدد واقعی را از Entra relay می‌کند.
2. هیچ policy ‏CA ای برای کاربران عادی device سازگار یا روش phishing-resistant نمی‌خواست (CA05 فقط برای admin‌ها).
3. ‏outbound policy ‏«Finance-External-Forward» که 2026-11 برای حسابدار بیرونی ساخته شد، `AutoForwardingMode On` را برای کل گروه Finance باز گذاشته بود. تنظیم پیش‌فرض Microsoft، forward خودکار به بیرون را block می‌کند. بدون این استثنا، rule ‏U02 ساخته می‌شد ولی ایمیل‌ها نمی‌رفتند و فرستنده NDR می‌گرفت.
4. شش روز dwell time.

حفره‌های تشخیص :

| حفره | اثر | اصلاح | مالک |
|---|---|---|---|
| ماژول office365 بدون subscription ‏`Audit.Exchange` | ‏rule‌های inbox هیچ‌وقت live اجرا نشدند. ‏U02 در 24 فوریه باید alert ‏12 می‌داد | ‏`Audit.Exchange` اضافه شد؛ logtest روی رکورد واقعی | ‏SOC |
| ‏sign-in‌ها از ms-graph جمع نمی‌شدند | ‏S02 و S03 دیده نشدند | ماژول ms-graph با `signIns` و rule‌های 1028xx | ‏SOC |
| ‏impossible travel و session multi-origin در SIEM نبود | ‏Wazuh فاصله حساب نمی‌کند | ‏`L2-08-cloud-hunt.py` روزانه روی export، تا راه‌حل بهتر | ‏SOC |
| ‏tenant ‏P1، risk ‏hidden | ‏Identity Protection عملاً کور | تصمیم مدیریتی؛ دست‌کم P2 برای finance و admin‌ها | ‏IT و مدیریت |
| ‏AutoForwardingMode On برای کل Finance | مسیر خروج داده | محدود به یک mailbox و یک دامنه با transport rule یا remote domain، و بازبینی سالانه | ‏IT |
| ‏MFA ‏push برای finance | ‏AiTM موفق | ‏FIDO2 یا Windows Hello for Business برای finance، CA با authentication strength | ‏IT |

### 4.6 درس‌های این سناریو

- کسی که حادثه را پیدا کرد SOC نبود. روال تماس تلفنی مالی بود. یک کنترل فرایندی ساده، جای کنترل‌های فنی غایب را گرفت.
- ‏SIEM با rule‌های درست ولی بدون داده، همان SIEM بدون rule است. اول بپرس «این log اصلاً می‌رسد؟».
- ‏evidence را قبل از حذف rule بگیر. ‏UAL تاریخچه را دارد، ولی حالت فعلی rule‌ها، permission‌ها و forwarding فقط در لحظه گرفته می‌شود.
- هر انحراف از playbook را با دلیل در ticket بنویس. این‌جا C قبل از B آمد و F2 جلوتر افتاد.

## 5. اشتباه‌های رایج و نکته‌های میدانی

| اشتباه | چرا اشتباه است | کار درست |
|---|---|---|
| فقط sign-in تعاملی را نگاه کردن | ‏replay توکن و بیشتر استفاده‌ی مهاجم بعد از ورود، غیرتعاملی است (S04 تا S09). پورتال به‌طور پیش‌فرض تب تعاملی را باز می‌کند | همیشه هر دو تب را ببین. در Graph، غیرتعاملی فقط در beta با `signInEventTypes` |
| ‏«MFA موفق بود، پس کاربر خودش بود» | ‏AiTM ‏MFA را کامل و موفق می‌گذراند. replay حتی گام MFA ندارد و claim آن را حمل می‌کند | ‏device، ASN، sessionId و claim را ببین |
| ‏«conditionalAccessStatus: success، پس امن بود» | ‏success یعنی شرط policy برآورده شد. اگر policy فقط MFA بخواهد، AiTM آن را برآورده می‌کند | ‏policy‌های اعمال‌شده را بخوان و ببین چه چیزی را **نخواسته‌اند** |
| ‏`riskLevel: hidden` را «بی‌خطر» خواندن | ‏hidden یعنی لایسنس P2 نیست | ‏risk را خودت با hunt بساز |
| فقط `New-InboxRule` و `Set-InboxRule` را پایش کردن | ‏rule ساخته‌شده در Outlook دسکتاپ `UpdateInboxRules` است | هر سه عملیات، به‌علاوه‌ی `Set-Mailbox` با پارامترهای forwarding و transport rule‌ها |
| حذف rule قبل از گرفتن evidence | حالت فعلی rule، permission و forwarding از دست می‌رود | ‏C1 قبل از D3، با زمان‌بندی 30 دقیقه |
| ‏reset ‏password به‌عنوان اولین و تنها اقدام | روش MFA مهاجم، refresh token‌ها، grant‌های OAuth و rule‌ها می‌مانند | ترتیب PB-03 : ‏D1 تا D6، بعد F2 |
| غیرفعال کردن حساب hybrid فقط در Entra | منبع حقیقت AD است و sync بعدی برش می‌گرداند یا تغییر قبول نمی‌شود | ‏`Disable-ADAccount` و sync ‏delta |
| ‏«revoke زدم، مهاجم بیرون است» | ‏access token‌های صادرشده تا انقضا معتبرند (حدود 1 ساعت بدون CAE) | ‏D1 قبل از D2، و تأیید با ورودهای 50057 |
| ‏impossible travel را verdict دانستن | ‏VPN، SSE، geolocation موبایل و IPv6 دائم FP می‌سازند | ‏trigger است؛ device، session و رفتار بعدی تصمیم می‌گیرند |
| ‏retention را فرض گرفتن | ‏sign-in ‏7 روز در Free و 30 روز در P1/P2؛ ارتقا داده‌ی قدیم را برنمی‌گرداند | روز اول جمع کن؛ برای پایش، به SIEM ‏stream کن |
| ‏UAL را real-time فرض کردن | ‏UAL دیر می‌رسد. Microsoft زمان قطعی نمی‌دهد؛ معمولاً دقیقه‌ها تا چند ساعت | ‏alert ‏UAL را با زمان رخداد بخوان، نه زمان ingest. جست‌وجو را چند ساعت بعد تکرار کن |
| ‏`ClientIP` ‏UAL را مستقیم با sign-in ‏join کردن | ‏UAL پورت را هم دارد (`198.51.100.23:50412`) و گاهی IPv6 داخل براکت | پورت را جدا کن، مثل اسکریپت replay |
| فیلتر کلمه‌ای روی نام rule | نام‌های BEC عمداً بی‌معنی‌اند (`.`، `..`، `,,,`) یا شبیه rule‌های واقعی | روی **اثر** rule فیلتر کن : forward بیرونی، delete، move به پوشه‌ی کم‌استفاده |
| فراموش کردن app‌های OAuth | ‏consent، بعد از reset ‏password و حتی بعد از revoke ‏session کاربر، با refresh token خود app زنده می‌ماند | ‏grant‌ها را در هر BEC بررسی کن |
| ‏StopLogging یا حذف diagnostic setting را «تغییر عادی ادمین» دانستن | تضعیف دفاع معمولاً قبل از کار اصلی مهاجم می‌آید | همیشه alert بالا. تأیید با change ticket |

نکته‌های میدانی :
- در تحقیق BEC، اولین سؤال از مشتری : «لایسنس Entra شما چیست و audit ‏Exchange در SIEM هست؟». جواب این دو سؤال تعیین می‌کند چه چیزی را اصلاً می‌توانی ببینی.
- ‏sessionId را به‌عنوان کلید اصلی گره زدن sign-in، audit و UAL یاد بگیر. در UAL زیر `AppAccessContext.AADSessionId` است و در sign-in ‏`sessionId`. این ارتباط را از نمونه‌های DFIR می‌دانم و همیشه پر نیست.
- زمان‌ها : ‏sign-in و audit با `Z` هستند. ‏`CreationTime` در UAL معمولاً بدون `Z` است ولی UTC است. پورتال Purview زمان را به وقت محلی مرورگر نشان می‌دهد. همیشه بنویس از کدام منبع خواندی.
- مشتری بدون P1 : ‏sign-in از Graph نمی‌آید. پورتال را export کن (CSV یا JSON) و به اسکریپت hunt بده؛ اسکریپت هر دو را می‌خواند، ولی نام ستون‌های CSV پورتال را با اسکریپت تطبیق بده.
- ‏Microsoft Extractor Suite را روی ایستگاه تحلیل‌گر نصب کن، نه روی سرور مشتری. خروجی را مستقیم در پوشه‌ی case بریز.
- طرف حساب را از شماره‌ی داخل ایمیل خبر نکن. این را به finance هم یاد بده.
- اگر rule مهاجم را دیدی، قبل از حذف در ticket بنویس دقیقاً چه چیزی را forward کرد. حقوقی همین را می‌پرسد.

## 6. بینش‌های senior در برابر junior

### 6.1 تب غیرتعاملی

‏**وضعیت :** ‏alert ‏inbox rule مشکوک. تحلیل‌گر sign-in‌های کاربر را در پورتال باز می‌کند و فقط یک ورود از IP عجیب، شش روز قبل، می‌بیند.
‏**junior :** نتیجه می‌گیرد مهاجم یک بار وارد شده و rule را ساخته. بازه‌ی حادثه را همان یک روز می‌گذارد.
‏**senior :** تب «non-interactive» را هم باز می‌کند. ده‌ها ورود غیرتعاملی با همان sessionId و همان IP در شش روز پیدا می‌کند. بازه‌ی حادثه را تا آخرین استفاده‌ی توکن می‌کشد و scope ‏MailItemsAccessed را بر همین اساس می‌گیرد.
‏**درس :** مهاجمی که توکن دارد بیشتر در log‌های غیرتعاملی زندگی می‌کند.

### 6.2 ‏number matching و AiTM

‏**وضعیت :** مدیر IT می‌گوید «ما number matching داریم، phishing ‏MFA برای ما مسئله نیست».
‏**junior :** قبول می‌کند و MFA را از فهرست ریسک حذف می‌کند.
‏**senior :** توضیح می‌دهد number matching برای MFA fatigue طراحی شده، نه برای AiTM. صفحه‌ی proxy عدد واقعی را نشان می‌دهد و کاربر آن را درست وارد می‌کند. پیشنهادش روش phishing-resistant ‏(FIDO2، Windows Hello for Business) و CA با device سازگار برای نقش‌های حساس است.
‏**درس :** هر کنترل را با حمله‌ای که برایش طراحی شده بسنج، نه با اسمش.

### 6.3 ‏hybrid و accountEnabled

‏**وضعیت :** ‏P1، حساب synced از AD. دستور containment ‏`Update-MgUser -AccountEnabled:$false` است.
‏**junior :** دستور را می‌زند و ticket را «حساب غیرفعال شد» می‌نویسد.
‏**senior :** اول می‌پرسد حساب synced است یا cloud-only (`onPremisesSyncEnabled`). برای synced، از AD غیرفعال می‌کند و sync ‏delta می‌زند. بعد در Graph تأیید می‌کند `accountEnabled=false` است و با ورود 50057 مهاجم دوباره تأیید می‌کند.
‏**درس :** تغییر را در منبع حقیقت بده و نتیجه را در مقصد ببین.

### 6.4 ‏revoke و عمر access token

‏**وضعیت :** ‏`Revoke-MgUserSignInSession` اجرا شد. ده دقیقه بعد، UAL یک MailItemsAccessed دیگر از IP مهاجم نشان می‌دهد.
‏**junior :** نتیجه می‌گیرد revoke کار نکرده یا مهاجم راه دیگری دارد، و وحشت‌زده دنبال backdoor می‌گردد.
‏**senior :** زمان رخداد را با زمان revoke و عمر access token مقایسه می‌کند. اگر رخداد در پنجره‌ی access token قبلی است و ورود موفق تازه‌ای نیست، علت را access token باقی‌مانده می‌داند. اگر بعد از پنجره است، دنبال grant ‏OAuth، روش MFA یا password تازه می‌گردد. و برای دفعه‌ی بعد D1 را قبل از D2 می‌گذارد.
‏**درس :** ‏revoke آینده را می‌بندد، نه توکنی که همین الان در دست مهاجم است.

### 6.5 ریشه‌ی سازمانی، نه rule

‏**وضعیت :** ‏rule ‏forward بیرونی پیدا و حذف شد.
‏**junior :** حادثه را می‌بندد.
‏**senior :** می‌پرسد چرا forward بیرونی اصلاً تحویل شد، وقتی policy پیش‌فرض Microsoft آن را block می‌کند. استثنای `AutoForwardingMode On` برای کل Finance را پیدا می‌کند و اصلاح آن را در lessons learned با مالک و تاریخ می‌گذارد.
‏**درس :** ‏rule مهاجم علامت است؛ تنظیمی که اجازه داد کار کند، ریشه است.

### 6.6 ‏consent بعد از reset

‏**وضعیت :** کاربری روی یک app ‏«PDF» ‏consent داده. تیم password را reset و session‌ها را revoke کرده.
‏**junior :** حادثه را بسته می‌داند.
‏**senior :** می‌داند app با grant و refresh token خودش کار می‌کند. `oauth2PermissionGrants` کاربر را می‌خواند، grant را حذف می‌کند، service principal را غیرفعال می‌کند و MailItemsAccessed با `AppId` همان app را برای scope می‌گیرد.
‏**درس :** هویتی که consent گرفته، کاربر نیست؛ app است. آن را جدا مهار کن.

### 6.7 ‏retention روز اول

‏**وضعیت :** مشتری Entra Free دارد. حادثه دوشنبه گزارش شده و ورود اول احتمالاً 9 روز قبل بوده.
‏**junior :** تحلیل را با UAL شروع می‌کند و sign-in‌ها را برای بعد می‌گذارد.
‏**senior :** می‌داند sign-in در Free فقط 7 روز است و ورود اول احتمالاً همین الان از دست رفته. همان ساعت اول هر چه مانده را export می‌کند، به مشتری می‌گوید ارتقا داده‌ی قدیم را برنمی‌گرداند، و برای ورود اول به UAL ‏(`UserLoggedIn`، 180 روز) و message trace تکیه می‌کند.
‏**درس :** کوتاه‌عمرترین داده را اول جمع کن.

## 7. جدول خلاصه‌ی دستورها و query‌ها

| دستور یا query | کجا | کار | تأیید |
|---|---|---|---|
| ‏`qm snapshot 150 pre_L208_20270301` | ‏host ‏Proxmox | ‏snapshot ‏wazuh قبل از تغییر | ‏`qm listsnapshot 150` |
| ‏`/var/ossec/bin/wazuh-analysisd -t` | ‏wazuh | تست پیکربندی rule و list | بدون خطا |
| ‏`python3 -I L2-08-replay-to-wazuh.py --in <jsonl> --logtest <api>` | ‏SRV-LNX01 | ‏rule برنده برای هر رکورد | جدول بخش 3.3 |
| ‏`python3 -I L2-08-replay-to-wazuh.py --in <jsonl> --out /var/log/l208/cloud-replay.json` | ‏SRV-LNX01، sudo | ‏ingest به Wazuh | ‏`rule.groups:l208` |
| ‏`python3 -I L2-08-cloud-hunt.py --bundle <jsonl> --config <json>` | ‏SRV-LNX01 | ‏hunt ‏offline، 17 یافته | جدول بخش‌های 3.5 تا 3.9 |
| ‏`... --tag INC-2027-007 --timeline <upn>` | ‏SRV-LNX01 | ‏timeline یک کاربر | بخش 4.3 |
| ‏`... --signins <f> --audits <f> --ual <f> --json <out>` | ایستگاه تحلیل یا SRV-LNX01 | ‏hunt روی export واقعی | فایل یافته‌ها |
| ‏`jq -c 'select(.Operation=="New-InboxRule") ...'` | ‏SRV-LNX01 | خواندن rule‌ها در attack_data | خط با ForwardTo |
| ‏`zcat *.json.gz \| jq -c '.Records[]'` | ‏SRV-LNX01 | باز کردن CloudTrail ‏flaws | ‏`wc -l` |
| ‏`Get-InboxRule -Mailbox <upn> -IncludeHidden` | ‏Exchange Online PowerShell | ‏rule‌های فعلی، با مخفی‌ها | فهرست rule |
| ‏`Get-Mailbox <upn> \| fl Forwarding*,DeliverToMailboxAndForward` | ‏Exchange Online PowerShell | ‏forwarding سطح mailbox | مقدار خالی یا آدرس |
| ‏`Get-MessageTraceV2 -SenderAddress <upn> -StartDate .. -EndDate ..` | ‏Exchange Online PowerShell | ایمیل‌های خروجی | ‏CSV |
| ‏`Search-UnifiedAuditLog -StartDate .. -EndDate .. -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules` | ‏Exchange Online PowerShell | ‏UAL ‏(retiring) | رکوردها با AuditData |
| ‏`POST /security/auditLog/queries` | ‏Graph | ‏UAL ‏(جایگزین) | ‏status ‏succeeded، بعد `/records` |
| ‏`.\L2-08-Get-BECTriage.ps1 -UserPrincipalName .. -CaseId .. -CaseRoot ..` | ایستگاه تحلیل، PowerShell 7 | ‏evidence ‏BEC، فقط خواندن | ‏manifest و exit 0 |
| ‏`Disable-ADAccount` و `Start-ADSyncSyncCycle -PolicyType Delta` | ‏DC01، سرور Entra Connect | ‏D1 در hybrid | ‏`accountEnabled=false` |
| ‏`Revoke-MgUserSignInSession -UserId <upn>` | ‏Graph PowerShell | ‏D2 | ‏`signInSessionsValidFromDateTime` |
| ‏`Remove-InboxRule -Mailbox <upn> -Identity <name>` | ‏Exchange Online PowerShell | ‏D3 | ‏E3 |
| ‏`Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod` | ‏Graph PowerShell | ‏D5 | فهرست روش‌ها |
| ‏`Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <id>` | ‏Graph PowerShell | ‏D6 | ‏`Get-MgUserOauth2PermissionGrant` |
| ‏`Set-HostedOutboundSpamFilterPolicy -Identity <p> -AutoForwardingMode Off` | ‏Exchange Online PowerShell | ‏D7 | ‏`Get-HostedOutboundSpamFilterPolicy` |
| ‏DQL ‏`data.signin.sessionId:"<id>"` | ‏Wazuh dashboard | همه‌ی ورودهای یک session | تعداد origin |
| ‏DQL ‏`rule.groups:containment_check` | ‏Wazuh dashboard | نقض containment | خالی یا 102827 |
| ‏KQL ‏Q1 تا Q8 در `L2-08-kql-queries.kql` | ‏Sentinel یا Defender XDR ‏(پولی) | همان تشخیص‌ها در محیط Microsoft | اجرا نشده |
| ‏Sigma در `L2-08-sigma-rules.yml` | ‏pySigma یا هر backend | تبدیل به SIEM مشتری | اجرا نشده |

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» بعد از بخش 10 آمده‌اند. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای، آسان)** : در یک sign-in ناموفق، `errorCode` برابر 500121 است و گام اول `Correct password` دارد. بهترین برداشت کدام است؟
الف) ‏password اشتباه وارد شده.
ب) ‏password درست بود و MFA کامل نشد؛ کسی password را دارد یا کاربر MFA را رد کرده.
ج) حساب غیرفعال است.
د) ‏Conditional Access ورود را block کرده.

**سؤال 2 (چندگزینه‌ای، متوسط)** : دو ورود موفق با یک `sessionId`، اولی از ASN ‏A با گام password و push، دومی هفت دقیقه بعد از ASN ‏B با `MFA requirement satisfied by claim in the token` و `deviceId` خالی. محتمل‌ترین توضیح؟
الف) کاربر از Wi-Fi به 4G رفت.
ب) ‏refresh token عادی کاربر.
ج) ‏replay یک session cookie دزدیده‌شده بعد از AiTM.
د) خطای ثبت log در Entra.

**سؤال 3 (پاسخ کوتاه)** : چرا number matching جلوی AiTM را نمی‌گیرد؟ دو جمله.

**سؤال 4 (چندگزینه‌ای، آسان)** : کاربری در Outlook دسکتاپ یک rule ساخته. در UAL دنبال کدام عملیات می‌گردی؟
الف) ‏`New-InboxRule`
ب) ‏`UpdateInboxRules`
ج) ‏`Set-Mailbox`
د) ‏`New-TransportRule`

**سؤال 5 (خواندن log)** : این بخش از یک رکورد UAL است :

```json
{ "Operation": "New-InboxRule", "UserId": "k.nouri2@corp.example", "ClientIP": "203.0.113.90:61022",
  "Parameters": [ { "Name": "Name", "Value": "." }, { "Name": "From", "Value": "it-helpdesk@corp.example" },
                  { "Name": "DeleteMessage", "Value": "True" }, { "Name": "StopProcessingRules", "Value": "True" } ] }
```

این rule چه می‌کند، چرا مهاجم آن را می‌سازد، و کدام تکنیک ATT&CK است؟

**سؤال 6 (پاسخ کوتاه)** : ‏retention ‏sign-in log در Entra Free و P1/P2 چقدر است، و اگر مشتری امروز به P2 ارتقا دهد، ورودهای 20 روز پیش را می‌بیند؟

**سؤال 7 (چندگزینه‌ای، آسان)** : ‏`riskLevelDuringSignIn` برابر `hidden` است. یعنی :
الف) ‏risk صفر است.
ب) ‏Identity Protection ورود را مخفی کرده چون خطرناک بود.
ج) ‏tenant لایسنس P2 ندارد و جزئیات risk نشان داده نمی‌شود.
د) کاربر حریم خصوصی را فعال کرده.

**سؤال 8 (خواندن log)** : اسکریپت hunt این خط را داد :

```text
2027-02-25T06:24:48Z  info  IMPOSSIBLE_TRAVEL  s.rahimi@corp.example  Dubai,AE 192.0.2.10 ... -> Frankfurt am Main,DE 192.0.2.200 ... : 4834 km in 25 min = 11790 km/h. likely FP: ...known egress (company SSE/VPN egress, Frankfurt PoP); same compliant device 4d5e6f70
```

‏verdict چیست و چه چیزی را در ticket به‌عنوان شاهد می‌نویسی؟ چه چیزی نظرت را عوض می‌کند؟

**سؤال 9 (نوشتن rule)** : یک rule ‏Wazuh بنویس، فرزند 102801، که برای `Set-InboxRule` با پارامتر `DeleteMessage` برابر `True` سطح 10 بدهد. نام فیلدها را مثل اسکریپت replay این فصل فرض کن (`ual.Operation`، `ual.params.DeleteMessage`). شناسه را از بازه‌ی فصل بردار.

**سؤال 10 (نوشتن query)** : یک دستور `jq` بنویس که از `all.jsonl` (رکوردهای CloudTrail، یکی در هر خط) همه‌ی `ConsoleLogin`‌های موفق بدون MFA را با زمان، IP و ARN چاپ کند.

**سؤال 11 (چندگزینه‌ای، متوسط)** : حساب synced با forward فعال. ترتیب درست containment طبق PB-03؟
الف) ‏reset ‏password، حذف rule، revoke.
ب) ‏evidence، غیرفعال کردن در AD و sync، revoke، حذف rule و forwarding، حذف روش MFA مهاجم، بعد reset ‏password.
ج) حذف rule، غیرفعال کردن در Entra، reset.
د) ‏revoke، reset، evidence.

**سؤال 12 (پاسخ کوتاه)** : بعد از `Revoke-MgUserSignInSession`، چرا مهاجم ممکن است تا مدتی هنوز ایمیل بخواند؟ چه کاری این پنجره را کوتاه می‌کند؟

**سؤال 13 (چندگزینه‌ای، متوسط)** : کدام ترکیب امضای device code phishing در sign-in log است؟
الف) ‏`authenticationProtocol: deviceCode` از IP کاربر، و چند دقیقه بعد ورود غیرتعاملی با همان session از IP دیگر با user agent یک ابزار اسکریپتی.
ب) شش خطای 500121 در 10 دقیقه.
ج) ‏`Consent to application` با `Mail.Read`.
د) ‏errorCode ‏50057.

**سؤال 14 (پاسخ کوتاه)** : کاربر روی یک app با scope ‏`Mail.Read offline_access` ‏consent داده. تیم password را reset کرده. چرا کافی نیست و دقیقاً چه چیزی را حذف می‌کنی؟

**سؤال 15 (مصاحبه‌ای، از بینش 6.1)** : همکارت در تحقیق BEC می‌گوید «مهاجم فقط یک بار، شش روز پیش، وارد شده؛ sign-in log را دیدم». چه سؤالی می‌پرسی و چه چیزی را خودت چک می‌کنی؟

**سؤال 16 (مصاحبه‌ای، از بینش 6.3)** : در یک tenant ‏hybrid، ‏ticket containment می‌گوید «`Update-MgUser -AccountEnabled:$false` اجرا شد». چه چیزی را قبل از بستن این گام چک می‌کنی و چرا؟

**سؤال 17 (مصاحبه‌ای، از بینش 6.5)** : ‏rule ‏forward بیرونی حذف شد و مدیر می‌خواهد حادثه بسته شود. چه سؤالی درباره‌ی تحویل شدن آن ایمیل‌ها می‌پرسی و پاسخش کجاست؟

**سؤال 18 (پاسخ کوتاه)** : ‏`StopLogging` در CloudTrail و `diagnosticSettings/delete` در Azure، هر دو را به کدام تکنیک ATT&CK ‏v20.1 نگاشت دادیم و چرا هر دو alert بالا می‌گیرند؟

**سؤال 19 (سناریو)** : ساعت 23:20 به وقت محلی، کاربری زنگ می‌زند : «شش بار پشت هم notification ‏Authenticator آمد، همه را رد کردم، آخری را report کردم.» از دریافت تماس تا verdict و اقدام، چه می‌کنی؟ به log‌هایی که می‌خوانی و داده‌ی حساس اشاره کن.

**سؤال 20 (سناریو)** : یک طرف حساب می‌گوید از آدرس **واقعی** ‏`ap.clerk@corp.example` ایمیلی گرفته که شماره حساب جدید داده. message trace تأیید می‌کند ایمیل از همان mailbox رفته. با INC-2027-007 چه فرقی دارد، دنبال کدام رکوردها می‌گردی، و scope چطور بزرگ‌تر می‌شود؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل. جدا از سؤال‌های آزمون.

1. ‏[L1] یک sign-in log ‏Entra جلویت است. اول کدام فیلدها را نگاه می‌کنی؟
2. ‏[L1] ‏impossible travel چیست و چرا این‌قدر false positive دارد؟
3. ‏[L1] تفاوت MFA fatigue و AiTM را توضیح بده. در log هر کدام چه شکلی است؟
4. ‏[L2] کاربری می‌گوید «من این inbox rule را نساخته‌ام». از اینجا تا verdict قدم به قدم.
5. ‏[L2] مشتری می‌گوید «همه‌ی حساب‌ها MFA دارند، پس سرقت توکن ریسک ما نیست». موافقی؟ (اینجا جواب «بله» غلط است.)
6. ‏[L2] در یک BEC، ‏reset ‏password حادثه را تمام می‌کند؟ (اینجا جواب «بله» غلط است.)
7. ‏[L2] یک session را چطور بین sign-in log، directory audit و UAL دنبال می‌کنی؟
8. ‏[L2] تفاوت sign-in تعاملی و غیرتعاملی چیست و چرا برای تحقیق مهم است؟
9. ‏[L2] ‏OAuth consent phishing را چطور تشخیص می‌دهی و پاسخ می‌دهی؟
10. ‏[L2] مشتری فقط Entra Free دارد و SIEM ندارد. حادثه‌ی BEC امروز گزارش شده. ساعت اول چه جمع می‌کنی؟
11. ‏[L3] برای یک SOC کوچک روی Wazuh، بدون Sentinel، پوشش تشخیص BEC در M365 را طراحی کن.
12. ‏[L3] ‏Microsoft اعلام کرده `Search-UnifiedAuditLog` بازنشسته می‌شود. برای ابزارها و playbook‌هایت چه معنایی دارد؟
13. ‏[L3] ‏alert ‏`StopLogging` روی trail اصلی AWS آمده. حالا که logging خاموش است، دیگر نمی‌توانی ببینی مهاجم بعدش چه کرد؟ (اینجا جواب «بله، کور شده‌ایم» غلط است.)
14. ‏[L2] از lab خودت : ‏INC-2027-007 را در سه دقیقه، با شاهدها، تعریف کن.

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با وضعیت رسمی فعلی

تاریخ بررسی : 13 دسامبر 2026. ‏baseline ‏lab همان می‌ماند؛ فقط اثر تفاوت‌ها گفته شده.

| مورد | ‏baseline پروژه | وضعیت رسمی فعلی | اثر روی این فصل |
|---|---|---|---|
| ‏MITRE ATT&CK | ‏v20.1 | ‏v20 جاری، با تقسیم Defense Evasion به Stealth ‏(TA0005) و Defense Impairment ‏(TA0112) از v19؛ T1685 جای T1562.001 | شناسه‌ها با v20.1. زیرتکنیک cloud logs زیر T1685 را تأیید نکردم؛ T1685 بدون زیرتکنیک آمده |
| ‏Wazuh | ‏4.14.11 | ماژول‌های office365 و ms-graph در مستند 4.14 همان ساختار قبلی را دارند. دو issue باز در 4.14.x برای ms-graph ‏(only_future_events روی tenant اول، و تکرار بازه)، با اصلاح اعلام‌شده برای 4.14.12 | ‏lab روی 4.14.11. ‏dedupe روی `id` در کار واقعی |
| ‏Entra sign-in و audit | – | ‏retention ‏7 روز Free و 30 روز P1/P2؛ Graph ‏signIns نیاز به P1/P2 | فصل P1 فرض کرد |
| ‏Purview Audit | – | ‏Standard ‏180 روز برای log‌های بعد از 2023-10-17؛ MailItemsAccessed، Send و SearchQueryInitiatedExchange در Standard؛ Premium یک سال | ‏MailItemsAccessed در سناریو در دسترس است |
| ‏Search-UnifiedAuditLog | – | ‏MC1505599 (اکتبر 2026) : ‏AuditLogQuery در Graph ‏GA، مهاجرت تا 15 اکتبر 2027 | اسکریپت triage هر دو مسیر را دارد |
| ‏user consent | – | ‏policy ‏Microsoft-managed از اواسط 2025 consent کاربر به Files.Read.All، Files.ReadWrite.All، Sites.Read.All و Sites.ReadWrite.All را می‌بندد؛ اواخر 2025 به permission‌های بیشتر گسترش یافت (طبق منبع ثانویه) | ‏tenant ساختگی تنظیم قدیمی دارد؛ در 2.8 و 3.8 گفته شد |
| ‏Token Protection | – | روی Windows ‏GA؛ مرورگر را پوشش نمی‌دهد. وضعیت macOS و iOS در منابع ناهم‌خوان | فقط در hardening پیشنهاد شد |
| ‏Microsoft Extractor Suite | – | ‏4.1.0 در PowerShell Gallery | ‏cmdlet‌ها با همین نسخه نام برده شدند |
| ‏Microsoft Online Services در ایران | – | در دسترس نیست (صفحه‌ی international availability) | دلیل نبود tenant در lab |

### 10.2 افزوده‌های این فصل

- **افزوده** : فرمت replay ‏`l208` و `L2-08-replay-to-wazuh.py`. دلیل : lab ‏tenant ندارد؛ بدون این، rule‌های cloud را نمی‌شد با logtest تست کرد. در کار واقعی rule‌ها را به فیلدهای ماژول office365 و ms-graph ‏re-point کن.
- **افزوده** : ‏rule‌های 102800 تا 102867 با list ‏`l208-contained-users` و گروه `containment_check`، هم‌شکل L2-01. دلیل : اثبات containment باید از SIEM بیاید، نه از «یادم هست».
- **افزوده** : ‏`L2-08-cloud-hunt.py` با impossible travel، session multi-origin و امتیازدهی inbox rule، همه با کتابخانه‌ی استاندارد Python. دلیل : Wazuh فاصله‌ی جغرافیایی و همبستگی session را حساب نمی‌کند و Identity Protection بدون P2 کور است.
- **افزوده** : فهرست egress ‏(`known_egress`) و ASN موبایل در `L2-08-hunt-config.json`. دلیل : بیشتر FP‌های impossible travel از VPN، SSE و اپراتور موبایل می‌آیند. این فهرست را مالک دارد و هر بار تغییر شبکه به‌روز می‌شود.
- **افزوده** : ‏playbook ‏PB-03 ‏(`L2-08-playbook-bec.md`) با ترتیب D1 تا D9 و قاعده‌ی «reset بعد از حذف روش MFA مهاجم». پیشنهاد : در فهرست playbook‌های L2-01 ثبت شود.
- **افزوده** : ‏`L2-08-Get-BECTriage.ps1`، جمع‌آوری فقط‌خواندنی با manifest و اتصال به evidence log ‏L2-01. دلیل : ‏C1 باید قبل از D3 و در دقیقه‌ها تمام شود.
- **افزوده** : یک خط به چک‌لیست onboarding مشتری : «subscription ‏`Audit.Exchange` در ماژول office365 فعال است و یک rule ‏inbox با logtest روی رکورد واقعی تست شده». دلیل : حفره‌ی اصلی INC-2027-007.
- **افزوده** : یک خط به چک‌لیست هفتگی : فهرست outbound spam policy‌هایی که `AutoForwardingMode` آن‌ها `On` است، با مالک و تاریخ انقضا. دلیل : ریشه‌ی 3 در بخش 4.5.
- **افزوده** : یک job روزانه روی SRV-LNX01 که export ‏sign-in و UAL را با `L2-08-cloud-hunt.py --json` می‌خواند و یافته‌های high را به همان فایل replay می‌فرستد. در این فصل پیاده نشد؛ طراحی‌اش در L3-03 جا دارد.
- **افزوده** : ‏Sigma و KQL برای مشتری‌هایی که SIEM دیگر یا Sentinel دارند. دلیل : همان منطق، قابل حمل. هیچ‌کدام در این فصل اجرا نشد.
- **افزوده** : روال «تماس تلفنی با شماره‌ی قرارداد برای هر تغییر حساب بانکی» به‌عنوان کنترل تشخیصی، نه فقط مالی. دلیل : در INC-2027-007 همین کنترل حادثه را پیدا کرد.
- **افزوده** : توصیه‌ی روش MFA مقاوم در برابر phishing و CA با authentication strength برای finance و admin‌ها. این تصمیم مدیریتی و هزینه‌دار است؛ فصل فقط پیشنهاد می‌کند.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention | ‏retention ‏sign-in و audit : ‏7 روز Free، 30 روز P1/P2؛ ارتقا داده‌ی قدیمی را برنمی‌گرداند |
| ‏learn.microsoft.com/en-us/graph/api/signin-list و graph/api/resources/signin (v1.0 و beta) | ‏schema ‏signIn، فیلدهای sessionId، authenticationDetails، appliedConditionalAccessPolicies؛ مجوز AuditLog.Read.All؛ نیاز به P1/P2 |
| ‏learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs و AADNonInteractiveUserSignInLogs | جدا بودن جدول غیرتعاملی، نام ستون‌ها برای KQL |
| ‏learn.microsoft.com/entra/identity/monitoring-health/howto-troubleshoot-sign-in-errors و entra/identity-platform/reference-error-codes | ‏500121، 50057، 50126، 50140 |
| ‏learn.microsoft.com/en-us/entra/id-protection/concept-risk-detection-types و graph/api/resources/riskdetection | ‏riskEventType‌ها : unlikelyTravel، impossibleTravel (از Defender for Cloud Apps)، anomalousToken، attackerinTheMiddle، suspiciousInboxForwarding و بقیه؛ «Additional risk detected» برای غیر P2 |
| ‏learn.microsoft.com/entra/identity-platform/refresh-tokens و configurable-token-lifetimes | ‏refresh token ‏90 روز (24 ساعت برای SPA)، چرخشی، غیرقابل تنظیم |
| ‏learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation و defender-office-365/zero-trust-continuous-access-evaluation-microsoft-365 | ‏CAE، عمر بلندتر access token برای کلاینت CAE-capable، اعمال سریع‌تر غیرفعال شدن حساب |
| ‏learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection | ‏Token Protection، نیاز به لایسنس، پوشش ندادن مرورگر |
| ‏learn.microsoft.com/en-us/purview/audit-premium و purview/audit-solutions-overview | ‏retention ‏Standard و Premium، رخدادهای اضافه‌شده به Standard |
| ‏techcommunity.microsoft.com، Introducing the Microsoft Purview Audit Search Graph API | ‏AuditLogQuery، غیرهمزمان |
| ‏mc.merill.net/message/MC1505599 و office365itpros.com (2026-10-19) | بازنشستگی Search-UnifiedAuditLog و مهلت 15 اکتبر 2027 (پیام مرکز پیام، از طریق آینه‌ی عمومی) |
| ‏office365itpros.com (2025-06-19) و blog-en.topedia.com (2025-11) | ‏policy ‏Microsoft-managed برای user consent و گسترش آن. منبع ثانویه |
| ‏learn.microsoft.com/en-us/answers/questions/1291227 | ‏UpdateInboxRules برای rule‌های Outlook دسکتاپ و کامل نبودن جست‌وجوی پیش‌فرض |
| ‏attack.mitre.org/techniques/T1114/003 و T1564/008؛ medium.com/mitre-attack/attack-v19 | ‏Email Forwarding Rule، Email Hiding Rules؛ تقسیم v19 |
| ‏documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/ms-graph-module.html و current/.../office365-module.html | پیکربندی ماژول‌ها، subscription‌ها، resource‌های Graph |
| ‏github.com/wazuh/wazuh issue‌های 41379 و 41421 و groups.google.com/g/wazuh | مشکل‌های 4.14.x ماژول ms-graph؛ parent ‏91531 برای office365 (گزارش انجمنی) |
| ‏research.splunk.com/attack_data و github.com/splunk/security_content (o365_new_email_forwarding_rule_created.yml) | دیتاست O365 Email Forwarding Rule Created، sourcetype ‏o365:management:activity، تولید با msInvader |
| ‏elastic.co، prebuilt rules ‏«M365 Exchange Inbox Forwarding Rule Created» و «Entra ID User Reported Suspicious Activity» | نام activity ‏`Suspicious activity reported` و پارامترهای forwarding |
| ‏docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html و cloudtrail-event-reference-record-contents.html | ‏ConsoleLogin، `additionalEventData.MFAUsed`، ثبت ورود root در us-east-1، فیلدهای رکورد |
| ‏learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity | دسته‌های Activity log، ثبت شروع و نتیجه‌ی عملیات write |
| ‏github.com/invictus-ir/Microsoft-Extractor-Suite و powershellgallery.com/packages/Microsoft-Extractor-Suite | نسخه‌ی 4.1.0، Get-UAL، Get-GraphEntraSignInLogs، Get-MessageTraceLog |
| ‏microsoft.com/microsoft-365/business/international-availability | در دسترس نبودن Microsoft Online Services در ایران |
| ‏huggingface.co (یک دیتاست مشتق از flaws.cloud) و گزارش‌های ثانویه | وجود دیتاست CloudTrail ‏flaws.cloud و اندازه‌ی تقریبی. منبع اصلی Summit Route را مستقیم باز نکردم |
| فایل‌های همین کتاب (L1-03، L1-04، L2-01، L2-06، L2-07) | ‏IP‌ها، EX01، کاربر analyst روی SRV-LNX01، قالب PB، قرارداد rule ‏ID، logtest با API |

### 10.4 موارد نامطمئن برای تأیید در lab یا tenant

1. معنی دقیق کدهای 50074، 50076، 50053، 53003 و 50173. با ابزار lookup رسمی خطا چک کن.
2. متن دقیق `authenticationStepResultDetail` برای رد کردن و جواب ندادن به push ‏(«MFA denied; user declined the authentication» و «user did not respond to mobile app notification»).
3. رشته‌های `Previously satisfied` و `MFA requirement satisfied by claim in the token` در ورود replay بعد از AiTM؛ و این‌که `deviceDetail` در replay همیشه خالی است (اگر مهاجم ‏PRT نداشته باشد).
4. این‌که `ipAddress` در audit ‏«Suspicious activity reported» ‏IP جریان ورود مهاجم است؛ و `loggedByService` و `category` دقیق آن رکورد.
5. این‌که در ورود تعاملی device code، ‏`ipAddress` ‏IP کاربرِ واردکننده‌ی کد است.
6. قالب دقیق رشته‌ی `ConsentAction.Permissions` در `modifiedProperties`.
7. قالب `OperationProperties` در `UpdateInboxRules` (کلیدهای RuleName، RuleCondition، RuleActions).
8. ‏appId ‏Exchange REST PowerShell ‏(`fb78d390-0c51-40cd-8e17-fdbfab77341b`) و RoleDefinitionId نقش Owner ‏(`8e3af657-a8ff-443c-a75c-2fe8c4bcb635`)، هر دو از حافظه.
9. ‏`Get-MessageTraceV2` : سقف 10 روز در هر query، 90 روز تاریخچه، سقف `-ResultSize`، و نام ستون‌ها.
10. ‏throttling ‏MailItemsAccessed و شکل رکورد خلاصه در آن حالت.
11. زمان آماده شدن AuditLogQuery، نام مجوز `AuditLogsQuery.Read.All`، و نسخه‌ی API ‏(v1.0 یا beta).
12. فیلتر `signInEventTypes` برای sign-in غیرتعاملی در beta و این‌که در v1.0 هم آمده یا نه.
13. رفتار `Update-MgUser -AccountEnabled:$false` روی حساب synced : رد می‌شود، یا قبول و با sync بعدی برمی‌گردد.
14. ‏tactic ‏T1656 و T1550 در v20.1 بعد از تقسیم v19، و زیرتکنیک cloud logs زیر T1685 (شناسه‌ی قدیم T1562.008).
15. ‏parent‌ها و نام فیلدهای ماژول ms-graph در 4.14.11 (parent ‏99500، نبود rule فرزند برای signIns طبق گزارش ثانویه) و ماژول office365 ‏(parent ‏91531، گزارش انجمنی). ‏`secret_value` و `api_type global` در بلوک ms-graph.
16. رفتار rule ‏frequency ‏102821 بعد از اولین fire : ‏L06 ‏102821 می‌گیرد یا 102820.
17. ترتیب ارزیابی فرزندهای هم‌parent در فایل rule و این‌که جدول بخش 3.3 دقیقاً همان است. همه‌ی جدول از روی منطق rule‌ها استخراج شد؛ هیچ‌کدام اجرا نشد.
18. خروجی اسکریپت‌های `L2-08-cloud-hunt.py` و `L2-08-replay-to-wazuh.py` : در محیط نگارش اجرا نشدند (مجوز اجرا داده نشد). فاصله‌های haversine با دست حساب شد و ممکن است در رقم آخر فرق کند. اولین کار در lab : هر دو را اجرا و با جدول‌های فصل مقایسه کن.
19. ‏`L2-08-Get-BECTriage.ps1` روی هیچ tenant اجرا نشد.
20. آدرس دانلود دیتاست flaws.cloud، تعداد رخدادها (حدود 1.9 میلیون) و ساختار آرشیو.
21. مسیر دقیق فایل log دیتاست T1114.003 در attack_data و این‌که رکوردها کلید `Parameters` دارند.
22. وضعیت Token Protection روی macOS و iOS، و لایسنس لازم.
23. فهرست دقیق permission‌های mail و Teams که policy ‏Microsoft-managed از اواخر 2025 می‌بندد.
24. ‏retention ‏Azure Activity log ‏(معمولاً 90 روز گفته می‌شود) را جداگانه تأیید نکردم.
25. ‏access token ‏«60 تا 90 دقیقه‌ی تصادفی» در منابع قدیمی؛ مستند فعلی یک ساعت برای کلاینت بدون CAE و تا 28 ساعت برای CAE را می‌گوید. فصل از دومی پیروی کرد.
26. ‏CloudTrail Event history ‏(90 روز رخداد management، بدون نیاز به trail) را از حافظه آورده‌ام (پاسخ مصاحبه‌ی 13). در کنسول حساب آزمایشی ببین.
27. مسیر log اسکریپت‌های Run Command روی VM ‏Windows و Linux.

## پاسخ‌نامه‌ی آزمون

**پاسخ 1 : ب.** ‏500121 یعنی MFA کامل نشد. ‏`Correct password` در گام اول یعنی password درست بود. اگر کاربر در آن لحظه وارد نمی‌شد، password در دست کس دیگری است.

**پاسخ 2 : ج.** همان session از ASN دیگر، بدون device، با MFA از claim : امضای replay ‏cookie. تغییر شبکه‌ی کاربر (الف) معمولاً همان device و ASN اپراتور را نشان می‌دهد و هفت دقیقه بعد از کشور دیگر نیست.

**پاسخ 3 :** ‏number matching ثابت می‌کند کسی که push را تأیید می‌کند صفحه‌ی ورود را می‌بیند. در AiTM، کاربر واقعاً صفحه را می‌بیند (صفحه‌ی proxy که عدد واقعی را از Entra relay می‌کند)، پس عدد را درست وارد می‌کند و مهاجم session را می‌گیرد.

**پاسخ 4 : ب.** ‏Outlook دسکتاپ rule را با `UpdateInboxRules` ثبت می‌کند. ‏`New-InboxRule` برای OWA و PowerShell است.

**پاسخ 5 :** هر ایمیل از `it-helpdesk@corp.example` را حذف می‌کند و rule‌های بعدی را متوقف می‌کند. مهاجم نمی‌خواهد کاربر هشدار IT («حساب شما مشکوک است»، «MFA جدید ثبت شد») را ببیند. ‏T1564.008 ‏Email Hiding Rules. نام «.» و IP ناشناس هم نشانه‌اند. قدم بعد : ‏IP را در sign-in پیدا کن و ببین چه چیز دیگری در همان session ساخته شده.

**پاسخ 6 :** ‏7 روز در Free و 30 روز در P1/P2. نه؛ ارتقا داده‌ی قدیمی را برنمی‌گرداند. ورودهای 20 روز پیش در Free از دست رفته‌اند. برای آن بازه به UAL ‏(`UserLoggedIn`) و message trace تکیه کن.

**پاسخ 7 : ج.** ‏hidden یعنی جزئیات risk بدون P2 نشان داده نمی‌شود. به معنی «بی‌خطر» نیست.

**پاسخ 8 :** ‏false positive. شاهد : ‏192.0.2.200 خروجی SSE/VPN شرکت در فهرست egress است؛ device همان WS02 با deviceId ثابت و compliant؛ همان session ورود صبح. اگر بعد از ورود دوم inbox rule، روش MFA تازه، consent یا ورود از ASN ‏hosting دیده می‌شد، یا device عوض شده بود، نظرت عوض می‌شد.

**پاسخ 9 :** یک جواب درست :

```xml
<rule id="102819" level="10">
  <if_sid>102801</if_sid>
  <field name="ual.Operation">^Set-InboxRule$</field>
  <field name="ual.params.DeleteMessage">^True$</field>
  <description>L2-08: inbox rule "$(ual.params.Identity)" changed to DELETE mail in $(ual.UserId) (from $(l208.ip))</description>
  <mitre><id>T1564.008</id></mitre>
  <group>bec,inbox_rule,</group>
</rule>
```

نکته‌ها :
- ‏102819 در بازه‌ی فصل آزاد است. ‏`^...$` تطابق کامل می‌دهد.
- اگر rule داخل بلوک `<group name="local,l208,cloud,">` فایل فصل باشد، گروه `l208` را از آن بلوک می‌گیرد.
- ‏rule ‏102813 فصل همین کار را برای `New-InboxRule` و `Set-InboxRule` با هم انجام می‌دهد، با pcre2 ‏`(?i)^true$`. پس در فایل واقعی این rule تکراری است. جواب کامل این را می‌گوید، یا 102813 را به `New-InboxRule` محدود می‌کند.
- در `Set-InboxRule` نام rule معمولاً در `Identity` است، نه `Name`. با رکورد واقعی تأیید کن.
- ‏`True` و `true` : مقدار در UAL معمولاً `True` است. ‏pcre2 با `(?i)` امن‌تر است.

**پاسخ 10 :**

```bash
jq -c 'select(.eventName=="ConsoleLogin" and .responseElements.ConsoleLogin=="Success" and .additionalEventData.MFAUsed=="No") | {eventTime, sourceIPAddress, arn: .userIdentity.arn}' all.jsonl
```

ورود federated یا SSO ممکن است `MFAUsed: No` نشان دهد چون MFA در IdP انجام شده. پس نتیجه را با نوع هویت بخوان.

**پاسخ 11 : ب.** ‏evidence قبل از حذف rule؛ غیرفعال کردن در منبع حقیقت (AD) و sync؛ revoke؛ حذف rule و forwarding؛ حذف روش MFA مهاجم؛ بعد reset.

**پاسخ 12 :** ‏revoke فقط refresh token و session را باطل می‌کند. ‏access token صادرشده تا انقضا (حدود یک ساعت برای کلاینت بدون CAE) معتبر است. غیرفعال کردن حساب قبل از revoke، و سرویس‌های CAE-aware مثل Exchange Online که این رخداد را تقریباً فوری اعمال می‌کنند، پنجره را کوتاه می‌کنند.

**پاسخ 13 : الف.** ‏device code در ورود تعاملی با IP کاربر، و استفاده‌ی بعدی توکن از زیرساخت مهاجم. ‏(ب) ‏MFA fatigue است، (ج) consent، (د) حساب غیرفعال.

**پاسخ 14 :** ‏app با refresh token خودش (به‌خاطر `offline_access`) کار می‌کند و به password کاربر نیاز ندارد. ‏grant را با `Remove-MgOauth2PermissionGrant` حذف کن، service principal را غیرفعال یا حذف کن، و MailItemsAccessed با `AppId` همان app را برای scope بگیر.

**پاسخ 15 :** می‌پرسم : «تب غیرتعاملی را هم دیدی؟». خودم sign-in‌های غیرتعاملی را برای همان sessionId و IP در کل بازه می‌گیرم. اگر توکن شش روز استفاده شده، بازه‌ی حادثه و scope ‏MailItemsAccessed شش روز است، نه یک ورود.

**پاسخ 16 :** اول `onPremisesSyncEnabled` را چک می‌کنم. اگر synced است، غیرفعال کردن باید در AD باشد و sync ‏delta. بعد در Graph تأیید می‌کنم `accountEnabled=false` است، و در sign-in log ورود بعدی مهاجم را با 50057 می‌بینم. گام بدون شاهد بسته نمی‌شود.

**پاسخ 17 :** می‌پرسم : «چرا forward به بیرون تحویل شد، وقتی policy پیش‌فرض Microsoft آن را block می‌کند؟». جواب در outbound spam policy‌هاست (`Get-HostedOutboundSpamFilterPolicy`، مقدار `AutoForwardingMode`)، و در transport rule‌ها و remote domain‌ها. اصلاح آن با مالک و تاریخ در lessons learned می‌رود.

**پاسخ 18 :** هر دو T1685 ‏(Defense Impairment در v20.1؛ زیرتکنیک cloud logs تأیید نشد). ‏alert بالا چون معمولاً قبل از کار اصلی مهاجم می‌آیند و بعد از آن، دید SIEM کم یا صفر می‌شود. ‏false positive دارد (تغییر برنامه‌ریزی‌شده)، ولی جواب با change ticket است، نه با پایین آوردن سطح.

**پاسخ 19 :** یک جواب کامل :
1. ‏ticket با زمان تماس. با کاربر از تلفن حرف بزن، نه Teams.
2. ‏sign-in‌های کاربر در دو ساعت اخیر : دنبال سری 500121 با `Correct password` بگرد. ‏IP، ASN، کشور. داده‌ی حساس : IP و مکان کاربر.
3. ورود موفقی از همان IP یا ASN بعد از سری هست؟ ‏audit ‏«Suspicious activity reported» و هر «User registered security info» تازه؟
4. همان IP روی حساب‌های دیگر؟ اگر بله، کارزار است و scope بزرگ‌تر.
5. ‏verdict : اگر ورود موفقی نیست، TP برای password لو رفته بدون دسترسی. اقدام : reset ‏password، revoke، بررسی روش‌های MFA، block ‏IP در CA. اگر ورود موفق هست، به PB-03 برو.
6. منبع لو رفتن password : ‏phishing قبلی؟ reuse؟ در ticket بنویس.

**پاسخ 20 :** فرق : ایمیل از خود mailbox رفته، پس مهاجم نه فقط خوانده، بلکه فرستاده (T1534 اگر داخلی، یا ارسال به بیرون از حساب معتبر). رکوردها : ‏UAL ‏`Send` و `SendAs` و `SendOnBehalf` ‏(Send در Audit Standard هست)، Sent Items و Deleted Items (مهاجم معمولاً پیام ارسالی را حذف می‌کند : `SoftDelete`، `HardDelete`، `MoveToDeletedItems`)، و message trace برای همه‌ی گیرنده‌های آن بازه. ‏scope : همه‌ی گیرنده‌های ایمیل‌های ارسالی، داخلی و بیرونی، باید بررسی و خبر شوند؛ ایمیل‌های داخلی ممکن است phishing بعدی باشند و mailbox‌های دیگر را درگیر کنند. ‏permission‌های SendAs و FullAccess را هم چک کن؛ شاید ارسال از mailbox دیگری با delegation بوده.

## پاسخ‌نامه‌ی مصاحبه

### 1. ‏[L1] فیلدهای اول sign-in log

جواب نمونه :
- ‏`status.errorCode` و `failureReason` : موفق یا نه، و چرا.
- ‏`userPrincipalName`، `createdDateTime` ‏(UTC).
- ‏`ipAddress`، ASN، `location` : از کجا.
- ‏`deviceDetail` : ‏device شناخته‌شده، compliant، join‌شده؟
- ‏`authenticationDetails` و `authenticationRequirement` : ‏password درست بود؟ ‏MFA چطور برآورده شد؟
- ‏`appDisplayName`، `clientAppUsed`، `userAgent`.
- ‏`sessionId` و `correlationId` برای گره زدن.
- ‏`appliedConditionalAccessPolicies`.

آنچه مصاحبه‌گر می‌سنجد : این‌که log را با ترتیب منطقی می‌خوانی، نه فقط «IP را چک می‌کنم».
جواب ضعیف : «IP و کشور را می‌بینم؛ اگر خارجی بود مشکوک است». دلیل ضعف : ‏AiTM می‌تواند از کشور خودی بیاید و VPN از کشور خارجی؛ device و روش MFA مهم‌ترند.
سؤال بعدی محتمل : «`MFA requirement satisfied by claim in the token` یعنی چه؟» جواب کوتاه : ‏MFA قبلاً در همین session انجام شده؛ در ورود از ASN دیگر، نشانه‌ی replay است.

### 2. ‏[L1] ‏impossible travel

جواب نمونه :
- دو ورود موفق یک کاربر از دو جا، با سرعتی بیشتر از هواپیما (حدود 900 کیلومتر در ساعت).
- ‏FP از : ‏VPN و SSE، geolocation اپراتور موبایل، IPv4 و IPv6 همزمان، سرویس ابری به نام کاربر، IP بدون مکان دقیق.
- ‏trigger است، نه verdict. ‏device، session، ASN و رفتار بعد از ورود تصمیم می‌گیرند.

آنچه مصاحبه‌گر می‌سنجد : این‌که alert را بدون context قبول نمی‌کنی.
جواب ضعیف : «حساب را فوراً غیرفعال می‌کنم». دلیل ضعف : بیشتر این alert‌ها VPN است و غیرفعال کردن کورکورانه اعتماد کاربران به SOC را از بین می‌برد.
سؤال بعدی محتمل : «اگر هر دو IP مال hosting باشند؟» جواب کوتاه : احتمال TP بالا می‌رود، ولی بعضی VPN‌های تجاری هم روی hosting هستند. ‏device و رفتار بعدی را ببین.

### 3. ‏[L1] ‏MFA fatigue در برابر AiTM

جواب نمونه :
- ‏MFA fatigue : مهاجم password را دارد و push پشت push می‌فرستد تا کاربر خسته شود. در log : سری 500121 با `Correct password` از یک IP، در دقیقه‌ها. مقابله : number matching، و آموزش «report».
- ‏AiTM : کاربر روی صفحه‌ی proxy ‏password و MFA را خودش کامل می‌کند و مهاجم session cookie را می‌گیرد. در log : یک ورود موفق کاملاً عادی با MFA، از ASN ‏proxy و بدون device، و بعد replay از IP دیگر با claim. مقابله : روش phishing-resistant، device سازگار در CA، Token Protection.

آنچه مصاحبه‌گر می‌سنجد : این‌که می‌دانی هر کنترل جلوی کدام حمله را می‌گیرد.
جواب ضعیف : «هر دو یعنی دور زدن MFA؛ number matching حلش می‌کند». دلیل ضعف : ‏number matching فقط fatigue را می‌بندد.
سؤال بعدی محتمل : «کدام در log سخت‌تر دیده می‌شود؟» جواب کوتاه : ‏AiTM، چون ورودش موفق و MFA‌دار است؛ فقط context لو می‌دهد.

### 4. ‏[L2] «من این rule را نساخته‌ام»

جواب نمونه :
- ‏rule را با `Get-InboxRule -IncludeHidden` و رکورد UAL ساختش ببین : نام، شرط، اقدام، مقصد، زمان، ClientIP.
- ‏evidence قبل از هر حذف.
- ‏ClientIP را در sign-in پیدا کن : ‏ASN، device، sessionId. همان session از کجاهای دیگر؟
- ‏`AppAccessContext.AADSessionId` را با sessionId تطبیق بده.
- بقیه‌ی کارهای همان session : روش MFA، consent، rule‌های دیگر، MailItemsAccessed، Send.
- ‏verdict، و اگر TP، ‏PB-03.

آنچه مصاحبه‌گر می‌سنجد : زنجیره‌ی rule به session به ورود اولیه، و حفظ evidence.
جواب ضعیف : «rule را پاک می‌کنم و password را عوض می‌کنم». دلیل ضعف : ‏evidence از بین می‌رود و persistence مهاجم می‌ماند.
سؤال بعدی محتمل : «اگر ClientIP خالی بود؟» جواب کوتاه : ‏rule ممکن است از سمت سرور یا یک app ساخته شده باشد؛ `AppId` و `ClientAppId` را ببین و sign-in‌های همان بازه را بگرد.

### 5. ‏[L2] ‏«همه MFA دارند، پس سرقت توکن ریسک نیست»

جواب نمونه :
- موافق نیستم. ‏MFA از احراز هویت محافظت می‌کند، نه از توکنی که بعد از احراز هویت صادر می‌شود.
- ‏AiTM ‏MFA را از طریق خود کاربر کامل می‌کند و cookie را می‌برد. ‏device code phishing هم MFA را از طریق کاربر می‌گیرد.
- ‏replay توکن در log با `claim in the token` برآورده می‌شود؛ هیچ MFA تازه‌ای خواسته نمی‌شود.
- کنترل‌های مؤثر : روش phishing-resistant، CA با device سازگار، Token Protection، محدود کردن device code flow، و تشخیص session multi-origin.

آنچه مصاحبه‌گر می‌سنجد : فهم چرخه‌ی توکن، و جرئت مخالفت با یک فرض رایج.
جواب ضعیف : «بله، MFA جلوی 99 درصد حمله‌ها را می‌گیرد». دلیل ضعف : آن آمار درباره‌ی حمله‌های password است، نه سرقت session.
سؤال بعدی محتمل : «اگر بودجه فقط برای یک کنترل باشد؟» جواب کوتاه : روش phishing-resistant برای finance و admin‌ها، چون AiTM را از ریشه می‌بندد.

### 6. ‏[L2] ‏reset ‏password و BEC

جواب نمونه :
- نه. ‏reset فقط password را عوض می‌کند.
- می‌مانند : روش MFA مهاجم، inbox rule‌ها و forwarding، grant‌های OAuth با refresh token خودشان، delegation‌ها و permission‌های mailbox.
- ‏session‌ها باید جدا revoke شوند، و access token تا انقضا معتبر است.
- ترتیب : ‏evidence، disable، revoke، حذف rule، حذف روش MFA، حذف grant، بعد reset، بعد ثبت دوباره‌ی MFA با حضور IT.

آنچه مصاحبه‌گر می‌سنجد : شناخت persistence در cloud.
جواب ضعیف : «بله، password را عوض می‌کنیم و MFA را اجبار می‌کنیم». دلیل ضعف : مهاجم MFA خودش را ثبت کرده؛ اجبار MFA به نفع او است.
سؤال بعدی محتمل : «چرا reset بعد از حذف روش MFA؟» جواب کوتاه : وگرنه مهاجم با MFA ثبت‌شده‌ی خودش و password تازه‌ای که از phishing بعدی می‌گیرد برمی‌گردد، یا خودش reset سلف‌سرویس می‌زند.

### 7. ‏[L2] دنبال کردن یک session

جواب نمونه :
- ‏sign-in : ‏`sessionId` و `correlationId`.
- ‏UAL ‏Exchange : ‏`AppAccessContext.AADSessionId` و `UniqueTokenId` (با `uniqueTokenIdentifier` در sign-in).
- ‏audit : ‏correlationId و IP.
- ‏IP کلید ضعیف‌تر است (پورت در UAL را حذف کن)، ولی وقتی session نیست، کمک می‌کند.
- همه را در یک timeline به UTC کنار هم بگذار.

آنچه مصاحبه‌گر می‌سنجد : همبستگی بین منابع، نه خواندن هر کدام جدا.
جواب ضعیف : «با IP و زمان join می‌کنم». دلیل ضعف : ‏IP مشترک (NAT، VPN) و تغییر IP در یک session، همبستگی را خراب می‌کند.
سؤال بعدی محتمل : «اگر AADSessionId در رکورد UAL خالی بود؟» جواب کوتاه : همه‌ی رکوردها آن را ندارند؛ به UniqueTokenId، IP و بازه‌ی زمانی برگرد و عدم قطعیت را بنویس.

### 8. ‏[L2] تعاملی و غیرتعاملی

جواب نمونه :
- تعاملی : کاربر چیزی وارد کرد (password، MFA، انتخاب حساب).
- غیرتعاملی : کلاینت با refresh token یا PRT به نام کاربر توکن تازه گرفت.
- حجم غیرتعاملی خیلی بیشتر است و پورتال تب جدا دارد؛ در Graph فقط beta.
- مهاجمی که توکن دارد، بیشتر در غیرتعاملی دیده می‌شود.

آنچه مصاحبه‌گر می‌سنجد : این‌که بازه‌ی حادثه را کامل می‌گیری.
جواب ضعیف : «غیرتعاملی نویز است، فیلترش می‌کنم». دلیل ضعف : استفاده‌ی اصلی مهاجم همان‌جاست.
سؤال بعدی محتمل : «چرا تعداد غیرتعاملی این‌قدر زیاد است؟» جواب کوتاه : هر app و هر resource توکن جدا می‌خواهد و تمدید خودکار است.

### 9. ‏[L2] ‏OAuth consent phishing

جواب نمونه :
- تشخیص : ‏audit ‏`Consent to application` با scope ‏`Mail.*`، `Files.*`، `offline_access`؛ `Add service principal` ‏یک ثانیه قبل برای app ناشناس؛ publisher تأییدنشده؛ بعد MailItemsAccessed با `AppId` همان app از IP بیرونی.
- پاسخ : حذف grant، غیرفعال یا حذف service principal، scope با MailItemsAccessed، بررسی کاربران دیگری که به همان app ‏consent داده‌اند.
- پیشگیری : ‏user consent محدود به publisher تأییدشده و permission کم‌اثر، یا admin consent workflow.

آنچه مصاحبه‌گر می‌سنجد : این‌که app را هویت جدا می‌بینی.
جواب ضعیف : «password کاربر را reset می‌کنم». دلیل ضعف : ‏app به password نیاز ندارد.
سؤال بعدی محتمل : «policy ‏Microsoft-managed این را حل نکرده؟» جواب کوتاه : بخشی از permission‌های پرخطر را می‌بندد، ولی تنظیم tenant و grant‌های موجود را باید خودت ببینی؛ grant‌های قبلی لغو نشدند.

### 10. ‏[L2] ‏Entra Free، بدون SIEM

جواب نمونه :
- اول کوتاه‌عمرترین داده : ‏sign-in‌ها (7 روز) را export کن، تعاملی و غیرتعاملی، از پورتال.
- ‏Get-InboxRule، forwarding، permission‌ها، روش‌های MFA، grant‌ها : حالت فعلی.
- ‏UAL ‏(180 روز در Audit Standard، اگر فعال است) برای بازه‌ی طولانی‌تر و UserLoggedIn.
- ‏message trace.
- همه با hash و evidence log. داده‌ی حساس.
- به مشتری بگو ارتقا داده‌ی قدیمی را برنمی‌گرداند.

آنچه مصاحبه‌گر می‌سنجد : اولویت‌بندی با retention.
جواب ضعیف : «اول تحلیل می‌کنم ببینم چه شده، بعد جمع می‌کنم». دلیل ضعف : تا تحلیل تمام شود، داده‌ی 7 روزه از دست رفته.
سؤال بعدی محتمل : «اگر UAL هم فعال نبود؟» جواب کوتاه : ‏mailbox audit در Exchange Online به‌طور پیش‌فرض روشن است؛ از آن و message trace استفاده کن و محدودیت را مکتوب کن.

### 11. ‏[L3] طراحی پوشش BEC روی Wazuh

جواب نمونه :
- داده : ماژول office365 با `Audit.Exchange` و `Audit.AzureActiveDirectory`؛ ماژول ms-graph با `signIns` و `alerts_v2` اگر مشتری Defender دارد. هر کدام با logtest روی رکورد واقعی تأیید شود.
- ‏rule : ‏inbox rule و forwarding بیرونی، Set-Mailbox، transport rule، consent پرخطر، ثبت روش MFA، 500121 با frequency، ورود از ASN ‏hosting، list کاربران مهارشده.
- چیزهایی که Wazuh نمی‌کند : ‏impossible travel، session multi-origin. یک job روزانه با اسکریپت hunt.
- عملیات : ‏playbook ‏PB-03، فهرست egress و ASN با مالک، چک هفتگی outbound policy، تست فصلی با replay.
- معیار : زمان از ساخت rule تا alert، درصد FP، پوشش ATT&CK.

آنچه مصاحبه‌گر می‌سنجد : این‌که از داده شروع می‌کنی، نه از rule، و محدودیت ابزار را می‌شناسی.
جواب ضعیف : «rule‌های آماده‌ی Wazuh را فعال می‌کنم». دلیل ضعف : برای signIns rule فرزند آماده نیست (طبق گزارش) و rule‌های office365 عمومی‌اند.
سؤال بعدی محتمل : «با چند tenant مشتری چه می‌کنی؟» جواب کوتاه : یک بلوک ماژول برای هر tenant، فیلد tenant در rule‌ها، و مراقبت از مشکل only_future_events در 4.14.x.

### 12. ‏[L3] بازنشستگی Search-UnifiedAuditLog

جواب نمونه :
- هر اسکریپت و playbook که آن را صدا می‌زند تا 15 اکتبر 2027 باید به AuditLogQuery در Graph برود.
- ‏API غیرهمزمان است : ساخت query، poll، بعد خواندن رکوردها. زمان پاسخ قابل پیش‌بینی نیست؛ playbook باید این را در زمان‌بندی C حساب کند.
- مجوزها عوض می‌شوند : از نقش Exchange به مجوز Graph. ‏app registration و consent ادمین لازم است.
- ابزارهای جانبی (Extractor Suite و غیره) را به نسخه‌ی سازگار ببر.
- تست موازی : یک query با هر دو روش و مقایسه‌ی تعداد.

آنچه مصاحبه‌گر می‌سنجد : این‌که تغییرات پلتفرم را به ریسک عملیاتی ترجمه می‌کنی.
جواب ضعیف : «پورتال هنوز کار می‌کند، مشکلی نیست». دلیل ضعف : ‏automation و playbook‌ها به cmdlet وابسته‌اند و در وسط حادثه خراب می‌شوند.
سؤال بعدی محتمل : «Management Activity API چه؟» جواب کوتاه : ماژول office365 ‏Wazuh از آن استفاده می‌کند و اعلامیه‌ی MC1505599 درباره‌ی cmdlet است؛ وضعیت آن را جدا پایش کن.

### 13. ‏[L3] ‏StopLogging : کور شدیم؟

جواب نمونه :
- نه کاملاً. ‏CloudTrail ‏Event history، رخدادهای management ‏90 روز اخیر را در هر region بدون نیاز به trail نگه می‌دارد (از حافظه؛ بخش 10.4). پس فعالیت management بعد از StopLogging هنوز در کنسول و API ‏`LookupEvents` دیده می‌شود.
- آنچه از دست می‌رود : تحویل به S3 و SIEM، data event‌ها (مثل S3 object-level)، و region‌هایی که trail ‏multi-region پوشش می‌داد.
- اقدام : ‏trail را دوباره روشن کن (با تأیید)، `LookupEvents` را برای بازه‌ی خاموشی بگیر، کلید و هویت عامل را مهار کن (`CreateAccessKey` قبلی؟)، GuardDuty و Config را چک کن که آن‌ها هم خاموش نشده باشند.
- پیشگیری : ‏organization trail با SCP که StopLogging را جز برای نقش مشخص deny کند.

آنچه مصاحبه‌گر می‌سنجد : شناخت لایه‌های log در AWS، و این‌که تسلیم «کور شدیم» نمی‌شوی.
جواب ضعیف : «بله، از آن به بعد چیزی نداریم». دلیل ضعف : ‏Event history مستقل از trail است.
سؤال بعدی محتمل : «چرا اول trail را روشن نمی‌کنی و بعد تحقیق؟» جواب کوتاه : روشن کردن یک تغییر است و با هماهنگی انجام می‌شود؛ ولی معمولاً در دقیقه‌های اول، همراه با مهار کلید، انجامش می‌دهی.

### 14. ‏[L2] ‏INC-2027-007 در سه دقیقه

جواب نمونه :
- ‏24 فوریه 06:41 : ‏phishing از دامنه‌ی lookalike به n.jafari. ‏06:52 : ‏AiTM؛ ‏password و push موفق از ASN ‏hosting، بدون device (S02).
- ‏06:58 : ‏replay ‏cookie از IP دیگر با همان sessionId و MFA از claim (S03). ‏07:03 : ثبت Authenticator مهاجم (A02). ‏07:09 و 07:11 : ‏rule ‏forward فاکتورها به بیرون و rule مخفی‌کردن جواب‌های طرف حساب (U02، U03).
- تا 1 مارس : ‏11 ایمیل forward شد، چون outbound policy گروه Finance ‏forward بیرونی را اجازه می‌داد.
- ‏1 مارس : ایمیل جعلی تغییر حساب با thread واقعی. ‏2 مارس : تماس تلفنی مدیر مالی کشفش کرد؛ هیچ پولی جابه‌جا نشد.
- ‏containment به ترتیب PB-03 در 15 دقیقه، اثبات با 50057 و rule ‏102827.
- ریشه : ‏MFA غیرمقاوم، نبود CA با device سازگار، استثنای forwarding. حفره : ‏`Audit.Exchange` و sign-in در SIEM نبود.

آنچه مصاحبه‌گر می‌سنجد : این‌که روایت را با شاهد و ترتیب زمانی می‌گویی، و ریشه را از علامت جدا می‌کنی.
جواب ضعیف : «یک phishing بود، rule ساخت، پاکش کردیم». دلیل ضعف : نه ورود اولیه را گفت، نه persistence، نه ریشه.
سؤال بعدی محتمل : «اگر دوباره بود، چه چیزی را زودتر می‌گرفت؟» جواب کوتاه : ‏rule ‏102810 در 24 فوریه 07:09، اگر `Audit.Exchange` جمع می‌شد؛ و 102823 برای replay، اگر sign-in‌ها می‌رسیدند.

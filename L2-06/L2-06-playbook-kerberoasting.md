# L2-06 : Playbook PB-02, Kerberoasting and roasted service account

> ‏playbook پاسخ به یک نوع حادثه : درخواست service ticket قابل‌شکستن برای حساب سرویس، و هر استفاده‌ی بعدی از آن حساب.
> نسخه‌ی سند : 1.0. تاریخ : 2027-02-26. مالک : incident lead. بازبینی بعدی : بعد از هر بار اجرا، و حداکثر هر 6 ماه.
> منشأ : توصیه‌ی R-06 حادثه‌ی INC-2027-006 ‏(L2-10). قالب همان PB-01 فصل L2-01 است.
> محیط : lab ‏corp.internal از فصل L1-03، با object‌های BASE-03. برای مشتری، نام‌ها، آدرس‌ها و اختیارها را عوض کن.
> چارچوب : NIST SP 800-61r3 و CSF 2.0.
> ‏ATT&CK ‏v20.1 : ‏T1558.003 ‏(Kerberoasting)، T1558.004 ‏(AS-REP Roasting)، T1110.002 ‏(Password Cracking)، T1078.002 ‏(Valid Accounts: Domain Accounts)، T1098.007، T1569.002.
> طبقه‌بندی : محرمانه.

## 1. دامنه‌ی playbook

این playbook برای این وضعیت است : یک service ticket یا AS-REP قابل‌شکستن برای حساب سرویس صادر شده، یا درخواستش رد شده ولی الگوی roasting دارد.
تفاوت اصلی با PB-01 : در PB-01 حساب لورفته همان حسابی است که alert نشان می‌دهد. این‌جا دو حساب درگیرند.
حساب درخواست‌کننده (در INC-2027-006 ‏`m.ahmadi`) لو رفته است.
حساب هدف (در INC-2027-006 ‏`svc-sql`) هنوز لو نرفته، ولی ساعت شمارش معکوسش شروع شده.
قاعده‌ی اول این playbook : **اول حساب هدف را امن کن، بعد سراغ کاربر برو.**

این playbook برای این‌ها نیست : DCSync دیده‌شده، golden ticket، یا نشانه‌ی Domain Admin شدن مهاجم. در آن حالت‌ها P1 و playbook حادثه‌ی بزرگ (L3-09).

## 2. شروع (trigger)

| # | ‏trigger | منبع |
|---|---|---|
| 1 | ‏alert ‏100300 یا 100302 : ‏ticket ‏RC4 برای SPN یک user | ‏Wazuh، BASE-03 |
| 2 | ‏alert ‏102610 : ‏4769 رد شده با 0xE در دامنه‌ی AES-only | ‏Wazuh، L2-06 |
| 3 | ‏alert ‏100301 یا 102615 : ‏TGT بدون pre-authentication | ‏Wazuh، BASE-03 و L2-06 |
| 4 | ‏alert ‏100307 : ‏honeytoken ‏`svc-backup-old` درخواست ticket گرفت | ‏Wazuh، BASE-03 |
| 5 | ‏alert ‏102612 یا 102616 : ‏SPN اضافه شد یا pre-auth خاموش شد (آماده‌سازی roasting هدفمند) | ‏Wazuh، L2-06 |

## 3. نقش‌ها و اختیارها

| نقش | در lab | اختیار بدون تأیید | نیاز به تأیید incident lead |
|---|---|---|---|
| ‏Tier 1 analyst | ‏`s.karimi` | باز کردن ticket، گام A، و **درخواست فوری گام B1 از Tier 2** | هر تغییر روی حساب |
| ‏Tier 2 analyst، handler | ‏`b.tehrani` | گام B1 و B2 روی حساب هدف، block یک IP روی MikroTik | غیرفعال کردن حساب سرویسی که سرویس تولیدی دارد |
| ‏incident lead | ‏`b.tehrani` | اعلام حادثه، severity، تصمیم contain یا observe | – |
| مالک سرویس | مالک برنامه‌ی SQL (در lab : کسی نیست، حساب orphan است) | – | تأیید اثر عوض شدن password حساب سرویس |
| ‏IT operations | ‏`t0.admin` | اجرای تغییر روی AD طبق OLA | – |

قاعده : اگر مالک سرویس پیدا نشد، نبودن مالک خودش یافته است. تصمیم را incident lead می‌گیرد، نه کسی که تلفن را جواب نمی‌دهد.

## 4. ‏severity

| شرط | ‏severity |
|---|---|
| یک ticket، حساب هدف بدون دسترسی ممتاز، مبدأ داخلی شناخته‌شده | P3، ولی گام B همچنان اجرا می‌شود |
| مبدأ ناشناس یا segment نامعتبر، یا چند SPN | P2 |
| حساب هدف با مسیر به Tier 0 ‏(در list ‏`l206-tier0-accounts` یا یافته‌ی BloodHound) | P2 با بازبینی هر 30 دقیقه |
| هر استفاده‌ی موفق از حساب هدف بعد از ticket (4768 یا 4624) | P1 |

## 5. جریان کار

```mermaid
flowchart TD
  T["trigger"] --> A["A : خواندن alert و تعیین دو حساب<br/>DE.AE-02"]
  A --> B["B : امن کردن حساب هدف<br/>RS.MI-01"]
  B --> C{"حساب هدف بعد از ticket<br/>استفاده شده؟"}
  C -->|"بله"| P1["P1 : PB-02 بخش E و playbook حادثه‌ی بزرگ"]
  C -->|"نه"| D["C : تأیید با کاربر درخواست‌کننده<br/>از کانال جدا"]
  D -->|"TP"| E["D : scope، evidence، containment حساب درخواست‌کننده"]
  D -->|"BTP یا FP"| X["بستن با شاهد، ولی B2 باقی می‌ماند"]
  E --> F["F : eradication و recovery<br/>RS.MI-02، RC.RP"]
  P1 --> F
  F --> G["G : بستن و lessons learned<br/>ID.IM"]
```

## 6. گام‌ها

### A. خواندن alert (هدف : 5 دقیقه)

| # | کار | خروجی در ticket |
|---|---|---|
| A1 | از event خام ‏4769 این‌ها را بردار : `serviceName`، `targetUserName`، `ipAddress`، `ticketEncryptionType`، `status`، `eventRecordID` | شش فیلد |
| A2 | حساب هدف : ‏`serviceName`. ‏SPN‌ها، عضویت، `msDS-SupportedEncryptionTypes` و `pwdLastSet` را بخوان | ‏`Get-ADUser <svc> -Properties servicePrincipalName,memberOf,msDS-SupportedEncryptionTypes,pwdLastSet` |
| A3 | آیا حساب هدف مسیر به Tier 0 دارد؟ | ‏`l206-attack-surface.csv` از `L2-06-Get-ADAttackSurface.ps1` |
| A4 | آیا همان مبدأ ticket‌های دیگری هم گرفته؟ | ‏DQL بخش 7، ردیف 2 |

### B. امن کردن حساب هدف (هدف : تا دقیقه‌ی 15، قبل از هر تماس)

دلیل این ترتیب : در INC-2027-006 مهاجم 28 دقیقه بعد از ticket با password شکسته‌شده برگشت. تماس با کاربر 27 دقیقه طول کشید.

| # | کار | دستور | راه برگشت |
|---|---|---|---|
| B1 | استفاده‌ی تازه از حساب هدف را بررسی کن | ‏DQL بخش 7، ردیف 3 | – |
| B2 | ‏password حساب هدف را به یک مقدار تصادفی 30+ کاراکتری عوض کن | ‏DC01 : ‏`Set-ADAccountPassword svc-sql -Reset -NewPassword (Read-Host -AsSecureString)` | ‏password قبلی برنمی‌گردد. سرویس واقعی باید password تازه را بگیرد |
| B3 | اگر سرویس واقعی ندارد (orphan) : غیرفعالش کن | `Disable-ADAccount svc-sql` | `Enable-ADAccount` |
| B4 | اگر حساب به Tier 0 مسیر دارد : آن مسیر را موقتاً ببند (مثلاً ACE یا عضویت) و قبلش وضعیت را ثبت کن | ثبت با گام D2، بعد تغییر | از روی ثبت |
| B5 | حساب هدف را به list ‏`l206-service-accounts` اضافه کن تا هر logon بعدی alert بدهد | ‏wazuh، root | حذف خط |

هشدار : ‏B2 ticket‌هایی را که مهاجم قبلاً گرفته باطل نمی‌کند. ولی ticket ‏RC4 ‏offline شکسته می‌شود تا password را بدهد. ‏password تازه یعنی نتیجه‌ی شکستن بی‌ارزش است.
هشدار : اگر سرویس واقعی پشت حساب است، B2 آن سرویس را در اولین تمدید ticket یا restart از کار می‌اندازد. مالک سرویس را خبر کن. اگر پیدا نشد، تصمیم با incident lead.

### C. تأیید با کاربر درخواست‌کننده (بعد از B)

| # | کار | خروجی |
|---|---|---|
| C1 | تماس تلفنی یا حضوری با صاحب `targetUserName`. ‏email یا چت نه | «من بودم» یا «من نبودم»، با زمان |
| C2 | اگر «من بودم» : ابزار و دلیل؟ اسکریپت ممیزی، ابزار مدیریت SQL، تست امنیتی ثبت‌شده؟ | ‏BTP با شاهد |
| C3 | ‏verdict | ‏TP، BTP یا FP |

### D. ‏scope، evidence و containment حساب درخواست‌کننده

از PB-01 بخش‌های B تا E استفاده کن، با این اضافه‌ها :

| # | کار | چرا |
|---|---|---|
| D1 | ‏4768 ‏همان کاربر از همان مبدأ را پیدا کن | ‏TGT پیش‌نیاز ticket است. مبدأ واقعی را تأیید می‌کند |
| D2 | وضعیت AD را قبل از هر تغییر ثبت کن : عضویت گروه‌های ممتاز، ACL گروه‌های مسیر، attribute‌های حساب هدف | بعد از تغییر، شاهد وضعیت قبل از بین می‌رود (E-006 در INC-2027-006) |
| D3 | ‏host کاربر را triage کن (BASE-04-Invoke-TriageCollector.ps1) | مسیر لو رفتن password کاربر |

### E. اگر حساب هدف استفاده شده بود

| # | کار |
|---|---|
| E1 | ‏severity ‏P1، تماس تلفنی با incident lead و مدیر IT |
| E2 | ‏snapshot با RAM از DC، قبل از هر تغییر (L2-01، ‏C1) |
| E3 | همه‌ی event‌هایی که `subjectLogonId` آن‌ها یکی از logon ID‌های حساب هدف است را بیرون بکش (`L2-06-Get-ADAttackChain.ps1`) |
| E4 | ‏block مبدأ روی MikroTik، غیرفعال کردن هر دو حساب، بستن session‌ها |
| E5 | اگر به سطح Domain Admin رسیده : دو reset ‏krbtgt طبق بخش 2.10 فصل L2-06 و reset همه‌ی حساب‌های Tier 0 |

### F. ‏eradication و recovery

| # | کار |
|---|---|
| F1 | حساب هدف : ‏gMSA، یا password تصادفی 25+ کاراکتر، و `msDS-SupportedEncryptionTypes` برابر 0x18 ‏(AES only) |
| F2 | اگر سرویس وجود ندارد : ‏SPN را بردار و حساب را حذف کن (بعد از دوره‌ی نگهداری evidence) |
| F3 | همه‌ی حساب‌های SPN‌دار دامنه را با `L2-06-Get-ADAttackSurface.ps1` مرور کن. یکی roast شده، بقیه هم در همان خروجی ابزار مهاجم بودند |
| F4 | ‏password کاربر درخواست‌کننده بعد از پیدا شدن مسیر لو رفتن، حضوری |

### G. بستن

مثل PB-01 بخش G. یک سطر اضافه : در lessons learned بپرس «از ticket تا امن شدن حساب هدف چند دقیقه شد؟». این عدد معیار اصلی این playbook است. هدف : زیر 15 دقیقه.

## 7. ‏query‌های آماده

همه در Wazuh dashboard، ‏Threat Hunting، تب Events. بازه را دستی بگذار.

| # | هدف | DQL |
|---|---|---|
| 1 | ‏ticket‌های RC4 برای user SPN | `agent.name:DC01 and data.win.system.eventID:4769 and data.win.eventdata.ticketEncryptionType:0x17` |
| 2 | همه‌ی ticket‌های یک مبدأ | `data.win.system.eventID:(4768 or 4769) and data.win.eventdata.ipAddress:"::ffff:10.10.99.5"` |
| 3 | استفاده‌ی حساب هدف بعد از ticket | `data.win.system.eventID:(4768 or 4624 or 4776) and data.win.eventdata.targetUserName:svc-sql` |
| 4 | کارهای یک session | `agent.name:DC01 and data.win.eventdata.subjectLogonId:0x2f41a7` |
| 5 | ‏alert‌های L2-06 روی AD | `rule.groups:l206` |

ردیف 2 : در 4768 و 4769 آدرس IPv4 با پیشوند `::ffff:` می‌آید. در 4624 بدون پیشوند. برای 4624 همان query را با `10.10.99.5` تکرار کن.

## 8. ارتباط

مثل PB-01 بخش 8. یک تفاوت : در گام B، مالک سرویس پیش از کاربر خبر می‌شود، چون تغییر password حساب سرویس روی کسب‌وکار اثر مستقیم دارد.

## 9. معیار پایان

1. ‏password حساب هدف عوض شده یا حساب حذف شده، و هیچ logon ای با password قدیمی بعد از تغییر دیده نشده.
2. معلوم است کاربر درخواست‌کننده چطور لو رفته، یا مکتوب است که معلوم نشد.
3. بقیه‌ی حساب‌های SPN‌دار مرور شده‌اند و هر کدام مالک و تاریخ اصلاح دارد.
4. ‏evidence ‏verify شده (`L2-01-evidence-verify.py`).

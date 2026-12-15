# L2-08 : Playbook PB-03, business email compromise in Microsoft 365

> ‏playbook پاسخ به یک نوع حادثه : استفاده‌ی غیرمجاز از یک mailbox در Exchange Online، با یا بدون inbox rule، forwarding یا ایمیل جعلی مالی.
> نسخه‌ی سند : 1.0. تاریخ : 2027-03-05. مالک : incident lead. بازبینی بعدی : بعد از هر بار اجرا، و حداکثر هر 6 ماه.
> محیط : tenant ساختگی `corp.example` در فصل L2-08، با هویت hybrid از دامنه‌ی `corp.internal` (فصل L1-03). برای مشتری، نام‌ها، آدرس‌ها، نقش‌ها و اختیارها را عوض کن.
> چارچوب : NIST SP 800-61r3 و CSF 2.0، با همان قالب PB-01 ‏(L2-01) و PB-02 ‏(L2-06).
> ‏ATT&CK ‏v20.1 : ‏T1566.002، T1557، T1539، T1550.004، T1078.004، T1098.005، T1114.003، T1564.008، T1114.002، T1534، T1656، T1657.
> طبقه‌بندی : محرمانه. این سند روش containment سازمان را نشان می‌دهد.
> نمونه‌ی اجراشده‌ی این playbook در بخش 4 فصل L2-08 است (حادثه‌ی INC-2027-007).

## 1. دامنه‌ی playbook

این playbook برای این وضعیت است : یک mailbox کاربر عادی در Exchange Online در دست کس دیگری است، یا شک داریم که هست.
نشانه‌های رایج : inbox rule عجیب، forwarding به بیرون، ایمیل پرداخت با شماره حساب تازه، شکایت طرف حساب از ایمیل‌هایی که کاربر نفرستاده.
این playbook برای این‌ها نیست : حساب با نقش admin در Entra یا Exchange، تغییر در transport rule سازمان، یا بیش از سه mailbox درگیر.
در آن حالت‌ها : severity را P1 کن، incident lead را با تلفن خبر کن و به playbook حادثه‌ی بزرگ برو (L3-09).
اگر پولی جابه‌جا شده : گام D8 (بانک) در اولویت اول است، قبل از هر تحلیل.

## 2. شروع (trigger)

| # | ‏trigger | منبع |
|---|---|---|
| 1 | ‏alert ‏102810 تا 102817 (inbox rule یا forwarding به بیرون) | ‏Wazuh، rule‌های L2-08 |
| 2 | ‏alert ‏102823 (replay توکن) یا 102822 (ورود موفق از ASN ‏hosting) | ‏Wazuh |
| 3 | ‏alert ‏102833 یا 102834 (روش MFA تازه، گزارش prompt مشکوک) | ‏Wazuh |
| 4 | تماس طرف حساب یا بانک : «این تغییر شماره حساب از شما بود؟» | ‏finance، service desk |
| 5 | کاربر : ‏NDR عجیب، ایمیل‌های گم‌شده، پوشه‌ی RSS پر از ایمیل | ‏service desk |
| 6 | ‏alert ‏Defender یا Entra ID Protection ‏(suspiciousInboxForwarding، unlikelyTravel، anomalousToken) | ‏Microsoft، اگر مشتری لایسنس دارد |

## 3. نقش‌ها و اختیارها

| نقش | در lab | اختیار بدون تأیید | نیاز به تأیید incident lead |
|---|---|---|---|
| ‏Tier 1 analyst | ‏`s.karimi` | باز کردن ticket، خواندن sign-in و UAL، اجرای Get-InboxRule | هر تغییر روی حساب یا mailbox |
| ‏Tier 2 analyst، handler | ‏`b.tehrani` | گام‌های C و D1 تا D6 برای کاربر عادی | تغییر سیاست سازمان (D7)، تماس با طرف حساب |
| ‏incident lead | ‏`b.tehrani` در lab | اعلام حادثه، severity، تصمیم contain یا observe | – |
| ادمین Exchange و Entra | ‏`adm.b.tehrani@corp.example` (حساب ادمین جدا) | اجرای دستورهای containment | – |
| ادمین AD و Entra Connect | ‏`t0.admin` | ‏Disable-ADAccount، reset ‏password، sync | – |
| ‏finance | مدیر مالی (`h.sadeghi` در INC-2027-007) | توقف پرداخت، تماس با بانک | – |
| مدیریت، حقوقی | بیرون از lab | – | اطلاع‌رسانی به طرف حساب‌ها و نهادها |

قاعده : هر اقدام containment در ticket نوشته می‌شود، با زمان UTC، نام اجراکننده و راه برگشت.

## 4. ‏severity

| شرط | ‏severity |
|---|---|
| ‏sign-in مشکوک بدون هیچ تغییری در mailbox | P3، بازبینی در 4 ساعت |
| ‏inbox rule یا forwarding به بیرون، بدون شواهد پرداخت | P2 |
| ایمیل مالی جعلی ارسال شده، یا داده‌ی مالی یا شخصی به بیرون رفته | P1 |
| پول جابه‌جا شده | ‏P1، گام D8 فوری |
| حساب ادمین، یا بیش از سه mailbox | ‏P1 و playbook حادثه‌ی بزرگ |

## 5. جریان کار

```mermaid
flowchart TD
  T["trigger"] --> A["A : تأیید<br/>DE.AE"]
  A -->|"FP یا BTP"| X["بستن با شاهد"]
  A -->|"TP"| B["B : scope<br/>RS.AN-03"]
  B --> C["C : حفظ evidence<br/>L2-08-Get-BECTriage.ps1"]
  C --> D["D : containment به ترتیب<br/>RS.MI-01"]
  D --> E["E : اثبات containment<br/>102826، 102827"]
  E --> F["F : eradication و recovery<br/>RC.RP"]
  F --> G["G : بستن و lessons learned"]
```

## 6. گام‌ها

### A. تأیید (هدف : 15 دقیقه)

| # | کار | کجا | خروجی در ticket |
|---|---|---|---|
| A1 | ‏rule یا forwarding را با چشم ببین : نام، شرط، مقصد، زمان ساخت | ‏`Get-InboxRule -Mailbox <upn> -IncludeHidden`، UAL | شش فیلد : نام، شرط، اقدام، مقصد، زمان، IP |
| A2 | ‏IP سازنده‌ی rule را در sign-in log پیدا کن | ‏Graph یا Wazuh ‏`l208.ip:<ip>` | ‏ASN، کشور، device، sessionId |
| A3 | ‏sessionId همان ورود : از چند IP و ASN استفاده شده؟ | ‏L2-08-cloud-hunt.py یا KQL ‏Q2 | تعداد origin |
| A4 | با کاربر از کانال جدا تماس بگیر (تلفن، نه email و نه Teams) | – | ساخت rule را تأیید یا رد می‌کند |
| A5 | ‏verdict | – | ‏TP، FP یا BTP، با دلیل |

نشانه‌ی BTP رایج : کاربر خودش forwarding به ایمیل شخصی گذاشته. باز هم یافته‌ی policy است، ولی حادثه‌ی امنیتی نه.

### B. ‏scope (هدف : تا دقیقه‌ی 45)

| # | سؤال | کجا | اگر «بله» بود |
|---|---|---|---|
| B1 | اولین ورود مشکوک کی بود؟ | ‏sign-in تعاملی و غیرتعاملی، 30 روز | بازه‌ی حادثه عقب می‌رود |
| B2 | ‏ایمیل phishing ورودی چه بود و به چه کسی دیگر رسید؟ | ‏message trace، فصل L1-04 | گیرنده‌های دیگر به scope می‌آیند |
| B3 | ‏IP‌های مهاجم در ورود کاربران دیگر هم هست؟ | ‏rule ‏102840، KQL ‏Q1 و Q2 بدون فیلتر کاربر | ‏mailbox‌های تازه به scope |
| B4 | چه ایمیل‌هایی forward شد یا خوانده شد؟ | ‏message trace، MailItemsAccessed | فهرست داده‌ی افشاشده برای حقوقی |
| B5 | از mailbox ایمیلی فرستاده شده؟ | ‏UAL ‏Send، Sent Items، message trace | گیرنده‌ها باید خبر شوند |
| B6 | روش MFA یا app ‏OAuth تازه اضافه شده؟ | ‏directory audits، oauth2PermissionGrants | ‏persistence؛ گام D5 و D6 لازم است |
| B7 | پرداختی انجام شده یا در صف است؟ | ‏finance | ‏P1 و D8 |

### C. حفظ evidence (قبل از حذف rule‌ها، ولی بدون معطلی)

| # | چه چیزی | چطور | چرا |
|---|---|---|---|
| C1 | ‏inbox rule‌ها، forwarding، permission‌ها | ‏`L2-08-Get-BECTriage.ps1` | با Remove-InboxRule از بین می‌روند. UAL فقط تاریخچه را دارد، نه حالت فعلی |
| C2 | ‏sign-in تعاملی و غیرتعاملی | همان اسکریپت | ‏retention ‏7 روز در Free و 30 روز در P1/P2 |
| C3 | ‏directory audits و روش‌های MFA | همان اسکریپت | بعد از حذف روش MFA، فقط audit می‌ماند |
| C4 | ‏UAL ‏بازه‌ی حادثه | همان اسکریپت | ‏180 روز در Audit Standard، ولی زودتر بگیر |
| C5 | ‏message trace ‏forward‌ها و ایمیل phishing | ‏`Get-MessageTraceV2` (بخش 4 فصل) | ‏trace کوتاه‌مدت است |
| C6 | ‏header و .eml ایمیل phishing و ایمیل جعلی مالی | فصل L1-04 | برای scope و گزارش |

هر فایل با `L2-01-New-EvidenceItem.ps1` ثبت می‌شود (اسکریپت C1 این کار را با `-EvidenceScript` خودش انجام می‌دهد).
قاعده‌ی زمان : اگر forwarding فعال است، C1 تا D3 باید در 30 دقیقه تمام شود. هر دقیقه یعنی ایمیل بیشتر بیرون.

### D. ‏containment (به همین ترتیب)

| # | کار | دستور | راه برگشت |
|---|---|---|---|
| D1 | غیرفعال کردن حساب. در hybrid از AD، بعد sync | ‏DC01 : ‏`Disable-ADAccount -Identity <sam>`؛ سرور Entra Connect : ‏`Start-ADSyncSyncCycle -PolicyType Delta`. فقط cloud : ‏`Update-MgUser -UserId <upn> -AccountEnabled:$false` | ‏`Enable-ADAccount` و sync |
| D2 | باطل کردن session‌ها و refresh token‌ها | ‏`Revoke-MgUserSignInSession -UserId <upn>` | ندارد |
| D3 | حذف inbox rule‌ها و forwarding، بعد از C1 | ‏`Remove-InboxRule -Mailbox <upn> -Identity '<name>' -Confirm:$false`؛ ‏`Set-Mailbox <upn> -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false` | ساخت دوباره از خروجی C1، اگر BTP بود |
| D4 | ‏block ‏IP‌های مهاجم در Conditional Access ‏(named location و policy ‏block) | پورتال Entra یا Graph | حذف named location |
| D5 | حذف روش MFA مهاجم | ‏`Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId <upn> -MicrosoftAuthenticatorAuthenticationMethodId <id>` | کاربر دوباره ثبت می‌کند |
| D6 | لغو grant‌ها و حذف app ‏OAuth مخرب | ‏`Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <id>`؛ غیرفعال کردن service principal | ‏grant دوباره |
| D7 | بستن مسیر سازمانی forwarding که سوءاستفاده شد | ‏`Set-HostedOutboundSpamFilterPolicy -Identity <policy> -AutoForwardingMode Off` (با تأیید lead) | برگرداندن مقدار قبلی از C1 |
| D8 | پرداخت : توقف، تماس با بانک برای recall، اطلاع به طرف حساب واقعی از کانال شناخته‌شده | ‏finance | – |
| D9 | کاربر را به list ‏`l208-contained-users` اضافه کن و manager را restart کن | ‏wazuh، root | حذف خط و restart |

هشدار D1 : در حساب synced، تغییر accountEnabled در cloud با sync بعدی برمی‌گردد یا اصلاً قبول نمی‌شود. منبع حقیقت AD است. (رفتار دقیق را در tenant خودت تست کن؛ بخش 10.4 فصل.)
هشدار D2 : ‏access token‌های صادرشده تا انقضا معتبر می‌مانند : حدود یک ساعت برای کلاینت بدون CAE. سرویس‌های CAE-aware مثل Exchange Online و SharePoint رخدادهای بحرانی مثل غیرفعال شدن حساب و revoke را زودتر اعمال می‌کنند. برای همین D1 قبل از D2 می‌آید.
هشدار D3 : ‏password را این‌جا عوض نکن. reset مال F2 است، بعد از D5. اگر قبل از حذف روش MFA مهاجم reset کنی، مهاجم با MFA خودش و password تازه‌ای که از phishing بعدی می‌گیرد برمی‌گردد. و reset به‌تنهایی app ‏OAuth با refresh token خودش را قطع نمی‌کند.

### E. اثبات containment (هدف : 15 دقیقه بعد از D)

| # | ادعا | اثبات |
|---|---|---|
| E1 | حساب غیرفعال است | ‏`accountEnabled=false` در Graph، و ورودهای مهاجم با خطای 50057 |
| E2 | ‏session‌ها باطل شده‌اند | ‏`signInSessionsValidFromDateTime` بعد از زمان D2 است |
| E3 | ‏rule و forwarding نمانده | ‏`Get-InboxRule -IncludeHidden` خالی از rule‌های مهاجم، `ForwardingSmtpAddress` خالی |
| E4 | ‏SIEM استفاده‌ی دوباره را می‌بیند | ‏rule ‏102827 برای تلاش‌های بعدی alert می‌دهد |
| E5 | هیچ ورود موفق تازه‌ای نیست | ‏`rule.id:102826` بعد از D1 خالی است |
| E6 | ‏forward بیرونی تازه‌ای نرفته | ‏message trace بعد از D3 خالی است |

### F. ‏eradication و recovery

| # | کار | شرط شروع |
|---|---|---|
| F1 | ریشه : کدام ایمیل، کدام صفحه، چه نوع phishing ‏(AiTM، device code، consent) | ‏scope بسته شده |
| F2 | ‏reset ‏password در AD، ثبت دوباره‌ی MFA با حضور IT | ‏D5 و D6 تمام شده |
| F3 | فعال کردن دوباره‌ی حساب | ‏F2 |
| F4 | اطلاع به گیرنده‌های ایمیل‌های جعلی و طرف حساب‌ها، از کانال شناخته‌شده | تأیید حقوقی |
| F5 | پایش تقویت‌شده‌ی 14 روزه | – |
| F6 | ‏hardening : روش MFA مقاوم در برابر phishing برای finance، token protection، محدود کردن forwarding، فعال بودن Audit.Exchange در SIEM | ‏lessons learned |

### G. بستن

| # | کار |
|---|---|
| G1 | ‏timeline نهایی به UTC، با ارجاع به evidence |
| G2 | ‏`L2-01-evidence-verify.py` روی پوشه‌ی case |
| G3 | مدت نگهداری evidence و تاریخ امحا |
| G4 | ‏lessons learned در 5 روز کاری |
| G5 | اصلاح این playbook و بالا بردن نسخه |

## 7. ‏query‌های آماده

‏Wazuh dashboard، ‏Threat Hunting، تب Events. بازه‌ی زمانی را دستی بگذار.

| # | هدف | DQL |
|---|---|---|
| 1 | همه‌ی رخدادهای cloud یک کاربر | `rule.groups:l208 and data.l208.user:"n.jafari@corp.example"` |
| 2 | ‏rule و forwarding‌ها | `rule.groups:inbox_rule or rule.groups:mailbox_forwarding` |
| 3 | همه‌ی رخدادها از IP مهاجم، همه‌ی کاربرها | `data.l208.ip:"198.51.100.23" or data.l208.ip:"203.0.113.77"` |
| 4 | ‏replay توکن و ورود از hosting | `rule.id:(102822 or 102823)` |
| 5 | نقض containment | `rule.groups:containment_check and data.l208.user:"n.jafari@corp.example"` |

## 8. ارتباط

| کی | به چه کسی | چطور | قالب |
|---|---|---|---|
| اعلام حادثه | ‏incident lead، مدیر IT، مدیر مالی | تلفن | ‏`L2-01-comms-templates.md` قالب 1 |
| فوری، اگر پرداخت در کار است | ‏finance و بانک | تلفن | – |
| هر 30 دقیقه برای P1 | همان گیرنده‌ها | ‏ticket و پیام | قالب 2 |
| بعد از B4 | حقوقی | تلفن | قالب 3، با فهرست داده‌ی افشاشده |
| بعد از F4 | طرف حساب‌ها | تلفن به شماره‌ی قرارداد، نه شماره‌ی داخل ایمیل | متن را حقوقی تأیید می‌کند |

با کاربر صاحب mailbox هرگز از email یا Teams همان حساب حرف نزن.

## 9. معیار پایان

1. راه ورود مهاجم معلوم است، یا مکتوب شده که معلوم نشد و چرا.
2. هیچ rule، forwarding، روش MFA یا grant ‏OAuth مهاجم نمانده (E3، D5، D6 با شاهد).
3. فهرست ایمیل‌های افشاشده و ارسال‌شده کامل است و حقوقی آن را دیده.
4. هیچ alert ‏`containment_check` در 14 روز پایش نیامده.
5. ‏evidence ‏verify شده و lessons learned مالک و تاریخ دارد.

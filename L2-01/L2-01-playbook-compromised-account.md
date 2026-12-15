# L2-01 : Playbook PB-01, compromised domain user account

> ‏playbook پاسخ به یک نوع حادثه : استفاده‌ی موفق و غیرمجاز از حساب یک کاربر دامنه روی یک host.
> نسخه‌ی سند : 1.0. تاریخ : 2027-01-12. مالک : incident lead. بازبینی بعدی : بعد از هر بار اجرا، و حداکثر هر 6 ماه.
> محیط : lab ‏corp.internal از فصل L1-03. برای مشتری، نام‌ها، آدرس‌ها، نقش‌ها و اختیارها را عوض کن.
> چارچوب : NIST SP 800-61r3 و CSF 2.0. کنار هر گام، Subcategory مربوط آمده.
> ‏ATT&CK ‏v20.1 : ‏T1110 ‏(Brute Force)، T1078.002 ‏(Valid Accounts: Domain Accounts)، T1021.002 ‏(SMB/Windows Admin Shares).
> طبقه‌بندی : محرمانه. این سند روش containment سازمان را نشان می‌دهد.
> نمونه‌ی اجراشده‌ی این playbook در بخش 3 فصل L2-01 است (حادثه‌ی INC-2027-001).

## 1. دامنه‌ی playbook

این playbook برای این وضعیت است : یک حساب کاربر عادی دامنه با credential معتبر از منبعی غیرمنتظره استفاده شده.
این playbook برای این‌ها نیست : حساب privileged ‏(Domain Admin، حساب سرویس با دسترسی به DC)، نشانه‌ی ransomware، یا بیش از سه host درگیر.
در آن حالت‌ها : severity را P1 کن، incident lead را با تلفن خبر کن و به playbook حادثه‌ی بزرگ برو (L3-09).

## 2. شروع (trigger)

| # | ‏trigger | منبع |
|---|---|---|
| 1 | ‏alert ‏101210 : ‏logon موفق بعد از چند شکست | ‏Wazuh، rule ‏L1-02 |
| 2 | ‏4624 با logon type 3 یا 10 از segment غیرمنتظره، مثلاً 10.10.99.0/24 | ‏Wazuh، Threat Hunting |
| 3 | گزارش کاربر : «من این کار را نکرده‌ام»، قفل شدن مکرر حساب، prompt ناخواسته‌ی MFA | ‏service desk |
| 4 | ‏credential کاربر در یک صفحه‌ی phishing وارد شده | ‏ticket ‏phishing ‏(L1-04) |

## 3. نقش‌ها و اختیارها

| نقش | در lab | اختیار بدون تأیید | نیاز به تأیید incident lead |
|---|---|---|---|
| ‏Tier 1 analyst | ‏`s.karimi` | باز کردن ticket، جمع کردن log، escalate | هر تغییر روی host یا حساب |
| ‏Tier 2 analyst، handler | ‏`b.tehrani` | غیرفعال کردن حساب کاربر عادی، بستن session، block یک IP روی MikroTik | ‏isolate کردن سرور، reset حساب سرویس |
| ‏incident lead | ‏`b.tehrani` در lab (یک نفر، دو نقش) | اعلام حادثه، تعیین severity، تصمیم contain یا observe | – |
| مالک دارایی | مدیر واحد کاربر | – | تأیید اثر کسب‌وکاری قطع دسترسی |
| ‏IT operations | ‏`t0.admin` | اجرای درخواست containment طبق OLA | – |
| مدیریت، حقوقی | بیرون از lab | – | تصمیم اطلاع‌رسانی بیرونی |

قاعده : هر اقدام containment در ticket نوشته می‌شود، با زمان UTC، نام اجراکننده و راه برگشت.

## 4. ‏severity

از ماتریس فصل L1-01 بخش 2.9 استفاده کن. نقطه‌ی شروع P2 است.

| شرط | ‏severity |
|---|---|
| حساب کاربر عادی، یک host عادی، بدون نشانه‌ی اجرای کد | P2 |
| نشانه‌ی اجرای کد، persistence، یا حرکت به host دوم | ‏P2، با بازبینی هر 30 دقیقه |
| حساب privileged، سرور، DC، یا داده‌ی شخصی و مالی درگیر | P1 |
| بیش از سه حساب یا سه host | ‏P1 و playbook حادثه‌ی بزرگ |

## 5. جریان کار

```mermaid
flowchart TD
  T["trigger"] --> A["A : تأیید و اعلام<br/>DE.AE، RS.MA-02"]
  A -->|"false positive یا BTP"| X["بستن ticket با شاهد"]
  A -->|"true positive"| D["اعلام حادثه، شماره‌ی INC<br/>DE.AE-08، RS.MA-01"]
  D --> S["B : scope و severity<br/>RS.MA-03، RS.AN-03، RS.AN-08"]
  S --> E["C : حفظ evidence به ترتیب volatility<br/>RS.AN-06، RS.AN-07"]
  E --> Q{"contain یا observe؟"}
  Q -->|"contain"| C["D : containment<br/>RS.MI-01"]
  Q -->|"observe، با تأیید و سقف زمان"| O["پایش فعال، trigger‌های توقف"]
  O --> C
  C --> V["E : اثبات containment<br/>rule‌های 102100 تا 102110"]
  V --> R["F : eradication و recovery<br/>RS.MI-02، RS.MA-05، RC.RP"]
  R --> L["G : بستن و lessons learned<br/>RC.RP-06، ID.IM"]
```

## 6. گام‌ها

### A. تأیید (هدف : 15 دقیقه)

| # | کار | کجا | خروجی در ticket |
|---|---|---|---|
| A1 | ‏alert خام را بخوان : حساب، host مقصد، IP مبدأ، logon type، بسته‌ی احراز هویت | ‏Wazuh، Threat Hunting، تب JSON | شش فیلد |
| A2 | شکست‌های قبل از موفقیت را بشمار | ‏DQL بخش 7، ردیف 1 | تعداد، بازه، الگو |
| A3 | یک منبع مستقل پیدا کن : log ‏MikroTik یا Zeek | ‏DQL بخش 7، ردیف 3 | یک خط شاهد |
| A4 | با کاربر از کانال جدا تماس بگیر (تلفن، نه email) | – | «من بودم» یا «من نبودم»، با زمان تماس |
| A5 | ‏change و تست ثبت‌شده را چک کن | تقویم change | هست یا نیست |
| A6 | ‏verdict : ‏TP، FP یا BTP | – | ‏verdict با دلیل |

اگر TP است : incident lead حادثه را اعلام می‌کند و شماره‌ی `INC-<سال>-<شماره>` می‌دهد. از این لحظه evidence log باز است.

### B. ‏scope و severity (هدف : تا دقیقه‌ی 30)

| # | سؤال | کجا | اگر جواب «بله» بود |
|---|---|---|---|
| B1 | این حساب در 30 روز گذشته از همین منبع یا منبع ناشناس دیگر استفاده شده؟ | ‏DQL بخش 7، ردیف 2 | بازه‌ی حادثه عقب می‌رود |
| B2 | این حساب روی host دیگری هم logon موفق داشته؟ | ‏DQL بخش 7، ردیف 2، بدون فیلتر agent | ‏host‌های تازه به scope اضافه می‌شوند |
| B3 | همان منبع حساب‌های دیگری را هم امتحان کرده؟ | ‏DQL بخش 7، ردیف 4 | احتمال password spraying؛ حساب‌های موفق اضافه می‌شوند |
| B4 | در session مهاجم process ای ساخته شده؟ (Sysmon 1 یا 4688 با همان LogonId) | ‏DQL بخش 7، ردیف 5 | ‏host ‏compromise شده؛ گام D4 لازم است |
| B5 | حساب عضو گروه privileged است یا روی سرور حق دارد؟ | ‏DC01، `Get-ADUser ... -Properties MemberOf` | ‏P1 |
| B6 | به share یا داده‌ی حساس دسترسی شده؟ (5140 و 5145 اگر audit فعال است) | ‏DQL بخش 7، ردیف 6 | مدیریت و حقوقی خبردار می‌شوند |

### C. حفظ evidence (قبل از هر تغییر روی host)

ترتیب از فرّارترین به پایدارترین. هر قلم با `L2-01-New-EvidenceItem.ps1` ثبت می‌شود.

| # | چه چیزی | چطور | چرا این ترتیب |
|---|---|---|---|
| C1 | حافظه و وضعیت کامل VM | ‏Proxmox host : ‏`qm snapshot 122 post_L201_<تاریخ> --vmstate 1` | از بیرون guest گرفته می‌شود و چیزی روی host مشکوک اجرا نمی‌کند |
| C2 | ‏session‌ها و اتصال‌های زنده | ‏`Get-SmbSession`، `Get-NetTCPConnection`، `quser` با remoting | با بستن session یا reboot از بین می‌رود |
| C3 | ‏process‌ها | ‏`Get-CimInstance Win32_Process` | با reboot از بین می‌رود |
| C4 | ‏export ‏Security و Sysmon از host | ‏`wevtutil epl` | ‏log محلی ممکن است بچرخد یا پاک شود |
| C5 | ‏alert و event‌های Wazuh در بازه‌ی حادثه | ‏export ‏JSON از dashboard | ‏retention ‏SIEM محدود است |
| C6 | ‏log ‏MikroTik و PCAP یا Zeek از SO | ‏`/log print`، Hunt و PCAP | ‏buffer ‏router کوچک است |

در محیط فیزیکی یا بدون دسترسی به hypervisor : C1 با ابزار memory acquisition روی خود host انجام می‌شود. روش و دام‌هایش در L2-03 است.

### D. ‏containment

اول جدول تصمیم بخش 2.11 فصل را پر کن. پیش‌فرض این playbook ‏contain است.

| # | کار | دستور | راه برگشت |
|---|---|---|---|
| D1 | غیرفعال کردن حساب | ‏DC01 : ‏`Disable-ADAccount -Identity <user>` | `Enable-ADAccount` |
| D2 | بستن session‌های باز حساب روی host | ‏host : ‏`Get-SmbSession \| Where-Object ClientUserName -eq 'CORP\<user>' \| Close-SmbSession -Force` | ندارد؛ کاربر دوباره وصل می‌شود |
| D3 | ‏block منبع روی MikroTik با log | ‏`/ip firewall filter add chain=forward src-address=<IP> action=drop log=yes log-prefix="<INC>" place-before=0 comment="<INC> containment"` | ‏`/ip firewall filter remove [find comment="<INC> containment"]` |
| D4 | فقط اگر B4 «بله» بود : isolate کردن host از hypervisor | ‏Proxmox host : قطع link کارت شبکه‌ی VM (بخش 3.8 فصل) | وصل کردن دوباره‌ی link |
| D5 | حساب را به list ‏`l201-contained-accounts` اضافه کن و manager را restart کن | ‏wazuh، root | حذف خط و restart |

هشدار : ‏D1 ‏session‌ها و service ticket‌های موجود را نمی‌کشد. برای همین D2 جدا آمده.
هشدار : reset ‏password در این مرحله نه. reset مال گام F است، بعد از این‌که بدانی credential از کجا لو رفته.
نمادهای `\|` در جدول فقط برای Markdown است. در shell خود `|` را بنویس.

### E. اثبات containment (هدف : 15 دقیقه بعد از D)

| # | ادعا | اثبات |
|---|---|---|
| E1 | حساب غیرفعال است | ‏`Get-ADUser <user> -Properties Enabled` مقدار `False` می‌دهد، و event ‏4725 روی DC01 هست |
| E2 | ‏session باز نمانده | ‏`Get-SmbSession` برای آن حساب خالی است |
| E3 | منبع به LAN نمی‌رسد | شمارنده‌ی rule ‏drop روی MikroTik بالا می‌رود، یا تست از منبع شکست می‌خورد |
| E4 | ‏SIEM استفاده‌ی دوباره را می‌بیند | یک تلاش آزمایشی با همان حساب، alert ‏102101 می‌دهد |
| E5 | هیچ logon موفق تازه‌ای با حساب نیست | ‏`rule.id:102100` در بازه‌ی بعد از D1 خالی است |

### F. ‏eradication و recovery

| # | کار | شرط شروع (RS.MA-05) |
|---|---|---|
| F1 | پیدا کردن راه لو رفتن credential : ‏phishing، reuse، حدس، بدافزار روی host | ‏scope بسته شده |
| F2 | ‏reset ‏password با کانال جدا، و `ChangePasswordAtLogon` | ‏F1 جواب دارد، یا تصمیم مکتوب که بدون جواب جلو می‌رویم |
| F3 | بازبینی چیزهایی که حساب می‌توانسته عوض کند : ‏mailbox rule، scheduled task، کلید SSH، token‌های ذخیره‌شده | – |
| F4 | فعال کردن دوباره‌ی حساب | ‏F2 و F3 تمام شده |
| F5 | پایش تقویت‌شده‌ی 14 روزه : حساب در list می‌ماند تا روز آخر، بعد حذف می‌شود | – |
| F6 | برداشتن block شبکه، فقط اگر منبع یک دارایی مشروع بوده و پاک شده | تأیید incident lead |

### G. بستن

| # | کار |
|---|---|
| G1 | ‏timeline نهایی در ticket، به UTC |
| G2 | ‏`L2-01-evidence-verify.py` روی پوشه‌ی case؛ خروجی به ticket ضمیمه می‌شود |
| G3 | مدت نگهداری evidence و تاریخ امحا مشخص می‌شود |
| G4 | جلسه‌ی lessons learned در 5 روز کاری : چه چیزی دیر دیده شد، کدام گام playbook کار نکرد، کدام detection کم بود |
| G5 | اصلاح این playbook و بالا بردن نسخه |

## 7. ‏query‌های آماده

همه در Wazuh dashboard، ‏Threat Hunting، تب Events. بازه‌ی زمانی را دستی بگذار.

| # | هدف | DQL |
|---|---|---|
| 1 | شکست‌های حساب از یک منبع | `data.win.system.eventID:4625 and data.win.eventdata.targetUserName:s.rahimi and data.win.eventdata.ipAddress:10.10.99.5` |
| 2 | ‏logon‌های موفق حساب، همه‌ی host‌ها | `data.win.system.eventID:4624 and data.win.eventdata.targetUserName:s.rahimi and data.win.eventdata.logonType:(3 or 10)` |
| 3 | شاهد مستقل از router | `full_log:"10.10.99.5" and full_log:"10.10.10.22\:445"` |
| 4 | حساب‌های دیگر از همان منبع | `data.win.system.eventID:(4624 or 4625) and data.win.eventdata.ipAddress:10.10.99.5` |
| 5 | ‏process در session مهاجم | `agent.name:WS02 and data.win.system.eventID:1 and data.win.eventdata.logonId:0x1a3f9c2` |
| 6 | دسترسی به share | `agent.name:WS02 and data.win.system.eventID:(5140 or 5145) and data.win.eventdata.ipAddress:10.10.99.5` |
| 7 | نقض containment | `rule.groups:containment_check` |

ردیف 3 : escape کردن `:` در DQL به نسخه بستگی دارد. اگر خطا داد، دو عبارت جدا با `and` بنویس.
ردیف 6 : فقط وقتی جواب می‌دهد که audit ‏File Share فعال باشد. خالی بودن نتیجه بدون آن audit چیزی را ثابت نمی‌کند.

## 8. ارتباط

| کی | به چه کسی | چطور | قالب |
|---|---|---|---|
| اعلام حادثه | ‏incident lead، مدیر IT | تلفن برای P1، پیام و ticket برای P2 | ‏`L2-01-comms-templates.md` قالب 1 |
| هر 60 دقیقه برای P2، هر 30 دقیقه برای P1 | همان گیرنده‌ها | ‏ticket و پیام | قالب 2 |
| قبل از D1 | مدیر واحد کاربر | تلفن | یک جمله : چه چیزی قطع می‌شود و تا کی |
| اگر B6 «بله» بود | مدیریت و حقوقی | تلفن | قالب 3 |
| بستن | همه‌ی گیرنده‌های قبلی | ticket | قالب 4 |

با کاربر صاحب حساب فقط از تلفن یا حضوری حرف بزن. email و چت همان حساب ممکن است در دست مهاجم باشد.

## 9. معیار پایان

حادثه وقتی بسته می‌شود که همه‌ی این‌ها برقرار باشد :

1. راه لو رفتن credential معلوم است، یا مکتوب شده که معلوم نشد و چرا.
2. هیچ alert ‏`containment_check` در 14 روز پایش نیامده.
3. ‏evidence ‏verify شده و مدت نگهداری‌اش ثبت است.
4. ‏lessons learned نوشته شده و هر اقدام یک مالک و یک تاریخ دارد.

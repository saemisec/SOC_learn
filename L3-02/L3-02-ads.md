# ‏ADS‌های فصل L3-02

> شش ADS برای detection‌های DE-2027-001 تا DE-2027-006، با قالب `L3-02-ads-template.md` (چارچوب ADS ‏Palantir).
> ‏rule‌ها : `L3-02-sigma-rules.yml` و `L3-02-wazuh-rules.xml`. test event‌ها : `L3-02-test-events.jsonl`. وضعیت : `L3-02-detection-inventory.csv`.
> ‏ATT&CK v20.1. Wazuh 4.14.11، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 و Server 2022، Ubuntu 24.04.
> نمونه‌ها و نتیجه‌های validation ساختگی‌اند و با بخش 3 فصل سازگارند. اولین اجرا در lab خودت validation واقعی است.
> محرمانه در محیط مشتری : ADS نقطه‌های کور مشتری را فهرست می‌کند. با همان سطح حفاظت evidence نگهش دار.

---

## DE-2027-001

‏**Credential hive saved with reg.exe**

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-08 |
| ‏Sigma id | ‏3f6c2a91-7d4e-4b1a-9c55-0e8b2d7a4f10 |
| ‏rule‌های Wazuh | 103201 (level 12) |
| ‏severity و confidence | ‏high و high |
| مالک و بازبین | ‏detection engineering (خودت)، بازبین : همکار lab یا خودت با فاصله‌ی یک روز |
| آخرین validation | 2027-04-08، بازبینی بعدی 2027-07-08 |

### 1. Goal

ذخیره‌ی hive‌های SAM، SYSTEM یا SECURITY با `reg.exe` را ببینیم.
با SAM و SYSTEM، hash حساب‌های محلی offline استخراج می‌شود. با SECURITY و SYSTEM، LSA secret‌ها و cached credential‌های دامنه.

### 2. Categorization

‏TA0006 Credential Access، T1003.002 OS Credential Dumping: Security Account Manager، ATT&CK v20.1.

### 3. Strategy Abstract

- داده : Sysmon 1 روی همه‌ی hostهای ویندوز.
- شرط : `OriginalFileName` برابر `reg.exe` (rename را می‌گیرد)، فعل `save` یا `export`، و یکی از سه hive که بلافاصله بعدش فاصله یا کوتیشن است.
- کاهش FP : شرط «فاصله یا کوتیشن بعد از نام hive» زیرکلیدها مثل `hklm\system\currentcontrolset\...` را بیرون می‌گذارد.

### 4. Technical Context

‏`reg save HKLM\SAM <file>` یک کپی از hive روی دیسک می‌سازد. نیاز به admin و privilege ‏backup دارد.
مهاجم معمولاً SAM و SYSTEM را پشت هم ذخیره می‌کند و بعد فایل‌ها را بیرون می‌برد یا با ابزار offline می‌خواند.
در event به `CommandLine`، `User`، `ParentImage` و `IntegrityLevel` نگاه کن. integrity ‏High یا System انتظار می‌رود.
فایل خروجی را با Sysmon 11 روی همان host در همان ثانیه پیدا کن.

### 5. Blind Spots and Assumptions

- کپی از Volume Shadow Copy (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy...`) یا با `esentutl` و `robocopy /B` : reg.exe در کار نیست.
- خواندن مستقیم از حافظه یا registry با API (ابزارهایی مثل secretsdump از راه دور با سرویس RemoteRegistry) : روی host هدف Sysmon 1 از reg.exe ساخته نمی‌شود.
- نام hive با `\` انتهایی (`hklm\sam\`) یا با متغیر و escape‌های cmd : match نمی‌شود.
- فرض : Sysmon روی همه‌ی hostها هست و command line کامل ثبت می‌شود (L1-03).

### 6. False Positives

در backtest چهارده‌روزه (2027-03-22 08:00 تا 2027-04-05 08:00) صفر hit.
نرم‌افزار backup یا imaging ممکن است SYSTEM را ذخیره کند. در lab چنین چیزی نیست. در مشتری با parent، حساب و change ticket بسنج. allowlist ندارد.

### 7. Validation

- ‏`L3-02-Invoke-DetectionTests.ps1 -Action D1 -Mode Both` روی WS02 با CORP\it.admin ‏elevated.
- test event‌ها : DE001-TP-01، DE001-TP-02 (حروف بزرگ، برای گرفتن تله‌ی case در backtest)، DE001-BN-01، DE001-BN-02.
- نتیجه‌ی 2027-04-08 : چهار از چهار PASS در logtest؛ alert ‏103201 در Threat Hunting ساعت 14:02:11.

### 8. Priority

‏severity بالا : موفقیتش یعنی credential در دست مهاجم. confidence بالا : رفتار عادی تقریباً هیچ‌وقت این شکل را ندارد.
‏Wazuh level 12، Sigma level ‏high. روی DC01 ‏SAM فقط حساب DSRM را دارد؛ اولویت همان است، ولی SECURITY روی DC01 را حادثه‌ی Tier 0 بدان.

### 9. Response

1. ‏host، کاربر، LogonId و parent را ثبت کن. این کار تغییری در host نمی‌دهد.
2. ‏Sysmon 11 در همان دقیقه : فایل خروجی کجاست؟ هنوز هست؟
3. ‏LogonId را در 4624 دنبال کن : logon از کجا آمده؟ interactive یا type 3؟
4. ‏Sysmon 3 و Zeek در ده دقیقه‌ی بعد : فایل بیرون رفته؟
5. اگر change ticket نیست : escalate به IR طبق L2-01. فرض کن hash‌های محلی لو رفته‌اند؛ password ‏admin محلی همه‌ی hostهای هم‌image را چک کن (LAPS؟).

### 10. Additional Resources

‏attack.mitre.org/techniques/T1003/002 ؛ L3-02 بخش 3.5 ؛ BASE-01 (registry و hive‌ها).

---

## DE-2027-002

‏**Microsoft Defender exclusion added**

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-08 |
| ‏Sigma id | ‏8b1d4e07-2c39-4f6a-a1e2-5d9c7b3f6a21 و 1c7e9a52-6f04-4d8b-b3a9-2e6f0c8d4b32 |
| ‏rule‌های Wazuh | ‏103202 (level 12)، 103203 (level 14، exclusion گسترده) |
| ‏severity و confidence | ‏high و high |
| آخرین validation | 2027-04-08، بازبینی بعدی 2027-07-08 |

### 1. Goal

اضافه شدن exclusion به Defender را ببینیم، چه از PowerShell، چه از GPO، چه با نوشتن مستقیم registry.
مهاجم قبل از گذاشتن payload، جای آن را از دید antivirus بیرون می‌برد.

### 2. Categorization

‏TA0112 Defense Impairment، T1685 Disable or Modify Tools، ATT&CK v20.1. (تا v18 این رفتار T1562.001 زیر Defense Evasion بود.)

### 3. Strategy Abstract

- داده : Defender/Operational ‏5007 (configuration changed)، که از L1-05 در گروه `windows` جمع می‌شود.
- شرط : `New value` یک کلید زیر `...\Windows Defender\Exclusions\Paths|Extensions|Processes|IpAddresses\` است، local یا Policies.
- فرزند 103203 : ریشه‌ی درایو، پوشه‌های قابل‌نوشتن کاربر، یا پسوندهای اجرایی.
- چرا 5007 و نه فقط 4103 ‏(L1-07 rule 101733) : 5007 مستقل از راه تغییر است. 4103 فقط PowerShell را می‌بیند.

### 4. Technical Context

‏`Add-MpPreference -ExclusionPath C:\X` مقدار `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\X` را می‌سازد و Defender ‏5007 می‌نویسد.
متن پیام : `Old value:` و `New value:`. ‏exclusion تازه یعنی `Old value` خالی و `New value` پر.
حذف exclusion برعکس است. rule فعلی حذف را نمی‌گیرد.

### 5. Blind Spots and Assumptions

- ‏Defender خاموش یا جایگزین با AV دیگر : 5007 وجود ندارد.
- دستگاه‌های مدیریت‌شده با MDE : Microsoft در MC1227621 (2026) اعلام کرد مقدار قابل‌خواندن exclusion دیگر در registry محلی ذخیره نمی‌شود. اثرش روی متن 5007 را تأیید نکرده‌ام.
- مهاجمی که اول logging ‏Defender/Operational یا agent را از کار می‌اندازد. سکوت منبع را L1-02 ‏(silence check) می‌گیرد، نه این rule.
- فرض : field ‏`win.system.message` در Wazuh متن کامل پیام را دارد. نام field تجزیه‌شده‌ی «New Value» تأیید نشده، پس rule روی message است.

### 6. False Positives

‏exclusion‌های مستند (SQL Server، backup) که با GPO یا Intune می‌آیند. در lab هیچ‌کدام نیست.
تصمیم : allowlist در rule نمی‌گذاریم. هر exclusion باید change ticket داشته باشد و Tier 1 alert را با ticket می‌بندد (BTP). اگر تعداد زیاد شد، allowlist دقیق مسیر با مالک و انقضا.

### 7. Validation

- ‏`-Action D2 -Mode Both` روی WS02. exclusion‌ها در `finally` حذف می‌شوند.
- test event‌ها : DE002-TP-01 ‏(103202)، DE002-TP-02 ‏(103203)، DE002-BN-01 (5007 دیگر).
- نتیجه‌ی 2027-04-08 : سه از سه PASS.

### 8. Priority

‏103202 : level 12. ‏103203 : level 14، چون exclusion گسترده تقریباً همیشه آماده‌سازی payload است.
روی DC01 یک پله بالاتر در صف.

### 9. Response

1. مسیر exclusion را از پیام بخوان. با `Get-MpPreference` روی host (فقط خواندن) تأیید کن هنوز هست.
2. چه کسی؟ 4103 و 4104 همان دقیقه (101733)، یا Sysmon 13 روی کلید Policies.
3. داخل مسیر exclude‌شده چه فایل‌هایی از آن لحظه نوشته شده؟ Sysmon 11 و 1 با `TargetFilename` یا `Image` زیر همان مسیر.
4. بدون ticket : IR. exclusion را IR حذف می‌کند، نه Tier 1، تا evidence و زمان‌ها حفظ شوند.

### 10. Additional Resources

‏attack.mitre.org/techniques/T1685 ؛ Microsoft Learn، exclusion‌های Defender ؛ پیام MC1227621 ؛ SigmaHQ «Windows Defender Exclusions Added» (برای مقایسه) ؛ L1-07 rule 101733.

---

## DE-2027-003

‏**Linux account added to sudo/admin/wheel**

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-08 |
| ‏Sigma id | ‏5e2b8c13-9a7d-4c60-8f41-7b0d3e6a9c43 |
| ‏rule‌های Wazuh | ‏103210 (level 10)، 103211 (حذف، level 3) |
| ‏severity و confidence | ‏medium و medium |
| آخرین validation | 2027-04-08، بازبینی بعدی 2027-07-08 |

### 1. Goal

اضافه شدن یک حساب به گروه‌های admin لینوکس (`sudo` در Ubuntu، `wheel` در خانواده‌ی RHEL، `admin` قدیمی) را ببینیم.

### 2. Categorization

‏TA0003 Persistence و TA0004 Privilege Escalation، T1098.007 Account Manipulation: Additional Local or Domain Groups، ATT&CK v20.1.

### 3. Strategy Abstract

- داده : auditd با key ‏`base02_exec` روی هر execve ‏(BASE-02)، از SRV-LNX01.
- شرط : `exe` یکی از usermod، gpasswd یا adduser، و یکی از argument‌ها sudo، admin یا wheel (تنها یا در فهرست کاما).
- فرزند 103211 : `gpasswd -d` (حذف) را به level 3 برمی‌گرداند.
- Sigma ‏backend ‏Wazuh ندارد. ترجمه دستی است و منطق آرگومان روی full log است.

### 4. Technical Context

‏`usermod -aG sudo bob` یا `gpasswd -a bob sudo` فایل `/etc/group` و `/etc/gshadow` را عوض می‌کند.
‏auditd برای هر execve یک SYSCALL و یک EXECVE می‌نویسد. Wazuh این record‌ها را یک event می‌کند.
در alert به `audit.auid` (کاربر واقعی پشت sudo) نگاه کن، نه به `uid` که 0 است.

### 5. Blind Spots and Assumptions

- ویرایش مستقیم `/etc/group` با vi یا sed : execve ‏usermod در کار نیست. watch روی `/etc/group` لازم است (پیشنهاد در بخش 10).
- ‏`adduser` اسکریپت perl است؛ exe در SYSCALL ‏`/usr/bin/perl` است، نه adduser. خود adduser را نمی‌گیرد، ولی adduser برای عضویت usermod یا gpasswd را صدا می‌زند و آن گرفته می‌شود (رفتار دقیق نسخه‌ی Ubuntu 24.04 تأیید نشده).
- ‏argument با فاصله یا کاراکتر خاص hex نوشته می‌شود و regex آن را نمی‌بیند. نام گروه معمولاً این مشکل را ندارد.
- ‏sudo از راه فایل `/etc/sudoers.d/` بدون گروه : BASE-02 rule ‏sudoers آن را دارد.
- فرض : `BASE-02-audit.rules` بارگذاری شده و 100200 در lab level 3 است. اگر در production 100200 را 0 کنی، فرزندان باز کار می‌کنند.

### 6. False Positives

‏provisioning با Ansible یا cloud-init. backtest : یک hit در 2027-03-25، افزودن `analyst` به sudo با CHG-2027-024. verdict : benign true positive.
تصمیم : allowlist حساب نداریم. افزودن به گروه admin کم‌تکرار است و هر بار ticket می‌خواهد.

### 7. Validation

- ‏`sudo bash L3-02-detection-tests-linux.sh tp`، سپس `benign`، سپس `cleanup` روی SRV-LNX01.
- test event‌ها : DE003-TP-01، DE003-TP-02، DE003-BN-01، DE003-BN-02.
- نتیجه‌ی 2027-04-08 : چهار از چهار PASS.

### 8. Priority

‏level 10، Sigma ‏medium. confidence متوسط، چون کار عادی admin هم همین شکل را دارد و فقط ticket فرقشان را می‌گوید.

### 9. Response

1. ‏`audit.auid` و session (`ses`) را بخوان. چه کسی پشت sudo بود؟
2. ‏`ausearch --session <ses> -i` روی SRV-LNX01 : بقیه‌ی کارهای همان session.
3. حساب اضافه‌شده تازه است؟ `useradd` قبلش؟ کلید SSH تازه (BASE-02 rule ‏authorized_keys)؟
4. بدون ticket : IR. حساب را IR غیرفعال می‌کند (`usermod --expiredate 1`، BASE-02).

### 10. Additional Resources

‏attack.mitre.org/techniques/T1098/007 ؛ BASE-02 (auditd و rule‌های 100200) ؛ L3-02 بخش 3.7.

---

## DE-2027-004

‏**Remote Desktop enabled through the registry**

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-08 |
| ‏Sigma id | ‏9d4a6f28-3b1e-4a7c-9e05-6c2f8b0d1a54 |
| ‏rule‌های Wazuh | ‏103220 و 103221 (level 10) |
| ‏severity و confidence | ‏medium و medium |
| آخرین validation | 2027-04-08، بازبینی بعدی 2027-07-08 |

### 1. Goal

روشن شدن RDP روی یک host با نوشتن registry را ببینیم. در corp.internal ‏RDP روی workstation فقط با GPO مدیریت می‌شود (فرض این فصل).

### 2. Categorization

‏TA0008 Lateral Movement، T1021.001 Remote Services: Remote Desktop Protocol، ATT&CK v20.1. خود نوشتن registry ‏T1112 است؛ tactic آن بعد از تقسیم v19 را تأیید نکرده‌ام.

### 3. Strategy Abstract

- داده : Sysmon 13 ‏(registry value set).
- شرط : `fDenyTSConnections` برابر `DWORD (0x00000000)`، در کلید Terminal Server، یا در کلید Policies توسط هر process غیر از svchost.
- کاهش FP : نوشتن کلید Policies توسط Group Policy client ‏(svchost) حذف شده.

### 4. Technical Context

مقدار 1 یعنی RDP بسته، 0 یعنی باز. مهاجم برای دسترسی تعاملی پایدار آن را 0 می‌کند و معمولاً firewall را هم باز می‌کند.
در event : `Image` (چه کسی نوشت)، `User`، `TargetObject` و `Details`.

### 5. Blind Spots and Assumptions

- فرض مهم : config ‏sysmon-modular این کلید را log می‌کند. قبل از production با `Sysmon64.exe -c | Select-String 'Terminal Server'` روی WS02 چک شد (بخش 3.8). اگر نبود، rule کور است.
- باز کردن RDP با WMI ‏(`Win32_TerminalServiceSetting.SetAllowTSConnections`) هم در نهایت همین مقدار را می‌نویسد، با Image ‏WmiPrvSE؛ گرفته می‌شود. تأیید در lab نشده.
- ‏RDP از قبل باز : rule چیزی نمی‌بیند. logon type 10 ‏(4624) را detection دیگری باید ببیند.
- ‏firewall rule ‏RDP جداست (T1686 در v20.1). این‌جا پوشش داده نشده.

### 6. False Positives

‏admin که با System Properties ‏(SystemPropertiesRemote.exe) روی یک سرور RDP را باز می‌کند. باید ticket داشته باشد. backtest : صفر.

### 7. Validation

- ‏`-Action D4 -Mode Both` روی WS02. مقدار اصلی ذخیره و برگردانده می‌شود. firewall دست نمی‌خورد.
- test event‌ها : DE004-TP-01، DE004-TP-02، DE004-BN-01، DE004-BN-02.
- نتیجه‌ی 2027-04-08 : چهار از چهار PASS در logtest. در live، BN-01 فقط اگر GPO مقدار را بنویسد تولید می‌شود؛ در lab فقط logtest.

### 8. Priority

‏level 10. روی DC01 یک پله بالاتر : باز شدن RDP روی Tier 0 بدون ticket.

### 9. Response

1. ‏Image و User و parent ‏Image (Sysmon 1 با همان ProcessGuid).
2. ‏firewall : 4946 یا 4947 و Sysmon 1 برای `netsh advfirewall` در همان بازه.
3. ‏4624 type 10 روی همان host از آن لحظه به بعد : کسی وصل شده؟ از کجا؟
4. بدون ticket : IR. مقدار را IR برمی‌گرداند.

### 10. Additional Resources

‏attack.mitre.org/techniques/T1021/001 ؛ L3-02 بخش 3.8.

---

## DE-2027-005

‏**Process memory dump via comsvcs.dll**

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-08 |
| ‏Sigma id | ‏2a8f5c34-7e6b-4d19-b2c8-0f3e9a1d7b65 |
| ‏rule‌های Wazuh | 103230 (level 13) |
| ‏severity و confidence | ‏high و high |
| آخرین validation | 2027-04-08، بازبینی بعدی 2027-07-08 |

### 1. Goal

‏dump حافظه‌ی یک process با export ‏MiniDump در `comsvcs.dll` را ببینیم. هدف معمول مهاجم LSASS است.

### 2. Categorization

‏TA0006 Credential Access، T1003.001 OS Credential Dumping: LSASS Memory، ATT&CK v20.1.

### 3. Strategy Abstract

- داده : Sysmon 1.
- شرط : `OriginalFileName` برابر rundll32، و command line شامل comsvcs و بعدش MiniDump یا ordinal 24 (با `+`، صفرهای اول، یا مکمل دو 32 بیتی).
- مکمل : rule‌های Sysmon 10 روی lsass در L2-06 هدف را نشان می‌دهند. این rule ابزار را نشان می‌دهد.

### 4. Technical Context

شکل کلاسیک : `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> <file> full`.
‏PID در command line هست، ولی نام process نیست. PID را با Sysmon 1 قبلی همان host به Image برگردان.
‏dump ‏LSASS یعنی credential همه‌ی کاربرانی که روی آن host session دارند.

### 5. Blind Spots and Assumptions

- کپی comsvcs.dll با نام دیگر : رشته‌ی comsvcs در command line نیست. Sysmon 7 (image load) یا Sysmon 10 لازم است.
- ابزارهای دیگر dump (procdump، Task Manager، API مستقیم) : این rule نمی‌گیرد. L2-06 ‏(Sysmon 10) پوشش جزئی دارد.
- ‏rundll32 با نام دیگر : OriginalFileName آن را می‌گیرد، مگر این‌که PE header هم دست‌کاری شده باشد.

### 6. False Positives

هیچ مورد شناخته‌شده‌ای. Windows Error Reporting از WerFault.exe استفاده می‌کند. backtest : صفر.

### 7. Validation

- ‏`-Action D5 -Mode Both` روی WS02. هدف notepad است، نه LSASS. dump پاک می‌شود. ممکن است Defender آن را block کند؛ Sysmon 1 قبل از آن نوشته می‌شود.
- test event‌ها : DE005-TP-01، DE005-TP-02، DE005-BN-01.
- نتیجه‌ی 2027-04-08 : سه از سه PASS. Defender روی WS02 ‏1116 هم نوشت (Behavior، نام دقیق را از event خودت بخوان).

### 8. Priority

‏level 13، Sigma ‏high. اگر PID متعلق به lsass.exe بود، حادثه است، نه alert.

### 9. Response

1. ‏PID را به Image برگردان. اگر lsass بود : فوراً IR.
2. فایل dump کجاست؟ Sysmon 11. بیرون رفته؟ Sysmon 3 و Zeek.
3. ‏session‌های روی host در آن لحظه : همه‌ی آن حساب‌ها را لورفته فرض کن (L2-06 و L3-09 برای reset).

### 10. Additional Resources

‏attack.mitre.org/techniques/T1003/001 ؛ L2-06 (Sysmon 10 روی LSASS) ؛ L3-01 backlog ‏B-018.

---

## DE-2027-006

‏**Encoded PowerShell outside the approved inventory agent** (بازطراحی L1-07 rule 101705)

| فیلد | مقدار |
|---|---|
| وضعیت | ‏production از 2027-04-14 |
| ‏Sigma id | ‏6f3b0d91-4a2c-4e8f-9d17-3c5a7e2b8f76 |
| ‏rule‌های Wazuh | ‏101705 (پایه، level 10)، 103250 (approved، level 3)، 103251 (level 12)، 103252 (level 13)، 103260 (FIM، level 12) |
| ‏severity و confidence | ‏medium و medium (103251 و 103252 : high و high) |
| آخرین validation | 2027-04-14، بازبینی بعدی 2027-07-14 (همان روز انقضای allowlist) |

### 1. Goal

اجرای PowerShell با `-EncodedCommand` را ببینیم، بدون این‌که یک منبع مستند و تأییدشده صف را پر کند.

### 2. Categorization

‏TA0002 Execution، T1059.001 PowerShell، T1027.010 Command Obfuscation؛ برای 103251 همچنین T1053.005 و برای 103252 ‏T1047. ATT&CK v20.1.

### 3. Strategy Abstract

- داده : Sysmon 1.
- پایه : 101705 از L1-07، دست‌نخورده.
- 103250 : فقط یک منبع : task ‏`\CORP-IT\Inventory-Agent`، کاربر SYSTEM، parent ‏`svchost -s Schedule`، و command line دقیقاً برابر blob تأییدشده، از اول تا آخر. level 3 و group ‏`l302_suppressed`.
- 103251 : هر encoded دیگری از Task Scheduler با SYSTEM.
- 103252 : parent ‏WmiPrvSE یا wsmprovhost.
- 103260 : FIM روی پوشه‌ی فایلی که blob تأییدشده اجرا می‌کند.

### 4. Technical Context

‏`-EncodedCommand` متن base64 از UTF-16LE را اجرا می‌کند. هر پیشوند یکتای این سوئیچ قبول است (`-e`، `-ec`، `-enc`...) و `/` هم به‌جای `-`.
‏blob تأییدشده فقط launcher است : `& 'C:\Program Files\CorpInventory\inv.ps1'`. یعنی اعتماد به محتوای inv.ps1 منتقل شده؛ برای همین 103260 هست.
برای دیدن متن واقعی اسکریپت، 4104 همان ثانیه را بخوان (L1-07).

### 5. Blind Spots and Assumptions

- اگر Task Scheduler ‏command line را با شکلی غیر از الگوی 103250 بسازد، 103250 هیچ‌وقت نمی‌خورد و 101705 همچنان alert می‌دهد. خطای امن (fail loud).
- مهاجمی که inv.ps1 را عوض کند، از 103250 رد می‌شود؛ 103260 باید بگیرد. اگر FIM روی آن host کار نکند، این یک نقطه‌ی کور است.
- مهاجمی که خود task ‏Inventory-Agent را با همان blob ولی روی host دیگری بسازد : بی‌اثر است، چون blob کار بی‌خطری می‌کند.
- ‏PowerShell بدون `-EncodedCommand` (مثلاً `-Command` با obfuscation) : این detection نیست؛ L1-07 ‏4104.
- فرض : `User` در Sysmon برای SYSTEM دقیقاً `NT AUTHORITY\SYSTEM` است. در ویندوز با زبان دیگر نام فرق می‌کند.

### 6. False Positives

- منبع اصلی نویز : inventory agent، 432 alert در روز (3 host × 144). با 103250 در level 3 نگه داشته می‌شود. مالک : CORP-IT. ticket : CHG-2027-026. انقضا : 2027-07-14.
- باقی‌مانده : میان‌بر helpdesk ‏it.admin روی WS01، حدود 2 در روز. allowlist نمی‌شود. CHG-2027-031 آن را با `-File` و اسکریپت امضاشده عوض می‌کند.

### 7. Validation

- ‏`-Action Noise` روی DC01، WS01، WS02؛ `-Action Regression` روی WS02.
- test event‌ها : DE006-INV-01، DE006-TP-SCHTASK، DE006-TP-CMD، DE006-TP-WMI، DE006-TP-MIMIC، DE006-TP-SLASH، DE006-RES-01.
- ‏replay چهارده روز archives (2027-03-29 10:00 تا 2027-04-12 08:00) : قبل 6,043 alert در صف، بعد 31؛ پنج از پنج TP قبل و بعد alert دادند.

### 8. Priority

‏101705 : level 10. 103251 : level 12 (persistence با بالاترین دسترسی). 103252 : level 13 (اجرای راه دور). 103250 : level 3، بیرون از صف.

### 9. Response

1. ‏blob را decode کن، فقط برای خواندن : `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<blob>'))` روی ماشین تحلیل، نه روی host. اجرا نکن.
2. ‏4104 همان ثانیه روی host : متن کامل.
3. ‏parent : برای 103251، 4698 و task را پیدا کن (L1-07، L3-01). برای 103252، 4624 type 3 و host مبدأ.
4. اگر 103260 همزمان fire کرد : حادثه، چون allowlist دور زده شده.

### 10. Additional Resources

‏L1-07 بخش PowerShell ؛ L3-02 بخش 4 ؛ CHG-2027-026 و CHG-2027-031.

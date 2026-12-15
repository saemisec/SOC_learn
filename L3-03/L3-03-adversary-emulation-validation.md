# L3-03 : Validation through adversary emulation

> نسخه‌ها و مرجع‌های این فصل : Wazuh 4.14.11 (manager، indexer و dashboard روی 10.10.10.50، همان as-built ‏L1-03)، Security Onion 2.4.211 روی 10.10.10.60 (EOL از 1 اکتبر 2026، baseline ‏lab با تصمیم صریح حفظ شده)، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Ubuntu 24.04 روی SRV-LNX01، Atomic Red Team با ماژول Invoke-AtomicRedTeam 2.3.0، Apache Caldera (incubating) نسخه‌ی 5.x ‏(UI ‏«Magma»)، ATT&CK Navigator 5.3.2 با layer format 4.5، DeTT&CT 2.2.0، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود و الزامی بود. چه چیزی را کجا چک کردم در بخش 10.3 آمده.
> نمونه‌ها ساختگی هستند : همه‌ی خروجی‌های اجرا، alert‌ها، جدول‌های امتیاز، layer‌های Navigator و run-log‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم، با as-built ‏L1-03 و با فصل‌های L3-01 و L3-02 سازگارند.
> اسکریپت‌ها، rule‌ها و config‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : نصب ابزار و ساخت plan ‏دوشنبه تا سه‌شنبه 3 تا 4 مه 2027. اجرای baseline ‏(R1) چهارشنبه 6 مه 2027. یک ماه کار روی gap‌ها. اجرای دوباره (R2) یکشنبه 7 ژوئن 2027. جلسه‌ی مدیریت دوشنبه 8 ژوئن 2027.
> پیش‌نیاز : L1-03 (lab، canary، as-built)، L1-06 (Pyramid of Pain، ATT&CK، معنی «map یعنی ادعا»)، L1-07 (rule‌های endpoint ‏101723 و 101725)، L2-02 (rule‌های anti-forensics، از جمله 102213 برای حذف shadow copy)، L2-06 (rule‌های AD، fragment‌های Sysmon 7 و Sysmon 10)، L3-01 (hunt‌ها، backlog، rule‌های 103110 تا 103138، تحلیل‌های شبانه 103112 و 103120)، L3-02 (detection engineering، inventory، coverage، rule‌های 103201 تا 103260)، L3-08 (use-case catalog، marker ‏103810). این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه‌ای که این فصل اضافه می‌کند : Atomic Red Team (ماژول Invoke-AtomicRedTeam) روی WS01، WS02 و DC01؛ Apache Caldera روی ماشین attacker ‏10.10.99.5؛ DeTT&CT و ATT&CK Navigator به شکل offline روی SRV-LNX01. هر کدام یک ردیف به چک‌لیست سلامت و یک سطر به as-built اضافه می‌کند (بخش 10).
> ایمنی : همه‌ی شبیه‌سازی‌ها فقط در lab ایزوله‌ی L1-03، با snapshot ‏`pre_L303_<date>` قبل از هر اجرا. هیچ بدافزاری در این فصل نیست. فقط تست‌های منتشرشده‌ی Atomic Red Team و ability‌های Caldera، همان‌طور که منتشر شده‌اند. سند ROE در `L3-03-emulation-roe.md` است و قبل از هر اجرا خوانده می‌شود. یک جزئیات عمداً نیامده : نوشتن ability یا تست تازه‌ی تهاجمی، شکل‌های فرار از تشخیص فراتر از آنچه در خودِ تست عمومی هست، و تکنیک‌های impact واقعی مثل رمزگذاری یا حذف دسته‌جمعی. دلیل : هدف این فصل سنجش مدافع است، نه ساختن ابزار بهتر برای مهاجم. به‌جایش، همان تست عمومی اجرا می‌شود و تمرکز روی telemetry و detection است.
> فایل‌های همراه در پوشه‌ی `L3-03/` :
> ‏`L3-03-emulation-plan-EP-2027-01.yml`، `L3-03-emulation-roe.md`، `L3-03-caldera-ep-2027-01.yml`، `L3-03-Invoke-EmulationPlan.ps1`، `L3-03-score-run.py`، `L3-03-wazuh-rules.xml`، `L3-03-dettect-data-sources.yaml`، `L3-03-dettect-techniques.yaml`، `L3-03-navigator-before.json`، `L3-03-navigator-after.json`، `L3-03-gap-register.csv`، `L3-03-runlog-R1-sample.json`.

## 1. هدف فصل

‏L1-06 یک جمله داشت که این فصل تمامش را می‌سازد : «map یعنی یک rule با این tag هست، نه این‌که این technique را تشخیص می‌دهیم. بدون تست با emulation، سبز بودن خانه ادعاست.»
این فصل همان ادعا را به اثبات تبدیل می‌کند.
یک emulation plan از حدود ده تکنیک می‌سازی که از یک گزارش CTI واقعی بیرون آمده، آن را در lab اجرا می‌کنی، برای هر تکنیک ثبت می‌کنی که detection واقعاً fire شد یا فقط داده رسید یا هیچ، و دو layer ‏Navigator «قبل» و «بعد» می‌سازی که نشان می‌دهد یک ماه کار چه چیزی را عوض کرد.
در کار واقعی این همان خدمت «detection validation» یا «purple team assessment» است، و همان نموداری که در جلسه‌ی مدیریت نشان می‌دهی تا بگویی پول صرف‌شده‌ی ماه گذشته دقیقاً چند نقطه‌ی کور را بست.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : خانه‌ی سبزی که کور بود

‏L3-02 یک coverage report ساخت.
خانه‌ی T1003.001 سبز بود، چون rule ‏103230 وجود داشت و تست logtest آن PASS شده بود.
خانه‌ی T1047 هم در دید خیلی‌ها «پوشش‌داده‌شده» بود، چون rule ‏103130 از L3-01 با همین tag وجود داشت.

حالا یک تمرین emulation ساده : با Caldera یک process از راه دور روی WS02 اجرا می‌کنیم، درست مثل یک مهاجم که از WS01 با WMI روی WS02 دستور می‌دهد.
‏Wazuh ساکت است.
‏rule ‏103130 fire نمی‌کند.

یک junior نتیجه می‌گیرد : «rule خراب است، decoder را چک کنم.»
علت واقعی : rule ‏103130 فقط یک شکل خاص را می‌گیرد، یعنی وقتی `cmd.exe` خروجی‌اش را به share ‏`ADMIN$` می‌نویسد (شکل عمومی‌شده‌ی `wmiexec`).
‏Caldera این شکل را نمی‌سازد. پس خانه‌ی T1047 سبز بود، ولی برای این procedure کور.

این دقیقاً همان چیزی است که این فصل اندازه می‌گیرد.
‏درس : پوشش برای یک procedure است، نه برای یک technique. تا یک رفتار را واقعاً اجرا نکنی و نبینی چه fire می‌شود، نمی‌دانی خانه‌ی سبز چه چیزی را پوشش می‌دهد و چه چیزی را نه.

### 2.2 emulation در برابر red team در برابر purple team

سه کلمه که در فروش و در مصاحبه قاطی می‌شوند، و فرقشان مهم است.

| مدل | هدف | مخفی‌کاری | خروجی | چه‌وقت |
|---|---|---|---|---|
| ‏vulnerability scan / pentest | پیدا کردن و اثبات آسیب‌پذیری‌ها | کم | فهرست یافته‌های قابل exploit | قبل از این‌که detection مهم باشد |
| ‏red team | آزمون کل سازمان مثل یک مهاجم واقعی، با هدف مشخص (مثلاً رسیدن به ‏crown jewel) | زیاد؛ هدف این است که دیده نشوی | گزارش این‌که کجا شکست خوردیم، اغلب چند مسیر | بلوغ بالا، وقتی detection و پاسخ آماده است |
| ‏adversary emulation | بازسازی رفتارهای یک مهاجم مشخص بر پایه‌ی CTI، برای سنجش پوشش | کم؛ عمداً سروصدا می‌کنی تا ببینی چه گرفته می‌شود | نقشه‌ی پوشش detection، gap‌ها | هر سطح بلوغی؛ نقطه‌ی شروع عالی |
| ‏purple team | همان emulation، ولی تیم قرمز و آبی **با هم** و زنده کار می‌کنند؛ هر رفتار اجرا، بلافاصله detection چک، و اگر کور بود همان‌جا rule نوشته می‌شود | کم | هم نقشه‌ی پوشش، هم rule‌های تازه، هم انتقال دانش | وقتی می‌خواهی سریع پوشش را بالا ببری |

نکته‌ای که junior اشتباه می‌گیرد : emulation و purple team «ضعیف‌تر» از red team نیستند.
‏red team به تو می‌گوید **آیا** شکست خوردی. emulation به تو می‌گوید **کجا** و **چرا**، به شکل سیستماتیک و تکرارپذیر.
برای یک SOC که می‌خواهد detection را بسازد، emulation جواب مفیدتری می‌دهد، و خیلی ارزان‌تر است.

این فصل یک emulation است که به شکل purple team اجرا می‌شود : R1 رفتارها را اجرا می‌کند و gap‌ها را پیدا می‌کند، یک ماه rule نوشته می‌شود، و R2 همان رفتارها را دوباره اجرا می‌کند تا ثابت کند gap بسته شده.

```mermaid
flowchart LR
  CTI["گزارش CTI عمومی<br/>(DFIR Report)"] --> PLAN["emulation plan<br/>EP-2027-01<br/>~10 technique"]
  PLAN --> R1["R1 : اجرا در lab<br/>6 مه 2027"]
  R1 --> SCORE1["امتیاز هر technique<br/>3/2/1/0"]
  SCORE1 --> GAP["gap register<br/>چه کور بود و چرا"]
  GAP --> ENG["نوشتن rule و بستن data gap<br/>یک ماه"]
  ENG --> R2["R2 : همان plan دوباره<br/>7 ژوئن 2027"]
  R2 --> SCORE2["امتیاز دوباره"]
  SCORE1 --> LB["layer before"]
  SCORE2 --> LA["layer after"]
  LB --> MGMT["جلسه‌ی مدیریت :<br/>قبل در برابر بعد"]
  LA --> MGMT
```

### 2.3 چرا از CTI شروع می‌کنیم، نه از فهرست تکنیک‌ها

می‌توانستی ده تکنیک تصادفی از ATT&CK بردار و تست کنی.
کار می‌کند، ولی ضعیف است : نمی‌توانی به مدیر بگویی چرا **این** ده تا.

‏emulation plan خوب از یک threat model می‌آید : کدام مهاجم به یک سازمانِ شبیه ما حمله می‌کند، و چه می‌کند.
منبع این فصل همان گزارشی است که در L3-01 بخش 4 شکارش کردیم : گزارش The DFIR Report با عنوان «From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira»، منتشرشده در 29 ژوئن 2026.
این انتخاب دو مزیت دارد :

- رفتارها قبلاً در L3-01 به ATT&CK v20.1 ‏map شده‌اند (جدول L3-01 بخش 4.3). دوباره‌کاری نمی‌کنیم.
- برای بعضی از همان رفتارها در L3-01 «hunt منفی» کردیم و نتیجه‌اش یک ردیف در backlog شد : «با Atomic Red Team تست کن» (ردیف‌های B-016 تا B-019 در `L3-01-hunt-backlog.csv`). این فصل همان کار را تمام می‌کند.

به زبان ساده : L3-01 گفت «فکر می‌کنم این‌ها را می‌بینم»، L3-02 گفت «برایشان rule دارم»، و این فصل می‌گوید «اجرا کردم و دیدم کدام را واقعاً گرفتم».

### 2.4 Atomic Red Team

‏Atomic Red Team یک کتابخانه‌ی عمومی از «تست‌های اتمی» است : هر تست یک رفتار کوچک و مشخص را، که به یک technique ‏ATT&CK نگاشته شده، با کمترین کار اجرا می‌کند.
ماژول PowerShell آن `Invoke-AtomicRedTeam` است، و تست‌ها در پوشه‌ی `atomics` به شکل YAML هستند.

ساختار یک تست :

- ‏`name` و شماره (مثلاً تست دوم T1003.001). تست را با نام یا شماره صدا می‌زنی.
- ‏`description` : چه می‌کند و چرا.
- ‏`supported_platforms` : windows، linux، macos.
- ‏`input_arguments` : مقادیری که می‌توانی عوض کنی (مثل مسیر فایل یا نام process هدف). پیش‌فرض دارند.
- ‏`dependencies` : چیزهایی که باید قبلش باشند؛ با `-GetPrereqs` نصب می‌شوند.
- ‏`executor` : دستور واقعی، و یک بخش `cleanup_command` که اثر را پاک می‌کند.

چهار فعل اصلی که با آن‌ها کار می‌کنی :

| کار | دستور | توضیح |
|---|---|---|
| دیدن تست‌های یک technique | `Invoke-AtomicTest T1003.001 -ShowDetailsBrief` | فهرست کوتاه : شماره و نام هر تست |
| دیدن جزئیات کامل | `Invoke-AtomicTest T1003.001 -ShowDetails` | دستور، executor، cleanup |
| نصب پیش‌نیازها | `Invoke-AtomicTest T1003.001 -TestNames "Dump LSASS.exe Memory using comsvcs.dll" -GetPrereqs` | فایل‌ها و ابزارها را می‌آورد |
| اجرا | `Invoke-AtomicTest T1003.001 -TestNames "..."` | رفتار را اجرا می‌کند و یک log ‏CSV می‌نویسد |
| پاک‌سازی | `Invoke-AtomicTest T1003.001 -TestNames "..." -Cleanup` | اثر تست را برمی‌دارد |

چند نکته که در عمل مهم است :

- تست را با **نام** صدا بزن، نه فقط شماره. شماره‌ها با به‌روزرسانی مخزن عوض می‌شوند (L2-03 و L2-06 همین را گفتند). نام پایدارتر است.
- هر اجرای واقعی یک log می‌نویسد : به‌طور پیش‌فرض فایل `Invoke-AtomicTest-ExecutionLog.csv` در پوشه‌ی temp، با ستون‌هایی مثل زمان UTC، technique، شماره‌ی تست، hostname، کاربر و GUID. این log برای جدا کردن «چه چیزی تست بود» از «چه چیزی واقعی بود» طلاست.
- ‏`-GetPrereqs` و `-ShowDetails` و `-Cleanup` هیچ‌کدام دستور حمله را اجرا نمی‌کنند؛ log اجرا هم فقط وقتی نوشته می‌شود که دستور واقعی اجرا شود.
- اجرای راه دور با `-Session` (یک ‏`PSSession`) ممکن است؛ در این فصل لازمش نداریم، چون روی خود host اجرا می‌کنیم.

> ‏**افزوده (به فارسی)** : در این فصل تست را با `-TestNames` و نام دقیق صدا می‌زنیم، و اجرای واقعی را با یک log اجرا و یک marker دوتایی احاطه می‌کنیم. اسکریپت `L3-03-Invoke-EmulationPlan.ps1` این کار را خودکار می‌کند. دلیل : بدون این، alert‌های تمرین با alert‌های واقعی قاطی می‌شوند و metric ماه را خراب می‌کنند (همان درس L3-08 بخش 3.9).

### 2.5 MITRE Caldera

‏Atomic برای یک رفتار منفرد عالی است.
ولی وقتی می‌خواهی یک زنجیره را مثل یک مهاجم پشت هم اجرا کنی، با یک agent که از راه دور دستور می‌گیرد، Caldera ابزار آن است.

‏Caldera یک چارچوب automated adversary emulation است.
نکته‌ی تازه‌ی نسخه : Caldera از MITRE شروع شد و در 19 دسامبر 2025 وارد Apache Incubator شد. نام فعلی «Apache Caldera (incubating)» است و repo به `apache/caldera` رفته. نسخه‌ی خط 5 با UI تازه به نام «Magma».

مفهوم‌های اصلی که باید بشناسی :

| واژه | یعنی چه |
|---|---|
| ‏agent | برنامه‌ای که روی host هدف اجرا می‌شود و از server دستور می‌گیرد. agent پیش‌فرض `Sandcat` است |
| ‏ability | یک کار اتمی با یک executor، نگاشته‌شده به یک technique ‏ATT&CK. مشابه یک تست اتمی |
| ‏adversary profile | یک فهرست مرتب از ability‌ها (در `atomic_ordering`)، یعنی «این مهاجم به این ترتیب این کارها را می‌کند» |
| ‏fact و fact source | متغیرها و مقادیرشان. مثلاً نام host هدف یک fact است که ability از آن می‌خواند |
| ‏operation | یک اجرا : یک profile روی یک group از agent‌ها، با یک planner و یک fact source |
| ‏planner | ترتیب اجرای ability‌ها. `atomic` یکی‌یکی به ترتیب؛ `batch` همه با هم؛ `buckets` بر پایه‌ی tactic |

راه کار : server را روی ماشین attacker بالا می‌آوری، یک agent روی host هدف deploy می‌کنی، یک profile می‌سازی، و یک operation اجرا می‌کنی.

> ‏**ایمنی و اخلاق** : agent ‏Caldera یک کانال واقعی اجرای راه دور است. در lab ایزوله مشکلی نیست، ولی سه قاعده : (۱) server فقط روی segment ‏attacker ‏(10.10.99.5)، (۲) agent در پایان روز حتماً kill و حذف می‌شود، هیچ agent ای شب نمی‌ماند، (۳) هرگز `--insecure` یا این setup را روی شبکه‌ای که مالکش نیستی نبر. در این فصل Caldera را فقط برای سه step اول (beacon، discovery، WMI) به کار می‌بریم و بقیه را با Atomic، چون Atomic برای رفتارهای منفرد ساده‌تر و امن‌تر است.

نسخه‌ی offline : Caldera و agent‌ها را در پنجره‌ی build دانلود می‌کنی و بعد پنجره را می‌بندی. جزئیات نصب server در بخش 3.4.

### 2.6 emulation plan : از رفتار تا امتیاز

یک emulation plan باید سه چیز را برای هر step روشن کند، وگرنه نتیجه قابل‌دفاع نیست :

1. چه رفتاری، از کدام گزارش، نگاشته به کدام technique.
2. با چه چیزی آن را اجرا می‌کنیم (کدام تست Atomic یا کدام ability)، و اگر با procedure واقعی گزارش فرق دارد، کجا فرق دارد (`procedure_gap`).
3. انتظار telemetry و انتظار detection : اگر پوشش همان است که فکر می‌کنیم، چه event خامی باید باشد و کدام rule باید fire کند.

فایل `L3-03-emulation-plan-EP-2027-01.yml` دقیقاً همین است.
این فایل یک runbook تهاجمی نیست؛ هر step فقط یک تست عمومی را با هویت کاتالوگی‌اش نام می‌برد (نام تست Atomic یا id ‏ability ‏Caldera). دستور حمله در خود ابزار است، نه در این فایل.

مقیاس امتیاز، که ستون فقرات کل فصل است :

| امتیاز | معنی | رنگ Navigator |
|---|---|---|
| 3 | ‏detected : alert مورد انتظار در پنجره‌ی زمانی step ‏fire کرد | سبز |
| 2 | ‏partial : فقط بخشی از procedure، یا یک alert نامرتبط ولی نزدیک، یا یک analytic شبانه با تأخیر | نارنجی |
| 1 | ‏logged : event خام در archives هست، ولی هیچ alert مفیدی نیست. **این یعنی gap** | کرم |
| 0 | ‏blind : هیچ telemetry ای نیست | خاکستری |
| ‏NA | ‏not tested : step اجرا نشد (پیش‌نیاز، ایمنی، scope). نه پوشش حساب می‌شود نه gap | خاکستری |

چرا این مقیاس، نه فقط «گرفت / نگرفت»؟
چون تفاوت بین 0 و 1 همه چیز است.
‏0 یعنی باید اول یک data source اضافه کنی (کار مهندسی زیرساخت).
‏1 یعنی داده هست و فقط باید rule بنویسی (کار detection engineering).
اگر این دو را قاطی کنی، به مدیر برآورد غلط می‌دهی.

قاعده‌ی تجمیع : امتیاز یک technique برابر **کمترین** امتیاز step‌هایی است که آن را اجرا کرده‌اند.
محافظه‌کارانه است، و عمداً. اگر یک procedure از یک technique کور باشد، نباید پشت یک procedure دیگر که دیده می‌شود پنهان شود.

### 2.7 ATT&CK Navigator و layer

‏ATT&CK Navigator یک ابزار وب برای رنگ‌آمیزی ماتریس ATT&CK است.
ورودی‌اش یک «layer» است : یک فایل JSON که برای هر technique یک امتیاز و یک رنگ دارد.

در این فصل دو layer می‌سازیم :

- ‏`L3-03-navigator-before.json` : وضعیت بعد از R1.
- ‏`L3-03-navigator-after.json` : وضعیت بعد از R2.

نسخه‌ها در فایل : ‏layer format ‏4.5 و navigator ‏5.3.2 و domain ‏enterprise با نسخه‌ی ATT&CK ‏20. این نسخه‌ها را با نسخه‌ی Navigator خودت چک کن؛ اگر layer را باز نکرد، عدد `versions` را با build خودت هم‌تراز کن (بخش 10.4).

> ‏**ایمنی داده** : یک layer ‏Navigator یک نقشه از نقاط کور توست. برای یک مشتری، این سند محرمانه است : دقیقاً می‌گوید مهاجم کجا دیده نمی‌شود. layer مشتری را روی سایت عمومی Navigator باز نکن؛ از کپی offline استفاده کن. در این lab نام‌ها ساختگی‌اند، پس مشکلی نیست، ولی عادت درست را از همین‌جا بساز.

### 2.8 DeTT&CT : نمره دادن به داده، نه به rule

‏Navigator به تو رنگ می‌دهد، ولی نمی‌گوید **چرا** یک خانه کور است.
‏DeTT&CT همین را پر می‌کند. ابزاری است که به **داده** نمره می‌دهد، نه به rule.

‏نکته‌ی تازه‌ی نسخه : ATT&CK v18 (اکتبر 2025) «data source» را به «data component» تغییر داد و «detection» را به «detection strategy» و «analytic». DeTT&CT 2.2.0 از v18 پشتیبانی می‌کند. baseline ‏lab ما ATT&CK v20.1 است؛ نام‌های کلاسیک data source در DeTT&CT هنوز پذیرفته می‌شوند.

دو مفهوم اصلی :

- ‏**visibility** : چقدر یک تکنیک را می‌توانی **ببینی**، بر پایه‌ی این‌که چه data component‌هایی داری و کیفیتشان چقدر است. نمره 0 تا 4 : از «هیچ» تا «عالی».
- ‏**detection** : چقدر یک تکنیک را واقعاً **تشخیص** می‌دهی. نمره ‏1- تا 5 : از «هیچ» و «فقط forensics» تا «عالی».

و پنج بعد کیفیت داده (data quality)، هر کدام 0 تا 5 :

| بعد | سؤال |
|---|---|
| ‏device completeness | چند درصد دستگاه‌های مرتبط این داده را می‌فرستند؟ |
| ‏data field completeness | ‏field‌های لازم در داده هستند؟ (مثلاً command line در 4688) |
| ‏timeliness | داده چقدر سریع می‌رسد؟ |
| ‏consistency | شکل داده پایدار است یا از host به host فرق دارد؟ |
| ‏retention | چند وقت نگه داشته می‌شود؟ |

چرا DeTT&CT در کنار emulation مهم است؟
‏emulation به تو می‌گوید **چه چیزی را نگرفتی**. DeTT&CT کف صادقانه را می‌سازد : **اصلاً می‌توانستی ببینی؟**
اگر visibility یک تکنیک 0 باشد، هیچ rule ای نجاتش نمی‌دهد. اول باید داده را بیاوری.
در این فصل : وقتی step ‏S06 در R1 کور بود، DeTT&CT نشان داد که Sysmon 7 (ImageLoad) اصلاً جمع نمی‌شود. پس اول یک data gap بود، نه فقط یک rule gap.

### 2.9 marker : جدا کردن تمرین از واقعیت

وقتی یک رفتار تهاجمی را در محیطی که detection دارد اجرا می‌کنی، alert می‌سازی.
اگر این alert‌ها را جدا نکنی، سه مشکل :

- صف triage پر می‌شود و analyst وقت صرف تمرین می‌کند.
- metric ماهانه (تعداد حادثه‌ی بحرانی) بی‌معنی می‌شود (درس L3-08 بخش 3.9).
- اگر وسط تمرین یک نفوذ واقعی بیاید، پشت alert‌های تمرین پنهان می‌شود.

روش این فصل، همان روش marker ‏L3-08 : هر step با یک canary احاطه می‌شود، یک `echo` بی‌خطر با رشته‌ی `L303-EMU-<step>-<utc>`.
‏rule ‏103300 این را با level 3 ثبت می‌کند.
‏marker چیزی را allow **نمی‌کند** : detection‌های واقعی همچنان fire می‌شوند، که هدف تمرین همین است.
کارش این است که بعداً بتوانی با بازه‌ی زمانی و host هر marker، alert‌های تمرین را از گزارش جدا کنی.

و یک قاعده‌ی ظریف : بین ساختن و پاک کردن یک اثر (مثلاً یک scheduled task) باید صبر کنی.
اگر یک task را کمتر از دو دقیقه بعد از ساختش پاک کنی، خودِ این الگوی مهاجم است و rule ‏103132 ‏(L3-01) آن را می‌گیرد. تمرین نباید alert جعلی بسازد. برای همین `cleanup_delay_sec` در plan هست.

## 3. SOC in Action

این بخش یک emulation کامل را از ساخت plan تا دو layer «قبل/بعد» اجرا می‌کند.
ترتیب : آماده‌سازی ابزار، ساخت plan، اجرای R1 و امتیازدهی، پیدا کردن gap‌ها و بستنشان، اجرای R2، و ساخت نقشه‌ی قبل/بعد و visibility.

### 3.1 توپولوژی

```mermaid
flowchart LR
  subgraph LAN["corp.internal : 10.10.10.0/24"]
    DC["DC01<br/>10.10.10.10<br/>agent 001<br/>Atomic (S08,S09)"]
    W1["WS01<br/>10.10.10.21<br/>agent 002<br/>Sandcat agent، Atomic (S04,S10)"]
    W2["WS02<br/>10.10.10.22<br/>agent 004<br/>WMI target، Atomic (S05,S06,S07)"]
    L["SRV-LNX01<br/>10.10.10.30<br/>agent 003<br/>scorer، DeTT&CT، Navigator offline"]
    WZ["wazuh<br/>10.10.10.50<br/>manager، indexer، archives"]
    SO["so01<br/>10.10.10.60<br/>Zeek/Suricata، جدا از Wazuh"]
  end
  subgraph ATK["attacker : 10.10.99.0/24"]
    C["Caldera server<br/>10.10.99.5:8888"]
  end
  C -->|"HTTP beacon (S01)"| W1
  W1 -->|"WMI DCOM (S03)"| W2
  DC & W1 & W2 & L -->|"agent 1514"| WZ
  LAN -. "OVS mirror" .-> SO
  L -->|"9200 scorer (فقط از 10.10.10.30)"| WZ
```

- ‏Caldera روی همان segment ‏attacker است که در L1-03 برای Kali ساخته شد (10.10.99.5). MikroTik اجازه می‌دهد attacker به LAN برسد ولی نه به Wazuh و SO (rule‌های `ATK-TOOLS`). agent از WS01 به Caldera روی 10.10.99.5:8888 وصل می‌شود، که مسیر LAN→attacker مجاز است (`L1-03-mikrotik-lab-base.rsc` خط «LAN to attacker»).
- ‏Security Onion مثل همیشه جدا از Wazuh است. step‌های مبتنی بر شبکه (beacon) از feed تحلیل شبانه‌ی ANL01 امتیاز می‌گیرند، نه از یک alert ‏Wazuh (همان ساختار L3-01 بخش 3.5).
- ‏ماشین‌های لازم : DC01، WS01، WS02، SRV-LNX01، wazuh، so01، و Caldera روی 10.10.99.5. در R1 و R2 همه روشن.

### 3.2 آماده‌سازی : plan و snapshot

اول snapshot. قبل از هر اجرا، روی Proxmox host :

```bash
bash /root/L1-03/L1-03-pve-snapshots.sh snapshot pre_L303_20270506 "before EP-2027-01 run R1"
```

بعد plan را بخوان و تأیید کن. plan در `L3-03-emulation-plan-EP-2027-01.yml` است و از جدول رفتارهای L3-01 بخش 4.3 ساخته شده.
ده step آن :

| step | رفتار | technique v20.1 | ابزار | host | gap در R1؟ |
|---|---|---|---|---|---|
| ‏S01 | ‏C2 beacon روی HTTP | ‏T1071.001 | ‏Caldera | WS01 | نه (partial، analytic شبانه) |
| ‏S02 | ‏discovery burst | ‏T1082، T1482، T1069.002، T1033 | ‏Caldera | WS01 | نه (103134) |
| ‏S03 | اجرای راه دور با WMI | ‏T1047 | ‏Caldera | WS02 | **بله** |
| ‏S04 | ‏scheduled task | ‏T1053.005 | ‏Atomic | WS01 | نه (101725) |
| ‏S05 | اجرا به‌عنوان service | ‏T1569.002، T1543.003 | ‏Atomic | WS02 | نه (101723) |
| ‏S06 | ‏DLL side-loading | ‏T1574.001 | ‏Atomic | WS02 | **بله** |
| ‏S07 | ‏LSASS با comsvcs | ‏T1003.001 | ‏Atomic | WS02 | نه (103230) |
| ‏S08 | کپی NTDS با shadow copy | ‏T1003.003 | ‏Atomic | DC01 | **بله** |
| ‏S09 | حساب دامنه‌ی تازه | ‏T1136.002 | ‏Atomic | DC01 | نه (103135) |
| ‏S10 | ‏RMM به‌عنوان C2 | ‏T1219 | ‏Atomic | WS01 | **بله** |

هر step را با همان تست عمومی اجرا می‌کنیم. ستون «ابزار» می‌گوید Atomic یا Caldera.
‏ROE در `L3-03-emulation-roe.md` است و قبل از شروع امضا می‌شود.

### 3.3 گام 1 : نصب Atomic Red Team

روی هر host هدف (WS01، WS02، DC01)، در PowerShell با دسترسی admin، در پنجره‌ی build (برای دانلود) :

```powershell
# WS01/WS02/DC01، elevated، پنجره‌ی build باز (L1-03)
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
Import-Module Invoke-AtomicRedTeam
Invoke-AtomicTest T1053.005 -ShowDetailsBrief   # چک : فهرست تست‌ها باید بیاید
```

- پیش‌فرض نصب در `C:\AtomicRedTeam` است، با پوشه‌ی `atomics` زیر آن.
- بعد از دانلود، پنجره‌ی build را ببند (L1-03 بخش 3.14). Atomic حالا offline کار می‌کند؛ فقط `-GetPrereqs` بعضی تست‌ها اینترنت می‌خواهد، که آن‌ها را در همان پنجره‌ی build از قبل می‌آوری.
- در یک lab که اینترنت ندارد، مخزن را روی یک VM دانلود و به شکل offline کپی کن (مثل کپی offline ‏L2-03 و L2-06). این فصل همان کپی را رسمی می‌کند.
- ماژول `Install-AtomicRedTeam` ماژول `powershell-yaml` را هم می‌آورد، که `L3-03-Invoke-EmulationPlan.ps1` برای خواندن plan به آن نیاز ندارد ولی برای کارهای دیگر مفید است.

> ‏**نکته‌ی نسخه** : ماژول `Invoke-AtomicRedTeam` نسخه‌ی 2.3.0 (آخرین در PowerShell Gallery، منتشرشده 20 مارس 2025) حداقل PowerShell 5.0 می‌خواهد. مخزن `atomics` جدا از ماژول به‌روز می‌شود؛ تست‌ها و شماره‌هایشان با زمان عوض می‌شوند، پس با نام صدایشان بزن.

### 3.4 گام 2 : نصب Caldera روی ماشین attacker

#### 3.4.1 server

روی ماشین attacker ‏(10.10.99.5)، در پنجره‌ی build :

```bash
# attacker (segment 10.10.99.0/24)، کاربر عادی
git clone https://github.com/apache/caldera.git --recursive
cd caldera
python3 -m pip install -r requirements.txt
python3 server.py --insecure --build
```

- ‏`--build` فقط بار اول (یا بعد از pull تغییرات) لازم است : وابستگی‌های UI ‏(VueJS) را نصب و bundle می‌کند. NodeJS نسخه‌ی 16 یا بالاتر لازم است.
- ‏`--insecure` از `conf/default.yml` استفاده می‌کند و برای lab است؛ بیرون از lab هرگز. بدون `--insecure`، Caldera در اولین اجرا `conf/local.yml` می‌سازد با password تصادفی برای کاربر `red`.
- ‏UI روی `http://10.10.99.5:8888`. کاربر پیش‌فرض در `default.yml` ‏(با `--insecure`) : `red` با password ‏`admin`. **این فقط برای lab است.** password‌های default را هرگز در محیط واقعی نگه ندار.
- بعد از دانلود و build، پنجره‌ی build را ببند. Caldera و agent‌ها offline کار می‌کنند.

> ‏**نکته‌ی نسخه** : آخرین نسخه‌ای که در repo دیدم 5.3.0 بود (و README به image‌های 5.4.0+ اشاره داشت). Python لازم بین منابع فرق داشت : README نسخه‌ی 3.11+ و صفحه‌ی نصب 3.8+. Caldera server فقط روی Linux/macOS مستند است، نه Windows (بخش 10.4).

#### 3.4.2 agent (Sandcat) روی WS01

در UI ‏Caldera، پنل «Deploy an agent»، سکوی Windows، گروه `red` را انتخاب کن. UI یک دستور deploy می‌دهد که agent ‏`sandcat.go` را از server می‌گیرد و اجرا می‌کند.
آن دستور را روی WS01 در PowerShell elevated اجرا می‌کنی.
‏agent به `http://10.10.99.5:8888` وصل می‌شود، با sleep پیش‌فرض 30 تا 60 ثانیه، و در گروه `red` ظاهر می‌شود.

> ‏**ایمنی** : دستور deploy دقیق را از UI خودت بگیر؛ در این فصل آن را نمی‌نویسم چون به آدرس و پیکربندی server تو بستگی دارد و یک کانال اجرای راه دور را روی host می‌نشاند. قاعده‌ی ROE : این agent در پایان روز با «Kill agent» در UI متوقف و پوشه‌اش حذف می‌شود.

#### 3.4.3 profile و operation

‏profile این تمرین در `L3-03-caldera-ep-2027-01.yml` است : پنج ability ‏discovery (S02) و یک ability ‏WMI راه دور (S03)، به ترتیب در `atomic_ordering`.
‏id‌های ability در آن فایل placeholder‌اند؛ با id‌های Stockpile خودت عوضشان کن (UI، id هر ability را نشان می‌دهد).

- ‏S01 (beacon) : خودِ check-in منظم agent است. ability جدا ندارد؛ beacon همان ترافیک agent است.
- ‏S02 : یک operation با این profile، planner ‏`atomic`، fact source ای که host هدف S03 را `WS02` می‌دهد.
- ‏S03 : ability ‏WMI راه دور که از WS01 روی WS02 یک process می‌سازد.

قبل از S03، firewall ‏WMI روی WS02 را باز کن (مثل L3-01 بخش 4) :

```powershell
# WS02، it.admin، elevated
C:\cases\tools\L3-01-Invoke-ScenarioSeed.ps1 -Part Target     # گروه firewall ‏WMI را باز می‌کند
# ... بعد از S03 :
C:\cases\tools\L3-01-Invoke-ScenarioSeed.ps1 -Part Remove     # دوباره می‌بندد
```

### 3.5 گام 3 : اجرای R1 (baseline) و امتیازدهی

#### 3.5.1 اجرا

‏step‌های Atomic را با runner اجرا می‌کنیم. روی هر host، elevated :

```powershell
# WS02، it.admin، elevated : step‌های S05، S06، S07
C:\cases\tools\L3-03-Invoke-EmulationPlan.ps1 -Mode Run -Steps S05,S06,S07 -Label R1
```

```powershell
# WS01 : S04 و S10
C:\cases\tools\L3-03-Invoke-EmulationPlan.ps1 -Mode Run -Steps S04,S10 -Label R1
```

```powershell
# DC01 : S08 و S09، فقط روی snapshot ای که rollback می‌شود
C:\cases\tools\L3-03-Invoke-EmulationPlan.ps1 -Mode Run -Steps S08,S09 -Label R1
```

runner برای هر step : یک marker می‌نویسد، تست را با `-GetPrereqs` و بعد واقعی اجرا می‌کند، `cleanup_delay_sec` صبر می‌کند، یک marker ‏cleanup می‌نویسد، و `-Cleanup` را اجرا می‌کند. همه در یک run-log ثبت می‌شود.

step‌های Caldera (S01، S02، S03) را از UI اجرا می‌کنی و بعد با `-Mode Record` پنجره‌شان را ثبت می‌کنی :

```powershell
# WS01، بعد از این‌که operation در Caldera تمام شد
C:\cases\tools\L3-03-Invoke-EmulationPlan.ps1 -Mode Record -Steps S02 -Label R1 -Start 2027-05-06T09:10:00Z -End 2027-05-06T09:12:00Z -TargetHost WS01
```

run-log نمونه‌ی کامل در `L3-03-runlog-R1-sample.json` است.

#### 3.5.2 امتیازدهی

روی SRV-LNX01 (تنها ماشینی که به 9200 دسترسی دارد) :

```bash
# SRV-LNX01، کاربر analyst
export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=hunt_ro
read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS      # password از vault ‏SOC-LAB، نه در history
python3 L3-03-score-run.py --plan L3-03-emulation-plan-EP-2027-01.yml \
  --run-log L3-03-runlog-R1-sample.json --label R1 \
  --out build/R1.json --layer build/nav-R1.json --insecure
```

- کاربر `hunt_ro` همان نقش فقط‌خواندنی L3-01 بخش 10.2 است. برای scorer کافی است.
- scorer برای هر step دو سؤال از indexer می‌پرسد : آیا alert مورد انتظار در پنجره fire کرد (روی `wazuh-alerts-*`)، و آیا event خام هست (روی `wazuh-archives-*`). بعد امتیاز می‌دهد.

خروجی نمونه‌ی R1 :

```text
# Emulation run R1 (EP-2027-01)

step  host      score expected got raw  techniques
S01   WS01      2     1        0   14   T1071.001
S02   WS01      3     1        1   22   T1082,T1482,T1069.002,T1033
S03   WS02      1     0        0   3    T1047
S04   WS01      3     1        1   5    T1053.005
S05   WS02      3     1        1   4    T1569.002,T1543.003
S06   WS02      1     0        0   2    T1574.001
S07   WS02      3     1        1   6    T1003.001
S08   DC01      1     0        0   1    T1003.003
S09   DC01      3     2        2   3    T1136.002
S10   WS01      1     0        0   2    T1219

run result -> build/R1.json
Navigator layer -> build/nav-R1.json
```

ستون به ستون :

- ‏`score` : امتیاز step (بخش 2.6).
- ‏`expected` : چند rule انتظار داشتیم fire کند. برای S03، S06، S08، S10 صفر است، چون هنوز rule ای برای این procedure نداریم. این عمدی است : این step‌ها همان gap‌اند.
- ‏`got` : چند تا از rule‌های مورد انتظار واقعاً fire کردند (تعداد rule متمایز، نه تعداد alert).
- ‏`raw` : چند event خام در archives در پنجره بود. برای S01 عدد 14 است چون beacon چند بار check-in کرد.

خواندن نتیجه :

- چهار step با امتیاز 1 : S03، S06، S08، S10. داده هست، alert نیست. این‌ها gap‌اند.
- ‏S01 امتیاز 2 : beacon فقط با analytic شبانه (103120) گرفته می‌شود، با تأخیر. scorer این را delayed می‌بیند و 2 می‌دهد.
- بقیه 3 : alert مورد انتظار fire کرد.

#### 3.5.3 تجمیع به technique و layer

scorer امتیاز هر technique را با قاعده‌ی MIN حساب می‌کند و layer «before» را می‌سازد.
نتیجه در `L3-03-navigator-before.json` است. خلاصه :

| امتیاز | technique‌ها | تعداد |
|---|---|---|
| 3 detected | ‏T1082، T1482، T1069.002، T1033، T1053.005، T1569.002، T1543.003، T1003.001، T1136.002 | 9 |
| 2 partial | ‏T1071.001 | 1 |
| 1 logged (gap) | ‏T1047، T1574.001، T1003.003، T1219 | 4 |
| 0 blind | – | 0 |

یعنی : از 14 technique، ‏9 تا detected، و 4 تا gap آشکار.
نکته‌ی مهم برای جلسه‌ی مدیریت : هیچ technique ای امتیاز 0 نگرفت. یعنی زیرساخت telemetry ‏lab خوب است؛ مشکل در rule است، نه در داده (به‌جز نیمه‌ی S06 که در بخش بعد می‌بینیم هم داده و هم rule مشکل داشت).

### 3.6 گام 4 : gap register و بستن gap‌ها

هر gap یک ردیف در `L3-03-gap-register.csv` می‌شود، با علت ریشه و نوع fix.
تفاوت «نوع fix» مهم‌ترین ستون است :

| gap | step | technique | علت | نوع fix | fix |
|---|---|---|---|---|---|
| ‏GAP-2027-01 | S03 | T1047 | ‏rule ‏103130 فقط شکل ADMIN$ را می‌گیرد | ‏rule-too-narrow | ‏103320 : هر فرزند interpreter از WmiPrvSE |
| ‏GAP-2027-02 | S06 | T1574.001 | هم rule نبود، هم Sysmon 7 جمع نمی‌شد | ‏data-and-rule | ادغام fragment ‏ImageLoad ‏L2-06 + rule ‏103340 |
| ‏GAP-2027-03 | S08 | T1003.003 | ‏rule فقط برای **حذف** shadow copy بود (102213)، نه ساخت | ‏no-rule | ‏103330 : vssadmin create / ntdsutil روی DC |
| ‏GAP-2027-04 | S10 | T1219 | هیچ rule ‏RMM ای نبود | ‏no-rule | ‏103360 : فهرست binary‌های RMM شناخته‌شده |
| ‏GAP-2027-05 | S01 | T1071.001 | ‏beacon فقط با analytic شبانه، با تأخیر | ‏latency | ‏103350 : لایه‌ی near-real-time با آستانه‌ی پایین‌تر |

نکته‌ی GAP-2027-02 : این دو gap در یک است. اول یک data gap زیر یک rule gap.
‏DeTT&CT در R1 نشان داد visibility ‏T1574.001 برابر 1 است، چون Sysmon 7 جمع نمی‌شود.
پس اول داده : fragment ‏`L2-06-sysmon-lsass-fragment.xml`… نه، این lsass است؛ برای ImageLoad، fragment ‏Sysmon 7 ‏L2-06 را ادغام کن.
بعد از این‌که داده آمد، rule ‏103340 را می‌نویسی. اگر برعکس عمل کنی، rule را روی داده‌ای می‌نویسی که وجود ندارد و هرگز fire نمی‌کند (درس L3-02 بینش 5 : داده قبل از منطق).

rule‌های تازه در `L3-03-wazuh-rules.xml` هستند (بازه‌ی 103300 تا 103399). هر rule با همان چرخه‌ی L3-02 نوشته، تست logtest، و deploy می‌شود، با ticket‌های ENG-2027-051 تا 055.
هر rule سطح دقتش را هم اعلام می‌کند : 103320 و 103330 و 103360 عمداً level پایین‌تر (8 تا 10) دارند، چون سیگنال پهن‌اند و روی host‌های مجاز FP دارند.
‏103360 به‌خصوص list-bound است : یک ابزار RMM که در فهرست نباشد، هنوز کور است. این را صادقانه در register نوشتیم و امتیازش بعد از R2 فقط 2 شد، نه 3.

### 3.7 گام 5 : DeTT&CT برای visibility و detection

قبل از R2، با DeTT&CT نقشه‌ی داده و detection را می‌سازیم.
روی SRV-LNX01 (کپی offline ‏DeTT&CT، نصب در پنجره‌ی build) :

```bash
# SRV-LNX01، کاربر analyst، در پوشه‌ی DeTTECT
python3 dettect.py ds -fd L3-03-dettect-data-sources.yaml -l    # layer ‏visibility
python3 dettect.py d  -ft L3-03-dettect-techniques.yaml  -l    # layer ‏detection روی visibility
```

- فایل data source در `L3-03-dettect-data-sources.yaml` است، با نمره‌ی کیفیت هر منبع.
- فایل technique در `L3-03-dettect-techniques.yaml` است، با score_logbook که تغییر R1 به R2 را ثبت می‌کند.
- نگاشت امتیاز emulation به detection score ‏DeTT&CT در سربرگ فایل technique است : ‏0 blind → ‏1-، ‏1 logged → 0، ‏2 partial → 2، ‏3 detected → 3. بالاتر از 3 را از یک تست نمی‌گیریم.

چیزی که DeTT&CT نشان داد و Navigator تنها نمی‌توانست :
‏visibility ‏T1574.001 در R1 برابر 1 بود (Sysmon 7 جمع نمی‌شد). این توضیح می‌دهد **چرا** detection آن 0 بود.
بعد از ادغام fragment، visibility به 2 رفت و حالا detection ‏(103340) معنی دارد.
‏visibility ‏T1071.001 برابر 2 است و در Wazuh نیست (Zeek روی SO)، که توضیح می‌دهد چرا beacon فقط analytic است، نه alert ‏real-time.

> ‏**نکته‌ی نسخه** : DeTT&CT 2.2.0 از ATT&CK v18 پشتیبانی می‌کند که data source را به data component تغییر داد. Python لازم 3.8+. نام دقیق subcommand‌ها و flag‌ها (`ds`، `d`، `-fd`، `-ft`، `-l`، `-e`) را با `python3 dettect.py -h` و صفحه‌ی Help-texts چک کن؛ صفحه‌ی Help-texts ممکن است از 2.2.0 عقب‌تر باشد (بخش 10.4).

### 3.8 گام 6 : اجرای R2 (بعد) و مقایسه

یک ماه بعد، 7 ژوئن 2027، snapshot تازه و همان plan، همان ترتیب، همان host‌ها :

```bash
bash /root/L1-03/L1-03-pve-snapshots.sh snapshot pre_L303_20270607 "before EP-2027-01 run R2"
```

اجرای R2 دقیقاً مثل R1 است، فقط `-Label R2`. چون در R2 ‏scorer ‏rule‌های `new_rule_since_R2` را هم جزو انتظار حساب می‌کند.

```bash
# SRV-LNX01، بعد از اجرای R2 روی host‌ها
python3 L3-03-score-run.py --plan L3-03-emulation-plan-EP-2027-01.yml \
  --run-log build/runlog-R2.json --label R2 \
  --out build/R2.json --layer build/nav-R2.json --insecure
```

خروجی نمونه‌ی R2 (فقط step‌هایی که عوض شدند) :

```text
step  host      score expected got raw  techniques
S01   WS01      2     2        1   15   T1071.001
S03   WS02      3     1        1   3    T1047
S06   WS02      3     1        1   3    T1574.001
S08   DC01      3     1        1   1    T1003.003
S10   WS01      2     1        1   2    T1219  (capped)
```

- ‏S03، S06، S08 : از 1 به 3. gap بسته شد.
- ‏S10 : rule ‏103360 ‏fire کرد، پس scorer به‌طور مکانیکی 3 می‌داد؛ ولی چون rule ‏list-bound است، در plan یک `max_score: 2` گذاشته‌ایم و scorer امتیاز را به 2 **کاهش** می‌دهد (علامت `(capped)`). این cap فقط امتیاز را پایین می‌آورد، هرگز بالا نمی‌برد، و دلیلش در plan ثبت است. این همان قضاوت صادقانه‌ی analyst است : «fire شد، ولی فقط فهرست را پوشش می‌دهد».
- ‏S01 : همان 2 ماند. ‏103350 اضافه شد (near-real-time) ولی هنوز analytic است، نه یک 3 تمیز. بهبود در latency و recall است، نه در امتیاز MIN. این را باید جدا گزارش کرد.

حالا مقایسه و ساخت دو layer :

```bash
python3 L3-03-score-run.py --compare build/R1.json build/R2.json \
  --layer-before build/nav-before.json --layer-after build/nav-after.json
```

خروجی نمونه :

```text
# Coverage delta  R1 -> R2

technique    before  after   change
T1003.001    3       3       =
T1003.003    1       3       UP  (+)
T1033        3       3       =
T1047        1       3       UP  (+)
T1053.005    3       3       =
T1069.002    3       3       =
T1071.001    2       2       =
T1082        3       3       =
T1136.002    3       3       =
T1482        3       3       =
T1543.003    3       3       =
T1569.002    3       3       =
T1574.001    1       3       UP  (+)
T1219        1       2       UP  (+)

detected (score 3): 9 -> 12   improved: 4   regressed: 0   unchanged: 10
```

- ‏detected از 9 به 12. gap‌های 1-امتیازی از 4 به 0.
- ‏regressed صفر : هیچ technique ای پوشش را از دست نداد. اگر یک re-test پوشش را بی‌صدا از دست بدهد (مثلاً یک rule که ناخواسته شکسته)، scorer آن را علامت می‌زند و باید قبل از گزارش بررسی شود.

دو فایل `L3-03-navigator-before.json` و `L3-03-navigator-after.json` همین هستند. در ATT&CK Navigator با «Open Existing Layer» و «Upload from local» بازشان کن. رنگ سبز = detected، نارنجی = partial، کرم = gap، خاکستری = کور/تست‌نشده.

### 3.9 پاک‌سازی و بازگشت

- هر step ‏Atomic با `-Cleanup` خودش پاک شد (runner این را کرد).
- agent ‏Caldera در پایان هر روز با «Kill agent» در UI متوقف و پوشه‌اش روی WS01 حذف شد.
- ‏DC01 بعد از S08 و S09 حتماً rollback شد : `L1-03-pve-snapshots.sh rollback pre_L303_<date>` یا به آخرین base.
- کل lab به base برگشت و health check ‏L1-03 دوباره اجرا شد : همه PASS.
- ‏artefact‌های حساس (dump ‏S07) روی host ماندند و با cleanup پاک شدند؛ از host خارج نشدند.

## 4. سناریوی عملی : نشان دادن بهبود به مدیریت

### 4.1 صورت مسئله

دوشنبه 8 ژوئن 2027.
یک ماه پیش، مدیر IT مشتری (در lab، خودت در نقش مشتری) بودجه‌ی یک ماه کار detection engineering را تأیید کرد، با یک شرط :

> «آخر ماه می‌خواهم ببینم این پول چه چیزی عوض کرد. نه تعداد rule. می‌خواهم بدانم حالا چه چیزی را می‌گیریم که ماه پیش نمی‌گرفتیم، و از کجا مطمئنی.»

این سخت‌ترین سؤال مدیریت است، چون پاسخ آسان («30 rule نوشتیم») دقیقاً همان چیزی است که او رد کرد.
تو باید با داده جواب بدهی، نه با فعالیت.

### 4.2 خواسته‌ها

1. یک معیار واحد و قابل‌دفاع از «پوشش»، نه تعداد rule.
2. مقایسه‌ی قبل/بعد روی **همان** مجموعه‌ی رفتارها، با همان روش اندازه‌گیری.
3. برای هر بهبود، علت و نوع کار (rule، داده، tuning) مشخص باشد.
4. صداقت درباره‌ی چیزی که هنوز بسته نشده.
5. یک اسلاید که در 60 ثانیه قابل‌فهم باشد.

### 4.3 حل : از داده به روایت

#### گام 1 : معیار درست را انتخاب کن

«تعداد rule» نمایشی است (درس L3-08 و L3-02 بخش 2.10).
معیار این جلسه : تعداد technique از emulation plan ‏EP-2027-01 که امتیاز detected (3) دارند، از مجموع 14.
چرا این خوب است : به یک threat model واقعی وصل است (گزارش Akira)، با یک تست تکرارپذیر اندازه‌گیری شده، و هر technique یک جمله‌ی انگلیسی روشن دارد.

#### گام 2 : دو عدد، یک جمله

- قبل (R1، 6 مه) : ‏9 از 14 technique با detection واقعی. 4 نقطه‌ی کور.
- بعد (R2، 7 ژوئن) : ‏12 از 14. صفر نقطه‌ی کور با امتیاز 1.
- جمله : «پوشش ما روی رفتارهای گروه Akira از 9 به 12 از 14 رسید. هر چهار نقطه‌ی کوری که ماه پیش پیدا کردیم بسته شد؛ دو مورد به سطح کامل نرسید و دلیلش را می‌دانیم.»

#### گام 3 : اسلاید قبل/بعد

دو layer ‏Navigator کنار هم. ماتریس ATT&CK، همان 14 خانه، چپ «قبل» راست «بعد».
چشم مدیر چهار خانه‌ی کرم را در «قبل» می‌بیند که در «بعد» سبز (یا نارنجی) شده‌اند. این 60 ثانیه است.

> ‏**ایمنی داده** : این دو layer نقشه‌ی نقاط کور محیط‌اند. برای مشتری محرمانه است. در جلسه از کپی offline یا screenshot استفاده کن، نه از سایت عمومی Navigator.

#### گام 4 : جدول «چه کار شد»، برای سؤال‌های بعدی

از `L3-03-gap-register.csv` :

| چه کور بود | چرا | چه کردیم | نوع کار | نتیجه |
|---|---|---|---|---|
| اجرای راه دور با WMI | ‏rule فقط یک شکل خاص را می‌گرفت | ‏rule عمومی‌تر (103320) | نوشتن rule | کامل |
| ‏DLL side-loading | ‏Sysmon اصلاً load ‏DLL را جمع نمی‌کرد | اول داده (Sysmon 7)، بعد rule (103340) | داده + rule | کامل |
| کپی NTDS با shadow copy | فقط rule حذف داشتیم، نه ساخت | ‏rule تازه روی DC (103330) | نوشتن rule | کامل |
| ‏RMM به‌عنوان C2 | هیچ rule ‏RMM ای نبود | ‏rule با فهرست ابزار RMM (103360) | نوشتن rule | نسبی (فهرست‌محور) |
| ‏beacon با تأخیر | فقط analytic شبانه بود | لایه‌ی near-real-time (103350) | tuning | بهبود latency |

نکته‌ی گام 2 ردیف «DLL side-loading» : این همان جایی است که فرق یک senior معلوم می‌شود. نمی‌گویی «rule نوشتیم». می‌گویی «کشف کردیم که اصلاً داده‌اش را جمع نمی‌کردیم؛ اول آن را درست کردیم». این یک کشف ارزشمندتر از یک rule است، چون نبودِ داده همه‌ی rule‌های آینده را هم کور می‌کرد.

#### گام 5 : صداقت درباره‌ی باقی‌مانده

دو مورد به سبز کامل نرسید، و این را **خودت** می‌گویی، قبل از این‌که بپرسند :

- ‏T1071.001 (beacon) : هنوز real-time نیست، analytic شبانه است. چرا : داده‌ی شبکه در Security Onion است و به Wazuh وصل نیست. بستن کامل یعنی ادغام SO و Wazuh، که یک پروژه‌ی جداست (L1-05 شروعش کرد).
- ‏T1219 (RMM) : rule فهرست‌محور است. یک ابزار RMM خارج از فهرست هنوز کور است. کار بعدی : یک لایه‌ی Zeek ‏ssl ‏server_name و نگهداری فهرست.

چرا این صداقت مهم است : اگر خودت نگویی و بعداً یک حادثه این دو را فاش کند، اعتماد می‌رود. اگر خودت بگویی، نشان می‌دهی که دقیقاً می‌دانی کجا ایستاده‌ای. این همان چیزی است که PRO-01 (در نقش مشتری) می‌خرد.

#### گام 6 : چیزی که این اسلاید **نمی‌گوید**

- نمی‌گوید «ما امن هستیم». می‌گوید «پوشش ما روی این رفتارهای مشخص این‌قدر است».
- نمی‌گوید «100% ATT&CK». emulation فقط 14 technique را سنجید؛ بقیه‌ی ماتریس هنوز سنجیده نشده.
- عدد coverage همیشه با این جمله می‌آید : «این تعداد technique، حداقل یک procedure پوشش‌داده‌شده دارند». پوشش برای procedure است، نه برای کل technique (درس L3-02).

### 4.4 تأیید

- دو layer از همان scorer و همان run result ساخته شدند، نه دستی. عدد اسلاید با `--compare` قابل بازتولید است.
- هر «UP» در خروجی compare به یک ردیف gap register و یک ticket ‏ENG وصل است.
- ‏regressed صفر بود : هیچ پوششی از دست نرفت.
- همه‌ی rule‌های تازه در inventory ‏detection (مثل L3-02) ثبت شدند، با `last_validated` برابر 2027-06-07.

### 4.5 خلاصه‌ی روش

1. از CTI یک plan بساز، نه از فهرست تصادفی تکنیک.
2. baseline بگیر (R1) و gap‌ها را با علت ریشه ثبت کن.
3. نوع fix را جدا کن : داده، rule، یا tuning. داده قبل از rule.
4. همان plan را دوباره اجرا کن (R2) و با همان scorer مقایسه کن.
5. به مدیر دو عدد و یک اسلاید بده، با صداقت درباره‌ی باقی‌مانده.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**cleanup فراموش‌شده** : تست را اجرا می‌کنی و `-Cleanup` را نمی‌زنی. یک scheduled task یا service باقی می‌ماند و فردا یک hunt آن را «پیدا» می‌کند. runner این فصل cleanup را خودکار می‌کند؛ دستی که اجرا می‌کنی، خودت یادت باشد.
- ‏**marker نگذاشتن** : alert‌های تمرین با واقعی قاطی می‌شوند و metric ماه را خراب می‌کنند. همیشه با marker احاطه کن.
- ‏**cleanup خیلی سریع** : task را دو ثانیه بعد از ساخت پاک می‌کنی و rule ‏103132 fire می‌کند. تمرین یک alert جعلی ساخت. `cleanup_delay_sec` برای همین است.
- ‏**امتیاز 0 و 1 را قاطی کردن** : «نگرفتیم» کافی نیست. 0 یعنی داده نیست (کار زیرساخت)، 1 یعنی داده هست ولی rule نیست (کار detection). برآورد زمان این دو کاملاً فرق دارد.
- ‏**rule را روی داده‌ی نبوده نوشتن** : بدون DeTT&CT یا یک telemetry check، rule ‏S06 را می‌نوشتی و هرگز fire نمی‌کرد، چون Sysmon 7 جمع نمی‌شد. داده قبل از منطق.
- ‏**شماره‌ی تست Atomic را hardcode کردن** : شماره‌ها با به‌روزرسانی مخزن عوض می‌شوند. با نام صدا بزن.
- ‏**agent ‏Caldera را شب جا گذاشتن** : یک کانال اجرای راه دور که روشن مانده، خودش یک ریسک است. پایان روز kill کن.
- ‏**ادعای 3 از یک تست** : یک تست موفق یعنی یک procedure دیده شد، نه این‌که technique «عالی» پوشش دارد. detection score بالای 3 را از یک اجرا نگیر.
- ‏**نسخه‌ی layer ناسازگار** : اگر Navigator نسخه‌ی layer را نشناسد، فایل باز نمی‌شود. عدد `versions` را با build ‏Navigator خودت هماهنگ کن.
- ‏**emulation را با امنیت واقعی اشتباه گرفتن** : «12 از 14 گرفتیم» یعنی روی این 14 رفتار؛ نه یعنی امن هستیم. بقیه‌ی ماتریس سنجیده نشده.

## 6. بینش‌های senior در برابر junior

### 6.1 خانه‌ی سبزی که برای این procedure کور بود

موقعیت : خانه‌ی T1047 در coverage report سبز بود، چون rule ‏103130 با همین tag وجود داشت.
‏junior : می‌گوید «پوشش داریم» و رد می‌شود.
‏senior : یک procedure واقعی را اجرا می‌کند (WMI از Caldera) و می‌بیند 103130 fire نمی‌کند، چون فقط شکل ADMIN$ را می‌گیرد. خانه سبز بود ولی برای این شکل کور.
درس : پوشش برای procedure است، نه technique. تا اجرا نکنی، نمی‌دانی خانه‌ی سبز چه را پوشش می‌دهد.

### 6.2 اول داده، بعد rule

موقعیت : step ‏S06 (DLL side-loading) هیچ alert نداد.
‏junior : می‌نشیند و یک rule ‏Sysmon 7 می‌نویسد، تست logtest می‌کند، PASS می‌شود، و فکر می‌کند تمام است.
‏senior : اول با DeTT&CT یا یک telemetry check می‌بیند Sysmon 7 اصلاً جمع نمی‌شود. rule روی داده‌ی نبوده هرگز fire نمی‌کند. اول fragment را ادغام می‌کند، داده را ثابت می‌کند، بعد rule را می‌نویسد.
درس : یک gap می‌تواند دو لایه باشد : rule gap روی data gap. همیشه اول بپرس «اصلاً می‌توانم ببینم؟»

### 6.3 بهبودی که در امتیاز MIN دیده نمی‌شود

موقعیت : برای beacon یک لایه‌ی near-real-time (103350) اضافه کردی، ولی امتیاز T1071.001 همان 2 ماند.
‏junior : ناامید می‌شود که «کاری نکرد» یا بدتر، امتیاز را دستی به 3 می‌برد.
‏senior : می‌داند قاعده‌ی MIN محافظه‌کار است و امتیاز نمی‌پرد، ولی latency از یک روز به چند دقیقه رسید و recall بالا رفت. این بهبود را جدا از رنگ گزارش می‌کند.
درس : رنگ همه‌ی داستان نیست. latency، recall و confidence را جدا گزارش کن، نه فقط امتیاز 3/2/1.

### 6.4 صداقت درباره‌ی rule فهرست‌محور

موقعیت : rule ‏RMM ‏(103360) در R2 ‏fire کرد و وسوسه‌ی گفتن «T1219 را بستیم».
‏junior : آن را سبز کامل اعلام می‌کند.
‏senior : امتیازش را 2 می‌گذارد، چون rule فهرست‌محور است و یک ابزار RMM خارج از فهرست هنوز کور است. این را در register و در جلسه می‌گوید.
درس : یک rule که به یک فهرست وابسته است، فقط همان فهرست را پوشش می‌دهد. امتیاز را با شکل واقعی rule بده، نه با یک تست موفق.

### 6.5 emulation سروصدا می‌کند، و این خوب است

موقعیت : یک همکار می‌گوید «emulation ما را لو می‌دهد، بیا مخفیانه‌تر کنیم».
‏junior : obfuscator را روشن می‌کند و رفتارها را پنهان می‌کند تا «واقعی‌تر» باشد.
‏senior : می‌گوید هدف emulation سنجش detection است، نه فرار. عمداً شکل شناخته‌شده و پیش‌فرض را اجرا می‌کند (obfuscator ‏plain-text). اگر شکل پیش‌فرض را نمی‌گیریم، شکل مخفی را قطعاً نمی‌گیریم.
درس : emulation و red team فرق دارند. در emulation سروصدا یک ویژگی است، نه یک عیب. فرار را برای یک تمرین red team جداگانه بگذار.

### 6.6 run-log و marker، نه حافظه

موقعیت : بعد از تمرین، یک alert مشکوک در صف است. تمرین بود یا واقعی؟
‏junior : از حافظه حدس می‌زند «احتمالاً تمرین بود» و می‌بندد.
‏senior : run-log و marker را چک می‌کند. اگر host و بازه‌ی زمانی با یک step می‌خورد و marker آن‌جاست، تمرین بود. اگر نه، مثل واقعی بررسی‌اش می‌کند.
درس : تمرین باید رد مستند بگذارد. یک alert واقعی می‌تواند دقیقاً وسط پنجره‌ی تمرین بیفتد؛ حافظه کافی نیست.

### 6.7 regressed صفر، نه فقط improved

موقعیت : در R2، چهار خانه سبز شد. همه خوشحال‌اند.
‏junior : فقط بهبودها را گزارش می‌کند.
‏senior : اول ستون regressed را چک می‌کند. اگر یک re-test حتی یک خانه را از دست داده باشد (مثلاً یک rule که موقع refactor شکسته)، این مهم‌تر از چهار بهبود است و باید قبل از جلسه حل شود.
درس : یک re-test هم بهبود را نشان می‌دهد هم regression را. regression خاموش بدترین نتیجه‌ی یک پروژه‌ی detection است.

## 7. خلاصه‌ی دستورها و query‌ها

| کار | ابزار | هدف | نمونه‌ی آماده |
|---|---|---|---|
| نصب Atomic | PowerShell | آوردن ماژول و atomics | `Install-AtomicRedTeam -getAtomics -Force` |
| فهرست تست‌های یک technique | ‏Invoke-AtomicRedTeam | انتخاب تست | `Invoke-AtomicTest T1003.001 -ShowDetailsBrief` |
| جزئیات تست | ‏Invoke-AtomicRedTeam | دیدن دستور و cleanup | `Invoke-AtomicTest T1003.001 -ShowDetails` |
| پیش‌نیاز | ‏Invoke-AtomicRedTeam | آوردن فایل‌ها | `Invoke-AtomicTest T1047 -TestNames "WMI Reconnaissance Users" -GetPrereqs` |
| اجرای تست | ‏Invoke-AtomicRedTeam | تولید telemetry | `Invoke-AtomicTest T1053.005 -TestNames "Scheduled task Local"` |
| پاک‌سازی | ‏Invoke-AtomicRedTeam | برداشتن اثر | `Invoke-AtomicTest T1053.005 -TestNames "Scheduled task Local" -Cleanup` |
| اجرای plan ‏(Atomic) | PowerShell | step‌ها + marker + log | `.\L3-03-Invoke-EmulationPlan.ps1 -Mode Run -Steps S05,S06,S07 -Label R1` |
| ثبت step ‏Caldera | PowerShell | marker و پنجره | `.\L3-03-Invoke-EmulationPlan.ps1 -Mode Record -Steps S02 -Label R1 -Start ... -End ... -TargetHost WS01` |
| بالا آوردن Caldera | Bash | server | `python3 server.py --insecure --build` |
| امتیازدهی یک اجرا | Python | امتیاز + layer | `python3 L3-03-score-run.py --plan ... --run-log ... --label R1 --out build/R1.json --layer build/nav-R1.json --insecure` |
| مقایسه‌ی دو اجرا | Python | delta + before/after | `python3 L3-03-score-run.py --compare build/R1.json build/R2.json --layer-before ... --layer-after ...` |
| ‏selftest ‏scorer | Python | تست منطق بدون indexer | `python3 L3-03-score-run.py --selftest` |
| ‏layer ‏visibility | DeTT&CT | نقشه‌ی داده | `python3 dettect.py ds -fd L3-03-dettect-data-sources.yaml -l` |
| ‏layer ‏detection | DeTT&CT | detection روی visibility | `python3 dettect.py d -ft L3-03-dettect-techniques.yaml -l` |
| دیدن همه‌ی marker‌ها | Wazuh dashboard | جدا کردن تمرین | ‏`rule.id:103300` در Threat Hunting |
| حذف تمرین از metric | Wazuh dashboard | گزارش تمیز | ‏`rule.level >= 10 and not rule.groups:l303_emu and not rule.groups:l308_uctest` |

## 8. سؤال‌های آزمون

جواب‌ها در پاسخ‌نامه‌ی آزمون، آخر فصل. اول خودت حل کن.

۱. (چندگزینه‌ای) تفاوت اصلی adversary emulation با red team کدام است؟
الف) emulation ابزار بیشتری دارد  ب) emulation عمداً کم‌مخفی است و هدفش سنجش پوشش است، red team مخفی است و هدفش آزمون کل سازمان  ج) red team فقط روی شبکه کار می‌کند  د) هیچ تفاوتی نیست

۲. (چندگزینه‌ای) در مقیاس امتیاز این فصل، امتیاز 1 ‏(logged) یعنی چه؟
الف) هیچ داده‌ای نیست  ب) alert کامل fire کرد  ج) داده‌ی خام در archives هست ولی alert مفیدی نیست، یعنی gap  د) step اجرا نشد

۳. (کوتاه‌پاسخ) چرا emulation plan را از یک گزارش CTI می‌سازیم، نه از یک فهرست تصادفی تکنیک؟

۴. (کوتاه‌پاسخ) تفاوت امتیاز 0 و 1 چه اثری روی برآورد کار برای مدیر دارد؟

۵. (چندگزینه‌ای) نقش DeTT&CT در کنار emulation چیست؟
الف) اجرای تست‌ها  ب) نمره دادن به کیفیت و کامل بودن **داده**، تا معلوم شود اصلاً می‌توانی ببینی  ج) نوشتن rule  د) ساخت agent

۶. (چندگزینه‌ای) کدام ابزار برای اجرای یک زنجیره با یک agent راه‌دور مناسب‌تر است؟
الف) Atomic Red Team  ب) DeTT&CT  ج) MITRE Caldera  د) Navigator

۷. (کوتاه‌پاسخ) marker ‏(103300) چه چیزی را allow می‌کند و چه چیزی را نه؟

۸. (بخوان‌لاگ) این سطر خروجی scorer را بخوان و بگو چه اتفاقی افتاده : `S03   WS02   1   0   0   3   T1047`.

۹. (بخوان‌لاگ) این سطر را بخوان : `S09   DC01   3   2   2   3   T1136.002`. چرا `expected` برابر 2 است؟

۱۰. (چندگزینه‌ای) چرا `cleanup_delay_sec` در plan وجود دارد؟
الف) برای این‌که تست کندتر شود  ب) چون پاک کردن یک task کمتر از دو دقیقه بعد از ساخت، خودش rule ‏103132 را fire می‌کند  ج) برای صرفه‌جویی حافظه  د) هیچ دلیلی

۱۱. (کوتاه‌پاسخ) چرا تست Atomic را با نام صدا می‌زنیم، نه با شماره؟

۱۲. (بنویس‌rule) یک rule ‏Wazuh بنویس که هر فرزند interpreter ‏(cmd، powershell، pwsh، wscript، cscript) از WmiPrvSE را با level 10 بگیرد. (اشاره : S03، همان 103320)

۱۳. (بنویس‌query) query ‏Lucene بنویس که همه‌ی marker‌های تمرین روی WS02 را در indexer نشان دهد.

۱۴. (چندگزینه‌ای) در R2، ستون `regressed` چرا مهم است؟
الف) تعداد rule تازه را می‌گوید  ب) اگر یک re-test حتی یک technique را از دست داده باشد، این را نشان می‌دهد؛ regression خاموش بدترین نتیجه است  ج) زمان اجرا را می‌گوید  د) اهمیتی ندارد

۱۵. (کوتاه‌پاسخ) چرا امتیاز یک technique را «کمترین» (MIN) امتیاز step‌هایش می‌گیریم، نه بیشترین یا میانگین؟

۱۶. (کوتاه‌پاسخ) چرا یک layer ‏Navigator از محیط مشتری محرمانه است؟

۱۷. (سناریو) step ‏S06 در R1 هیچ alert نداد. چطور تشخیص می‌دهی که این یک data gap است یا یک rule gap، و چرا ترتیب رفعشان مهم است؟

۱۸. (سناریو) مدیر می‌گوید «پس حالا امن هستیم، چون 12 از 14 را می‌گیریم». پاسخت چیست؟

۱۹. (چندگزینه‌ای) چرا در emulation از obfuscator ‏plain-text استفاده می‌کنیم، نه حالت مخفی؟
الف) چون مخفی‌کاری کار نمی‌کند  ب) چون هدف سنجش detection است؛ اگر شکل پیش‌فرض را نگیریم، شکل مخفی را قطعاً نمی‌گیریم  ج) چون سریع‌تر است  د) چون Caldera حالت مخفی ندارد

۲۰. (کوتاه‌پاسخ) rule ‏103360 ‏(RMM) در R2 ‏fire کرد ولی امتیاز T1219 فقط 2 شد، نه 3. چرا، و این چه درسی درباره‌ی گزارش صادقانه دارد؟

## 9. سؤال‌های مصاحبه

جواب‌ها در پاسخ‌نامه‌ی مصاحبه، آخر فصل، جدا از آزمون.

۱. ‏[L1] فرق adversary emulation و penetration test را توضیح بده.

۲. ‏[L1] ‏Atomic Red Team چیست و یک «تست اتمی» چه اجزایی دارد؟

۳. ‏[L2] یک emulation که در lab خودت اجرا کردی را توضیح بده : از کجا شروع کردی و چطور نتیجه را اندازه گرفتی؟

۴. ‏[L2] یک تکنیک خانه‌اش در coverage map سبز بود ولی وقتی اجرا کردی چیزی fire نشد. چطور این اتفاق می‌افتد و چه کار می‌کنی؟

۵. ‏[L2] تفاوت visibility و detection در DeTT&CT چیست و چرا باید جدا اندازه‌شان گرفت؟

۶. ‏[L2] «چه کار اول می‌کنی» : یک step ‏emulation هیچ telemetry نداد (امتیاز 0). از کجا شروع می‌کنی؟

۷. ‏[L3] یک emulation plan برای یک مشتری خرده‌فروشی طراحی کن. از کجا تکنیک‌ها را می‌آوری و چند تا؟

۸. ‏[L3] مدیر می‌خواهد یک عدد واحد برای «بلوغ detection» ما. چه عددی می‌دهی و چه خطری دارد؟

۹. ‏[L3] (جواب بدیهی اشتباه است) یک مشتری می‌گوید coverage ‏ATT&CK ما 85% است. چرا این عدد به‌تنهایی تقریباً بی‌معنی است؟

۱۰. ‏[L3] (جواب بدیهی اشتباه است) بعد از یک ماه کار، re-test نشان می‌دهد چهار technique سبز شد. چرا اول به بهبودها نگاه نمی‌کنی؟

۱۱. ‏[L2] چرا emulation عمداً سروصدا می‌کند، و چه‌وقت باید مخفی‌کاری کنی؟

۱۲. ‏[L3] در یک purple team زنده، تیم قرمز یک رفتار را اجرا می‌کند و آبی چیزی نمی‌بیند. در همان جلسه چه کار می‌کنی و ترتیبش چیست؟

۱۳. ‏[L2] چطور مطمئن می‌شوی alert‌های تمرین metric‌های ماهانه را خراب نمی‌کنند؟

۱۴. ‏[L3] یک تست Atomic روی یک endpoint تولیدی مشتری چه ریسک‌هایی دارد و چطور کمشان می‌کنی؟

۱۵. ‏[L3] فرق بین «یک procedure را گرفتیم» و «این technique را پوشش می‌دهیم» را برای یک مدیر غیرفنی توضیح بده.

## 10. افزوده‌ها

### 10.1 نسخه‌ها در برابر release رسمی فعلی

تاریخ بررسی : 13 دسامبر 2026. baseline ‏lab تغییر نکرده؛ فقط اثر تفاوت‌ها گفته شده.

| مورد | ‏baseline / فرض این فصل | وضعیت رسمی فعلی | اثر روی این فصل |
|---|---|---|---|
| ‏ATT&CK | ‏v20.1 | ‏v20.1، در 5 نوامبر 2026 (صفحه‌ی Version History : «October 13, 2026 - current» برای v20؛ v20.1 جدیدترین داده). v21 پیدا نشد | بدون تغییر. همه‌ی ID‌ها با v20.1 |
| ‏Atomic Red Team (ماژول Invoke-AtomicRedTeam) | 2.3.0 | ‏2.3.0 آخرین در PowerShell Gallery، منتشرشده 20 مارس 2025، حداقل PowerShell 5.0 | بدون تغییر. مخزن `atomics` جدا به‌روز می‌شود؛ با نام تست صدا بزن |
| ‏MITRE Caldera | ‏خط 5.x ‏(«Magma») | وارد Apache Incubator در 19 دسامبر 2025، نام فعلی «Apache Caldera (incubating)»، repo ‏`apache/caldera`. آخرین نسخه‌ای که دیدم 5.3.0 بود (README به image‌های 5.4.0+ اشاره داشت) | نام و repo عوض شده. دستور نصب بخش 3.4 با `apache/caldera`. Python لازم بین منابع فرق داشت (3.8+ یا 3.11+) |
| ‏DeTT&CT | 2.2.0 | ‏2.2.0 (حدود 21 ژانویه 2026)، پشتیبانی از ATT&CK v18 (data component به‌جای data source). Python 3.8+ | نام data source‌های کلاسیک هنوز پذیرفته می‌شوند. اگر به نگاشت v18 رفتی، data component‌ها را چک کن |
| ‏ATT&CK Navigator | ‏5.3.2، layer 4.5 | ‏5.3.2 (21 آوریل 2026)، layer format 4.5 | عدد `versions` در فایل‌های layer با این هماهنگ است. با build خودت چک کن |
| ‏Wazuh | 4.14.11 | ‏4.14.11، آخرین 4.14 | بدون تغییر |

> ‏**نکته‌ی v18 و تقسیم tactic** : از ATT&CK v19 به بعد، Defense Evasion به دو tactic تقسیم شد : Stealth ‏(TA0005) و Defense Impairment ‏(TA0112)، و T1562.001 به T1685 رفت (همان چیزی که از L1-03 به بعد در این کتاب به کار رفته). این فصل با v20.1 نوشته شده و همان نگاشت را حفظ می‌کند. در R1/R2 هیچ step ای مستقیماً به T1685 نگاشته نشده.

### 10.2 افزوده‌های این فصل

هر کدام اجرا شده و در فایل‌ها یا متن هست.

- ‏**افزوده** : مقیاس چهارگانه‌ی امتیاز (3 detected / 2 partial / 1 logged / 0 blind) به‌جای «گرفت/نگرفت». دلیل : فرق 0 و 1 نوع کار و برآورد را عوض می‌کند (داده در برابر rule).
- ‏**افزوده** : `L3-03-score-run.py` با تابع خالصِ `score_step` و `--selftest`. امتیازدهی قابل بازتولید و قابل تست، نه دستی. مقایسه‌ی دو اجرا با `--compare` و ساخت خودکار layer قبل/بعد.
- ‏**افزوده** : marker دوتایی (شروع و cleanup) و run-log ماشینی. دلیل : alert‌های تمرین باید از metric جدا شوند و یک alert واقعی وسط تمرین نباید گم شود.
- ‏**افزوده** : `cleanup_delay_sec` در plan و runner. دلیل : پاک کردن سریع یک task خودش rule ‏103132 را fire می‌کند و تمرین alert جعلی می‌سازد.
- ‏**افزوده** : ستون `new_rule_since_R2` در plan، تا scorer در R1 و R2 انتظار متفاوتی داشته باشد و بهبود واقعی اندازه‌گیری شود، نه این‌که از اول rule‌های تازه را «موجود» فرض کند.
- ‏**افزوده** : `L3-03-gap-register.csv` با ستون «نوع fix» (data / rule / tuning). دلیل : جلسه‌ی مدیریت به «چه کار شد» نیاز دارد، نه «چند rule».
- ‏**افزوده** : پیوند به backlog ‏L3-01. ردیف‌های B-016 تا B-019 («تست Atomic برای …») با این فصل بسته می‌شوند؛ هر کدام حالا یک step در EP-2027-01 دارد.
- ‏**افزوده** : پنج rule تازه (103320، 103330، 103340، 103350، 103360) و marker (103300). هر کدام با level متناسب با پهنای سیگنال و با یادداشت FP. 103340 فقط بعد از ادغام fragment ‏Sysmon 7 معنی دارد.
- ‏**افزوده** : DeTT&CT برای ساختن «کف» visibility زیر هر ادعای coverage. دلیل : بدون آن، نمی‌دانی gap یک rule gap است یا یک data gap.
- ‏**افزوده (پیشنهاد برای بعد)** : لایه‌ی Zeek ‏ssl ‏server_name برای RMM، تا 103360 دیگر فقط فهرست‌محور نباشد (backlog B-012). و ادغام Security Onion با Wazuh تا beacon یک alert ‏real-time شود، نه فقط analytic (شروع در L1-05). هیچ‌کدام در این فصل پیاده نشد؛ فقط ثبت شد.
- ‏**افزوده (پیشنهاد برای بعد)** : کتابخانه‌ی emulation plan مرکز CTID (Center for Threat-Informed Defense) چند plan کامل (APT29، FIN6، Sandworm، …) و plan‌های micro دارد. برای تمرین بعدی، یک plan کامل را به‌جای یک plan ساختهٔ‌دست اجرا کن.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏github.com/redcanaryco/invoke-atomicredteam (releases، wiki : Execute/Logging/Prereqs/Cleanup/Custom-Input/Remote) | نسخه 2.3.0، نصب با `Install-AtomicRedTeam -getAtomics`، پارامترهای `-ShowDetailsBrief`، `-ShowDetails`، `-GetPrereqs`، `-CheckPrereqs`، `-Cleanup`، `-TestNames`، `-TestGuids`، `-PathToAtomicsFolder`، `-ExecutionLogPath`، `-LoggingModule`، `-TimeoutSeconds` (پیش‌فرض 120)، `-InputArgs`، `-PromptForInputArgs`، `-anyOS`، `-Session`؛ مسیر پیش‌فرض `C:\AtomicRedTeam`؛ log پیش‌فرض CSV در temp |
| ‏powershellgallery.com/packages/Invoke-AtomicRedTeam | ‏2.3.0، آخرین، 20 مارس 2025، PowerShell 5.0+ |
| ‏github.com/redcanaryco/atomic-red-team (صفحه‌های per-technique) | نام دقیق تست‌های ویندوزی T1082، T1482، T1069.002، T1047، T1053.005، T1003.001 (comsvcs)، T1003.003، T1136.002، T1543.003، T1569.002، T1219 (RustDesk)، T1572، T1490، T1574.001، T1059.001، T1021.002 |
| ‏caldera.readthedocs.io (Installing-Caldera، Basic-Usage، Server-Configuration، plugins/sandcat) | نصب با `--insecure --build`، پورت 8888، planner‌های atomic/batch/buckets، مفاهیم ability/adversary/fact/operation، agent ‏Sandcat و گروه پیش‌فرض `red`، معنی `--insecure` (استفاده از `conf/default.yml`)، کاربر/کلید پیش‌فرض در default.yml |
| ‏incubator.apache.org/projects/caldera.html و github.com/apache/caldera | ورود به Apache Incubator در 19 دسامبر 2025، نام «Apache Caldera (incubating)»، NodeJS 16+، Python (3.8+ یا 3.11+ بسته به صفحه) |
| ‏github.com/rabobank-cdc/DeTTECT (releases، wiki : Data-quality، Visibility-scoring، Detection-scoring، Help-texts، YAML-introduction) و sample-data | نسخه 2.2.0، پشتیبانی ATT&CK v18، پنج بعد کیفیت داده، دامنه‌ی نمره‌ی visibility (0..4) و detection (1-..5)، subcommand‌های ds/v/d/g/e/ge و flag‌های `-fd`/`-ft`/`-l`/`-e`/`-o`، ساختار YAML (`file_type: data-source-administration` و `technique-administration`، `score_logbook`، `data_quality`، `applicable_to`) |
| ‏github.com/mitre-attack/attack-navigator (releases، CHANGELOG، LAYERFORMATv4_5) | نسخه 5.3.2 (21 آوریل 2026)، layer format 4.5 و مشخصاتش |
| ‏attack.mitre.org (Updates، Version History) | ‏v20.1 جدیدترین؛ v20 از 13 اکتبر 2026 |
| ‏github.com/center-for-threat-informed-defense/adversary_emulation_library | فهرست plan‌های کامل (APT29، FIN6، FIN7، Sandworm، Turla، …) و micro plan‌ها |
| ‏The DFIR Report، «From Bing Search to Ransomware» (2026-06-29) | منبع CTI رفتارها؛ همان گزارش L3-01 بخش 4. رفتارها از جدول L3-01 بخش 4.3 گرفته شدند، نه دوباره از گزارش |
| فصل‌های این کتاب | ‏L3-01 (backlog، rule‌های 103110-103138، تحلیل‌های شبانه)، L3-02 (coverage، inventory، 103230)، L2-02 (102213)، L2-06 (fragment‌های Sysmon 7 و 10)، L1-07 (101723، 101725)، L3-08 (marker 103810) |

از حافظه، بدون جست‌وجوی این نوبت : جزئیات دقیق هر تست Atomic (دستور داخلی)، شکل دقیق پیام‌های Wazuh برای parent‌های Sysmon، و معنی تک‌تک field‌های event‌های ویندوز. همه در بخش 10.4 علامت خورده‌اند.

### 10.4 موارد نامطمئن برای تأیید در lab

۱. این‌که تست Atomic ‏«DLL Search Order Hijacking - amsi.dll» کدام binary میزبان را اجرا می‌کند و آیا 103138 (فهرست consent/fodhelper/…) اصلاً روی آن fire می‌کند یا نه. فرض فصل : fire نمی‌کند، پس S06 در R1 یک gap تمام‌عیار است. با `-ShowDetails` و بعد logtest چک کن.
۲. این‌که `imageLoaded` نام درست field ‏Sysmon 7 در Wazuh است و 61607 واقعاً parent ‏rule ‏Sysmon 7 است. با `wazuh-logtest -v` چک کن.
۳. این‌که fragment ‏Sysmon 7 ‏L2-06 واقعاً load شدن `amsi.dll` از پوشه‌ی کاربر را log می‌کند (sysmon-modular مجموعه‌ی محدودی از ImageLoad را می‌گیرد). ممکن است config را باید گشاد کرد.
۴. شکل دقیق command line ای که تست «Execute a Command as a Service» می‌سازد و این‌که 101723 (ImagePath مشکوک) روی آن fire می‌کند.
۵. این‌که تست T1003.003 «Create Volume Shadow Copy with vssadmin» دقیقاً `vssadmin create shadow` را اجرا می‌کند و `originalFileName` آن `VSSADMIN.EXE` است (برای telemetry_query و 103330).
۶. این‌که Defender روی WS02 جلوی تست comsvcs (S07) را می‌گیرد یا نه، و این‌که 1116/1117 قبل یا بعد از Sysmon 10 می‌آید (همان ابهام L2-06).
۷. id‌های واقعی ability‌های Caldera در Stockpile برای discovery و WMI راه دور. id‌های `L3-03-caldera-ep-2027-01.yml` placeholder‌اند.
۸. دستور دقیق deploy ‏Sandcat که UI می‌دهد، و این‌که agent با sleep پیش‌فرض 30/60 در گروه `red` ظاهر می‌شود.
۹. این‌که Caldera server روی Linux ‏attacker بدون مشکل بالا می‌آید و Python/NodeJS لازم روی Kali موجود است (نسخه‌ی Python بین منابع فرق داشت).
۱۰. نام و flag دقیق subcommand‌های DeTT&CT در 2.2.0 (صفحه‌ی Help-texts که خواندم ممکن است از 2.2.0 عقب‌تر باشد؛ آخرین ویرایش مه 2025). `-o` در حالت d یک boolean است ولی در حالت g یک مقدار می‌گیرد.
۱۱. این‌که beacon ‏Caldera روی 8080/8888 را تحلیل شبانه‌ی `L3-01-beacon-hunt.py` با امتیاز کافی می‌گیرد (sleep 30/60 با jitter 2/8 یعنی فاصله‌ی منظم؛ ولی مدت اجرا باید به اندازه‌ی `--min-conns` باشد).
۱۲. این‌که scorer با `terms` روی `rule.id` در 4.14.11 درست کار می‌کند (type ‏field ‏rule.id در mapping ‏Wazuh keyword است یا عددی).
۱۳. عدد `versions.navigator` در فایل‌های layer (5.3.2) با نسخه‌ی Navigator که در lab نصب می‌کنی؛ اگر نشناسد، فایل باز نمی‌شود.
۱۴. این‌که نگاشت رفتارهای گزارش DFIR به technique‌های v20.1 (از L3-01 بخش 4.3) هنوز درست است؛ جای چند technique بعد از تقسیم Defense Evasion عوض شده و باید با سایت ATT&CK چک شود.
۱۵. نمره‌های data_quality در `L3-03-dettect-data-sources.yaml` تخمین‌اند، نه اندازه‌گیری. در lab خودت با شمردن host‌های فرستنده و چک field‌ها واقعی‌شان کن.
۱۶. این‌که تست T1219 «RustDesk Files Detected Test on Windows» واقعاً RustDesk را اجرا یا فقط فایل‌هایش را می‌سازد (نام تست «Files Detected» است)، و این‌که `originalFileName` یا نام image با الگوی 103360 می‌خورد.
۱۷. این‌که `L3-01-Invoke-ScenarioSeed.ps1 -Part Target/Remove` همان گروه firewall ‏WMI را که Caldera برای S03 لازم دارد باز/بسته می‌کند.
۱۸. پایداری شماره‌ی تست‌های Atomic ذکرشده؛ نام‌ها از مخزن در تاریخ بررسی آمده‌اند و ممکن است تغییر کنند.

## پاسخ‌نامه‌ی آزمون

**۱. ب.** emulation عمداً کم‌مخفی است و پوشش را می‌سنجد؛ red team مخفی است و کل سازمان را آزمون می‌کند.

**۲. ج.** امتیاز 1 یعنی داده‌ی خام در archives هست ولی alert مفیدی نیست. این یک gap است که با نوشتن rule بسته می‌شود (نه با آوردن داده، که مال امتیاز 0 است).

**۳.** چون plan باید قابل‌دفاع باشد : باید بتوانی به مدیر بگویی چرا **این** تکنیک‌ها. گزارش CTI یک threat model می‌دهد (کدام مهاجم، چه رفتاری)، و plan را به یک تهدید واقعیِ شبیه محیط ما وصل می‌کند. فهرست تصادفی این توجیه را ندارد و ممکن است رفتارهای بی‌ربط را تست کند.

**۴.** امتیاز 0 یعنی داده نیست؛ رفعش کار زیرساخت است (اضافه کردن یک data source، تنظیم Sysmon، GPO). امتیاز 1 یعنی داده هست و فقط rule لازم است؛ کار detection engineering و معمولاً سریع‌تر. اگر این دو را قاطی کنی، برآورد زمان و هزینه‌ات به مدیر غلط می‌شود.

**۵. ب.** DeTT&CT به کیفیت و کامل بودن داده نمره می‌دهد و «کف» را می‌سازد : اگر visibility صفر باشد، هیچ rule ای کمک نمی‌کند. emulation می‌گوید چه نگرفتی؛ DeTT&CT می‌گوید اصلاً می‌توانستی ببینی.

**۶. ج.** MITRE Caldera، با agent راه‌دور و adversary profile برای اجرای یک زنجیره‌ی مرتب. Atomic برای رفتار منفرد است.

**۷.** marker هیچ چیز را allow نمی‌کند؛ detection‌های واقعی همچنان fire می‌شوند (هدف تمرین همین است). marker فقط یک برچسب است تا بعداً با host و بازه‌ی زمانی، alert‌های تمرین را از metric‌ها و گزارش جدا کنی.

**۸.** S03 (اجرای WMI روی WS02) امتیاز 1 گرفت : هیچ rule مورد انتظاری نبود (`expected` 0) و هیچ fire نشد (`got` 0)، ولی 3 event خام در archives هست. یعنی داده رسید ولی alert نداریم — یک gap. (علت : 103130 فقط شکل ADMIN$ را می‌گیرد.)

**۹.** `expected` برابر 2 است چون برای S09 دو rule انتظار داشتیم : 103135 (ساخت حساب با net/PowerShell) و 103136 (نام شبیه حساب سرویس). هر دو fire کردند (`got` 2)، پس امتیاز 3.

**۱۰. ب.** چون پاک کردن یک scheduled task کمتر از دو دقیقه بعد از ساختش، خودش الگوی مهاجم است و rule ‏103132 ‏(L3-01) آن را می‌گیرد؛ تمرین یک alert جعلی می‌سازد. `cleanup_delay_sec` این را جلوگیری می‌کند.

**۱۱.** چون شماره‌ی تست‌ها با به‌روزرسانی مخزن `atomics` عوض می‌شوند؛ نام پایدارتر است. صدا زدن با شماره یک روز به تست اشتباه منتهی می‌شود.

**۱۲.** نمونه (همان 103320) :
```xml
<rule id="103320" level="10">
  <if_sid>61603, 61618</if_sid>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)\\wmiprvse\.exe$</field>
  <field name="win.eventdata.originalFileName" type="pcre2">(?i)^(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\.exe$</field>
  <description>WmiPrvSE spawned $(win.eventdata.originalFileName) on $(win.system.computer)</description>
  <mitre><id>T1047</id></mitre>
</rule>
```
هر قید دیگری (مثل محدود کردن به host خاص یا منفی‌کردن فرزندهای مجازِ SCCM) هم قابل‌قبول است اگر توضیح داده شود.

**۱۳.** `rule.id:103300 AND agent.name:WS02` (یا `data.win.eventdata.commandLine:*L303-EMU*` اگر rule را فرض نگیری).

**۱۴. ب.** ستون regressed نشان می‌دهد آیا re-test حتی یک technique را از دست داده (مثلاً rule ای که موقع refactor شکسته). regression خاموش بدترین نتیجه‌ی یک پروژه‌ی detection است و باید قبل از گزارش حل شود.

**۱۵.** چون پوشش برای procedure است، نه technique. اگر یک procedure از یک technique کور باشد، نباید پشت یک procedure دیگر که دیده می‌شود پنهان شود. MIN محافظه‌کار است و ضعیف‌ترین حلقه را نشان می‌دهد؛ بیشترین یا میانگین پوشش را بیش از واقع نشان می‌دهند.

**۱۶.** چون layer دقیقاً می‌گوید مهاجم کجا دیده **نمی‌شود** : نقشه‌ی نقاط کور. اگر فاش شود، به مهاجم می‌گوید از کجا وارد شود. برای همین از کپی offline استفاده کن و layer مشتری را روی سایت عمومی باز نکن.

**۱۷.** اول telemetry_query را می‌زنی : آیا event خام (Sysmon 7 load) در archives هست؟ اگر نیست، data gap است (Sysmon 7 جمع نمی‌شود) و باید اول config/fragment را درست کنی. اگر هست ولی alert نیست، rule gap است و فقط rule می‌نویسی. DeTT&CT همین را به‌شکل visibility نشان می‌دهد. ترتیب مهم است : اگر اول rule بنویسی روی داده‌ای که وجود ندارد، rule هرگز fire نمی‌کند و وقت تلف می‌شود (داده قبل از منطق).

**۱۸.** «12 از 14» یعنی روی این 14 رفتارِ گروه Akira این‌قدر پوشش داریم؛ نه یعنی امن هستیم. بقیه‌ی ماتریس ATT&CK سنجیده نشده، دو مورد هنوز کامل نیست، و پوشش برای procedure است نه کل technique. امنیت یک حالت نیست؛ این عدد فقط پوشش روی یک threat model مشخص را می‌گوید.

**۱۹. ب.** چون هدف سنجش detection است، نه فرار. اگر شکل پیش‌فرض و شناخته‌شده را نمی‌گیریم، شکل مخفی را قطعاً نمی‌گیریم. فرار را به یک تمرین red team جدا می‌سپاری.

**۲۰.** چون 103360 فهرست‌محور است : فقط binary‌های RMM که در فهرست هستند را می‌گیرد. RustDesk در فهرست بود پس fire کرد، ولی یک ابزار RMM خارج از فهرست هنوز کور است. پس پوشش واقعی «fair» است، نه «good». درس گزارش صادقانه : امتیاز را با شکل واقعی rule بده، نه با یک تست موفق؛ وگرنه به مدیر و به خودت دروغ گفته‌ای.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ ۱ ‏[L1] : emulation در برابر pentest

مدل : pentest دنبال پیدا کردن و اثبات آسیب‌پذیری‌های قابل‌exploit است؛ emulation رفتارهای یک مهاجم مشخص را بازسازی می‌کند تا بسنجد آیا detection آن‌ها را می‌گیرد. pentest می‌گوید «از این‌جا می‌شود وارد شد»؛ emulation می‌گوید «اگر از این‌جا وارد شد، آیا می‌بینیمش».
آنچه می‌سنجند : pentest سطح حمله را می‌سنجد؛ emulation پوشش detection را.
مصاحبه‌گر چه را می‌سنجد : این‌که فرق «آیا نفوذپذیرم» و «آیا نفوذ را می‌بینم» را می‌فهمی.
پاسخ ضعیف و چرا : «هر دو هک کردن‌اند.» — نقش دفاعی emulation را نمی‌بیند.
سؤال پیگیری محتمل : کدام‌یک برای یک SOC تازه مفیدتر است؟ پاسخ کوتاه : emulation، چون جهت می‌دهد که چه detection بسازی.

### پاسخ ۲ ‏[L1] : Atomic Red Team

مدل : یک کتابخانه‌ی عمومی از تست‌های کوچک نگاشته‌شده به ATT&CK. هر تست : نام و شماره، توضیح، platform، input arguments با پیش‌فرض، dependencies، executor با دستور، و cleanup_command. با `Invoke-AtomicTest` اجرا می‌شود.
مصاحبه‌گر چه را می‌سنجد : این‌که واقعاً با آن کار کرده‌ای، نه فقط اسمش را شنیده‌ای.
پاسخ ضعیف : «ابزار هک اتمی.» — ساختار و بخش cleanup را نمی‌داند.
پیگیری : چرا cleanup مهم است؟ پاسخ کوتاه : بدون آن اثر تست می‌ماند و بعداً مثل یک یافته‌ی واقعی دیده می‌شود.

### پاسخ ۳ ‏[L2] : یک emulation در lab خودت

مدل (از lab این فصل) : از گزارش Akira یک plan ده‌مرحله‌ای ساختم (EP-2027-01)، با Atomic و Caldera در lab ‏L1-03 اجرا کردم، هر step را با marker احاطه کردم، و با یک scorer امتیاز 3/2/1/0 به هر technique دادم بر پایه‌ی این‌که alert مورد انتظار fire کرد، فقط داده رسید، یا هیچ. بعد layer قبل/بعد ساختم.
مصاحبه‌گر چه را می‌سنجد : این‌که یک تمرین واقعی را از طراحی تا اندازه‌گیری برده‌ای.
پاسخ ضعیف : «چند تا Atomic زدم و alert‌ها را دیدم.» — روش اندازه‌گیری و تفکیک تمرین از واقعی ندارد.
پیگیری : چطور نتیجه را قابل بازتولید کردی؟ پاسخ کوتاه : run-log ماشینی و scorer، نه قضاوت دستی.

### پاسخ ۴ ‏[L2] : خانه‌ی سبزی که fire نشد

مدل : خانه سبز یعنی یک rule با آن tag هست، نه این‌که این procedure را می‌گیرد. اول چک می‌کنم آیا event خام رسید (telemetry_query). اگر رسید، rule موجود این شکل را نمی‌گیرد (مثل 103130 که فقط ADMIN$ را می‌گرفت) و باید rule را گشاد یا یک rule تازه بنویسم. اگر نرسید، data gap است.
مصاحبه‌گر چه را می‌سنجد : این‌که فرق map و detect را می‌فهمی و متد عیب‌یابی داری.
پاسخ ضعیف : «decoder را درست می‌کنم.» — فرض می‌کند مشکل همیشه در pipeline است.
پیگیری : چرا این خانه اصلاً سبز بود؟ پاسخ کوتاه : coverage فقط وجود tag را می‌شمارد، نه نتیجه‌ی تست را.

### پاسخ ۵ ‏[L2] : visibility در برابر detection در DeTT&CT

مدل : visibility یعنی چقدر می‌توانی ببینی (بر پایه‌ی data component و کیفیتشان، نمره 0..4)؛ detection یعنی چقدر واقعاً تشخیص می‌دهی (نمره 1-..5). جدا اندازه می‌گیری چون detection بدون visibility ممکن نیست : اگر داده نیست، rule هم بی‌فایده است. visibility کف است، detection سقف روی آن.
مصاحبه‌گر چه را می‌سنجد : این‌که می‌دانی gap می‌تواند data باشد نه rule.
پاسخ ضعیف : «هر دو یکی‌اند.» — تفاوت کلیدی را نمی‌بیند.
پیگیری : visibility را از کجا می‌آوری؟ پاسخ کوتاه : از فهرست data source‌های واقعاً‌متصل و proven، با نمره‌ی کیفیت.

### پاسخ ۶ ‏[L2] : step با امتیاز 0

مدل : امتیاز 0 یعنی هیچ telemetry. اول نمی‌روم سراغ rule. چک می‌کنم آیا data source لازم اصلاً روی آن host جمع می‌شود (آیا Sysmon آن event را log می‌کند، آیا channel در agent.conf هست، آیا audit policy روشن است). این یک کار زیرساخت است. بعد که داده آمد، تازه rule معنی دارد.
مصاحبه‌گر چه را می‌سنجد : این‌که ترتیب داده‌قبل‌از‌rule را رعایت می‌کنی.
پاسخ ضعیف : «یک rule می‌نویسم.» — rule روی داده‌ی نبوده هرگز fire نمی‌کند.
پیگیری : از کجا می‌فهمی data source کجا کم است؟ پاسخ کوتاه : DeTT&CT یا یک canary مثل L1-03.

### پاسخ ۷ ‏[L3] : طراحی plan برای خرده‌فروش

مدل : از CTI مرتبط با خرده‌فروشی شروع می‌کنم (گروه‌هایی که POS و کارت را هدف می‌گیرند، گزارش‌های عمومی DFIR، ATT&CK ‏group pages). تکنیک‌های پرتکرار آن گروه‌ها را با threat model محیط تقاطع می‌دهم، و حدود 10 تا 20 رفتار پراولویت انتخاب می‌کنم که داده‌شان را دارم. بعد هر رفتار را به یک تست Atomic یا ability ‏Caldera نگاشته و plan را با انتظار telemetry و detection می‌نویسم.
مصاحبه‌گر چه را می‌سنجد : این‌که plan را از تهدید می‌سازی، نه از هوس.
پاسخ ضعیف : «همه‌ی ATT&CK را تست می‌کنم.» — نه شدنی است نه هدفمند.
پیگیری : چرا نه همه‌ی ماتریس؟ پاسخ کوتاه : زمان و معنا؛ اولویت از threat model می‌آید.

### پاسخ ۸ ‏[L3] : یک عدد برای بلوغ detection

مدل : یک عدد مفیدِ ممکن : درصد تکنیک‌های پراولویتِ emulation‌شده که detection تست‌شده و معتبر در 90 روز اخیر دارند. خطرش : هر عدد واحد ساده‌سازی است؛ همیشه با دامنه («روی این N تکنیک پراولویت») و با متد (emulation تکرارپذیر) همراهش کن، وگرنه به یک عدد نمایشی تبدیل می‌شود.
مصاحبه‌گر چه را می‌سنجد : این‌که هم می‌توانی یک عدد بدهی هم خطرش را می‌شناسی.
پاسخ ضعیف : «درصد ATT&CK ‏covered.» — تله‌ی map=detect.
پیگیری : اگر مدیر فقط عدد را روی اسلاید بگذارد؟ پاسخ کوتاه : جمله‌ی دامنه را کنارش اجباری می‌کنم.

### پاسخ ۹ ‏[L3] : چرا 85% coverage تقریباً بی‌معنی است

مدل (جواب بدیهی اشتباه است) : جواب بدیهی «خوب است، بالاست» غلط است. 85% معمولاً یعنی 85% تکنیک‌ها حداقل یک rule با آن tag دارند — یعنی map، نه detect. نمی‌گوید rule‌ها تست شده‌اند، نمی‌گوید داده می‌رسد، و پوشش برای procedure است نه کل technique. یک rule کور هم خانه را سبز می‌کند. عدد معنی‌دار از emulation می‌آید : چند تکنیک را واقعاً اجرا کردیم و گرفتیم.
مصاحبه‌گر چه را می‌سنجد : این‌که فریب عدد بزرگ را نمی‌خوری.
پاسخ ضعیف : «85% عالی است.»
پیگیری : چطور عدد بهتری می‌سازی؟ پاسخ کوتاه : امتیاز emulation ‏(detected/partial/logged/blind) با تست تکرارپذیر.

### پاسخ ۱۰ ‏[L3] : چرا اول regression

مدل (جواب بدیهی اشتباه است) : جواب بدیهی «به چهار بهبود نگاه کن» ناقص است. اول ستون regressed را چک می‌کنم : آیا re-test حتی یک تکنیک را از دست داده؟ یک rule که موقع refactor شکسته یا یک data source که قطع شده می‌تواند پوشش را بی‌صدا پایین بیاورد. regression خاموش از چهار بهبود مهم‌تر است و باید قبل از جلسه حل شود.
مصاحبه‌گر چه را می‌سنجد : این‌که می‌دانی بهبود و regression دو روی یک re-test‌اند.
پاسخ ضعیف : «چهار تا سبز شد، گزارش می‌کنم.»
پیگیری : regression را چطور پیدا می‌کنی؟ پاسخ کوتاه : خروجی `--compare` و ستون change با علامت DOWN.

### پاسخ ۱۱ ‏[L2] : چرا emulation سروصدا می‌کند

مدل : هدف emulation سنجش detection است، نه فرار. عمداً شکل پیش‌فرض و شناخته‌شده را اجرا می‌کنی (obfuscator خاموش)، چون اگر همان را نگیریم، شکل مخفی را قطعاً نمی‌گیریم. مخفی‌کاری را برای یک تمرین red team جدا می‌گذاری، وقتی می‌خواهی بدانی آیا یک مهاجم ماهر از دید ما رد می‌شود.
مصاحبه‌گر چه را می‌سنجد : این‌که فرق هدف emulation و red team را می‌فهمی.
پاسخ ضعیف : «باید همیشه مخفی باشیم تا واقعی باشد.» — هدف را اشتباه گرفته.
پیگیری : کی مخفی‌کاری ارزش دارد؟ پاسخ کوتاه : وقتی detection پایه آماده است و می‌خواهی توان evasion را بسنجی.

### پاسخ ۱۲ ‏[L3] : purple team زنده، آبی چیزی ندید

مدل : همان‌جا و به ترتیب : (۱) اول چک می‌کنم داده رسید یا نه — telemetry_query. (۲) اگر داده نیست، data gap را ثبت می‌کنم و (اگر ممکن است) config/Sysmon را همان جلسه گشاد می‌کنم، بعد رفتار را دوباره اجرا می‌کنیم. (۳) اگر داده هست، یک rule پیش‌نویس می‌نویسم، با logtest روی همان event تست می‌کنم، و دوباره اجرا می‌کنیم تا fire را ببینیم. (۴) همه را در gap register با نوع fix ثبت می‌کنم.
مصاحبه‌گر چه را می‌سنجد : این‌که متد داری و داده را قبل از rule چک می‌کنی.
پاسخ ضعیف : «سریع یک rule می‌نویسم.» — ممکن است روی داده‌ی نبوده بنویسد.
پیگیری : اگر داده بود ولی rule در جلسه fire نشد؟ پاسخ کوتاه : با logtest روی رویداد واقعی اشکال منطق را پیدا می‌کنم، نه با حدس.

### پاسخ ۱۳ ‏[L2] : جدا کردن alert تمرین از metric

مدل : هر رفتار را با یک marker (یک canary با رشته‌ی یکتا) احاطه می‌کنم که یک rule سطح‌پایین آن را ثبت می‌کند، و یک run-log با host و بازه‌ی زمانی نگه می‌دارم. در گزارش ماهانه، alert‌هایی که با host و پنجره و marker تمرین می‌خورند را فیلتر می‌کنم. marker چیزی را allow نمی‌کند؛ فقط برچسب جداکننده است.
مصاحبه‌گر چه را می‌سنجد : این‌که به خراب شدن metric با alert تمرین فکر کرده‌ای.
پاسخ ضعیف : «یادم می‌ماند کدام تمرین بود.» — حافظه مقیاس‌پذیر و قابل‌اعتماد نیست.
پیگیری : اگر یک حادثه‌ی واقعی وسط پنجره‌ی تمرین بیفتد؟ پاسخ کوتاه : marker فقط marker را جدا می‌کند؛ هر alert واقعیِ همان پنجره باید دستی بررسی شود، نه کورکورانه بسته.

### پاسخ ۱۴ ‏[L3] : ریسک Atomic روی endpoint تولیدی مشتری

مدل : ریسک‌ها : اثر باقی‌مانده (task/service که پاک نشده)، تغییر ناخواسته‌ی سیستم، تداخل با AV که ممکن است فایل را قرنطینه کند، و ساختن داده‌ی گمراه‌کننده برای تیم. کاهش : snapshot یا محیط تست اول، انتخاب تست‌های کم‌اثر، خواندن executor و cleanup قبل از اجرا، marker و اطلاع به تیم، و اجتناب از تست‌های مخرب (رمزگذاری، حذف) روی سیستم زنده.
مصاحبه‌گر چه را می‌سنجد : احتیاط عملیاتی، نه شجاعت.
پاسخ ضعیف : «Atomic امن است، همه‌جا می‌زنم.» — خطرناک.
پیگیری : کدام تکنیک‌ها را هرگز روی سیستم تولیدی زنده نمی‌زنی؟ پاسخ کوتاه : impact (T1486، T1490) و هر چیزی که credential واقعی می‌سازد یا سرویس را می‌خواباند.

### پاسخ ۱۵ ‏[L3] : procedure در برابر technique برای مدیر

مدل : «یک technique مثل در است؛ procedure‌ها راه‌های مختلف باز کردن همان در. ما یک راه را تست کردیم و گرفتیم. یعنی آن راه را می‌بینیم، نه لزوماً همه‌ی راه‌ها را. برای همین می‌گوییم این تکنیک حداقل یک راهِ پوشش‌داده‌شده دارد، نه این‌که کامل پوشیده است.»
مصاحبه‌گر چه را می‌سنجد : این‌که می‌توانی یک مفهوم فنی را بدون دروغ ساده کنی.
پاسخ ضعیف : «این تکنیک را 100% می‌گیریم.» — دروغ، چون فقط یک procedure تست شده.
پیگیری : چطور پوشش procedure‌های بیشتر را می‌سنجی؟ پاسخ کوتاه : step‌های بیشتر از همان technique در plan، یا یک plan کامل‌تر از کتابخانه‌ی CTID.

---

> پایان فصل L3-03. این فصل ابزارهای Atomic Red Team، MITRE Caldera، ATT&CK Navigator و DeTT&CT را به lab اضافه کرد (بخش 3.3 و 3.4 و 3.7) و پنج rule تازه (103300، 103320، 103330، 103340، 103350، 103360) و فایل‌های همراه را تحویل داد. فصل بعدی که به این تکیه می‌کند : L3-04 (DFIR در مقیاس با Velociraptor)، که همان رفتارهای emulation را روی همه‌ی endpoint‌ها scope می‌کند.

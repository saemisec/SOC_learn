# L3-06 : Cyber threat intelligence

> نسخه‌ها و مرجع‌های این فصل : MISP شاخه‌ی 2.5 روی Ubuntu Server 24.04 با نصب‌کننده‌ی رسمی `INSTALL.ubuntu2404.sh` (آخرین نسخه‌ای که دیدم 2.5.50 است و این عدد را فقط از یک منبع غیررسمی گرفتم؛ بخش 10.1)، MISP 3.0 که از 16 اکتبر 2026 در حالت Early Access است و در این فصل استفاده نمی‌شود، OpenCTI 7.x با نام‌گذاری تازه‌ی `7.YYMMDD.N` (فقط در مفاهیم و یک افزوده‌ی اختیاری)، STIX 2.1 و TAXII 2.1 (هر دو OASIS Standard از 10 ژوئن 2021؛ errata 01 برای STIX در 2 آوریل 2025)، TLP 2.0 از FIRST، Wazuh 4.14.11، Sysmon 15.21 با schema 4.91، Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Velociraptor 0.77.4 از L3-04، MITRE ATT&CK v20.1 (ماتریس Enterprise)، و ICD 203 برای زبان تخمینی.
> جست‌وجوی وب در نوشتن این فصل انجام شد (13 دسامبر 2026). چه چیزی را کجا چک کردم در بخش 10.3 آمده.
> نمونه‌ها ساختگی هستند : همه‌ی event‌ها، alert‌ها، خروجی API‌ها، خروجی اسکریپت‌ها و صفحه‌های MISP برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم، با as-built ‏L1-03 و با پرونده‌ی T-2141 در L3-04 سازگارند.
> گزارش «VendorX SR-2027-14» و گروه «VX-217» ساختگی‌اند. هیچ vendor یا گروه واقعی پشتشان نیست. IP‌ها و دامنه‌های «اینترنتی» از محدوده‌های مستندسازی‌اند (‏192.0.2.0/24، 198.51.100.0/24، 203.0.113.0/24 از RFC 5737 و دامنه‌های `.example` از RFC 2606)، مثل L1-06. hash‌های گزارش ساختگی‌اند و با هیچ فایل واقعی match نمی‌شوند.
> اسکریپت‌ها و rule‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : نصب MISP و SOC in Action دوشنبه 12 ژوئیه 2027. انتشار گزارش VendorX سه‌شنبه 13 ژوئیه 2027. سناریوی بخش 4 (درخواست INT-2027-014) چهارشنبه 14 ژوئیه 2027، از 08:05 تا 13:20.
> پیش‌نیاز : L1-03 (lab)، L1-04 (زنجیره‌ی HTML smuggling به ISO و LNK در T-1040)، L1-06 (IOC، Pyramid of Pain، Admiralty code، TLP 2.0، CDB list و rule‌های 101600 تا 101612)، L1-07 (rule ‏101725 برای scheduled task)، L3-01 (archives و روش hunt)، L3-04 (پرونده‌ی T-2141 و Velociraptor)، L3-08 (retention لایه‌ای). این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه‌ای که این فصل اضافه می‌کند : یک host تازه به نام MISP01 ‏(10.10.10.55، VM ‏155، Ubuntu Server 24.04، agent ‏Wazuh 010 اختیاری). OpenCTI نصب نمی‌شود؛ دلیلش در بخش 2.10 و نسخه‌ی اختیاری‌اش در بخش 10.2 آمده.
> فایل‌های همراه در پوشه‌ی `L3-06/` :
> ‏`L3-06-install-misp01.sh`، `L3-06-misp-feeds.json`، `L3-06-misp-event-T2141.json`، `L3-06-misp-event-VX217.json`، `L3-06-campaign-report-SR-2027-14.md`، `L3-06-misp-to-wazuh.py`، `L3-06-custom-misp.py`، `L3-06-wazuh-ossec-additions.xml`، `L3-06-wazuh-rules.xml`، `L3-06-sigma-rules.yml`، `L3-06-retro-hunt.py`، `L3-06-stix-bundle-VX217.json`، `L3-06-taxii-pull.py`، `L3-06-pir-register.csv`، `L3-06-intel-brief-template.md`، `L3-06-intel-brief-INT-2027-014.md`.

## 1. هدف فصل

هر بار که یک گزارش امنیتی بزرگ منتشر می‌شود، یک مدیر همان سؤال را می‌پرسد : «این ما را هم گرفته؟»
جواب درست این سؤال یک search در SIEM نیست. یک محصول intelligence است : سؤال روشن، منبع سنجیده، شاهد از داده‌ی خودت، سطح اطمینان، و کاری که باید کرد.
در این فصل چرخه‌ی intelligence را از requirement تا feedback یاد می‌گیری، گزارش‌ها را با Diamond Model، kill chain و ATT&CK می‌شکافی، منبع را با Admiralty code می‌سنجی، و نتیجه را با زبان تخمینی استاندارد می‌نویسی.
در lab، ‏MISP را نصب می‌کنی، feed عمومی را وارد می‌کنی، IOC‌های MISP را به Wazuh می‌رسانی، روی داده‌ی گذشته retro-hunt می‌زنی، و یک intel brief یک‌صفحه‌ای می‌نویسی.
در کار واقعی این همان کاری است که Tier 3 یا تیم CTI برای SOC و مدیریت انجام می‌دهد، و همان چیزی که یک مشتری مستقل بعد از هر خبر بزرگ از تو می‌خواهد.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : «صفر hit، پس سالمیم»

چهارشنبه 14 ژوئیه 2027، ساعت 08:05.
مدیر IT لینک یک گزارش vendor را می‌فرستد : یک کارزار phishing با موضوع پاداش و حقوق، علیه شرکت‌های متوسط در خاورمیانه.
یک جمله هم اضافه می‌کند : «ساعت 14 جلسه‌ی هیئت‌مدیره است. ما را هم گرفته یا نه؟»

یک junior این کار را می‌کند :
فهرست IOC آخر گزارش را کپی می‌کند. ‏12 IP، دامنه و hash.
همه را در Wazuh می‌گردد. هیچ hit ای نیست.
ساعت 08:40 جواب می‌دهد : «بررسی شد. هیچ اثری از این کارزار در شبکه‌ی ما نیست.»

سه مشکل این جواب :

- ‏IOC‌های گزارش مال قربانی‌های دیگرند. طبق خود گزارش، فایل‌ها برای هر قربانی دوباره ساخته می‌شوند و C2 برای هر قربانی عوض می‌شود. نبودن آن‌ها در شبکه‌ی تو تقریباً هیچ چیزی را ثابت نمی‌کند.
- ‏event خام در lab فقط 21 روز نگه داشته می‌شود (L3-01). search روی archives یعنی search روی سه هفته‌ی اخیر، نه «همیشه».
- مدیر نپرسیده «این IP در log ما هست؟». پرسیده «ما در معرض خطریم، و اگر بله چه کنیم؟». این سؤال جواب سطح دیگری می‌خواهد.

آنچه یک senior در همان چهار ساعت پیدا می‌کند، در بخش 4 می‌آید.
خلاصه‌اش : IOC‌ها هیچ hit ای ندادند، ولی ابزار، نام task و user-agent گزارش با پرونده‌ی T-2141 در 17 ژوئن 2027 یکی بود.
یعنی جواب درست «بله، احتمالاً یک ماه پیش، و مهار شد؛ نشانه‌ای از فعالیت فعلی نداریم، با این محدودیت‌ها» بود، نه «هیچ اثری نیست».

درس این مثال : intelligence یعنی جواب دادن به یک سؤال تصمیم‌گیر با شاهد و سطح اطمینان. فهرست IOC فقط یکی از ورودی‌های آن است.

### 2.2 داده، اطلاعات، intelligence

در L1-06 بخش 2.4 این سه را جدا کردی. خلاصه‌ی لازم برای این فصل :

| سطح | مثال | چه کم دارد |
|---|---|---|
| ‏data | ‏`203.0.113.41` در یک feed | ‏context، تاریخ، ارتباط با تو |
| ‏information | «‏203.0.113.41 در ژوئن C2 یک loader بوده، طبق VendorX» | ارتباط با تصمیم تو |
| ‏intelligence | «این کارزار سازمان‌هایی با پروفایل ما را هدف گرفته؛ ابزارش در ژوئن در شبکه‌ی ما دیده شد؛ پیشنهاد : این سه detection و این آموزش، تا پایان ماه» | – |

‏intelligence سه ویژگی دارد : تحلیل شده، به محیط تو مربوط است، و به یک تصمیم کمک می‌کند.
اگر خواننده بعد از خواندن نمی‌داند چه کاری باید بکند یا نکند، چیزی که نوشته‌ای intelligence نیست، خبر است.

### 2.3 چرخه‌ی intelligence

مدل کلاسیک از دکترین اطلاعات نظامی آمده و در CTI با کمی تفاوت تکرار می‌شود.
بعضی منابع پنج مرحله می‌شمارند و بعضی شش. تفاوت فقط در این است که «پردازش» و «feedback» جدا شمرده شوند یا نه.

```mermaid
flowchart LR
  P["1. planning و direction<br/>requirement چیست؟"] --> C["2. collection<br/>از کجا داده بگیرم؟"]
  C --> PR["3. processing<br/>نرمال‌سازی، dedupe، ترجمه"]
  PR --> A["4. analysis و production<br/>معنی‌اش چیست؟"]
  A --> D["5. dissemination<br/>به چه کسی، با چه قالبی؟"]
  D --> F["6. feedback<br/>به کار آمد؟"]
  F --> P
```

| مرحله | سؤال در SOC | خروجی در این فصل | خطای رایج |
|---|---|---|---|
| ‏planning و direction | چه کسی چه تصمیمی می‌گیرد و چه چیزی لازم دارد؟ | ‏`L3-06-pir-register.csv`، ‏RFI ‏INT-2027-014 | جمع‌آوری بدون سؤال؛ «همه‌ی feed‌ها را وصل کن» |
| ‏collection | کدام منبع به این سؤال جواب می‌دهد؟ | ‏feed‌های MISP، گزارش VendorX، telemetry خود lab | فقط منبع بیرونی؛ telemetry خودت بهترین منبع است |
| ‏processing | داده قابل استفاده است؟ | ‏event در MISP، tag، warninglist، CDB list | ‏IOC بی‌انقضا، بدون TLP، تکراری |
| ‏analysis و production | این برای ما یعنی چه؟ | ‏Diamond، ATT&CK، ACH، brief | خلاصه کردن گزارش vendor به‌جای تحلیل |
| ‏dissemination | چه کسی، کی، با چه قالبی؟ | ‏brief یک‌صفحه‌ای، ticket برای detection، CDB برای SIEM | یک گزارش 20 صفحه‌ای برای هیئت‌مدیره |
| ‏feedback | به کار آمد؟ تصمیم گرفته شد؟ | ثبت در register، metric | هیچ‌وقت نپرسیدن |

نکته‌ی عملی : مرحله‌ی 1 و 6 همان‌هایی هستند که تیم‌های تازه‌کار جا می‌اندازند.
نتیجه‌اش یک TIP پر از IOC است که هیچ‌کس نمی‌داند برای چه جمع شده.

### 2.4 intelligence requirement

‏requirement سؤالی است که یک تصمیم‌گیر جوابش را لازم دارد.
بدون requirement، جمع‌آوری بی‌پایان است و هیچ معیاری برای «کافی» نداری.

سلسله‌مراتب رایج، با این هشدار که نام‌ها بین منابع کمی فرق می‌کند :

| سطح | یعنی | مثال برای corp.internal |
|---|---|---|
| ‏PIR ‏(Priority Intelligence Requirement) | سؤال اصلی مدیریت، گره‌خورده به یک تصمیم | کدام کارزارها در شش ماه آینده شرکت‌هایی با پروفایل ما را هدف می‌گیرند و با چه initial access ای؟ |
| ‏SIR ‏(Specific Intelligence Requirement) | شکستن PIR به سؤال‌های جزئی‌تر | کدام کارزار phishing با موضوع HR یا حقوق علیه شرکت‌های توزیع در منطقه فعال است؟ |
| ‏EEI ‏(Essential Elements of Information) | داده‌ی مشخصی که باید جمع شود | نام فایل lure، روش تحویل، TTP بعد از اجرا، شاخص‌های شبکه |
| ‏RFI ‏(Request for Information) | درخواست موردی خارج از برنامه | ایمیل مدیر IT در 14 ژوئیه |

فرض این فصل درباره‌ی شرکت : corp.internal یک شرکت توزیع با حدود 400 کاربر در خاورمیانه است، با Exchange on-premises ‏(EX01، L1-04)، دامنه‌ی AD، firewall ‏OPNsense و router ‏MikroTik.
این پروفایل در هیچ فصل قبلی تعریف نشده بود. برای این‌که «ارتباط با ما» معنی داشته باشد، این‌جا تعریفش کردم.

‏requirement خوب پنج ویژگی دارد :

| ویژگی | سؤال آزمون | ‏requirement بد | ‏requirement خوب |
|---|---|---|---|
| گره به تصمیم | جوابش چه چیزی را عوض می‌کند؟ | «درباره‌ی تهدیدها بگو» | «کدام سه TTP را تا پایان فصل detection کنیم؟» |
| مشخص | می‌شود جوابش را با شاهد داد؟ | «APT‌ها خطرناک‌اند؟» | «کارزار VX-217 در شبکه‌ی ما فعال است؟» |
| زمان‌دار | تا کی؟ تا کی معتبر است؟ | – | «تا 14:00 امروز، معتبر تا 30 روز» |
| صاحب دارد | چه کسی مصرفش می‌کند؟ | – | «مدیر IT و هیئت‌مدیره» |
| قابل جمع‌آوری | منبعی برایش داریم؟ | «نیت مهاجم چیست؟» | «TTP‌های گزارش‌شده در شبکه‌ی ما دیده می‌شوند؟» |

فایل `L3-06-pir-register.csv` چهار PIR این lab را با EEI، منبع، مصرف‌کننده و تاریخ بازبینی دارد.
ستون آخرش `feedback` است : هر بار که یک محصول برای آن PIR تحویل شد، نتیجه و تصمیم آن‌جا ثبت می‌شود. این همان مرحله‌ی 6 چرخه است.

### 2.5 سطح strategic، operational و tactical

یک گزارش واحد را سه مخاطب سه‌جور می‌خوانند.

| سطح | مخاطب | سؤال | افق | قالب | مثال از VX-217 |
|---|---|---|---|---|---|
| ‏strategic | هیئت‌مدیره، CISO، مدیر IT | چه ریسکی داریم و کجا سرمایه بگذاریم؟ | ماه تا سال | ‏brief یک‌صفحه‌ای، بدون اصطلاح فنی زیاد | «کارزارهای مالی علیه شرکت‌های توزیع منطقه رو به افزایش است؛ ما یک بار هدف شده‌ایم» |
| ‏operational | ‏SOC lead، incident lead، hunt | کارزار چطور کار می‌کند و چه کسی پشت آن است؟ | هفته تا ماه | گزارش کارزار، Diamond، ATT&CK | «تحویل با HTML smuggling، persistence با task هر 10 دقیقه، حرکت به لینوکس با SSH» |
| ‏tactical | ‏Tier 1 و 2، detection engineer | دقیقاً دنبال چه بگردم؟ | ساعت تا روز | ‏IOC، rule، query | «‏`DeviceSync/2.3 (+health)` در 4104؛ task ‏`\DeviceSyncUpdate`» |

بعضی منابع یک سطح چهارم به نام technical هم دارند : خود IOC‌ها، جدا از TTP. در این کتاب technical جزو tactical حساب می‌شود.
نکته‌ی مهم این نیست که کدام تقسیم‌بندی درست است. نکته این است که یک محصول برای یک سطح نوشته می‌شود.
‏brief هیئت‌مدیره با فهرست hash شروع نمی‌شود، و rule ‏Sigma با «ریسک ژئوپلیتیک».

### 2.6 Diamond Model

‏Diamond Model of Intrusion Analysis را Caltagirone، Pendergast و Betz در سال 2013 منتشر کردند.
ایده‌ی اصلی : هر event نفوذ چهار جزء دارد که همیشه به هم وصل‌اند.

```mermaid
flowchart TB
  ADV["Adversary<br/>چه کسی؟<br/>VX-217 (طبق VendorX)"]
  CAP["Capability<br/>با چه ابزاری؟<br/>devsync.cmd، task هر 10 دقیقه"]
  INF["Infrastructure<br/>از کجا؟<br/>sync.l304lab.test → 10.10.99.5"]
  VIC["Victim<br/>علیه چه کسی؟<br/>WS02، s.rahimi، corp.internal"]
  ADV --- CAP
  ADV --- INF
  CAP --- VIC
  INF --- VIC
  ADV -. "socio-political" .- VIC
  CAP -. "technology" .- INF
```

چهار جزء اصلی (core features) :

| جزء | یعنی | در T-2141 |
|---|---|---|
| ‏adversary | بازیگر یا اپراتور | ناشناخته در 17 ژوئن. بعد از 14 ژوئیه : احتمالاً VX-217 |
| ‏capability | ابزار و تکنیک | ‏`devsync.cmd`، `devsync.sh`، task ‏`\DeviceSyncHealth`، cron |
| ‏infrastructure | آنچه برای رساندن capability استفاده شده | ‏`sync.l304lab.test`، ‏10.10.99.5 |
| ‏victim | هدف : سازمان، آدم، دارایی | ‏WS02 و s.rahimi، بعد WS01 و SRV-LNX01 |

‏meta-feature‌ها context هر event را نگه می‌دارند : timestamp، phase (مرحله در kill chain)، result (موفق یا ناموفق)، direction (مثلاً infrastructure به victim)، methodology (مثل spear phishing) و resources (آنچه مهاجم لازم داشت).
دو لبه‌ی فرعی هم هست : socio-political بین adversary و victim (چرا این قربانی؟)، و technology بین capability و infrastructure (چطور این دو با هم کار می‌کنند؟، مثل HTTPS با یک user-agent مشخص).

قدرت اصلی مدل pivot است.
از هر رأس به رأس مجاور می‌روی و سؤال تازه می‌پرسی :

- از capability به infrastructure : «این beacon به کدام دامنه‌های دیگر وصل می‌شود؟»
- از infrastructure به victim : «چه host دیگری به این دامنه وصل شده؟» (همان pivot ‏L3-04)
- از capability به adversary : «چه کسی دیگری این ابزار را گزارش کرده؟» (همان کاری که در سناریوی بخش 4 با MISP می‌کنی)
- از victim به adversary : «چرا ما؟ شرکت‌های مشابه ما هم هدف بوده‌اند؟»

دو مفهوم برای کار بزرگ‌تر :
‏activity thread : زنجیره‌ی event‌های یک نفوذ به ترتیب مرحله. timeline ‏T-2141 در L3-04 بخش 4.3 یک activity thread است.
‏activity group : مجموعه‌ی thread‌هایی که با شباهت capability، infrastructure یا victim کنار هم گذاشته می‌شوند. «VX-217» در گزارش VendorX یک activity group است، نه یک آدم یا یک سازمان معلوم.

محدودیت مدل : برای تحلیل یک event یا یک کارزار عالی است. برای «پوشش detection» ابزار مناسبی نیست؛ آن کار ATT&CK است.

### 2.7 kill chain در برابر ATT&CK

‏Cyber Kill Chain را Hutchins، Cloppert و Amin از Lockheed Martin در سال 2011 منتشر کردند. هفت مرحله دارد :

| # | مرحله | در VX-217 |
|---|---|---|
| 1 | ‏Reconnaissance | انتخاب شرکت‌های توزیع و پیدا کردن آدرس HR |
| 2 | ‏Weaponization | ساخت HTML با ISO داخلش و LNK |
| 3 | ‏Delivery | ایمیل با موضوع پاداش |
| 4 | ‏Exploitation | کاربر LNK را باز می‌کند (اجرای کاربر، نه exploit نرم‌افزاری) |
| 5 | ‏Installation | ‏`devsync.cmd` و task هر 10 دقیقه |
| 6 | ‏Command and Control | ‏HTTPS با user-agent ‏`DeviceSync/2.x` |
| 7 | ‏Actions on Objectives | حرکت به سرورها، جمع کردن فایل‌های مالی، خروج داده |

مقاله‌ی اصلی یک «courses of action matrix» هم دارد : برای هر مرحله، کدام کنترل detect، deny، disrupt، degrade، deceive یا destroy می‌کند.
این ماتریس برای گفت‌وگو با مدیریت هنوز مفید است : «هر چه زودتر در زنجیره بشکنیمش، ارزان‌تر است.»

مقایسه :

| موضوع | ‏Cyber Kill Chain | ‏MITRE ATT&CK v20.1 |
|---|---|---|
| واحد | هفت مرحله‌ی خطی | ‏15 tactic، صدها technique و sub-technique، به‌علاوه‌ی group، software و campaign |
| تمرکز | نفوذ از بیرون با بدافزار | رفتار بعد از دسترسی، با جزئیات اجرا روی هر platform |
| ترتیب | دارد | ندارد. tactic‌ها هدف‌اند، نه مراحل اجباری |
| کاربرد بهتر | توضیح برای مدیریت، طراحی کنترل لایه‌ای | ‏detection، coverage، emulation، اشتراک TTP |
| ضعف | داخل شبکه (lateral movement، credential) تقریباً یک جعبه است | نقشه‌ی coverage گمراه‌کننده می‌شود؛ یک «سبز» یعنی یک rule، نه پوشش کامل (L1-06، L3-03) |

نسخه مهم است : در v19 tactic قدیمی Defense Evasion دو تکه شد، Stealth با همان TA0005 و Defense Impairment با TA0112 (L1-06 بخش 2.13).
گزارش‌های قبل از آوریل 2026 هنوز Defense Evasion می‌نویسند. وقتی TTP یک گزارش را در MISP یا rule ثبت می‌کنی، با v20.1 ‏map کن و نسخه را کنارش بنویس.

قاعده‌ی عملی این فصل : در brief مدیریتی از kill chain استفاده کن، چون هفت کلمه است و همه می‌فهمند. در MISP، rule و hunt از ATT&CK.
‏Diamond و kill chain هم با هم کار می‌کنند : meta-feature «phase» هر event در Diamond همان مرحله‌ی kill chain است.

### 2.8 ارزیابی منبع و زبان تخمینی

‏Admiralty code را در L1-06 بخش 2.9 دیدی : قابلیت اعتماد منبع از A تا F، اعتبار اطلاعات از 1 تا 6.
در CTI سطح بالاتر، دو نکته اضافه می‌شود.

نکته‌ی اول : یک گزارش، یک ادعا نیست. ادعاهای یک گزارش را جدا بسنج.

| ادعا در SR-2027-14 | نوع | ارزیابی |
|---|---|---|
| «فایل‌ها `\DeviceSyncHealth` را می‌سازند و هر 10 دقیقه اجرا می‌شوند» | مشاهده‌ی مستقیم در سه پرونده‌ی IR | ‏B1 بعد از تطبیق با T-2141 (پیش از آن B2) |
| «C2 ‏`203.0.113.41`» | مشاهده، ولی مال قربانی دیگر | ‏B2، و برای ما کم‌ارزش |
| «VX-217 انگیزه‌ی مالی دارد» | ارزیابی تحلیلی vendor | ‏B3 |
| «همان گروهی است که vendor دیگری X نامیده» | ادعای همپوشانی بدون شاهد منتشرشده | ‏B4 تا وقتی شاهد ببینیم |

‏B ثابت است، چون منبع همان است. عدد برای هر ادعا جداست.

نکته‌ی دوم : circular reporting.
سه خبرگزاری که همه به یک وبلاگ vendor ارجاع می‌دهند، یک منبع‌اند، نه سه.
قبل از این‌که بنویسی «چند منبع تأیید کرده‌اند»، زنجیره‌ی ارجاع را دنبال کن.

#### زبان تخمینی : likelihood و confidence

‏ICD 203 از ODNI آمریکا مجموعه‌ی ثابتی از عبارت‌های احتمال را تعریف می‌کند. نسخه‌ی 2015 این بازه‌ها را می‌دهد :

| عبارت | معادل فارسی در brief | بازه |
|---|---|---|
| ‏almost no chance / remote | تقریباً هیچ احتمالی | ‏1 تا 5 درصد |
| ‏very unlikely / highly improbable | بسیار بعید | ‏5 تا 20 درصد |
| ‏unlikely / improbable | بعید | ‏20 تا 45 درصد |
| ‏roughly even chance / roughly even odds | تقریباً پنجاه‌پنجاه | ‏45 تا 55 درصد |
| ‏likely / probable | محتمل | ‏55 تا 80 درصد |
| ‏very likely / highly probable | بسیار محتمل | ‏80 تا 95 درصد |
| ‏almost certain / nearly certain | تقریباً قطعی | ‏95 تا 99 درصد |

‏ODNI بعداً سندی منتشر کرده که ICD 203 را اصلاح می‌کند. این‌که بازه‌ها در نسخه‌ی اصلاحی عوض شده یا نه را نخواندم (بخش 10.4).

‏confidence چیز دیگری است : کیفیت شاهد و منطق پشت یک قضاوت. معمولاً سه سطح : high، moderate، low.
قاعده‌ی ICD 203 : در یک جمله likelihood و confidence را با هم قاطی نکن.
جمله‌ی بد : «با اطمینان بالا محتمل است که...».
جمله‌ی خوب : «محتمل است (55 تا 80 درصد) که T-2141 کار همین گروه بوده باشد. اطمینان ما به این قضاوت متوسط است، چون همپوشانی فقط در ابزار است، نه در زیرساخت.»

در brief، همیشه کنار عبارت فارسی، عبارت انگلیسی یا بازه‌ی عددی را بنویس. «احتمالاً» در ذهن هر خواننده عدد دیگری است.

#### سوگیری‌ها و ACH

چهار سوگیری که در تحلیل CTI بیشتر از همه دیده می‌شود :

| سوگیری | شکل در SOC | ضدش |
|---|---|---|
| ‏confirmation bias | فقط دنبال شاهدی که فرضیه‌ی اول را تأیید کند | از اول دنبال شاهد رد کننده بگرد |
| ‏anchoring | اولین نام گروه در گزارش، کل تحلیل را جهت می‌دهد | قبل از خواندن attribution، رفتار را از داده‌ی خودت استخراج کن |
| ‏mirror imaging | «اگر من بودم این کار را نمی‌کردم، پس مهاجم هم نکرده» | به داده نگاه کن، نه به منطق خودت |
| ‏availability | خبر بزرگ هفته، همه‌ی alert‌ها را به آن نسبت می‌دهد | هر hit را مستقل triage کن |

‏ACH ‏(Analysis of Competing Hypotheses) روشی است که Richards Heuer برای همین مسئله معرفی کرد.
چند فرضیه می‌نویسی، برای هر شاهد می‌گویی با کدام فرضیه سازگار و با کدام ناسازگار است، و فرضیه‌ای را انتخاب می‌کنی که کمترین شاهد ناسازگار را دارد، نه بیشترین شاهد سازگار را.
در بخش 4 یک ماتریس ACH کوچک برای VX-217 می‌سازی.

### 2.9 attribution و clustering

‏vendor‌ها یک گروه را با نام‌های مختلف صدا می‌زنند. یک vendor ممکن است دو کارزار را یک گروه بداند و vendor دیگر دو گروه.
اسم گروه در گزارش، نتیجه‌ی clustering همان vendor است، نه یک واقعیت.

سه قاعده برای SOC :

- ابزار مشترک یعنی ابزار مشترک، نه بازیگر مشترک. ابزارها فروخته، نشت و کپی می‌شوند.
- برای Tier 1 تا 3 معمولاً «چه کسی» کم‌اهمیت‌تر از «چه رفتاری» است. detection روی رفتار نوشته می‌شود.
- ‏attribution جایی مهم است که تصمیم را عوض کند : انتظار از قصد مهاجم (مالی یا جاسوسی)، گزارش به نهاد قانونی، بیمه، یا اولویت سرمایه‌گذاری strategic.

در سناریوی بخش 4 دقیقاً همین تمایز را می‌نویسی : «ابزار یکی است» با اطمینان بالا، «گروه یکی است» با اطمینان متوسط.

### 2.10 TIP : ‏MISP و OpenCTI

‏TIP ‏(Threat Intelligence Platform) جایی است که intelligence ذخیره، به هم مرتبط، سنجیده و توزیع می‌شود.
دو گزینه‌ی open source اصلی :

| موضوع | ‏MISP | ‏OpenCTI |
|---|---|---|
| خاستگاه | ‏CIRCL و community، از حدود 2011، برای اشتراک IOC بین تیم‌ها | ‏Filigran، از حدود 2019، برای مدل‌سازی دانش CTI |
| مدل داده | ‏event با attribute و object، به‌علاوه‌ی tag، taxonomy و galaxy | ‏STIX 2.1 به‌عنوان مدل اصلی؛ همه چیز entity و relationship |
| قوت | اشتراک و sync بین instance‌ها، feed، correlation سریع، warninglist، API ساده | گراف رابطه‌ها، گزارش و کارزار، connector‌های زیاد، TAXII 2.1 |
| ضعف | مدل‌سازی گروه و کارزار و رابطه‌ها ضعیف‌تر و ناهموارتر است | سنگین، پیچیده‌تر برای نگهداری، وابسته به چند سرویس |
| منابع | یک VM با 4 vCPU و 8 GB برای lab کافی است (فرض این فصل) | مستندات فعلی 8 GB فقط برای خود platform می‌دهد؛ Elasticsearch هم حافظه‌ی جدا می‌خواهد |
| نسخه | ‏2.5.x پایدار؛ 3.0 در Early Access | ‏7.x با نام‌گذاری تاریخ‌دار؛ قبلاً 6.x |
| مجوز | ‏AGPL | ‏Community Edition با مجوز Apache 2.0، نسخه‌ی Enterprise جدا (این را در این جلسه چک نکردم، بخش 10.4) |

تصمیم این فصل : فقط MISP.
دلیل‌ها : ‏lab حافظه‌ی محدود دارد (L1-03 بخش 2.4)، کار اصلی SOC در این فصل اشتراک و correlation ‏IOC و رساندنش به SIEM است، و MISP برای همین ساخته شده.
خیلی از تیم‌ها هر دو را دارند : MISP برای اشتراک و feed، OpenCTI برای تحلیل و گزارش، با connector ‏MISP در OpenCTI.
نسخه‌ی اختیاری OpenCTI در بخش 10.2 است.

### 2.11 MISP در یک نگاه

| مفهوم | یعنی | نکته‌ی عملی |
|---|---|---|
| ‏event | یک «پرونده» : یک گزارش، یک کارزار، یک حادثه | ‏event را با یک موضوع روشن بساز. «IOC‌های هفته» event خوبی نیست |
| ‏attribute | یک داده با type و category، مثل `ip-dst`، `domain`، `sha256`، `user-agent` | ‏type درست مهم است؛ correlation و export بر اساس type کار می‌کند |
| ‏object | گروهی از attribute‌های مرتبط، مثل object ‏`file` با نام، مسیر و hash | برای ثبت «این hash مال این فایل در این مسیر است» |
| ‏`to_ids` | پرچم «برای detection خودکار مناسب است» | فقط چیزی که اگر در SIEM ‏hit بدهد، ارزش نگاه کردن دارد. `www.msftconnecttest.com` نباید `to_ids` باشد |
| ‏tag و taxonomy | برچسب ماشینی مثل `tlp:clear` یا `admiralty-scale:source-reliability="b"` | ‏TLP و Admiralty را روی هر event بگذار |
| ‏galaxy | دانش ساخت‌یافته مثل ATT&CK، گروه‌ها، ابزارها | ‏cluster ‏ATT&CK را با نسخه‌ی v20.1 چک کن؛ galaxy ‏MISP ممکن است عقب‌تر باشد |
| ‏distribution | چه کسی event را می‌بیند : فقط سازمان خودت، community، همه، یا sharing group | ‏event ‏T-2141 فقط «Your organisation only» |
| ‏feed | منبع بیرونی با فرمت MISP، CSV یا freetext | ‏cache فقط در Redis برای correlation؛ fetch یعنی ساخت event در پایگاه داده |
| ‏warninglist | فهرست چیزهای شناخته‌شده‌ی سالم یا عمومی، مثل public DNS و range‌های cloud | ‏API با `enforceWarninglist` آن‌ها را از خروجی حذف می‌کند |
| ‏correlation | اتصال خودکار attribute‌های هم‌مقدار در event‌های مختلف | همین قابلیت T-2141 را در سناریو به VX-217 وصل می‌کند |
| ‏sighting | «این IOC را در محیط خودم دیدم» یا «false positive بود» | ‏feedback به منبع و به خودت |
| ‏decaying model | کاهش امتیاز IOC با گذشت زمان | در این فصل انقضا را ساده‌تر، در اسکریپت با TTL هر type، پیاده می‌کنیم |
| ‏publish | ‏event آماده‌ی توزیع و export است | ‏API ‏SIEM فقط event‌های publish‌شده را می‌گیرد |

یک هشدار از مستندات خود MISP : «unpublished» یک تنظیم حریم خصوصی نیست. کسی که دسترسی به instance دارد، event منتشرنشده را هم می‌تواند ببیند. محرمانگی را با distribution و دسترسی کنترل کن.

### 2.12 STIX 2.1 و TAXII 2.1

‏STIX زبان است، TAXII پروتکل حمل.
هر دو از کمیته‌ی CTI در OASIS آمده‌اند. STIX 2.1 و TAXII 2.1 از 10 ژوئن 2021 OASIS Standard هستند. نسخه‌ی تازه‌تری از هیچ‌کدام در جست‌وجو پیدا نکردم.

‏STIX 2.1 سه دسته object دارد :

| دسته | یعنی | نمونه‌ها |
|---|---|---|
| ‏SDO ‏(STIX Domain Object) | مفهوم CTI | ‏`indicator`، `malware`، `attack-pattern`، `campaign`، `intrusion-set`، `threat-actor`، `report`، `identity` |
| ‏SCO ‏(STIX Cyber-observable Object) | داده‌ی قابل مشاهده | ‏`ipv4-addr`، `domain-name`، `file`، `network-traffic` |
| ‏SRO ‏(STIX Relationship Object) | رابطه | ‏`relationship` (مثل `indicator` ‏`indicates` ‏`malware`)، `sighting` |

به‌علاوه‌ی `marking-definition` برای TLP و `bundle` برای بسته‌بندی.

یک indicator در STIX 2.1 :

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--5b0e6b0c-7c1a-4f61-9d39-2b7e3f7b2a41",
  "created": "2027-07-13T09:00:00.000Z",
  "modified": "2027-07-13T09:00:00.000Z",
  "name": "VX-217 C2 domain",
  "indicator_types": ["malicious-activity"],
  "pattern": "[domain-name:value = 'sync-health.example']",
  "pattern_type": "stix",
  "valid_from": "2027-06-01T00:00:00Z",
  "valid_until": "2027-09-01T00:00:00Z",
  "confidence": 70
}
```

خواندن :
‏`pattern` : زبان الگوی STIX. همان IOC، ولی قابل ترکیب، مثل `[file:hashes.'SHA-256' = '...'] AND [network-traffic:dst_ref.value = '...']`.
‏`valid_until` : انقضا در خود استاندارد. همان چیزی که feed‌های بی‌کیفیت ندارند (L1-06 بخش 2.9).
‏`confidence` : عدد 0 تا 100. مثل confidence ‏feed در L1-06، معنی‌اش به تولیدکننده بستگی دارد.

‏TLP در STIX : مشخصه‌ی STIX 2.1 چهار marking-definition از پیش تعریف‌شده برای TLP 1.0 دارد (WHITE، GREEN، AMBER، RED).
‏TLP 2.0 بعد از STIX 2.1 آمد. یعنی TLP:CLEAR و AMBER+STRICT در خود مشخصه‌ی 2.1 نیستند و با یک extension جدا تعریف می‌شوند. ID‌های آن extension را در این جلسه چک نکردم (بخش 10.4).
نتیجه‌ی عملی : وقتی bundle ‏STIX می‌گیری یا می‌دهی، ببین TLP با کدام نسخه علامت خورده. «WHITE» در bundle یعنی TLP 1.0، و معادلش در TLP 2.0 می‌شود CLEAR.

‏TAXII 2.1 روی HTTPS کار می‌کند و سه سطح endpoint دارد :

| ‏endpoint | کار |
|---|---|
| ‏`/taxii2/` ‏(discovery) | فهرست API root‌ها |
| ‏`/<api-root>/collections/` | فهرست collection‌ها با `can_read` و `can_write` |
| ‏`/<api-root>/collections/<id>/objects/` | گرفتن object‌ها، با فیلتر `added_after` و صفحه‌بندی |

‏header اصلی : `Accept: application/taxii+json;version=2.1`.
مسیر دقیق discovery در هر سرور ممکن است فرق کند. سرور مرجع OASIS نامش medallion است؛ OpenCTI هم collection‌های TAXII 2.1 می‌دهد.
‏`L3-06-taxii-pull.py` یک client کوچک بدون کتابخانه‌ی جانبی است، با حالت offline برای خواندن bundle از فایل.

### 2.13 intel brief

‏brief محصول نهایی چرخه است. شکل استانداردی که در این کتاب استفاده می‌شود :

| بخش | محتوا | طول |
|---|---|---|
| ‏header | شماره، تاریخ، TLP، مخاطب، اعتبار تا | یک خط |
| ‏BLUF ‏(Bottom Line Up Front) | جواب سؤال در یک یا دو جمله | دو خط |
| قضاوت‌های کلیدی | هر کدام با likelihood و confidence | سه تا پنج خط |
| ارتباط با ما | چرا مهم است، شاهد از داده‌ی خودمان | سه تا پنج خط |
| اقدام‌های پیشنهادی | کار، صاحب، مهلت | سه تا شش خط |
| ‏gap و محدودیت | چه چیزی را ندیدیم و چرا | دو تا چهار خط |
| منابع | با ارزیابی Admiralty | دو تا چهار خط |

قالب در `L3-06-intel-brief-template.md` است و brief واقعی سناریو در `L3-06-intel-brief-INT-2027-014.md`.

چهار قاعده‌ی brief خوب :
‏BLUF اول. مدیر ممکن است فقط همان دو خط را بخواند.
بدون IOC در متن اصلی. فهرست IOC پیوست است، برای تیم فنی.
هر قضاوت یک likelihood دارد، و کل brief یک confidence.
‏gap‌ها صادقانه نوشته شوند. «نشانه‌ای ندیدیم» بدون گفتن این‌که کجا را و تا کجا دیدیم، دروغ مؤدبانه است.

## 3. SOC in Action

دوشنبه 12 ژوئیه 2027. یک روز کاری برای این‌که SOC یک TIP واقعی داشته باشد که به SIEM وصل است.
ترتیب : ماشین و شبکه، نصب MISP، سازمان و کاربر و key، feed، intelligence خودمان، MISP به Wazuh با CDB، lookup زنده‌ی hash، retro-hunt، STIX و TAXII، قالب brief.

### 3.1 توپولوژی

```mermaid
flowchart LR
  NET["اینترنت<br/>www.circl.lu، www.botvrij.eu، github.com"]
  FW["FW01 10.10.10.2<br/>rule L3-06-CTI-OUT"]
  MISP["MISP01 (تازه)<br/>10.10.10.55<br/>MISP 2.5، Redis، MariaDB"]
  WZ["wazuh 10.10.10.50<br/>CDB l306، integration custom-misp"]
  LNX["SRV-LNX01 10.10.10.30<br/>retro-hunt، taxii-pull"]
  W1["WS01 10.10.10.21<br/>Sysmon"]
  W2["WS02 10.10.10.22<br/>Sysmon"]
  DC["DC01 10.10.10.10<br/>DNS، NTP"]
  VR["VR01 10.10.10.45<br/>Velociraptor (L3-04)"]
  MT["MikroTik<br/>drop 10.10.99.0/24 → .55"]
  NET --- FW
  FW -- "فقط MISP01 به CTI_FEEDS" --> MISP
  WZ -- "HTTPS 443 : restSearch" --> MISP
  LNX -- "HTTPS 443" --> MISP
  LNX -- "9200 : hunt_ro" --> WZ
  W1 --> WZ
  W2 --> WZ
  DC --> WZ
  VR -. "hunt روی fleet" .-> W1
  MT -. "attacker به MISP01 نمی‌رسد" .-> MISP
```

| ماشین | نقش در این فصل | از کجا آمده |
|---|---|---|
| ‏MISP01 | ‏TIP | این فصل |
| ‏wazuh | ‏CDB list، rule، integration | ‏L1-03، L1-06 |
| ‏SRV-LNX01 | اجرای `L3-06-retro-hunt.py` و `L3-06-taxii-pull.py`، تنها host مجاز به 9200 | ‏L1-03، L3-01 |
| ‏WS01، WS02، DC01 | منبع Sysmon و canary | L1-03 |
| ‏VR01 | ‏hunt روی fleet در سناریو | L3-04 |
| ‏FW01، MikroTik | ‏egress محدود MISP01 و جدا کردن attacker | L1-03 |

### 3.2 آماده‌سازی ماشین و شبکه (06:00)

#### VM

روی Proxmox host :

```bash
qm create 155 --name misp01 --memory 8192 --cores 4 --cpu host \
  --net0 virtio,bridge=vmbr1,firewall=0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:100 \
  --ide2 local:iso/ubuntu-24.04-live-server-amd64.iso,media=cdrom --ostype l26 --onboot 1
qm start 155
```

- ‏`--memory 8192` : ‏MISP خودش سبک است، ولی MariaDB، Redis، PHP-FPM و worker‌ها با هم 4 GB را رد می‌کنند. 8 GB حاشیه‌ی امن lab است. این عدد فرض من است، نه حداقل رسمی.
- ‏`local-lvm:100` : ‏100 GB. feed ‏CIRCL به مرور بزرگ می‌شود و attachment‌ها هم روی دیسک‌اند.
- نام فایل ISO را با فایلی که دانلود کرده‌ای عوض کن.

نصب Ubuntu مثل SRV-LNX01 در L1-03 : آدرس ثابت 10.10.10.55/24، gateway ‏10.10.10.1، DNS ‏10.10.10.10، hostname ‏`misp01`، فقط OpenSSH server.

#### DNS و زمان

روی DC01، PowerShell با `CORP\t0.admin` :

```powershell
Add-DnsServerResourceRecordA -ZoneName corp.internal -Name misp01 -IPv4Address 10.10.10.55
Resolve-DnsName misp01.corp.internal -Server 10.10.10.10
```

باید `10.10.10.55` برگردد.
زمان را اسکریپت نصب در گام بعد به DC01 وصل می‌کند (همان معماری زمان L1-03 بخش 2.8). اختلاف ساعت در MISP یعنی `first_seen` و `timestamp` غلط، و در retro-hunt یعنی پنجره‌ی اشتباه.

#### MikroTik : attacker به MISP01 نمی‌رسد

‏L1-03 فقط 10.10.10.50 و 10.10.10.60 را از attacker segment جدا کرده بود. MISP01 تازه است :

```text
/ip firewall filter add chain=forward src-address=10.10.99.0/24 dst-address=10.10.10.55 action=drop log=yes log-prefix="ATK-CTI" place-before=0 comment="L3-06 protect MISP01"
/ip firewall filter print stats where comment~"L3-06"
```

چرا مهم است : TIP فهرست کامل چیزهایی را دارد که SOC می‌داند. مهاجمی که MISP را بخواند، می‌داند کدام IOC‌هایش سوخته‌اند.
‏`place-before=0` این rule را قبل از log ‏`ATK-SEG` ‏L1-02 می‌گذارد. یعنی این بسته‌ها با prefix ‏`ATK-CTI` ثبت می‌شوند، نه `ATK-SEG`. این را در as-built بنویس تا کسی دنبال log گمشده نگردد.

تأیید از Kali ‏(10.10.99.5) :

```bash
nc -vz -w 3 10.10.10.55 443
```

باید timeout بدهد. روی MikroTik شمارنده‌ی rule یکی بالا برود.

#### FW01 : egress محدود

نصب از build window ‏L1-03 استفاده می‌کند (بخش 3.3، rule 4). بعد از نصب، MISP01 فقط برای feed به اینترنت راه دارد.
در FW01، به همان روشی که L1-06 alias ‏`TI_APIS` را ساخت :

| مورد | مقدار |
|---|---|
| ‏alias | ‏`CTI_FEEDS`، نوع Host(s) با FQDN : `www.circl.lu`، `www.botvrij.eu`، `github.com`، `codeload.github.com`، `raw.githubusercontent.com` |
| ‏rule | ‏`L3-06-CTI-OUT` : pass، مبدأ 10.10.10.55، مقصد `CTI_FEEDS`، TCP 443 و 80، log روشن، بالای rule 3 (block به شبکه‌ی خانه) |
| ‏change | ‏`CHG-2027-061` |

- ‏`github.com` و `raw.githubusercontent.com` : به‌روزرسانی taxonomy، warninglist و galaxy در MISP از submodule‌های git می‌آید.
- پورت 80 : آدرس feed ‏Botvrij در فهرست پیش‌فرض MISP با `http://` ثبت شده. اگر HTTPS آن در نصب تو کار کرد، 80 را بردار.
- ‏alias از نوع FQDN با DNS ‏resolve می‌شود. CDN‌ها IP عوض می‌کنند، پس rule ممکن است گاهی اتصال مجاز را block کند. log ‏block از 10.10.10.55 اولین جای نگاه کردن است.

ریسک تازه : MISP01 حالا راه خروج به اینترنت دارد. اگر آلوده شود، این مسیر exfiltration است. محدود به FQDN و log‌دار است، و در بخش 3.12 در as-built ثبت می‌شود.

### 3.3 نصب MISP (06:20)

روش رسمی برای MISP 2.5 : ‏Ubuntu 24.04 و نصب‌کننده‌ی `INSTALL.ubuntu2404.sh` در شاخه‌ی 2.5 مخزن MISP. گزینه‌ی دوم misp-docker است.
‏`L3-06-install-misp01.sh` نصب‌کننده‌ی رسمی را عوض نمی‌کند. سه کار قبل و بعد آن انجام می‌دهد :

| ‏subcommand | کار |
|---|---|
| ‏`preflight` | ‏Ubuntu 24.04، RAM، دیسک، IP ‏10.10.10.55، DNS، اختلاف ساعت با DC01 |
| ‏`fetch` | دانلود نصب‌کننده‌ی رسمی در پوشه‌ی خالی `/opt/l306/install/`، چاپ SHA256 و سطرهای اول برای خواندن |
| ‏`run` | اجرای نصب‌کننده‌ی رسمی، فقط بعد از `fetch` و با تأیید صریح `--i-read-it` |
| ‏`post` | ‏chrony به DC01، ‏ufw (فقط 443 و 22 از LAN)، ثبت نسخه، تست HTTPS |

روی MISP01، با کاربری که sudo دارد (نه root مستقیم) :

```bash
sudo bash L3-06-install-misp01.sh preflight
sudo bash L3-06-install-misp01.sh fetch
less /opt/l306/install/INSTALL.ubuntu2404.sh
sudo bash L3-06-install-misp01.sh run --i-read-it
sudo bash L3-06-install-misp01.sh post
```

قبل از `fetch`، rule 4 ‏FW01 (build window) را فعال کن. بعد از `post` غیرفعالش کن.
‏`less` شوخی نیست : اسکریپتی که از اینترنت می‌آید و با sudo اجرا می‌شود را می‌خوانی. hash آن را در as-built می‌نویسی تا بعداً بدانی دقیقاً چه چیزی اجرا شد.

خروجی نمونه‌ی `post` :

```text
[L3-06] chrony: server 10.10.10.10 iburst prefer  -> offset -0.000318 s (DC01)
[L3-06] ufw: 22/tcp and 443/tcp ALLOW from 10.10.10.0/24; default deny incoming
[L3-06] https://misp01.corp.internal/users/login -> HTTP 200
[L3-06] MISP version (VERSION.json): 2.5.50
[L3-06] installer sha256: 9c1e...  (record it in the as-built)
[L3-06] next: log in, change the admin password, set MISP.baseurl, create org CORP-SOC (section 3.4)
```

خواندن :
‏`offset` : باید زیر یک ثانیه باشد، مثل معیار پذیرش 7 در as-built ‏L1-03.
‏`HTTP 200` : ‏Apache و PHP بالا هستند. هنوز چیزی درباره‌ی worker‌ها نمی‌گوید.
‏`2.5.50` : نمونه است. عدد واقعی نصب خودت را بنویس.

‏worker‌ها : در GUI به Administration، Server Settings & Maintenance، Diagnostics برو. بخش worker‌ها باید همه را فعال نشان بدهد.
‏worker خاموش یعنی fetch ‏feed و email و export در صف می‌مانند، بدون هیچ خطای واضحی در صفحه‌ی اصلی.

اعتبارنامه‌ی اول : نصب‌کننده در پایان نام کاربری و password ‏admin را چاپ می‌کند یا از پیش‌فرض قدیمی `admin@admin.test` استفاده می‌کند. رفتار دقیق نسخه‌ی 2.5 را در خروجی نصب خودت ببین (بخش 10.4).
اولین ورود را از مرورگر WS01 به `https://misp01.corp.internal` انجام بده. MISP در اولین ورود تعویض password را می‌خواهد. password تازه به vault ‏`SOC-LAB` می‌رود، مثل همه‌ی password‌های as-built.

### 3.4 سازمان، کاربر، key و دانش پایه (07:10)

#### تنظیم‌های پایه

در Administration، Server Settings & Maintenance :

| تنظیم | مقدار | چرا |
|---|---|---|
| ‏`MISP.baseurl` | ‏`https://misp01.corp.internal` | لینک‌ها، export و sync با این ساخته می‌شوند |
| ‏`MISP.org` | ‏`CORP-SOC` | سازمان میزبان |
| ‏`MISP.default_event_distribution` | ‏`0` (Your organisation only) | پیش‌فرض امن : هیچ چیز ناخواسته share نشود |
| ‏`MISP.default_event_tag_collection` | – | در lab خالی |

همین‌ها را از خط فرمان هم می‌شود گذاشت :

```bash
sudo -u www-data /var/www/MISP/app/Console/cake Admin setSetting "MISP.baseurl" "https://misp01.corp.internal"
sudo -u www-data /var/www/MISP/app/Console/cake Admin setSetting "MISP.default_event_distribution" 0
```

اگر نسخه‌ی تو نام دستور یا setting را عوض کرده، خطای cake اسم درست را می‌گوید (بخش 10.4).

#### کاربرها و key

| کاربر | ‏role | کاربرد |
|---|---|---|
| ‏`analyst@corp.internal` | ‏User | کار روزانه‌ی تحلیل‌گر، ساخت event |
| ‏`wazuh-sync@corp.internal` | ‏Read Only | فقط برای `L3-06-misp-to-wazuh.py` و integration |
| ‏`hunt@corp.internal` | ‏Read Only | برای `L3-06-retro-hunt.py` روی SRV-LNX01 |

برای هر کاربر سرویس، یک auth key در Administration، List Auth Keys، Add authentication key بساز.
دو فیلد را پر کن :
‏Allowed IPs : برای `wazuh-sync` فقط `10.10.10.50`، برای `hunt` فقط `10.10.10.30`. key دزدیده‌شده از جای دیگر کار نمی‌کند.
‏Expiration : یک سال. تاریخ را در تقویم بگذار.
‏key فقط یک بار نشان داده می‌شود.

هشدار مستندات MISP : یک automation key به همه‌ی داده‌هایی دسترسی دارد که کاربرش می‌بیند. key کاربر admin را هیچ‌وقت در اسکریپت نگذار.
فرض این فصل : role ‏Read Only اجازه‌ی API دارد. اگر در نسخه‌ی تو نداشت، یک role سفارشی با «Auth key access» و بدون اجازه‌ی نوشتن بساز (بخش 10.4).

تأیید از wazuh ‏(10.10.10.50) :

```bash
install -d -m 700 /etc/l306
install -m 600 /dev/null /etc/l306/misp-wazuh.key
nano /etc/l306/misp-wazuh.key            # paste the wazuh-sync key, one line
openssl s_client -connect misp01.corp.internal:443 -servername misp01.corp.internal </dev/null 2>/dev/null \
  | openssl x509 > /etc/l306/misp01.crt
curl -s --cacert /etc/l306/misp01.crt -H "Authorization: $(cat /etc/l306/misp-wazuh.key)" \
  -H "Accept: application/json" https://misp01.corp.internal/servers/getVersion
```

خروجی نمونه :

```json
{"version":"2.5.50","pymisp_recommended_version":"2.5.50","perm_sync":false,"perm_sighting":false,"perm_galaxy_editor":false,"request_encoding":["gzip","br"],"filter_sightings":true}
```

‏`perm_sync:false` : این key نمی‌تواند sync کند. همان چیزی که می‌خواهی.
‏certificate : نصب‌کننده یک certificate ‏self-signed می‌سازد. دستور `openssl` همان را برمی‌دارد تا اسکریپت‌ها بدون `--insecure` کار کنند. این روش فقط وقتی امن است که مطمئنی به MISP01 واقعی وصل شده‌ای (اولین بار، در LAN ایزوله). field‌های دقیق جواب `getVersion` ممکن است با نمونه فرق کند.

#### taxonomy، warninglist و galaxy

در Event Actions، List Taxonomies : «Update Taxonomies»، بعد این‌ها را enable کن :

| ‏taxonomy | کاربرد |
|---|---|
| ‏`tlp` | ‏TLP 2.0 (‏`tlp:clear`، `tlp:green`، `tlp:amber`، `tlp:amber+strict`، `tlp:red`) |
| ‏`admiralty-scale` | ‏`source-reliability` (a تا f) و `information-credibility` (1 تا 6) |
| ‏`estimative-language` | ‏likelihood و confidence، هم‌راستا با بخش 2.8 |
| ‏`PAP` | ‏Permissible Actions Protocol : با IOC چه کاری مجاز است (مثلاً lookup فعال یا فقط passive) |

در Input Filters، List Warninglists : «Update Warninglists» و همه‌ی فهرست‌های عمومی (public DNS، range‌های cloud، CDN، دامنه‌های پربازدید) را enable کن.
در Galaxies : «Update Galaxies». cluster‌های `mitre-attack-pattern` همان چیزی است که TTP را به event وصل می‌کند.
نسخه‌ی ATT&CK در galaxy ‏MISP ممکن است از v20.1 عقب‌تر باشد. هر technique ای که بعد از v19 جابه‌جا شده را با سایت ATT&CK چک کن (بخش 2.7).
وجود taxonomy ‏`estimative-language` و `PAP` در نسخه‌ی تو را چک کن (بخش 10.4).

### 3.5 feed‌ها (07:50)

دو feed ‏OSINT همراه MISP هستند و برای شروع کافی‌اند :

| ‏feed | آدرس | فرمت | چه دارد |
|---|---|---|---|
| ‏CIRCL OSINT Feed | ‏`https://www.circl.lu/doc/misp/feed-osint` | ‏MISP | ‏event‌های ساخته‌شده از گزارش‌های عمومی، با tag و galaxy |
| ‏Botvrij.eu | ‏`http://www.botvrij.eu/data/feed-osint` | ‏MISP | ‏IOC از گزارش‌های عمومی |

در Sync Actions، List Feeds : «Load default feed metadata». این حدود 50 feed را نشان می‌دهد که هیچ‌کدام فعال نیستند.
فقط این دو را enable کن، هر دو با «Caching enabled».
یا : «Import Feeds from JSON» و محتوای `L3-06-misp-feeds.json` را paste کن. این فایل همین دو feed را با تنظیم‌های این فصل دارد.

چرا فقط دو : هر feed یعنی alert بیشتر و FP بیشتر (L1-06 بخش 2.9). feed تازه فقط وقتی اضافه می‌شود که به یک PIR جواب بدهد و FP آن در محیط تو اندازه گرفته شده باشد.
‏ThreatFox از abuse.ch هم feed روزانه با فرمت MISP دارد، ولی آدرسش شخصی است و Auth-Key می‌خواهد. در این فصل وصلش نمی‌کنیم. اگر وصل کردی، دو توصیه‌ی خود ThreatFox : قبل از 00:15 UTC نگیر، و پرچم IOC را از event‌های قدیمی‌تر از شش ماه بردار.

#### cache و fetch

دو کار متفاوت :

| کار | چه می‌کند | کی |
|---|---|---|
| ‏cache | محتوای feed را در Redis نگه می‌دارد. event نمی‌سازد. فقط «Feed hit» کنار attribute‌های خودت نشان می‌دهد | برای feed‌هایی که فقط می‌خواهی ببینی «این را کس دیگری هم دیده؟» |
| ‏fetch | ‏event می‌سازد و attribute‌ها را در پایگاه داده‌ی MISP می‌گذارد | برای feed‌هایی که می‌خواهی به SIEM برسند |

در این lab هر دو feed را fetch و cache می‌کنیم.
روی MISP01 :

```bash
sudo -u www-data /var/www/MISP/app/Console/cake Server fetchFeed 1 all
sudo -u www-data /var/www/MISP/app/Console/cake Server cacheFeed 1 all
```

- ‏`1` : شماره‌ی کاربری که کار به نامش انجام می‌شود (admin). در نصب تو ممکن است عدد دیگری باشد؛ از Administration، List Users ببین.
- ‏`all` : همه‌ی feed‌های فعال. به‌جایش می‌توانی شماره‌ی یک feed را بدهی.
- این دستورها job در صف worker می‌سازند. پیشرفت در Administration، Jobs.

‏`fetchFeed` را چند منبع تأیید کرده‌اند. شکل `cacheFeed` را فقط از روی الگو نوشته‌ام؛ اگر جواب نداد، دکمه‌ی «Cache all feeds» در GUI همان کار را می‌کند (بخش 10.4).

خروجی نمونه در Jobs :

```text
Id   Type          Status     Message
41   fetch_feeds   Completed  Job done. Pulled 1 feeds; 2,184 events created
42   fetch_feeds   Completed  Job done. Pulled 1 feeds; 316 events created
43   cache_feeds   Completed  Job done.
```

عددها ساختگی‌اند. feed ‏CIRCL چند سال event دارد. بیشترشان برای SIEM امروز تو بی‌ارزش‌اند، چون IOC چند ساله است.
این همان دلیل پنجره‌ی 90 روزه و TTL در اسکریپت بخش 3.7 است.

زمان‌بندی، فایل `/etc/cron.d/l306-misp-feeds` روی MISP01 :

```text
# L3-06: fetch and cache the enabled feeds at 04:30 UTC (before misp-to-wazuh on the manager at 05:00)
30 4 * * * www-data /var/www/MISP/app/Console/cake Server fetchFeed 1 all >/dev/null 2>&1 && /var/www/MISP/app/Console/cake Server cacheFeed 1 all >/dev/null 2>&1
```

ترتیب زمانی شب lab : 04:30 fetch روی MISP01، 05:00 ‏`L3-06-misp-to-wazuh.py` روی wazuh، 05:30 ‏`L1-06-feed-to-cdb.py` روی wazuh (L1-06 بخش B6).
اگر fetch شکست بخورد، اسکریپت 05:00 همان داده‌ی دیروز MISP را می‌گیرد. خطرناک نیست، ولی باید دیده شود : بخش 3.12.

### 3.6 intelligence خودمان : پرونده‌ی T-2141 در MISP (08:40)

بهترین منبع intelligence هر سازمان، حادثه‌های خود آن سازمان است.
پرونده‌ی T-2141 در L3-04 هنوز فقط در case vault است. اگر در MISP نباشد، هیچ گزارش تازه‌ای خودکار به آن وصل نمی‌شود.

‏`L3-06-misp-event-T2141.json` یک event با این ویژگی‌هاست :

| بخش | مقدار |
|---|---|
| ‏info | ‏`T-2141 : DeviceSync beacon on WS02, WS01, SRV-LNX01 (contained 2027-06-17)` |
| ‏distribution | ‏0 (Your organisation only) |
| ‏tag | ‏`tlp:amber+strict`، `admiralty-scale:source-reliability="a"`، `admiralty-scale:information-credibility="1"` |
| ‏galaxy | ‏T1566، T1204.002، T1059.003، T1053.005، T1036.004، T1071.001، T1573، T1021.002، T1021.004، T1078.003، T1053.003 (همان ID‌های L3-04) |
| ‏attribute با `to_ids` | ‏`user-agent` ‏`DeviceSync/2.1 (+health)`، `windows-scheduled-task` ‏`\DeviceSyncHealth`، `filename` ‏`devsync.cmd`، `filename` ‏`devsync.sh`، `filename` ‏`Q2_Bonus_Policy.lnk` |
| ‏attribute بدون `to_ids` | ‏`domain` ‏`sync.l304lab.test` و `ip-dst` ‏10.10.99.5 با comment «lab infrastructure»؛ دو attribute ‏`text` : یکی جای SHA256 کامل `devsync.cmd`، یکی حرکت به لینوکس با حساب `deploy` |

چرا A1 : مشاهده‌ی مستقیم با telemetry خودمان. بالاترین سطح Admiralty برای داده‌ای است که خودت جمع کرده‌ای و با دو منبع مستقل (host و شبکه) تأیید شده.
چرا AMBER+STRICT : داده‌ی حادثه‌ی خود شرکت است. حتی مشتری‌های ما هم نباید آن را ببینند، مگر با تصمیم مدیریت.
چرا زیرساخت lab بدون `to_ids` : ‏`10.10.99.5` و `.test` فقط در lab معنی دارند. اسکریپت‌های این فصل IP خصوصی و دامنه‌ی `.test` را به SIEM نمی‌فرستند، مگر با tag ‏lab-test و سوئیچ صریح.
‏SHA256 کامل `devsync.cmd` در نمونه‌ی L3-04 نیست (فقط `5d3f8a1c...`). بعد از ساخت event، مقدار کامل را از case vault به‌عنوان attribute ‏`sha256` اضافه کن. یک hash ساختگی این‌جا correlation دروغ می‌سازد.

روی WS01 یا SRV-LNX01 (هر جا که key ‏analyst را داری؛ این‌جا SRV-LNX01) :

```bash
export MISP=https://misp01.corp.internal
read -rs MISP_KEY && export MISP_KEY        # analyst key, not admin
curl -s --cacert /etc/l306/misp01.crt -X POST \
  -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  --data @L3-06-misp-event-T2141.json "$MISP/events/add" | python3 -m json.tool | head -n 12
```

خروجی نمونه :

```json
{
    "Event": {
        "id": "2533",
        "orgc_id": "1",
        "org_id": "1",
        "date": "2027-06-17",
        "threat_level_id": "2",
        "info": "T-2141 : DeviceSync beacon on WS02, WS01, SRV-LNX01 (contained 2027-06-17)",
        "published": false,
        "uuid": "4f2a9c1e-7b3d-4e8a-9c61-2d5e8f0a1b74",
        "attribute_count": "9",
        "analysis": "2",
```

‏`id` در نصب تو عدد دیگری است. در ادامه‌ی این فصل event ‏T-2141 را 2533 فرض می‌کنیم.
‏`published: false` : عمداً. این event اول بازبینی می‌شود، بعد publish :

```bash
curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" \
  "$MISP/events/publish/2533"
```

اگر role ‏User اجازه‌ی publish ندارد، publish را با کاربری که role ‏Publisher دارد انجام بده.

نکته‌ی محرمانگی : این event نام host، نام کاربر و مسیر پروفایل s.rahimi را دارد. داده‌ی حساس داخلی است. distribution باید 0 بماند و export آن به هیچ مقصد بیرونی نرود، مگر نسخه‌ی پاک‌سازی‌شده (بخش 4.3، گام 8).

### 3.7 MISP به Wazuh با CDB list (09:20)

دو راه برای رساندن MISP به Wazuh :

| راه | چطور | قوت | ضعف |
|---|---|---|---|
| ‏CDB list (این بخش) | اسکریپت شبانه IOC‌ها را از API می‌گیرد و list می‌سازد | سریع، بدون وابستگی زنده به MISP، کم‌هزینه | تا اجرای بعد کهنه است؛ هر تغییر یعنی restart ‏manager |
| ‏lookup زنده (بخش 3.8) | ‏integration برای هر alert مشخص از MISP می‌پرسد | همیشه تازه، context کامل | هر alert یک درخواست؛ اگر MISP پایین باشد، lookup نیست |

قاعده‌ی این فصل : IP و دامنه با CDB، چون حجم event‌های Sysmon 3 و 22 و filterlog زیاد است. hash با lookup زنده، فقط برای اجرای binary از مسیرهای قابل نوشتن کاربر.

#### canary

قبل از هر چیز یک canary : event ‏`L3-06 lab canary` در MISP، با tag ‏`corp:lab-test`، `tlp:clear`، و سه attribute با `to_ids` :

| ‏type | مقدار | آزمون |
|---|---|---|
| ‏domain | ‏`l306-canary.test` | ‏Sysmon 22 از WS01 ← rule 103601 |
| ‏ip-dst | ‏`198.51.100.250` | ‏logtest ‏FW01 ← rule 103602 |
| ‏sha256 | ‏hash فایل `l306-canary.exe` روی WS01 (بخش 3.8) | ‏integration ← rule 103620 |

این event را از GUI بساز (Add Event، بعد Add Attribute) و publish کن. شماره‌اش را 2534 فرض می‌کنیم.
چرا `198.51.100.250` و نه `10.10.99.5` : ‏10.10.99.5 همین حالا canary ‏L1-06 در `l106-ip-high` است. اگر هر دو list آن را داشته باشند، معلوم نیست کدام rule جواب داده و canary چیزی را ثابت نمی‌کند.

#### اسکریپت

‏`L3-06-misp-to-wazuh.py` روی wazuh اجرا می‌شود. قاعده‌هایش، به همان روح `L1-06-feed-to-cdb.py` :

| قاعده | پیش‌فرض | سوئیچ |
|---|---|---|
| فقط attribute با `to_ids`، از event منتشرشده | روشن | – |
| ‏warninglist اجرا شود (‏`enforceWarninglist`) | روشن | – |
| پنجره‌ی انتشار event | ‏90 روز | ‏`--days` |
| انقضا از `last_seen` یا `timestamp` attribute | ‏IP ‏30 روز، دامنه 90، hash ‏365 | ‏`--ttl-ip`، `--ttl-domain`، `--ttl-hash` |
| ‏IP خصوصی، loopback، رزرو | رد | ‏`--allow-lab-test` فقط برای event با tag ‏`corp:lab-test` |
| محدوده‌های مستندسازی RFC 5737 | رد (در feed واقعی یعنی آشغال) | ‏`--allow-documentation`، فقط lab |
| دامنه‌های داخلی (`corp.internal`، `.local`، `.internal`، `.test`، `.example`) | رد | ‏`.test` و `.example` با همان دو سوئیچ |
| ‏TLP:RED | رد | ‏`--allow-red` |
| ‏allowlist | فایل `L1-06-allowlist.txt` به‌علاوه‌ی فایل‌های دیگر | ‏`--allowlist` (تکرارپذیر) |
| نتیجه‌ی خالی از API | رد با کد 2؛ list‌ها دست نمی‌خورند | ‏`--allow-empty` |

کد خروج : 0 یعنی list عوض شد، 10 یعنی تغییری نبود، 2 یعنی خطا. همان قرارداد L1-06.

روی wazuh، با root :

```bash
mkdir -p /opt/l306 /var/ossec/etc/lists/l306
cp L3-06-misp-to-wazuh.py /opt/l306/
python3 /opt/l306/L3-06-misp-to-wazuh.py \
  --misp https://misp01.corp.internal --key-file /etc/l306/misp-wazuh.key --ca /etc/l306/misp01.crt \
  --out-dir /var/ossec/etc/lists/l306 --allowlist /opt/l106/L1-06-allowlist.txt \
  --allow-lab-test --allow-documentation --dry-run
```

خروجی نمونه :

```text
L3-06 misp-to-wazuh  today=2027-07-12  misp=https://misp01.corp.internal  window=90d  attributes=3618 (4 pages)
  kept   ip        1402
  kept   domain     944
  kept   sha256    1077
  drop   expired            131   192.0.2.17, 192.0.2.88, 198.51.100.9 ...
  drop   private              2   10.0.0.12 (event 2411), 172.16.4.20 (event 2290)
  drop   internal_domain      1   printer.local (event 2377)
  drop   documentation        0
  drop   lab_test             0
  drop   allowlist            5   8.8.8.8, 1.1.1.1, windowsupdate.com ...
  drop   tlp_red              0
  drop   ipv6                 4   2001:db8::17, 2001:db8::5 ...
  drop   invalid              3   hxxp://bad[.]example, 999.1.2.3 ...
  drop   duplicate           53   ...
  lab    lab-test             3   198.51.100.250, l306-canary.test, 6b0f2d...  (--allow-lab-test)
dry run: nothing written (lists would change)
```

‏IP‌ها و دامنه‌های واقعی feed در این نمونه با محدوده‌های مستندسازی عوض شده‌اند. عددها ساختگی‌اند.
خواندن :
‏`attributes=3618` از چند هزار event ‏CIRCL : پنجره‌ی 90 روزه و `to_ids` بیشترشان را کنار گذاشته. بدون این دو، list‌های تو چند ده هزار IOC چند ساله داشت.
‏`private 2` : یک event عمومی که IP خصوصی دارد. همان نشانه‌ی کیفیت پایینی که در L1-06 دیدی. شماره‌ی event را نگه دار و آن event را باز کن.
‏`allowlist 5` : warninglist ‏MISP بیشتر را قبلاً حذف کرده. allowlist ‏L1-06 لایه‌ی دوم است، برای چیزهایی که مال محیط خود تو هستند.

حالا بدون `--dry-run` اجرا کن. خط آخر خروجی :

```text
wrote /var/ossec/etc/lists/l306/l306-ip (1403), l306-domain (945), l306-sha256.txt (1078), l306-manifest.csv (3618 decisions)
lists changed: yes
```

‏`l306-sha256.txt` یک فایل متنی ساده است، نه CDB. ‏Wazuh نمی‌تواند hash را از field ترکیبی `hashes` ‏Sysmon با CDB ‏match کند (مقدارش `SHA256=...,IMPHASH=...` است و `match_key` تطابق کامل می‌خواهد). این فایل برای پارامتر `HashList` ‏artifact ‏`Custom.Lab.Generic.HashSweep` در Velociraptor است (L3-04 بخش 3.6).

فرمت CDB ‏`l306-ip` :

```text
198.51.100.250:e2534|tlp:clear|lab-test|2027-08-11|L3-06 lab canary
```

مقدار بعد از `:` شماره‌ی event، TLP، Admiralty، انقضا و عنوان event است. ‏Wazuh آن را در alert نشان نمی‌دهد؛ برای انسان است. وقتی alert آمد، `grep` روی همین فایل می‌گوید IOC از کدام event آمده.

#### list‌ها و rule‌ها در Wazuh

خطوط آماده در `L3-06-wazuh-ossec-additions.xml` است. دو خط `<list>` را داخل `<ruleset>` موجود در `/var/ossec/etc/ossec.conf` اضافه کن، کنار خطوط L1-06. بلوک `<integration>` آن فایل مال بخش 3.8 است؛ فعلاً اضافه‌اش نکن.

```bash
cp L3-06-wazuh-rules.xml /var/ossec/etc/rules/
chown -R wazuh:wazuh /var/ossec/etc/lists/l306 /var/ossec/etc/rules/L3-06-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/L3-06-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
grep -iE "l306|L3-06" /var/ossec/logs/ossec.log | tail -n 5
```

‏rule‌ها، خلاصه :

| ‏rule | ‏level | شرط | توضیح |
|---|---|---|---|
| 103600 | 10 | ‏Sysmon 3، مقصد در `l306-ip` | ‏process و کاربر را دارد |
| 103601 | 10 | ‏Sysmon 22، نام در `l306-domain` | ‏DNS از host، حتی NXDOMAIN |
| 103602 | 10 | ‏FW01 ‏block، مبدأ LAN، مقصد در `l306-ip` | فرزند 87701، مثل 101600 |
| 103603 | 12 | ‏FW01 ‏pass، مبدأ LAN، مقصد در `l306-ip` | فرزند 87700 |
| 103610 | 3 | ‏Sysmon 1 از مسیر قابل نوشتن کاربر | فقط ورودی integration؛ بخش 3.8 |
| 103620 تا 103622 | 12، 6، 5 | نتیجه‌ی integration : hit، hit با اعتبار ضعیف (Admiralty 4 تا 6)، خطای lookup | بخش 3.8 |
| 103630، 103631 | 12، 13 | ‏TTP‌های VX-217 | سناریوی بخش 4 |

هیچ‌کدام از 103600 تا 103622 ‏`<mitre>` ندارند، به همان دلیل L1-06 بخش 2.14 : ‏hit در feed، technique نیست.
‏103630 و 103631 رفتارند، پس `<mitre>` دارند.

#### تست با wazuh-logtest

روی wazuh :

```bash
/var/ossec/bin/wazuh-logtest -v
```

این خط را paste کن. یک block ساختگی از WS01 به IP ‏canary، با همان فرمت filterlog ‏L1-02 و L1-06 :

```text
Jul 12 09:41:07 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,40211,0,DF,6,tcp,52,10.10.10.21,198.51.100.250,53122,443,0,S,1184530021,,64240,,mss;nop;wscale;nop;nop;sackOK
```

خروجی نمونه (خلاصه) :

```text
**Phase 3: Completed filtering (rules).
        id: '103602'
        level: '10'
        description: 'L3-06: LAN host 10.10.10.21 tried MISP IOC IP 198.51.100.250:443 (blocked by FW01); grep the key in etc/lists/l306/l306-ip for the event'
        groups: '['local', 'l306', 'threat_intel', 'misp', 'firewall', 'feed_hit']'
**Alert to be generated.
```

اگر به‌جای 103602، 87701 ماند : list بارگذاری نشده، IP در list نیست، یا مسیر در rule با مسیر `ossec.conf` یکی نیست.
تست منفی : همان خط با مقصد `203.0.113.5`. فقط 87701 باید بماند.

#### canary ‏DNS از WS01

روی WS01، PowerShell کاربر عادی :

```powershell
Resolve-DnsName -Name l306-canary.test -ErrorAction SilentlyContinue
Get-Date -Format o
```

در Wazuh، Threat Hunting :

```text
rule.id:103601 and agent.name:WS01
```

‏alert نمونه (فقط field‌های مهم) :

```json
{
  "timestamp": "2027-07-12T09:44:52.117+0000",
  "rule": { "id": "103601", "level": 10,
            "description": "L3-06: DNS query for MISP IOC domain l306-canary.test by C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe on WS01.corp.internal",
            "groups": ["local", "l306", "threat_intel", "misp", "sysmon", "feed_hit"] },
  "agent": { "id": "002", "name": "WS01", "ip": "10.10.10.21" },
  "data": { "win": {
    "system": { "eventID": "22", "computer": "WS01.corp.internal" },
    "eventdata": { "queryName": "l306-canary.test", "queryStatus": "9003", "queryResults": "-",
                   "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                   "processId": "7716", "user": "CORP\\m.ahmadi" } } }
}
```

خواندن مثل L1-06 بخش B5 : ‏`queryStatus 9003` یعنی نام وجود ندارد، ولی host سعی کرد. `image` و `user` نصف triage را انجام داده‌اند.

#### اجرای شبانه

روی wazuh، فایل `/etc/cron.d/l306-misp` :

```text
# L3-06: rebuild MISP lists at 05:00 UTC; restart the manager only if a list changed (exit 0)
0 5 * * * root /usr/bin/python3 /opt/l306/L3-06-misp-to-wazuh.py --misp https://misp01.corp.internal --key-file /etc/l306/misp-wazuh.key --ca /etc/l306/misp01.crt --out-dir /var/ossec/etc/lists/l306 --allowlist /opt/l106/L1-06-allowlist.txt --allow-lab-test --allow-documentation --quiet; rc=$?; [ "$rc" -eq 0 ] && /usr/bin/systemctl restart wazuh-manager; [ "$rc" -le 10 ] || logger -t l306-misp "misp-to-wazuh failed rc=$rc"
```

‏`--allow-documentation` و `--allow-lab-test` فقط در lab. روی MISP مشتری این دو را نگذار.
دو restart در یک صبح (05:00 و 05:30) در lab مشکلی نیست. در محیط واقعی دو اسکریپت را در یک job پشت هم بگذار و یک بار restart کن.
اگر MISP01 پایین باشد، اسکریپت با کد 2 خارج می‌شود، list‌ها دست نمی‌خورند، و `logger` یک خط در syslog ‏wazuh می‌نویسد.

### 3.8 lookup زنده‌ی hash با integration (10:10)

‏integratord در Wazuh برای alert‌هایی که با filter ‏`<integration>` جور باشند، یک اسکریپت را صدا می‌زند و فایل JSON همان alert را به آن می‌دهد.
‏`L3-06-custom-misp.py` این کار را می‌کند :

1. ‏SHA256 را از `win.eventdata.hashes` در alert بیرون می‌کشد.
2. از MISP با `POST /attributes/restSearch` می‌پرسد : فقط `to_ids`، با `enforceWarninglist`.
3. اگر hit بود، یک event با `"integration": "misp"` به socket صف Wazuh (`/var/ossec/queue/sockets/queue`) می‌فرستد.
4. ‏rule‌های 103620 تا 103622 آن event را alert می‌کنند.
5. جواب‌ها را یک ساعت در `/var/ossec/logs/l306-misp-cache.json` نگه می‌دارد تا یک binary تکراری هر بار MISP را صدا نزند.

#### چرا rule ‏103610

‏rule داخلی Sysmon 1 (‏61603) ‏level پایینی دارد و خیلی از event‌های Sysmon 1 اصلاً alert نمی‌شوند. integratord فقط alert می‌بیند، نه event.
پس یک rule ‏level 3 می‌سازیم که فقط اجرای binary از مسیرهای قابل نوشتن کاربر را alert کند : `\Users\`، `\ProgramData\`، `\Windows\Temp\`، `\Perflogs\`.
‏integration فقط روی همین rule فعال است.
این یک trade-off آگاهانه است : hash فایلی که از `C:\Windows\System32` اجرا شود، lookup نمی‌شود. در عوض MISP زیر هزاران درخواست در ساعت غرق نمی‌شود و alert‌های level 3 قابل کنترل می‌مانند. برای بقیه‌ی مسیرها، hash sweep با Velociraptor (L3-04) و retro-hunt (بخش 3.9) هست.

#### نصب

روی wazuh :

```bash
cp L3-06-custom-misp.py /var/ossec/integrations/custom-misp.py
chown root:wazuh /var/ossec/integrations/custom-misp.py
chmod 750 /var/ossec/integrations/custom-misp.py
cp /etc/l306/misp01.crt /var/ossec/etc/l306-misp01.crt
chown root:wazuh /var/ossec/etc/l306-misp01.crt && chmod 640 /var/ossec/etc/l306-misp01.crt
```

بلوک `<integration>` را از `L3-06-wazuh-ossec-additions.xml` به `ossec.conf` اضافه کن و key ‏`wazuh-sync` را جای `REPLACE_WITH_WAZUH_SYNC_KEY` بگذار :

```xml
<integration>
  <name>custom-misp.py</name>
  <hook_url>https://misp01.corp.internal</hook_url>
  <api_key>REPLACE_WITH_WAZUH_SYNC_KEY</api_key>
  <rule_id>103610</rule_id>
  <alert_format>json</alert_format>
</integration>
```

- ‏`<name>` : برای integration سفارشی باید با `custom-` شروع شود. گزارش‌های community می‌گویند هم با `.py` و هم بدون آن کار می‌کند، به شرط این‌که با نام فایل یکی باشد.
- ‏`<rule_id>` : فقط 103610. بدون filter، همه‌ی alert‌ها به اسکریپت می‌روند.
- ‏`<api_key>` : ‏integratord آن را به‌عنوان آرگومان به اسکریپت می‌دهد. یعنی در فهرست process‌های manager دیده می‌شود. key ‏Read Only با Allowed IPs ‏10.10.10.50 این ریسک را محدود می‌کند.
- اسکریپت با shebang ‏`#!/var/ossec/framework/python/bin/python3` اجرا می‌شود و فقط از کتابخانه‌ی استاندارد استفاده می‌کند.

```bash
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
grep -i integratord /var/ossec/logs/ossec.log | tail -n 3
```

باید خطی مثل `Enabling integration for: 'custom-misp.py'` ببینی (متن دقیق ممکن است فرق کند).
برای عیب‌یابی، `integrator.debug=2` را در `/var/ossec/etc/local_internal_options.conf` بگذار، restart کن، و `/var/ossec/logs/integrations.log` را ببین. بعد از تست برش گردان.

#### آزمون

روی WS01، PowerShell کاربر عادی. یک binary سالم را در مسیر قابل نوشتن کپی می‌کنیم و hash آن را canary می‌کنیم :

```powershell
Copy-Item C:\Windows\System32\whoami.exe "$env:LOCALAPPDATA\Temp\l306-canary.exe"
(Get-FileHash "$env:LOCALAPPDATA\Temp\l306-canary.exe" -Algorithm SHA256).Hash
```

‏hash را به‌عنوان attribute ‏`sha256` با `to_ids` به event ‏2534 (canary) اضافه کن و دوباره publish کن. بعد :

```powershell
& "$env:LOCALAPPDATA\Temp\l306-canary.exe" /user
```

در Wazuh :

```text
rule.id:(103610 or 103620) and agent.name:WS01
```

دو alert باید ببینی : 103610 ‏(level 3) برای اجرا، و چند ثانیه بعد 103620.

‏alert نمونه‌ی 103620 :

```json
{
  "timestamp": "2027-07-12T10:31:06.402+0000",
  "rule": { "id": "103620", "level": 12,
            "description": "L3-06: MISP hit sha256 on WS01: C:\\Users\\m.ahmadi\\AppData\\Local\\Temp\\l306-canary.exe in event 2534 (L3-06 lab canary) tlp:clear",
            "groups": ["local", "l306", "threat_intel", "misp", "misp_hit"] },
  "agent": { "id": "000", "name": "wazuh" },
  "data": {
    "integration": "misp",
    "misp": { "hit": "yes", "ioc_type": "sha256",
              "value": "<sha256 of l306-canary.exe>",
              "event_id": "2534", "event_info": "L3-06 lab canary",
              "tlp": "tlp:clear", "admiralty": "-", "lab_test": "yes", "category": "Payload delivery" },
    "source": { "alert_id": "1783852266.48211", "rule_id": "103610", "agent_name": "WS01", "agent_id": "002",
                "image": "C:\\Users\\m.ahmadi\\AppData\\Local\\Temp\\l306-canary.exe",
                "user": "CORP\\m.ahmadi", "process_id": "9112" } }
}
```

خواندن :
‏`agent.name: wazuh` : event را خود manager از socket ساخته، نه WS01. برای pivot از `data.source.agent_name` استفاده کن. این تله‌ی رایج alert‌های integration است.
‏`source.alert_id` : شناسه‌ی alert ‏103610 اصلی. با آن به event ‏Sysmon برمی‌گردی.
‏`lab_test: yes` : اسکریپت tag ‏`corp:lab-test` را دیده. در یک hit واقعی این `no` است.

تست منفی : همان کار با یک کپی از `hostname.exe`. فقط 103610 باید بیاید، بدون 103620.
تست خرابی : ‏MISP01 را خاموش کن و تست را تکرار کن. باید 103622 ‏(level 5، «MISP lookup failed») بیاید. lookup ای که بی‌صدا شکست می‌خورد، از نبودنش بدتر است.

پاک‌سازی روی WS01 : `Remove-Item "$env:LOCALAPPDATA\Temp\l306-canary.exe"`. attribute را در MISP نگه دار تا canary هفتگی کار کند.

### 3.9 retro-hunt روی داده‌ی گذشته (11:00)

‏IOC تازه فقط آینده را پوشش نمی‌دهد. سؤال اول همیشه این است : «قبلاً هم دیده شده؟»
‏`L3-06-retro-hunt.py` روی SRV-LNX01 اجرا می‌شود، همان host ای که L3-01 به 9200 مجاز کرد، با کاربر read-only ‏`hunt_ro`.

ورودی IOC از یکی از این سه :
‏`--misp-event <id>` : همه‌ی attribute‌های یک event، با `to_ids` یا بدون آن (`--include-context`).
‏`--misp-tag <tag>` : همه‌ی attribute‌های event‌هایی با یک tag.
‏`--ioc-file <csv>` : فایل `type,value`، برای وقتی MISP در دسترس نیست.

هر type روی field‌های مشخصی جست‌وجو می‌شود :

| ‏type | ‏field‌ها |
|---|---|
| ‏`ip-dst`، `ip-src` | ‏`data.win.eventdata.destinationIp`، `data.win.eventdata.sourceIp`، `data.dstip`، `data.srcip` |
| ‏`domain`، `hostname` | ‏`data.win.eventdata.queryName` (دقیق و زیردامنه) |
| ‏`sha256` | ‏`data.win.eventdata.hashes` با الگوی `*SHA256=<HASH>*` |
| ‏`user-agent`، `filename`، `windows-scheduled-task` | ‏`data.win.eventdata.commandLine`، `data.win.eventdata.image`، `data.win.eventdata.targetFilename`، `data.win.eventdata.taskName`، `data.win.eventdata.scriptBlockText`، و `full_log` |

خروجی همیشه با «پوشش» شروع می‌شود : قدیمی‌ترین و تازه‌ترین event در هر index.
این مهم‌ترین خط خروجی است. «صفر hit» بدون پنجره‌ی پوشش، هیچ معنایی ندارد.

روی SRV-LNX01 :

```bash
export WAZUH_INDEXER=https://10.10.10.50:9200 WAZUH_USER=hunt_ro
read -rs WAZUH_PASS && export WAZUH_PASS
read -rs MISP_KEY && export MISP_KEY            # the 'hunt' MISP key (Allowed IPs 10.10.10.30)
python3 L3-06-retro-hunt.py --misp https://misp01.corp.internal --misp-ca /etc/l306/misp01.crt \
  --misp-event 2534 --days 90 --insecure
```

- ‏`--days 90` : پنجره‌ی درخواستی. پنجره‌ی واقعی را retention تعیین می‌کند، نه این عدد.
- ‏`--insecure` : فقط برای certificate ‏self-signed ‏indexer در lab، مثل L3-01. روی MISP از `--misp-ca` استفاده کن.
- ‏`/etc/l306/misp01.crt` را روی SRV-LNX01 هم مثل بخش 3.4 بساز.

خروجی نمونه :

```text
L3-06 retro-hunt  2027-07-12T11:04:31Z  iocs=3 from MISP event 2534 (to_ids only)  requested window 90 d
coverage  wazuh-archives-4.x-*  2027-06-21T00:00:02Z .. 2027-07-12T11:04:20Z  (21.5 d of raw events)
coverage  wazuh-alerts-4.x-*    2027-04-13T00:00:18Z .. 2027-07-12T11:04:11Z  (90.5 d of alerts)

type     value                archives  alerts  first_seen            last_seen             hosts
domain   l306-canary.test           1       1  2027-07-12T09:44:52Z  2027-07-12T09:44:52Z  WS01
ip-dst   198.51.100.250             0       0  -                     -                     -
sha256   <sha256 of canary>         1       2  2027-07-12T10:31:04Z  2027-07-12T10:31:06Z  WS01

note: 'no hits' only covers the window above. Older activity can only come from case records, backups or EDR.
```

خواندن :
‏`coverage` : ‏archives فقط 21 روز است (policy ‏`l301-archives-lab` در L3-01)، alert‌ها 90 روز (L1-02). یعنی برای هر چیزی قبل از 21 ژوئن، فقط alert‌ها جواب می‌دهند، و alert فقط چیزی است که آن روز یک rule آن را مشکوک دانسته.
‏`ip-dst 0` : عادی. FW01 آن IP را در واقعیت ندیده؛ تست بخش 3.7 فقط در logtest بود و به index نرسید.
‏`sha256 alerts 2` : ‏103610 و 103620. ‏archives ‏1 : همان Sysmon 1.

حساسیت : خروجی retro-hunt نام host و کاربر دارد. کنار پرونده نگهش دار، نه در کانال عمومی.

### 3.10 STIX و TAXII (11:40)

#### export از MISP به STIX 2.1

روی SRV-LNX01، با key ‏analyst :

```bash
curl -s --cacert /etc/l306/misp01.crt -X POST \
  -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"returnFormat":"stix2","eventid":"2534"}' \
  https://misp01.corp.internal/events/restSearch > /tmp/l306-canary.stix2.json
python3 L3-06-taxii-pull.py --file /tmp/l306-canary.stix2.json --summary
```

‏`returnFormat` ‏`stix2` را misp-stix تولید می‌کند. نسخه‌ی پیش‌فرض خروجی 2.1 است؛ اگر نسخه‌ی تو 2.0 داد، پارامتر نسخه را در مستندات restSearch ببین (بخش 10.4).

خروجی نمونه‌ی `--summary` :

```text
bundle bundle--8d3f...  objects=9  spec_version=2.1
  identity         1   CORP-SOC
  report           1   L3-06 lab canary  (published 2027-07-12T09:39:51Z)
  indicator        3   [domain-name:value = 'l306-canary.test'] | [ipv4-addr:value = '198.51.100.250'] | [file:hashes.'SHA-256' = '...']
  observed-data    0
  marking-definition 1 tlp:clear (MISP tag, not a STIX 2.1 predefined TLP marking)
  relationship     0
  other            3
warnings:
  - no valid_until on 3 indicators: the consumer cannot expire them
```

دو نکته‌ی واقعی از همین خروجی :
‏`valid_until` ندارد : اگر این bundle را به شریکی بدهی، IOC‌ها برای او هرگز منقضی نمی‌شوند. انقضا را در MISP روی attribute بگذار (`last_seen`) یا در قرارداد اشتراک بنویس.
‏`tlp:clear` به شکل marking ‏MISP آمده، نه marking از پیش تعریف‌شده‌ی STIX 2.1. مصرف‌کننده‌ای که فقط TLP 1.0 را می‌شناسد ممکن است آن را نفهمد.

#### TAXII

در این lab سرور TAXII نصب نمی‌کنیم. دو گزینه برای تمرین online :
‏OpenCTI ‏(افزوده‌ی اختیاری بخش 10.2) collection‌های TAXII 2.1 می‌دهد.
‏medallion، سرور مرجع OASIS، با backend حافظه روی SRV-LNX01.
‏client آماده است :

```bash
python3 L3-06-taxii-pull.py --server https://taxii.lab.example/taxii2/ --user l306 --list
python3 L3-06-taxii-pull.py --server https://taxii.lab.example/taxii2/ --user l306 \
  --api-root <api-root-url> --collection <id> --added-after 2027-07-01T00:00:00Z --out /tmp/vx.json
```

‏`--list` : ‏discovery، API root‌ها و collection‌ها با `can_read`.
‏`--added-after` : فقط object‌های تازه. TAXII 2.1 با header ‏`X-TAXII-Date-Added-Last` می‌گوید تا کجا گرفته‌ای؛ اسکریپت آن را چاپ می‌کند تا دفعه‌ی بعد از همان‌جا ادامه دهی.
آدرس `taxii.lab.example` جای سرور واقعی است. اسکریپت را در این جلسه به هیچ سرور TAXII وصل نکردم (بخش 10.4).

حالت offline را حتماً بزن، روی bundle سناریو :

```bash
python3 L3-06-taxii-pull.py --file L3-06-stix-bundle-VX217.json --summary
```

این همان bundle ای است که در سناریو از VendorX می‌گیری.

### 3.11 قالب intel brief (12:20)

‏`L3-06-intel-brief-template.md` را باز کن. ساختار همان جدول بخش 2.13 است.
سه چیز را قبل از نوشتن اولین brief تمرین کن :

یک : ‏BLUF را اول بنویس، قبل از بقیه. اگر نتوانستی در دو جمله بنویسی، هنوز تحلیل تمام نشده.
دو : برای هر قضاوت، جدول کوچک «شاهد له، شاهد علیه» را جدا نگه دار. در brief نمی‌آید، ولی وقتی مدیر پرسید «از کجا می‌دانی؟»، جوابت آماده است.
سه : ‏gap‌ها را از خروجی ابزار بنویس، نه از حافظه. خط `coverage` در `L3-06-retro-hunt.py` و ستون unknown در `L3-04-scope-matrix.py` دقیقاً همین‌اند.

یک brief هفتگی کوتاه از feed‌های همین صبح، برای تمرین (فقط BLUF و یک اقدام) :

```text
INT-2027-013  TLP:CLEAR  2027-07-12  To: SOC lead  Valid: 7 days
BLUF: The two OSINT feeds added 2,500 events overnight; after the 90-day window, to_ids and warninglists,
3,423 network and file indicators reached Wazuh. None has hit our telemetry so far (21 d raw, 90 d alerts).
Action: SOC lead to review the 2 public events that contain private IP addresses (2411, 2290) and decide
whether to disable that source's events for SIEM export. Due 2027-07-16.
```

حتی brief هفتگی یک اقدام با صاحب و مهلت دارد. brief بدون اقدام، newsletter است.

### 3.12 چک‌لیست سلامت و as-built (12:40)

ردیف‌های تازه برای چک‌لیست سلامت L1-03 :

| ردیف | دوره | چطور | معیار |
|---|---|---|---|
| ‏MISP01 بالا | روزانه | ‏`curl -s -o /dev/null -w '%{http_code}' --cacert /etc/l306/misp01.crt https://misp01.corp.internal/users/login` از wazuh | ‏200 |
| ‏feed تازه | روزانه | ‏Administration، Jobs : آخرین fetch_feeds | ‏Completed، کمتر از 26 ساعت پیش |
| ‏list‌ها تازه | روزانه | ‏`journalctl -t l306-misp --since today` روی wazuh؛ تاریخ تغییر `l306-manifest.csv` | بدون `failed rc`، تاریخ امروز |
| ‏canary ‏DNS | هفتگی | ‏Resolve-DnsName ‏`l306-canary.test` از WS01 | ‏alert ‏103601 |
| ‏canary ‏hash | هفتگی | آزمون بخش 3.8 | ‏103610 و 103620 |
| ‏lookup خراب | ماهانه | خاموش کردن موقت MISP01 و آزمون 3.8 | ‏103622 |
| ‏attacker به MISP01 نمی‌رسد | بعد از هر تغییر MikroTik | ‏`nc -vz -w 3 10.10.10.55 443` از Kali | ‏timeout |

به‌روزرسانی as-built ‏L1-03 (خودت اعمال کن؛ این فصل بیرون از `L3-06/` چیزی را عوض نمی‌کند) :

- دارایی تازه : MISP01، ‏Ubuntu Server 24.04، 10.10.10.55، VM ‏155، agent ‏010 (اختیاری، group ‏linux)، MISP 2.5.x با hash نصب‌کننده.
- ‏FW01 : alias ‏`CTI_FEEDS` و rule ‏`L3-06-CTI-OUT`، ‏`CHG-2027-061`.
- ‏MikroTik : rule ‏`L3-06 protect MISP01` با log-prefix ‏`ATK-CTI`.
- ‏wazuh : `/etc/l306/`، `/opt/l306/`، `/var/ossec/etc/lists/l306/`، دو `<list>` و یک `<integration>` در `ossec.conf`، `L3-06-wazuh-rules.xml` ‏(103600 تا 103631)، `/var/ossec/integrations/custom-misp.py`، `/etc/cron.d/l306-misp`.
- ‏MISP01 : `/etc/cron.d/l306-misp-feeds`، کاربرهای `analyst`، `wazuh-sync`، `hunt` با key‌های محدود به IP، در vault ‏`SOC-LAB`.
- محدودیت تازه : MISP01 به FQDN‌های `CTI_FEEDS` راه خروج دارد؛ key ‏API در `ossec.conf` و آرگومان process دیده می‌شود.

### 3.13 پاک‌سازی و snapshot (13:00)

- ‏build window ‏FW01 (rule 4) غیرفعال است؟ ‏`Test-NetConnection www.debian.org -Port 443` از DC01 باید `False` بدهد.
- فایل canary روی WS01 پاک شد (بخش 3.8).
- ‏`integrator.debug` به حالت قبل برگشت.
- ‏snapshot ‏`l306_post` از MISP01 و wazuh با `L1-03-pve-snapshots.sh`.

## 4. سناریوی عملی : مدیریت می‌پرسد «این کارزار ما را هم گرفته؟»

### 4.1 صورت مسئله

چهارشنبه 14 ژوئیه 2027، 08:05 UTC.
مدیر IT (در lab خودت، مالک lab در نقش مشتری) این ایمیل را می‌فرستد :

> موضوع : گزارش VendorX درباره‌ی کارزار «SyncHarvest»
> دیروز VendorX گزارشی منتشر کرد درباره‌ی گروهی به نام VX-217 که با ایمیل پاداش و حقوق به شرکت‌های توزیع در منطقه حمله می‌کند. دو سایت خبری هم نوشته‌اند. ساعت 14 جلسه‌ی هیئت‌مدیره است و حتماً می‌پرسند.
> سه چیز می‌خواهم : ما را گرفته یا نه؟ اگر نه، از کجا مطمئنی؟ و چه باید بکنیم؟
> لینک : گزارش SR-2027-14 (فایل `L3-06-campaign-report-SR-2027-14.md`).

گزارش VendorX، خلاصه (متن کامل در فایل) :

| بخش | محتوا |
|---|---|
| انتشار | سه‌شنبه 2027-07-13، ‏TLP:CLEAR، همراه با event ‏MISP و bundle ‏STIX 2.1 |
| بازیگر | ‏VX-217، activity group با انگیزه‌ی مالی به ارزیابی VendorX |
| هدف | شرکت‌های متوسط توزیع و خدمات حرفه‌ای در خاورمیانه، با Exchange ‏on-premises |
| زمان | از آوریل 2027؛ اوج در فصل پاداش میانه‌ی سال |
| تحویل | ایمیل با HTML smuggling، ISO، و LNK با نام‌هایی مثل `Q2_Bonus_Policy.lnk` و `H1_Bonus_Statement.lnk` |
| ابزار | ‏DeviceSync : نسخه‌ی 2.1 با `devsync.cmd` و `curl`، نسخه‌ی 2.3 (از ژوئن) با `devsync.ps1` و `Invoke-WebRequest` |
| ‏persistence | ‏task ‏`\DeviceSyncHealth` (2.1) یا `\DeviceSyncUpdate` (2.3)، هر 10 دقیقه، با SYSTEM |
| حرکت | ‏SMB و task راه دور به ویندوزهای دیگر؛ SSH با password حساب‌های سرویس به لینوکس، cron ‏`devsync.sh` |
| هدف نهایی | جمع کردن فایل‌های مالی و HR و خروج به یک سرویس ذخیره‌سازی ابری |
| ‏IOC | ‏3 IP، 3 دامنه، 4 hash، 2 user-agent، 2 نام task، 5 مسیر و نام فایل، و یک «network indicator» به نام `www.msftconnecttest.com` |
| منبع ادعاها | سه پرونده‌ی IR خود VendorX و telemetry مشتری‌هایش |

### 4.2 خواسته‌ها

1. سؤال مدیر به یک requirement روشن تبدیل شود، با مصرف‌کننده، مهلت و تصمیم.
2. منبع و هر ادعای مهم با Admiralty سنجیده شود.
3. هم IOC و هم TTP روی داده‌ی خودمان چک شود، با پنجره‌ی پوشش هر جست‌وجو.
4. ارتباط با T-2141 صریح بررسی شود : «همان است؟» با likelihood و confidence جدا.
5. یک brief یک‌صفحه‌ای تا 13:30، قابل خواندن برای هیئت‌مدیره، با اقدام، صاحب و مهلت.
6. هیچ داده‌ی داخلی (نام host، کاربر، IP داخلی) بدون تصمیم مدیریت از شرکت بیرون نرود.

### 4.3 حل

#### گام 1 : از ایمیل تا requirement ‏(08:05 تا 08:20)

اول سؤال را دقیق می‌کنی، نه search.
یک تماس پنج دقیقه‌ای با مدیر IT، با سه سؤال :

| سؤال تو | جواب مدیر | اثر |
|---|---|---|
| هیئت‌مدیره بر اساس جواب چه تصمیمی می‌گیرد؟ | آیا لازم است شرکت بیمه و مشاور حقوقی خبر شوند، و آیا بودجه‌ی اضافه لازم است | ‏brief باید «فعال هست یا نه» و «چقدر مطمئنیم» را روشن بگوید |
| ‏T-2141 به هیئت‌مدیره گزارش شده بود؟ | فقط به‌عنوان «حادثه‌ی مهارشده روی سه سیستم» | اگر ارتباط پیدا شد، باید بگوییم آن حادثه بخشی از یک کارزار بوده |
| ‏brief با چه TLP؟ | داخل شرکت و هیئت‌مدیره | ‏TLP:AMBER |

ثبت RFI در `L3-06-pir-register.csv` (ردیف تازه) :

```text
INT-2027-014, RFI, 2027-07-14 08:05, IT manager + board, "Is VX-217 (VendorX SR-2027-14) active in our network
now, did it affect us before, and what should we do in 30 days?", decision: notify insurer/legal? extra budget?,
due 2027-07-14 13:30, links PIR-01 PIR-04, TLP:AMBER, analyst: Tier 3
```

چهار سؤال جزئی که بقیه‌ی روز را جهت می‌دهند :
‏Q1 : همین حالا نشانه‌ای از VX-217 در شبکه هست؟
‏Q2 : قبلاً هدف یا آلوده شده‌ایم؟
‏Q3 : در برابر TTP‌های شناخته‌شده‌اش چقدر کور یا آسیب‌پذیریم؟
‏Q4 : در 30 روز آینده چه کنیم؟

#### گام 2 : collection و ارزیابی منبع ‏(08:20 تا 08:50)

| منبع | چه | ارزیابی منبع | یادداشت |
|---|---|---|---|
| ‏S1 | گزارش SR-2027-14، event ‏MISP و bundle ‏STIX از VendorX | ‏B | ‏vendor با سابقه‌ی گزارش‌های قابل تأیید؛ گاهی attribution عجولانه |
| ‏S2 | دو خبر از دو سایت خبری | همان S1 | هر دو فقط به S1 ارجاع می‌دهند : circular reporting. منبع مستقل نیستند |
| ‏S3 | پرونده‌ی T-2141 و event ‏2533 در MISP | ‏A | ‏telemetry خودمان، با دو منبع مستقل تأییدشده |
| ‏S4 | ‏Wazuh، Security Onion، Velociraptor، message tracking ‏EX01 | ‏A | داده‌ی خام خودمان، با محدودیت retention |

ادعاهای مهم S1، جدا جدا (قبل از نگاه به داده‌ی خودمان) :

| # | ادعا | نوع | ارزیابی اولیه |
|---|---|---|---|
| ‏C1 | ابزار DeviceSync با task هر 10 دقیقه و این user-agent‌ها | مشاهده در سه پرونده‌ی IR | ‏B2 |
| ‏C2 | زیرساخت C2 این سه IP و دامنه است | مشاهده، مال قربانی‌های دیگر | ‏B2 |
| ‏C3 | هدف : شرکت‌های توزیع و خدمات در منطقه با Exchange ‏on-prem | استنتاج از سه قربانی | ‏B3 |
| ‏C4 | انگیزه‌ی مالی | ارزیابی تحلیلی | ‏B3 |
| ‏C5 | ابزار DeviceSync در بازارهای عمومی فروخته نمی‌شود | ادعای منفی، بدون روش منتشرشده | ‏B4 |
| ‏C6 | ‏`www.msftconnecttest.com` یک network indicator است | خطای ثبت IOC (پایین را ببین) | – |

‏C6 را همین‌جا علامت بزن : این دامنه‌ی NCSI ویندوز است. هر Windows برای فهمیدن «اینترنت دارم؟» آن را query می‌کند.
احتمالاً بدافزار هم برای تست اتصال از آن استفاده می‌کند و vendor آن را در بخش IOC گذاشته. به‌عنوان IOC، یعنی alert روی همه‌ی ویندوزها.

#### گام 3 : processing در MISP ‏(08:50 تا 09:10)

‏event ‏MISP خود VendorX را وارد کن. فایل `L3-06-misp-event-VX217.json` همان است :

```bash
# SRV-LNX01, analyst key
curl -s --cacert /etc/l306/misp01.crt -X POST \
  -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  --data @L3-06-misp-event-VX217.json "$MISP/events/add" | python3 -c 'import sys,json; e=json.load(sys.stdin)["Event"]; print(e["id"], e["info"], e["attribute_count"])'
```

```text
2541 VendorX SR-2027-14: VX-217 "SyncHarvest" HR/payroll lure campaign (DeviceSync) 20
```

قبل از publish، processing :

- ‏tag‌ها : `tlp:clear` از VendorX هست. `admiralty-scale:source-reliability="b"` و `admiralty-scale:information-credibility="2"` را اضافه کن (برای کل event؛ ادعاهای B3 و B4 در متن brief جدا می‌آیند).
- ‏`www.msftconnecttest.com` : ‏`to_ids` را خاموش کن و comment بگذار : «NCSI, not an IOC; kept for context». در نصب نمونه‌ی من، warninglist ‏MISP هم کنار این attribute هشدار گذاشت. این‌که warninglist نسخه‌ی تو این دامنه را دارد را چک کن (بخش 10.4).
- ‏galaxy ‏ATT&CK : ‏VendorX ‏T1036.005 را برای نام task نوشته. در v20.1، نام task شبیه یک سرویس معتبر بیشتر T1036.004 ‏(Masquerade Task or Service) است، همان چیزی که L3-04 برای T-2141 ثبت کرد. اصلاح کن و در comment بنویس «remapped from vendor T1036.005, ATT&CK v20.1».

حالا correlation. ‏MISP خودکار attribute‌های هم‌مقدار را وصل کرده :

```bash
curl -s --cacert /etc/l306/misp01.crt -X POST \
  -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"eventid":"2541","includeCorrelations":1,"returnFormat":"json"}' "$MISP/attributes/restSearch" \
  | python3 -c '
import sys, json
for a in json.load(sys.stdin)["response"]["Attribute"]:
    rel = sorted({c["event_id"] for c in a.get("RelatedAttribute", [])})
    if rel: print(f"{a[\"type\"]:24s} {a[\"value\"]:40s} -> events {\",\".join(rel)}")'
```

خروجی نمونه :

```text
user-agent               DeviceSync/2.1 (+health)                 -> events 2533
windows-scheduled-task   \DeviceSyncHealth                        -> events 2533
filename                 devsync.cmd                              -> events 2533
filename                 devsync.sh                               -> events 2533
filename                 Q2_Bonus_Policy.lnk                      -> events 2533
```

پنج correlation، همه با event ‏2533، یعنی T-2141.
و آنچه correlation ندارد به همان اندازه مهم است : هیچ IP، دامنه یا hash ای. زیرساخت و build‌ها با T-2141 یکی نیستند.
این دقیقاً چیزی است که گزارش پیش‌بینی می‌کند : زیرساخت و build برای هر قربانی عوض می‌شود، ابزار و عادت‌های اپراتور نه.
اسم key ‏`RelatedAttribute` در جواب restSearch از مستندات چک نشد؛ اگر خالی بود، صفحه‌ی event در GUI بخش «Related Events» و ستون correlation همان را نشان می‌دهد (بخش 10.4).

بدون MISP این ارتباط را کسی می‌دید؟ شاید. تحلیل‌گری که T-2141 را یادش بود. ولی ششماه بعد، با تحلیل‌گر دیگری، نه. این ارزش واقعی TIP است : حافظه‌ی سازمانی که خودکار جواب می‌دهد.

‏event ‏2541 را publish کن تا اسکریپت شبانه و retro-hunt آن را ببینند.

#### گام 4 : تحلیل ساختاری ‏(09:10 تا 09:40)

‏Diamond برای دو event کنار هم :

| رأس | ‏VX-217 طبق S1 | ‏T-2141 طبق S3 | هم‌پوشانی |
|---|---|---|---|
| ‏adversary | ‏VX-217 (ارزیابی VendorX) | ناشناخته | – |
| ‏capability | ‏DeviceSync 2.1 و 2.3، LNK، task، cron | ‏DeviceSync 2.1، LNK، task، cron | بله، کامل برای 2.1 |
| ‏infrastructure | ‏203.0.113.41، 203.0.113.77، 198.51.100.140، سه دامنه‌ی `.example` | ‏`sync.l304lab.test` → 10.10.99.5 | نه |
| ‏victim | توزیع و خدمات، منطقه، Exchange ‏on-prem، HR | شرکت توزیع، منطقه، Exchange ‏on-prem، کاربر s.rahimi | بله، پروفایل |
| ‏meta : methodology | ‏lure پاداش میانه‌ی سال | ‏`Q2_Bonus_Policy.lnk` | بله |
| ‏meta : timestamp | از آوریل 2027 | ‏2027-06-17 | داخل بازه |

دو رأس capability و victim با هم جورند. infrastructure جور نیست، که برای این گروه طبق خود گزارش انتظار می‌رود.

‏kill chain و ATT&CK v20.1، با آنچه امروز داریم :

| ‏kill chain | رفتار گزارش | ‏ATT&CK v20.1 | در T-2141 دیده شد؟ | ‏detection امروز | ‏gap |
|---|---|---|---|---|---|
| ‏Delivery | ‏HTML smuggling با ISO | ‏T1566.001، T1027.006 | ‏LNK بله، ایمیل در روایت | ‏L1-04 (rule‌ها و Sigma) | ‏message tracking ‏EX01 فقط 30 روز (پیش‌فرض Exchange، چک کن) |
| ‏Exploitation | کاربر LNK را باز می‌کند | ‏T1204.002 | بله | ‏L1-04، L1-07 | – |
| ‏Installation | ‏task هر 10 دقیقه با SYSTEM، نام شبیه سرویس | ‏T1053.005، T1036.004 | بله | ‏101725 ‏(L1-07) | شکل خاص کارزار نه : 103631 امروز |
| ‏Installation | ‏`devsync.ps1` (نسخه‌ی 2.3) | ‏T1059.001 | نه | ‏4104 جمع می‌شود، rule خاص نه | ‏103630 امروز |
| ‏C2 | ‏HTTPS با user-agent ثابت | ‏T1071.001، T1573 | بله (2.1) | ‏103420 فقط برای 2.1 و curl | ‏103630 برای 2.3 |
| ‏Actions | ‏SMB و task راه دور | ‏T1021.002، T1053.005 | بله | ‏L2-06، L3-01 | – |
| ‏Actions | ‏SSH با password حساب سرویس، cron | ‏T1021.004، T1078.003، T1053.003 | بله | ‏BASE-02، L3-04 | ‏password ‏SSH روی SRV-LNX01 هنوز مجاز است؟ |
| ‏Actions | خروج داده به cloud storage | ‏T1567.002 | نه | ‏Zeek (L2-05)، rule خاص نه | ‏lab اینترنت ندارد؛ در شبکه‌ی واقعی proxy لازم است |

ستون gap ورودی مستقیم اقدام‌های گام 8 است.

ارتباط با ما (exposure) : شرکت پروفایل هدف را دارد (توزیع، منطقه، Exchange ‏on-prem). فصل پاداش میانه‌ی سال شرکت هم ژوئیه است (فرض این سناریو). یعنی همین حالا در پنجره‌ی خطر هستیم.

#### گام 5 : sweep ‏IOC ‏(09:40 تا 10:30)

اول list‌های SIEM را با event تازه به‌روز کن، تا از همین حالا هر hit تازه alert شود :

```bash
# wazuh, root
python3 /opt/l306/L3-06-misp-to-wazuh.py --misp https://misp01.corp.internal --key-file /etc/l306/misp-wazuh.key \
  --ca /etc/l306/misp01.crt --out-dir /var/ossec/etc/lists/l306 --allowlist /opt/l106/L1-06-allowlist.txt \
  --allow-lab-test --allow-documentation; echo "exit=$?"
```

```text
  ...
  kept   ip        1405
  kept   domain     947
  kept   sha256    1081
  ...
wrote /var/ossec/etc/lists/l306/l306-ip (1406), l306-domain (948), l306-sha256.txt (1082), l306-manifest.csv (3641 decisions)
lists changed: yes
exit=0
```

نسبت به 12 ژوئیه : سه IP، سه دامنه و چهار hash تازه، همه از event ‏2541 (‏`grep e2541 /var/ossec/etc/lists/l306/l306-ip`). عدد داخل پرانتز خط `wrote` شامل سه canary ‏lab-test هم هست.

‏`www.msftconnecttest.com` در list نیست : `to_ids` خاموش است.
‏restart ‏manager در 09:46 : در lab مشکلی نیست. در محیط واقعی restart ‏manager در ساعت کاری change است؛ با CAB هماهنگ کن، یا تا اجرای شبانه صبر کن و فعلاً به retro-hunt تکیه کن.

حالا retro-hunt، این بار با `--include-context` تا attribute‌های بدون `to_ids` هم جست‌وجو شوند :

```bash
# SRV-LNX01
python3 L3-06-retro-hunt.py --misp https://misp01.corp.internal --misp-ca /etc/l306/misp01.crt \
  --misp-event 2541 --include-context --days 90 --insecure --out /cases/INT-2027-014/retro-2541.tsv
```

خروجی نمونه :

```text
L3-06 retro-hunt  2027-07-14T09:52:11Z  iocs=20 from MISP event 2541 (to_ids + context)  requested window 90 d
coverage  wazuh-archives-4.x-*  2027-06-23T00:00:04Z .. 2027-07-14T09:51:58Z  (21.4 d of raw events)
coverage  wazuh-alerts-4.x-*    2027-04-15T00:00:31Z .. 2027-07-14T09:51:40Z  (90.4 d of alerts)

type                    value                          archives  alerts  first_seen            last_seen             hosts
ip-dst                  203.0.113.41                          0       0  -                     -                     -
ip-dst                  203.0.113.77                          0       0  -                     -                     -
ip-dst                  198.51.100.140                        0       0  -                     -                     -
domain                  sync-health.example                   0       0  -                     -                     -
domain                  devicesync-cdn.example                0       0  -                     -                     -
domain                  payroll-portal.example                0       0  -                     -                     -
domain                  www.msftconnecttest.com            8412       0  2027-06-23T00:02:11Z  2027-07-14T09:49:30Z  DC01,WS01,WS02 (ctx)
sha256                  (4 values)                            0       0  -                     -                     -
user-agent              DeviceSync/2.1 (+health)              0      12  2027-06-17T08:52:55Z  2027-06-17T09:54:20Z  WS01,WS02
user-agent              DeviceSync/2.3 (+health)              0       0  -                     -                     -
windows-scheduled-task  \DeviceSyncHealth                     0       2  2027-06-17T08:52:41Z  2027-06-17T09:14:03Z  WS01,WS02
windows-scheduled-task  \DeviceSyncUpdate                     0       0  -                     -                     -
filename                devsync.cmd                           0      14  2027-06-17T08:52:40Z  2027-06-17T09:54:20Z  WS01,WS02
filename                devsync.ps1                           0       0  -                     -                     -
filename                devsync.sh                            0       0  -                     -                     -
filename                Q2_Bonus_Policy.lnk                   0       0  -                     -                     -
filename                H1_Bonus_Statement.lnk                0       0  -                     -                     -

note: 'no hits' only covers the window above. Older activity can only come from case records, backups or EDR.
wrote /cases/INT-2027-014/retro-2541.tsv (20 rows)
```

این خروجی را خط به خط بخوان، چون هر خط درس دیگری دارد :

‏IP‌ها، دامنه‌ها و hash‌ها، همه صفر : همان چیزی که junior بخش 2.1 دید و با آن نتیجه گرفت «سالمیم». حالا می‌دانی چرا این نتیجه‌گیری غلط است : زیرساخت و build برای هر قربانی عوض می‌شود.
‏`www.msftconnecttest.com` با 8,412 hit روی همه‌ی ویندوزها : false positive. اگر `to_ids` را خاموش نکرده بودی، از 09:46 هر ویندوز هر چند دقیقه alert ‏103601 می‌ساخت. ‏process پشت همه‌ی query‌ها `svchost.exe` است (سرویس NlaSvc). EX01 در فهرست نیست، چون GPO ‏Sysmon ‏L1-03 فقط روی OU=Workstations و OU=Domain Controllers اعمال می‌شود و Sysmon روی EX01 تضمین نیست. نبودن EX01 در این ردیف یعنی «داده نداریم»، نه «query نکرده».
‏`DeviceSync/2.1` با 12 alert در 17 ژوئن : این‌ها alert‌های rule ‏103420 پرونده‌ی T-2141 هستند (هفت beacon از WS02 از 08:52:55، پنج از WS01). در archives صفر است، چون event‌های خام 17 ژوئن طبق policy ‏21 روزه پاک شده‌اند. اگر فقط archives را گشته بودی، T-2141 را هم نمی‌دیدی.
‏`\DeviceSyncHealth` با 2 alert : rule ‏101725 ‏(L1-07) روی 4698 در WS02 و WS01، همان `RegistrationTime`‌های L3-04.
‏`devsync.cmd` با 14 : همان 12 beacon به‌علاوه‌ی دو alert ‏4698، چون نام فایل در command line هر دو هست. شمارش یک IOC همیشه با شمارش «رخداد» یکی نیست.
‏`devsync.sh` صفر در alerts : beacon لینوکسی هیچ rule ای در Wazuh نداشت (L3-04 فقط از راه Zeek و YARA پیدایش کرد). یعنی Wazuh برای نیمه‌ی لینوکسی این کارزار کور است. این یک gap است، نه شاهد سلامت.
‏`Q2_Bonus_Policy.lnk` صفر : باز شدن LNK در 17 ژوئن alert نساخته بود و event خامش پاک شده. شاهدش فقط در timeline ‏T-2141 است.

‏false positive را در MISP ثبت کن تا feedback به چرخه برگردد :

```bash
curl -s --cacert /etc/l306/misp01.crt -X POST \
  -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"value":"www.msftconnecttest.com","type":"1","source":"CORP-SOC INT-2027-014: Windows NCSI on all hosts"}' \
  "$MISP/sightings/add"
```

‏`type 1` در sighting یعنی false positive (0 یعنی دیده شد، 2 یعنی انقضا).
و یک خط به allowlist محلی این فصل روی wazuh، تا اگر روزی event دیگری آن را با `to_ids` آورد، به list نرسد :

```bash
echo "www.msftconnecttest.com  # Windows NCSI, INT-2027-014, review 2028-01-14" >> /opt/l306/l306-allowlist.txt
```

از این به بعد در cron، `--allowlist /opt/l306/l306-allowlist.txt` را هم اضافه کن.

#### گام 6 : sweep ‏TTP ‏(10:30 تا 11:30)

‏IOC ‏sweep به Q1 جواب ضعیفی داد. TTP‌ها به جای زیرساخت، دنبال عادت‌های اپراتور می‌گردند.

##### 6.1 نسخه‌ی 2.3 در archives ‏(21 روز)

در Wazuh، Discover روی `wazuh-archives-4.x-*`، پنجره‌ی 2027-06-23 تا الان :

```text
data.win.system.eventID:4104 and data.win.eventdata.scriptBlockText:*DeviceSync*
```

```text
data.win.system.eventID:1 and data.win.eventdata.commandLine:(*devsync* or *DeviceSync*)
```

```text
data.win.system.eventID:4698 and data.win.eventdata.taskContent:*PT10M* and data.win.eventdata.taskContent:*S-1-5-18*
```

نتیجه‌ی نمونه : دو تای اول صفر. سومی 3 event : task‌های داخلی Windows با فاصله‌ی 10 دقیقه که با SYSTEM اجرا می‌شوند، هیچ‌کدام از مسیر `\Users\`.
سومی را به‌خاطر همین سه event بالا بلافاصله rule نکن : شرط «مسیر کاربر» را هم لازم دارد. همین را در rule ‏103631 می‌بینی.
‏wildcard ابتدایی روی field‌های بزرگ مثل `scriptBlockText` کند است. در lab مشکلی نیست؛ روی indexer مشتری پنجره را کوچک کن.

##### 6.2 fleet با Velociraptor

روی VR01، سه hunt روی همه‌ی client‌ها (L3-04 بخش 3.6) :

| ‏hunt | ‏artifact | پارامتر |
|---|---|---|
| ‏H.L306A | ‏`Windows.System.TaskScheduler` | ‏filter در notebook روی `devsync`، `DeviceSync` و Command زیر `\AppData\` |
| ‏H.L306B | ‏`Custom.Lab.Generic.HashSweep` | ‏`HashList` از چهار hash ‏event ‏2541 (از `l306-sha256.txt` روی wazuh) |
| ‏H.L306C | ‏`Generic.Client.Info` و یک glob ساده | ‏`C:/Users/*/AppData/Local/DeviceSync/**` و `/home/*/.config/devsync/**` |

‏query ‏notebook برای H.L306A، همان شکل L3-04 :

```sql
SELECT ClientId, TaskName, Command, Arguments, UserId, RegistrationTime
FROM hunt_results(hunt_id="H.L306A", artifact="Windows.System.TaskScheduler")
WHERE TaskName =~ "(?i)devicesync" OR Command =~ "(?i)devsync|\\\\appdata\\\\"
ORDER BY RegistrationTime
```

نتیجه‌ی نمونه :

```text
hunt     clients scheduled  completed  rows
H.L306A  5                  5          0
H.L306B  5                  5          0
H.L306C  5                  5          0
clients: DC01, WS01, WS02, SRV-LNX01, ANL01      not covered: EX01 (no Velociraptor client)
```

صفر ردیف روی پنج host. task‌ها و فایل‌های T-2141 در containment ‏L3-04 پاک شده بودند، و نسخه‌ی 2.3 هم نیست.
‏EX01 پوشش host-level ندارد. برای EX01 فقط log‌های Security و Application از agent ‏005 در 21 روز archives هست؛ Sysmon روی آن تضمین نیست (بالا را ببین). در brief این gap صریح می‌آید.
یادت باشد : «صفر ردیف» فقط وقتی معنی دارد که ستون `completed` با `scheduled` برابر باشد (L3-04 بخش 6).

##### 6.3 شبکه و ایمیل

‏Security Onion، Hunt، پنجره‌ی همه‌ی داده‌ی موجود :

```text
destination.ip:(203.0.113.41 OR 203.0.113.77 OR 198.51.100.140) OR dns.query.name:(*sync-health.example OR *devicesync-cdn.example OR *payroll-portal.example) | groupby source.ip
```

نتیجه‌ی نمونه : صفر. قدیمی‌ترین رکورد Zeek در SO : ‏2027-05-29 (از مرتب کردن صعودی در Hunt). این پوشش را هم در brief بنویس.

روی EX01، message tracking برای ۳۰ روز اخیر با اسکریپت L1-04 :

```powershell
.\L1-04-Get-PhishingScope.ps1 -Start (Get-Date).AddDays(-30) -SubjectLike "*Bonus*" -SenderDomainLike "*payroll*"
```

نام پارامترها را با نسخه‌ی اسکریپت L1-04 خودت تطبیق بده؛ این‌جا فقط منطق مهم است : موضوع پاداش و دامنه‌ی فرستنده‌ی شبیه حقوق.
نتیجه‌ی نمونه : سه پیام داخلی از HR با موضوع «H1 Bonus schedule»، از فرستنده‌ی داخلی، بدون پیوست ISO یا HTML. benign. هیچ پیام بیرونی.
این جست‌وجو فقط تا جایی معنی دارد که message tracking نگه داشته شده. retention پیش‌فرض آن در Exchange را در lab خودت چک کن (بخش 10.4).

##### 6.4 لینوکس

‏T-2141 روی SRV-LNX01 از راه ورود SSH با password حساب `deploy` بود.
روی SRV-LNX01 :

```bash
sudo sshd -T | grep -Ei '^(passwordauthentication|permitrootlogin)'
sudo passwd -S deploy
sudo crontab -l -u deploy 2>&1 | head -n 3
```

```text
passwordauthentication yes
permitrootlogin without-password
deploy L 2027-06-17 0 99999 7 -1
no crontab for deploy
```

حساب `deploy` از 17 ژوئن قفل است (`L`) و crontab ندارد. ولی `passwordauthentication yes` هنوز سراسری روشن است.
یعنی containment ‏T-2141 حساب را بست، اما کنترلی که این TTP را ممکن کرد هنوز باز است. این یک اقدام برای گام 8 است.

#### گام 7 : تحلیل با ACH ‏(11:30 تا 12:15)

فرضیه‌ها :
‏H1 : ‏VX-217 همین حالا در شبکه فعال است.
‏H2 : ‏T-2141 کار VX-217 بود و کامل مهار شد؛ فعالیت فعلی نیست.
‏H3 : ‏T-2141 با همان ابزار، ولی کار بازیگر دیگری بود؛ فعالیت فعلی نیست.
‏H4 : ‏T-2141 هیچ ربطی به این کارزار ندارد.

ماتریس (C سازگار، I ناسازگار، N بی‌اثر) :

| شاهد | منبع | ‏H1 | ‏H2 | ‏H3 | ‏H4 |
|---|---|---|---|---|---|
| ‏E1 : user-agent، نام task، نام و مسیر فایل‌ها یکسان | ‏MISP correlation | C | C | C | I |
| ‏E2 : همان lure (‏`Q2_Bonus_Policy.lnk`) و همان پروفایل قربانی | ‏S3، S1 | C | C | N | I |
| ‏E3 : هیچ زیرساخت و hash مشترکی نیست | ‏retro-hunt | N | N | N | N |
| ‏E4 : همان الگوی حرکت به لینوکس با SSH و password حساب سرویس | ‏S3، S1 | C | C | N | I |
| ‏E5 : هیچ نشانه‌ی نسخه‌ی 2.3 در 21 روز archives و روی پنج host | ‏Wazuh، Velociraptor | I | C | C | C |
| ‏E6 : هیچ اتصال به زیرساخت گزارش در Zeek از 29 مه | ‏SO | I | C | C | C |
| ‏E7 : به ادعای VendorX، ابزار عمومی فروخته نمی‌شود (B4) | ‏S1 | N | C | I | N |
| ‏E8 : ‏T-2141 در 17 ژوئن، داخل بازه‌ی فعالیت گزارش‌شده | ‏S1، S3 | C | C | C | N |

خواندن به روش ACH : فرضیه‌ای را نگه دار که کمترین I را دارد.
‏H4 سه I دارد و کنار می‌رود. H1 دو I دارد، هر دو از داده‌ی خام خودمان. H3 یک I دارد، از ادعای B4. H2 هیچ I ای ندارد.
‏E3 به هیچ فرضیه کمک نمی‌کند. همین درس اصلی است : بیشترین چیزی که junior دید، کمترین ارزش تشخیصی را داشت.
‏E7 تنها شاهدی است که H2 را از H3 جدا می‌کند، و ضعیف‌ترین شاهد جدول است. برای همین اطمینان به «همان گروه» متوسط می‌ماند.

قضاوت‌ها، با زبان بخش 2.8 :

| قضاوت | ‏likelihood | ‏confidence | چرا |
|---|---|---|---|
| ‏J1 : ابزار T-2141 همان DeviceSync گزارش است | تقریباً قطعی (almost certain، 95 تا 99 درصد) | بالا | پنج attribute یکسان، از جمله user-agent و مسیر دقیق |
| ‏J2 : ‏T-2141 بخشی از فعالیت VX-217 بود | محتمل (likely، 55 تا 80 درصد) | متوسط | ابزار، lure و الگوی حرکت یکی است؛ زیرساخت نه؛ جداکننده‌ی H2 و H3 فقط یک ادعای B4 است |
| ‏J3 : ‏VX-217 همین حالا در شبکه فعال است | بعید (unlikely، 20 تا 45 درصد) | متوسط | هیچ نشانه‌ای در 21 روز archives، پنج host و Zeek از 29 مه؛ ولی EX01 پوشش host ندارد، Wazuh برای beacon لینوکسی rule ندارد، و نسخه‌های تازه‌تر از 2.3 را نمی‌شناسیم |
| ‏J4 : در 30 روز آینده دوباره هدف می‌شویم | محتمل (likely، 55 تا 80 درصد) | متوسط | پروفایل جور است، یک بار هدف شده‌ایم، فصل پاداش ادامه دارد |

چرا J3 «بعید» است و نه «بسیار بعید» : gap‌ها. اگر EX01 پوشش host داشت و rule لینوکسی بود، شاید.
هیچ‌وقت نگو «فعال نیست». بگو «نشانه‌ای ندیدیم، در این پنجره، با این پوشش».

#### گام 8 : اقدام‌ها و اشتراک ‏(12:15 تا 13:00)

‏detection‌های تازه برای نسخه‌ی 2.3 در `L3-06-wazuh-rules.xml` و `L3-06-sigma-rules.yml` :

| ‏rule | شرط | ‏ATT&CK v20.1 |
|---|---|---|
| 103630 ‏(level 12) | ‏4104 با `DeviceSync/` در کنار `-UserAgent` یا `UserAgent =` | ‏T1071.001، T1059.001 |
| 103631 ‏(level 13) | فرزند 101725 : ‏task با فاصله‌ی `PT10M`، اجرا با `S-1-5-18`، و فرمان زیر `\AppData\` | ‏T1053.005، T1036.004 |

‏103630 یک «tool marker» است : پایین Pyramid of Pain، ولی پایین‌تر از TTP و بالاتر از IP. نسخه‌ی بعدی ممکن است user-agent را عوض کند.
‏103631 رفتار است : هر task ای که هر 10 دقیقه با SYSTEM یک فایل از پروفایل کاربر اجرا کند، صرف‌نظر از نامش. این همان rule ای است که اگر در ژوئن بود، T-2141 را در ثانیه‌ی 08:52:41 می‌گرفت.

آزمون 103631 روی WS02، PowerShell با `CORP\it.admin`، elevated :

```powershell
New-Item -ItemType Directory -Force "C:\Users\s.rahimi\AppData\Local\L306Test" | Out-Null
Set-Content "C:\Users\s.rahimi\AppData\Local\L306Test\test.cmd" "@echo L3-06 test"
schtasks /create /tn "\L306-TaskTest" /tr "C:\Users\s.rahimi\AppData\Local\L306Test\test.cmd" /sc minute /mo 10 /ru SYSTEM /f
schtasks /delete /tn "\L306-TaskTest" /f
Remove-Item -Recurse -Force "C:\Users\s.rahimi\AppData\Local\L306Test"
```

در Wazuh : `rule.id:103631 and agent.name:WS02`. یک alert باید ببینی، با `taskName` ‏`\L306-TaskTest`.
‏`/mo 10` در TaskContent به `<Interval>PT10M</Interval>` تبدیل می‌شود. اگر rule نیامد ولی 101725 آمد، متن TaskContent را در alert ببین؛ شاید escape شده یا شکل دیگری دارد (L1-07 بخش 10.4).

آزمون 103630 روی WS01، PowerShell کاربر عادی :

```powershell
try { Invoke-WebRequest -Uri "https://l306-canary.test/health" -UserAgent "DeviceSync/2.3 (+health)" -TimeoutSec 3 -UseBasicParsing } catch { "expected failure: $($_.Exception.Message)" }
```

‏DNS شکست می‌خورد، ولی script block با 4104 ثبت می‌شود. در Wazuh : `rule.id:103630`.
یک هدیه‌ی جانبی : همین دستور 103601 را هم می‌سازد، چون `l306-canary.test` در list است.

جدول اقدام‌ها :

| # | اقدام | صاحب | مهلت | به کدام gap جواب می‌دهد |
|---|---|---|---|---|
| ‏A1 | ‏rule‌های 103630 و 103631 در تولید، با آزمون | ‏SOC (detection) | 2027-07-15 | ‏Installation و C2 نسخه‌ی 2.3 |
| ‏A2 | ‏`PasswordAuthentication no` روی SRV-LNX01 و هر سرور لینوکس، فقط key | ‏IT (Linux) | 2027-07-21 | ‏T1021.004 با password |
| ‏A3 | ‏client ‏Velociraptor روی EX01 | ‏IT و SOC | 2027-07-21 | پوشش host ‏EX01 |
| ‏A4 | ‏rule ‏Wazuh یا auditd برای cron تازه‌ی کاربر و `curl` با user-agent ثابت روی لینوکس | ‏SOC (detection) | 2027-07-28 | کوری Wazuh برای beacon لینوکسی |
| ‏A5 | پیام هشدار HR درباره‌ی ایمیل پاداش، قبل از پرداخت پاداش؛ بازبینی rule ‏transport برای HTML با ISO (L1-04) | ‏HR و IT (mail) | 2027-07-16 | ‏Delivery |
| ‏A6 | تصمیم درباره‌ی retention ‏archives : ‏21 روز در lab؛ برای محیط واقعی 30 روز طبق L3-08 | مدیر IT، با مشاور حقوقی | 2027-07-30 | پنجره‌ی retro-hunt |
| ‏A7 | اشتراک TTP پاک‌سازی‌شده‌ی T-2141 با VendorX، با TLP:AMBER | مدیر IT تصمیم می‌گیرد؛ SOC آماده می‌کند | بعد از تأیید | ‏feedback به منبع |
| ‏A8 | بازبینی این brief بعد از 30 روز یا با گزارش تازه‌ی VX-217 | ‏SOC (CTI) | 2027-08-13 | اعتبار brief |

‏A7 را دقیق ببین : event ‏2533 نام host، کاربر و مسیر پروفایل دارد. چیزی که بیرون می‌رود یک event تازه است، نه export ‏2533 :
فقط user-agent، نام task، نام فایل‌ها، الگوی lure، الگوی حرکت به لینوکس، و بازه‌ی زمانی. بدون نام host، کاربر، IP داخلی و نام شرکت. distribution ‏0 تا وقتی مدیر تأیید کند.
تصمیم اشتراک با تو نیست؛ با مالک داده است. نقش تو این است که نسخه‌ی پاک‌سازی‌شده را آماده کنی و ریسک و فایده را بگویی.

#### گام 9 : brief ‏(13:00 تا 13:20)

متن کامل در `L3-06-intel-brief-INT-2027-014.md`. نسخه‌ای که ساعت 13:20 برای مدیر IT رفت :

```text
TLP:AMBER                                                     INT-2027-014 | 2027-07-14 13:20 UTC
To: IT manager, board  |  From: SOC (Tier 3)  |  Valid until: 2027-08-13 or a new VX-217 report

BLUF
We were very likely hit by this campaign's tool on 17 June (incident T-2141, contained the same day).
We see no sign that the attackers are active in our network now, but we cannot rule it out fully (gaps below).

Key judgements
J1 The tool in T-2141 is the "DeviceSync" tool in VendorX's report: almost certain (95-99%). Confidence: high.
J2 T-2141 was part of the same campaign (VX-217): likely (55-80%). Confidence: moderate.
   Same tool, lure and methods; different servers, which the report says is normal for this group.
J3 The attackers are active in our network now: unlikely (20-45%). Confidence: moderate.
J4 We will be targeted again in the next 30 days: likely (55-80%). Confidence: moderate.

Why it matters to us
Our profile matches the targets (regional distribution company, on-prem Exchange). The mid-year bonus
period, which the lures use, is now. A newer version of the tool (June) is not yet covered by our detection.

Evidence (summary)
- 5 identical tool markers between the report and T-2141 (our threat-intel platform matched them automatically).
- No report servers or files in our logs: 21 days of raw events, 90 days of alerts, network logs since 29 May.
- No tool files or tasks on 5 of 6 servers and workstations (fleet scan today, 10:30-11:30).

Recommended actions
A1 New detections for the June version, live by 15 Jul (SOC).
A2 Disable password logins on Linux servers by 21 Jul (IT). This is how the attackers moved in June.
A3 Extend endpoint visibility to the mail server by 21 Jul (IT, SOC).
A5 HR warning about bonus e-mails before payment, by 16 Jul (HR, IT).
A6 Decide raw-log retention (21 days today) with legal, by 30 Jul (IT manager).
A7 Approve sharing anonymised methods with VendorX (IT manager).

Gaps and limits
The mail server has no endpoint agent. The SIEM has no rule for the Linux variant. Raw logs older than
23 June are gone, so the June incident is known only from its case file and 90 days of alerts.

Sources
VendorX SR-2027-14, 13 Jul 2027 (B: usually reliable; claims rated 2-4). Two news items repeat VendorX
and are not independent. Our incident T-2141 and our own logs (A1).
Appendix (technical team only): IOC list and queries in /cases/INT-2027-014/.
```

چند انتخاب در این متن که عمدی‌اند :
‏brief به انگلیسی است چون هیئت‌مدیره‌ی این سناریو آن را می‌خواهد. اگر مخاطب فارسی‌زبان است، همین ساختار را به فارسی بنویس و عبارت انگلیسی و بازه را کنار هر likelihood نگه دار.
هیچ IP، hash یا نام host در متن اصلی نیست.
‏«very likely hit» در BLUF با J1 و J2 جمع شده : ابزار تقریباً قطعی، کارزار محتمل. BLUF ساده‌سازی می‌کند، ولی نباید از قضاوت‌ها قوی‌تر باشد. اگر می‌خواهی دقیق‌تر باشی، بنویس «our June incident used this campaign's tool».
‏A4 و A8 در brief نیستند : کار داخلی SOC‌اند و هیئت‌مدیره تصمیمی درباره‌شان نمی‌گیرد. در ticket داخلی هستند.

### 4.4 تأیید

- سؤال مدیر به requirement با تصمیم، مهلت و TLP تبدیل شد و در register ثبت شد. ✔
- هر منبع ارزیابی شد؛ دو خبر به‌عنوان یک منبع حساب شدند. ✔
- ‏IOC و TTP هر دو جست‌وجو شدند و هر جست‌وجو پنجره‌ی پوشش دارد (archives از 23 ژوئن، alerts از 15 آوریل، Zeek از 29 مه، fleet ‏5 از 6). ✔
- ‏false positive ‏NCSI قبل از رسیدن به SIEM کنار رفت و با sighting به MISP برگشت. ✔
- ‏likelihood و confidence در هر قضاوت جدا نوشته شدند. ✔
- ‏rule‌های 103630 و 103631 با آزمون مثبت. ✔
- هیچ داده‌ی داخلی بیرون نرفت؛ A7 منتظر تصمیم مالک داده است. ✔

### 4.5 خلاصه‌ی روش

۱. سؤال را به requirement تبدیل کن : چه تصمیمی، چه کسی، تا کی، با چه TLP.
۲. منبع و هر ادعا را جدا بسنج. زنجیره‌ی ارجاع را دنبال کن.
۳. گزارش را در TIP وارد کن و اول correlation را با intelligence خودت ببین.
۴. ‏Diamond و ATT&CK را با ستون «امروز چه می‌بینیم» و «gap» پر کن.
۵. ‏IOC را sweep کن، ولی وزنش را بدان. خط coverage مهم‌تر از ستون hit است.
۶. ‏TTP را روی داده‌ی خام، alert‌ها، fleet، شبکه و ایمیل sweep کن.
۷. با ACH قضاوت کن، با likelihood و confidence جدا.
۸. اقدام با صاحب و مهلت؛ اشتراک فقط با تصمیم مالک داده.
۹. ‏brief یک‌صفحه‌ای، BLUF اول، gap صادقانه.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏TIP بدون requirement : همه‌ی feed‌های رایگان وصل می‌شوند، list‌های SIEM ده‌ها هزار IOC کهنه می‌گیرند، و صف از FP پر می‌شود. اول PIR، بعد feed.
- خلاصه کردن گزارش vendor به‌جای تحلیل : brief ای که فقط می‌گوید «VendorX این را گفت»، به سؤال «برای ما یعنی چه؟» جواب نمی‌دهد.
- ‏IOC بخش آخر گزارش را بدون بازبینی `to_ids` به SIEM دادن : دامنه‌های NCSI، CDN، سرویس‌های ابری و ابزارهای مشروع در بخش IOC گزارش‌ها زیاد پیدا می‌شوند.
- جست‌وجو فقط در alert‌ها یا فقط در archives : alert‌ها 90 روزند ولی فقط چیزی که یک rule دیده؛ archives کامل‌اند ولی 21 روز. هر دو را بگرد و پنجره‌ی هر کدام را بنویس.
- «صفر hit» بدون خط coverage : در گزارش، «نشانه‌ای ندیدیم» بدون گفتن کجا و تا کی، قابل دفاع نیست.
- نگه نداشتن intelligence خودت : حادثه‌های داخلی در ticket و case vault می‌مانند و هیچ correlation خودکاری با گزارش‌های بعدی نمی‌سازند.
- ‏attribution قوی‌تر از شاهد : «گروه X به ما حمله کرد» وقتی فقط ابزار مشترک است. ابزار فروخته و کپی می‌شود.
- قاطی کردن likelihood و confidence در یک جمله : «با اطمینان بالا محتمل است» خواننده را گیج می‌کند.
- کپی ID‌های ATT&CK گزارش بدون چک نسخه : گزارش‌های قبل از v19 هنوز Defense Evasion و ID‌های قدیمی T1562 دارند.
- ‏TLP را با اجازه‌ی استفاده یکی گرفتن : TLP درباره‌ی گفتن به آدم‌هاست. برای «با این IOC چه کاری مجاز است» از PAP استفاده کن.
- ‏export ‏event داخلی برای اشتراک : event حادثه نام host و کاربر دارد. برای اشتراک event تازه‌ی پاک‌سازی‌شده بساز.
- ‏key ‏API کاربر admin در اسکریپت : هر اسکریپت key خودش، با role کمینه، Allowed IPs و تاریخ انقضا.
- ‏lookup زنده روی همه‌ی alert‌ها : ‏integration بدون filter، MISP را زیر بار می‌برد و integratord را کند می‌کند. فقط روی rule‌های انتخاب‌شده.
- ‏pivot روی `agent.name` در alert ‏integration : آن event را manager ساخته. host واقعی در `data.source.agent_name` است.
- ‏feed ‏fetch بدون پایش : اگر fetch شبانه بی‌صدا شکست بخورد، list‌ها ماه‌ها کهنه می‌مانند و هیچ‌کس نمی‌فهمد. ردیف «feed تازه» در چک‌لیست سلامت برای همین است.
- ‏brief بدون اقدام یا بدون صاحب : خواننده تشکر می‌کند و هیچ اتفاقی نمی‌افتد.
- نکته‌ی میدانی : مدیرها اغلب سؤال را با جمله‌ی «ما را گرفته؟» می‌پرسند ولی تصمیمشان چیز دیگری است (بیمه، بودجه، خبر دادن به مشتری). پنج دقیقه پرسیدن «با جواب چه می‌کنید؟» نصف کار تحلیل را جهت می‌دهد.
- نکته‌ی میدانی : گزارش‌های vendor برای فروش هم نوشته می‌شوند. «تهدید رو به افزایش» را با داده‌ی خودت یا منبع مستقل بسنج، نه با تعداد خبرهای تکراری.

## 6. بینش‌های senior در برابر junior

### 6.1 صفر hit روی IOC‌های یک گزارش

موقعیت : یک گزارش کارزار تازه منتشر شده و مدیریت می‌پرسد ما را گرفته یا نه.
‏junior : IOC‌ها را در SIEM می‌گردد، صفر hit می‌بیند، و می‌نویسد «اثری نیست».
‏senior : اول می‌پرسد IOC‌ها مال کیست و تا کجا را می‌شود گشت. می‌داند زیرساخت و build در کارزارهای هدفمند برای هر قربانی عوض می‌شود، و retention ‏event خام چند هفته است. پس IOC را می‌گردد ولی به آن تکیه نمی‌کند؛ TTP و correlation با پرونده‌های داخلی را هم چک می‌کند و پنجره‌ی پوشش هر جست‌وجو را می‌نویسد.
درس : «صفر hit» یک عدد است؛ معنی‌اش را پنجره‌ی پوشش و نوع IOC تعیین می‌کند.

### 6.2 IOC ای که روی همه‌ی ویندوزها hit می‌دهد

موقعیت : بعد از وارد کردن IOC‌های یک گزارش، هزاران hit روی همه‌ی host‌ها می‌آید.
‏junior : یا اعلام حادثه‌ی گسترده می‌کند، یا کل feed را خاموش می‌کند.
‏senior : به process پشت hit نگاه می‌کند. `svchost.exe` با NlaSvc روی همه‌ی host‌ها یعنی NCSI. IOC را با sighting ‏false positive علامت می‌زند، `to_ids` را خاموش می‌کند، به allowlist می‌برد، و یک خط برای vendor می‌فرستد. بقیه‌ی IOC‌های همان event را نگه می‌دارد.
درس : یک IOC بد، کل منبع را بی‌ارزش نمی‌کند؛ ولی هر IOC قبل از SIEM یک بار بازبینی `to_ids` لازم دارد.

### 6.3 حادثه‌ای که فقط در ticket است

موقعیت : یک حادثه‌ی مهارشده چند هفته پیش، و حالا یک گزارش عمومی با ابزار مشابه.
‏junior : ‏TIP را فقط مصرف‌کننده‌ی feed بیرونی می‌داند. حادثه‌ی داخلی در case vault است و هیچ ارتباطی خودکار دیده نمی‌شود، مگر کسی اتفاقی یادش بیاید.
‏senior : هر حادثه را با TTP و IOC‌هایش، با distribution ‏0 و TLP:AMBER+STRICT، در TIP ثبت می‌کند. وقتی گزارش تازه وارد شد، correlation در چند ثانیه همان ارتباط را نشان می‌دهد.
درس : ارزشمندترین intelligence هر سازمان، حادثه‌های خود آن است؛ اگر در TIP نباشد، حافظه‌ی سازمان به حافظه‌ی آدم‌ها محدود است.

### 6.4 «همان گروه» در brief

موقعیت : ابزار حادثه‌ی داخلی با ابزار یک گروه نام‌دار در گزارش vendor یکی است.
‏junior : در brief می‌نویسد «گروه VX-217 به ما حمله کرد». مدیریت آن را به بیمه و هیئت‌مدیره همین‌طور گزارش می‌کند.
‏senior : دو قضاوت جدا می‌نویسد : «ابزار یکی است» با likelihood بالا و confidence بالا، و «گروه یکی است» با likelihood و confidence پایین‌تر، با دلیل. می‌داند ابزار فروخته و کپی می‌شود، و اسم گروه حاصل clustering یک vendor است.
درس : ‏attribution را به اندازه‌ی شاهدش بنویس؛ برای SOC معمولاً رفتار مهم‌تر از اسم است.

### 6.5 alert ‏integration روی host اشتباه

موقعیت : ‏integration ‏MISP یک hit می‌دهد و Tier 1 باید host را isolate کند.
‏junior : روی `agent.name` در alert ‏pivot می‌کند. آنجا `wazuh` نوشته شده. یا manager را مشکوک می‌داند، یا hit را بی‌معنی می‌خواند و می‌بندد.
‏senior : می‌داند event ‏integration را manager از socket ساخته. host، کاربر و process را از field‌هایی می‌خواند که اسکریپت از alert اصلی کپی کرده (`data.source.*`)، و با `alert_id` به event اصلی برمی‌گردد. در runbook همین را برای Tier 1 می‌نویسد.
درس : قبل از این‌که یک alert تازه وارد صف شود، بدان هر field آن از کجا آمده.

### 6.6 اشتراک دوباره با community

موقعیت : ‏vendor یا ISAC از شما می‌خواهد TTP و IOC حادثه‌تان را share کنید.
‏junior : یا event داخلی را همان‌طور export می‌کند (با نام host، کاربر و IP داخلی)، یا از ترس، هیچ چیزی share نمی‌کند.
‏senior : یک event تازه با فقط داده‌ی قابل اشتراک می‌سازد (رفتار، نشانه‌های ابزار، بازه‌ی زمانی)، TLP و PAP را تعیین می‌کند، ریسک و فایده را برای مالک داده می‌نویسد، و فقط بعد از تصمیم او می‌فرستد.
درس : اشتراک تصمیم مالک داده است؛ کار تحلیل‌گر آماده کردن نسخه‌ی امن و توضیح ریسک است.

### 6.7 BLUF قوی‌تر از قضاوت‌ها

موقعیت : زیر فشار زمان، ‏BLUF برای هیئت‌مدیره نوشته می‌شود.
‏junior : ‏BLUF را قاطع می‌نویسد («فعال نیست»، «گروه X بود») چون مدیر جواب روشن می‌خواهد. قضاوت‌های زیرش با احتیاط‌اند، ولی کسی آن‌ها را نمی‌خواند.
‏senior : ‏BLUF را ساده ولی هم‌وزن قضاوت‌ها می‌نویسد : «احتمالاً»، «نشانه‌ای ندیدیم»، و یک جمله درباره‌ی محدودیت. می‌داند مدیر فقط همان دو خط را تکرار می‌کند.
درس : ‏BLUF همان چیزی است که نقل می‌شود؛ هرگز از قوی‌ترین قضاوت پشتش قوی‌تر نباشد.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ‏`L3-06-install-misp01.sh` | ‏MISP01، bash با sudo | ‏preflight، دانلود و اجرای نصب‌کننده‌ی رسمی، post | ‏`sudo bash L3-06-install-misp01.sh preflight` |
| ‏`cake Admin setSetting` | ‏MISP01 | تنظیم server setting | ‏`sudo -u www-data /var/www/MISP/app/Console/cake Admin setSetting "MISP.baseurl" "https://misp01.corp.internal"` |
| ‏`cake Server fetchFeed` | ‏MISP01 | ‏fetch همه‌ی feed‌های فعال | ‏`sudo -u www-data /var/www/MISP/app/Console/cake Server fetchFeed 1 all` |
| ‏`cake Server cacheFeed` | ‏MISP01 | ‏cache ‏feed در Redis | ‏`sudo -u www-data /var/www/MISP/app/Console/cake Server cacheFeed 1 all` |
| ‏`/servers/getVersion` | ‏curl از wazuh | تست key و TLS | ‏`curl -s --cacert /etc/l306/misp01.crt -H "Authorization: $(cat /etc/l306/misp-wazuh.key)" -H "Accept: application/json" https://misp01.corp.internal/servers/getVersion` |
| ‏`/events/add` | ‏curl از SRV-LNX01 | ساخت event از JSON | ‏`curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" --data @L3-06-misp-event-VX217.json https://misp01.corp.internal/events/add` |
| ‏`/events/publish/<id>` | ‏curl | ‏publish | ‏`curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" https://misp01.corp.internal/events/publish/2541` |
| ‏`/attributes/restSearch` | ‏curl | ‏attribute‌های یک event با correlation | ‏`curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" -d '{"eventid":"2541","includeCorrelations":1}' https://misp01.corp.internal/attributes/restSearch` |
| ‏`/events/restSearch` با stix2 | ‏curl | ‏export ‏STIX 2.1 | ‏`curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" -d '{"returnFormat":"stix2","eventid":"2534"}' https://misp01.corp.internal/events/restSearch` |
| ‏`/sightings/add` | ‏curl | ثبت false positive | ‏`curl -s --cacert /etc/l306/misp01.crt -X POST -H "Authorization: $MISP_KEY" -H "Accept: application/json" -H "Content-Type: application/json" -d '{"value":"www.msftconnecttest.com","type":"1"}' https://misp01.corp.internal/sightings/add` |
| ‏`L3-06-misp-to-wazuh.py` | ‏wazuh، root | ‏MISP به CDB | ‏`python3 /opt/l306/L3-06-misp-to-wazuh.py --misp https://misp01.corp.internal --key-file /etc/l306/misp-wazuh.key --ca /etc/l306/misp01.crt --out-dir /var/ossec/etc/lists/l306 --allow-lab-test --allow-documentation --dry-run` |
| ‏`wazuh-logtest` | ‏wazuh | تست rule ‏FW01 | ‏`/var/ossec/bin/wazuh-logtest -v` و خط filterlog بخش 3.7 |
| ‏`wazuh-analysisd -t` | ‏wazuh | تست syntax قبل از restart | ‏`/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager` |
| ‏`L3-06-retro-hunt.py` | ‏SRV-LNX01 | جست‌وجوی IOC روی archives و alerts با coverage | ‏`python3 L3-06-retro-hunt.py --misp https://misp01.corp.internal --misp-ca /etc/l306/misp01.crt --misp-event 2541 --include-context --days 90 --insecure` |
| ‏`L3-06-taxii-pull.py` | ‏SRV-LNX01 | خواندن bundle یا pull از TAXII 2.1 | ‏`python3 L3-06-taxii-pull.py --file L3-06-stix-bundle-VX217.json --summary` |
| ‏hunt روی 4104 | ‏Wazuh Discover، archives | ‏user-agent در script block | ‏`data.win.system.eventID:4104 and data.win.eventdata.scriptBlockText:*DeviceSync*` |
| ‏hunt روی 4698 | ‏Wazuh Discover، archives | ‏task هر 10 دقیقه با SYSTEM | ‏`data.win.system.eventID:4698 and data.win.eventdata.taskContent:*PT10M* and data.win.eventdata.taskContent:*S-1-5-18*` |
| ‏alert ‏integration | ‏Wazuh Threat Hunting | ‏hit ‏MISP و host واقعی | ‏`rule.id:103620 and data.source.agent_name:WS01` |
| ‏SO Hunt | ‏Security Onion | زیرساخت گزارش در Zeek | ‏`destination.ip:(203.0.113.41 OR 203.0.113.77 OR 198.51.100.140) \| groupby source.ip` |
| ‏VQL ‏notebook | ‏Velociraptor روی VR01 | ‏task‌های کارزار در fleet | ‏`SELECT ClientId, TaskName, Command FROM hunt_results(hunt_id="H.L306A", artifact="Windows.System.TaskScheduler") WHERE TaskName =~ "(?i)devicesync"` |
| ‏`sshd -T` | ‏SRV-LNX01 | تنظیم مؤثر SSH | ‏`sudo sshd -T \| grep -Ei '^(passwordauthentication\|permitrootlogin)'` |
| ‏`schtasks /create` آزمون | ‏WS02، it.admin | آزمون 103631 | ‏`schtasks /create /tn "\L306-TaskTest" /tr "C:\Users\s.rahimi\AppData\Local\L306Test\test.cmd" /sc minute /mo 10 /ru SYSTEM /f` |

## 8. سؤال‌های آزمون

پاسخ‌ها در پایان فصل‌اند. اول خودت حل کن.

۱. (چندگزینه‌ای) کدام مرحله‌ی چرخه‌ی intelligence تعیین می‌کند «کافی» یعنی چه؟
الف) collection ب) processing ج) planning و direction د) dissemination

۲. (جواب کوتاه) فرق PIR و RFI را در دو خط بنویس، با یک مثال از corp.internal برای هر کدام.

۳. (چندگزینه‌ای) یک brief برای هیئت‌مدیره درباره‌ی ریسک کارزارهای مالی در سال آینده، کدام سطح intelligence است؟
الف) tactical ب) operational ج) strategic د) technical

۴. (جواب کوتاه) چهار جزء اصلی Diamond Model را نام ببر و برای T-2141 هر کدام را یک خط پر کن.

۵. (جواب کوتاه) دو تفاوت اصلی Cyber Kill Chain و ATT&CK را بنویس و بگو هر کدام کجا به کار می‌آید.

۶. (read-the-log) این ردیف خروجی `L3-06-retro-hunt.py` را بخوان و بگو چرا archives صفر و alerts دوازده است :

```text
coverage  wazuh-archives-4.x-*  2027-06-23T00:00:04Z .. 2027-07-14T09:51:58Z  (21.4 d of raw events)
user-agent  DeviceSync/2.1 (+health)   0   12  2027-06-17T08:52:55Z  2027-06-17T09:54:20Z  WS01,WS02
```

۷. (چندگزینه‌ای) «B3» در Admiralty code یعنی :
الف) منبع معمولاً قابل اعتماد، اطلاعات ممکن است درست باشد ب) منبع نسبتاً قابل اعتماد، اطلاعات احتمالاً درست ج) منبع معمولاً قابل اعتماد، اطلاعات تأییدشده د) منبع غیرقابل اعتماد، اطلاعات بعید

۸. (جواب کوتاه) این جمله را طبق ICD 203 درست کن : «با اطمینان بالا محتمل است که مهاجم هنوز در شبکه است.»

۹. (جواب کوتاه) در MISP فرق cache و fetch یک feed چیست، و کدام برای رساندن IOC به Wazuh لازم است؟

۱۰. (write-the-query) یک body برای `POST /attributes/restSearch` بنویس که فقط attribute‌های قابل detection، از event‌های منتشرشده در 30 روز اخیر، از نوع `ip-dst` و `domain`، با اجرای warninglist، برگرداند.

۱۱. (write-the-rule) یک rule ‏Wazuh بنویس (فقط بلوک `<rule>`) که Sysmon 22 را وقتی `queryName` در list ‏`etc/lists/l306/l306-domain` است، با level 10 alert کند.

۱۲. (چندگزینه‌ای) در STIX 2.1، رابطه‌ی «این indicator این malware را نشان می‌دهد» با کدام دسته object بیان می‌شود؟
الف) SDO ب) SCO ج) SRO د) marking-definition

۱۳. (جواب کوتاه) چرا `L3-06-misp-to-wazuh.py` وقتی API ‏MISP نتیجه‌ی خالی برمی‌گرداند، با کد 2 خارج می‌شود و list‌ها را دست نمی‌زند؟

۱۴. (read-the-log) در این alert، host ای که باید isolate شود کدام است و چرا؟

```json
{"rule":{"id":"103620","level":12},"agent":{"id":"000","name":"wazuh"},
 "data":{"integration":"misp","misp":{"value":"<sha256>","event_id":"2541"},
         "source":{"agent_name":"WS02","agent_id":"004","image":"C:\\Users\\s.rahimi\\AppData\\Local\\DeviceSync\\devsync.ps1","rule_id":"103610"}}}
```

۱۵. (جواب کوتاه) ‏TLP:AMBER+STRICT روی event ‏T-2141 یعنی چه، و چرا AMBER معمولی کافی نبود؟

۱۶. (مصاحبه‌ای، از بینش 6.1) «یک گزارش APT تازه آمده. IOC‌هایش را در SIEM گشتی و چیزی نبود. به مدیرت چه می‌گویی؟»

۱۷. (مصاحبه‌ای، از بینش 6.4) «ابزاری که در حادثه‌ی ما بود، همان ابزار گروه X در یک گزارش است. در گزارش مدیریتی می‌نویسی گروه X به ما حمله کرد؟»

۱۸. (مصاحبه‌ای، از بینش 6.5) «یک alert ‏integration ‏MISP آمده و `agent.name` آن `wazuh` است. Tier 1 می‌پرسد manager آلوده است؟ چه جوابی می‌دهی؟»

۱۹. (سناریو) یک vendor گزارشی با 40 IOC می‌دهد. بعد از وارد کردن در MISP و اجرای اسکریپت شبانه، صبح 3,000 alert ‏103601 روی همه‌ی host‌ها داری، همه برای یک دامنه، همه از `svchost.exe`. قدم‌هایت را به ترتیب بنویس.

۲۰. (سناریو) یک ISAC از تو می‌خواهد IOC و TTP حادثه‌ی T-2141 را share کنی. event ‏2533 را نگاه کن (بخش 3.6). چه چیزی را share می‌کنی، چه چیزی نه، با چه TLP و PAP، و چه کسی تصمیم می‌گیرد؟

## 9. سؤال‌های مصاحبه

‏۱. ‏[L1] فرق data، information و intelligence چیست؟ یک مثال از کار SOC بزن.
‏۲. ‏[L1] ‏TLP و PAP هر کدام به چه سؤالی جواب می‌دهند؟
‏۳. ‏[L2] ‏MISP چیست و در یک SOC کوچک چه کاری برایت می‌کند؟
‏۴. ‏[L2] مرا قدم‌به‌قدم ببر : یک گزارش vendor درباره‌ی یک کارزار تازه به دستت رسیده. اولین کارت چیست؟
‏۵. ‏[L2] یک feed تازه را قبل از وصل کردن به SIEM چطور می‌سنجی؟
‏۶. ‏[L2] ‏Diamond Model را توضیح بده و بگو در یک تحقیق واقعی چطور از آن pivot می‌گیری.
‏۷. ‏[L2] ‏STIX و TAXII چه فرقی دارند؟ کجا با آن‌ها کار کرده‌ای؟
‏۸. ‏[L2] از lab خودت بگو : MISP را چطور به SIEM وصل کردی و چه trade-off ای داشت؟
‏۹. ‏[L3] برای یک مشتری 400 نفره، برنامه‌ی CTI را از صفر طراحی کن. اولین سه کارت چیست؟
‏۱۰. ‏[L3] مدیرعامل می‌پرسد «این کارزار تازه ما را گرفته؟». چطور جواب می‌دهی که هم صادق باشد و هم قابل استفاده؟
‏۱۱. ‏[L3] ‏confidence و likelihood در یک ارزیابی چه فرقی دارند؟ یک جمله‌ی درست و یک جمله‌ی غلط بگو.
‏۱۲. ‏[L3] ‏attribution برای یک SOC چقدر مهم است؟
‏۱۳. ‏[L3] ‏MISP یا OpenCTI؟ برای چه سازمانی کدام را پیشنهاد می‌کنی؟
‏۱۴. ‏[L2] ارزش یک برنامه‌ی CTI را برای مدیریت چطور نشان می‌دهی؟

## 10. افزوده‌ها

### 10.1 نسخه‌ها در برابر release رسمی فعلی

این فصل «Web search: required» بود. نسخه‌های اصلی با منبع رسمی مقایسه شدند (13 دسامبر 2026). baseline ‏lab تغییر نکرد.

| مورد | نسخه در این فصل | وضعیت فعلی که دیدم | اثر |
|---|---|---|---|
| ‏MISP | شاخه‌ی 2.5 با نصب‌کننده‌ی Ubuntu 24.04 | ‏2.5.45 در 25 اوت 2026 روی سایت MISP؛ 2.5.46 در حدود سپتامبر؛ یک راهنمای غیررسمی 2.5.50 را در 9 اکتبر 2026 گزارش می‌کند و صفحه‌ی tag سایت MISP پستی با عنوان «MISP 2.5.50 Released» بدون تاریخ نشان داد | نمونه‌ها 2.5.50 فرض شده‌اند. عدد واقعی را از `VERSION.json` بخوان |
| ‏MISP 3.0 | استفاده نشد | ‏Early Access از 16 اکتبر 2026؛ طبق گزارش‌ها API سازگار می‌ماند و برای تولید هنوز 2.5 توصیه می‌شود | اگر به 3.0 رفتی، API همین فصل باید کار کند؛ GUI فرق دارد |
| ‏OpenCTI | فقط مفاهیم و افزوده‌ی اختیاری | ‏7.x با نام‌گذاری `7.YYMMDD.N` از 7.260224.0؛ تازه‌ترین که دیدم 7.260722.0 (ممکن است تازه‌تر هم باشد) | راهنمای 6.x در اینترنت برای 7.x دقیق نیست؛ breaking change دارد |
| ‏PyMISP | استفاده نشد | ‏PyPI نسخه‌ی 3.0.0 را با تاریخ نوامبر 2026 نشان داد | اسکریپت‌های این فصل عمداً REST خام با کتابخانه‌ی استاندارد Python‌اند تا به نسخه‌ی PyMISP وابسته نباشند |
| ‏STIX و TAXII | ‏2.1 | ‏2.1 هنوز آخرین OASIS Standard؛ errata 01 ‏STIX در 2 آوریل 2025؛ نشانی از 2.2 پیدا نکردم | بدون تغییر |
| ‏MITRE ATT&CK | ‏v20.1 | ‏v20.1 از changelog وب‌سایت (5 نوامبر 2026)؛ هیچ اعلامی از v21 ندیدم | بدون تغییر |
| ‏Wazuh | ‏4.14.11 | در این جلسه دوباره چک نشد؛ L1-06 در 11 دسامبر 2026 آن را آخرین 4.x دید | بدون تغییر |
| ‏ICD 203 | جدول نسخه‌ی 2015 | ‏ODNI سند اصلاحی منتشر کرده؛ متنش را نخواندم | بخش 2.8؛ بند 10.4 |

### 10.2 افزوده‌های این فصل

- ‏**افزوده** : MISP روی VM جدا (MISP01)، نه روی SRV-LNX01. دلیل : SRV-LNX01 هم host ‏enrichment ‏L1-06 است و هم تنها host مجاز به 9200. TIP فهرست کامل دانسته‌های SOC است و نباید با ابزارهای دیگر یک سطح حمله داشته باشد.
- ‏**افزوده** : ‏rule ‏MikroTik ‏`L3-06 protect MISP01` با prefix ‏`ATK-CTI`. دلیل : L1-03 فقط 10.10.10.50 و 10.10.10.60 را از attacker جدا کرده بود.
- ‏**افزوده** : ثبت پرونده‌ی T-2141 به‌عنوان event داخلی در MISP. دلیل : بدون آن، correlation سناریوی بخش 4 وجود نداشت. پیشنهاد : هر پرونده‌ی بسته‌شده‌ی L2 و L3 همین کار را در گام lessons learned داشته باشد.
- ‏**افزوده** : ‏event canary ‏`L3-06 lab canary` با سه نوع IOC، و rule ‏103622 برای شکست lookup. دلیل : روش canary ‏L1-03 و L1-06؛ lookup ای که بی‌صدا شکست می‌خورد، نبودن داده را جای «تمیز بودن» می‌فروشد.
- ‏**افزوده** : ‏rule ‏103610 به‌عنوان دروازه‌ی integration، و cache یک‌ساعته در `L3-06-custom-misp.py`. دلیل : integratord فقط alert می‌بیند، و lookup روی همه‌ی alert‌ها MISP را غرق می‌کند.
- ‏**افزوده** : ‏rule ‏103621 : ‏hit روی attribute ای که event آن `information-credibility` ‏4 تا 6 دارد، level 6 به‌جای 12. دلیل : Admiralty باید روی صف اثر بگذارد، نه فقط روی متن brief.
- ‏**افزوده** : خط `coverage` در خروجی `L3-06-retro-hunt.py`، و هشدار «no hits only covers the window above». دلیل : درس اصلی بینش 6.1.
- ‏**افزوده** : هشدار `valid_until` و تشخیص نسخه‌ی TLP در `L3-06-taxii-pull.py`. دلیل : بخش 2.12.
- ‏**افزوده** : ستون `feedback` در `L3-06-pir-register.csv`. دلیل : مرحله‌ی 6 چرخه بدون جای ثبت، فراموش می‌شود.
- ‏**افزوده** : allowlist جدای این فصل در `/opt/l306/l306-allowlist.txt` روی wazuh، به‌جای دست بردن در نسخه‌ی L1-06. دلیل : هر فصل فقط فایل‌های خودش را عوض می‌کند و تصمیم allowlist با شماره‌ی RFI ثبت می‌شود.
- ‏**افزوده** : ‏taxonomy ‏`estimative-language` و `PAP` در MISP. دلیل : زبان تخمینی و اجازه‌ی استفاده باید روی خود داده باشند، نه فقط در brief.
- ‏**افزوده** : پیشنهاد برای rule ‏103420 در L3-04 (این فصل آن را عوض نمی‌کند) : الگوی `DeviceSync/2\.1` را به `DeviceSync/\d` گسترش بده، یا به 103630 تکیه کن. دلیل : نسخه‌ی 2.3 همان rule را دور می‌زند.
- ‏**افزوده** : پیشنهاد برای fleet : client ‏Velociraptor و Sysmon روی EX01. دلیل : gap ثابت این فصل و L3-04.
- ‏**افزوده** : ‏OpenCTI اختیاری، برای وقتی RAM داری. فرض : VM ‏OCTI01، 10.10.10.56، VM ‏156، Ubuntu Server 24.04، ‏8 vCPU، 16 GB یا بیشتر، 150 GB؛ استقرار با docker compose رسمی مخزن OpenCTI-Platform/docker؛ connector ‏MISP برای خواندن event‌های MISP01 با key ‏Read Only جدا؛ TAXII 2.1 ‏OpenCTI به‌عنوان سرور تمرین `L3-06-taxii-pull.py`. قبل از نصب، صفحه‌ی deployment نسخه‌ی 7.x و مقدار حافظه‌ی Elasticsearch را از مستندات همان نسخه بخوان؛ راهنماهای 6.x قدیمی‌اند. این VM در as-built نیست تا نصبش کنی. MikroTik باید 10.10.10.56 را هم از attacker جدا کند.
- ‏**افزوده** : بلوک پیشنهادی برای `HANDBOOK_STATE.md`، برای کپی دستی :

```text
### L3-06
- Tools added: MISP01 = MISP 2.5.x (official INSTALL.ubuntu2404.sh), Ubuntu Server 24.04, 10.10.10.55, VM 155,
  optional Wazuh agent 010 (group linux) - added by L3-06. Feeds: CIRCL OSINT + Botvrij.eu (fetch+cache 04:30 UTC).
  OpenCTI NOT installed (optional addition: OCTI01 10.10.10.56, VM 156).
- Lab changes: FW01 alias CTI_FEEDS + rule L3-06-CTI-OUT (10.10.10.55 -> TCP 443/80), CHG-2027-061; MikroTik drop
  10.10.99.0/24 -> 10.10.10.55 (log-prefix ATK-CTI); DNS A misp01.corp.internal.
- MISP users: analyst (User), wazuh-sync (Read Only, key allowed IP 10.10.10.50), hunt (Read Only, 10.10.10.30).
- Versions: MISP 2.5.x (2.5.50 assumed), STIX 2.1 / TAXII 2.1, TLP 2.0, ATT&CK v20.1, Wazuh 4.14.11, Sysmon 15.21/4.91,
  Velociraptor 0.77.4 (L3-04). ICD 203 (2015 table) for estimative language.
- Files: L3-06-wazuh-rules.xml (103600-103603, 103610, 103620-103622, 103630, 103631; range 103600-103699),
  L3-06-wazuh-ossec-additions.xml, L3-06-misp-to-wazuh.py (cron 05:00 UTC on the manager), L3-06-custom-misp.py
  (/var/ossec/integrations/custom-misp.py, rule_id 103610), L3-06-retro-hunt.py, L3-06-taxii-pull.py,
  L3-06-install-misp01.sh, L3-06-misp-feeds.json, L3-06-misp-event-T2141.json, L3-06-misp-event-VX217.json,
  L3-06-stix-bundle-VX217.json, L3-06-campaign-report-SR-2027-14.md, L3-06-sigma-rules.yml, L3-06-pir-register.csv,
  L3-06-intel-brief-template.md, L3-06-intel-brief-INT-2027-014.md.
- Lists: /var/ossec/etc/lists/l306/{l306-ip,l306-domain} (CDB), l306-sha256.txt (Velociraptor HashList), l306-manifest.csv.
- Evidence to keep: MISP events 2533 (T-2141, distribution 0, tlp:amber+strict), 2534 (lab canary: l306-canary.test,
  198.51.100.250, sha256 of l306-canary.exe), 2541 (VendorX SR-2027-14, VX-217 "SyncHarvest", published 2027-07-13).
  RFI INT-2027-014 2027-07-14 08:05-13:20Z; brief TLP:AMBER valid to 2027-08-13. Retro-hunt coverage: archives from
  2027-06-23, alerts from 2027-04-15, Zeek from 2027-05-29. Judgements: J1 almost certain/high, J2 likely/moderate,
  J3 unlikely/moderate, J4 likely/moderate. NCSI www.msftconnecttest.com = FP (sighting type 1).
  Fictional IOCs: 203.0.113.41, 203.0.113.77, 198.51.100.140, sync-health.example, devicesync-cdn.example,
  payroll-portal.example; UA DeviceSync/2.3 (+health); task \DeviceSyncUpdate; devsync.ps1; H1_Bonus_Statement.lnk.
- Uncertain: see L3-06 section 10.4.
```

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏misp-project.org، پست‌های release ‏2.5.26 تا 2.5.45 و صفحه‌ی tag release | خط زمانی 2.5.x در 2025 و 2026؛ 2.5.45 در 25 اوت 2026؛ وجود پست «MISP 2.5.50 Released» بدون تاریخ؛ قابلیت TAXII scheduled-push در 2.5.42 یا 2.5.43 |
| ‏misp-project.org، صفحه‌ی اصلی | پست «MISP v3.0 Early Access» در 16 اکتبر 2026 |
| ‏newreleases.io برای MISP/MISP و OpenCTI-Platform (فقط تأیید) | ‏2.5.46؛ نسخه‌های 7.260224.0 تا 7.260722.0 ‏OpenCTI |
| ‏tech-insider.org (غیررسمی، فقط تأیید) | ادعای 2.5.50 در 9 اکتبر 2026 و توصیه به ماندن روی 2.5 در تولید |
| ‏misp-project.org/download و raw.githubusercontent.com، `INSTALL/INSTALL.ubuntu2404.sh` در شاخه‌ی 2.5 | ‏Ubuntu 24.04 روش توصیه‌شده‌ی 2.5؛ misp-docker گزینه‌ی دوم؛ وجود نصب‌کننده و متغیرهای پیش‌فرض آن |
| ‏circl.lu/doc/misp/automation و misp-book | ‏`/attributes/restSearch`، ‏`returnFormat`، `to_ids`، `published`، `publish_timestamp`، `enforceWarninglist`، هشدار «unpublished is not a privacy setting» و دسترسی کامل automation key |
| ‏circl.lu/doc/misp/managing-feeds | تفاوت cache (Redis، correlation، بدون event) و fetch (ساخت event) |
| ‏misp-project.org/feeds و آموزش‌های CIRCL ‏(a.3-misp-feed) | ‏feed‌های پیش‌فرض غیرفعال؛ «Load default feed metadata»؛ آدرس CIRCL OSINT و Botvrij.eu |
| ‏threatfox.abuse.ch/export | ‏feed روزانه‌ی MISP، تولید در نیمه‌شب UTC و توصیه به fetch بعد از 00:15، توصیه به برداشتن پرچم IOC از event‌های قدیمی‌تر از شش ماه، آدرس شخصی |
| ‏IETF، draft-dulaunoy-misp-taxonomy-format و mirror‌های misp-taxonomies | ‏taxonomy ‏admiralty-scale با `source-reliability` و `information-credibility` |
| ‏misp-project.org، «Wazuh and MISP integration» (6 اکتبر 2025) | الگوی اسکریپت integration بر پایه‌ی integration ‏VirusTotal در `/var/ossec/integrations` و rule‌های سفارشی |
| ‏documentation.wazuh.com، External API integration (نسخه‌های 4.x) | نام integration سفارشی با `custom-`، `hook_url`، `api_key`، `alert_format json`، filter‌ها |
| ‏groups.google.com/g/wazuh (community، فقط تأیید) | نام با یا بدون `.py`، مالکیت root:wazuh و mode 750، `integrator.debug=2`، `integrations.log` |
| ‏docs.oasis-open.org و oasis-open.org، صفحه‌های STIX 2.1 و TAXII 2.1 | ‏OASIS Standard در 10 ژوئن 2021؛ errata 01 ‏STIX در 2 آوریل 2025 |
| ‏docs.opencti.io، صفحه‌های deployment ‏(latest، 6.x، 5.x) | ‏8 GB برای platform؛ مؤلفه‌ها (Elasticsearch، Redis، RabbitMQ، MinIO)؛ تنظیم heap ‏Elasticsearch |
| ‏pypi.org، pymisp | وجود 3.0.0 (نوامبر 2026) و 2.5.34.4 |
| ‏dni.gov، ICD 203، و دو منبع ثانویه | هفت عبارت احتمال و بازه‌های نسخه‌ی 2015؛ قاعده‌ی جدا نگه داشتن confidence و likelihood؛ وجود سند اصلاحی |
| ‏apps.dtic.mil، گزارش Diamond Model ‏(ADA586960) و خلاصه‌های vendor | چهار جزء اصلی، meta-feature‌ها، activity thread و activity group (از خلاصه‌ها؛ متن اصلی را باز نکردم) |
| ‏attack.mitre.org، Updates و changelog وب‌سایت | ‏v20.1 فعلی، بدون v21 |
| فایل‌های همین کتاب : L1-03، L1-04، L1-06، L1-07، L3-01، L3-04، L3-08 | ‏as-built، retention ‏archives ‏21 روز و alerts ‏90 روز، rule‌های 101600 تا 101612 و 101725 و 103420، parent‌های 61603، 61618، 87700، 87701، 91802، 60228، شواهد T-2141 |

‏Cyber Kill Chain، Admiralty code، ACH و چرخه‌ی intelligence از دانسته‌های پایدار نوشته شدند و منبع اصلی‌شان در این جلسه باز نشد.

### 10.4 جزئیات نامطمئن، برای تأیید در lab

1. نسخه‌ی دقیق فعلی MISP 2.5 و تاریخ 2.5.50.
2. رفتار نصب‌کننده‌ی `INSTALL.ubuntu2404.sh` : باید با sudo از کاربر عادی اجرا شود یا با root؟ password ‏admin را چاپ می‌کند یا `admin@admin.test` با password پیش‌فرض می‌سازد؟ certificate ‏self-signed را خودش می‌سازد؟ `L3-06-install-misp01.sh run` فرض اولی را دارد.
3. دستور `cake Admin setSetting` و نام setting‌های `MISP.default_event_distribution` در 2.5.
4. شکل `cake Server cacheFeed <user_id> all`. `fetchFeed` را چند منبع تأیید کردند، cacheFeed را نه.
5. این‌که role ‏Read Only در 2.5 اجازه‌ی auth key و API دارد، و فیلد Allowed IPs روی auth key هست.
6. ‏field‌های دقیق جواب `/servers/getVersion`.
7. وجود taxonomy ‏`estimative-language` و `PAP` در نسخه‌ی تو، و نام دقیق tag‌های TLP 2.0 در taxonomy ‏`tlp` (مثل `tlp:amber+strict`).
8. وجود type ‏`windows-scheduled-task` در attribute‌های MISP و category آن. اگر نبود، `text` با comment استفاده کن.
9. نام key ‏`RelatedAttribute` در جواب `attributes/restSearch` با `includeCorrelations`، و این‌که correlation روی type ‏`user-agent` و `filename` به‌طور پیش‌فرض فعال است.
10. این‌که warninglist‌های MISP دامنه‌ی `www.msftconnecttest.com` را دارند.
11. کد type در `sightings/add` : ‏0 دیده شد، 1 false positive، 2 انقضا.
12. خروجی پیش‌فرض `returnFormat: stix2` نسخه‌ی 2.1 است یا 2.0، و شکل marking ‏TLP در آن.
13. ‏ID‌های marking-definition ‏TLP 2.0 در extension ‏STIX. `L3-06-stix-bundle-VX217.json` از marking ‏TLP:WHITE نسخه‌ی 1.0 مشخصه‌ی 2.1 استفاده کرده و این را در description خودش گفته.
14. اجرای integration با `<name>custom-misp.py</name>` و shebang ‏`/var/ossec/framework/python/bin/python3` در 4.14.11؛ این‌که این Python کتابخانه‌ی استاندارد کامل دارد؛ و این‌که integratord آرگومان‌ها را به ترتیب `alert_file api_key hook_url` می‌دهد.
15. فرمت پیام socket : `1:misp:<json>` بدون اطلاعات agent، و این‌که decoder ‏json ‏Wazuh آن را با `decoded_as json` و `field integration` می‌گیرد (الگوی rule‌های VirusTotal).
16. ‏level پیش‌فرض rule ‏61603 و این‌که Sysmon 1 بدون rule فرزند alert نمی‌سازد؛ و این‌که field ‏`win.eventdata.hashes` در config ‏sysmon-modular شامل `SHA256=` است.
17. نام group‌های `sysmon_event3` و `sysmon_event_22` (همان مورد 8 در L1-06).
18. شکل `<Interval>PT10M</Interval>` و `<UserId>S-1-5-18</UserId>` در `taskContent` بعد از decode در Wazuh، و escape شدن XML (همان مورد L1-07).
19. این‌که 4104 دستورهای interactive را هم ثبت می‌کند، و parent‌های 91802، 91837 و 91809 در 4.14.11.
20. نام field‌های indexer برای `full_log` (text یا keyword) و `data.win.eventdata.hashes`؛ و این‌که wildcard روی `scriptBlockText` اجرا می‌شود.
21. مدت retention پیش‌فرض message tracking در Exchange SE و پارامترهای واقعی `L1-04-Get-PhishingScope.ps1`.
22. این‌که Windows Server 2022 هم probe ‏NCSI به `www.msftconnecttest.com` می‌فرستد و Sysmon 22 آن را با `svchost.exe` ثبت می‌کند.
23. بازه‌های ICD 203 در نسخه‌ی اصلاحی ODNI.
24. مجوز OpenCTI ‏Community Edition (Apache 2.0) در 7.x.
25. حافظه‌ی لازم OpenCTI 7.x برای Elasticsearch.
26. مسیر discovery ‏TAXII در OpenCTI 7.x و medallion. `L3-06-taxii-pull.py` به هیچ سرور واقعی وصل نشده.
27. ‏ID‌های technique در galaxy ‏MISP در برابر ATT&CK v20.1 (به‌خصوص T1036.004 و T1036.005).
28. اجرای اسکریپت‌ها : هیچ‌کدام از اسکریپت‌های Python و Bash این فصل در محیط نوشتن اجرا نشد. خروجی‌های نمونه از روی منطق کد ساخته شده‌اند. اولین اجرای `L3-06-misp-to-wazuh.py --from-file` روی یک خروجی restSearch ذخیره‌شده بهترین تست offline است.

## پاسخ‌نامه‌ی آزمون

### پاسخ 1
ج) planning و direction.
‏requirement در همین مرحله تعیین می‌شود، و فقط requirement می‌گوید چه زمانی جمع‌آوری کافی است. بدون آن collection بی‌پایان است.

### پاسخ 2
‏PIR : سؤال پایدار مدیریت، گره‌خورده به تصمیم، با بازبینی دوره‌ای. مثال : «کدام کارزارها در شش ماه آینده شرکت‌هایی با پروفایل ما را هدف می‌گیرند و با چه initial access ای؟» (PIR-01).
‏RFI : درخواست موردی خارج از برنامه، با مهلت کوتاه. مثال : ایمیل مدیر IT در 14 ژوئیه درباره‌ی VX-217 (INT-2027-014).
یک RFI معمولاً به یک PIR وصل می‌شود؛ جوابش feedback آن PIR است.

### پاسخ 3
ج) strategic. مخاطب هیئت‌مدیره، افق یک سال، سؤال ریسک و سرمایه‌گذاری.

### پاسخ 4
‏adversary : ناشناخته در 17 ژوئن؛ بعد از INT-2027-014 احتمالاً VX-217.
‏capability : ‏`devsync.cmd`، `devsync.sh`، task ‏`\DeviceSyncHealth`، cron.
‏infrastructure : ‏`sync.l304lab.test` → 10.10.99.5.
‏victim : ‏WS02 و s.rahimi، بعد WS01 و SRV-LNX01، در corp.internal.

### پاسخ 5
یک : kill chain هفت مرحله‌ی خطی است؛ ATT&CK ‏tactic‌های بدون ترتیب و technique‌های جزئی دارد.
دو : kill chain روی نفوذ از بیرون تمرکز دارد و داخل شبکه را یک جعبه می‌بیند؛ ATT&CK رفتار بعد از دسترسی را با جزئیات می‌دهد.
کاربرد : kill chain برای توضیح به مدیریت و طراحی کنترل لایه‌ای؛ ATT&CK برای detection، coverage، emulation و اشتراک TTP.

### پاسخ 6
‏archives فقط از 23 ژوئن را دارد (policy ‏21 روزه‌ی L3-01). beacon‌ها در 17 ژوئن بودند و event خامشان پاک شده.
‏alert‌ها 90 روز می‌مانند، و rule ‏103420 در 17 ژوئن روی هر beacon alert ساخته بود : 12 alert روی WS02 و WS01.
درس : اگر فقط archives را گشته بودی، حادثه‌ی خودت را هم نمی‌دیدی.

### پاسخ 7
الف) B یعنی منبع معمولاً قابل اعتماد، 3 یعنی اطلاعات ممکن است درست باشد.

### پاسخ 8
‏likelihood و confidence را جدا کن :
«بعید است (20 تا 45 درصد) که مهاجم هنوز در شبکه باشد. اطمینان ما به این قضاوت متوسط است، چون EX01 پوشش endpoint ندارد.»
یا اگر شاهد واقعاً به سمت حضور است : «محتمل است (55 تا 80 درصد)...» با confidence جدا. جمله‌ی اصلی هر دو را در یک عبارت قاطی کرده.

### پاسخ 9
‏cache محتوای feed را در Redis نگه می‌دارد و فقط «Feed hit» کنار attribute‌های موجود نشان می‌دهد؛ event نمی‌سازد.
‏fetch ‏event و attribute را در پایگاه داده می‌سازد.
برای رساندن به Wazuh از راه `attributes/restSearch` باید fetch شده باشد، چون restSearch روی پایگاه داده کار می‌کند.

### پاسخ 10

```json
{
  "returnFormat": "json",
  "type": ["ip-dst", "domain"],
  "to_ids": 1,
  "published": 1,
  "publish_timestamp": "30d",
  "enforceWarninglist": 1
}
```

‏`publish_timestamp` با `30d` فیلتر زمان انتشار event است. `last` نام قدیمی همین است. `timestamp` فرق دارد : زمان آخرین تغییر.

### پاسخ 11

```xml
<rule id="103601" level="10">
  <if_group>sysmon_event_22</if_group>
  <list field="win.eventdata.queryName" lookup="match_key">etc/lists/l306/l306-domain</list>
  <description>L3-06: DNS query for MISP IOC domain $(win.eventdata.queryName) by $(win.eventdata.image) on $(win.system.computer)</description>
</rule>
```

‏`match_key` تطابق کامل است : زیردامنه‌ها match نمی‌شوند. list باید در `<ruleset>` تعریف شده و manager بعد از تغییر restart شده باشد.

### پاسخ 12
ج) SRO. object ‏`relationship` با `relationship_type: indicates` بین یک SDO ‏indicator و یک SDO ‏malware.

### پاسخ 13
نتیجه‌ی خالی معمولاً یعنی MISP پایین است، key عوض شده، یا fetch شکست خورده؛ نه این‌که دنیا یک‌شبه بی‌IOC شده.
اگر اسکریپت list‌ها را با نتیجه‌ی خالی بازنویسی می‌کرد، همه‌ی detection‌های feed بی‌صدا خاموش می‌شدند. کد 2 در cron یک خط syslog می‌سازد و list‌های دیروز می‌مانند.

### پاسخ 14
‏WS02. event ‏integration را manager ساخته، پس `agent.name` همیشه `wazuh` است.
‏host واقعی در `data.source.agent_name` ‏(WS02، agent ‏004) است، و `devsync.ps1` در پروفایل s.rahimi همان نسخه‌ی 2.3 گزارش است.

### پاسخ 15
‏AMBER+STRICT یعنی فقط داخل سازمان گیرنده، بدون انتشار به مشتری‌هایش.
‏event ‏T-2141 داده‌ی حادثه‌ی خود شرکت است، با نام host و کاربر. AMBER معمولی اجازه‌ی پخش به مشتری‌ها را می‌داد (تعریف client در TLP 2.0) که این‌جا قابل قبول نیست.

### پاسخ 16
جواب نمونه : «IOC‌ها را گشتم و در 21 روز event خام و 90 روز alert چیزی نبود. این به‌تنهایی نمی‌گوید سالمیم، چون این گروه زیرساخت را برای هر قربانی عوض می‌کند. TTP‌ها را هم روی داده‌ی خام و fleet گشتم و با حادثه‌های قبلی خودمان مقایسه کردم. نتیجه با سطح اطمینان و gap‌ها تا ساعت X می‌رسد.»
نکته‌ی اصلی : پنجره‌ی پوشش و ارزش پایین IOC زیرساخت در کارزار هدفمند.

### پاسخ 17
نه به این شکل. دو قضاوت جدا می‌نویسم : ابزار یکی است (likelihood و confidence بالا)، و حادثه بخشی از فعالیت گروه X است (likelihood و confidence پایین‌تر، با دلیل). ابزار ممکن است فروخته یا کپی شده باشد. اگر attribution تصمیمی را عوض می‌کند (بیمه، حقوقی)، همین تمایز را صریح‌تر هم می‌نویسم.

### پاسخ 18
‏manager آلوده نیست. event ‏integration را خود manager از socket ساخته؛ host اصلی در `data.source.agent_name` است و `data.source.alert_id` به alert اصلی می‌رسد. اول همان host را triage کن. و این را در runbook ‏Tier 1 بنویس.

### پاسخ 19
یک : یک alert را باز کن و process را ببین. `svchost.exe` روی همه‌ی host‌ها با یک دامنه، الگوی سرویس سیستمی است (مثلاً NCSI).
دو : دامنه را بشناس و با مستندات یا warninglist تأیید کن.
سه : در MISP ‏`to_ids` آن attribute را خاموش کن، sighting ‏false positive بزن، به allowlist ‏l306 اضافه کن با شماره‌ی ticket و تاریخ بازبینی.
چهار : اسکریپت را دوباره اجرا کن و manager را restart کن؛ مطمئن شو دامنه از list رفته.
پنج : alert‌ها را با verdict ‏false positive و دلیل ببند (bulk با شرط دامنه و process).
شش : به vendor خبر بده؛ بقیه‌ی IOC‌های همان event را نگه دار.
هفت : درس : از این به بعد قبل از publish هر event بیرونی، `to_ids` را بازبینی کن.

### پاسخ 20
‏share می‌شود : user-agent، نام task، نام و الگوی مسیر فایل‌ها (بدون نام کاربر)، الگوی lure، روش حرکت به لینوکس با SSH و password حساب سرویس، بازه‌ی زمانی، ID‌های ATT&CK v20.1.
‏share نمی‌شود : نام host، نام کاربر، IP داخلی، دامنه‌ی AD، نام شرکت، hash فایلی که ممکن است مسیر یا نام شرکت را لو بدهد، و جزئیات containment.
‏event تازه‌ی پاک‌سازی‌شده، نه export ‏2533. TLP:AMBER (یا GREEN اگر مالک داده موافق است). PAP مثلاً `PAP:GREEN` (استفاده‌ی فعال در شبکه‌ی خودشان مجاز) یا هر سطحی که مالک تعیین کند.
تصمیم : مدیر IT به‌عنوان مالک داده، با مشاوره‌ی حقوقی اگر لازم است. نقش SOC آماده کردن نسخه‌ی امن و توضیح ریسک و فایده است.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : data، information، intelligence

جواب نمونه :
‏data : یک IP در یک feed.
‏information : همان IP با context : «C2 یک loader در ژوئن، طبق vendor X».
‏intelligence : تحلیل‌شده، مربوط به ما، و کمک به یک تصمیم : «این کارزار شرکت‌هایی مثل ما را هدف گرفته؛ این سه detection را بگذاریم».
آزمون واقعی : اگر خواننده نمی‌داند چه کند، intelligence نیست.

چه چیزی را می‌سنجد : این‌که CTI را با «فهرست IOC» یکی نگیری.
جواب ضعیف : «intelligence یعنی IOC‌های feed». دلیل ضعف : feed داده است، نه intelligence.
سؤال بعدی محتمل : «یک IOC بدون context به چه دردی می‌خورد؟»
جواب کوتاه : برای detection خودکار کم، برای triage تقریباً هیچ. بدون منبع، تاریخ و نوع تهدید، hit آن را نمی‌شود سنجید.

### پاسخ 2 ‏[L1] : TLP و PAP

جواب نمونه :
‏TLP می‌گوید با چه کسی می‌شود اطلاعات را در میان گذاشت : RED، AMBER+STRICT، AMBER، GREEN، CLEAR ‏(TLP 2.0).
‏PAP می‌گوید با اطلاعات چه کاری مجاز است، مثلاً فقط جست‌وجوی passive یا استفاده‌ی فعال و block.
دو محور جدا. یک IOC با TLP:AMBER ممکن است PAP محدودی داشته باشد که lookup فعال در سرویس عمومی را منع کند.

چه چیزی را می‌سنجد : دقت در قواعد اشتراک.
جواب ضعیف : «TLP یعنی میزان محرمانگی». دلیل ضعف : TLP قاعده‌ی اشتراک است، نه طبقه‌بندی، و درباره‌ی استفاده چیزی نمی‌گوید.
سؤال بعدی محتمل : «TLP:CLEAR با TLP:WHITE فرقی دارد؟»
جواب کوتاه : ‏CLEAR در TLP 2.0 جای WHITE نسخه‌ی 1.0 را گرفت. WHITE در سند یعنی سند قدیمی است.

### پاسخ 3 ‏[L2] : MISP در SOC کوچک

جواب نمونه :
‏TIP برای نگه داشتن IOC و TTP با context، TLP و Admiralty.
‏correlation خودکار بین گزارش‌های بیرونی و حادثه‌های خودمان.
‏warninglist برای حذف IOC‌های عمومی و سالم قبل از SIEM.
‏API برای رساندن IOC به SIEM (CDB یا lookup زنده) و retro-hunt.
اشتراک کنترل‌شده با community با distribution و sharing group.

چه چیزی را می‌سنجد : این‌که MISP را فقط «انبار IOC» نبینی.
جواب ضعیف : «MISP یک feed aggregator است». دلیل ضعف : قوی‌ترین ارزشش correlation با intelligence خودت و اشتراک است.
سؤال بعدی محتمل : «اگر فقط یک قابلیت MISP را می‌توانستی نگه داری؟»
جواب کوتاه : ‏correlation، به شرط این‌که حادثه‌های خودمان را هم در آن ثبت کنیم.

### پاسخ 4 ‏[L2] : گزارش vendor درباره‌ی یک کارزار تازه

جواب نمونه :
یک : چه کسی سؤال دارد و چه تصمیمی می‌گیرد؛ مهلت و TLP جواب.
دو : منبع و ادعاها را جدا می‌سنجم؛ خبرهای تکراری را یک منبع حساب می‌کنم.
سه : ‏event را در MISP وارد می‌کنم، `to_ids` را بازبینی می‌کنم، و correlation با حادثه‌های قبلی را می‌بینم.
چهار : ‏IOC و TTP را با پنجره‌ی پوشش sweep می‌کنم.
پنج : ‏gap‌های detection را از جدول ATT&CK درمی‌آورم.
شش : قضاوت با likelihood و confidence، و brief با اقدام.

چه چیزی را می‌سنجد : روش، نه سرعت search.
جواب ضعیف : «IOC‌ها را در SIEM می‌گردم». دلیل ضعف : یک قدم از شش، و کم‌ارزش‌ترین آن‌ها در کارزار هدفمند.
سؤال بعدی محتمل : «اگر فقط یک ساعت وقت داشته باشی؟»
جواب کوتاه : ‏correlation در TIP، sweep ‏IOC و دو TTP شاخص روی داده‌ی خام، و یک جواب اولیه با gap‌های صریح و زمان جواب کامل.

### پاسخ 5 ‏[L2] : سنجش feed قبل از SIEM

جواب نمونه :
‏provenance : ‏IOC از تحلیل انسانی آمده یا sandbox یا crowd؟
تازگی و انقضا : `first_seen` و `last_seen` دارد؟
آلودگی : IP خصوصی، public DNS، دامنه‌های بزرگ در آن هست؟
‏dry-run : یک هفته در حالت بدون alert، و شمارش hit‌ها در داده‌ی خودم.
نرخ FP در محیط خودم، و این‌که به کدام PIR جواب می‌دهد.

چه چیزی را می‌سنجد : تجربه‌ی واقعی با FP ‏feed.
جواب ضعیف : «feed‌های معروف را وصل می‌کنم». دلیل ضعف : معروف بودن معیار کیفیت در محیط تو نیست.
سؤال بعدی محتمل : «یک IP خصوصی در feed دیدی. چه می‌کنی؟»
جواب کوتاه : آن IOC را رد می‌کنم و event یا منبع را علامت می‌زنم؛ نشانه‌ی کیفیت پایین کل آن منبع است.

### پاسخ 6 ‏[L2] : Diamond Model و pivot

جواب نمونه :
چهار رأس : adversary، capability، infrastructure، victim. به‌علاوه‌ی meta-feature‌ها مثل timestamp، phase و result.
‏pivot : از capability به infrastructure («این beacon به کجا وصل می‌شود؟»)، از infrastructure به victim («چه host دیگری به آن دامنه رفت؟»)، از capability به adversary («چه کسی این ابزار را گزارش کرده؟»).
در lab : از ابزار T-2141 به گزارش VendorX رسیدم؛ زیرساخت جور نبود ولی capability و victim جور بود.

چه چیزی را می‌سنجد : استفاده‌ی عملی، نه تعریف.
جواب ضعیف : فقط چهار اسم. دلیل ضعف : ارزش مدل در pivot و ساختن سؤال بعدی است.
سؤال بعدی محتمل : «activity group چیست؟»
جواب کوتاه : مجموعه‌ی thread‌ها و event‌هایی که با شباهت رأس‌ها کنار هم گذاشته می‌شوند. اسم گروه در گزارش vendor همین است، نه یک هویت قطعی.

### پاسخ 7 ‏[L2] : STIX و TAXII

جواب نمونه :
‏STIX زبان است : object‌های SDO، SCO و SRO، با indicator و pattern، در یک bundle.
‏TAXII پروتکل حمل روی HTTPS است : discovery، API root، collection، و گرفتن object‌ها با `added_after`.
هر دو 2.1 و OASIS Standard از 2021.
در lab : bundle ‏STIX را از MISP ‏export کردم و با یک client کوچک خواندم؛ دیدم indicator‌ها `valid_until` ندارند و TLP به شکل marking ‏MISP آمده.

چه چیزی را می‌سنجد : این‌که فرق زبان و حمل را بدانی و عملاً یک bundle دیده باشی.
جواب ضعیف : «TAXII نسخه‌ی جدید STIX است». دلیل ضعف : دو چیز متفاوت‌اند.
سؤال بعدی محتمل : «TLP:CLEAR در STIX 2.1 چطور علامت می‌خورد؟»
جواب کوتاه : مشخصه‌ی 2.1 فقط marking‌های TLP 1.0 را از پیش تعریف کرده؛ TLP 2.0 با extension جدا. باید چک کنی تولیدکننده کدام را استفاده کرده.

### پاسخ 8 ‏[L2] : اتصال MISP به SIEM در lab

جواب نمونه :
دو مسیر : IP و دامنه با CDB list شبانه، hash با lookup زنده از integration.
‏CDB سریع و مستقل از MISP است، ولی تا اجرای بعد کهنه است و هر تغییر restart می‌خواهد.
‏lookup زنده تازه است، ولی هر alert یک درخواست است؛ برای همین فقط روی rule ‏103610 (اجرا از مسیرهای کاربر) فعالش کردم.
‏guard‌ها : `to_ids`، warninglist، TTL هر type، رد IP خصوصی، رد نتیجه‌ی خالی، canary هفتگی، و rule برای شکست lookup.

چه چیزی را می‌سنجد : این‌که واقعاً ساخته‌ای و trade-off را می‌فهمی.
جواب ضعیف : «یک integration آماده از GitHub نصب کردم». دلیل ضعف : هیچ trade-off و guard ای ندارد.
سؤال بعدی محتمل : «اگر MISP یک شب پایین باشد چه می‌شود؟»
جواب کوتاه : اسکریپت با کد 2 خارج می‌شود و list‌های دیروز می‌مانند؛ lookup زنده alert ‏103622 می‌سازد؛ ردیف سلامت روزانه آن را می‌گیرد.

### پاسخ 9 ‏[L3] : برنامه‌ی CTI برای مشتری 400 نفره

جواب نمونه :
یک : سه تا پنج PIR با مدیریت، گره‌خورده به تصمیم : پروفایل تهدید شرکت، آسیب‌پذیری‌های exploit‌شده در stack آن‌ها، نشت و جعل دامنه.
دو : منبع‌ها کم و سنجیده : telemetry خودشان، KEV، دو feed ‏OSINT، و ISAC صنفشان اگر هست.
سه : مسیر به عمل : CDB یا lookup برای SIEM، retro-hunt برای هر گزارش مهم، و brief ماهانه با اقدام.
و از روز اول : هر حادثه در TIP ثبت شود، و feedback هر محصول در register.

چه چیزی را می‌سنجد : طراحی بر اساس نیاز و بودجه.
جواب ضعیف : «OpenCTI و MISP و همه‌ی feed‌ها». دلیل ضعف : ابزار بدون requirement، و حجم FP برای تیم کوچک.
سؤال بعدی محتمل : «اگر بودجه‌ی یک feed پولی بدهند؟»
جواب کوتاه : اول ارزش feed را با یک trial روی داده‌ی خودشان می‌سنجم : چند hit واقعی و چند FP، و به کدام PIR جواب داد.

### پاسخ 10 ‏[L3] : «این کارزار ما را گرفته؟»

جواب نمونه :
اول می‌پرسم با جواب چه تصمیمی می‌گیرند و تا کی جواب می‌خواهند.
جواب را در سه بخش می‌دهم : آیا نشانه‌ای از فعالیت فعلی هست، آیا قبلاً تحت تأثیر بوده‌ایم، و چه کنیم.
هر قضاوت با likelihood و confidence، و gap‌ها صریح : کجا را دیدم و تا کی.
‏IOC را می‌گردم ولی به آن تکیه نمی‌کنم؛ TTP و correlation با حادثه‌های خودمان وزن بیشتری دارند.

چه چیزی را می‌سنجد : صداقت تحلیلی زیر فشار.
جواب ضعیف (جواب بدیهی) : «IOC‌ها را می‌گردم؛ اگر نبود، می‌گویم نه». دلیل ضعف : در کارزار هدفمند IOC زیرساخت مال قربانی‌های دیگر است، و retention پنجره را محدود می‌کند. جواب «نه» قطعی یک دروغ مؤدبانه است.
سؤال بعدی محتمل : «مدیر یک کلمه می‌خواهد : بله یا نه.»
جواب کوتاه : «نشانه‌ای از فعالیت فعلی ندیدیم؛ با این دو محدودیت.» یک جمله، ولی صادق. و تاریخی که جواب کامل‌تر می‌رسد.

### پاسخ 11 ‏[L3] : confidence و likelihood

جواب نمونه :
‏likelihood : احتمال این‌که قضاوت درست باشد، با عبارت‌های ثابت مثل likely (55 تا 80 درصد در ICD 203 نسخه‌ی 2015).
‏confidence : کیفیت شاهد و منطق پشت آن قضاوت : high، moderate، low.
درست : «محتمل است (55 تا 80 درصد) که T-2141 بخشی از این کارزار بوده؛ اطمینان ما متوسط است چون همپوشانی فقط در ابزار است.»
غلط : «با اطمینان بالا محتمل است».

چه چیزی را می‌سنجد : آشنایی با استاندارد نوشتن ارزیابی.
جواب ضعیف : «confidence یعنی چند درصد مطمئنم». دلیل ضعف : همان likelihood را دوباره گفته.
سؤال بعدی محتمل : «می‌شود likelihood بالا و confidence پایین داشت؟»
جواب کوتاه : بله. مثلاً «احتمالاً ایمیل phishing بوده» بر پایه‌ی یک شاهد ضعیف ولی منطقی. likelihood قضاوت است، confidence کیفیت پایه‌ی آن.

### پاسخ 12 ‏[L3] : attribution برای SOC

جواب نمونه :
برای triage و detection معمولاً کم : rule روی رفتار نوشته می‌شود و رفتار برای ابزار مشترک بین گروه‌ها یکی است.
جایی مهم است که تصمیم را عوض کند : انتظار از قصد (مالی یا جاسوسی)، گزارش حقوقی و بیمه، اولویت strategic.
وقتی می‌نویسم، ابزار و گروه را جدا قضاوت می‌کنم و اسم گروه را «طبق vendor X» می‌نویسم.

چه چیزی را می‌سنجد : تعادل. دو جواب بدیهی هر دو غلط‌اند.
جواب ضعیف (دو شکل) : «خیلی مهم است، باید بدانیم چه کسی است» یا «اصلاً مهم نیست». دلیل ضعف : اولی SOC را به سمت حدس می‌برد، دومی جایی را که attribution تصمیم بیمه و حقوقی را عوض می‌کند نادیده می‌گیرد.
سؤال بعدی محتمل : «دو vendor یک گروه را با دو اسم صدا می‌زنند. کدام درست است؟»
جواب کوتاه : هیچ‌کدام «درست» نیست؛ هر کدام clustering خودشان است. به رفتارها و شاهدهای منتشرشده نگاه می‌کنم، نه به اسم.

### پاسخ 13 ‏[L3] : MISP یا OpenCTI

جواب نمونه :
‏MISP : برای اشتراک، feed، correlation سریع و رساندن IOC به SIEM. سبک، API ساده. برای SOC کوچک و متوسط نقطه‌ی شروع.
‏OpenCTI : برای مدل‌سازی دانش با STIX 2.1، گراف رابطه، گزارش و کارزار، و connector‌های زیاد. سنگین‌تر، نیاز به تیم CTI.
خیلی از تیم‌ها هر دو را دارند : MISP برای اشتراک، OpenCTI برای تحلیل، با connector.
برای مشتری 400 نفره بدون تیم CTI : MISP.

چه چیزی را می‌سنجد : انتخاب بر اساس نیاز و منابع.
جواب ضعیف : «OpenCTI چون جدیدتر و قشنگ‌تر است». دلیل ضعف : هزینه‌ی نگهداری و نیاز واقعی را نسنجیده.
سؤال بعدی محتمل : «چه زمانی OpenCTI را اضافه می‌کنی؟»
جواب کوتاه : وقتی تیم CTI داری که گزارش و کارزار را مدل می‌کند و مصرف‌کننده‌ی این گراف وجود دارد؛ نه قبل از آن.

### پاسخ 14 ‏[L2] : نشان دادن ارزش CTI به مدیریت

جواب نمونه :
با تصمیم، نه با تعداد IOC : «این brief باعث شد password ‏SSH روی سرورها بسته شود».
‏metric‌های قابل دفاع : تعداد RFI جواب‌داده‌شده در مهلت، تعداد detection تازه از CTI با آزمون مثبت، نسبت hit واقعی به FP هر feed، زمان از انتشار گزارش تا sweep کامل.
‏feedback هر PIR در register.

چه چیزی را می‌سنجد : فکر کردن مثل صاحب کسب‌وکار.
جواب ضعیف : «تعداد IOC‌هایی که وارد کردیم». دلیل ضعف : حجم IOC هزینه است، نه ارزش.
سؤال بعدی محتمل : «اگر یک سال هیچ hit واقعی نداشتی، CTI بی‌ارزش بود؟»
جواب کوتاه : نه لزوماً. detection‌های تازه، gap‌های بسته‌شده و تصمیم‌های strategic هم ارزش‌اند. ولی feed‌هایی که هیچ hit واقعی ندادند را بازبینی می‌کنم.

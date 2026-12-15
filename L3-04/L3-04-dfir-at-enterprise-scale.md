# L3-04 : DFIR at enterprise scale

> نسخه‌ها و مرجع‌های این فصل : Wazuh 4.14.11 (manager، indexer و dashboard روی 10.10.10.50، همان as-built ‏L1-03)، Security Onion 2.4.211 روی 10.10.10.60 (EOL از 1 اکتبر 2026، baseline ‏lab با تصمیم صریح حفظ شده)، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Ubuntu 24.04 روی SRV-LNX01، ANL01 و VR01. ابزار تازه‌ی DFIR که این فصل اضافه می‌کند : Velociraptor 0.77.4 (release فعلی روی downloads، خط قبلی 0.76.7)، Hayabusa 4.5.2 (دستور `dfir-timeline`)، Chainsaw 2.18.1، plaso 20261027. MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود و الزامی بود (ابزارها مرتب release می‌دهند). چه چیزی را کجا چک کردم در بخش 10.3 آمده، و موارد نامطمئن در بخش 10.4.
> نمونه‌ها ساختگی هستند : همه‌ی خروجی‌های اجرا، جدول‌های hunt، timeline‌ها، نتیجه‌ی VQL و خروجی Hayabusa برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم، با as-built ‏L1-03 و با فصل‌های L3-01 و L3-03 سازگارند.
> اسکریپت‌ها، rule‌ها، artifact‌ها و config‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : نصب Velociraptor دوشنبه 14 ژوئن 2027. سه hunt تمرینی سه‌شنبه 15 ژوئن. سناریوی بخش 4 (پرونده‌ی T-2141) پنجشنبه 17 ژوئن 2027، از 08:46 تا حدود 10:00.
> پیش‌نیاز : L1-03 (lab، canary، as-built، snapshot)، BASE-02 (rule‌های persistence لینوکس، auditd، authorized_keys)، BASE-04 (اسکریپت به‌عنوان چسب، نه رقیب ابزار)، L1-07 (rule‌های endpoint، scheduled task)، L2-02 (Windows forensics، super timeline، چرا Velociraptor به‌جای KAPE)، L2-04 (forensics لینوکس)، L2-05 (ANL01، Zeek، lab-sink، l205lab.test)، L3-01 (hunt، PEAK، hunt record، rule‌های 103100-103138، سناریوی گزارش نفوذ)، L3-03 (adversary emulation، همان رفتارها). این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه‌ای که این فصل به lab اضافه می‌کند : یک host تازه VR01 (10.10.10.45، VM ‏145، Ubuntu Server 24.04) به‌عنوان Velociraptor server؛ client‌های Velociraptor روی DC01، WS01، WS02، SRV-LNX01 و ANL01؛ Hayabusa، Chainsaw و plaso روی ANL01. هر کدام یک ردیف به چک‌لیست سلامت و یک سطر به as-built اضافه می‌کند (بخش 10).
> ایمنی : همه‌ی شبیه‌سازی‌ها فقط در lab ایزوله‌ی L1-03، با snapshot قبل از هر اجرا. هیچ بدافزاری در این فصل نیست. اسکریپت‌های seed این فصل trace-only هستند : فقط اثر یک نفوذ را روی host می‌کارند، payload نمی‌سازند و خودشان lateral movement نمی‌کنند. یک جزئیات عمداً نیامده : ساختن خودِ زنجیره‌ی حمله (یک `.lnk` با Mark-of-the-Web که خودکار اجرا می‌شود، کپی به `C$` از راه دور، ساخت task از راه دور، و دزدی credential). دلیل : هدف این فصل scope کردن و پیدا کردن اثر است، نه ساختن ابزار حمله. به‌جایش می‌گویم آن مرحله‌ها در telemetry چه شکلی‌اند و اثرشان را مستقیم روی host می‌کاریم.
> فایل‌های همراه در پوشه‌ی `L3-04/` :
> ‏`L3-04-install-vr01.sh`، `L3-04-Install-VelociraptorClient.ps1`، `L3-04-install-vr-client-linux.sh`، `L3-04-artifact-hash-sweep.yaml`، `L3-04-artifact-linux-authlog.yaml`، `L3-04-devsync.yar`، `L3-04-hunt-pack.vql`، `L3-04-collector-spec.yaml`، `L3-04-run-hayabusa.sh`، `L3-04-merge-timeline.py`، `L3-04-scope-matrix.py`، `L3-04-scope-findings-sample.csv`، `L3-04-Invoke-IncidentSeed.ps1`، `L3-04-incident-seed-linux.sh`، `L3-04-wazuh-rules.xml`، `L3-04-sigma-rules.yml`.

## 1. هدف فصل

تا این‌جا همه‌ی کارت روی یکی دو host بوده : یک image، یک dump حافظه، یک host مظنون.
در یک حادثه‌ی واقعی سؤال اول مدیر این نیست که «روی این host چه شد»؛ سؤال این است که «کجای دیگرِ شبکه هم آلوده است، و از کجا مطمئنی که همه را دیده‌ای؟»
این فصل همان جهش است : از forensics یک host به DFIR در مقیاس ده‌ها و صدها endpoint.
‏Velociraptor را در lab نصب می‌کنی (این فصل اضافه‌اش می‌کند)، با VQL روی همه‌ی host‌ها hunt می‌زنی، یک triage collection سبک از کل fleet می‌گیری، EVTX‌ها را با Hayabusa و Chainsaw پردازش می‌کنی، با plaso یک super timeline می‌سازی، و همه را در یک timeline واحد ادغام می‌کنی.
سناریوی پایانی دقیقاً همان چیزی است که یک مشتری می‌خرد : «یک host آلوده را می‌شناسیم. در کمتر از یک ساعت بگو کدام host‌های دیگر هم درگیرند.»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : دو ساعتی که به یک دقیقه می‌شد

ساعت 08:46 پنجشنبه، Tier 1 یک alert می‌بیند : rule ‏103420 روی WS02، یک beacon با `curl`.
‏verdict را می‌گیری : true positive. WS02 آلوده است.
سؤال بعدی مدیر همان سؤال همیشگی است : «فقط WS02؟»

روش junior : یکی‌یکی به host‌ها remote desktop می‌زند، Task Scheduler را باز می‌کند، دنبال task مشکوک می‌گردد، `netstat` می‌زند.
برای پنج host نیم‌روز می‌برد. برای پنجاه host غیرممکن است.
و بدتر : هر host ای که خاموش است یا به آن نرسیده، در ذهن junior بی‌صدا «تمیز» حساب می‌شود.

روش senior : یک query روی همه‌ی client‌های Velociraptor، یک بار. hash فایل WS02 را روی کل fleet می‌گردد. task با همان shape را روی همه فهرست می‌کند. ESTABLISHED connection به 10.10.99.0/24 را از همه می‌پرسد.
همان دو ساعت به چند دقیقه کوتاه می‌شود، و خروجی یک جدول است، نه یک حس.

تفاوت در ابزار نیست. در سؤال است : junior می‌پرسد «این host چه دارد؟»، senior می‌پرسد «کدام host‌ها این را دارند، و کدام‌ها را هنوز نپرسیده‌ام؟»
این فصل همان سؤال دوم را به یک روش قابل‌تکرار تبدیل می‌کند.

### 2.2 scoping سازمانی : سه سؤال که هم‌زمان باز می‌مانند

‏enterprise scoping یعنی در هر لحظه بتوانی به این سه سؤال جواب بدهی :

| سؤال | جواب بد (junior) | جواب خوب (senior) |
|---|---|---|
| کدام host‌ها affected، کدام clear، کدام unknown؟ | «بقیه احتمالاً سالم‌اند» | یک ماتریس : هر host دقیقاً یکی از سه حالت، و host بدون بررسی = unknown، نه clear |
| کدام IOC هنوز open است؟ | «hash را روی همه گشتم» | ‏IOC ای که روی همه‌ی fleet sweep نشده هنوز open است، حتی اگر روی چند host clear شده باشد |
| شاهد هر verdict چیست؟ | «گشتم نبود» | برای هر host : کدام ابزار، کدام hunt، کدام flow. قابل‌تکرار و قابل‌دفاع |

‏«unknown، نه clear» قلب این فصل است.
‏«پیدا نشد» دو معنی کاملاً متفاوت دارد : یا نگاه کردی و نبود (clear)، یا اصلاً نگاه نکردی (unknown).
یک host خاموش، یک client که offline است، یا یک hunt که هنوز تمام نشده، همه unknown‌اند.
اسکریپت `L3-04-scope-matrix.py` دقیقاً برای همین است : host ای که در fleet هست ولی هیچ رکوردی ندارد را unknown نشان می‌دهد، نه clear.

```mermaid
flowchart TB
  S["یک host آلوده (WS02)<br/>یک IOC اولیه"] --> P["pivot : IOC را روی کل fleet بپرس"]
  P --> M{"برای هر host"}
  M -->|"IOC پیدا شد"| A["affected"]
  M -->|"نگاه کردم، نبود"| C["clear"]
  M -->|"نرسیدم / offline / hunt تمام نشد"| U["unknown"]
  A --> NEW["IOC تازه از این host<br/>(فایل دوم، دامنه، حساب)"]
  NEW --> P
  U --> P
```

حلقه تا وقتی می‌چرخد که هیچ host ای unknown نماند و هیچ IOC ای open نباشد.

### 2.3 چرا Velociraptor

برای این کار سه خانواده ابزار داری :

| گزینه | چطور کار می‌کند | مزیت | عیب در این کار |
|---|---|---|---|
| ‏دستی (RDP/SSH) | آدم به هر host می‌رود | هیچ زیرساختی نمی‌خواهد | مقیاس‌ناپذیر، host خاموش گم می‌شود، تکرارناپذیر |
| ‏SIEM (Wazuh) | ‏query روی داده‌ای که از قبل جمع شده | سریع، تاریخی | فقط چیزی که agent از قبل فرستاده. فایل روی دیسک، task فعلی، registry خام را ندارد |
| ‏EDR تجاری (CrowdStrike، Defender for Endpoint، …) | ‏telemetry و live response متمرکز | کامل و پشتیبانی‌شده | پولی، cloud، در lab و در پروژه‌ی کم‌بودجه در دسترس نیست |
| ‏Velociraptor | ‏agent سبک + زبان query ‏(VQL) که زنده روی host اجرا می‌شود | ‏open source، live، روی کل fleet، همان لحظه | خودت باید نگهش داری؛ live response است، نه EDR کامل با prevention |

‏Velociraptor مکمل SIEM است، نه جایگزینش.
‏SIEM می‌گوید «در گذشته چه رسید». Velociraptor می‌گوید «همین الان روی دیسک و در حافظه‌ی این host چه هست».
در scoping هر دو را می‌پرسی و مقایسه می‌کنی : اگر SIEM ساکت است ولی Velociraptor فایل را روی host می‌بیند، یعنی یک شکاف telemetry داری که خودش یک یافته است.

نکته‌ی L2-02 را این‌جا به‌کار می‌بندیم : Velociraptor ‏open source است و با parser ‏NTFS خودش `$MFT` و `$J` را خام می‌خواند، پس برای کار مشتری بدون هزینه‌ی license همان راهی است که در L2-02 معرفی شد. مقابلش KAPE است که license‌اش را در بخش 2.6 می‌بینی.

### 2.4 معماری Velociraptor : server، client، VQL

سه جزء :

- ‏server : روی VR01. دو کار می‌کند : یک frontend که client‌ها به آن وصل می‌شوند (پیش‌فرض TCP 8000)، و یک GUI که تحلیل‌گر با آن کار می‌کند (پیش‌فرض روی 127.0.0.1:8889، یعنی فقط از خود server؛ از بیرون با SSH tunnel).
- ‏client : یک agent سبک روی هر endpoint. به frontend وصل می‌ماند و منتظر collection می‌شود. روی ویندوز سرویسی به نام `Velociraptor` است، زیر `C:\Program Files\Velociraptor\`.
- ‏VQL ‏(Velociraptor Query Language) : زبانی شبیه SQL که artifact‌ها با آن نوشته می‌شوند. هر «artifact» یک یا چند query است که یک چیز را جمع می‌کند (فهرست task، فایل‌های یک glob، netstat، …).

```mermaid
flowchart LR
  subgraph VR["VR01 10.10.10.45 (تازه)"]
    FE["frontend<br/>TCP 8000"]
    GUI["GUI<br/>127.0.0.1:8889"]
    DS["datastore<br/>/opt/velociraptor"]
  end
  subgraph CL["client‌ها"]
    DC["DC01"]; W1["WS01"]; W2["WS02"]; LX["SRV-LNX01"]; AN["ANL01"]
  end
  DC -->|"8000/tcp"| FE
  W1 --> FE
  W2 --> FE
  LX --> FE
  AN --> FE
  FE --- DS
  ANALYST["تحلیل‌گر"] -->|"ssh -L 8889"| GUI
```

دو مفهوم اجرا :

- ‏collection : یک artifact را روی یک client اجرا می‌کنی. برای وقتی یک host را عمیق نگاه می‌کنی.
- ‏hunt : یک artifact را روی گروهی از client‌ها (یا همه) هم‌زمان اجرا می‌کنی. قلب scoping. نکته‌ی مهم : hunt به client‌هایی که بعداً online می‌شوند هم می‌رسد، تا وقتی hunt باز است (پیش‌فرض یک هفته). یعنی host خاموشِ الان، فردا که روشن شد خودش collection را می‌گیرد. هر client یک hunt را فقط یک بار می‌گیرد.

### 2.5 VQL در یک نگاه

‏VQL را مثل SQL بخوان، با `SELECT ... FROM plugin(args) WHERE ...`.
«جدول»‌ها plugin هستند که زنده روی host اجرا می‌شوند. چند تا که در این فصل به‌کار می‌روند :

| ساختار | کار | مثال |
|---|---|---|
| `SELECT a, b FROM glob(globs=...)` | فایل‌ها بر پایه‌ی glob | `SELECT OSPath, Size FROM glob(globs="C:/Users/*/AppData/**/*.cmd")` |
| `hash(path=...)` | ‏hash یک فایل | `SELECT OSPath, hash(path=OSPath).SHA256 FROM glob(...)` |
| `info()` | اطلاعات host (OS، hostname) | `SELECT OS, Hostname FROM info()` |
| `source(artifact=..., source=...)` | خواندن نتیجه‌ی یک artifact جمع‌شده | در notebook |
| `hunt_results(hunt_id=..., artifact=...)` | نتیجه‌ی یک کل hunt | `SELECT * FROM hunt_results(hunt_id="H.123", artifact="Generic.Client.Info")` |
| `LET x = SELECT ...` | متغیر (subquery) | برای زنجیره کردن query‌ها |

یک قاعده‌ی مهم VQL که با SQL فرق دارد : `<=` یک subquery را یک بار اجرا و materialize می‌کند (eager)، `=` آن را lazy نگه می‌دارد. در hash sweep ما لیست hash را با `<=` یک بار می‌خوانیم، بعد هر فایل را با آن مقایسه می‌کنیم. فایل `L3-04-artifact-hash-sweep.yaml` همین الگوست.

`source()` دو پارامتر کلیدی دارد : `artifact` (نام artifact) و `source` (اگر artifact چند source دارد، نام یکی). این را در بخش 10.4 به‌عنوان نکته‌ی نسخه‌ای علامت زده‌ام چون دقیقِ نام ستون‌ها بین نسخه‌ها عوض می‌شود.

### 2.6 triage collection : چرا همه چیز را جمع نمی‌کنیم

وسوسه‌ی junior : «از هر host یک image کامل بگیریم تا چیزی از دست نرود.»
در مقیاس، این خودکشی است : یک image ‏256 GB در هر host، ضرب در پنجاه host، در یک ساعت از شبکه رد نمی‌شود و در هیچ دیسکی جا نمی‌شود.

‏triage یعنی فقط artifact‌هایی که به سؤال «چه اجرا شد، کی، با کدام کاربر، از کجا» جواب می‌دهند :
‏Event logs، scheduled tasks، Prefetch، Amcache/Shimcache، registry hive‌های کلیدی، و در لینوکس cron، authorized_keys و auth.log.
این‌قدر کوچک است که از کل fleet با هم جمع می‌شود.
فایل `L3-04-collector-spec.yaml` فهرست triage این فصل است.

در Velociraptor دو راه :

- ‏hunt از artifact‌های triage روی client‌های online. سریع‌ترین راه وقتی server و client‌ها بالا هستند.
- ‏offline collector : یک exe که artifact‌های انتخابی را بدون server جمع می‌کند و در یک zip می‌ریزد. برای host ای که agent ندارد، یا شبکه‌اش به server نمی‌رسد (مثلاً یک سرور در شعبه). در GUI از `Server.Utils.CreateCollector` ساخته می‌شود.

**‏license ‏KAPE (مهم برای کار تجاری)** : KAPE ابزار رایج triage است، ولی license‌اش محدودیت دارد.
طبق صفحه‌های Kroll، KAPE برای استفاده‌ی دولتی، آموزشی/پژوهشی و «داخلی شرکت» رایگان است، اما برای استفاده روی شبکه‌ی یک **third-party** و/یا به‌عنوان بخشی از یک **engagement پولی**، یک **Enterprise License** لازم دارد.
یعنی در پروژه‌ی مشتری یا باید آن license را بخری، یا از Velociraptor استفاده کنی که open source ‏(Apache-2.0) است و این محدودیت را ندارد. artifact ‏`Windows.Triage.Targets` در Velociraptor همان کار target‌های KAPE را می‌کند.
این lab و این handbook به همین دلیل Velociraptor را انتخاب می‌کنند. شرایط دقیق KAPE را قبل از هر استفاده‌ی تجاری از Kroll چک کن (بخش 10.3).
نکته‌ی نسخه‌ای : artifact داخلی `Windows.KapeFiles.Targets` حدود نسخه‌ی 0.75 از مجموعه‌ی built-in بیرون رفت و به پروژه‌ی جدای Velociraptor Triage Artifacts منتقل شد با نام `Windows.Triage.Targets`. نام را در نسخه‌ی خودت چک کن (بخش 10.4).

### 2.7 EVTX در مقیاس : Hayabusa و Chainsaw

وقتی triage را جمع کردی، ده‌ها فایل `.evtx` داری. باز کردن دستی‌شان در Event Viewer شوخی است.
دو ابزار سریع که Sigma را روی EVTX اجرا می‌کنند :

| ابزار | کار | نقطه‌ی قوت |
|---|---|---|
| ‏Hayabusa | ‏EVTX را با مجموعه‌ی rule خودش (Sigma و فرمت خودش) اسکن می‌کند و یک timeline می‌دهد | سریع، rule‌های زیاد و نگهداری‌شده، خروجی timeline آماده |
| ‏Chainsaw | ‏EVTX را با rule‌های Sigma و mapping می‌گردد، و `search` برای عبارت دلخواه | انعطاف Sigma مستقیم، `search` با regex و عبارت tau |

هر دو را روی ANL01 (ماشین تحلیل، نه host قربانی) اجرا می‌کنی. اسکریپت `L3-04-run-hayabusa.sh` هر دو را اجرا و خروجی CSV می‌دهد.

**نکته‌ی نسخه‌ای مهم Hayabusa** : از نسخه‌ی 4.0 دو دستور قدیمی `csv-timeline` و `json-timeline` در یک دستور `dfir-timeline` ادغام شدند. نوع خروجی با `-t` تعیین می‌شود (`csv` پیش‌فرض، `json`، `jsonl`).
همچنین از 4.0 : flag ‏`-t` که قبلاً مخفف `--threads` بود حالا `--output-type` است (برای thread از `--threads` استفاده کن)، و `-U`/`--utc` با حرف کوچک نوشته می‌شود.
نکته‌ای که زیاد اشتباه می‌شود : خروجی پیش‌فرض Hayabusa به وقت **local** است، نه UTC. برای timeline که با بقیه ادغام می‌شود حتماً `-U` بزن، وگرنه یک شیفت ساعت وارد می‌کنی. نسخه‌ی این فصل 4.5.2 است. اگر نسخه‌ات زیر 4.0 است، دستور `csv-timeline` را استفاده کن.

### 2.8 super timeline با plaso

‏Hayabusa فقط Event log را می‌بیند. گاهی باید همه‌ی زمان‌های یک دیسک را کنار هم بگذاری : فایل‌ها (MFT)، registry، Prefetch، browser، lnk، همه با هم.
این super timeline است، و ابزارش plaso است (`log2timeline.py` برای جمع‌آوری، `psort.py` برای مرتب‌سازی و فیلتر).

قاعده‌ها :

- ‏`log2timeline.py --storage-file out.plaso <source>` همه‌ی parser‌ها را روی یک image یا یک پوشه اجرا می‌کند و در یک فایل `.plaso` می‌ریزد.
- ‏`psort.py -o dynamic -w timeline.csv out.plaso` آن را به CSV مرتب‌شده تبدیل می‌کند. خروجی پیش‌فرض `dynamic` است و UTC. منطقه‌ی زمانی خروجی را با `--output-time-zone` عوض می‌کنی.
- ‏super timeline میلیون‌ها ردیف می‌دهد. بدون فیلتر بی‌فایده است. با عبارت filter مثل `"date > '2027-06-17 08:00:00' and date < '2027-06-17 11:00:00'"` پنجره را تنگ کن.

نسخه‌ی plaso این فصل 20261027 است. اجرا را با Docker (`log2timeline/plaso`) هم می‌شود انجام داد تا وابستگی‌ها را روی ANL01 نریزی.
‏super timeline گران است : زمان و دیسک می‌برد. آن را برای host‌هایی نگه دار که affected شدند و باید دقیقِ توالی را بفهمی، نه برای کل fleet.

### 2.9 ادغام در یک timeline واحد

حالا چند خروجی داری با فرمت‌های مختلف : Hayabusa CSV، Chainsaw CSV، plaso CSV، و export از notebook‌های Velociraptor.
هر کدام نام ستون و شکل زمان خودش را دارد. اسکریپت `L3-04-merge-timeline.py` همه را به یک CSV نرمال با ستون‌های `utc, host, source_tool, kind, detail, extra` تبدیل و بر پایه‌ی UTC مرتب می‌کند.
این دقیقاً همان قاعده‌ی BASE-04 است : اسکریپت را برای چسباندن ابزارهای جاافتاده بنویس، نه برای رقابت با آن‌ها. parse ‏EVTX کار Hayabusa است؛ نرمال‌کردن ساعت و ادغام کار اسکریپت کوچک توست.
بزرگ‌ترین تله این‌جاست و در بخش 5 برمی‌گردد : اگر یک ابزار وقت local نوشت و تو UTC فرض کردی، یک شیفت یک‌ساعته وارد می‌کنی که یا یک علت‌ومعلول جعلی می‌سازد یا یک واقعی را پنهان می‌کند. اسکریپت `--assume-tz` دارد تا این را صریح کنی.

### 2.10 pivot از یک IOC به همه‌ی host‌ها

‏pivot یعنی از یک شاهد روی یک host، به یک query روی همه‌ی host‌ها.
‏L1-06 ‏Pyramid of Pain را گفت : hash و IP پایین هرم‌اند (مهاجم راحت عوضشان می‌کند)، TTP و ابزار بالا.
در scoping هر دو را استفاده می‌کنی، ولی حدشان را بدان :

- ‏pivot با hash (hash sweep) : فقط کپی byte-identical را می‌گیرد. یک بایت فرق، یا line ending متفاوت (CRLF در `.cmd` ویندوز در برابر LF در `.sh` لینوکس)، hash را عوض می‌کند. پس hash از WS02 ‏WS01 را پیدا می‌کند (کپی عین هم) ولی SRV-LNX01 را نه.
- ‏pivot با الگو (YARA، نام task، user-agent، دامنه) : یک پله بالاتر هرم. همان beacon در دو نوع ویندوزی و لینوکسی string‌های مشترک دارد (`sync.l304lab.test`، `DeviceSync/2.1`)، پس YARA هر دو را می‌گیرد. فایل `L3-04-devsync.yar`.
- ‏pivot با رفتار (task هر ۱۰ دقیقه، ESTABLISHED به 10.10.99.0/24) : بالاترین. حتی اگر مهاجم فایل را عوض کند، رفتار می‌ماند.

درس عملی : از پایین هرم شروع کن چون ارزان است، ولی هیچ‌وقت به آن اکتفا نکن. یک IOC تا وقتی با بالاترین پله‌ی ممکن روی **کل** fleet چک نشده، open است.

## 3. SOC in Action

این بخش Velociraptor را نصب می‌کند و سه hunt روی کل fleet می‌زند، EVTX را با Hayabusa پردازش و در یک timeline ادغام می‌کند.
فرض : lab فصل L1-03 بالاست و سالم (health check سبز). ANL01 از L2-05 هست.

### 3.1 توپولوژی این فصل

```mermaid
flowchart TB
  subgraph LAN["corp.internal LAN 10.10.10.0/24"]
    DC["DC01 10.10.10.10<br/>client"]
    W1["WS01 10.10.10.21<br/>client"]
    W2["WS02 10.10.10.22<br/>client"]
    LX["SRV-LNX01 10.10.10.30<br/>client"]
    AN["ANL01 10.10.10.40<br/>client + Hayabusa/Chainsaw/plaso"]
    VR["VR01 10.10.10.45 (تازه)<br/>Velociraptor server"]
    WZ["wazuh 10.10.10.50"]
    SO["so01 10.10.10.60"]
  end
  MT["MikroTik 10.10.10.1 / 10.10.99.1"] --- LAN
  MT --- K["Kali 10.10.99.5<br/>lab-sink"]
  LAN -. "SPAN" .-> SO
  DC & W1 & W2 & LX & AN -->|"8000/tcp"| VR
```

ماشین‌هایی که این فصل استفاده می‌کند : DC01، WS01، WS02، SRV-LNX01، ANL01، VR01 (تازه)، wazuh، so01، MikroTik، Kali. EX01 فقط در ماتریس scope به‌عنوان یک host که باید چک شود می‌آید.

### 3.2 آماده‌سازی و snapshot

اول snapshot. توجه : اسکریپت `L1-03-pve-snapshots.sh` فقط VM‌های L1-03 را می‌شناسد (ID‌های 100 تا 199 در جدول ثابتش). ANL01 (140) و VR01 (145) در آن نیستند، پس snapshot آن‌ها را مستقیم بگیر :

```bash
# روی Proxmox host، root
bash /root/L1-03/L1-03-pve-snapshots.sh shutdown-all
qm shutdown 140 --timeout 180; qm shutdown 145 --timeout 180
bash /root/L1-03/L1-03-pve-snapshots.sh snapshot pre_L304_20270614 "before L3-04 Velociraptor + scenario"
qm snapshot 140 pre_L304_20270614 --description "ANL01"; qm snapshot 145 pre_L304_20270614 --description "VR01"
bash /root/L1-03/L1-03-pve-snapshots.sh start-all; qm start 140; qm start 145
```

> ‏**افزوده (بخش 10)** : بهتر است اسکریپت snapshot فصل L1-03 را طوری تعمیم بدهی که host‌های تازه را از as-built بخواند. این فصل آن را عوض نمی‌کند (قاعده‌ی «پوشه‌های فصل‌های دیگر را دست نزن»)، فقط در بخش 10 ثبتش می‌کند.

ماشین VR01 را مثل SRV-LNX01 در L1-03 بساز : Ubuntu Server 24.04، آدرس ثابت 10.10.10.45/24، gateway 10.10.10.1، DNS 10.10.10.10، hostname `vr01`، و رکورد A روی DC01 :

```powershell
# DC01
Add-DnsServerResourceRecordA -ZoneName corp.internal -Name vr01 -IPv4Address 10.10.10.45
```

### 3.3 نصب Velociraptor server روی VR01

نسخه‌ی باینری را روی ماشینی که اینترنت دارد از صفحه‌ی release ‏GitHub ‏Velocidex/velociraptor بگیر (نسخه‌ی این فصل 0.77.4)، SHA256 را از همان صفحه بردار، و با scp به VR01 کپی کن. بعد :

```bash
# VR01، root (sudo -i). اسکریپت قبل از هر کار hash را چک می‌کند.
bash /root/L3-04/L3-04-install-vr01.sh /root/velociraptor-v0.77.4-linux-amd64 <sha256-from-release-page>
```

اسکریپت `L3-04-install-vr01.sh` این کارها را می‌کند : guard (hostname و آدرس و hash)، نصب باینری در `/usr/local/bin/velociraptor`، اجرای wizard تعاملی `config generate -i` (فقط اگر config نباشد)، چک کردن مقدارهای کلیدی config، ساخت و نصب بسته‌ی Debian ‏server، فعال‌کردن سرویس `velociraptor_server`، و firewall ‏host.

پاسخ‌هایی که این فصل به wizard می‌دهد (اسکریپت هم چاپشان می‌کند) :

| سؤال wizard | پاسخ این فصل |
|---|---|
| ‏OS of the server | Linux |
| ‏Deployment type | ‏Self Signed SSL |
| ‏datastore path | `/opt/velociraptor` |
| ‏frontend DNS name | `vr01.corp.internal` |
| ‏frontend port (client‌ها) | 8000 |
| ‏GUI port | 8889 (به 127.0.0.1 ‏bind بماند) |
| ‏GUI admin user | `vr.admin` (password از vault ‏SOC-LAB) |

> نام دقیق و ترتیب سؤال‌های wizard بین نسخه‌ها فرق می‌کند. هر سؤالی که در جدول نیست را روی پیش‌فرض بگذار و در as-built یادداشت کن (بخش 10.4).

تأیید :

```bash
systemctl is-active velociraptor_server
ss -tlnp | grep -E ':(8000|8889) '
```

خروجی نمونه :

```text
active
LISTEN 0 4096   0.0.0.0:8000      0.0.0.0:*   users:(("velociraptor",pid=1512,fd=11))
LISTEN 0 4096   127.0.0.1:8889    0.0.0.0:*   users:(("velociraptor",pid=1512,fd=13))
```

- ‏8000 روی `0.0.0.0` : client‌ها از LAN وصل می‌شوند.
- ‏8889 روی `127.0.0.1` : GUI فقط از خود VR01. درست همین است. از workstation با tunnel :

```bash
ssh -L 8889:127.0.0.1:8889 you@vr01.corp.internal
# بعد در مرورگر : https://127.0.0.1:8889/
```

کاربر GUI دوم (مثلاً b.tehrani در نقش investigator) :

```bash
sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml user add b.tehrani --role investigator
systemctl restart velociraptor_server    # تغییر user از CLI بعد از restart اثر می‌کند (مستندات)
```

> نام نقش‌ها (`administrator`، `investigator`، `analyst`، `reader`، …) را با `velociraptor user add --help` در نسخه‌ی خودت چک کن؛ صفحه‌ی مستندات CLI نقش‌ها را فهرست نمی‌کند (بخش 10.4).

**امنیت server** : فایل `server.config.yaml` کلید خصوصی CA و کلید frontend را دارد. هر کس آن را بگیرد می‌تواند خودش را جای server بزند یا client جعلی بسازد. روی VR01 با دسترسی 600 بماند و یک کپی در vault ‏SOC-LAB، جای دیگری نه.
همچنین attacker segment : MikroTik از قبل .50 و .60 را از attacker بسته. VR01 روی .45 است و به‌طور پیش‌فرض بسته نیست، ولی ufw روی خود VR01 فقط از 10.10.10.0/24 اجازه می‌دهد پس Kali به آن نمی‌رسد. برای defense-in-depth یک drop هم روی MikroTik اضافه کن (بخش 10، مثل .50 و .60).

### 3.4 نصب client روی endpoint‌ها

‏MSI ویندوز را یک بار روی VR01 با client config ساخته و repack می‌کنی، بعد به share ‏`\\DC01\Deploy$\` (همان share ‏Sysmon در L1-03، نوشتن فقط Domain Admins) کپی می‌کنی :

```bash
# VR01 : استخراج client config و ساخت MSI حاوی آن
velociraptor --config /root/vr-build/server.config.yaml config client > /root/vr-build/client.config.yaml
velociraptor config repack --msi velociraptor-v0.77.4-windows-amd64.msi /root/vr-build/client.config.yaml velociraptor-corp-0.77.4.msi
sha256sum velociraptor-corp-0.77.4.msi     # به manifest.sha256 در share بنویس
```

> شکل دقیق دستور repack بین نسخه‌ها کمی فرق دارد؛ اگر `config repack` در نسخه‌ات نبود، در GUI از artifact ‏`Server.Utils.CreateMSI` استفاده کن که همین کار را می‌کند (بخش 10.4).

روی DC01، WS01، WS02 با PowerShell ‏admin :

```powershell
.\L3-04-Install-VelociraptorClient.ps1 `
  -MsiPath \\DC01\Deploy$\Velociraptor\velociraptor-corp-0.77.4.msi `
  -ExpectedSha256 <hash>
```

اسکریپت `L3-04-Install-VelociraptorClient.ps1` قبل از نصب reachability به `vr01.corp.internal:8000` را چک می‌کند (یک client که به frontend نمی‌رسد بی‌صدا در هر hunt غایب است)، نصب می‌کند، سرویس `Velociraptor` را تأیید می‌کند، session ‏established به 10.10.10.45:8000 را می‌بیند، و یک event ‏Application با source ‏`L304VRDeploy` (ID ‏100 ‏OK، 101 ‏FAIL) می‌نویسد که agent ‏Wazuh از قبل می‌فرستد. پس خودِ استقرار در SIEM دیده می‌شود (rule‌های 103400 و 103401).

روی SRV-LNX01 و ANL01 (client لینوکس، از بسته‌ی Debian که روی VR01 ساخته‌ای) :

```bash
# VR01 : بسته‌ی client لینوکس
velociraptor debian client --config /root/vr-build/client.config.yaml
# روی هر host لینوکس، بعد از scp بسته و hash :
bash L3-04-install-vr-client-linux.sh /root/velociraptor_client_0.77.4_amd64.deb <sha256>
```

تأیید کل fleet در GUI : صفحه‌ی `Clients` باید پنج client ‏online نشان دهد. یا با VQL در یک notebook :

```sql
SELECT Hostname, OS, last_seen_at FROM clients() ORDER BY OS
```

خروجی نمونه :

```text
Hostname     OS       last_seen_at
ANL01        linux    2027-06-14T11:02:13Z
SRV-LNX01    linux    2027-06-14T11:02:09Z
DC01         windows  2027-06-14T11:01:58Z
WS01         windows  2027-06-14T11:02:01Z
WS02         windows  2027-06-14T11:02:04Z
```

پنج client. اگر یکی نیست، اول `L304VRDeploy` ‏FAIL را در Wazuh بگرد (rule ‏103401)، بعد reachability و ufw روی VR01.

### 3.5 Hunt 1 : fleet inventory (چه کسی اصلاً online است؟)

قبل از هر scoping، باید بدانی fleet چند host دارد و کدام online است. host خاموش = unknown، نه clear.
در GUI : `Hunt Manager` ‏> ‏`New Hunt`، artifact ‏`Generic.Client.Info`، شرح، expiry یک هفته، بدون label (همه). بعد `Start` (hunt‌ها پیش‌فرض Paused ساخته می‌شوند).

وقتی تمام شد، در یک notebook نتیجه را جمع کن (از `L3-04-hunt-pack.vql` بند 1) :

```sql
SELECT Hostname, OS, Platform, PlatformVersion, Fqdn, Labels
FROM hunt_results(hunt_id="H.C1D2E3F4", artifact="Generic.Client.Info", source="BasicInformation")
ORDER BY OS, Hostname
```

خروجی نمونه :

```text
Hostname    OS       Platform  PlatformVersion  Fqdn                   Labels
ANL01       linux    Ubuntu    24.04            anl01.corp.internal    -
SRV-LNX01   linux    Ubuntu    24.04            srv-lnx01.corp.internal -
DC01        windows  Windows   2022             dc01.corp.internal     -
WS01        windows  Windows   11 24H2          ws01.corp.internal     -
WS02        windows  Windows   11 24H2          ws02.corp.internal     -
```

این fleet توست. EX01 را Velociraptor client ندارد (این فصل رویش نصب نکرد)، پس در scope به‌عنوان یک host که باید با روش دیگر (SIEM، یا نصب بعدی client) چک شود باقی می‌ماند. همین حالا آن را unknown ثبت کن، نه clear.

### 3.6 Hunt 2 و 3 : hash sweep و task sweep روی کل fleet

برای تمرین، همان beacon سناریوی بخش 4 را روی WS02 و WS01 با `L3-04-Invoke-IncidentSeed.ps1 -Part Plant` می‌کاری (بخش 4 جزئیات را دارد)، بعد این دو hunt را می‌زنی تا روش را ببینی.

**hash sweep** : artifact ‏`Custom.Lab.Generic.HashSweep` (فایل `L3-04-artifact-hash-sweep.yaml`) را import کن (در GUI : `Artifacts` ‏> ‏`Add an Artifact`، paste). این artifact به‌جای hash کردن همه چیز، فقط فایل‌هایی را برمی‌گرداند که SHA256‌شان در لیست توست، با label هر کدام. یک hunt از آن روی همه بساز، پارامتر `HashList` را با hash فایل WS02 پر کن.

نتیجه در notebook (بند 2 از `L3-04-hunt-pack.vql`) :

```sql
SELECT source(field="ClientId") AS ClientId, Fqdn, OSPath, SHA256, Label, Size, Mtime
FROM hunt_results(hunt_id="H.A1B2C3", artifact="Custom.Lab.Generic.HashSweep")
ORDER BY Fqdn
```

خروجی نمونه :

```text
ClientId       Fqdn                     OSPath                                            SHA256      Label                         Mtime
C.3f9a...2b   ws01.corp.internal       C:\Users\...\AppData\Local\DeviceSync\devsync.cmd 5d3f8a1c... devsync.cmd from WS02 (T-2141) 2027-06-17T09:14:02Z
C.7c1d...8e   ws02.corp.internal       C:\Users\...\AppData\Local\DeviceSync\devsync.cmd 5d3f8a1c... devsync.cmd from WS02 (T-2141) 2027-06-17T08:52:40Z
```

دو hit : WS02 (خودش) و WS01. DC01، SRV-LNX01 و ANL01 در نتیجه نیستند.
این‌جا دقیقاً تله است : «نبودن در نتیجه» یعنی hash روی آن‌ها نبود، **به شرط این‌که hunt رویشان اجرا شده باشد**. در ماتریس scope، DC01/ANL01 که hunt رویشان تمام شده = clear برای این hash؛ SRV-LNX01 که لینوکس است و فایل ویندوزی را ندارد هم clear برای **این** hash، ولی برای beacon هنوز unknown چون نوع لینوکسی hash دیگری دارد (بخش 2.10).

**task sweep** : artifact ‏`Windows.System.TaskScheduler` را روی همه‌ی ویندوزها hunt کن، بعد در notebook به shape سناریو فیلتر کن (بند 3) :

```sql
SELECT ClientId, TaskName, Command, Arguments, UserId, RegistrationTime
FROM hunt_results(hunt_id="H.D4E5F6", artifact="Windows.System.TaskScheduler")
WHERE Command =~ "(?i)devsync|\\\\programdata\\\\|\\\\users\\\\|\\\\appdata\\\\"
   OR Arguments =~ "(?i)devsync|l304lab\\.test"
ORDER BY RegistrationTime
```

```text
ClientId     TaskName            Command                                                      UserId  RegistrationTime
C.7c1d...8e  \DeviceSyncHealth   C:\Users\...\AppData\Local\DeviceSync\devsync.cmd            SYSTEM  2027-06-17T08:52:41Z
C.3f9a...2b  \DeviceSyncHealth   C:\Users\...\AppData\Local\DeviceSync\devsync.cmd            SYSTEM  2027-06-17T09:14:03Z
```

همان دو host. توجه به `RegistrationTime` : WS02 اول (08:52)، WS01 بعد (09:14). همین ترتیب در timeline بخش 3.7 دوباره دیده می‌شود و جهت حرکت (WS02 → WS01) را تأیید می‌کند.

**YARA sweep (برای نوع لینوکسی که hash می‌رود)** : artifact ‏`Generic.Detection.Yara.Glob` را با محتوای `L3-04-devsync.yar` و `PathGlob = /home/**/devsync*` روی client‌های لینوکسی hunt کن. چون YARA روی string است نه byte، نوع لینوکسی را هم می‌گیرد :

```text
ClientId     OSPath                                      Rule                          Mtime
C.9b2e...4a  /home/deploy/.config/devsync/devsync.sh     L304_DeviceSync_Beacon_Script 2027-06-17T09:41:55Z
```

‏SRV-LNX01 از unknown به affected رفت، با شاهدی که hash sweep نمی‌توانست بدهد.

### 3.7 پردازش EVTX با Hayabusa و ساخت timeline واحد

وقتی یک host را affected تشخیص دادی و باید دقیقِ توالی را بفهمی، EVTX‌اش را جمع و پردازش می‌کنی.
در Velociraptor یک collection از `Windows.Triage.Targets` (گروه EventLogs) روی WS02 بگیر، zip را از tab ‏`Uploaded Files` دانلود و روی ANL01 باز کن. بعد :

```bash
# ANL01، پوشه‌ای که هر host یک subfolder از .evtx دارد
bash L3-04-run-hayabusa.sh ./evtx-collected ./l304-out
```

اسکریپت `L3-04-run-hayabusa.sh` برای هر host یک CSV می‌سازد با `hayabusa dfir-timeline -d <dir> -o <csv> -t csv -U -w -p standard -C` (و اگر نسخه زیر 4.0 بود، `csv-timeline`). دقت کن `-U` حتماً باشد وگرنه وقت local می‌شود.

ستون‌های profile ‏standard ‏Hayabusa : `Timestamp, Computer, Channel, EventID, Level, RecordID, RuleTitle, Details, ExtraFieldInfo, RuleID`.
نمونه (چند ردیف مهم WS02) :

```text
Timestamp                 Computer  Channel   EventID  Level  RuleTitle                              Details
2027-06-17T08:52:40Z      WS02      Security  4688     med    Proc Exec                              cmd.exe ... devsync.cmd
2027-06-17T08:52:41Z      WS02      Security  4698     high   Scheduled Task Created                 \DeviceSyncHealth -> devsync.cmd
2027-06-17T08:52:55Z      WS02      Sysmon    3        med    Network Connection                     curl.exe -> 10.10.99.5:443
```

‏Chainsaw را اسکریپت به‌عنوان نظر دوم با rule‌های Sigma اجرا می‌کند (`chainsaw hunt <dir> -s <sigma> --mapping mappings/sigma-event-logs-all.yml -r <rules> --csv --output <dir>`).

**super timeline با plaso** (فقط برای host داغ، این‌جا WS02) : اگر لازم شد همه‌ی زمان‌های دیسک را ببینی :

```bash
# ANL01 (یا با docker log2timeline/plaso)
log2timeline.py --storage-file ws02.plaso ./ws02-triage/
psort.py -o dynamic -w ws02-timeline.csv ws02.plaso \
  "date > '2027-06-17 08:00:00' and date < '2027-06-17 11:00:00'"
```

خروجی پیش‌فرض `dynamic` و UTC است. فیلتر پنجره را به صبح حادثه تنگ می‌کند تا از میلیون‌ها ردیف نجات پیدا کنی.

**ادغام** همه در یک timeline (بخش 2.9) :

```bash
python3 L3-04-merge-timeline.py \
  -i hayabusa:l304-out/*-hayabusa.csv \
  -i chainsaw:l304-out/chainsaw/*.csv \
  -i plaso:ws02-timeline.csv \
  --assume-tz UTC --from 2027-06-17T08:40:00Z --to 2027-06-17T10:00:00Z \
  -o l304-out/super-timeline.csv
```

خروجی نرمال‌شده (ستون‌های `utc, host, source_tool, kind, detail, extra`)، نمونه :

```text
utc                        host  source_tool   kind                        detail
2027-06-17T08:51:58.004Z   WS02  plaso         FILE/lnk                    Q2_Bonus_Policy.lnk opened (Downloads)
2027-06-17T08:52:40.120Z   WS02  hayabusa      med/Proc Exec               cmd.exe ... devsync.cmd
2027-06-17T08:52:41.300Z   WS02  hayabusa      high/Scheduled Task Created \DeviceSyncHealth -> devsync.cmd
2027-06-17T08:52:55.900Z   WS02  hayabusa      med/Network Connection      curl.exe -> 10.10.99.5:443
2027-06-17T09:14:03.550Z   WS01  hayabusa      high/Scheduled Task Created \DeviceSyncHealth -> devsync.cmd
2027-06-17T09:41:55.000Z   SRV-LNX01 velociraptor Custom.Lab.Linux.AuthLogSearch Accepted password for deploy from 10.10.10.22
```

یک timeline، چند ابزار، همه UTC، مرتب. حالا توالی روشن است : باز شدن lnk روی WS02، ساخت task، beacon، بعد WS01، بعد لینوکس.

> ‏**نکته‌ی ساعت (بخش 5 هم برمی‌گردد)** : اگر Hayabusa را بدون `-U` اجرا کرده بودی، سه ردیف WS02 سه ساعت‌ونیم جلو می‌افتادند (وقت تهران) و ردیف lnk از plaso (که UTC بود) بعد از beacon می‌نشست. آن‌وقت نتیجه می‌گرفتی beacon قبل از باز شدن فایل بوده، که بی‌معنی است. یک شیفت ساعت، یک علت‌ومعلول جعلی.

### 3.8 آزمون rule‌ها

rule‌های این فصل (`L3-04-wazuh-rules.xml`) را نصب و با logtest تست کن (L1-02 بخش 2.6) :

```bash
# wazuh، root
cp /root/L3-04/L3-04-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L3-04-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L3-04-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

برای هر rule یک event نمونه به `wazuh-logtest -v` بده و مطمئن شو همان rule (نه یک والد) match می‌کند و level درست است. parent‌های INFERRED (مثل 60009 برای event‌های L304VRDeploy و 80700 برای auditd لینوکس) را بخش 10.4 علامت زده؛ قبل از تکیه حتماً با event واقعی lab چک کن.

### 3.9 پاک‌سازی

- ‏seed‌ها را روی هر host با `-Part Remove` (ویندوز) و `remove` (لینوکس) بردار.
- زون DNS ‏`l304lab.test` را با `-Part Remove` روی DC01 حذف کن.
- اگر client‌های Velociraptor را فقط برای این فصل خواستی، نگه‌شان دار : از این‌جا به بعد lab یک ابزار live response دارد. در as-built ثبتشان کن.
- کل lab را به snapshot ‏`pre_L304_20270614` برنگردان مگر این‌که بخواهی نصب Velociraptor هم برود؛ اگر Velociraptor را نگه می‌داری، فقط seed‌ها را پاک کن و یک snapshot تازه `base_20270614_vr` بگیر.

## 4. سناریوی عملی : یک host آلوده را می‌شناسیم، بقیه را در یک ساعت پیدا کن

### 4.1 صورت مسئله

پنجشنبه 17 ژوئن 2027، 08:46 UTC.
‏Tier 1 ‏(s.karimi) یک alert را escalate می‌کند : rule ‏103420 روی WS02، beacon با `curl` و user-agent ‏`DeviceSync/2.1` به `sync.l304lab.test` که به 10.10.99.5 resolve می‌شود.
تو (Tier 3، incident lead) پرونده را می‌گیری. verdict اولیه : true positive، WS02 آلوده.
مدیر IT (در lab خودت در نقش مشتری) یک جمله می‌گوید :

> «ساعت 10 یک جلسه دارم. تا آن موقع می‌خواهم بدانم این فقط WS02 است یا بیشتر. اگر بیشتر است، کدام‌ها، و از کجا مطمئنی که همه را دیده‌ای.»

یعنی حدود یک ساعت و ربع. این دقیقاً خدمت «compromise assessment سریع» یا «scoping حادثه» است.

شاهد اولیه از WS02 (آن‌چه Tier 1 داد) :

| شاهد | مقدار |
|---|---|
| فایل | `C:\Users\s.rahimi\AppData\Local\DeviceSync\devsync.cmd` |
| ‏SHA256 | `5d3f8a1c...` (مقدار کامل از خروجی lab خودت) |
| ‏task | `\DeviceSyncHealth`، هر 10 دقیقه، اجرا با SYSTEM |
| ‏C2 | `sync.l304lab.test` → 10.10.99.5، پورت 443 |
| ‏user-agent | `DeviceSync/2.1 (+health)` |
| اولین beacon | 2027-06-17T08:52:55Z |

> **چطور این اثر در lab کاشته شد** : با `L3-04-Invoke-IncidentSeed.ps1` (trace-only) روی WS02 و WS01، و `L3-04-incident-seed-linux.sh` روی SRV-LNX01. این اسکریپت‌ها خودشان lateral movement نمی‌کنند؛ فقط اثر یک نفوذ را روی هر host می‌کارند. داستانِ «چطور مهاجم از WS02 به بقیه رسید» (یک `.lnk` با Mark-of-the-Web که s.rahimi باز کرد، credential از یک فایل یادداشت، کپی به WS01 با SMB، task از راه دور، و از آن‌جا ssh به SRV-LNX01) روایتِ سناریوست تا scoping معنا داشته باشد؛ ساختن خودِ آن زنجیره عمداً در این فصل نیست (بخش ایمنی بالای فصل). برای تمرین، اثرها همان‌اند.

### 4.2 خواسته‌ها

1. فهرست کامل host‌های affected، clear و unknown، با شاهد هر کدام.
2. زنجیره‌ی حمله با ATT&CK ID و ترتیب زمانی (یک timeline).
3. هر IOC تا وقتی روی کل fleet چک نشده open بماند؛ هیچ host خاموشی clear حساب نشود.
4. همه در حدود یک ساعت، با خروجی قابل‌دفاع، نه حس.

### 4.3 حل : ساعت را تکه‌تکه می‌کنیم

قاعده‌ی scoping زیر فشار زمان : از ارزان و گسترده شروع کن، بعد عمیق شو. و ledger را از دقیقه‌ی اول باز کن.

#### دقیقه 0-5 : ledger و fleet

فایل `L3-04-scope-findings-sample.csv` را باز کن (یا یکی مثل آن بساز) و WS02 را affected ثبت کن. fleet را از hunt ‏inventory (بخش 3.5) بگیر. host‌هایی که Velociraptor client ندارند (EX01) را unknown ثبت کن.

```bash
# ANL01
python3 L3-04-scope-matrix.py L3-04-scope-findings-sample.csv \
  --fleet DC01,WS01,WS02,SRV-LNX01,ANL01,EX01
```

خروجی نمونه در شروع (فقط WS02 شناخته) :

```text
# Scope matrix  (affected=1  unknown=5  clear=0  of 6 hosts)
  WS02        AFFECTED  <- devsync.cmd[file] via start of case
  DC01        UNKNOWN
  WS01        UNKNOWN
  SRV-LNX01   UNKNOWN
  ANL01       UNKNOWN
  EX01        UNKNOWN

# Open IOCs (found somewhere, not yet swept fleet-wide)
  [OPEN ] devsync.cmd 5d3f8a1c...   affected: WS02  unchecked: ANL01, DC01, EX01, SRV-LNX01, WS01
```

#### دقیقه 5-15 : pivot ارزان (hash و دامنه) روی کل fleet

دو pivot موازی :

- ‏hash sweep ‏(بخش 3.6) روی همه‌ی client‌های Velociraptor با `Custom.Lab.Generic.HashSweep`.
- ‏دامنه : در Security Onion بپرس چه کسی `sync.l304lab.test` یا 10.10.99.5 را دیده (Zeek، east-west که L1-03 ‏mirror می‌کند) :

```text
dns.query.name:"sync.l304lab.test" OR destination.ip:10.10.99.5 | groupby source.ip
```

خروجی Zeek نمونه :

```text
source.ip      count
10.10.10.22    58     (WS02)
10.10.10.21    20     (WS01)
10.10.10.30    9      (SRV-LNX01)
```

سه host دامنه را resolve یا به sink وصل شده‌اند. hash sweep ‏WS01 را هم (کپی عین هم) می‌دهد.
ثبت در ledger : WS01 affected (hash + task + dns)، SRV-LNX01 فعلاً affected بر پایه‌ی dns (شاهد شبکه)، DC01 و ANL01 و EX01 برای این hash اگر hunt تمامشان کرده clear، وگرنه unknown.

#### دقیقه 15-30 : pivot الگو (YARA، task، لینوکس)

- ‏task sweep ‏(بخش 3.6) : WS02 و WS01 با `\DeviceSyncHealth`. DC01 ندارد.
- ‏YARA sweep روی لینوکس : SRV-LNX01 با `devsync.sh` (نوع LF، hash دیگر) match می‌کند. حالا SRV-LNX01 شاهد host-level دارد، نه فقط شبکه.
- ‏auth.log لینوکس با artifact ‏`Custom.Lab.Linux.AuthLogSearch` : ببین چه کسی به SRV-LNX01 با کاربر `deploy` وصل شده. فیلتر IOC را روی 10.10.10.22 (WS02) بگذار :

```text
Stamp                 Result   Method    User    SrcIP         KeyFingerprint
2027-06-17T09:40:12Z  Accepted  password  deploy  10.10.10.22   -
```

ورود `deploy` از WS02 در 09:40 : این همان pivot از WS02 به لینوکس است (T1021.004، T1078.003). دقت کن این یک login با **password** است، نه key؛ در سناریو یعنی credential از جایی آمده (داستان : فایل یادداشت).

#### دقیقه 30-45 : DC01، و تمایز affected از failed-attempt

‏DC01 فایل و task و beacon ندارد. ولی باید نگاه کنی که **تلاش** شده یا نه. در Wazuh ‏(یا collection از `Windows.EventLogs.EvtxHunter` روی DC01) دنبال logon‌های شبکه‌ای از WS02 و WS01 و دسترسی ناموفق به `C$` بگرد :

```text
# Wazuh : 4624/4625 روی DC01 از WS02/WS01، و 5140/5145 share access
agent.name:DC01 AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.ipAddress:(10.10.10.21 OR 10.10.10.22)
```

اگر فقط logon موفق عادی و چند تلاش ناموفق `C$` می‌بینی (مهاجم با it.admin که روی DC01 admin نیست)، verdict ‏DC01 = clear، ولی با یادداشت : «تلاش lateral شد، موفق نبود». این تمایز مهم است : DC01 target بود ولی compromised نشد. در گزارش این را صریح بنویس، چون «DC01 clear» بدون توضیح یعنی «کسی سراغش نرفت»، که غلط است.

#### دقیقه 45-60 : بستن IOCها و timeline

ledger را دوباره بزن. حالا باید هیچ host ‏unknown نماند و هیچ IOC ‏open نباشد :

```bash
python3 L3-04-scope-matrix.py L3-04-scope-findings-sample.csv \
  --fleet DC01,WS01,WS02,SRV-LNX01,ANL01,EX01 --exit-nonzero-if-unknown
```

```text
# Scope matrix  (affected=3  unknown=0  clear=3  of 6 hosts)
  SRV-LNX01   AFFECTED  <- sync.l304lab.test[domain] via Zeek; devsync.sh[file] via YARA
  WS01        AFFECTED  <- devsync.cmd[file-sha256] via hash sweep; DeviceSyncHealth[task]
  WS02        AFFECTED  <- devsync.cmd[file-sha256] via start of case; sync...[domain] via Zeek
  ANL01       CLEAR
  DC01        CLEAR
  EX01        CLEAR

# Open IOCs (found somewhere, not yet swept fleet-wide)
  (none open)
```

سه host affected (WS02، WS01، SRV-LNX01)، سه clear (DC01 که target بود ولی compromised نشد، ANL01، EX01). هیچ host خاموش/نرسیده نمانده.
‏EX01 که Velociraptor client نداشت را چطور clear کردی؟ یا client نصب کردی و hunt زدی، یا با SIEM و Zeek تأیید کردی که هیچ beacon و هیچ فایل نداشته. هر کدام، شاهدش در ledger هست. اگر نتوانستی، باید unknown بماند، نه clear.

‏timeline نهایی (از `L3-04-merge-timeline.py`، بخش 3.7) زنجیره را نشان می‌دهد :

| UTC | host | رویداد | ATT&CK v20.1 |
|---|---|---|---|
| 08:51:58 | WS02 | باز شدن `Q2_Bonus_Policy.lnk` از Downloads (initial access، روایت) | T1566، T1204.002 |
| 08:52:40 | WS02 | `cmd.exe` → `devsync.cmd` | T1059.003 |
| 08:52:41 | WS02 | ساخت task ‏`\DeviceSyncHealth` (SYSTEM، هر 10 دقیقه) | T1053.005، T1036.004 |
| 08:52:55 | WS02 | اولین beacon `curl` → 10.10.99.5:443 (TLS) | T1071.001، T1573 |
| 09:14:03 | WS01 | همان فایل و task (کپی از WS02 با SMB، روایت) | T1021.002، T1053.005 |
| 09:20 | DC01 | تلاش ناموفق `C$`/task از WS02 با it.admin (compromised نشد) | T1021.002 (ناموفق) |
| 09:40:12 | SRV-LNX01 | ورود `deploy` با password از 10.10.10.22 | T1078.003، T1021.004 |
| 09:41:55 | SRV-LNX01 | ساخت beacon `devsync.sh` + crontab کاربر (persistence) | T1053.003، T1071.001 |

### 4.4 تأیید

- هر host affected حداقل دو شاهد مستقل دارد (host-level و network-level)، نه یکی.
- هر host clear یا hunt رویش تمام شده یا با شاهد صریح (Zeek، SIEM) پوشانده شده؛ هیچ clear-by-assumption نیست.
- ‏`L3-04-scope-matrix.py --exit-nonzero-if-unknown` با exit صفر برمی‌گردد : هیچ unknown نمانده.
- ‏timeline از چند ابزار ادغام شده و همه UTC است؛ ترتیب WS02 → WS01/DC01 → SRV-LNX01 با `RegistrationTime` task و زمان auth.log سازگار است.
- containment : task‌ها غیرفعال، فایل‌ها قرنطینه، دامنه‌ی `sync.l304lab.test` روی DC01 ‏sinkhole، حساب `deploy` روی SRV-LNX01 قفل، کلیدها و credentialها چرخانده. (در lab با `-Part Remove` پاک می‌کنی، در واقعیت قرنطینه و چرخاندن.)

### 4.5 خلاصه‌ی روش

۱. ledger را از دقیقه‌ی اول باز کن؛ host بدون بررسی = unknown، نه clear.
۲. از pivot ارزان (hash، دامنه) شروع کن، بعد الگو (YARA، task، رفتار)، بعد عمیق (timeline).
۳. هر IOC تا sweep روی کل fleet open است.
۴. تمایز affected از «target ولی compromised نشد» را در گزارش صریح بنویس.
۵. همه‌ی زمان‌ها را به UTC نرمال کن قبل از نتیجه‌گیری درباره‌ی ترتیب.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**host خاموش = clear** : بزرگ‌ترین اشتباه scoping. host ای که offline است یا client ندارد unknown است. hunt ‏Velociraptor این را نجات می‌دهد چون به client‌هایی که بعداً online می‌شوند هم می‌رسد (تا hunt باز است). ولی خودت باید unknown را در ledger نگه داری تا host روشن شود.
- ‏**فقط hash** : hash sweep ارزان و سریع است، ولی یک بایت فرق یا line ending متفاوت hash را عوض می‌کند. نوع لینوکسی beacon در این فصل hash دیگری داشت و فقط با YARA پیدا شد. hash نقطه‌ی شروع است، نه پایان.
- ‏**وقت local در Hayabusa** : خروجی پیش‌فرض Hayabusa به وقت local است. اگر بدون `-U` اجرا کنی و با timeline‌های UTC ادغام کنی، یک شیفت ساعت وارد می‌کنی که علت‌ومعلول را جابه‌جا می‌کند. همیشه `-U` و همیشه `--assume-tz` صریح.
- ‏**super timeline بدون فیلتر** : plaso میلیون‌ها ردیف می‌دهد. بدون فیلتر پنجره‌ی زمان و source، در آن غرق می‌شوی. super timeline را فقط برای host داغ و با پنجره‌ی تنگ بساز.
- ‏**collection سنگین روی host production** : یک hunt از `Windows.Triage.Targets` بدون resource limit می‌تواند host را کند کند. در lab مهم نیست، نزد مشتری CPU/ops limit را در builder بگذار.
- ‏**GUI روی 0.0.0.0** : اگر در wizard ‏GUI را به‌جای 127.0.0.1 روی همه‌ی interface‌ها bind کنی، کنسول DFIR از کل LAN (و اگر firewall اشتباه باشد از attacker) در دسترس است. GUI روی loopback بماند و با SSH tunnel.
- ‏**server.config.yaml رها** : این فایل کلید CA را دارد. اگر لو برود، مهاجم client جعلی می‌سازد و event تزریق می‌کند، یا خودش را جای server می‌زند. مثل tar ‏password‌های Wazuh در L1-03، از host بیرونش نبر مگر به vault.
- ‏**KAPE در پروژه‌ی پولی** : license رایگان KAPE روی شبکه‌ی third-party و در engagement پولی مجاز نیست؛ Enterprise License لازم است. در کار مشتری Velociraptor ‏(`Windows.Triage.Targets`) جایگزین بی‌دردسر و open source است.
- ‏**نام artifact عوض شده** : `Windows.KapeFiles.Targets` حدود 0.75 از built-in بیرون رفت و `Windows.Triage.Targets` شد. اگر artifact پیدا نشد، اول نام را در نسخه‌ی خودت چک کن، بعد دنبال decoder نگرد.

## 6. بینش‌های senior در برابر junior

### 6.1 «روی این host چه هست» در برابر «کدام host‌ها این را دارند»
موقعیت : یک alert روی یک host.
‏junior : همان host را عمیق می‌کند، ساعت‌ها، و بعد یکی‌یکی سراغ بقیه می‌رود.
‏senior : همان لحظه از IOC یک hunt روی کل fleet می‌زند، بعد عمیق می‌شود. چون مهاجم معمولاً روی یک host نمی‌ماند، و پیدا کردن host دوم فوری‌تر از فهمیدن کامل host اول است.
درس : scoping قبل از عمق. اول بگو چند تا، بعد بگو دقیقاً چه.

### 6.2 «پیدا نشد» دو معنی دارد
موقعیت : hash sweep روی 40 host، hit روی 3.
‏junior : «37 تا تمیزند.»
‏senior : «hit روی 3؛ از 37 بقیه، چند تا hunt رویشان تمام شده و چند تا offline یا بدون client بودند؟» فقط آن‌هایی که hunt تمام شد clear؛ بقیه unknown.
درس : clear یعنی نگاه کردی و نبود. ندیدن یعنی unknown. ledger این دو را جدا نگه می‌دارد.

### 6.3 hash کافی نیست، رفتار می‌ماند
موقعیت : از WS02 ‏hash می‌گیری و روی fleet sweep می‌کنی. WS01 پیدا می‌شود، SRV-LNX01 نه.
‏junior : «لینوکس تمیز است.»
‏senior : می‌داند نوع لینوکسی hash دیگری دارد (CRLF در برابر LF)، پس با YARA روی string‌های مشترک و با الگوی رفتار (crontab، دامنه در Zeek) دوباره می‌گردد و SRV-LNX01 را می‌گیرد.
درس : از پایین Pyramid of Pain شروع کن (ارزان)، ولی تا بالاترین پله‌ی ممکن بالا برو قبل از این‌که clear بگویی.

### 6.4 target بودن در برابر compromised بودن
موقعیت : DC01 فایل و beacon ندارد، ولی logon ناموفق از host آلوده دارد.
‏junior : «DC01 clear» (یا برعکس، وحشت می‌کند که DC آلوده است).
‏senior : verdict ‏clear می‌دهد ولی با یادداشت صریح : «DC01 target شد، تلاش lateral ناموفق بود، compromised نشد». این برای گزارش و برای تصمیم containment حیاتی است.
درس : «clear» بدون context ممکن است به‌معنی «کسی نگاه نکرد» فهمیده شود. تمایز target/compromised را بنویس.

### 6.5 Velociraptor مکمل SIEM است، نه جایگزین
موقعیت : SIEM درباره‌ی یک فایل روی host ساکت است، ولی Velociraptor فایل را می‌بیند.
‏junior : «SIEM خراب است» یا «Velociraptor اشتباه می‌کند».
‏senior : این اختلاف خودش یک یافته است : یک شکاف telemetry. یعنی آن مسیر (مثلاً نوشتن فایل در آن پوشه) به SIEM نمی‌رسد. یک detection gap برای backlog.
درس : SIEM «گذشته‌ی جمع‌شده» است، Velociraptor «حالِ زنده». اختلافشان gap است، نه خطا.

### 6.6 ساعت، نه ابزار، علت‌ومعلول را می‌سازد
موقعیت : timeline ادغام‌شده نشان می‌دهد beacon قبل از باز شدن فایل بوده.
‏junior : نتیجه‌ی عجیب را همان‌طور گزارش می‌کند، یا نادیده می‌گیرد.
‏senior : اول به منطقه‌ی زمانی هر منبع شک می‌کند. Hayabusa بدون `-U` وقت local داده و با plaso ‏UTC قاطی شده.
درس : قبل از هر نتیجه‌ای درباره‌ی ترتیب، منطقه‌ی زمانی هر منبع را تأیید کن. یک شیفت یک‌ساعته کل روایت را وارونه می‌کند.

### 6.7 همه چیز را جمع نکن
موقعیت : فشار است، junior می‌خواهد از هر host image کامل بگیرد «که چیزی از دست نرود».
‏senior : triage هدف‌مند می‌گیرد (task، Event log، Prefetch، cron، authorized_keys)، که از کل fleet با هم می‌آید. image کامل را فقط برای host‌هایی که واقعاً باید عمیق شوند و بعداً، نگه می‌دارد.
درس : در مقیاس، «همه چیز» یعنی «هیچ چیز به‌موقع». triage یعنی کم ولی کافی برای سؤال اصلی.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور / query | ابزار | کاربرد | نمونه‌ی آماده |
|---|---|---|---|
| ‏`config generate -i` | Velociraptor | ساخت config تعاملی server | `velociraptor config generate -i` |
| ‏`debian server` | Velociraptor | بسته‌ی سرور Debian | `velociraptor debian server --config server.config.yaml` |
| ‏`user add --role` | Velociraptor | کاربر GUI | `velociraptor --config server.config.yaml user add b.tehrani --role investigator` |
| ‏`config repack --msi` | Velociraptor | ‏MSI با client config | `velociraptor config repack --msi vel.msi client.config.yaml corp.msi` |
| ‏`clients()` | VQL | فهرست client‌ها | `SELECT Hostname, OS, last_seen_at FROM clients()` |
| ‏`glob()` + `hash()` | VQL | hash sweep | `SELECT OSPath, hash(path=OSPath).SHA256 FROM glob(globs="C:/Users/*/AppData/**/*.cmd")` |
| ‏`hunt_results()` | VQL | نتیجه‌ی یک hunt | `SELECT * FROM hunt_results(hunt_id="H.123", artifact="Generic.Client.Info")` |
| ‏`dfir-timeline` | Hayabusa 4.x | ‏EVTX → timeline CSV (UTC) | `hayabusa dfir-timeline -d ./evtx -o out.csv -t csv -U -w -p standard` |
| ‏`csv-timeline` | Hayabusa <4.0 | همان، نسخه‌ی قدیم | `hayabusa csv-timeline -d ./evtx -o out.csv -U -w` |
| ‏`chainsaw hunt` | Chainsaw | ‏Sigma روی EVTX | `chainsaw hunt ./evtx -s sigma/ --mapping mappings/sigma-event-logs-all.yml -r rules/ --csv --output out` |
| ‏`chainsaw search` | Chainsaw | جست‌وجوی آزاد در EVTX | `chainsaw search -t 'Event.System.EventID: =4698' ./evtx` |
| ‏`log2timeline.py` | plaso | super timeline (جمع) | `log2timeline.py --storage-file out.plaso ./triage/` |
| ‏`psort.py` | plaso | مرتب‌سازی/فیلتر | `psort.py -o dynamic -w t.csv out.plaso "date > '2027-06-17 08:00:00'"` |
| ‏`pinfo.py` | plaso | محتوای فایل .plaso | `pinfo.py out.plaso` |
| ‏merge-timeline | این فصل | ادغام همه در یک UTC CSV | `python3 L3-04-merge-timeline.py -i hayabusa:out/*.csv -i plaso:ws02.csv -o super.csv` |
| ‏scope-matrix | این فصل | ماتریس host و IOC باز | `python3 L3-04-scope-matrix.py findings.csv --fleet DC01,WS01,WS02,SRV-LNX01` |
| ‏Zeek pivot | Security Onion | چه کسی دامنه/IP را دید | `dns.query.name:"sync.l304lab.test" OR destination.ip:10.10.99.5 \| groupby source.ip` |

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» آخر فصل. اول خودت حل کن.

۱. (چندگزینه‌ای) پیش‌فرض، GUI ‏Velociraptor روی کدام آدرس و پورت bind می‌شود؟ الف) 0.0.0.0:8000 ب) 127.0.0.1:8889 ج) 0.0.0.0:443 د) 10.10.10.45:8889

۲. (چندگزینه‌ای) کدام جمله درباره‌ی hunt درست است؟ الف) فقط روی client‌هایی که همان لحظه online‌اند اجرا می‌شود ب) به client‌هایی که بعداً online شوند هم می‌رسد تا hunt باز است ج) هر client می‌تواند یک hunt را چند بار بگیرد د) hunt‌ها پیش‌فرض Started ساخته می‌شوند.

۳. (کوتاه) تفاوت `<=` و `=` در LET در VQL چیست و چرا در hash sweep از `<=` برای لیست hash استفاده می‌کنیم؟

۴. (کوتاه) چرا در scoping یک host خاموش را نباید clear حساب کرد؟ چه چیزی در Velociraptor این را جبران می‌کند؟

۵. (چندگزینه‌ای) از نسخه‌ی 4.0، دستور timeline در Hayabusa کدام است؟ الف) `csv-timeline` ب) `json-timeline` ج) `dfir-timeline` د) `timeline`

۶. (کوتاه) خروجی پیش‌فرض Hayabusa به کدام منطقه‌ی زمانی است و چرا این در ساخت timeline واحد مهم است؟

۷. (write-the-query) یک VQL بنویس که روی یک host فایل‌های `*.cmd` زیر `C:/Users/*/AppData/Local/**` را پیدا کند و SHA256 هر کدام را بدهد.

۸. (write-the-query) یک query در notebook بنویس که از یک hunt با artifact ‏`Generic.Client.Info` فهرست hostname و OS همه‌ی client‌ها را بدهد.

۹. (read-the-log) این خط از خروجی `L3-04-scope-matrix.py` چه می‌گوید و قدم بعدی چیست؟
```
[OPEN ] devsync.cmd 5d3f8a1c...   affected: WS02, WS01  unchecked: SRV-LNX01
```

۱۰. (چندگزینه‌ای) KAPE در کدام حالت به Enterprise License نیاز دارد؟ الف) استفاده‌ی آموزشی ب) استفاده‌ی داخلی شرکت ج) روی شبکه‌ی third-party و در engagement پولی د) هیچ‌وقت

۱۱. (کوتاه) چرا در پروژه‌ی مشتری این handbook به‌جای KAPE از Velociraptor ‏(`Windows.Triage.Targets`) استفاده می‌کند؟

۱۲. (کوتاه) hash sweep از WS02 ‏WS01 را پیدا کرد ولی SRV-LNX01 را نه، با این‌که SRV-LNX01 هم آلوده بود. چرا؟ چه pivot ای SRV-LNX01 را گرفت؟

۱۳. (write-the-rule) هدف rule ‏103411 چیست و چرا level آن 10 است نه 3؟

۱۴. (چندگزینه‌ای) `psort.py -o dynamic` بدون گزینه‌ی منطقه‌ی زمانی، خروجی را به کدام زمان می‌دهد؟ الف) local host ب) UTC ج) زمان منبع د) خطا می‌دهد

۱۵. (کوتاه) چرا super timeline با plaso را برای کل fleet نمی‌سازی؟ برای کدام host‌ها می‌سازی؟

۱۶. (read-the-log) در timeline واحد این دو ردیف را می‌بینی. چه نتیجه‌ای می‌گیری و چرا به ترتیب شک می‌کنی؟
```
2027-06-17T12:22:55Z  WS02  hayabusa  Network Connection  curl.exe -> 10.10.99.5:443
2027-06-17T08:51:58Z  WS02  plaso     lnk                 Q2_Bonus_Policy.lnk opened
```

۱۷. (سناریو) یک host در fleet ‏Velociraptor client ندارد (EX01). در scoping چطور با آن رفتار می‌کنی و چه زمانی اجازه داری clear بنویسی؟

۱۸. (سناریو) hash sweep روی 40 host، hit روی 3. مدیر می‌پرسد «یعنی 37 تا سالم‌اند؟» جواب دقیق تو چیست؟

۱۹. (interview) DC01 فایل و beacon ندارد ولی logon ناموفق از host آلوده دارد. verdict؟ و چرا نوشتن فقط «clear» خطرناک است؟

۲۰. (interview) یک junior می‌گوید «SIEM درباره‌ی این فایل ساکت است ولی Velociraptor می‌بیندش، پس یکی‌شان خراب است». جواب senior چیست؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» آخر فصل.

۱. ‏[L1] تفاوت یک hunt و یک collection در Velociraptor چیست؟
۲. ‏[L1] چرا GUI ‏Velociraptor نباید روی 0.0.0.0 ‏bind شود؟
۳. ‏[L2] «یک host را آلوده می‌دانیم. چطور بقیه‌ی شبکه را scope می‌کنی؟» مرا قدم‌به‌قدم ببر.
۴. ‏[L2] تفاوت SIEM و Velociraptor برای scoping چیست؟ کِی کدام؟
۵. ‏[L2] چرا hash sweep به‌تنهایی برای گفتن «بقیه تمیزند» کافی نیست؟
۶. ‏[L2] super timeline چیست، با چه ابزاری، و چرا باید با احتیاط ساختش؟
۷. ‏[L3] ‏KAPE و Velociraptor را از نظر license برای کار تجاری مقایسه کن.
۸. ‏[L3] در scoping، تفاوت clear و unknown را چطور به تیم و به مدیر منتقل می‌کنی؟ چرا مهم است؟
۹. ‏[L3] یک host که در حمله target بوده ولی compromised نشده را چطور گزارش می‌کنی؟
۱۰. ‏[L3] در ادغام timeline از چند ابزار، بزرگ‌ترین خطای فنی چیست و چطور جلویش را می‌گیری؟
۱۱. ‏[L3] فرض کن fleet ‏500 host دارد و نصف‌شان در شعبه‌هایی‌اند که به server نمی‌رسند. چطور triage می‌گیری؟
۱۲. ‏[L2] چرا در مقیاس «همه چیز را جمع کن» جواب نمی‌دهد؟ triage دقیقاً یعنی چه؟
۱۳. ‏[L3] Velociraptor را به یک مشتری که EDR تجاری دارد چطور معرفی می‌کنی؟ جای‌گزین است یا مکمل؟

## 10. افزوده‌ها

### 10.1 نسخه‌ها در برابر release رسمی فعلی (baseline check)

این فصل «Web search: required» بود (نه «with baseline check»)، ولی چون ابزارهای تازه‌ای وارد lab می‌کند، نسخه‌هایشان را موقع نوشتن چک کردم :

| ابزار | نسخه‌ی این فصل | چه دیدم | اثر |
|---|---|---|---|
| ‏Velociraptor | 0.77.4 | ‏downloads نسخه‌ی فعلی را 0.77.4 و قبلی را 0.76.7 نشان داد؛ توصیه به upgrade به ‏0.77.3+ برای چند CVE | از 0.77.3 به بعد استفاده کن؛ زیر آن CVE دارد |
| ‏Hayabusa | 4.5.2 | آخرین release ‏4.5.2 (2026/12/08)؛ `dfir-timeline` از 4.0 جای `csv-timeline`/`json-timeline` را گرفت | دستورها با 4.x نوشته شده؛ برای <4.0 در متن fallback داده شد |
| ‏Chainsaw | 2.18.1 | آخرین release ‏2.18.1 (نوامبر) | syntax ‏`hunt`/`search` پایدار |
| ‏plaso | 20261027 | آخرین tag ‏20261027 | date-versioned؛ از نسخه‌ی زیر 6 ماه استفاده نکن (توصیه‌ی خودشان) |

‏baseline ‏lab (Wazuh 4.14.11، Security Onion 2.4.211، Sysmon 15.21، ATT&CK v20.1) بدون تغییر حفظ شد.

### 10.2 افزوده‌های این فصل

- ‏**افزوده** : اسکریپت `L3-04-scope-matrix.py`. هیچ ابزار استانداردی «unknown در برابر clear» را به این شکل برای scoping نگه نمی‌دارد؛ این اسکریپت ledger را از ابتدای پرونده قابل‌دفاع می‌کند و می‌تواند یک قدم runbook را gate کند (`--exit-nonzero-if-unknown`).
- ‏**افزوده** : artifact سفارشی `Custom.Lab.Generic.HashSweep` که به‌جای hash کردن همه چیز فقط match‌های یک لیست را با label برمی‌گرداند. در scoping تحت فشار زمان، خروجی کوتاه ارزش دارد.
- ‏**افزوده** : artifact سفارشی `Custom.Lab.Linux.AuthLogSearch` که auth.log را روی host می‌خواند و به ستون parse می‌کند؛ برای مقایسه‌ی مستقیم با SIEM در دقیقه‌های scoping.
- ‏**افزوده** : پیشنهاد برای as-built و snapshot : اسکریپت `L1-03-pve-snapshots.sh` باید host‌های تازه (ANL01 140، VR01 145) را از as-built بخواند، نه از لیست ثابت. این فصل پوشه‌ی L1-03 را دست نمی‌زند؛ فقط این‌جا ثبت شد.
- ‏**افزوده** : drop روی MikroTik برای 10.10.10.45 از attacker segment (مثل .50 و .60 در `L1-03-mikrotik-lab-base.rsc`). ufw روی VR01 لایه‌ی اول است؛ این لایه‌ی دوم. در as-built ثبت شد، فایل MikroTik دست نخورد.
- ‏**افزوده** : rule‌های 103400/103401 که استقرار Velociraptor را در SIEM دیدنی می‌کنند (مثل L103SysmonDeploy در L1-03)، و 103410/103411/103430 برای tamper با خود ابزار DFIR (یک مهاجم که می‌فهمد Velociraptor هست، اول سراغ خاموش‌کردنش می‌رود).

### 10.3 منابع چک‌شده

- ‏docs.velociraptor.app : صفحه‌ی downloads (نسخه‌ی فعلی 0.77.4، قبلی 0.76.7)، deployment (server/clients/quickstart/offline_collections)، `docs/cli/commands/user/` (نحو `user add --role`، اثر بعد از restart)، `docs/hunting/` (ساخت hunt، expiry یک هفته، رسیدن به client‌های بعدی، هر client یک بار)، صفحه‌های artifact برای `Windows.System.TaskScheduler`، `Windows.Search.FileFinder`، `Generic.Detection.Yara.Glob`، `Linux.Sys.Crontab`، `Linux.Ssh.AuthorizedKeys`، `Windows.EventLogs.EvtxHunter`، `Windows.Network.Netstat`، `Generic.Client.Info`، `Linux.Search.FileFinder`، و Exchange ‏`Windows.EventLogs.Hayabusa`؛ `vql_reference` برای `source()` (پارامترهای `artifact` و `source`)، `hunt`، `hunt_results`، `glob`، `hash`. وبلاگ Velociraptor درباره‌ی رنگ‌باختن `Windows.KapeFiles.Targets` از built-in حدود 0.75 و جای‌گزینی `Windows.Triage.Targets`. تأییدشده : ports، service name ‏`velociraptor_server`، مسیر نصب ویندوز.
- ‏GitHub ‏Yamato-Security/hayabusa (releases و CHANGELOG و docs) : نسخه‌ی 4.5.2، ادغام به `dfir-timeline` در 4.0، flagهای `-t`/`-U`/`-w`/`-p`/`--threads`/`--timeline-start`/`--timeline-end`، profile‌ها، ستون‌های standard، پیش‌فرض خروجی به وقت local.
- ‏GitHub ‏WithSecureLabs/chainsaw (README و releases) : نسخه‌ی 2.18.1، نحو `hunt` با `-s`/`--mapping mappings/sigma-event-logs-all.yml`/`-r`/`--csv`/`--output`/`--from`/`--to`/`--timezone`، و `search` با `-e`/`-t`/`--timestamp`.
- ‏plaso.readthedocs.io و GitHub log2timeline/plaso : نسخه‌ی 20261027، نحو `log2timeline.py --storage-file`، `psort.py -o dynamic -w` (پیش‌فرض dynamic و UTC)، `--output-time-zone` (با خط تیره)، عبارت filter با `date`، image ‏docker ‏`log2timeline/plaso`، `pinfo.py`.
- ‏Kroll (صفحه‌های KAPE و EULA، از طریق جست‌وجو؛ صفحه‌ی اصلی در fetch مستقیم 403 داد) : رایگان برای دولتی/آموزشی/داخلی، ولی Enterprise License برای شبکه‌ی third-party و engagement پولی. متن Solo EULA سخت‌گیرتر است و «internal business use» را هم محدود می‌کند؛ قبل از هر استفاده‌ی تجاری با Kroll چک کن.
- ‏MITRE ATT&CK v20.1 برای ID‌های technique.

### 10.4 موارد نامطمئن برای تأیید در lab

- نحو دقیق wizard ‏`config generate -i` و نام/ترتیب سؤال‌ها در 0.77.x. در جدول 3.3 پاسخ‌های مرسوم را دادم؛ هر سؤال تازه را روی پیش‌فرض بگذار.
- نام نقش‌های `user add --role` (administrator/investigator/analyst/reader). صفحه‌ی CLI نقش‌ها را فهرست نکرد؛ با `--help` در نسخه‌ی خودت چک کن.
- نام دقیق فایل بسته‌ی Debian ‏server و client و شکل دقیق `config repack`/`config client` بین نسخه‌ها فرق دارد؛ اسکریپت `L3-04-install-vr01.sh` برای .deb ‏glob می‌زند، و برای MSI اگر `config repack` نبود artifact ‏`Server.Utils.CreateMSI` جایگزین است.
- این‌که `Windows.KapeFiles.Targets` هنوز در نسخه‌ی تو built-in هست یا باید `Windows.Triage.Targets` را از پروژه‌ی Triage import کنی. نام را در فهرست artifact نسخه‌ی خودت ببین.
- ستون‌های دقیق خروجی artifact‌ها (مثلاً `source(field="ClientId")` در نتیجه‌ی hunt، یا نام ستون‌های Hayabusa ‏Results source در Velociraptor) بین نسخه‌ها عوض می‌شود؛ query‌های `L3-04-hunt-pack.vql` را اول روی داده‌ی خودت تست کن.
- این‌که Hayabusa `csv-timeline`/`json-timeline` را هنوز به‌عنوان alias می‌پذیرد یا نه، تأیید نشد؛ اگر 4.x داری از `dfir-timeline` استفاده کن.
- parent‌های Wazuh در `L3-04-wazuh-rules.xml` : 60009 برای event‌های Application با provider ‏`L304VRDeploy` و 80700 برای auditd ‏execve لینوکس INFERRED هستند؛ با `wazuh-logtest -v` روی event واقعی lab تأیید کن (ممکن است provider یا فیلد کمی فرق کند).
- اسکریپت‌های Python این فصل `--selftest` دارند ولی در محیط نوشتن اجرا نشدند؛ اول selftest را بزن.
- آیا plaso یک parser برای Velociraptor یا Hayabusa دارد : تأیید نشد. در این فصل خروجی‌ها را با `L3-04-merge-timeline.py` ادغام می‌کنیم، نه با parser داخلی plaso.

## پاسخ‌نامه‌ی آزمون

۱. ب) 127.0.0.1:8889. GUI پیش‌فرض فقط از خود server در دسترس است؛ از بیرون با SSH tunnel. frontend ‏client‌ها روی 8000 است.

۲. ب. hunt به client‌هایی که بعداً online شوند هم می‌رسد تا باز است (پیش‌فرض یک هفته)، و هر client یک hunt را فقط یک بار می‌گیرد. hunt‌ها پیش‌فرض Paused ساخته می‌شوند و باید Start شوند.

۳. `<=` subquery را یک بار اجرا و materialize می‌کند (eager)؛ `=` آن را lazy نگه می‌دارد و هر بار که استفاده شود دوباره ارزیابی می‌شود. در hash sweep لیست hash را با `<=` یک بار می‌خوانیم تا برای هر فایل دوباره خوانده نشود (کارایی و درستی مقایسه).

۴. چون «ندیدن» با «نبودن» فرق دارد : host خاموش را نگاه نکرده‌ای، پس unknown است نه clear. در Velociraptor، hunt به client‌هایی که بعداً online می‌شوند هم می‌رسد (تا hunt باز است)، پس host خاموشِ الان فردا که روشن شد خودش collection را می‌گیرد؛ ولی تا آن موقع در ledger باید unknown بماند.

۵. ج) `dfir-timeline`. از 4.0 دو دستور قدیمی در آن ادغام شدند.

۶. به وقت local. در timeline واحد که از چند منبع (plaso ‏UTC، Velociraptor ‏UTC) ادغام می‌شود، وقت local ‏Hayabusa یک شیفت وارد می‌کند که ترتیب رویدادها و در نتیجه علت‌ومعلول را جابه‌جا می‌کند. راه‌حل : همیشه `-U` بزن.

۷. `SELECT OSPath, Size, hash(path=OSPath).SHA256 AS SHA256 FROM glob(globs="C:/Users/*/AppData/Local/**/*.cmd") WHERE NOT IsDir`.

۸. `SELECT Hostname, OS FROM hunt_results(hunt_id="H.XXXX", artifact="Generic.Client.Info", source="BasicInformation") ORDER BY OS`.

۹. ‏IOC ‏`devsync.cmd` روی WS02 و WS01 پیدا شده (affected) ولی روی SRV-LNX01 هنوز چک نشده، پس open است. قدم بعدی : sweep روی SRV-LNX01 (و چون لینوکس است، با YARA/الگو نه فقط hash، چون نوع لینوکسی hash دیگری دارد). تا آن موقع IOC بسته نمی‌شود.

۱۰. ج) روی شبکه‌ی third-party و به‌عنوان بخشی از engagement پولی. برای استفاده‌ی دولتی/آموزشی/داخلی رایگان است (ولی متن Solo EULA سخت‌گیرتر است؛ برای کار تجاری چک کن).

۱۱. چون KAPE در کار پولی/روی شبکه‌ی مشتری Enterprise License می‌خواهد، ولی Velociraptor ‏open source ‏(Apache-2.0) است و این محدودیت را ندارد. artifact ‏`Windows.Triage.Targets` همان کار target‌های KAPE را می‌کند.

۱۲. چون نوع لینوکسی (`devsync.sh`) line ending و محتوای متفاوت دارد (LF در برابر CRLF، دستور shell در برابر batch)، پس SHA256‌اش با نوع ویندوزی فرق می‌کند. hash فقط کپی byte-identical را می‌گیرد. SRV-LNX01 را pivot الگو گرفت : YARA روی string‌های مشترک (`sync.l304lab.test`، `DeviceSync/2.1`)، به‌علاوه‌ی دامنه در Zeek و crontab.

۱۳. 103411 تلاش برای stop/delete/config سرویس Velociraptor را می‌گیرد (sc/net/Stop-Service). level ‏10 نه 3 چون خاموش‌کردن ابزار live response یعنی کور کردن مدافع در وسط حادثه (TA0112 / T1562.001، و T1489)؛ این یک سیگنال «نگاه کن» است، نه صرفاً informational.

۱۴. ب) UTC. خروجی پیش‌فرض `dynamic` است و UTC؛ با `--output-time-zone` می‌شود عوضش کرد.

۱۵. چون plaso میلیون‌ها ردیف می‌دهد و گران است (زمان و دیسک)؛ برای کل fleet نه زمانش هست نه فایده‌اش. super timeline را فقط برای host‌هایی که affected شدند و باید دقیقِ توالی رویدادها را بفهمی می‌سازی، با پنجره‌ی زمانی تنگ.

۱۶. ترتیب غیرممکن است : beacon (12:22) قبل از باز شدن فایل (08:51) نمی‌تواند باشد. به منطقه‌ی زمانی شک کن : ردیف Hayabusa احتمالاً به وقت local (تهران، UTC+03:30) نوشته شده و ردیف plaso ‏UTC است. 12:22 تهران = 08:52 UTC، که بعد از 08:51 فایل است و منطقی. راه‌حل : Hayabusa را با `-U` دوباره بساز یا در merge منطقه‌ی درست را `--assume-tz` کن.

۱۷. EX01 ‏Velociraptor client ندارد، پس در hash/task sweep غایب است. آن را unknown ثبت کن، نه clear. فقط وقتی اجازه داری clear بنویسی که با روش دیگری پوشانده باشی : یا client نصب و hunt زده باشی، یا با SIEM/Zeek تأیید کرده باشی که هیچ beacon و هیچ فایل نداشته. شاهد باید در ledger باشد.

۱۸. «hit روی 3. از 37 بقیه، فقط آن‌هایی clear هستند که hunt رویشان تمام شده؛ هر host که offline بود، client نداشت، یا hunt هنوز نرسیده، unknown است نه clear. عدد دقیق unknown را از ledger می‌دهم، و hunt را باز نگه می‌دارم تا host‌های offline که روشن شوند هم پوشانده شوند.»

۱۹. verdict : DC01 ‏clear (compromised نشد)، ولی با یادداشت صریح «target شد، تلاش lateral از host آلوده بود و ناموفق ماند». نوشتن فقط «clear» خطرناک است چون ممکن است «کسی سراغ DC نرفت» فهمیده شود؛ تمایز target/compromised برای گزارش و تصمیم containment (مثلاً سخت‌تر کردن DC، چرخاندن credential آن حساب) لازم است.

۲۰. اختلاف خودش یک یافته است، نه خطای یکی از دو ابزار. SIEM «گذشته‌ی جمع‌شده» را نشان می‌دهد و Velociraptor «حالِ زنده‌ی روی host» را؛ اگر فایل روی host هست ولی SIEM ساکت است، یعنی آن مسیر (نوشتن فایل در آن پوشه) به SIEM نمی‌رسد — یک شکاف telemetry که باید به backlog برود، نه این‌که یکی از دو ابزار را «خراب» اعلام کنیم.

## پاسخ‌نامه‌ی مصاحبه

قالب هر پاسخ : مدل پاسخ، آن‌چه مصاحبه‌گر واقعاً می‌سنجد، پاسخ ضعیف رایج، و یک سؤال پیگیری با جواب کوتاه.

### پاسخ ۱ ‏[L1] : hunt در برابر collection
مدل پاسخ :
- ‏collection : اجرای یک artifact روی یک client. برای وقتی یک host را عمیق نگاه می‌کنی.
- ‏hunt : اجرای یک artifact روی گروهی از client‌ها (یا همه) هم‌زمان. برای scoping.
- ‏hunt به client‌های بعداً online هم می‌رسد تا باز است؛ هر client یک بار.
مصاحبه‌گر چه می‌سنجد : می‌فهمی ابزار مقیاس (hunt) با ابزار عمق (collection) فرق دارد.
پاسخ ضعیف : «هر دو query می‌زنند» — تفاوت یک‌به‌چند را نمی‌گیرد.
پیگیری : «host خاموش چه می‌شود؟» → hunt که باز بماند، وقتی روشن شد خودش collection را می‌گیرد.

### پاسخ ۲ ‏[L1] : GUI روی 0.0.0.0
مدل پاسخ : GUI کنسول DFIR است و دسترسی به کل fleet می‌دهد؛ روی 0.0.0.0 یعنی هر کس در LAN (و اگر firewall اشتباه باشد از attacker segment) به آن می‌رسد. پیش‌فرض 127.0.0.1 بماند و از بیرون با SSH tunnel.
مصاحبه‌گر چه می‌سنجد : خود ابزار امنیتی را هم یک سطح حمله می‌بینی.
پاسخ ضعیف : «فرقی نمی‌کند، داخل شبکه است» — مرز اعتماد داخل LAN را نادیده می‌گیرد.
پیگیری : «server.config.yaml چرا حساس است؟» → کلید CA دارد؛ لو برود، client جعلی و جعل server ممکن می‌شود.

### پاسخ ۳ ‏[L2] : «scope کن»
مدل پاسخ (قدم‌به‌قدم) :
- ‏ledger را باز کن؛ host آلوده را affected، بقیه را unknown ثبت کن.
- ‏fleet inventory : چه کسی online است؟
- ‏pivot ارزان : hash sweep روی همه، و دامنه/IP در Zeek.
- ‏pivot الگو : YARA، نام task، رفتار (beacon، crontab).
- ‏عمق روی host‌های affected : timeline.
- هر IOC تا sweep روی کل fleet open؛ هیچ host خاموش clear نشود.
- خروجی : ماتریس host + timeline، قابل‌دفاع.
مصاحبه‌گر چه می‌سنجد : روش داری، نه فقط ابزار؛ و unknown را جدی می‌گیری.
پاسخ ضعیف : «روی هر host می‌روم و نگاه می‌کنم» — مقیاس‌ناپذیر.
پیگیری : «از کجا شروع می‌کنی، hash یا رفتار؟» → ارزان‌ترین و گسترده‌ترین اول (hash/دامنه)، ولی به آن اکتفا نکن.

### پاسخ ۴ ‏[L2] : SIEM در برابر Velociraptor
مدل پاسخ : SIEM داده‌ی از قبل جمع‌شده و تاریخی را سریع می‌دهد (چه رسید). Velociraptor حالِ زنده‌ی روی host را می‌دهد (چه هست روی دیسک/حافظه، همین حالا). در scoping هر دو را می‌پرسی؛ اختلافشان یک gap است.
مصاحبه‌گر چه می‌سنجد : مکمل بودن را می‌فهمی، نه رقابت.
پاسخ ضعیف : «Velociraptor بهتر است، SIEM را دور می‌اندازیم».
پیگیری : «کِی SIEM بهتر است؟» → برای گذشته (host که الان پاک شده ولی log قدیمی‌اش هست)، و برای چیزی که روی host دیگر نمی‌ماند.

### پاسخ ۵ ‏[L2] : چرا hash کافی نیست
مدل پاسخ : hash فقط کپی byte-identical را می‌گیرد؛ یک بایت، یک line ending، یا یک نوع دیگر (لینوکسی در برابر ویندوزی) hash را عوض می‌کند. پایین Pyramid of Pain است. برای «همه تمیزند» باید با الگو/رفتار (YARA، نام، TTP) هم چک کنی.
مصاحبه‌گر چه می‌سنجد : Pyramid of Pain را عملی بلدی.
پاسخ ضعیف : «hash قطعی است» — شکنندگی‌اش را نمی‌بیند.
پیگیری : «مثال واقعی؟» → همین سناریو : نوع لینوکسی beacon با hash نیامد، با YARA آمد.

### پاسخ ۶ ‏[L2] : super timeline
مدل پاسخ : همه‌ی زمان‌های یک دیسک کنار هم (MFT، registry، Prefetch، lnk، browser)، با plaso (`log2timeline.py` جمع، `psort.py` مرتب/فیلتر). میلیون‌ها ردیف می‌دهد، پس با احتیاط : فقط برای host داغ، با پنجره‌ی زمانی تنگ و فیلتر source.
مصاحبه‌گر چه می‌سنجد : می‌دانی گران است و کِی به‌کارش می‌بری.
پاسخ ضعیف : «برای هر host super timeline می‌سازم» — در مقیاس غرق می‌شوی.
پیگیری : «چرا نه برای همه؟» → زمان و دیسک؛ triage هدف‌مند برای fleet، super timeline برای host منتخب.

### پاسخ ۷ ‏[L3] : license ‏KAPE در برابر Velociraptor
مدل پاسخ : KAPE برای دولتی/آموزشی/داخلی رایگان، ولی روی شبکه‌ی third-party و در engagement پولی Enterprise License لازم دارد. Velociraptor ‏open source ‏(Apache-2.0) بدون این محدودیت؛ `Windows.Triage.Targets` همان target‌ها. برای کار مشتری یا license بخر یا Velociraptor.
مصاحبه‌گر چه می‌سنجد : به حقوقی/license کار تجاری حساسی.
پاسخ ضعیف : «KAPE رایگان است» — شرط تجاری را نمی‌داند.
پیگیری : «پس هیچ‌وقت KAPE؟» → اگر مشتری license دارد یا کار داخلی خودش است، اشکالی ندارد؛ شرایط را چک کن.

### پاسخ ۸ ‏[L3] : clear در برابر unknown
مدل پاسخ : clear = نگاه کردم و نبود؛ unknown = نگاه نکردم (offline، بی‌client، hunt ناتمام). این را با یک ماتریس به تیم می‌دهم و به مدیر می‌گویم «X host تأیید تمیز، Y هنوز بررسی‌نشده»، نه «بقیه احتمالاً سالم». مهم است چون clear-by-assumption همان‌جایی است که مهاجم باقی می‌ماند.
مصاحبه‌گر چه می‌سنجد : صداقت تحلیلی و مدیریت عدم‌قطعیت.
پاسخ ضعیف : «بقیه را سالم گزارش می‌کنم» — خطرناک.
پیگیری : «مدیر فشار می‌آورد که همه را clear کن» → نمی‌شود؛ unknown را با زمان‌بندی بستن (hunt باز، host که روشن شوند) مدیریت می‌کنم.

### پاسخ ۹ ‏[L3] : target ولی compromised نشد
مدل پاسخ : verdict ‏clear با یادداشت صریح : «target شد (تلاش logon/دسترسی از host آلوده)، ناموفق، compromised نشد». در گزارش جدا از host‌هایی که اصلاً هدف نبودند. توصیه : سخت‌تر کردن آن host و چرخاندن credential حسابی که استفاده شد.
مصاحبه‌گر چه می‌سنجد : تمایز ظریف را می‌گیری و برای تصمیم می‌نویسی.
پاسخ ضعیف : فقط «clear» یا فقط «compromised».
پیگیری : «چرا مهم است؟» → تصمیم containment و این‌که بدانیم مهاجم کجا را خواسته، فرق می‌کند.

### پاسخ ۱۰ ‏[L3] : بزرگ‌ترین خطای ادغام timeline
مدل پاسخ : منطقه‌ی زمانی. ابزارهای مختلف پیش‌فرض‌های مختلف دارند (Hayabusa local، plaso ‏UTC). قبل از ادغام همه را به UTC نرمال کن و منطقه‌ی هر منبع را صریح کن (`-U` در Hayabusa، `--assume-tz` در merge). یک شیفت یک‌ساعته علت‌ومعلول را وارونه می‌کند.
مصاحبه‌گر چه می‌سنجد : جزئیات کشنده‌ی timeline را می‌شناسی.
پاسخ ضعیف : «همه را در Excel می‌چینم» — بدون نرمال‌سازی ساعت.
پیگیری : «چطور می‌فهمی شیفت داری؟» → ترتیب غیرممکن (معلول قبل از علت) اولین نشانه است.

### پاسخ ۱۱ ‏[L3] : 500 host، نیمی در شعبه
مدل پاسخ : برای host‌هایی که به server می‌رسند، hunt از artifact‌های triage. برای شعبه‌هایی که نمی‌رسند، offline collector (یک exe که triage را در zip جمع می‌کند، بدون server)، بعد zip‌ها را به ANL01 می‌برم و با Hayabusa/Chainsaw پردازش می‌کنم. resource limit روی host production.
مصاحبه‌گر چه می‌سنجد : واقع‌گرایی مقیاس و آشنایی با offline collector.
پاسخ ضعیف : «به همه VPN می‌دهم» — عملی نیست و دیر است.
پیگیری : «چطور نتیجه‌ی offline را با آنلاین یکی می‌کنی؟» → همان artifact‌ها، همان parser، ادغام در یک timeline.

### پاسخ ۱۲ ‏[L2] : چرا «همه چیز» جواب نمی‌دهد
مدل پاسخ : image کامل از هر host در مقیاس نه از شبکه رد می‌شود نه در دیسک جا می‌شود نه به‌موقع تحلیل می‌شود. triage = فقط artifact‌هایی که به «چه اجرا شد، کی، چه کسی، از کجا» جواب می‌دهند (Event log، task، Prefetch، Amcache، cron، authorized_keys)، کوچک و سریع از کل fleet.
مصاحبه‌گر چه می‌سنجد : اولویت‌بندی تحت محدودیت.
پاسخ ضعیف : «همه چیز را می‌گیرم که مطمئن باشم» — در مقیاس یعنی هیچ‌چیز به‌موقع.
پیگیری : «image کامل کِی؟» → فقط برای host‌های منتخب که باید عمیق و بعداً تحلیل شوند.

### پاسخ ۱۳ ‏[L3] : مشتری EDR دارد
مدل پاسخ : مکمل، نه جای‌گزین. EDR ‏prevention و telemetry پیوسته دارد؛ Velociraptor برای hunt عمیق، artifact سفارشی (VQL)، و جایی که EDR نرسیده یا پوشش ندارد (سرور قدیمی، لینوکس بدون agent تجاری). در حادثه، live response دقیق و رایگان.
مصاحبه‌گر چه می‌سنجد : بلوغ : ابزار تازه را به‌جای جنگ با موجود، مکملش می‌کنی.
پاسخ ضعیف : «EDR را عوض کنید» — بی‌دلیل و پرهزینه.
پیگیری : «مثال جایی که EDR کم می‌آورد؟» → artifact سفارشی برای یک IOC خاص که EDR query‌اش را ندارد، یا host خارج از پوشش EDR.

> پایان فصل L3-04. این فصل Velociraptor (server روی VR01، client روی endpoint‌ها)، Hayabusa، Chainsaw و plaso را به lab اضافه کرد، شش rule تازه (103400، 103401، 103410، 103411، 103420، 103430)، دو artifact سفارشی VQL، یک YARA، و اسکریپت‌های ادغام timeline و ماتریس scope را تحویل داد. فصل بعدی که به این تکیه می‌کند : L3-10 (T-shoot) که tickets سخت hunt و DFIR را روی همین ابزارها می‌سازد، و سناریوی scoping این فصل در دروازه‌ی L3 (بند ۴) به‌کار می‌رود.

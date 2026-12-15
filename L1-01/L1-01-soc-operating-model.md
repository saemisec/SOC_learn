# L1-01 : The SOC operating model

> نسخه‌ها و مرجع‌های این فصل : کتاب MITRE با نام 11 Strategies of a World-Class Cybersecurity Operations Center (چاپ 2022)، NIST SP 800-61r3 (نهایی، آوریل 2025)، NIST CSF 2.0، MITRE ATT&CK v20.1، Wazuh 4.x (فصل‌های BASE با 4.14.11 نوشته شده‌اند)، Windows 11 24H2 روی WS01 و WS02، Windows Server 2022 روی DC01.
> وب‌سرچ در این فصل در دسترس بود. فهرست منابع چک‌شده در انتهای بخش 10 است.
> نمونه‌ها ساختگی هستند : همه‌ی log‌ها، alert‌ها، ticket‌ها و خروجی ابزارها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند، ولی با هم سازگارند.
> زمان‌ها به UTC هستند و هر جا لازم بوده وقت تهران (UTC+03:30، بدون DST) کنارش آمده.
> وضعیت lab : هنوز هیچ فصل L1 دیگری نوشته نشده. این فصل روی lab استاندارد پروژه تکیه می‌کند که در فصل L1-03 ساخته می‌شود. تا آن موقع می‌توانی بخش 3 را فقط با نمونه‌داده‌ها دنبال کنی.
> فایل‌های همراه در پوشه‌ی `L1-01/` : `L1-01-triage-checklist.md`، `L1-01-ticket-template.md`، `L1-01-escalation-template.md`، `L1-01-shift-handover-template.md`، `L1-01-soc-metrics.py`، `L1-01-sample-tickets.csv`.

## 1. هدف فصل

این فصل ابزار یاد نمی‌دهد. یاد می‌دهد یک SOC چطور کار می‌کند.
در کار واقعی، بیشتر شکست‌های SOC از ضعف فرایند است، نه از ضعف ابزار : alert دیده شد ولی کسی مالکش نبود، ticket بسته شد بدون evidence، شیفت شب نفهمید شیفت عصر چه چیزی را نیمه‌کاره گذاشته.
بعد از این فصل می‌توانی یک alert را با روش ثابت triage کنی، verdict درست بدهی، ticket قابل دفاع بنویسی، درست escalate کنی و شیفت را تمیز تحویل بدهی.
همچنین می‌توانی برای یک مشتری کوچک حداقل فرایند SOC را طراحی کنی، که دقیقاً همان چیزی است که در پروژه‌ی مستقل از تو می‌خواهند.
در مصاحبه‌ی Tier 1 هم بیشتر سؤال‌ها از همین فصل است : فرق false positive و benign true positive، چه موقع escalate می‌کنی، MTTR یعنی چه.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : یک alert، سه پایان

ساعت 05:36 UTC روز دوشنبه 7 دسامبر 2026 است (09:06 تهران).
‏Wazuh این alert را می‌دهد :

```text
rule 60204  level 10  Multiple Windows Logon Failures  agent WS01
```

همین یک خط می‌تواند سه داستان کاملاً متفاوت باشد.

پایان اول : کاربر از تعطیلات برگشته و password جدیدش را یادش نیست. ده بار اشتباه زده. فعالیت واقعی است، rule درست fire شده، ولی خطری نیست.
پایان دوم : یک نفر از یک segment ناشناس روی یک حساب password حدس می‌زند و بار یازدهم موفق می‌شود. این یک حادثه است.
پایان سوم : rule به‌خاطر یک باگ در decoder، logon‌های موفق را هم شکست شمرده. اصلاً شکستی در کار نبوده.

عنوان alert در هر سه حالت یکی است.
تفاوت را فقط کسی می‌فهمد که event خام را باز کند، context را پیدا کند و قبل و بعد alert را نگاه کند.
به این کار triage می‌گویند.
و به سه پایان بالا به‌ترتیب benign true positive، true positive و false positive می‌گویند.

بقیه‌ی فصل درباره‌ی این است که این تصمیم را چطور سریع، تکرارپذیر و قابل دفاع بگیریم، و سازمان دور این تصمیم چطور چیده می‌شود.

### 2.2 SOC چیست و چه کارهایی می‌کند

تعریف کاربردی : SOC تیمی است که مسئول پیدا کردن، تحلیل کردن و پاسخ دادن به حادثه‌های امنیتی سازمان است.
سه جزء دارد : آدم‌ها، فرایند، فناوری.
ترتیب اهمیت هم همین است.
‏SIEM بدون فرایند فقط یک انبار log گران است.

کتاب MITRE کارهای SOC را در چند حوزه‌ی کارکردی دسته‌بندی می‌کند.
نام حوزه‌ها را از حافظه نوشته‌ام و ممکن است عبارت دقیق کتاب کمی فرق کند (در فهرست موارد نامطمئن آمده) :

| حوزه | یعنی چه | در Tier بندی معمول |
|---|---|---|
| ‏Incident triage, analysis and response | دیدن alert، بررسی، هماهنگی پاسخ | ‏Tier 1 و Tier 2 |
| ‏Cyber threat intelligence, hunting and analytics | شناخت مهاجم، hunt، ساخت detection | ‏Tier 3 |
| ‏Expanded SOC operations | ‏deception، تحلیل بدافزار، purple team | ‏Tier 3 یا تیم جدا |
| ‏Vulnerability management | اسکن و پیگیری آسیب‌پذیری | گاهی داخل SOC، گاهی بیرون |
| ‏SOC tools, architecture and engineering | نگهداری SIEM، sensor، خط لوله‌ی log | ‏SOC engineer |
| ‏Situational awareness, communications and training | گزارش، آگاهی‌رسانی، آموزش | ‏SOC lead |
| ‏Leadership and management | بودجه، نیرو، اولویت، metric | ‏SOC manager |

چیزهایی که SOC معمولاً نیست :

- ‏SOC تیم IT نیست. patch نمی‌زند و firewall را مدیریت نمی‌کند، مگر در سازمان کوچک که چاره‌ای نیست.
- ‏SOC تیم compliance نیست. audit را پاس نمی‌کند، هرچند برایش مدرک تولید می‌کند.
- ‏SOC همان NOC نیست. NOC نگران در دسترس بودن است، SOC نگران سوءاستفاده. ولی هر دو به یک log نگاه می‌کنند و باید با هم حرف بزنند.

نکته برای تو : سال‌ها در service desk و NOC بوده‌ای.
فرایند ticket، SLA و shift را بلدی.
فرق اصلی این است : در service desk کاربر به تو می‌گوید مشکل چیست. در SOC هیچ‌کس شکایت نمی‌کند، و طرف مقابل عمداً رد خودش را پنهان می‌کند.

### 2.3 چهار کلمه که نباید قاطی شوند

‏event : هر اتفاق ثبت‌شده. یک logon، یک اتصال، یک process. روزانه میلیون‌ها.
‏alert : event یا ترکیبی از event‌ها که یک rule آن را قابل توجه دانسته. روزانه صدها.
‏incident : اتفاقی که تأیید شده محرمانگی، یکپارچگی یا دسترس‌پذیری را نقض کرده یا تهدید می‌کند. ماهانه چند مورد.
‏ticket یا case : ظرف کاری. جایی که کار روی یک alert یا incident ثبت و پیگیری می‌شود.

```mermaid
flowchart LR
  E["event<br/>میلیون‌ها در روز"] -->|rule| A["alert<br/>صدها در روز"]
  A -->|triage| T["ticket<br/>ده‌ها در روز"]
  T -->|true positive| I["incident<br/>چند مورد در ماه"]
  T -->|false positive یا benign| C["بسته با دلیل"]
  C -.->|tuning| A
```

اشتباه رایج : به هر alert بگوییم incident.
وقتی به مدیر بگویی «امروز 200 incident داشتیم»، یا وحشت می‌کند یا دیگر حرفت را جدی نمی‌گیرد.

### 2.4 Tier‌ها و نقش‌ها

مدل کلاسیک سه سطح دارد :

| سطح | کار اصلی | سقف زمان برای هر مورد | خروجی |
|---|---|---|---|
| ‏Tier 1 | ‏triage، رد false positive، escalate | دقیقه‌ها (معمولاً 10 تا 15) | ‏ticket با verdict و evidence |
| ‏Tier 2 | بررسی عمیق، تعیین scope، containment | ساعت‌ها | گزارش حادثه با timeline |
| ‏Tier 3 | ‏hunting، detection engineering، حادثه‌ی بزرگ | روزها | ‏rule و use case جدید، گزارش hunt |

نقش‌های کنار Tier‌ها :

- ‏SOC manager یا SOC lead : اولویت، نیرو، metric، رابطه با مدیریت.
- ‏Incident commander یا incident lead : در حادثه‌ی بزرگ تصمیم می‌گیرد و هماهنگ می‌کند. لزوماً فنی‌ترین نفر نیست.
- ‏Detection engineer : rule می‌نویسد، تست می‌کند، tune می‌کند.
- ‏Threat hunter : بدون alert، با فرضیه دنبال مهاجم می‌گردد.
- ‏CTI analyst : اطلاعات تهدید را به چیزی قابل استفاده برای بقیه تبدیل می‌کند.
- ‏SOC engineer : SIEM، sensor و خط لوله‌ی log را سر پا نگه می‌دارد.

مرز سطح‌ها در هر سازمان فرق می‌کند.
در یک SOC کوچک یک نفر هر سه سطح است.

یک نکته‌ی مهم که در مصاحبه هم می‌پرسند : مدل Tier منتقد جدی دارد.
اشکالش این است : Tier 1 فقط alert می‌بندد، چیزی یاد نمی‌گیرد، خسته می‌شود و می‌رود.
و هر بار که مورد از یک سطح به سطح بعد می‌رود، بخشی از context گم می‌شود.
بعضی SOC‌ها به مدل بدون Tier یا مدل pod رفته‌اند : هر تحلیل‌گر مورد را از اول تا آخر نگه می‌دارد و فقط وقتی گیر کرد کمک می‌گیرد.
کتاب MITRE هم در بحث ساختار به این موضوع می‌پردازد. جزئیات موضعش را از حافظه نقل نمی‌کنم. خودت در Strategy 3 و Strategy 4 بخوان.
جواب متعادل در مصاحبه : Tier یک تقسیم کار است، نه یک دیوار. هدف این است که سخت‌ترین کار به باتجربه‌ترین نفر برسد، بدون این‌که تازه‌کار از یادگیری محروم شود.

### 2.5 شیفت و حساب نیرو

سؤال اول هر طراحی SOC : پوشش 24x7 لازم است یا نه؟
حساب سرانگشتی برای یک صندلی 24x7 :

```text
ساعت لازم در هفته      : 24 x 7 = 168
ساعت کاری یک نفر       : حدود 40
نفر لازم بدون مرخصی    : 168 / 40 = 4.2
با مرخصی، بیماری، آموزش : حدود 5 تا 6 نفر برای یک صندلی
```

یعنی برای این‌که همیشه یک نفر پشت کنسول باشد، حداقل پنج نفر لازم داری.
اگر بخواهی هیچ‌وقت یک نفر تنها نباشد، حدود ده نفر.
این عدد در جلسه با مشتری خیلی مهم است. بیشتر مشتری‌ها فکر می‌کنند 24x7 یعنی سه نفر.

مدل‌های رایج پوشش :

| مدل | چطور کار می‌کند | خوب برای | ضعف |
|---|---|---|---|
| 8x5 به‌علاوه‌ی on-call | ساعت اداری پشت کنسول، بقیه‌ی ساعت‌ها فقط alert بحرانی با page | سازمان کوچک | زمان پاسخ شبانه طولانی، فرسودگی نفر on-call |
| سه شیفت 8 ساعته | صبح، عصر، شب | ‏SOC متوسط به بالا | سه بار تحویل شیفت در روز |
| دو شیفت 12 ساعته | مثلاً چهار روز کار، چهار روز استراحت | تیم کوچک با پوشش 24x7 | خستگی ساعت‌های آخر |
| ‏follow-the-sun | تیم‌ها در چند منطقه‌ی زمانی، هر کدام روز کار می‌کنند | سازمان چندملیتی | هماهنگی و زبان |
| ترکیبی با MSSP یا MDR | روز با تیم داخلی، شب و تعطیل با سرویس بیرونی | سازمان کوچک و متوسط | ‏MSSP محیط را خوب نمی‌شناسد |

هر تحویل شیفت یک نقطه‌ی شکست است.
مهاجم ساعت کاری ندارد، و حادثه‌هایی که از دست می‌روند اغلب همان‌هایی هستند که بین دو شیفت افتاده‌اند.
برای همین قالب تحویل شیفت در بخش 3.8 جدی گرفته شده.

### 2.6 چرخه‌ی ticket

```mermaid
stateDiagram-v2
  [*] --> New : alert به ticket تبدیل شد
  New --> InTriage : یک تحلیل‌گر مالک شد (ack)
  InTriage --> ClosedFP : false positive
  InTriage --> ClosedBTP : benign true positive
  InTriage --> Escalated : true positive یا نامشخص
  Escalated --> Investigating : Tier 2 پذیرفت
  Investigating --> Contained : گسترش متوقف شد
  Contained --> Remediated : ریشه برطرف شد
  Remediated --> Resolved : سرویس عادی، تأیید شد
  Resolved --> Closed : مستندات و درس‌ها کامل
  Investigating --> ClosedBTP : بعد از بررسی، بی‌خطر بود
  ClosedFP --> TuningRequest : اگر تکراری است
  ClosedBTP --> TuningRequest : اگر تکراری است
  Closed --> Reopened : evidence جدید
  Reopened --> Investigating
  Closed --> [*]
```

هر گذار یک timestamp دارد.
همه‌ی metric‌های بخش 2.11 از همین timestamp‌ها ساخته می‌شوند.
اگر تحلیل‌گر وضعیت ticket را سر وقت عوض نکند، metric دروغ می‌گوید.

سه قاعده که چرخه را سالم نگه می‌دارد :

- هر ticket در هر لحظه دقیقاً یک مالک دارد. «تیم» مالک نیست.
- هیچ ticket بدون verdict و دلیل بسته نمی‌شود.
- بسته شدن به‌عنوان FP یا BTP تکراری باید به یک درخواست tuning یا رفع ریشه وصل شود.

### 2.7 روش triage

‏triage یعنی در زمان محدود به یک تصمیم قابل دفاع برسی، نه این‌که کل حادثه را حل کنی.
کلمه از پزشکی اورژانس آمده : اول تشخیص بده چه کسی فوری است.

روش این فصل هفت مرحله دارد. checklist کامل در فایل `L1-01-triage-checklist.md` است.

```mermaid
flowchart TD
  S["0 : ticket را بردار، ack کن،<br/>تکراری بودن را چک کن"] --> Q1["1 : چه چیزی fire شد و چرا؟<br/>منطق rule و event خام"]
  Q1 --> Q2["2 : چه کسی و چه چیزی؟<br/>host، user، source، change مجاز"]
  Q2 --> Q3{"3 : event خام همان را نشان می‌دهد<br/>که rule ادعا می‌کند؟"}
  Q3 -->|نه| FP["False Positive<br/>دلیل mismatch را بنویس"]
  Q3 -->|بله| Q4{"فعالیت مجاز و<br/>مورد انتظار است؟<br/>با مدرک"}
  Q4 -->|بله| BTP["Benign True Positive"]
  Q4 -->|نه یا نمی‌دانم| Q5["4 : موفق شد؟<br/>15 دقیقه قبل و بعد"]
  Q5 --> Q6["5 : دامنه؟<br/>host و user دیگر"]
  Q6 --> TP["6 : True Positive یا Undetermined<br/>severity را دوباره بسنج، escalate"]
  FP --> D["7 : مستندسازی"]
  BTP --> D
  TP --> D
  FP -.->|تکراری| TU["درخواست tuning"]
  BTP -.->|تکراری| TU
```

چند اصل پشت این روش :

- اول event خام، بعد عنوان. عنوان rule نظر نویسنده‌ی rule است. event خام واقعیت است.
- ‏context از خود log مهم‌تر است. همان 4625 روی لپ‌تاپ یک کارمند و روی domain controller دو معنی دارد.
- «موفق شد یا نه» مهم‌ترین سؤال triage است. ده هزار تلاش ناموفق یک آمار است. یک تلاش موفق یک حادثه است.
- سقف زمان داشته باش. اگر در پانزده دقیقه به verdict نرسیدی، این خودش دلیل escalate است، نه نشانه‌ی ضعف.
- نبودِ evidence را هم ثابت کن. «چیزی ندیدم» بدون query یعنی «نگاه نکردم».

### 2.8 True positive، false positive و benign true positive

این بخش پرتکرارترین سؤال مصاحبه‌ی Tier 1 است.
دو سؤال جدا وجود دارد و بیشتر آدم‌ها آن‌ها را قاطی می‌کنند :

سؤال اول : آیا rule درست تشخیص داد؟ یعنی همان فعالیتی که rule برایش نوشته شده واقعاً اتفاق افتاده؟
سؤال دوم : آیا آن فعالیت مخرب یا غیرمجاز بود؟

| verdict | فعالیت واقعاً رخ داده؟ | مخرب یا غیرمجاز؟ | مثال در lab | اقدام |
|---|---|---|---|---|
| ‏True Positive (TP) | بله | بله | ده 4625 و بعد 4624 برای `m.rahimi` از 10.10.99.5 | ‏escalate، حادثه |
| ‏Benign True Positive (BTP) | بله | نه | ‏admin با تأیید change دستور `net group "Domain Admins" /domain` می‌زند | بستن با مدرک. اگر تکراری است، tuning یا رفع ریشه |
| ‏False Positive (FP) | نه | – | ‏rule «اجرای mimikatz» روی باز شدن فایل `mimikatz-detection-notes.txt` در notepad می‌زند | بستن. درخواست اصلاح rule |
| ‏False Negative (FN) | بله، ولی alert نیامد | بله | ‏password spray آهسته که به آستانه‌ی rule نمی‌رسد | ساخت detection جدید |
| ‏True Negative (TN) | نه | – | هیچ اتفاقی نیفتاده و alert هم نیامده | – |

چرا تفکیک FP از BTP مهم است؟ چون درمانشان فرق دارد.

- ‏FP یعنی منطق rule غلط است. درمان : rule را درست کن.
- ‏BTP یعنی منطق rule درست است ولی این محیط یک استثنای مشروع دارد. درمان : exception دقیق، یا بالا بردن context، یا رفع ریشه‌ی فعالیت.

اگر همه را FP بنامی، detection engineer نمی‌فهمد باید rule را عوض کند یا exception بنویسد.
و آمار «نرخ FP» بی‌معنی می‌شود.

دام بزرگ BTP : «مجاز است» باید مدرک داشته باشد.
‏«admin بود، حتماً کار خودش بوده» مدرک نیست.
حساب admin دقیقاً همان چیزی است که مهاجم دنبالش است.
مدرک یعنی شماره‌ی change، تأیید خود شخص از یک کانال دیگر، یا الگوی ثابت و مستندشده.

نام‌گذاری در ابزارها فرق دارد.
برای مثال Microsoft در Sentinel و Defender از دسته‌هایی مثل True positive، Benign positive (با توضیح «مشکوک ولی مورد انتظار») و False positive استفاده می‌کند و False positive را به «منطق غلط alert» و «داده‌ی نادرست» تفکیک می‌کند.
این را از حافظه نوشته‌ام و در این فصل دوباره چک نکردم. در فهرست موارد نامطمئن آمده.
بعضی تیم‌ها هم به BTP می‌گویند «true positive - benign» یا «expected activity».
در هر تیم جدید، اول تعریف‌های همان تیم را بپرس.

یک حالت چهارم هم در عمل لازم است : Undetermined.
وقتی evidence برای هیچ‌کدام کافی نیست.
‏Tier 1 نباید با Undetermined ببندد. باید escalate کند.

### 2.9 Severity، priority و معیار escalation

‏severity یعنی شدت اثر. priority یعنی ترتیب رسیدگی.
در بیشتر SOC‌ها این دو را یکی می‌گیرند و با P1 تا P4 نشان می‌دهند.
سطح alert در SIEM (مثلاً level 10 در Wazuh) فقط نقطه‌ی شروع است.
‏severity واقعی را سه چیز تعیین می‌کند : اهمیت دارایی، سطح دسترسی حساب درگیر، و evidence موفقیت.

ماتریسی که در این فصل استفاده می‌کنیم.
این ماتریس طراحی همین کتاب است، نه یک استاندارد. هر سازمان عددهای خودش را دارد :

| سطح | چه موقع | مثال | ‏ack حداکثر | ‏verdict حداکثر | ‏escalation |
|---|---|---|---|---|---|
| ‏P1 Critical | نفوذ تأییدشده و فعال روی دارایی حیاتی یا حساب privileged | ‏ransomware، logon موفق مشکوک با Domain Admin، خروج داده | 15 دقیقه | 30 دقیقه | فوری، با تلفن، به Tier 2 و incident lead |
| ‏P2 High | نفوذ محتمل یا تأییدشده روی یک کاربر یا host عادی | استفاده‌ی موفق از credential از منبع غیرمنتظره، بدافزار اجراشده روی یک کلاینت | 30 دقیقه | 60 دقیقه | به Tier 2 در همان شیفت |
| ‏P3 Medium | فعالیت مشکوک بدون نشانه‌ی موفقیت | ‏brute force ناموفق، اسکن داخلی | 2 ساعت | 4 ساعت | اگر TP است یا سقف زمان تمام شد |
| ‏P4 Low | نقض policy، بهداشت، اطلاع‌رسانی | تغییر فایل پیکربندی، نرم‌افزار غیرمجاز | 8 ساعت | 24 ساعت | معمولاً نه. به مالک سیستم ارجاع می‌شود |

معیارهای escalation سه دسته‌اند :

- بر اساس verdict : هر true positive تأییدشده.
- بر اساس اختیار : اقدامی لازم است که Tier 1 اجازه‌اش را ندارد، مثل isolate کردن سرور.
- بر اساس زمان : سقف triage تمام شد و verdict نداری.

و یک دسته‌ی چهارم که اغلب فراموش می‌شود :

- بر اساس نوع داده : داده‌ی شخصی، مالی یا هر چیزی که الزام گزارش‌دهی قانونی یا قراردادی دارد. این‌جا escalation به مدیریت می‌رود، نه فقط به Tier 2.

دو نوع escalation داریم.
‏functional escalation : به کسی که مهارت یا دسترسی بیشتری دارد.
‏hierarchical escalation : به کسی که اختیار تصمیم دارد.
از ITIL این دو را می‌شناسی. در SOC هم همان است.

### 2.10 SLA، SLO و OLA

این‌ها را از service desk می‌شناسی. فقط کاربردشان در SOC فرق دارد.

‏SLA : تعهد قراردادی به مشتری. مثلاً «ack هر alert با P1 در 15 دقیقه».
‏SLO : هدف داخلی که سخت‌گیرتر از SLA است تا حاشیه داشته باشی.
‏OLA : توافق بین تیم‌های داخلی. مثلاً «تیم IT در 30 دقیقه بعد از درخواست SOC حساب را غیرفعال می‌کند».

چیزی که در SLA یک SOC می‌آید :

- زمان ack بر اساس severity.
- زمان رسیدن به verdict اولیه.
- زمان اطلاع‌رسانی به مشتری برای حادثه‌ی تأییدشده.
- ساعت پوشش (8x5 یا 24x7).
- فاصله‌ی به‌روزرسانی در حادثه‌ی باز (مثلاً هر دو ساعت برای P1).

چیزی که نباید در SLA تعهد بدهی : زمان حل شدن حادثه.
نمی‌دانی مهاجم چه کرده و مشتری چقدر سریع همکاری می‌کند.
زمان پاسخ را تعهد بده، نه زمان پایان.

‏OLA را دست‌کم نگیر.
‏SOC معمولاً خودش دست به سیستم نمی‌زند.
اگر تیم IT شش ساعت بعد حساب را ببندد، زمان containment تو شش ساعت است، هر چقدر هم سریع تشخیص داده باشی.

### 2.11 Metric‌ها

‏metric‌ها از timestamp‌های چرخه‌ی ticket ساخته می‌شوند :

```mermaid
flowchart LR
  A["اولین فعالیت مهاجم"] -->|MTTD| B["alert"]
  B -->|MTTA| C["ack"]
  C --> D["verdict"]
  B -->|MTTT| D
  D --> E["contained"]
  B -->|MTTC| E
  E --> F["resolved"]
  B -->|MTTR| F
  A -->|dwell time| E
```

| ‏metric | تعریف در این کتاب | چه چیزی را می‌سنجد | دام |
|---|---|---|---|
| ‏MTTD (mean time to detect) | از اولین فعالیت مخرب تا alert یا تشخیص | کیفیت detection و پوشش log | فقط برای حادثه‌هایی حساب می‌شود که پیدا شده‌اند. آنچه پیدا نشده در آمار نیست |
| ‏MTTA (mean time to acknowledge) | از alert تا برداشتن ticket | ظرفیت صف و پوشش شیفت | با کلیک روی «assign» بدون شروع کار قابل تقلب است |
| ‏MTTT (mean time to triage) | از alert تا verdict | سرعت و کیفیت triage | فشار روی آن، ticket‌های بی‌کیفیت می‌سازد |
| ‏MTTC (mean time to contain) | از alert تا توقف گسترش | سرعت تصمیم و همکاری IT | به OLA تیم‌های دیگر وابسته است |
| ‏MTTR | از alert تا resolved | کل زنجیره‌ی پاسخ | حرف R چهار معنی دارد. پایین را ببین |
| ‏dwell time | از اولین فعالیت مخرب تا containment | کل زمانی که مهاجم آزاد بوده | فقط بعد از بررسی کامل معلوم می‌شود |
| نرخ FP به تفکیک rule | سهم FP از کل alert‌های هر rule | کیفیت rule | بدون تفکیک BTP بی‌معنی است |
| ‏alert به ازای هر تحلیل‌گر در شیفت | تعداد | بار کاری | عدد کم همیشه خوب نیست. شاید detection کم داری |

دام MTTR : حرف R در منابع مختلف respond، remediate، recover یا resolve است.
وقتی کسی عدد MTTR می‌دهد، اول بپرس ساعت از کجا شروع و کجا تمام می‌شود.
در این کتاب MTTR یعنی از alert تا resolved، و هر جا معنی دیگری باشد همان‌جا گفته می‌شود.
تعریف MTTD هم یکسان نیست. بعضی آن را تا لحظه‌ای که یک انسان تشخیص داد می‌شمارند، نه تا لحظه‌ی alert.

میانگین هم خودش دام است.
یک حادثه‌ی سه‌روزه میانگین یک ماه را خراب می‌کند.
کنار mean همیشه median و بدترین مورد را هم گزارش کن.

و قانون Goodhart : وقتی یک metric هدف شود، دیگر metric خوبی نیست.
اگر به تحلیل‌گر بابت «تعداد ticket بسته‌شده» پاداش بدهی، ticket‌ها سریع و بدون بررسی بسته می‌شوند.
‏metric خوب رفتار درست را تشویق می‌کند : مثلاً «درصد ticket‌هایی که در بازبینی کیفی قبول شدند».

‏metric‌های بلوغ که کمتر دیده می‌شوند ولی مهم‌ترند :

- پوشش log : چند درصد دارایی‌ها log می‌فرستند؟
- پوشش detection : برای کدام technique‌های ATT&CK حداقل یک rule تست‌شده داری؟
- درصد alert‌هایی که runbook دارند.
- تعداد detection جدید یا tune‌شده در ماه.
- درصد حادثه‌هایی که خود SOC پیدا کرد، در برابر آن‌هایی که کاربر یا شخص ثالث خبر داد.

### 2.12 مستندسازی

در SOC چیزی که نوشته نشده، انجام نشده.
دلیلش سه چیز است : نفر بعدی باید بتواند ادامه بدهد، شش ماه بعد باید بتوانی از تصمیمت دفاع کنی، و ممکن است کار به مرجع قانونی برسد.

| سند | چه چیزی است | چه کسی می‌نویسد | چه موقع |
|---|---|---|---|
| ‏ticket | ثبت کار روی یک alert یا incident | تحلیل‌گر | همزمان با کار، نه بعدش |
| ‏runbook | قدم‌های دقیق برای یک نوع alert مشخص | ‏Tier 2 و detection engineer | همراه هر rule جدید |
| ‏playbook | جریان پاسخ به یک نوع حادثه، شامل تصمیم‌ها و آدم‌ها | ‏SOC lead | قبل از حادثه |
| ‏SOP | روال‌های ثابت : تحویل شیفت، escalate، ارتباط با مشتری | ‏SOC lead | یک بار، با بازبینی دوره‌ای |
| ‏handover log | وضعیت در پایان هر شیفت | تحلیل‌گر شیفت | هر شیفت |
| ‏incident report | روایت کامل حادثه با timeline، ریشه و درس‌ها | ‏Tier 2 یا incident lead | بعد از حادثه |
| ‏knowledge base | چیزهای خاص این محیط : حساب‌های سرویس، اسکنرهای مجاز، رفتارهای عادی عجیب | همه | مداوم |

فرق runbook و playbook در منابع مختلف یکسان نیست و بعضی جاها برعکس به کار می‌رود.
در این کتاب : runbook قدم‌های فنی یک alert است، playbook جریان کل یک نوع حادثه.

قواعد نوشتن در ticket :

- واقعیت را از برداشت جدا کن. «4624 از 10.10.99.5 در 05:38:15Z» واقعیت است. «حساب compromise شده» برداشت است.
- همیشه زمان با time zone. بهترین کار : همه چیز به UTC.
- ‏query را بگذار، نه فقط نتیجه را. نفر بعدی باید بتواند تکرارش کند.
- آنچه چک نکردی را هم بنویس. این از هر چیز دیگری برای Tier 2 مفیدتر است.
- داده‌ی حساس : password، token، محتوای ایمیل و داده‌ی شخصی را در ticket کپی نکن. به محل امن evidence ارجاع بده.

نکته‌ی محرمانگی : ticket، log و evidence مشتری محرمانه‌اند.
آن‌ها را در ابزار عمومی، چت شخصی یا سرویس آنلاین paste نکن.
حتی یک hostname داخلی برای مهاجم اطلاعات است.

### 2.13 یازده strategy کتاب MITRE

کتاب 11 Strategies of a World-Class Cybersecurity Operations Center را Kathryn Knerler، Ingrid Parker و Carson Zimmerman نوشته‌اند و MITRE در سال 2022 منتشر کرده.
نسخه‌ی بازنویسی‌شده‌ی کتاب قدیمی‌تر «Ten Strategies» است.
‏PDF کتاب و خلاصه‌ی آن رایگان از سایت MITRE قابل دانلود است.
موضوع و ترتیب یازده strategy را در این فصل با منبع رسمی چک کردم. عبارت دقیق انگلیسی هر عنوان را از حافظه نوشته‌ام (در فهرست موارد نامطمئن آمده).
توضیح‌های ستون سوم و چهارم برداشت من است، نه نقل از کتاب.

| # | ‏strategy | معنی عملی | سؤالی که باید از خودت یا مشتری بپرسی |
|---|---|---|---|
| 1 | ‏Know what you are protecting and why | قبل از rule، دارایی و مأموریت کسب‌وکار را بشناس | اگر فقط پنج سیستم را بتوانی نگه داری، کدام‌ها؟ |
| 2 | ‏Give the SOC the authority to do its job | ‏SOC باید اختیار مکتوب داشته باشد : دیدن log، دستور isolate، دسترسی به آدم‌ها | ساعت سه صبح چه کسی اجازه دارد یک سرور را از شبکه جدا کند؟ |
| 3 | ‏Build a SOC structure to match your organizational needs | ساختار را با اندازه و نیاز سازمان جور کن. یک مدل برای همه نیست | داخلی، بیرونی یا ترکیبی؟ 8x5 یا 24x7؟ |
| 4 | ‏Hire and grow quality staff | آدم مهم‌تر از ابزار است. مسیر رشد بده تا نمانند و نسوزند | یک Tier 1 بعد از یک سال چه چیزی بلد است که روز اول بلد نبود؟ |
| 5 | ‏Prioritize incident response | وقتی حادثه شد، باید از قبل معلوم باشد چه کسی چه می‌کند | آخرین باری که پاسخ به حادثه را تمرین کردید کی بود؟ |
| 6 | ‏Illuminate adversaries with cyber threat intelligence | بدان چه کسی و چطور به سازمانی مثل تو حمله می‌کند، و detection را با آن اولویت بده | سه technique محتمل‌تر علیه این سازمان کدام‌اند؟ |
| 7 | ‏Select and collect the right data | نه همه‌ی log‌ها، بلکه log‌های درست. هر منبع باید به یک سؤال جواب بدهد | این log به کدام detection یا کدام سؤال investigation کمک می‌کند؟ |
| 8 | ‏Leverage tools to support analyst workflow | ابزار باید جریان کار تحلیل‌گر را کوتاه کند، نه این‌که ده کنسول جدا بسازد | برای triage یک alert چند پنجره باید باز شود؟ |
| 9 | ‏Communicate clearly, collaborate often, share generously | با IT، مدیریت، کاربران و SOC‌های دیگر حرف بزن | مدیر IT آخرین بار کی از SOC چیز مفیدی شنید؟ |
| 10 | ‏Measure performance to improve performance | بسنج تا بهتر شوی، نه برای زیبا کردن گزارش | کدام metric ماه گذشته باعث یک تغییر واقعی شد؟ |
| 11 | ‏Turn up the volume by expanding SOC functionality | وقتی پایه محکم شد، hunt، red و purple team، deception و تحلیل بدافزار اضافه کن | پایه واقعاً محکم است، یا داریم روی شن می‌سازیم؟ |

ترتیب مهم است.
‏strategy 1 تا 3 پایه‌اند : چه چیزی را، با چه اختیاری، با چه ساختاری.
بیشتر SOC‌های ناموفق از strategy 8 شروع کرده‌اند : اول ابزار خریده‌اند.

کتاب در Strategy 3 چند مدل سازمانی هم معرفی می‌کند، از «امنیت به‌عنوان وظیفه‌ی جانبی» تا SOC متمرکز، توزیع‌شده، federated، هماهنگ‌کننده و SOC مدیریت‌شده (MSSP).
نام دقیق و تعداد مدل‌ها را از حافظه نوشته‌ام و در فهرست موارد نامطمئن آمده.

### 2.14 جای SOC در NIST SP 800-61r3

در مصاحبه هنوز چرخه‌ی چهارمرحله‌ای قدیمی را می‌پرسند، پس هر دو را بدان.

نسخه‌ی قدیمی، یعنی SP 800-61r2 از سال 2012، چهار مرحله داشت :
‏Preparation، سپس Detection and Analysis، سپس Containment, Eradication and Recovery، و در آخر Post-Incident Activity.

نسخه‌ی r3 (آوریل 2025) جای r2 را گرفته و incident response را روی شش Function از CSF 2.0 می‌نشاند :

```mermaid
flowchart TB
  subgraph PREP["آمادگی و درس‌آموزی، همیشه در جریان"]
    GV["Govern"]
    ID["Identify<br/>شامل Improvement"]
    PR["Protect"]
  end
  subgraph IR["پاسخ به حادثه"]
    DE["Detect"] --> RS["Respond"] --> RC["Recover"]
  end
  PREP --> IR
  IR -->|درس‌ها| ID
```

تغییر اصلی نگاه : پاسخ به حادثه دیگر یک چرخه‌ی جدا نیست که گاهی اجرا شود. بخشی از مدیریت ریسک دائمی سازمان است.
و درس‌آموزی فقط مرحله‌ی آخر نیست. در همه‌ی مرحله‌ها جریان دارد.

‏SOC در این تصویر بیشتر در Detect و Respond زندگی می‌کند.
ولی همین فصل، یعنی نوشتن فرایند، نقش‌ها و اختیارها، کار Govern است.
و tuning بعد از هر FP تکراری، کار Improvement است.

## 3. SOC in Action

در این بخش یک صف واقعی را triage می‌کنیم : سه alert، سه verdict متفاوت.
بعد برای مهم‌ترینشان یک ticket بد و یک ticket خوب می‌نویسیم، escalate می‌کنیم و شیفت را تحویل می‌دهیم.
در آخر از ticket‌های یک هفته metric می‌گیریم.

### 3.1 توپولوژی

فقط ماشین‌هایی که این فصل استفاده می‌کند.
‏lab در فصل L1-03 ساخته می‌شود. آدرس WS01، WS02، SRV-LNX01 و روتر همان‌هایی است که فصل‌های BASE استفاده کرده‌اند.

```mermaid
flowchart LR
  subgraph ATK["attacker segment 10.10.99.0/24"]
    K["attacker<br/>10.10.99.5<br/>hostname KALI"]
  end
  R["MikroTik<br/>10.10.10.1"]
  subgraph LAN["corp.internal 10.10.10.0/24"]
    DC["DC01<br/>10.10.10.10<br/>agent 001"]
    W1["WS01<br/>10.10.10.21<br/>agent 002<br/>کاربر m.rahimi"]
    W2["WS02<br/>10.10.10.22<br/>agent 004<br/>کاربر h.ahmadi"]
    L["SRV-LNX01<br/>10.10.10.30<br/>agent 003"]
    WZ["Wazuh manager<br/>10.10.10.50"]
  end
  K -->|SMB 445| R --> W1
  L -->|SMB 445، job پشتیبان| DC
  DC -. log .-> WZ
  W1 -. log .-> WZ
  W2 -. log .-> WZ
  L -. log .-> WZ
  R -. syslog .-> WZ
```

آدم‌های این سناریو :

| نام | نقش |
|---|---|
| `s.karimi` | تحلیل‌گر Tier 1، شیفت صبح (03:30 تا 11:30 UTC، یعنی 07:00 تا 15:00 تهران) |
| `a.moradi` | تحلیل‌گر Tier 1، شیفت عصر |
| `r.hosseini` | تحلیل‌گر Tier 1، شیفت شب |
| `b.tehrani` | ‏Tier 2 و incident lead |
| `m.rahimi` | کارمند حسابداری، کاربر WS01، بدون دسترسی privileged |
| `h.ahmadi` | کارمند IT، کاربر WS02 |
| `svc-backup` | حساب سرویس job پشتیبان روی SRV-LNX01 |

### 3.2 شبیه‌سازی

هدف : ساختن alert سوم صف، یعنی password guessing روی یک حساب و بعد یک logon موفق.
این شبیه‌سازی فقط در lab ایزوله‌ی خودت اجرا می‌شود. روی هیچ سیستمی بدون مجوز کتبی اجرا نکن.

پیش‌نیازها :

- ‏audit policy برای Logon روی WS01 هم Success و هم Failure را ثبت کند (فصل BASE-01).
- از 10.10.99.0/24 به 10.10.10.21 روی پورت 445 در MikroTik اجازه و log باشد (در lab عمداً باز است).
- آستانه‌ی lockout را چک کن. اگر کمتر از 11 باشد، حساب قبل از logon موفق قفل می‌شود.

چک کردن lockout، روی DC01، در PowerShell :

```powershell
net accounts /domain
```

خط `Lockout threshold` را ببین.
در یک دامنه‌ی تازه معمولاً `Never` است. اگر در lab خودت عدد دارد، تعداد تلاش‌ها را کم نکن، چون rule به هشت شکست نیاز دارد. به‌جایش برای مدت تمرین threshold را بالا ببر و بعد برگردان.

اجرای شبیه‌سازی، روی ماشین attacker (10.10.99.5)، در bash :

```bash
for i in $(seq 1 10); do
  smbclient -L //10.10.10.21 -U "CORP/m.rahimi%Wrong-Pass-$i"
  sleep 2
done
smbclient -L //10.10.10.21 -U 'CORP/m.rahimi%<password واقعی این حساب در lab>'
```

پارامترها : `-L` یعنی فقط فهرست share‌ها را بگیر. `-U` نام کاربر و password را با `%` جدا می‌گیرد.
ده تلاش اول باید `NT_STATUS_LOGON_FAILURE` بدهند. تلاش آخر باید فهرست share‌ها را نشان بدهد.
جایگزین : وقتی Atomic Red Team در فصل‌های بعد به lab اضافه شد، test‌های T1110.001 همین telemetry را می‌سازند.

دو alert دیگر صف را شبیه‌سازی نمی‌کنیم. فقط نمونه‌داده‌شان را می‌خوانیم.

### 3.3 صف در ساعت 05:40 UTC

تحلیل‌گر شیفت صبح، `s.karimi`، ساعت 05:40 UTC (09:10 تهران) به صف نگاه می‌کند.
محل : Wazuh dashboard، ماژول Threat Hunting، تب Events، با فیلتر `rule.level >= 10`.

```text
#   alert time (UTC)      rule    level  agent  description
A1  2026-12-07 05:12:20   60204   10     DC01   Multiple Windows Logon Failures
A2  2026-12-07 05:31:07   100210  12     WS02   Possible Mimikatz execution
A3  2026-12-07 05:36:42   60204   10     WS01   Multiple Windows Logon Failures
```

درباره‌ی rule‌ها :

- ‏60204 از ruleset پیش‌فرض Wazuh است. وقتی چند شکست logon در یک بازه‌ی کوتاه ببیند fire می‌شود. در ruleset‌هایی که دیده‌ام آستانه هشت شکست در 240 ثانیه است. این عدد را در lab خودت در فایل rule چک کن.
- ‏100210 یک rule محلی فرضی است که یک مهندس قبلی نوشته : اگر کلمه‌ی `mimikatz` در command line یک process باشد، alert بده. این rule در ruleset پیش‌فرض نیست و در این فصل فایلش را نمی‌سازیم. نوشتن rule در فصل L1-02 شروع می‌شود.

کدام را اول برمی‌داری؟

جواب تازه‌کار یکی از این دو است : قدیمی‌ترین (A1)، یا بالاترین level ‏(A2).
جواب بهتر : اول یک دقیقه برای هر کدام، فقط event خام و context. بعد تصمیم.

نگاه یک‌دقیقه‌ای :

```text
A1  DC01   user svc-backup   source 10.10.10.30 (SRV-LNX01)   8 failures   05:12:01-05:12:19Z
A2  WS02   user h.ahmadi     image notepad.exe   cmdline ...\mimikatz-detection-notes.txt
A3  WS01   user m.rahimi     source 10.10.99.5 (not in inventory)   workstation KALI
```

‏A1 از یک سرور شناخته‌شده‌ی داخلی است.
‏A2 با level 12 ترسناک است، ولی image آن notepad است.
‏A3 از یک segment می‌آید که در فهرست دارایی‌ها نیست، با hostname ‏`KALI`.
پس ترتیب : A3، بعد A1، بعد A2.
‏level در SIEM اولویت واقعی نیست. منبع ناشناس و نشانه‌ی موفقیت اولویت واقعی است.

### 3.4 Triage کامل A3 با checklist

مرحله‌ها همان مرحله‌های `L1-01-triage-checklist.md` هستند.

#### مرحله‌ی 0 : برداشتن ticket

‏ticket شماره‌ی T-1027 ساخته و به `s.karimi` assign می‌شود.
زمان ack ‏: 05:43:00Z. یعنی شش دقیقه و هجده ثانیه بعد از alert.
جست‌وجوی ticket‌های قبلی برای `m.rahimi`، `WS01` و `10.10.99.5` در هفت روز گذشته : دو ticket قدیمی 60204 روی WS01 (T-1005 و T-1016)، هر دو شب، هر دو BTP، هیچ‌کدام از این IP نبوده‌اند.

#### مرحله‌ی 1 : چه چیزی fire شد و چرا

‏alert خام، در dashboard با باز کردن سطر و انتخاب تب JSON :

```json
{
  "timestamp": "2026-12-07T05:36:42.118+0000",
  "rule": {
    "id": "60204",
    "level": 10,
    "description": "Multiple Windows Logon Failures",
    "frequency": 8,
    "firedtimes": 1,
    "groups": ["windows", "windows_security", "authentication_failures"],
    "mitre": { "id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"] }
  },
  "agent": { "id": "002", "name": "WS01", "ip": "10.10.10.21" },
  "manager": { "name": "wazuh" },
  "id": "1796621802.4821733",
  "decoder": { "name": "windows_eventchannel" },
  "location": "EventChannel",
  "data": {
    "win": {
      "system": {
        "providerName": "Microsoft-Windows-Security-Auditing",
        "eventID": "4625",
        "channel": "Security",
        "computer": "WS01.corp.internal",
        "systemTime": "2026-12-07T05:36:41.3051240Z"
      },
      "eventdata": {
        "targetUserName": "m.rahimi",
        "targetDomainName": "CORP",
        "status": "0xc000006d",
        "subStatus": "0xc000006a",
        "logonType": "3",
        "logonProcessName": "NtLmSsp",
        "authenticationPackageName": "NTLM",
        "workstationName": "KALI",
        "ipAddress": "10.10.99.5",
        "ipPort": "40222"
      }
    }
  }
}
```

فیلد به فیلد :

| فیلد | مقدار | یعنی چه | عادی یا مشکوک |
|---|---|---|---|
| `timestamp` | 05:36:42.118+0000 | زمانی که manager alert را ساخت، به UTC | – |
| `data.win.system.systemTime` | 05:36:41.305Z | زمان خود event روی WS01 | فاصله‌ی زیر یک ثانیه با `timestamp` عادی است. فاصله‌ی چند دقیقه‌ای یعنی مشکل ساعت یا تأخیر agent |
| `rule.frequency` | 8 | ‏rule بعد از این تعداد تطابق fire شده | – |
| `rule.firedtimes` | 1 | چندمین بار است که این rule از زمان آخرین راه‌اندازی manager روی این agent fire می‌شود | عدد بالا یعنی rule پرسروصدا یا حمله‌ی ادامه‌دار |
| `agent.name` | WS01 | ‏host ای که log را ثبت کرده، یعنی مقصد تلاش | – |
| `eventID` | 4625 | ‏logon ناموفق | به‌تنهایی عادی |
| `targetUserName` | m.rahimi | حسابی که امتحان شده | حساب واقعی و موجود |
| ‏`status` و `subStatus` | ‏0xc000006d و 0xc000006a | شکست logon، دلیل دقیق : نام کاربر درست، password غلط | ‏0xc0000064 یعنی کاربر وجود ندارد. تفاوت این دو مهم است |
| `logonType` | 3 | ‏logon از راه شبکه، مثل SMB | برای کلاینت، type 3 ورودی از یک کلاینت دیگر کم پیش می‌آید |
| `authenticationPackageName` | NTLM | احراز هویت با NTLM، نه Kerberos | ماشین خارج از دامنه یا اتصال با IP معمولاً NTLM می‌شود |
| `workstationName` | KALI | نامی که خود کلاینت اعلام کرده | در این سازمان چنین نامی وجود ندارد. ولی این فیلد را کلاینت پر می‌کند و قابل جعل است |
| `ipAddress` | 10.10.99.5 | منبع اتصال | خارج از 10.10.10.0/24، در inventory نیست |
| `ipPort` | 40222 | پورت مبدأ این تلاش | هر تلاش پورت متفاوت دارد، یعنی هر بار اتصال جدید |

نتیجه‌ی مرحله‌ی 1 : rule همان چیزی را دیده که برایش نوشته شده. شکست‌های پشت‌سرهم واقعی‌اند.

#### مرحله‌ی 2 : چه کسی و چه چیزی

‏host ‏: WS01، کلاینت Windows 11، ایستگاه کاری `m.rahimi` در حسابداری. criticality متوسط، ولی به share مالی دسترسی دارد.
‏user ‏: `m.rahimi`، کاربر عادی دامنه.
‏source ‏: 10.10.99.5. نه در inventory هست، نه در DHCP شبکه‌ی اداری.
‏change ‏: هیچ تست نفوذ یا change ثبت‌شده‌ای برای امروز نیست.

وضعیت حساب، روی DC01، در PowerShell (ماژول ActiveDirectory) :

```powershell
Get-ADUser m.rahimi -Properties Enabled,LockedOut,PasswordLastSet,LastBadPasswordAttempt,MemberOf |
  Select-Object SamAccountName,Enabled,LockedOut,PasswordLastSet,LastBadPasswordAttempt,MemberOf
```

چیزی که دنبالش هستی : حساب فعال است، قفل نشده، آخرین تغییر password کی بوده، و عضو چه گروه‌هایی است.
اگر `MemberOf` گروه privileged نشان بدهد، severity یک پله بالا می‌رود.

#### مرحله‌ی 3 : آیا واقعاً اتفاق افتاده

همه‌ی شکست‌ها از این منبع، در Threat Hunting، تب Events، بازه‌ی 05:20 تا 06:00 UTC، با DQL :

```text
agent.name:WS01 and data.win.system.eventID:4625 and data.win.eventdata.ipAddress:10.10.99.5
```

نتیجه : ده event، از 05:36:20Z تا 05:36:47Z، هر سه ثانیه یکی، همه برای `m.rahimi`، همه با subStatus ‏`0xc000006a`.

دو چیز از همین الگو معلوم می‌شود.
فاصله‌ی دقیق سه ثانیه یعنی ابزار، نه انسان. آدمی که password یادش رفته این‌قدر منظم تایپ نمی‌کند.
یک حساب و چند password یعنی password guessing ‏(T1110.001). اگر چند حساب و یک password بود، password spraying ‏(T1110.003) می‌شد.

تأیید از یک منبع مستقل : log روتر.
در همان تب، با DQL :

```text
full_log:"10.10.99.5" and full_log:"10.10.10.21:445"
```

نمونه‌ی یک خط (شکل دقیق به نسخه‌ی RouterOS و به decoder ای که در L1-03 می‌سازیم بستگی دارد) :

```text
Dec  7 05:36:20 10.10.10.1 firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac 08:00:27:5a:99:05, proto TCP (SYN), 10.10.99.5:40208->10.10.10.21:445, len 60
```

بخش `in:ether3` یعنی ترافیک از interface مربوط به segment دیگر وارد شده.
بخش `10.10.99.5:40208->10.10.10.21:445` همان اتصال SMB است.
یک نکته : این خط زمان را بدون سال و بدون time zone می‌دهد. syslog کلاسیک همین است. قبل از این‌که آن را کنار event‌های Windows بگذاری، مطمئن شو ساعت روتر روی چه منطقه‌ای است.

حالا دو منبع مستقل یک چیز را می‌گویند. فعالیت واقعی است. پس FP نیست.

#### مرحله‌ی 4 : آیا موفق شد

این مهم‌ترین query کل triage است.
‏logon موفق برای این حساب یا از این منبع، همان تب، بازه‌ی 05:20 تا 06:00 UTC :

```text
data.win.system.eventID:4624 and (data.win.eventdata.ipAddress:10.10.99.5 or data.win.eventdata.targetUserName:m.rahimi)
```

نتیجه :

```text
time (UTC)            agent  event  rule   level  user      type  auth   source       logonId
2026-12-07 04:35:12   WS01   4624   60106  3      m.rahimi  2     Negotiate  127.0.0.1    0x2e81a4
2026-12-07 05:38:15   WS01   4624   60106  3      m.rahimi  3     NTLM   10.10.99.5   0x5a3f1c
```

سطر اول : logon type 2 (پای کنسول) ساعت 04:35 UTC یعنی 08:05 تهران. کاربر صبح آمده و وارد شده. عادی.
سطر دوم : logon type 3 با NTLM از 10.10.99.5، ساعت 05:38:15Z. یعنی 88 ثانیه بعد از آخرین شکست، همان منبع با password درست وارد شده.

این سطر در صف alert نبود.
‏rule مربوط به logon موفق در Wazuh سطح 3 دارد و صف ما از level 10 شروع می‌شود.
‏alert پرسروصدا شکست‌ها را نشان داد. اتفاق اصلی یک event سطح 3 بود که هیچ‌کس را خبر نکرد.
شماره‌ی rule یعنی 60106 را از حافظه نوشته‌ام. در lab خودت چک کن.

بعد از logon چه شد؟ همه‌ی event‌های WS01 از 05:38:00Z تا 05:55:00Z :

```text
agent.name:WS01 and (data.win.eventdata.targetLogonId:0x5a3f1c or data.win.eventdata.subjectLogonId:0x5a3f1c or data.win.eventdata.logonId:0x5a3f1c)
```

نتیجه : فقط یک event 4634 (logoff) در 05:38:16Z با همان logon ID.
یعنی session یک ثانیه طول کشیده. با رفتار `smbclient -L` جور است : وصل شو، فهرست share بگیر، قطع شو.
‏Sysmon روی WS01 در این بازه هیچ process جدیدی با این logon ID ثبت نکرده.

حد این نتیجه را هم بدان : «چیزی در SIEM نیست» با «چیزی نشده» یکی نیست.
اگر audit مربوط به file share روشن نباشد، دسترسی به share ثبت نمی‌شود.
این را در بخش «چک نشده» ticket می‌نویسیم.

تأیید با خود کاربر، از یک کانال دیگر : `s.karimi` به داخلی `m.rahimi` زنگ می‌زند.
کاربر پشت میزش است، مشکلی با password نداشته، و از هیچ دستگاه دیگری وارد نشده.
تماس تلفنی است، نه ایمیل. اگر حساب compromise شده باشد، ایمیلش هم قابل اعتماد نیست.

#### مرحله‌ی 5 : دامنه

همین منبع روی host‌های دیگر، هفت روز گذشته :

```text
data.win.eventdata.ipAddress:10.10.99.5 or data.srcip:10.10.99.5
```

نتیجه : فقط همان یازده event روی WS01. هیچ agent دیگری این IP را ندیده.

همین حساب روی host‌های دیگر، از 05:38:00Z به بعد :

```text
data.win.eventdata.targetUserName:m.rahimi and data.win.system.eventID:(4624 or 4625 or 4776 or 4768 or 4769) and not agent.name:WS01
```

نتیجه : روی DC01 ده event 4776 با کد خطای `0xc000006a` و یک 4776 موفق در 05:38:15Z، همه با workstation ‏`KALI`.
این طبیعی است : WS01 برای تأیید password با NTLM از domain controller می‌پرسد و DC آن را با 4776 ثبت می‌کند.
هیچ استفاده‌ی دیگری از حساب روی host دیگر دیده نمی‌شود.

#### مرحله‌ی 6 : verdict و اقدام

‏verdict ‏: True Positive.
دلیل در یک خط : password guessing خودکار از منبع ناشناس، که به logon موفق با حساب واقعی کاربر ختم شد، و خود کاربر آن را تأیید نمی‌کند.

‏ATT&CK، نسخه‌ی v20.1 :

- ‏T1110.001 ‏: Brute Force: Password Guessing
- ‏T1078.002 ‏: Valid Accounts: Domain Accounts
- ‏T1135 ‏: Network Share Discovery (محتمل، بر اساس رفتار session یک‌ثانیه‌ای. تأیید نشده)

‏severity ‏: alert با level 10 آمد که در ماتریس ما P3 است. با evidence موفقیت به P2 بالا می‌رود.
‏P1 نیست، چون حساب privileged نیست و نشانه‌ای از فعالیت بعد از logon نداریم.

اقدام : escalate به Tier 2.
غیرفعال کردن حساب در این سازمان جزو اقدام‌های از پیش تأییدشده‌ی Tier 1 نیست (بخش 4 را ببین). پس `s.karimi` آن را توصیه می‌کند، نه اجرا.
زمان verdict ‏: 05:55:00Z. سیزده دقیقه بعد از ack و هجده دقیقه بعد از alert.

### 3.5 دو alert دیگر، کوتاه

#### A1 : شکست‌های svc-backup روی DC01

‏event خام : هشت 4625 روی DC01 بین 05:12:01Z و 05:12:19Z، حساب `svc-backup`، منبع 10.10.10.30، logon type 3، subStatus ‏`0xc000006a`.
‏context ‏: 10.10.10.30 همان SRV-LNX01 است و job پشتیبان شبانه از آن‌جا share روی DC01 را mount می‌کند.

جست‌وجوی ticket‌های قبلی : همین alert، همین ساعت، هر روز از 30 نوامبر. هفت ticket (T-1001، T-1007، T-1011، T-1014، T-1018، T-1022، T-1024)، همه با verdict ‏BTP بسته شده‌اند.

چه چیزی 29 نوامبر عوض شد؟ روی DC01، در Threat Hunting :

```text
agent.name:DC01 and data.win.system.eventID:4724 and data.win.eventdata.targetUserName:svc-backup
```

نتیجه : یک event 4724 (reset شدن password یک حساب) در 2026-11-29T10:14:33Z توسط یک admin.
پس password حساب سرویس عوض شده و فایل credential روی SRV-LNX01 به‌روز نشده.

قبل از بستن، دو چک که تازه‌کار معمولاً نمی‌کند :

- آیا مورد امروز دقیقاً شبیه روزهای قبل است؟ همان منبع، همان تعداد، همان ساعت. بله.
- آیا بعد از شکست‌ها logon موفقی برای `svc-backup` از جایی هست؟ نه.

‏verdict ‏: Benign True Positive.
ولی BTP یعنی «مخرب نیست»، نه «مشکلی نیست».
این‌جا دو مشکل واقعی وجود دارد :
پشتیبان‌گیری هشت روز است fail می‌شود. این یک ریسک عملیاتی جدی است و باید به IT خبر داده شود.
و هشت ticket برای یک ریشه بسته شده، بدون این‌که کسی ریشه را رفع کند.
اقدام : ticket شماره‌ی T-1025 بسته می‌شود، با ارجاع به IT برای به‌روز کردن credential و یک درخواست رفع ریشه.

#### A2 : «Possible Mimikatz execution» روی WS02

‏event خام، Sysmon Event ID 1 (ساخت process) :

```text
UtcTime          : 2026-12-07 05:31:06.412
Image            : C:\Windows\System32\notepad.exe
OriginalFileName : NOTEPAD.EXE
CommandLine      : "C:\Windows\System32\notepad.exe" C:\Users\h.ahmadi\Documents\mimikatz-detection-notes.txt
User             : CORP\h.ahmadi
ParentImage      : C:\Windows\explorer.exe
```

‏rule ادعا می‌کند mimikatz اجرا شده.
چیزی که اجرا شده notepad است، از مسیر اصلی سیستم، با parent عادی، که یک فایل متنی با این نام را باز کرده.
‏rule فقط کلمه را در command line دیده.
پس فعالیتی که rule برایش نوشته شده اصلاً رخ نداده.

‏verdict ‏: False Positive.
این BTP نیست. فرقش با A1 این است : در A1 شکست logon واقعاً رخ داده بود. این‌جا اجرای mimikatz رخ نداده.
اقدام : ticket شماره‌ی T-1026 بسته می‌شود، با درخواست اصلاح rule.
پیشنهاد اصلاح : rule باید روی `Image`، `OriginalFileName` یا رفتار process تطابق بدهد، نه روی یک کلمه در آرگومان. جزئیاتش در L1-02 می‌آید.
یادداشت : این rule در هفته‌ی گذشته پنج بار fire شده و هر پنج بار FP بوده (بخش 3.9).

### 3.6 Ticket بد در برابر ticket خوب

هر دو برای همان A3 هستند.

#### نسخه‌ی بد

```text
Title    : Logon failures
Severity : High
Notes    : Multiple failed logins on WS01. Looks like brute force.
           Checked the logs, later there is a successful login so the user
           probably remembered the password. Seems ok. Closing as false positive.
```

چرا بد است :

- عنوان چیزی نمی‌گوید. کدام host، کدام user، از کجا.
- هیچ زمانی ندارد. نه UTC، نه محلی.
- منبع اتصال اصلاً ذکر نشده. مهم‌ترین واقعیت این مورد جا افتاده.
- عبارت «Checked the logs» قابل تکرار نیست. کدام log، با چه query، در چه بازه‌ای.
- ‏logon موفق را دیده و آن را به نفع بی‌خطر بودن تفسیر کرده، بدون این‌که بپرسد از کجا بوده.
- ‏verdict غلط است. حتی اگر بی‌خطر بود، FP نبود، چون شکست‌ها واقعی بودند.
- کلمه‌های «probably» و «seems» یعنی حدس. هیچ تأییدی از کاربر یا منبع دوم نیست.
- شش ماه بعد هیچ‌کس نمی‌تواند از این ticket بفهمد چه شده.

این ticket یک حادثه‌ی واقعی را می‌بندد.

#### نسخه‌ی خوب

قالب خالی در `L1-01-ticket-template.md` است.
متن ticket را در عمل به زبان کاری تیم بنویس. این‌جا انگلیسی است چون بیشتر SOC‌ها و ابزارها همین‌طورند.

```text
Ticket ID        : T-1027
Title            : Password guessing then successful NTLM logon on WS01 - m.rahimi from 10.10.99.5
Severity         : P3 -> P2 (raised: successful logon after failures from unknown source)
Status           : Escalated
Analyst / shift  : s.karimi / day
Alert time (UTC) : 2026-12-07 05:36:42
Ack time (UTC)   : 2026-12-07 05:43:00
Verdict time(UTC): 2026-12-07 05:55:00

1. SUMMARY
   10.10.99.5 (not in inventory, self-reported name KALI) made 10 failed SMB logons
   as CORP\m.rahimi to WS01 in 27 seconds, then logged on successfully 88 seconds
   later. The user denies the activity. Session lasted 1 second.

2. ALERT
   Rule ID / name / level : 60204 / Multiple Windows Logon Failures / 10
   Log source             : WS01 Security log via Wazuh agent 002
   Why it fired           : 8 x event 4625 inside the rule time window

3. CONTEXT
   Host   : WS01 10.10.10.21, Windows 11 client, accounting, medium criticality
   User   : m.rahimi, standard domain user, no privileged groups
   Source : 10.10.99.5, outside 10.10.10.0/24, not in inventory or DHCP
   Approved change or test in this window : no (change calendar checked)

4. EVIDENCE
   - 05:36:20-05:36:47  WS01 Security  10 x 4625, type 3, NTLM, subStatus 0xC000006A,
                        target m.rahimi, source 10.10.99.5, one attempt every 3 s
   - 05:36:20           MikroTik       forward in:ether3 10.10.99.5:40208 -> 10.10.10.21:445
   - 05:36:20-05:36:47  DC01 Security  10 x 4776 error 0xC000006A, workstation KALI
   - 05:38:15           WS01 Security  4624, type 3, NTLM, m.rahimi, source 10.10.99.5,
                        logon ID 0x5A3F1C
   - 05:38:15           DC01 Security  4776 success, workstation KALI
   - 05:38:16           WS01 Security  4634 logoff, logon ID 0x5A3F1C
   - 04:35:12           WS01 Security  4624 type 2, m.rahimi (normal morning logon)
   - 05:49              Phone call to m.rahimi (ext. 214): at desk, no password problem,
                        no other device used
   Queries used (Wazuh dashboard > Threat Hunting > Events, 05:20-06:00 UTC):
   - agent.name:WS01 and data.win.system.eventID:4625 and data.win.eventdata.ipAddress:10.10.99.5
   - data.win.system.eventID:4624 and (data.win.eventdata.ipAddress:10.10.99.5 or data.win.eventdata.targetUserName:m.rahimi)
   - data.win.eventdata.ipAddress:10.10.99.5 or data.srcip:10.10.99.5        (last 7 days)

5. ANALYSIS
   Did the activity really happen : yes, confirmed by three sources (WS01, DC01, router)
   Did it succeed                 : yes, valid password used at 05:38:15
   Scope                          : only WS01 and only m.rahimi seen so far
   ATT&CK (v20.1)                 : T1110.001, T1078.002, T1135 (probable, not confirmed)

6. VERDICT
   True Positive
   Reason : automated guessing from an unknown source ended in a successful logon
            that the account owner denies.

7. ACTIONS
   Taken        : none on systems. User contacted by phone 05:49.
   Recommended  : disable or reset m.rahimi; block 10.10.99.5 at the router;
                  identify the device behind 10.10.99.5 and how it reached VLAN 10.10.10.0/24
   Escalated to : b.tehrani (Tier 2) at 05:57
   Tuning       : request a correlation rule "successful logon after 60204 from the
                  same source" so the success raises an alert by itself

8. NOT CHECKED / OPEN QUESTIONS
   - Whether any share or file was read during the 1-second session
     (file share auditing 5140/5145 status on WS01 unknown)
   - How the correct password was obtained
   - Hosts that do not send logs to Wazuh
   - Mailbox and VPN use of the account

9. IOCs
   - 10.10.99.5, workstation name KALI, MAC 08:00:27:5a:99:05 (from router log)
```

چه چیزی این را خوب می‌کند :

- عنوان به‌تنهایی کل ماجرا را می‌گوید.
- هر ادعا یک evidence با زمان و منبع دارد.
- واقعیت (بخش 4) از برداشت (بخش 5) جدا است.
- ‏query‌ها قابل کپی و تکرارند.
- بخش 8 صادقانه می‌گوید چه چیزی معلوم نیست. Tier 2 از همین‌جا شروع می‌کند.
- هیچ password یا داده‌ی شخصی در ticket نیست.

### 3.7 Escalation

قالب خالی در `L1-01-escalation-template.md` است.
‏P2 است، پس پیام و ticket کافی است. اگر P1 بود اول تلفن.

```text
ESCALATION  T-1027   P2
To: b.tehrani (Tier 2)   From: s.karimi (Tier 1, day)   Time: 2026-12-07 05:57 UTC

1. WHAT HAPPENED
   An unknown device (10.10.99.5, "KALI") guessed the password of CORP\m.rahimi over
   SMB against WS01 and logged on successfully at 05:38:15 UTC.

2. WHY IT MATTERS
   A valid domain credential is in the hands of an unknown party inside the network.
   m.rahimi has access to the finance share. Source segment is not in our inventory.

3. EVIDENCE
   05:36:20-05:36:47 | WS01 4625 x10, DC01 4776 x10 | failures, 3 s apart, NTLM
   05:38:15          | WS01 4624 type 3, DC01 4776  | success from 10.10.99.5
   05:38:16          | WS01 4634                    | session closed after 1 s
   05:49             | phone, m.rahimi              | denies the activity

4. WHAT I CHECKED
   - No other host has seen 10.10.99.5 in the last 7 days
   - No other use of m.rahimi outside WS01 and DC01 since 05:38
   - No new process on WS01 tied to logon ID 0x5A3F1C (Sysmon)
   - No approved test or change today

5. WHAT I DID NOT CHECK / DO NOT KNOW
   - File share access during the session (auditing status unknown)
   - How the password was obtained
   - Hosts without a Wazuh agent
   - What 10.10.99.5 physically is and how it routes to the LAN

6. ACTIONS ALREADY TAKEN
   - None on systems. User informed by phone and told not to change anything yet.

7. WHAT I NEED FROM YOU
   - Approval to have IT disable m.rahimi and block 10.10.99.5 at the router
   - Decision whether WS01 needs deeper collection

8. RECOMMENDED NEXT STEPS
   - Disable account, then reset password and review group membership
   - Block and then locate 10.10.99.5 (router ARP and DHCP tables, switch port)
   - Check password hygiene: was this password reused or guessable

9. IOCs AND PIVOTS
   10.10.99.5 | KALI | 08:00:27:5a:99:05 | logon ID 0x5A3F1C on WS01
   Ticket T-1027 contains the queries.

Next update due : 06:30 UTC
Contact         : s.karimi, SOC desk ext. 201
```

ادامه‌ی ماجرا برای کامل شدن timeline :
ساعت 06:01Z، `b.tehrani` مورد را می‌پذیرد.
به درخواست او، IT ساعت 06:08Z حساب را غیرفعال می‌کند و ساعت 06:12Z ‏10.10.99.5 در MikroTik block می‌شود.
دستوری که IT روی DC01 اجرا می‌کند :

```powershell
Disable-ADAccount -Identity m.rahimi
Get-ADUser m.rahimi -Properties Enabled | Select-Object SamAccountName,Enabled
```

خط دوم برای تأیید است. باید `Enabled : False` برگرداند.
یادآوری : غیرفعال کردن حساب session‌های باز و ticket‌های Kerberos موجود را فوراً نمی‌بندد. جزئیاتش در فصل‌های L2 می‌آید.

زمان‌های این مورد :

```text
alert      05:36:42Z
ack        05:43:00Z    TTA  6 min 18 s     (SLA P2 : 30 min)
verdict    05:55:00Z    TTT 18 min 18 s     (SLA P2 : 60 min)
contained  06:12:00Z    TTC 35 min 18 s
first malicious activity 05:36:20Z -> alert 05:36:42Z : TTD 22 s
```

### 3.8 تحویل شیفت

ساعت 11:30 UTC ‏(15:00 تهران) شیفت صبح تمام می‌شود.
قالب خالی در `L1-01-shift-handover-template.md` است.

```text
SHIFT HANDOVER
Date / shift        : 2026-12-07 / day -> evening
Outgoing analyst    : s.karimi
Incoming analyst    : a.moradi
Handover time (UTC) : 11:25

1. ACTIVE INCIDENTS
   - T-1027 | P2 | contained (account disabled 06:08, IP blocked 06:12) | owner b.tehrani |
     next: IT is tracing 10.10.99.5 to a switch port | next update due 13:00

2. OPEN TICKETS HANDED OVER
   - none. T-1025 and T-1026 closed.

3. THINGS TO WATCH
   - Any event with source 10.10.99.0/24 on any host: treat as part of T-1027, tell b.tehrani
   - Any logon attempt as m.rahimi while the account is disabled (4625 subStatus 0xC0000072):
     someone is still trying the credential. Add to T-1027.
   - svc-backup failures on DC01 around 05:12 UTC are expected until IT fixes the job.
     Expected pattern: source 10.10.10.30, about 8 failures, no success.
     Anything outside that pattern is NOT expected.

4. PENDING ANSWERS
   - IT (ticket ref in T-1025): update svc-backup credential on SRV-LNX01. Asked 06:40, no answer yet.
   - Detection engineering: fix rule 100210 (T-1026). Asked 07:05.
   - IT: is file share auditing enabled on WS01. Asked by b.tehrani 06:20.

5. HEALTH OF THE SOC ITSELF
   Agents disconnected / log sources silent : none. 4 of 4 agents active at 11:20.
   Sensor, SIEM, disk, queue problems       : none
   Rules disabled or changed in this shift  : none

6. CHANGES AND MAINTENANCE
   - none planned for the evening shift

7. QUEUE NUMBERS
   Alerts level >= 10 : 3 | tickets opened 3 | closed FP 1 | closed BTP 1 | escalated 1
   Tickets still unacknowledged : 0

8. NOTES FOR TUNING OR PROCESS
   - A successful logon after a brute-force alert produced no alert of its own. Requested in T-1027.
   - svc-backup noise: 8 tickets for one root cause. Needs a root-cause fix, not an exception.

Incoming analyst confirms understanding : yes     Time (UTC): 11:32
```

نکته‌های این تحویل :

- هر مورد باز مالک، قدم بعدی و زمان به‌روزرسانی بعدی دارد.
- بخش 3 می‌گوید چه چیزی را نگاه کن و اگر دیدی چه کار کن. بدون این، شیفت عصر alert بعدی از 10.10.99.0/24 را از صفر شروع می‌کند.
- برای svc-backup الگوی مورد انتظار دقیق نوشته شده. این جلوی این را می‌گیرد که یک حمله‌ی واقعی روی همان حساب با برچسب «همان همیشگی» بسته شود.
- کد `0xC0000072` یعنی حساب غیرفعال است. دیدن آن بعد از containment یعنی کسی هنوز credential را امتحان می‌کند.
- بخش 5 سلامت خود SOC است. agent قطع‌شده یعنی سکوت، و سکوت با امنیت اشتباه گرفته می‌شود.

چک کردن وضعیت agent‌ها، روی Wazuh manager (10.10.10.50)، در shell با دسترسی root :

```bash
/var/ossec/bin/agent_control -l
```

هر agent باید `Active` باشد. `Disconnected` یا `Never connected` را در تحویل شیفت بنویس.
همین را در dashboard، بخش Agents summary هم می‌بینی (نام دقیق منو بین نسخه‌های 4.x کمی فرق دارد).

### 3.9 Metric از ticket‌های یک هفته

فایل `L1-01-sample-tickets.csv` خروجی ساختگی سیستم ticket برای هفته‌ی 30 نوامبر تا 6 دسامبر 2026 است : 24 ticket.
اسکریپت `L1-01-soc-metrics.py` از آن metric‌های بخش 2.11 را حساب می‌کند.
محل اجرا : هر host با Python 3.10 به بالا، مثلاً SRV-LNX01، در پوشه‌ی `L1-01/`.

```bash
python3 L1-01-soc-metrics.py L1-01-sample-tickets.csv
```

اسکریپت جدول SLA همین فصل را در متغیر `SLA_MIN` دارد. برای محیط دیگر همان را عوض کن.

خروجی مورد انتظار.
صادقانه : در این جلسه اجازه‌ی اجرای Python نداشتم. این خروجی را با دست از روی داده و منطق اسکریپت حساب کرده‌ام. اسکریپت را اجرا کن و اگر عددی فرق داشت، خروجی واقعی درست است (در فهرست موارد نامطمئن آمده).

```text
== Tickets: 24  (2026-11-30 .. 2026-12-06, UTC)

== Verdict mix
  TP    3   12.5%
  BTP  16   66.7%
  FP    5   20.8%
  escalated to Tier 2: 3 (12.5%)

== Per rule (tuning candidates first)
  rule     n  TP  BTP  FP  non-TP%  description
  100210   5   0    0   5   100.0%  Possible Mimikatz execution (local rule)
  550      3   0    3   0   100.0%  Integrity checksum changed
  5712     3   0    3   0   100.0%  sshd brute force non-existent user
  60204   11   2    9   0    81.8%  Multiple Windows Logon Failures
  60109    2   1    1   0    50.0%  User account enabled or created

== MTTA (alert -> acknowledge) by severity
  P1  mean     7.0 min | median     7.0 min | max     7.0 min | n=1
  P2  mean    24.1 min | median    12.5 min | max    68.0 min | n=8
  P3  mean    37.2 min | median    18.0 min | max   115.0 min | n=12
  P4  mean   175.7 min | median   190.0 min | max   270.0 min | n=3

== MTTA by shift
  day     mean    15.6 min | median    10.0 min | max    67.0 min | n=12
  evening mean    19.8 min | median    18.0 min | max    35.0 min | n=5
  night   mean   126.7 min | median   100.0 min | max   270.0 min | n=7

== MTTT (alert -> triage verdict), all tickets
  mean    69.0 min | median    40.0 min | max   282.0 min | n=24

== True positives only (n=3)
  MTTD (first activity -> alert)  mean     7.0 min | median     3.3 min | max    17.0 min | n=3
  MTTC (alert -> contained)       mean    83.0 min | median    70.0 min | max   134.0 min | n=3
  MTTR (alert -> resolved)        mean   886.7 min | median   939.3 min | max  1075.0 min | n=3

== SLA breaches (ack / triage, minutes)
  T-1009 P2 TP  shift=night   ack 68 > 30; triage 96 > 60
  T-1023 P2 FP  shift=night   ack 55 > 30; triage 78 > 60
  SLA compliance: 22/24 = 91.7%
```

خواندن این خروجی مثل یک SOC lead :

- ‏SLA compliance ‏91.7 درصد خوب به نظر می‌رسد. ولی هر دو نقض در شیفت شب است، و یکی از آن‌ها یک true positive بوده. عدد کلی مشکل را پنهان می‌کند.
- ‏MTTA شب 126.7 دقیقه است، در برابر 15.6 دقیقه در روز. این مشکل آدم نیست، مشکل پوشش است. یا شب یک نفر تنهاست، یا اصلاً کسی پشت کنسول نیست.
- ‏P2 ‏: mean ‏24.1 ولی median ‏12.5. دو مورد شبانه میانگین را دو برابر کرده‌اند. برای همین هر دو عدد را نگاه می‌کنیم.
- ‏rule شماره‌ی 100210 ‏: پنج از پنج FP. هر کدام حدود نیم ساعت وقت یک تحلیل‌گر. این rule یا باید اصلاح شود یا خاموش.
- ‏60204 ‏: یازده ticket که نُه تا BTP است، و هفت تا از آن نُه تا همان svc-backup است. یک رفع ریشه، تقریباً یک‌سوم کل ticket‌های هفته را حذف می‌کند.
- ‏550 و 5712 ‏: صد درصد BTP. نامزد exception دقیق یا پایین آوردن اولویت، نه خاموش کردن.
- ‏MTTD هفت دقیقه عالی به نظر می‌رسد. ولی فقط از سه حادثه‌ای حساب شده که پیدا شده‌اند. درباره‌ی آنچه پیدا نشده هیچ نمی‌گوید.
- ‏MTTR حدود پانزده ساعت است. بیشترش انتظار برای کار تیم‌های دیگر است، نه کار SOC. این را با OLA باید حل کرد.

شماره‌ی rule‌های 550، 5712 و 60109 را برای واقعی‌تر شدن نمونه از ruleset پیش‌فرض Wazuh آورده‌ام، از حافظه. توضیح دقیق هر کدام را در lab چک کن.

## 4. سناریوی عملی : case study، حداقل فرایند SOC برای یک شرکت 300 نفره

این یک case study طراحی است، نه یک تمرین فنی.
شرکت فرضی است. عددها و تصمیم‌ها فرض‌های من هستند و همان‌جا گفته می‌شوند.

### 4.1 صورت مسئله

یک شرکت بازرگانی با 300 کارمند از تو می‌خواهد «یک SOC» برایش راه بیندازی.

وضعیت موجود (فرض) :

- یک دفتر مرکزی و دو شعبه، با VPN بین آن‌ها.
- حدود 320 کلاینت Windows، 25 سرور، یک دامنه‌ی AD، Exchange داخلی، یک ERP مالی، file server.
- تیم IT پنج‌نفره. هیچ‌کس مسئول اختصاصی امنیت نیست.
- آنتی‌ویروس روی کلاینت‌ها هست. log‌ها هیچ جا جمع نمی‌شوند.
- بودجه محدود است. استخدام بیش از دو نفر ممکن نیست.

چرا حالا : یک شرکت هم‌صنف ransomware خورده، و یک مشتری بزرگ در قرارداد جدید «پایش امنیتی» خواسته.

### 4.2 نیازمندی‌ها

- تشخیص و پاسخ به حادثه‌های رایج : phishing، سرقت credential، بدافزار روی کلاینت، ransomware.
- زمان پاسخ تعریف‌شده و قابل اندازه‌گیری.
- مدرک قابل ارائه به مشتری که پایش واقعاً انجام می‌شود.
- حداکثر دو نیروی تمام‌وقت جدید.
- بدون وابستگی به محصول گران. ابزار پایه open source.

### 4.3 راه‌حل

طراحی را با یازده strategy جلو می‌بریم، ولی فقط حداقل هر کدام.

#### قدم 1 : چه چیزی را نگه می‌داریم (strategy 1)

یک جلسه‌ی دوساعته با مدیر مالی، مدیر IT و مدیرعامل.
خروجی : فهرست پنج دارایی حیاتی و یک جمله برای هر کدام که اگر از دست برود چه می‌شود.

| دارایی | چرا حیاتی | بدترین سناریو |
|---|---|---|
| ‏ERP مالی و پایگاه داده‌اش | فاکتور، حقوق، حساب مشتری | رمزگذاری یا دستکاری داده |
| ‏Active Directory | کلید همه چیز | ‏compromise شدن Domain Admin |
| ‏Exchange | ارتباط با مشتری، مسیر اصلی phishing | سرقت mailbox مدیران، جعل فاکتور |
| ‏file server | قراردادها | خروج داده، رمزگذاری |
| سیستم backup | آخرین خط دفاع در برابر ransomware | پاک شدن backup قبل از حمله |

همه‌ی تصمیم‌های بعدی، از log تا severity، به این جدول برمی‌گردد.

#### قدم 2 : اختیار (strategy 2)

یک charter یک‌صفحه‌ای با امضای مدیرعامل.
بدون این برگه، ساعت سه صبح هیچ‌کس جرئت نمی‌کند سرور را از شبکه جدا کند.

محتوای charter ‏:

- ‏SOC مسئول چیست و مسئول چه چیزی نیست.
- ‏SOC به چه log‌ها و سیستم‌هایی دسترسی دارد.
- چه کسی در حادثه تصمیم می‌گیرد، و جانشینش کیست.
- فهرست اقدام‌های از پیش تأییدشده.

فهرست اقدام‌های از پیش تأییدشده (فرض این طراحی) :

| اقدام | چه کسی بدون تأیید بیشتر | شرط | برگشت‌پذیر |
|---|---|---|---|
| ‏block کردن یک IP یا domain خارجی در firewall | تحلیل‌گر SOC | ‏TP تأییدشده، ثبت در ticket | بله |
| ‏isolate کردن یک کلاینت | تحلیل‌گر SOC | ‏TP تأییدشده، اطلاع به IT | بله |
| غیرفعال کردن حساب کاربر عادی | ‏SOC lead یا Tier 2 | ‏TP تأییدشده | بله |
| غیرفعال کردن حساب privileged یا سرویس | ‏SOC lead به‌همراه مدیر IT | ارزیابی اثر روی سرویس | بله، ولی با اثر جانبی |
| ‏isolate کردن سرور | ‏incident lead به‌همراه مالک سیستم | – | بله، با توقف سرویس |
| خاموش کردن یک سرویس کسب‌وکار | مدیرعامل یا جانشین | – | بسته به مورد |

این همان دلیلی است که در بخش 3.6، `s.karimi` غیرفعال کردن حساب را توصیه کرد و خودش اجرا نکرد.

#### قدم 3 : ساختار و پوشش (strategy 3)

حساب بخش 2.5 می‌گوید 24x7 داخلی حداقل پنج نفر می‌خواهد. بودجه دو نفر است.
پس 24x7 داخلی ممکن نیست، و باید این را صریح به مشتری گفت.

ساختار پیشنهادی : مدل ترکیبی.

```mermaid
flowchart TB
  subgraph DAY["ساعت اداری، 8x5"]
    A1["تحلیل‌گر 1"]
    A2["تحلیل‌گر 2"]
    LEAD["SOC lead پاره‌وقت<br/>(مشاور بیرونی یا مدیر IT)"]
  end
  subgraph OFF["خارج از ساعت اداری"]
    PAGE["page خودکار فقط برای P1"]
    ONCALL["on-call چرخشی<br/>دو تحلیل‌گر و دو نفر از IT"]
    MDR["اختیاری : سرویس MDR یا MSSP<br/>برای شب و تعطیل"]
  end
  IT["تیم IT : اجرای containment طبق OLA"]
  MGMT["مدیریت : تصمیم‌های کسب‌وکار"]
  A1 --> LEAD
  A2 --> LEAD
  PAGE --> ONCALL
  LEAD --> IT
  LEAD --> MGMT
  ONCALL --> LEAD
```

تصمیم‌ها و دلیلشان :

- دو تحلیل‌گر بدون Tier ‏: با دو نفر، Tier بندی معنی ندارد. هر دو triage می‌کنند و هر کس مورد خودش را تا آخر نگه می‌دارد.
- ‏SOC lead پاره‌وقت : escalation، بازبینی کیفی ticket‌ها، گزارش به مدیریت. این می‌تواند نقش تو به‌عنوان مشاور باشد.
- خارج از ساعت اداری : فقط alert‌های P1 با پیامک یا تماس به نفر on-call می‌رسد. بقیه تا صبح می‌مانند.
- ریسک پذیرفته‌شده : حادثه‌ی P2 که ساعت 23 شروع شود تا 8 صبح دیده نمی‌شود. این باید مکتوب و با امضای مدیریت باشد.
- اگر این ریسک قابل قبول نیست، تنها راه واقع‌بینانه سرویس بیرونی برای شب است، نه استخدام نفر سوم.

#### قدم 4 : آدم‌ها (strategy 4)

یکی از دو نفر را از همان تیم IT یا helpdesk بیاور.
محیط را می‌شناسد، و شناخت محیط نیمی از triage است.
نفر دوم از بیرون، با پایه‌ی امنیت.
برای هر دو یک مسیر رشد شش‌ماهه بنویس. تحلیل‌گری که فقط alert می‌بندد یک سال بیشتر نمی‌ماند.

#### قدم 5 : آمادگی پاسخ (strategy 5)

چهار playbook، هر کدام حداکثر دو صفحه :

- ‏phishing و سرقت حساب.
- بدافزار روی یک کلاینت.
- ‏ransomware.
- گم شدن دستگاه یا نشت داده.

به‌علاوه‌ی یک فهرست تماس چاپ‌شده : مدیران، IT، ISP، پشتیبان ERP، مشاور حقوقی.
چاپ‌شده، چون در ransomware ممکن است فایل و ایمیل در دسترس نباشد.
و سالی دو بار tabletop ‏: یک سناریو روی کاغذ، با حضور مدیریت.

#### قدم 6 : threat intelligence حداقلی (strategy 6)

بدون feed پولی.
سه منبع رایگان کافی است : فهرست آسیب‌پذیری‌های در حال سوءاستفاده از CISA ‏(KEV)، advisory‌های vendor‌های خودشان، و گزارش‌های عمومی درباره‌ی technique‌های رایج ransomware.
خروجی : فهرست ده technique محتمل، که ورودی قدم بعد است.

#### قدم 7 : log‌های درست (strategy 7)

نه همه چیز. به ترتیب اولویت :

| اولویت | منبع | به چه سؤالی جواب می‌دهد |
|---|---|---|
| 1 | ‏Security log روی domain controller‌ها | چه کسی، کجا، با چه حسابی logon کرد. تغییر حساب و گروه |
| 2 | ‏Sysmon و Security log روی سرورهای حیاتی | چه چیزی اجرا شد |
| 3 | ‏firewall و VPN | چه کسی از بیرون آمد، چه چیزی بیرون رفت |
| 4 | ‏Exchange و gateway ایمیل | چه ایمیلی به چه کسی رسید |
| 5 | آنتی‌ویروس یا EDR | چه چیزی تشخیص داده یا block شد |
| 6 | ‏Sysmon روی کلاینت‌ها | زنجیره‌ی process بعد از باز شدن attachment |
| 7 | ‏DNS | به کجا وصل شدند |
| 8 | سیستم backup | آیا backup سالم است، آیا کسی آن را پاک کرد |

‏retention ‏(فرض) : 90 روز قابل جست‌وجو، یک سال آرشیو.
دلیل : بسیاری از نفوذها هفته‌ها بعد کشف می‌شوند. عدد دقیق به الزام قرارداد و قانون بستگی دارد و باید با مشتری چک شود.
و همگام‌سازی زمان با NTP روی همه چیز. بدون آن timeline ممکن نیست.

#### قدم 8 : ابزار (strategy 8)

- ‏SIEM ‏: Wazuh 4.x. همان چیزی که در lab این کتاب است.
- ‏ticketing ‏: یک صف جدا در همان ابزار ITSM موجود شرکت، با فیلدهای قالب این فصل. ابزار case management اختصاصی مثل TheHive در فصل‌های بعد اضافه می‌شود.
- یک صف، یک کنسول. هر ابزار اضافه یک پنجره‌ی اضافه در هر triage است.
- شروع با ده تا پانزده use case، نه با همه‌ی rule‌های پیش‌فرض.

ده use case اول (فرض، بر اساس دارایی‌های قدم 1) :

| # | ‏use case | ‏severity پیش‌فرض |
|---|---|---|
| 1 | ‏logon موفق بعد از چند شکست از یک منبع | ‏P2 |
| 2 | تغییر عضویت گروه‌های privileged | ‏P2 |
| 3 | ساخت حساب جدید خارج از فرایند | ‏P3 |
| 4 | ‏logon حساب privileged روی host غیرمنتظره | ‏P2 |
| 5 | تشخیص بدافزار توسط آنتی‌ویروس که پاک نشده | ‏P2 |
| 6 | ‏process مشکوک از Office یا مرورگر (مثلاً Word که PowerShell اجرا می‌کند) | ‏P2 |
| 7 | پاک شدن log یا غیرفعال شدن ابزار امنیتی | ‏P1 |
| 8 | پاک شدن shadow copy یا backup | ‏P1 |
| 9 | ‏VPN از کشور یا ساعت غیرمعمول | ‏P3 |
| 10 | ‏rule جدید forward یا inbox rule مشکوک در Exchange | ‏P2 |

#### قدم 9 : ارتباط (strategy 9)

- یک کانال گزارش برای کاربران : یک آدرس ایمیل و یک شماره‌ی داخلی برای «چیز مشکوک دیدم».
- گزارش هفتگی یک‌صفحه‌ای به مدیر IT.
- گزارش ماهانه به مدیریت، به زبان کسب‌وکار.
- ‏OLA مکتوب با IT ‏: برای P1 اجرای درخواست containment در 15 دقیقه، برای P2 در 60 دقیقه.

#### قدم 10 : اندازه‌گیری (strategy 10)

فقط پنج metric ‏:

- ‏MTTA و MTTT به تفکیک severity، با median.
- درصد رعایت SLA.
- نسبت TP، BTP و FP به تفکیک rule.
- پوشش log ‏: چند درصد دارایی‌های قدم 1 و کل host‌ها log می‌فرستند.
- تعداد درخواست tuning باز و بسته‌شده در ماه.

‏SLA همان ماتریس بخش 2.9 است، با این قید که خارج از ساعت اداری فقط برای P1 برقرار است.

#### قدم 11 : بعداً (strategy 11)

در شش ماه اول هیچ‌چیز.
بعد از آن : یک hunt فصلی، و تست detection‌ها با Atomic Red Team.

#### حداقل سندها

هشت سند، همه کوتاه :

1. ‏charter با فهرست اقدام‌های از پیش تأییدشده.
2. فهرست دارایی‌های حیاتی.
3. ماتریس severity و SLA.
4. ‏triage checklist و قالب ticket.
5. قالب escalation و فهرست تماس.
6. قالب تحویل شیفت (این‌جا : تحویل پایان روز به on-call).
7. چهار playbook.
8. ‏knowledge base محیط : حساب‌های سرویس، اسکنرها، job‌های زمان‌بندی‌شده، رفتارهای عادی عجیب.

چهار تا از این هشت سند همین حالا در پوشه‌ی `L1-01/` هستند.

#### برنامه‌ی 90 روز اول

| بازه | کار |
|---|---|
| روز 1 تا 15 | جلسه‌ی دارایی‌ها، charter، امضا. انتخاب دو تحلیل‌گر |
| روز 15 تا 45 | نصب SIEM، وصل کردن منبع‌های اولویت 1 تا 4، همگام‌سازی زمان |
| روز 45 تا 60 | ده use case، نوشتن runbook برای هر کدام، ساخت صف ticket |
| روز 60 تا 75 | کار آزمایشی : triage واقعی، ثبت همه‌ی BTP‌ها در knowledge base، tuning |
| روز 75 تا 90 | اولین tabletop، اولین گزارش ماهانه، امضای OLA و SLA |

### 4.4 راستی‌آزمایی

از کجا بفهمیم این فرایند واقعاً کار می‌کند؟

- آزمون تزریق : ماهی یک بار یک فعالیت آزمایشی هماهنگ‌شده اجرا کن، مثل همان شبیه‌سازی بخش 3.2 در یک محیط تست. زمان از اجرا تا ticket و کیفیت ticket را بسنج.
- آزمون سکوت : یک agent را عمداً قطع کن. چند ساعت طول می‌کشد تا کسی بفهمد؟
- بازبینی کیفی : SOC lead هر هفته پنج ticket بسته‌شده را تصادفی با checklist مقایسه می‌کند.
- آزمون on-call ‏: یک alert آزمایشی P1 ساعت 22 بفرست. نفر on-call در چند دقیقه جواب می‌دهد؟
- آزمون اختیار : در tabletop بپرس «همین الان چه کسی اجازه دارد ERP را از شبکه جدا کند؟». اگر جواب یک نام مشخص نبود، charter کار نکرده.

ریسک‌های باقی‌مانده که باید مکتوب به مشتری گفته شود :

- پوشش شبانه فقط برای P1 است.
- دانش محیط در سر دو نفر است. مرخصی همزمان یعنی پوشش صفر.
- ‏host‌هایی که log نمی‌فرستند دیده نمی‌شوند.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- بستن با عنوان : alert را از روی نامش می‌بندند، بدون باز کردن event خام. پایان اول و دوم مثال 2.1 از روی عنوان قابل تشخیص نیستند.
- قاطی کردن FP و BTP ‏: همه‌ی «بی‌خطر»‌ها FP نامیده می‌شوند. نتیجه : آمار بی‌معنی و tuning غلط.
- ‏BTP بدون مدرک : «admin بود» یا «همیشه این‌طور است» به‌جای شماره‌ی change یا تأیید شخص.
- بستن BTP تکراری بدون رفع ریشه : مثل هشت ticket برای svc-backup. هر بار بیست دقیقه، و روزی که حمله‌ی واقعی بیاید در همان سروصدا گم می‌شود.
- اولویت با level ‏: level در SIEM را نویسنده‌ی rule بدون شناخت محیط تو گذاشته. دارایی و نشانه‌ی موفقیت اولویت را تعیین می‌کند.
- ندیدن logon موفق : بیشتر SIEM‌ها برای logon موفق alert نمی‌دهند. بعد از هر alert مربوط به brute force باید خودت دنبالش بگردی.
- زمان بدون time zone ‏: dashboard زمان را به وقت مرورگر نشان می‌دهد، log روتر به وقت روتر، و event خام به UTC. یک ticket با سه مرجع زمانی، timeline را سه ساعت و نیم جابه‌جا می‌کند.
- ‏escalate دیرهنگام : تحلیل‌گر می‌خواهد خودش حل کند و یک ساعت روی یک P1 می‌ماند. سقف زمان برای همین است.
- ‏escalate بی‌محتوا : «لطفاً نگاه کن، مشکوک است». Tier 2 باید از صفر شروع کند.
- تحویل شیفت شفاهی : آنچه نوشته نشده، تا صبح فراموش شده.
- اعتماد به سکوت : صف خالی یعنی یا حمله‌ای نیست، یا log نمی‌رسد. اول دومی را رد کن.
- ‏containment بدون اختیار : تحلیل‌گر با حسن نیت سرور را isolate می‌کند و سرویس فروش می‌خوابد. اختیار باید از قبل مکتوب باشد.
- تماس با کاربر از کانال compromise‌شده : به حسابی که مشکوک به سرقت است ایمیل می‌زنند و می‌پرسند «شما بودید؟». جواب «بله» را مهاجم می‌دهد.
- ‏metric به‌عنوان هدف : تعداد ticket بسته‌شده را پاداش می‌دهند و کیفیت سقوط می‌کند.
- کپی کردن داده‌ی حساس در ticket ‏: password در command line، محتوای ایمیل، شماره‌ی حساب. ticket را آدم‌های زیادی می‌بینند.
- شروع از ابزار : اول SIEM می‌خرند، بعد می‌پرسند چه چیزی را باید نگه دارند.
- نکته‌ی میدانی درباره‌ی `workstationName` در 4625 ‏: این فیلد را کلاینت پر می‌کند. نام `KALI` یک سرنخ خوب است، ولی نبودنش چیزی را ثابت نمی‌کند. به `ipAddress` بیشتر اعتماد کن، و آن هم گاهی خالی یا `-` است.
- نکته‌ی میدانی درباره‌ی subStatus ‏: `0xC000006A` یعنی password غلط برای کاربر موجود، `0xC0000064` یعنی کاربر وجود ندارد، `0xC0000072` یعنی حساب غیرفعال، `0xC0000234` یعنی حساب قفل. الگوی این کدها نوع حمله را نشان می‌دهد.

## 6. نکته‌های senior در برابر junior

این‌ها موقعیت‌های رایج میدانی هستند، نه خاطره‌ی یک حادثه‌ی مشخص.

### 6.1 alert همیشگی

موقعیت : هر روز ساعت 05:12 UTC همان alert شکست logon برای `svc-backup` می‌آید.
‏junior ‏: ticket‌های قبلی را می‌بیند، همه BTP. بدون باز کردن event می‌بندد : «همان همیشگی».
‏senior ‏: دو کار می‌کند. اول مورد امروز را با الگوی مستند مقایسه می‌کند : همان منبع، همان تعداد، همان ساعت، بدون logon موفق. اگر امروز منبع 10.10.99.5 بود، این دیگر همان alert نیست. دوم، بعد از بار دوم دیگر نمی‌بندد و رد می‌شود. درخواست رفع ریشه می‌دهد و پیگیری می‌کند.
چرا : حساب سرویس با password ثابت هدف محبوب مهاجم است. سروصدای مورد انتظار بهترین پوشش برای حمله‌ی واقعی روی همان حساب است.
درس : BTP تکراری را با الگو مقایسه کن، نه با حافظه. و ریشه را رفع کن.

### 6.2 «admin بود»

موقعیت : alert برای اجرای `net group "Domain Admins" /domain` روی یک کلاینت، با حساب یک admin.
‏junior ‏: حساب admin است، admin از این کارها می‌کند. BTP.
‏senior ‏: می‌پرسد چرا یک admin روی کلاینت یک کارمند عادی این را اجرا کرده، چه ساعتی، از چه parent process ای. و از خود admin با تلفن یا حضوری می‌پرسد، نه با ایمیل یا چت همان حساب.
چرا : enumeration گروه‌های privileged با حساب admin دقیقاً همان کاری است که مهاجم بعد از سرقت credential می‌کند. «مجاز بودن حساب» با «مجاز بودن فعالیت» فرق دارد.
درس : BTP مدرک می‌خواهد، و مدرک باید از کانالی بیاید که خود حساب مشکوک کنترلش نمی‌کند.

### 6.3 بالاترین level اول

موقعیت : صف بخش 3.3. سه alert، یکی با level 12 و نام «Mimikatz».
‏junior ‏: مستقیم سراغ level 12 می‌رود و بیست دقیقه روی یک notepad وقت می‌گذارد. در همین فاصله حساب `m.rahimi` در دست مهاجم است.
‏senior ‏: یک دقیقه برای هر alert، فقط event خام و منبع. بعد بر اساس دارایی، منبع ناشناس و نشانه‌ی موفقیت مرتب می‌کند.
چرا : level را کسی گذاشته که محیط تو را نمی‌شناخت. و rule‌های keyword محور هم level بالا می‌گیرند و هم بیشترین FP را دارند.
درس : قبل از عمیق شدن، کل صف را یک بار سطحی ببین.

### 6.4 logon موفقی که alert نداشت

موقعیت : alert برای brute force. شکست‌ها بعد از ده تلاش قطع شده‌اند.
‏junior ‏: «حمله متوقف شد، موفق نبود». می‌بندد.
‏senior ‏: می‌پرسد چرا متوقف شد. مهاجم معمولاً وقتی دست می‌کشد که یا block شده، یا موفق شده. query مربوط به 4624 از همان منبع و برای همان حساب را می‌زند، روی همه‌ی host‌ها، نه فقط همان host.
چرا : در بیشتر ruleset‌ها logon موفق سطح پایینی دارد و در صف نمی‌آید. نبودِ alert برای موفقیت، دلیل نبودِ موفقیت نیست.
درس : بعد از هر alert از نوع «تلاش»، سؤال بعدی همیشه «موفق شد؟» است.

### 6.5 containment عجولانه، و برعکسش

موقعیت : true positive تأیید شده. حساب یک کاربر در دست مهاجم است.
‏junior، حالت اول : بلافاصله هر کاری از دستش برمی‌آید می‌کند. حساب را می‌بندد، host را isolate می‌کند، بدون اطلاع به کسی و بدون این‌که بداند اختیارش را دارد یا نه. گاهی سرویس می‌خوابد، گاهی مهاجم می‌فهمد دیده شده و از راه دومی که هنوز کسی پیدا نکرده ادامه می‌دهد.
‏junior، حالت دوم : منتظر اطمینان صددرصد می‌ماند و هیچ کاری نمی‌کند.
‏senior ‏: فهرست اقدام‌های از پیش تأییدشده را می‌شناسد. اول اقدام برگشت‌پذیر و کم‌اثر. قبل از isolate می‌پرسد دامنه معلوم است یا نه، و آیا evidence فرّار باید اول جمع شود. و تصمیم را با زمان و دلیل در ticket می‌نویسد.
چرا : containment یک trade-off است بین متوقف کردن آسیب، حفظ evidence، ادامه‌ی کسب‌وکار و لو نرفتن. جواب ثابت ندارد، ولی باید آگاهانه باشد.
درس : سریع عمل کن، ولی در محدوده‌ی اختیار، و بدان چه چیزی را فدا می‌کنی.

### 6.6 سه ساعت و نیم اختلاف

موقعیت : تحلیل‌گر در تهران زمان را از dashboard می‌خواند و در ticket می‌نویسد «09:06». Tier 2 آن را UTC فرض می‌کند و در log روتر دنبال 09:06 UTC می‌گردد. چیزی پیدا نمی‌کند و نتیجه می‌گیرد اتصالی نبوده.
‏junior ‏: زمان را همان‌طور که می‌بیند می‌نویسد.
‏senior ‏: همه چیز را به UTC می‌نویسد یا offset را کنارش می‌گذارد. می‌داند dashboard زمان را به وقت مرورگر نشان می‌دهد، فیلد `timestamp` خام offset دارد، و syslog کلاسیک اصلاً time zone ندارد. و اول شیفت ساعت منبع‌های اصلی را با هم مقایسه می‌کند.
چرا : در ایران اختلاف سه ساعت و نیم است. همین نیم ساعت باعث می‌شود حتی کسی که «سه ساعت» را حدس بزند هم اشتباه کند.
درس : زمان بدون time zone یک evidence ناقص است.
یادداشت : این‌که dashboard در Wazuh 4.x به‌طور پیش‌فرض از time zone مرورگر استفاده می‌کند را از تجربه‌ی OpenSearch Dashboards می‌گویم. تنظیم `dateFormat:tz` را در lab چک کن.

### 6.7 SLA سبز، SOC بیمار

موقعیت : گزارش ماهانه می‌گوید رعایت SLA ‏98 درصد است. مدیریت راضی است.
‏junior ‏(یا مدیر تازه‌کار) : عدد کلی را گزارش می‌کند.
‏senior ‏: عدد را می‌شکند. به تفکیک شیفت، severity و verdict. median را کنار mean می‌گذارد. و چند ticket را تصادفی باز می‌کند تا ببیند ack واقعی بوده یا فقط یک کلیک. در خروجی بخش 3.9 همین کار نشان داد هر دو نقض در شب بوده و یکی‌شان true positive.
چرا : وقتی ack با یک کلیک ثبت می‌شود و سنجیده می‌شود، آدم‌ها یاد می‌گیرند اول کلیک کنند و بعداً نگاه کنند. metric سبز می‌ماند و زمان واقعی پاسخ بدتر می‌شود.
درس : هر metric را حداقل با یک برش و یک نمونه‌ی کیفی کنترل کن.

## 7. خلاصه‌ی دستورها و query‌ها

محل اجرای query‌های DQL ‏: Wazuh dashboard، ماژول Threat Hunting، تب Events. بازه‌ی زمانی را دستی و با توجه به time zone تنظیم کن.

| دستور یا query | ابزار | هدف | نمونه‌ی آماده‌ی اجرا |
|---|---|---|---|
| شکست‌های logon از یک منبع | ‏Wazuh DQL | دیدن الگوی تلاش‌ها | `agent.name:WS01 and data.win.system.eventID:4625 and data.win.eventdata.ipAddress:10.10.99.5` |
| ‏logon موفق از همان منبع یا برای همان حساب | ‏Wazuh DQL | جواب «موفق شد؟» | `data.win.system.eventID:4624 and (data.win.eventdata.ipAddress:10.10.99.5 or data.win.eventdata.targetUserName:m.rahimi)` |
| فعالیت یک logon session | ‏Wazuh DQL | بعد از logon چه شد | `agent.name:WS01 and (data.win.eventdata.targetLogonId:0x5a3f1c or data.win.eventdata.subjectLogonId:0x5a3f1c or data.win.eventdata.logonId:0x5a3f1c)` |
| یک IP روی همه‌ی host‌ها | ‏Wazuh DQL | دامنه | `data.win.eventdata.ipAddress:10.10.99.5 or data.srcip:10.10.99.5` |
| یک حساب روی host‌های دیگر | ‏Wazuh DQL | دامنه | `data.win.eventdata.targetUserName:m.rahimi and data.win.system.eventID:(4624 or 4625 or 4776 or 4768 or 4769) and not agent.name:WS01` |
| ‏reset شدن password یک حساب | ‏Wazuh DQL | پیدا کردن ریشه‌ی شکست‌های حساب سرویس | `agent.name:DC01 and data.win.system.eventID:4724 and data.win.eventdata.targetUserName:svc-backup` |
| ترافیک در log روتر | ‏Wazuh DQL | تأیید از منبع مستقل | `full_log:"10.10.99.5" and full_log:"10.10.10.21:445"` |
| صف alert‌های مهم | ‏Wazuh DQL | نمای صف | `rule.level >= 10` |
| وضعیت حساب | ‏PowerShell روی DC01 | ‏context کاربر | `Get-ADUser m.rahimi -Properties Enabled,LockedOut,PasswordLastSet,LastBadPasswordAttempt,MemberOf` |
| غیرفعال کردن حساب | ‏PowerShell روی DC01 | ‏containment (فقط با اختیار) | `Disable-ADAccount -Identity m.rahimi` |
| سیاست lockout | ‏cmd یا PowerShell روی DC01 | پیش‌نیاز شبیه‌سازی و context | `net accounts /domain` |
| ‏event‌های logon از log محلی | ‏PowerShell روی WS01، با دسترسی admin | وقتی SIEM در دسترس نیست یا برای تطبیق | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=[datetime]'2026-12-07T05:30:00Z';EndTime=[datetime]'2026-12-07T05:45:00Z'} \| Where-Object Message -match '10\.10\.99\.5' \| Select-Object TimeCreated,Id` |
| وضعیت agent‌ها | ‏shell روی Wazuh manager | سلامت SOC در تحویل شیفت | `/var/ossec/bin/agent_control -l` |
| شبیه‌سازی password guessing | ‏bash روی ماشین attacker، فقط در lab | ساختن telemetry | `for i in $(seq 1 10); do smbclient -L //10.10.10.21 -U "CORP/m.rahimi%Wrong-Pass-$i"; sleep 2; done` |
| ‏metric از ticket‌ها | ‏Python 3.10 به بالا | ‏MTTA، MTTT، MTTD، MTTC، MTTR، SLA | `python3 L1-01-soc-metrics.py L1-01-sample-tickets.csv` |

یادداشت درباره‌ی `Get-WinEvent` ‏: `TimeCreated` در خروجی به وقت محلی همان ماشین است، نه UTC. برای UTC از `$_.TimeCreated.ToUniversalTime()` استفاده کن.

## 8. سؤال‌های آزمون

اول خودت حل کن. کلید جواب در انتهای فصل است.

### چندگزینه‌ای

**سؤال 1.** یک rule برای «اسکن پورت داخلی» fire می‌شود. بررسی نشان می‌دهد اسکنر آسیب‌پذیری مجاز شرکت طبق برنامه‌ی هفتگی اسکن کرده. verdict درست کدام است؟
الف) False Positive
ب) Benign True Positive
ج) True Negative
د) True Positive

**سؤال 2.** بعد از برداشتن یک alert ناآشنا، بهترین قدم اول کدام است؟
الف) جست‌وجوی نام rule در اینترنت
ب) ‏escalate به Tier 2
ج) خواندن منطق rule و باز کردن event خامی که روی آن fire شده
د) ‏isolate کردن host

**سؤال 3.** برای این‌که در یک SOC همیشه دقیقاً یک نفر پشت کنسول باشد (24x7)، با احتساب مرخصی و آموزش، حدوداً چند نفر لازم است؟
الف) 3
ب) 4
ج) 5 تا 6
د) 10 تا 12

**سؤال 4.** چرا MTTD به‌تنهایی می‌تواند گمراه‌کننده باشد؟
الف) چون فقط برای P1 حساب می‌شود
ب) چون فقط از حادثه‌هایی حساب می‌شود که کشف شده‌اند
ج) چون به time zone وابسته است
د) چون همیشه از MTTR بزرگ‌تر است

**سؤال 5.** کدام مورد را معمولاً نباید در SLA یک سرویس SOC تعهد داد؟
الف) زمان ack بر اساس severity
ب) ساعت پوشش
ج) زمان حل کامل حادثه
د) فاصله‌ی به‌روزرسانی در حادثه‌ی باز

### کوتاه‌پاسخ

**سؤال 6.** فرق event، alert و incident را هر کدام در یک جمله بگو و بگو چرا نباید به هر alert گفت incident.

**سؤال 7.** چهار دسته معیار escalation را نام ببر و برای هر کدام یک مثال بزن.

**سؤال 8.** فرق SLA و OLA چیست؟ چرا OLA روی MTTC یک SOC اثر مستقیم دارد؟

**سؤال 9.** در event 4625، مقدارهای subStatus ‏`0xC000006A` و `0xC0000064` چه فرقی دارند؟ الگوی «یک حساب، چند password» و «چند حساب، یک password» هر کدام چه technique ای در ATT&CK هستند؟

### خواندن log

**سؤال 10.** این خروجی یک query در Wazuh است، روز 8 دسامبر 2026. نمونه ساختگی است.

```text
time (UTC)           agent  event  targetUserName  subStatus    logonType  ipAddress    workstationName
2026-12-08 12:41:03  DC01   4625   a.moradi        0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:04  DC01   4625   b.tehrani       0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:05  DC01   4625   h.ahmadi        0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:06  DC01   4625   m.rahimi        0xc0000072   3          10.10.10.22  WS02
2026-12-08 12:41:07  DC01   4625   n.jafari        0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:08  DC01   4625   r.hosseini      0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:09  DC01   4625   s.karimi        0xc000006a   3          10.10.10.22  WS02
2026-12-08 12:41:10  DC01   4624   svc-backup      -            3          10.10.10.22  WS02
```

الف) این password guessing است یا password spraying؟ از کجا می‌فهمی؟
ب) مقدار `0xc0000072` برای `m.rahimi` چه می‌گوید و با کدام ticket این فصل جور است؟
ج) مهم‌ترین سطر کدام است و چرا؟
د) منبع یک کلاینت داخلی است. این چه چیزی را به دامنه‌ی بررسی اضافه می‌کند؟
ه) با ماتریس بخش 2.9، severity چیست؟

**سؤال 11.** یک rule محلی فرضی با نام «PsExec execution» روی WS02 fire شده. event خام (Sysmon Event ID 1، ساختگی) :

```text
UtcTime          : 2026-12-08 08:15:42.101
Image            : C:\Tools\PsExec64.exe
OriginalFileName : psexec.c
CommandLine      : C:\Tools\PsExec64.exe \\WS01 -s cmd.exe
User             : CORP\h.ahmadi
ParentImage      : C:\Windows\System32\cmd.exe
```

یادداشت تحلیل‌گر در ticket ‏: «h.ahmadi عضو IT است. بسته شد به‌عنوان False Positive.»
الف) verdict درست است؟
ب) چه چیزهایی باید قبل از بستن چک می‌شد؟
ج) اگر بی‌خطر باشد، verdict درست چیست و چه مدرکی لازم دارد؟

### نوشتن query و rule

**سؤال 12.** یک DQL برای Wazuh dashboard بنویس که همه‌ی logon‌های موفق از 10.10.99.5 را روی هر agent ای نشان بدهد، فقط برای logon type 3 یا 10.

**سؤال 13.** الگوی مورد انتظار برای شکست‌های `svc-backup` این است : فقط از 10.10.10.30. یک DQL بنویس که هر تلاش logon (موفق یا ناموفق) با این حساب را که از منبع دیگری باشد نشان بدهد.

**سؤال 14.** منطق یک rule همبستگی را به زبان ساده (نه syntax مشخص) بنویس که «logon موفق بعد از چند شکست از همان منبع» را بگیرد. فیلدها، آستانه، پنجره‌ی زمانی، و حداقل یک منبع BTP قابل پیش‌بینی را مشخص کن.

**سؤال 15.** برای یک ticket با severity ‏P2 این زمان‌ها ثبت شده : alert ‏14:02:10Z، ack ‏14:27:40Z، verdict ‏15:08:10Z، contained ‏15:40:10Z. مقدارهای TTA، TTT و TTC را حساب کن و بگو با ماتریس بخش 2.9 کدام SLA رعایت و کدام نقض شده.

### سؤال‌های سبک مصاحبه، از بخش 6

**سؤال 16.** «هر روز صبح یک alert یکسان برای شکست logon یک حساب سرویس می‌آید. هفت بار به‌عنوان BTP بسته شده. امروز روز هشتم است و نوبت توست. چه می‌کنی؟»

**سؤال 17.** «alert ‏brute force آمده. همکارت نگاه می‌کند و می‌گوید : شکست‌ها بعد از ده تلاش قطع شده، پس حمله ناموفق بوده، ببندش. جوابت چیست؟»

**سؤال 18.** «مدیر SOC گزارش می‌دهد رعایت SLA در ماه گذشته 98 درصد بوده. تو تازه به‌عنوان senior آمده‌ای. قبل از این‌که این عدد را باور کنی چه می‌پرسی؟»

### سناریو

**سؤال 19.** ساعت 22:30 UTC ‏(02:00 تهران) است. تو تنها تحلیل‌گر شیفت شب هستی.
یک alert می‌آید : logon موفق type 3 با حساب `Administrator` دامنه روی DC01 از WS02.
بعد از آن روی DC01 یک event 4720 (ساخت حساب) و یک 4728 (اضافه شدن عضو به یک گروه global امنیتی) برای حسابی به نام `svc-update` ثبت شده، و گروه `Domain Admins` است.
هیچ change ای ثبت نشده. `b.tehrani` به تلفن جواب نمی‌دهد.
قدم‌به‌قدم بگو چه می‌کنی، چه چیزی را خودت انجام می‌دهی و چه چیزی را نه، و چه می‌نویسی.

**سؤال 20.** مدیرعامل یک شرکت 300 نفره می‌گوید : «دو نفر استخدام می‌کنم. می‌خواهم 24 ساعته پایش داشته باشیم.»
جواب تو چیست؟ طرح پیشنهادی‌ات را در حداکثر ده خط بنویس، با ریسک‌هایی که باید مکتوب پذیرفته شوند.

## 9. سؤال‌های مصاحبه

سیزده سؤال. جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل.
سؤال‌های 4 و 5 از نوعی هستند که جواب بدیهی‌شان غلط یا ناقص است.

1. ‏[L1] یک alert می‌آید که قبلاً هرگز ندیده‌ای و runbook هم ندارد. قدم‌به‌قدم بگو چه می‌کنی.
2. ‏[L1] به نظرت یک ticket خوب چه چیزهایی دارد؟ اگر فقط سه چیز را بتوانی نگه داری، کدام‌ها؟
3. ‏[L1] چه موقع escalate می‌کنی و چه موقع نمی‌کنی؟ یک مثال از هر کدام بزن.
4. ‏[L2] آیا رسیدن به نرخ false positive صفر هدف خوبی برای یک SOC است؟
5. ‏[L2] تأیید کرده‌ای که حساب یک کاربر در دست مهاجم است. اولین کاری که می‌کنی چیست؟
6. ‏[L2] کیفیت کار Tier 1 را، جدا از سرعت، چطور می‌سنجی؟
7. ‏[L1] اول شیفت، قبل از این‌که سراغ صف بروی، چه چیزهایی را چک می‌کنی؟
8. ‏[L2] از یک مورد بگو که اتفاق مهم خودِ alert نبود، بلکه چیزی بود که کنار آن پیدا کردی.
9. ‏[L3] مدل Tier بندی کلاسیک را نگه می‌داری یا به مدل بدون Tier می‌روی؟ با چه معیاری تصمیم می‌گیری؟
10. ‏[L3] اولین نیروی امنیتی یک شرکت متوسط شده‌ای. در سی روز اول چه می‌کنی؟
11. ‏[L3] یک rule پرسروصدا داری. چطور بین tune کردن، خاموش کردن و تحمل کردنش تصمیم می‌گیری؟
12. ‏[L2] وسط یک حادثه‌ی فعال شیفتت تمام می‌شود. چطور تحویل می‌دهی؟
13. ‏[L3] بعد از یک حادثه جلسه‌ی بازبینی می‌گذاری. چطور اداره‌اش می‌کنی و چه خروجی‌ای باید داشته باشد؟

## 10. افزوده‌ها

هر مورد زیر یک افزوده است : چیزی که در فهرست موضوع‌های فصل نبود، موقع نوشتن به ذهنم رسید و در متن اجرا شد.

- افزوده : verdict چهارم با نام Undetermined و قاعده‌ی «Tier 1 با Undetermined نمی‌بندد» (بخش 2.8).
- افزوده : دو metric اضافه بر MTTD و MTTR، یعنی MTTA و MTTT، به‌همراه MTTC و dwell time، و هشدار درباره‌ی چهار معنی حرف R (بخش 2.11).
- افزوده : اسکریپت `L1-01-soc-metrics.py` و داده‌ی نمونه‌ی `L1-01-sample-tickets.csv` برای حساب کردن metric از ticket، و تمرین خواندن خروجی مثل یک SOC lead (بخش 3.9).
- افزوده : «نگاه یک‌دقیقه‌ای به کل صف» قبل از triage عمیق (بخش 3.3).
- افزوده : جای SOC در NIST SP 800-61r3 و مقایسه با چرخه‌ی چهارمرحله‌ای r2 (بخش 2.14).
- افزوده : جدول اقدام‌های از پیش تأییدشده و ارتباطش با strategy 2 (بخش 4.3).
- افزوده : بخش «سلامت خود SOC» در قالب تحویل شیفت و دستور چک agent‌ها (بخش 3.8).
- افزوده : ده use case اول، برنامه‌ی 90 روزه و پنج آزمون راستی‌آزمایی در case study (بخش 4.3 و 4.4).
- افزوده : انتقاد به مدل Tier و مدل بدون Tier، چون در مصاحبه‌ی سطح بالا پرسیده می‌شود (بخش 2.4).
- افزوده : نیاز به یک rule همبستگی «موفقیت بعد از شکست» که از triage بخش 3.4 بیرون آمد. ساختش به فصل L1-02 موکول شده، چون نوشتن rule آن‌جا شروع می‌شود. در این فصل فقط منطقش در سؤال 14 آزمون آمده.
- افزوده : چهار قالب به‌صورت فایل جدا، تا مستقیم در پروژه‌ی مشتری قابل استفاده باشند.

### مقایسه‌ی کوتاه با baseline

این فصل «baseline check» اجباری نداشت، ولی سه مورد را نگاه کردم :

- ‏MITRE ATT&CK ‏: نسخه‌ی جاری v20.1 است (v20 در 13 اکتبر 2026، v20.1 در نوامبر 2026). با بخش 0 سرفصل جور است.
- نام tactic دوم بعد از تقسیم Defense Evasion در v19 ‏: صفحه‌ی به‌روزرسانی آوریل 2026 سایت ATT&CK آن را Defense Impairment می‌نامد (TA0112)، و بخش اول Stealth است (TA0005). سرفصل گفته بود این نام را چک کن. این فصل از این tactic‌ها استفاده نکرده.
- ‏NIST SP 800-61r3 ‏: نهایی، آوریل 2025، جایگزین r2. با سرفصل جور است.

نسخه‌ی جاری Wazuh و Security Onion را در این فصل دوباره چک نکردم، چون فصل به رفتار نسخه‌ی خاصی از آن‌ها وابسته نیست.

### منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| صفحه‌ی کتاب در سایت MITRE ‏(mitre.org/11strategies) و خبر انتشار آن | وجود یازده strategy، موضوع و ترتیب آن‌ها، نام نویسنده‌ها، سال 2022، رایگان بودن PDF، و این‌که نسخه‌ی بازنویسی‌شده‌ی کتاب قبلی است |
| ‏NIST CSRC، صفحه‌ی SP 800-61 Rev. 3 و خبر انتشار | تاریخ آوریل 2025، جایگزینی r2 (2012)، قالب CSF 2.0 Community Profile، و قرار گرفتن پاسخ به حادثه زیر Detect، Respond و Recover |
| سایت MITRE ATT&CK، صفحه‌های Updates و changelog | نسخه‌ی v20 در 13 اکتبر 2026 و v20.1 در نوامبر 2026؛ تقسیم Defense Evasion به Stealth و Defense Impairment در v19 |
| نوشته‌های Sophos و مستندات Elastic درباره‌ی ATT&CK v19 (منبع غیررسمی، فقط برای تأیید) | شناسه‌های TA0005 برای Stealth و TA0112 برای Defense Impairment |

آنچه با وب‌سرچ چک نشد : شماره و سطح rule‌های Wazuh، نام فیلدهای alert، syntax دقیق DQL، قالب log در RouterOS، و نام‌گذاری classification در محصولات Microsoft. همه در فهرست زیر آمده‌اند.

### جزئیاتی که از آن‌ها مطمئن نیستم

این‌ها را در lab خودت چک کن :

1. آستانه‌ی rule ‏60204 در Wazuh (هشت شکست در 240 ثانیه) و این‌که دقیقاً روی چندمین event ‏fire می‌شود. ممکن است بین نسخه‌های ruleset فرق کند.
2. شماره، سطح و توضیح rule‌های 60106، 60109، 550 و 5712. از حافظه نوشته شده‌اند.
3. نام دقیق فیلدها در alert ‏Wazuh، به‌خصوص `targetLogonId`، `subjectLogonId`، `logonId` و وجود `rule.frequency` در خروجی JSON.
4. ‏syntax ‏DQL برای مقایسه‌ی عددی (`rule.level >= 10`)، گروه‌بندی مقدار (`eventID:(4624 or 4625)`) و جست‌وجوی عبارت در `full_log`.
5. نام ماژول و تب‌ها در dashboard (Threat Hunting، Events، Agents summary) در نسخه‌ی 4.x خودت، و پیش‌فرض time zone در dashboard (تنظیم `dateFormat:tz`).
6. قالب دقیق خط log در RouterOS و این‌که بعد از decoder در Wazuh کدام فیلدها ساخته می‌شوند. decoder در L1-03 ساخته می‌شود.
7. عبارت دقیق انگلیسی یازده strategy و نام حوزه‌های کارکردی و مدل‌های سازمانی در کتاب MITRE. وب‌سرچ موضوع و ترتیب را تأیید کرد، ولی عبارت دقیق جدول بخش 2.13 از حافظه است. با PDF کتاب مقایسه کن.
8. نام‌گذاری classification در Microsoft Sentinel و Defender (بخش 2.8).
9. رفتار `smbclient` ‏: قالب `-U "DOMAIN/user%pass"`، این‌که در فیلد `workstationName` چه نامی می‌فرستد، و این‌که `-L` یک session می‌سازد یا بیشتر. ممکن است بیش از یک 4624 و 4634 ببینی.
10. این‌که برای هر تلاش NTLM روی WS01 دقیقاً یک 4776 روی DC01 ثبت می‌شود، و نام دقیق فیلدهای آن در Wazuh.
11. خروجی اسکریپت metric در بخش 3.9 با دست حساب شده، نه با اجرا. اسکریپت هم در این جلسه اجرا و تست نشده است.
12. مقدار پیش‌فرض `Lockout threshold` در یک دامنه‌ی تازه.
13. خروجی و نام وضعیت‌ها در `agent_control -l`.
14. نگاشت session یک‌ثانیه‌ای به T1135 یک برداشت است، نه یک واقعیت تأییدشده در evidence.
15. مقدار `OriginalFileName` برای PsExec در سؤال 11 (`psexec.c`).
16. همه‌ی عددهای SLA، retention، OLA و برنامه‌ی 90 روزه طراحی این کتاب‌اند، نه استاندارد. برای هر مشتری دوباره تعیین می‌شوند.
17. موضع دقیق کتاب MITRE درباره‌ی مدل Tier ‏(بخش 2.4). عمداً نقل نکردم.

---

## کلید جواب آزمون

**جواب 1.** گزینه‌ی ب.
اسکن واقعاً رخ داده، پس rule درست تشخیص داده. ولی مجاز و مورد انتظار است.
‏FP نیست، چون منطق rule اشتباه نکرده.
مدرک لازم : برنامه‌ی اسکن و IP ثبت‌شده‌ی اسکنر.

**جواب 2.** گزینه‌ی ج.
عنوان rule نظر نویسنده است. event خام واقعیت است.
‏escalate بدون نگاه کردن، Tier 2 را به Tier 1 تبدیل می‌کند. isolate بدون evidence عجولانه است.

**جواب 3.** گزینه‌ی ج.
‏168 ساعت در هفته تقسیم بر 40 می‌شود 4.2. با مرخصی، بیماری و آموزش به 5 تا 6 می‌رسد.
اگر بخواهی هیچ‌وقت یک نفر تنها نباشد، حدود دو برابر.

**جواب 4.** گزینه‌ی ب.
حادثه‌ای که کشف نشده در میانگین نیست. MTTD پایین می‌تواند یعنی فقط حمله‌های پرسروصدا را می‌بینی.

**جواب 5.** گزینه‌ی ج.
زمان حل به کار مهاجم و همکاری مشتری بستگی دارد و در کنترل SOC نیست.
زمان پاسخ را تعهد بده، نه زمان پایان.

**جواب 6.**
‏event هر اتفاق ثبت‌شده است.
‏alert یک event یا ترکیبی از event‌هاست که یک rule آن را قابل توجه دانسته.
‏incident اتفاقی است که تأیید شده امنیت را نقض کرده یا تهدید می‌کند.
اگر هر alert را incident بنامی، عدد بزرگ و بی‌معنی به مدیریت می‌دهی و کلمه‌ی incident وزنش را از دست می‌دهد.

**جواب 7.**
بر اساس verdict ‏: هر true positive تأییدشده. مثال : T-1027.
بر اساس اختیار : اقدام لازم خارج از اجازه‌ی توست. مثال : isolate کردن سرور.
بر اساس زمان : سقف triage تمام شد و verdict نداری.
بر اساس نوع داده : داده‌ی شخصی یا مالی یا الزام گزارش‌دهی درگیر است. این به مدیریت می‌رود.

**جواب 8.**
‏SLA تعهد به مشتری است. OLA توافق بین تیم‌های داخلی است.
‏SOC معمولاً خودش حساب را نمی‌بندد و host را isolate نمی‌کند. IT این کار را می‌کند.
پس زمان containment به سرعت IT بستگی دارد، و آن را OLA تعیین می‌کند.

**جواب 9.**
مقدار `0xC000006A` یعنی نام کاربر درست و password غلط.
مقدار `0xC0000064` یعنی چنین کاربری وجود ندارد.
یک حساب و چند password ‏: T1110.001، Password Guessing.
چند حساب و یک password ‏: T1110.003، Password Spraying.
تعداد زیاد `0xC0000064` یعنی مهاجم فهرست کاربر ندارد و حدس می‌زند.

**جواب 10.**
الف) password spraying ‏(T1110.003). هشت حساب مختلف، هر کدام یک تلاش، به ترتیب الفبا، دقیقاً هر ثانیه یکی. یعنی ابزار با یک فهرست کاربر.
ب) `0xc0000072` یعنی حساب غیرفعال است. این با T-1027 جور است که در آن `m.rahimi` ساعت 06:08Z روز 7 دسامبر غیرفعال شد. اگر تا 8 دسامبر هنوز غیرفعال باشد، طبیعی است.
ج) سطر آخر. 4624 برای `svc-backup`. spray روی این حساب جواب داده. بقیه آمار است، این یکی حادثه است.
د) خود WS02 مشکوک است. یا کسی پشت آن نشسته، یا host در کنترل مهاجم است. باید process ای که این اتصال‌ها را ساخته، کاربر login‌شده روی WS02 و فعالیت قبلی آن بررسی شود. همچنین هر جا `svc-backup` بعد از 12:41:10Z استفاده شده.
ه) ‏P1. حساب سرویسی که به سیستم backup دسترسی دارد compromise شده، و backup در فهرست دارایی‌های حیاتی است. نفوذ تأییدشده و فعال روی دارایی حیاتی. escalate فوری با تلفن.

**جواب 11.**
الف) نه. PsExec واقعاً اجرا شده، پس rule درست تشخیص داده. این نمی‌تواند FP باشد.
ب) این‌ها : آیا change یا درخواست کاری برای WS01 ثبت شده. تأیید از خود `h.ahmadi` از کانال دیگر. روی WS01 چه اتفاقی افتاد (نصب سرویس PSEXESVC با event 7045، و process‌هایی که با SYSTEM اجرا شدند). آیا `h.ahmadi` معمولاً از این ابزار استفاده می‌کند. و parent و زمان اجرا.
ج) Benign True Positive. مدرک : شماره‌ی change یا تأیید شخص، به‌علاوه‌ی این‌که آنچه روی WS01 اجرا شده با کار اعلام‌شده جور باشد.
سوئیچ `-s` یعنی اجرا با SYSTEM. این دقیقاً همان کاری است که مهاجم برای lateral movement می‌کند (T1569.002 و T1021.002). «عضو IT است» مدرک نیست.

**جواب 12.**

```text
data.win.system.eventID:4624 and data.win.eventdata.ipAddress:10.10.99.5 and data.win.eventdata.logonType:(3 or 10)
```

محل اجرا : Threat Hunting، تب Events. فیلتر agent نگذار تا همه‌ی host‌ها را ببینی.
تأیید : اگر برای 7 دسامبر اجرا شود باید 4624 ساعت 05:38:15Z روی WS01 را برگرداند.

**جواب 13.**

```text
data.win.eventdata.targetUserName:svc-backup and data.win.system.eventID:(4624 or 4625) and not data.win.eventdata.ipAddress:10.10.10.30
```

نکته : logon‌های محلی و سرویس، `ipAddress` خالی یا `-` یا `127.0.0.1` دارند و در نتیجه می‌آیند. آن‌ها را جدا بررسی کن، حذفشان نکن.
برای داده‌ی سؤال 10 این query باید 4624 از 10.10.10.22 را برگرداند.

**جواب 14.** یک جواب قابل قبول :

```text
IF     >= 5 events 4625 (logonType 3 or 10)
       with the same ipAddress, on the same agent, within 5 minutes
THEN   within the next 10 minutes
       an event 4624 with the same ipAddress (any targetUserName among the failed ones)
ALERT  level high, include: ipAddress, targetUserName, agent, count of failures,
       time between last failure and success
```

منبع‌های BTP قابل پیش‌بینی : کاربری که واقعاً password را چند بار اشتباه زده و بعد درست زده، jump server یا terminal server که چند کاربر از یک IP می‌آیند، و job ای که با credential قدیمی چند بار شکست می‌خورد و بعد با credential دوم موفق می‌شود.
راه کم کردنشان : الگوی زمانی ماشینی (فاصله‌ی ثابت بین تلاش‌ها)، منبع خارج از subnet‌های شناخته‌شده، و تعداد حساب‌های مختلف.
پیاده‌سازی واقعی در Wazuh در L1-02 می‌آید.

**جواب 15.**
‏TTA ‏: از 14:02:10 تا 14:27:40 می‌شود 25 دقیقه و 30 ثانیه. SLA برای P2 ‏30 دقیقه است. رعایت شده.
‏TTT ‏: از 14:02:10 تا 15:08:10 می‌شود 66 دقیقه. SLA ‏60 دقیقه است. نقض شده.
‏TTC ‏: از 14:02:10 تا 15:40:10 می‌شود 98 دقیقه. ماتریس برای containment عددی ندارد، پس نه رعایت است و نه نقض. فقط گزارش می‌شود.

**جواب 16.**
اول مورد امروز را با الگوی مستند مقایسه می‌کنم : همان منبع، همان تعداد، همان ساعت، بدون logon موفق بعدش.
اگر چیزی فرق داشت، این دیگر همان alert نیست و مثل یک مورد جدید triage می‌شود.
اگر یکی بود، BTP می‌بندم، ولی فقط نمی‌بندم.
ریشه را پیدا می‌کنم (این‌جا : password ای که 29 نوامبر reset شده و job به‌روز نشده) و یک درخواست رفع ریشه با مالک و مهلت ثبت می‌کنم.
اثر جانبی را هم گزارش می‌کنم : backup هشت روز است کار نمی‌کند.
و الگوی مورد انتظار را در knowledge base و تحویل شیفت می‌نویسم.
چیزی که ممتحن می‌خواهد بشنود : بستن هفت‌باره نشانه‌ی شکست فرایند است، نه نشانه‌ی بی‌خطر بودن.

**جواب 17.**
می‌گویم قطع شدن شکست‌ها دو معنی می‌تواند داشته باشد : مهاجم دست کشید، یا موفق شد.
قبل از بستن، 4624 از همان منبع و برای همان حساب را جست‌وجو می‌کنم، روی همه‌ی host‌ها.
‏logon موفق در بیشتر ruleset‌ها سطح پایین دارد و در صف نمی‌آید.
اگر چیزی نبود، query و بازه را در ticket می‌گذارم تا «چیزی نبود» قابل دفاع باشد.
اگر بود، true positive است و severity بالا می‌رود. T-1027 دقیقاً همین بود.

**جواب 18.**
‏SLA چه چیزی را می‌سنجد؟ فقط ack، یا verdict هم؟
به تفکیک شیفت و severity چطور است؟ دو درصد نقض کجاست؟
‏median چقدر است و بدترین مورد چه بود؟
‏ack چطور ثبت می‌شود؟ با یک کلیک، یا با شروع واقعی کار؟
چند ticket بسته‌شده در بازبینی کیفی قبول می‌شوند؟
چند درصد true positive‌ها خارج از SLA بودند؟
اگر دو درصد نقض همان حادثه‌های واقعی شبانه باشند، 98 درصد عدد خوبی نیست.

**جواب 19.**
این P1 است : حساب privileged دامنه، روی domain controller، با ساخت حساب و اضافه شدن به Domain Admins، بدون change.
نگاشت ATT&CK ‏(v20.1) : T1078.002، T1136.002 (ساخت حساب دامنه)، T1098 (دستکاری حساب).

قدم‌ها :

- همان لحظه ticket با P1 باز می‌کنم و زمان‌ها را به UTC می‌نویسم.
- دو دقیقه برای evidence پایه : event‌های 4624، 4720 و 4728 با subject و source، و این‌که روی WS02 چه کسی login است.
- زنجیره‌ی escalation را ادامه می‌دهم. `b.tehrani` جواب نداد، پس نفر بعدی فهرست تماس : SOC lead، بعد مدیر IT. هر تماس را با زمان ثبت می‌کنم. منتظر یک نفر نمی‌مانم.
- اقدام‌های از پیش تأییدشده را اجرا می‌کنم و نه بیشتر. با جدول بخش 4.3، isolate کردن کلاینت WS02 در اختیار تحلیل‌گر است. آن را انجام می‌دهم و ثبت می‌کنم.
- غیرفعال کردن `Administrator` یا `svc-update` و هر کاری روی DC01 در اختیار من نیست. آن را آماده و توصیه می‌کنم تا اولین نفر صاحب اختیار تأیید کند.
- اگر charter برای «کسی در دسترس نیست» بند اضطراری دارد، طبق همان عمل می‌کنم. اگر ندارد، این یک نقص charter است و بعداً گزارش می‌شود.
- دامنه را نگاه می‌کنم : `Administrator` و `svc-update` کجای دیگر استفاده شده‌اند.
- هر پانزده دقیقه وضعیت را در ticket به‌روز می‌کنم.

چیزی که نمی‌کنم : صبر تا صبح، یا خاموش کردن DC با تصمیم شخصی.
نکته‌ی ارزیابی : شناخت مرز اختیار، ادامه دادن زنجیره‌ی تماس، و مستندسازی همزمان.

**جواب 20.**
یک جواب قابل قبول :

- با دو نفر پوشش 24 ساعته‌ی انسانی ممکن نیست. یک صندلی 24x7 حداقل پنج نفر می‌خواهد.
- پیشنهاد : دو تحلیل‌گر در ساعت اداری، بدون Tier.
- خارج از ساعت اداری فقط alert‌های P1 با تماس خودکار به on-call چرخشی (دو تحلیل‌گر و دو نفر از IT).
- یک SOC lead پاره‌وقت برای escalation، کیفیت و گزارش.
- اگر پایش واقعی شبانه لازم است : سرویس MDR یا MSSP برای شب و تعطیل.
- ‏charter با اختیار مکتوب و فهرست اقدام‌های از پیش تأییدشده.
- ده use case روی پنج دارایی حیاتی، نه همه چیز.
- ریسک مکتوب 1 ‏: حادثه‌ی P2 شبانه تا صبح دیده نمی‌شود.
- ریسک مکتوب 2 ‏: مرخصی همزمان دو نفر یعنی پوشش صفر. on-call چهارنفره آن را کم می‌کند، حذف نمی‌کند.
- ریسک مکتوب 3 ‏: فرسودگی on-call. سقف تعداد شب در ماه برای هر نفر.

## کلید جواب مصاحبه

### 1. alert ناآشنا بدون runbook ‏[L1]

جواب نمونه :

- ‏ticket را برمی‌دارم و زمان را ثبت می‌کنم.
- منطق rule را می‌خوانم : دقیقاً چه شرطی برقرار شده.
- ‏event خام را باز می‌کنم و می‌بینم آیا همان چیزی است که rule ادعا می‌کند.
- ‏context ‏: host چیست، user کیست، منبع کجاست، change ای ثبت شده یا نه.
- قبل و بعد alert را روی همان host نگاه می‌کنم و دنبال نشانه‌ی موفقیت می‌گردم.
- دامنه : همین منبع یا حساب روی host‌های دیگر.
- ‏verdict می‌دهم، یا اگر در سقف زمان نرسیدم با آنچه دارم escalate می‌کنم.
- بعدش پیشنهاد runbook می‌دهم تا نفر بعدی از صفر شروع نکند.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا روش داری، یا فقط ابزار بلدی.
جواب ضعیف : «در گوگل جست‌وجو می‌کنم» یا «escalate می‌کنم». اولی روش نیست، دومی فرار از کار است.
سؤال بعدی محتمل : «اگر rule را کسی نوشته که دیگر در شرکت نیست و مستندی ندارد؟» جواب کوتاه : خود تعریف rule را می‌خوانم، و event خام را مبنا می‌گذارم، نه نام rule.

### 2. ticket خوب ‏[L1]

جواب نمونه :

- خلاصه‌ی یک‌خطی که کل ماجرا را بگوید.
- ‏evidence با زمان UTC و منبع، جدا از تحلیل.
- ‏query‌های قابل تکرار.
- ‏verdict با دلیل.
- آنچه چک نشده.
- قدم بعدی و مالک.
- اگر فقط سه چیز : evidence با زمان، verdict با دلیل، و آنچه چک نشده.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا برای خواننده‌ی بعدی می‌نویسی یا برای بستن ticket.
جواب ضعیف : «کامل و دقیق باشد». کلی است و هیچ معیاری نمی‌دهد.
سؤال بعدی محتمل : «چرا آنچه چک نشده این‌قدر مهم است؟» جواب کوتاه : چون Tier 2 از همان‌جا شروع می‌کند، و چون جلوی اعتماد کاذب به یک بررسی ناقص را می‌گیرد.

### 3. چه موقع escalate ‏[L1]

جواب نمونه :

- ‏escalate می‌کنم وقتی true positive تأیید شده، وقتی اقدام لازم خارج از اختیارم است، وقتی سقف زمان تمام شده، یا وقتی داده‌ی حساس درگیر است.
- مثال : logon موفق از منبع ناشناس بعد از brute force. با evidence و توصیه escalate می‌شود.
- ‏escalate نمی‌کنم وقتی با evidence به FP یا BTP رسیده‌ام. مثال : rule ای که روی باز شدن یک فایل متنی در notepad زده.
- هر escalation باید بگوید چه شده، چه چک کردم، چه نکردم و چه می‌خواهم.

ممتحن واقعاً چه چیزی را می‌سنجد : تعادل. نه کسی که همه چیز را بالا می‌فرستد، نه کسی که هیچ‌وقت کمک نمی‌خواهد.
جواب ضعیف : «هر وقت مطمئن نباشم». بدون سقف زمان و بدون حداقل بررسی، این یعنی همیشه.
سؤال بعدی محتمل : «Tier 2 مورد تو را برگرداند و گفت چیزی نیست. چه می‌کنی؟» جواب کوتاه : دلیلش را می‌پرسم و یاد می‌گیرم. اگر evidence من را ندیده، دوباره با همان evidence نشان می‌دهم.

### 4. نرخ false positive صفر ‏[L2]

جواب نمونه :

- نه. جواب بدیهی «بله» است و غلط است.
- نرخ FP صفر معمولاً یعنی rule‌ها آن‌قدر تنگ نوشته شده‌اند که فقط حمله‌های کاملاً شناخته‌شده را می‌گیرند. بهایش false negative است.
- هدف درست یک تعادل است : آن‌قدر FP که تیم بتواند همه را واقعاً بررسی کند.
- ‏rule‌های مختلف تحمل متفاوت دارند. برای «پاک شدن shadow copy» حتی نرخ FP بالا قابل تحمل است، چون بهای از دست دادنش ransomware است.
- و FP را از BTP جدا می‌سنجم، چون درمانشان فرق دارد.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا trade-off بین precision و recall را می‌فهمی.
جواب ضعیف : «بله، هر چه FP کمتر بهتر». نیمه‌درست است و نشان می‌دهد false negative را نمی‌بینی.
سؤال بعدی محتمل : «پس از کجا بفهمیم false negative داریم؟» جواب کوتاه : با تست detection‌ها با شبیه‌سازی کنترل‌شده، با hunt، و با بررسی حادثه‌هایی که از کانالی غیر از alert کشف شدند.

### 5. حساب در دست مهاجم ‏[L2]

جواب نمونه :

- جواب بدیهی «حساب را فوراً می‌بندم» است. ناقص است.
- اول سه چیز را در یک دقیقه می‌سنجم : اختیار دارم یا نه، حساب چه نوعی است، و دامنه معلوم است یا نه.
- حساب کاربر عادی با فعالیت فعال : اقدام برگشت‌پذیر، سریع، طبق فهرست از پیش تأییدشده.
- حساب سرویس : بستنش ممکن است یک سرویس کسب‌وکار را بخواباند. با مالک سیستم.
- اگر نشانه هست که مهاجم راه‌های دیگر هم دارد، بستن فقط یک حساب به او خبر می‌دهد که دیده شده. این تصمیم با incident lead است.
- می‌دانم غیرفعال کردن حساب session‌های موجود را فوراً نمی‌بندد.
- و هر چه کردم با زمان و دلیل ثبت می‌شود.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا containment را یک تصمیم می‌بینی یا یک reflex.
جواب ضعیف : «حساب را disable و password را reset می‌کنم». برای کاربر عادی اغلب درست است، ولی نشان نمی‌دهد به اختیار، نوع حساب و دامنه فکر کرده‌ای.
سؤال بعدی محتمل : «پس یعنی صبر می‌کنی؟» جواب کوتاه : نه. تأخیر هم یک تصمیم با هزینه است. در بیشتر موارد سریع عمل می‌کنم، ولی آگاهانه.

### 6. کیفیت کار Tier 1 ‏[L2]

جواب نمونه :

- بازبینی کیفی نمونه‌ای : هر هفته چند ticket تصادفی با checklist مقایسه می‌شود.
- درصد escalation‌هایی که Tier 2 برمی‌گرداند، و دلیلش.
- درصد ticket‌های بسته‌شده که بعداً reopen شدند.
- تعداد درخواست tuning یا runbook که از Tier 1 آمده.
- نتیجه‌ی آزمون تزریق : alert آزمایشی درست تشخیص داده شد یا بسته شد.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا می‌دانی metric سرعت به‌تنهایی کیفیت را خراب می‌کند.
جواب ضعیف : «با MTTR و تعداد ticket بسته‌شده». هر دو با بستن سریع و بی‌دقت بهتر می‌شوند.
سؤال بعدی محتمل : «بازبینی کیفی را چطور انجام می‌دهی که حس تنبیه ندهد؟» جواب کوتاه : تصادفی، برای همه، با بازخورد خصوصی و تمرکز روی الگو، نه روی فرد.

### 7. اول شیفت ‏[L1]

جواب نمونه :

- سند تحویل شیفت قبلی را می‌خوانم، قبل از صف.
- حادثه‌های فعال و ticket‌های باز با مهلت SLA.
- موارد «زیر نظر» : IP، حساب یا host ای که باید مراقبش باشم.
- سلامت خود SOC ‏: agent‌های قطع، منبع‌های ساکت، تأخیر در رسیدن log.
- ‏change و maintenance برنامه‌ریزی‌شده برای شیفتم.
- بعد صف، با یک نگاه سطحی به همه قبل از عمیق شدن در یکی.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا می‌دانی صف خالی لزوماً خبر خوب نیست.
جواب ضعیف : «صف alert را باز می‌کنم و از بالا شروع می‌کنم». context شیفت قبل و سلامت منبع‌ها را نادیده می‌گیرد.
سؤال بعدی محتمل : «از کجا می‌فهمی یک منبع log ساکت شده؟» جواب کوتاه : وضعیت agent‌ها، و مقایسه‌ی حجم event هر منبع با حالت عادی‌اش. بهتر است برای آن alert باشد.

### 8. اتفاق مهم کنار alert بود ‏[L2]

جواب نمونه، از کار lab ‏:

- در lab خودم یک alert برای شکست‌های پشت‌سرهم logon روی یک کلاینت داشتم.
- خود alert فقط شکست‌ها را نشان می‌داد. ده تلاش در 27 ثانیه از یک IP خارج از subnet.
- سؤال «موفق شد؟» را با query روی 4624 پرسیدم. 88 ثانیه بعد از آخرین شکست، همان منبع با همان حساب وارد شده بود.
- آن event سطح پایینی داشت و در صف نبود.
- با log روتر و 4776 روی domain controller تأییدش کردم، و با یک تماس با صاحب حساب.
- خروجی : true positive، بالا رفتن severity، و یک درخواست rule همبستگی که موفقیت بعد از شکست را خودش alert کند.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا واقعاً دست به کار شده‌ای و روش داری، و آیا از یک مورد درس عمومی می‌گیری.
جواب ضعیف : یک داستان کلی بدون event، زمان یا query. یا ادعای تجربه‌ای که با دو سؤال فرو می‌ریزد.
سؤال بعدی محتمل : «چرا SIEM برای logon موفق alert نداد؟» جواب کوتاه : چون logon موفق به‌تنهایی عادی است و سطح پایینی دارد. فقط در کنار شکست‌های قبلی یا منبع غیرعادی معنی پیدا می‌کند، و آن همبستگی باید نوشته شود.
یادآوری : در مصاحبه صادق باش که این تجربه‌ی lab است، نه محیط عملیاتی.

### 9. Tier یا بدون Tier ‏[L3]

جواب نمونه :

- بستگی به اندازه، حجم alert و بلوغ تیم دارد.
- مزیت Tier ‏: تقسیم کار روشن، ورود آسان برای نیروی تازه، استفاده‌ی بهینه از افراد باتجربه.
- عیب Tier ‏: از دست رفتن context در هر انتقال، فرسودگی Tier 1، یادگیری کند.
- مزیت بدون Tier ‏: مالکیت کامل هر مورد، یادگیری سریع، رضایت بیشتر.
- عیب بدون Tier ‏: نیروی قوی‌تر لازم دارد و با حجم خیلی بالا سخت مقیاس می‌گیرد.
- با تیم زیر پنج نفر، Tier عملاً معنی ندارد.
- راه میانه : Tier به‌عنوان مسیر escalation، با چرخش منظم افراد بین triage، بررسی و ساخت detection، و خودکارسازی کارهای تکراری triage.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا مدل را به مسئله می‌چسبانی، یا یک مدل را حفظ کرده‌ای.
جواب ضعیف : «Tier قدیمی شده، همه باید بدون Tier باشند» یا برعکسش. هر دو جزمی‌اند.
سؤال بعدی محتمل : «فرسودگی Tier 1 را چطور کم می‌کنی؟» جواب کوتاه : tuning جدی برای کم کردن سروصدا، چرخش وظیفه، زمان مشخص برای یادگیری و پروژه، و این‌که Tier 1 نتیجه‌ی escalation‌هایش را ببیند.

### 10. سی روز اول ‏[L3]

جواب نمونه :

- هفته‌ی اول فقط گوش می‌دهم : کسب‌وکار چیست، چه چیزی حیاتی است، چه چیزی قبلاً خراب شده.
- فهرست دارایی‌های حیاتی با مدیریت.
- وضعیت موجود log ‏: چه چیزی کجا ثبت می‌شود، چقدر می‌ماند، ساعت‌ها همگام‌اند یا نه.
- اختیار : یک برگه‌ی امضاشده که چه کسی در حادثه تصمیم می‌گیرد.
- چند برد سریع : جمع‌آوری log از domain controller، چند detection با ارزش بالا، فهرست تماس اضطراری.
- چیزی که نمی‌کنم : خرید ابزار بزرگ در ماه اول.
- پایان ماه : یک برنامه‌ی 90 روزه با ریسک‌های پذیرفته‌شده‌ی مکتوب.

ممتحن واقعاً چه چیزی را می‌سنجد : اولویت‌بندی، و این‌که از کسب‌وکار شروع می‌کنی یا از ابزار.
جواب ضعیف : «یک SIEM نصب می‌کنم و همه‌ی log‌ها را می‌فرستم». ابزار قبل از هدف.
سؤال بعدی محتمل : «مدیریت بودجه نمی‌دهد. چه می‌کنی؟» جواب کوتاه : با ابزار open source و منبع‌های اولویت‌دار شروع می‌کنم، ریسک‌های باقی‌مانده را به زبان پول و توقف کار می‌نویسم و برای پذیرش آن‌ها امضا می‌گیرم.

### 11. rule پرسروصدا ‏[L3]

جواب نمونه :

- اول داده : چند بار fire شده، چند TP، چند BTP، چند FP، و هر بار چقدر وقت گرفته.
- بعد ارزش : اگر این rule یک TP را از دست بدهد، بهایش چیست.
- اگر FP است، منطق غلط است. rule را اصلاح می‌کنم.
- اگر BTP از چند منبع مشخص است، exception دقیق می‌نویسم. دقیق یعنی حساب به‌علاوه‌ی host به‌علاوه‌ی رفتار، نه فقط یک نام.
- اگر BTP یک ریشه‌ی قابل رفع دارد، ریشه را رفع می‌کنم، نه rule را.
- اگر ارزش بالا و سروصدا اجتناب‌ناپذیر است، آن را از صف alert بیرون می‌برم و به ورودی hunt یا همبستگی تبدیل می‌کنم.
- خاموش کردن آخرین گزینه است، و با ثبت دلیل و تاریخ بازبینی.
- هر تغییر را با داده‌ی گذشته تست می‌کنم : آیا TP‌های قبلی هنوز گرفته می‌شوند.

ممتحن واقعاً چه چیزی را می‌سنجد : تفکر detection engineering، و این‌که exception را یک ریسک می‌بینی.
جواب ضعیف : «برای منبع‌های پرسروصدا whitelist می‌گذارم». exception پهن همان جایی است که مهاجم پنهان می‌شود.
سؤال بعدی محتمل : «exception روی یک حساب سرویس گذاشتی. خطرش چیست؟» جواب کوتاه : اگر همان حساب compromise شود، فعالیت مهاجم با آن حساب دیده نمی‌شود. برای همین exception باید به host و رفتار هم مقید باشد و دوره‌ای بازبینی شود.

### 12. تحویل وسط حادثه ‏[L2]

جواب نمونه :

- سند کتبی با وضعیت فعلی، آنچه معلوم است، آنچه معلوم نیست، اقدام‌های انجام‌شده با زمان، و قدم بعدی با مالک.
- فرضیه‌ی فعلی و فرضیه‌هایی که رد شده‌اند، با دلیل. تا نفر بعد دوباره همان راه را نرود.
- چیزهای زیر نظر، با دستور روشن که اگر دیده شد چه کند.
- پاسخ‌هایی که منتظرشان هستیم و از چه کسی.
- یک گفت‌وگوی زنده روی همان سند، و تأیید نفر بعد که فهمیده.
- اگر حادثه بحرانی است، تا جا افتادن نفر بعد می‌مانم. ساعت پایان شیفت حادثه را متوقف نمی‌کند.
- و incident lead را از تغییر مالک باخبر می‌کنم.

ممتحن واقعاً چه چیزی را می‌سنجد : مسئولیت‌پذیری و انتقال context.
جواب ضعیف : «همه چیز در ticket هست، نفر بعد می‌خواند». ticket تاریخچه است، نه وضعیت و قدم بعدی.
سؤال بعدی محتمل : «نفر بعد با تحلیل تو موافق نیست. چه می‌شود؟» جواب کوتاه : evidence را مرور می‌کنیم. اگر اختلاف ماند، incident lead تصمیم می‌گیرد. مالک جدید حق دارد مسیر را عوض کند، ولی با ثبت دلیل.

### 13. بازبینی بعد از حادثه ‏[L3]

جواب نمونه :

- بدون سرزنش. سؤال این است که «چرا این تصمیم در آن لحظه منطقی به نظر می‌رسید»، نه «چه کسی اشتباه کرد».
- ‏timeline مشترک : چه شد، کی فهمیدیم، کی عمل کردیم.
- سه سؤال اصلی : چه چیزی خوب کار کرد، چه چیزی کند یا غلط بود، چه چیزی شانسی بود.
- فاصله‌ها : بین اولین فعالیت و تشخیص، بین تشخیص و containment. هر فاصله یک علت دارد.
- خروجی باید اقدام باشد، نه فقط گزارش : detection جدید، اصلاح runbook، تغییر در log، تغییر در اختیار یا OLA.
- هر اقدام مالک و مهلت دارد و پیگیری می‌شود.
- در نگاه NIST SP 800-61r3 این درس‌آموزی فقط مرحله‌ی آخر نیست و باید در طول پاسخ هم جریان داشته باشد.

ممتحن واقعاً چه چیزی را می‌سنجد : بلوغ فرایندی، و این‌که از حادثه بهبود واقعی بیرون می‌کشی.
جواب ضعیف : «یک گزارش می‌نویسیم و برای مدیریت می‌فرستیم». گزارش بدون اقدام پیگیری‌شده چیزی را عوض نمی‌کند.
سؤال بعدی محتمل : «اگر علت اصلی اشتباه یک نفر بود؟» جواب کوتاه : می‌پرسم چرا سیستم اجازه داد یک اشتباه فردی به حادثه برسد. جواب معمولاً یک کنترل، یک آموزش یا یک checklist گم‌شده است.


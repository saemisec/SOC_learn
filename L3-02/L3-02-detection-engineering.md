# L3-02 : Detection engineering

> نسخه‌ها و مرجع‌های این فصل : Wazuh 4.14.11 (manager، indexer و dashboard روی 10.10.10.50، همان as-built ‏L1-03)، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 ‏(build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Ubuntu 24.04 روی SRV-LNX01، مشخصات Sigma نسخه‌ی 2.1.0، sigma-cli 4.1.2، pySigma 2.4.0، pySigma-backend-opensearch، چارچوب ADS ‏Palantir، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود. چه چیزی را کجا چک کردم در بخش 10.3 آمده.
> نمونه‌ها ساختگی هستند : همه‌ی event‌ها، alert‌ها، خروجی logtest، خروجی sigma-cli، نتیجه‌ی backtest و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم، با as-built ‏L1-03 و با فصل‌های L1-07 و L3-01 سازگارند.
> اسکریپت‌ها و rule‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : استقرار inventory agent ‏CORP-IT ‏(CHG-2027-026) دوشنبه 29 مارس 2027، 10:00. کار این فصل از دوشنبه 5 آوریل 2027. شبیه‌سازی‌ها چهارشنبه 7 آوریل. deploy پنجشنبه 8 آوریل. ticket نویز دوشنبه 12 آوریل. بازطراحی چهارشنبه 14 آوریل.
> پیش‌نیاز : L1-03 (lab)، L1-02 (decoder، rule، shadowing، API ‏logtest)، BASE-01 و BASE-02 (Sysmon، auditd و rule‌های پایه‌ی 100100 و 100200)، L1-05 (Defender/Operational)، L1-07 (rule ‏101705 و بقیه‌ی rule‌های endpoint)، L3-01 (archives، کاربر `hunt_ro`، از hunt به detection). این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه : sigma-cli و pySigma با backend ‏OpenSearch روی SRV-LNX01، و یک repo ‏Git محلی. Atomic Red Team و Caldera در L3-03 می‌آیند؛ این‌جا شبیه‌سازی با اسکریپت‌های خود فصل و ابزارهای داخلی ویندوز و لینوکس است.
> فایل‌های همراه در پوشه‌ی `L3-02/` :
> ‏`L3-02-sigma-rules.yml`، `L3-02-wazuh-rules.xml`، `L3-02-pysigma-wazuh-pipeline.yml`، `L3-02-test-events.jsonl`، `L3-02-run-tests.py`، `L3-02-ci.sh`، `L3-02-coverage.py`، `L3-02-Invoke-DetectionTests.ps1`، `L3-02-detection-tests-linux.sh`، `L3-02-ads.md`، `L3-02-ads-template.md`، `L3-02-detection-inventory.csv`، `L3-02-priority-techniques.csv`، `L3-02-agent-conf-additions.xml`.

## 1. هدف فصل

یک rule فقط وقتی detection است که چهار چیز داشته باشد : داده‌ای که واقعاً می‌رسد، منطقی که تست شده، سندی که analyst بعدی بفهمد، و مالکی که آن را نگه دارد.
این فصل یاد می‌دهد detection را مثل نرم‌افزار بسازی : از ایده تا بازنشستگی، در Git، با تست خودکار و review.
پنج detection را از صفر در Sigma می‌نویسی، با pySigma به query ‏indexer تبدیل می‌کنی، به Wazuh دستی ترجمه می‌کنی، با حمله‌ی شبیه‌سازی‌شده و فعالیت بی‌خطر تست می‌کنی، و هر کدام را با قالب ADS مستند می‌کنی.
بعد یک rule پرسروصدا با 432 alert در روز را بازطراحی می‌کنی، بدون این‌که حتی یک true positive از دست برود.
در کار واقعی این همان خدمت «نوشتن و tuning ‏use-case» است که syllabus بعد از این فصل برای پروژه‌ی مستقل مجاز می‌داند، و همان سؤالی که هر مصاحبه‌ی Tier 3 می‌پرسد : «یک rule از ایده تا production را برایم تعریف کن.»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : rule ای که هیچ‌وقت fire نشد

یک تیم یک rule برای dump حافظه‌ی LSASS از اینترنت کپی می‌کند.
در یک SIEM دیگر نوشته شده. نام field‌ها را حدسی عوض می‌کنند. syntax درست است. rule بارگذاری می‌شود.
شش ماه هیچ alert ای نمی‌دهد. همه خوشحال‌اند.

بعد یک حادثه می‌آید و IR می‌بیند مهاجم دقیقاً همان کار را کرده.
‏rule یک بار هم fire نکرده بود، چون field ‏`CommandLine` در این SIEM اسم دیگری داشت.

هیچ‌کس دروغ نگفته بود.
فقط هیچ‌کس ثابت نکرده بود rule با یک event واقعی کار می‌کند.

درس : rule ای که هیچ‌وقت یک true positive را در محیط خودت نگرفته، فقط یک فرض است.

### 2.2 detection چیست و چند شکل دارد

‏detection یعنی منطقی که روی telemetry اجرا می‌شود و وقتی رفتار مشخصی دیده شد، چیزی برای انسان یا ماشین تولید می‌کند.

| شکل | مثال در این lab | قوت | ضعف |
|---|---|---|---|
| ‏IOC | ‏hash یا دامنه‌ی خاص (L1-06) | ‏FP نزدیک صفر | مهاجم در یک دقیقه عوضش می‌کند |
| امضای رفتار روی یک event | ‏`reg save HKLM\SAM` ‏(DE-2027-001) | دقیق، ارزان، real-time | فقط شکلی را می‌گیرد که نوشته‌ای |
| همبستگی چند event | ‏discovery ‏burst ‏(L3-01 rule 103134) | رفتار چندمرحله‌ای | ‏state دارد، تست سخت‌تر |
| آستانه یا آمار | ‏beacon (L3-01 rule 103120) | چیزی که روی یک event دیده نمی‌شود | ‏baseline و tuning مداوم |
| ‏analytic زمان‌بندی‌شده | جفت parent و child تازه (L3-01 rule 103112) | ‏context چند روزه | تأخیر |

‏Pyramid of Pain ‏(L1-06) این‌جا معیار انتخاب است : هر چه بالاتر، عمر detection طولانی‌تر.
ولی بالاتر همیشه پرسروصداتر هم هست. کار detection engineer همین تعادل است.

### 2.3 چرخه‌ی عمر detection

```mermaid
flowchart LR
  I["idea<br/>hunt، intel، حادثه، gap"] --> D["data<br/>هست؟ کامل است؟"]
  D -->|"نه"| G["ticket داده<br/>(L3-08)"]
  D -->|"بله"| L["logic<br/>Sigma و ترجمه"]
  L --> T["test<br/>TP، benign، backtest"]
  T -->|"رد"| L
  T --> P["deploy<br/>review، CI، rollback"]
  P --> U["tune<br/>FP، حجم، drift"]
  U -->|"منطق عوض شد"| T
  U --> R["retire<br/>با دلیل و جایگزین"]
  G -.-> D
```

هر مرحله ورودی، خروجی و یک دروازه دارد.
دروازه یعنی شرطی که بدون آن به مرحله‌ی بعد نمی‌روی.

| مرحله | ورودی | خروجی | دروازه | ‏Sigma ‏status |
|---|---|---|---|---|
| ‏idea | ‏hunt، intel، حادثه، coverage gap | یک خط در backlog با ATT&CK | اولویت : اثر × احتمال × آمادگی داده (L3-01) | – |
| ‏data | ‏idea | جدول data readiness | ‏event تولید، جمع، index می‌شود و field لازم پر است | – |
| ‏logic | داده‌ی ثابت‌شده | ‏Sigma و ترجمه‌ی SIEM | ‏lint و review | ‏experimental |
| ‏test | ‏rule | نتیجه‌ی TP، benign و backtest | حداقل یک TP واقعی، benign‌ها رد شده، حجم backtest قابل قبول | ‏test |
| ‏deploy | ‏rule تست‌شده + ADS | ‏rule در production، tag ‏Git | ‏CI سبز، review نفر دوم، راه rollback | ‏test یا stable |
| ‏tune | ‏feedback ‏Tier 1، metric | تغییر منطق یا allowlist با انقضا | هر تغییر دوباره از test می‌گذرد | ‏stable |
| ‏retire | ‏rule بی‌ارزش، جایگزین‌شده یا بی‌داده | ‏tombstone، ثبت دلیل | چه چیزی جایش را می‌گیرد؟ چه کسی به آن وابسته است؟ | ‏deprecated |

سه نکته‌ی میدانی :

- مرحله‌ی data بیشتر از همه جا می‌افتد. نیمی از detection‌های «کار نکردنی» داده نداشته‌اند. L3-01 همین را با پنج سؤال data readiness گفت.
- ‏tune انتهای چرخه نیست. وسط زندگی rule است. هر rule در production روزی tune می‌خواهد، چون محیط عوض می‌شود.
- ‏retire یک تصمیم است، نه فراموشی. rule ای که کسی نگاهش نمی‌کند ولی هنوز alert می‌دهد، بدترین حالت است : صف را پر می‌کند و اعتماد را کم.

### 2.4 detection-as-code

‏detection-as-code یعنی rule، تست، سند و config ‏SIEM در Git نگه داشته می‌شوند و فقط از راه یک pipeline به production می‌رسند.
هیچ‌کس rule را مستقیم در کنسول SIEM ویرایش نمی‌کند.

چرا این مهم است؟
چون SIEM بدون Git به این سؤال‌ها جواب نمی‌دهد : «چه کسی این rule را عوض کرد؟»، «چرا؟»، «قبلش چه بود؟»، «چطور برگردانیم؟».

```mermaid
flowchart LR
  A["شاخه‌ی feature<br/>rule + test + ADS"] --> B["pre-commit<br/>lint"]
  B --> C["pre-push<br/>lint + convert"]
  C --> M["review نفر دوم<br/>merge به main"]
  M --> T["test روی staging<br/>logtest، rollback"]
  T --> P["deploy<br/>restart، smoke test، tag"]
  P --> O["production<br/>metric و feedback"]
  O -->|"FP یا drift"| A
```

ساختار repo این فصل روی SRV-LNX01 :

```text
/srv/git/detections.git                  bare repo (مرجع)
~/detections/                            working copy کاربر analyst
├── rules/sigma/L3-02-sigma-rules.yml
├── rules/wazuh/L3-02-wazuh-rules.xml
├── pipelines/L3-02-pysigma-wazuh-pipeline.yml
├── tests/L3-02-test-events.jsonl
├── docs/L3-02-ads.md
├── docs/L3-02-ads-template.md
├── L3-02-detection-inventory.csv
├── L3-02-priority-techniques.csv
├── L3-02-ci.sh  L3-02-run-tests.py  L3-02-coverage.py
├── config/L3-02-agent-conf-additions.xml
└── build/                               خروجی، در .gitignore
```

در Git چه چیزی نیست : password، token، کلید API، و داده‌ی واقعی مشتری.
‏test event‌ها ساختگی‌اند. اگر روزی event واقعی را به test تبدیل کردی، نام host و کاربر و IP را عوض کن.

قاعده‌ی merge : هر تغییر rule باید در همان commit تغییر test و ADS را هم داشته باشد.
‏rule بدون test در review رد می‌شود. ‏rule بدون ADS هم.

### 2.5 قالب Sigma

‏Sigma یک قالب YAML مستقل از SIEM برای نوشتن detection روی log است.
‏rule یک بار نوشته می‌شود و ابزار آن را به زبان هر SIEM تبدیل می‌کند.
نسخه‌ی مشخصات در زمان نوشتن : 2.1.0 (2025-08-02).

‏field‌های یک rule :

| ‏field | اجباری؟ | معنی |
|---|---|---|
| ‏`title` | بله | عنوان کوتاه رفتار |
| ‏`id` | نه، ولی همیشه بگذار | ‏UUID. ثابت می‌ماند حتی اگر title عوض شود |
| ‏`status` | نه | ‏`stable`، `test`، `experimental`، `deprecated`، `unsupported` |
| ‏`description` | نه | منطق و دلیل |
| ‏`references`، `author`، `date`، `modified` | نه | منبع و تاریخچه |
| ‏`tags` | نه | ‏ATT&CK مثل `attack.t1003.002` و tactic مثل `attack.credential-access` |
| ‏`logsource` | بله | ‏`product`، `category`، `service` : این rule روی کدام نوع log است |
| ‏`detection` | بله | ‏selection‌ها و `condition` |
| ‏`falsepositives` | نه | ‏FP‌های شناخته‌شده |
| ‏`level` | نه | ‏`informational`، `low`، `medium`، `high`، `critical` |
| ‏`related` | نه | پیوند به rule دیگر (`derived`، `obsolete`، `merged`، `renamed`، `similar`) |

‏detection از چند selection با نام دلخواه و یک condition ساخته می‌شود :

```yaml
detection:
  selection_img:              # فهرست = OR بین آیتم‌ها
    - Image|endswith: '\reg.exe'
    - OriginalFileName: 'reg.exe'
  selection_action:           # map = AND بین کلیدها؛ فهرست مقدار = OR
    CommandLine|contains:
      - ' save '
      - ' export '
  condition: all of selection_*
```

‏modifier‌های پرکاربرد :

| ‏modifier | معنی | نکته |
|---|---|---|
| ‏`contains`، `startswith`، `endswith` | زیررشته | پیش‌فرض بدون modifier یعنی برابری کامل |
| ‏`all` | همه‌ی مقدارهای فهرست، نه یکی | ‏`CommandLine|contains|all` |
| ‏`re` | ‏regex، با زیرmodifier‌های `i`، `m`، `s` | قابل‌حمل نیست؛ پایین‌تر |
| ‏`windash` | ‏`-` را با `/` و خط‌تیره‌های یونیکد هم امتحان می‌کند | برای سوئیچ‌های ویندوز |
| ‏`base64offset` | رشته را در سه حالت base64 می‌گردد | برای command line ‏encoded |
| ‏`cidr` | محدوده‌ی IP | ‏backend باید پشتیبانی کند |

‏condition : `and`، `or`، `not`، پرانتز، `1 of selection_*`، `all of selection_*`، `all of them`.

تطبیق رشته در Sigma به‌طور پیش‌فرض به حروف بزرگ و کوچک حساس نیست.
این را به خاطر بسپار. در بخش 3.4 می‌بینی همین قول در OpenSearch نگه داشته نمی‌شود.

‏logsource یک قرارداد است، نه آدرس فایل.
‏`category: process_creation` ‏+ `product: windows` یعنی «هر چیزی که ساخت process را با این field‌ها گزارش کند» : Sysmon 1، 4688، یا EDR.
پل بین این قرارداد و index واقعی، processing pipeline است.

‏correlation rule (از مشخصات 2.x) چند rule را به هم وصل می‌کند : `event_count`، `value_count`، `temporal`، `temporal_ordered`، و از 2.1.0 هم `value_sum`، `value_avg`، `value_percentile`. هر کدام `rules`، `group-by`، `timespan` و `condition` دارد.
در این فصل correlation نمی‌نویسیم؛ معادل Wazuh آن (`frequency`، `if_matched_sid`) را در L1-02 و L3-01 دیدی.

#### pySigma و sigma-cli

```mermaid
flowchart LR
  R["Sigma rule<br/>(field‌های عمومی)"] --> P["processing pipeline<br/>تغییر نام field، شرط logsource"]
  P --> B["backend<br/>OpenSearch Lucene، Splunk، ..."]
  B --> F["format<br/>query، monitor_rule، ..."]
```

- ‏rule : منطق، با field‌های taxonomy ‏Sigma (`CommandLine`، `Image`...).
- ‏pipeline : field عمومی را به field واقعی SIEM تو تبدیل می‌کند و شرط logsource (مثلاً `eventID:1` و channel ‏Sysmon) را اضافه می‌کند.
- ‏backend : زبان مقصد.
- ‏format : شکل خروجی همان زبان. backend ‏OpenSearch غیر از query ساده، `monitor_rule` (JSON برای Alerting) هم می‌دهد.

‏sigma-cli ‏(4.1.2، Python 3.11 به بالا) دستورهای اصلی دارد :

| دستور | کار |
|---|---|
| ‏`sigma plugin list` و `sigma plugin install opensearch` | نصب backend |
| ‏`sigma list targets`، `sigma list pipelines`، `sigma list formats opensearch` | دیدن قابلیت‌ها |
| ‏`sigma convert -t <backend> -p <pipeline> [-f <format>] <rules>` | تبدیل |
| ‏`sigma match -e <events> <rules>` | اجرای rule روی event‌های JSON، CSV یا EVTX، بدون SIEM |

‏`sigma match` در README فعلی sigma-cli هست و برای detection-as-code طلاست : rule ‏Sigma را مستقیم روی test event تست می‌کند.
‏`sigma check` (اعتبارسنجی با validator‌ها) را در README ندیدم؛ از نسخه‌های قبل به خاطر دارم. CI این فصل اگر نبود، از رویش رد می‌شود (بخش 10.4).

#### چرا Sigma به Wazuh ‏backend ندارد

هیچ backend رسمی یا نگهداری‌شده‌ای برای تولید rule ‏XML ‏Wazuh پیدا نکردم. یک بحث انجمن Wazuh هم همین را می‌گوید و به issue ‏#15451 ارجاع می‌دهد.
دلیلش فنی است، نه تنبلی :

- ‏rule ‏Wazuh درخت است. هر rule زیر یک parent ‏(`if_sid`) آویزان است. Sigma مفهوم parent ندارد.
- ‏parent درست به نسخه‌ی ruleset بستگی دارد (61603، 61618، 61615...) و به rule‌های داخلی‌ای که ممکن است سایه بیندازند (L1-02 بخش 2.6).
- ‏field‌ها حاصل decoder‌اند. Sigma نمی‌داند decoder تو چه اسمی ساخته.
- ‏`not filter` در Sigma یک شرط است. در Wazuh گاهی `negate` روی field است و گاهی یک rule فرزند با level پایین‌تر.

پس در این lab دو مسیر داریم :

| هدف | مسیر | خروجی |
|---|---|---|
| ‏backtest و hunt روی indexer | ‏pySigma، backend ‏OpenSearch، pipeline این فصل | ‏Lucene برای `wazuh-archives-*` |
| تشخیص real-time | ترجمه‌ی دستی | ‏`L3-02-wazuh-rules.xml` |

‏Sigma نسخه‌ی مرجع منطق است. XML ترجمه‌ی آن است. هر دو در یک commit عوض می‌شوند.

### 2.6 زبان rule در Wazuh، از نگاه detection engineer

‏L1-02 پایه را گفت. این‌جا آن‌چه برای ترجمه‌ی Sigma لازم است :

```mermaid
flowchart TB
  E["event رمزگشایی‌شده"] --> P["60000 → 61600 → 61603<br/>(Sysmon 1، level 0)"]
  P --> C1["فرزند اول که match شود<br/>به ترتیب بارگذاری"]
  C1 --> C2["فرزندان همان rule"]
  C2 --> F["عمیق‌ترین rule ‏match‌شده<br/>= alert نهایی"]
```

- ‏`if_sid` و `if_group` : parent. rule فقط وقتی امتحان می‌شود که parent ‏match شده باشد.
- خواهرها : از بین فرزندان یک parent، اولین ‏match‌شده به ترتیب بارگذاری برنده است و بقیه امتحان نمی‌شوند. فایل‌های `etc/rules` بعد از ruleset داخلی و به ترتیب نام بارگذاری می‌شوند (L1-02). برای همین نام فایل‌های این کتاب با ID فصل شروع می‌شود.
- سایه (shadowing) : اگر یک خواهر زودتر match شود، rule تو هرگز امتحان نمی‌شود. راه حل این کتاب : ID آن خواهر را به `if_sid` ‏rule خودت اضافه کن تا فرزندش هم باشی. در این فصل 100100 ‏(BASE-01) به همین دلیل در `if_sid` است.
- ‏`<field name="..." type="pcre2">` : regex روی یک field رمزگشایی‌شده. `negate="yes"` شرط را برعکس می‌کند.
- ‏`<match>` و `<regex>` : روی کل log. برای auditd که argument‌ها در full log هستند مفید است.
- ‏`<list field="..." lookup="match_key|not_match_key|...">` : جست‌وجو در CDB list. کلیدی که `:` دارد باید داخل کوتیشن باشد. بعد از تغییر list، manager را restart کن.
- ‏`frequency` (2 تا 9999) و `timeframe` (ثانیه) با `if_matched_sid` و `same_field` یا `different_field` : همبستگی.
- ‏`overwrite="yes"` : یک rule موجود را با همان ID دوباره تعریف می‌کند. `if_sid` و بقیه‌ی برچسب‌های parent در overwrite نادیده گرفته می‌شوند؛ parent همان قبلی می‌ماند.
- ‏`ignore` : rule را بعد از هر fire برای چند ثانیه خاموش می‌کند. مستندات آن را ضد flood می‌نامد.
- ‏`level` از 0 تا 16. `log_alert_level` در lab برابر 3 است (L1-02). level 0 یعنی «match شد ولی alert نساز».
- ‏`<mitre><id>` و `<group>` : برچسب. group برای فیلتر صف و metric است.

جدول ترجمه‌ی Sigma به Wazuh، که در بخش 3 بارها به کار می‌آید :

| ‏Sigma | ‏Wazuh |
|---|---|
| ‏logsource ‏process_creation روی Sysmon | ‏`<if_sid>61603, 61618</if_sid>` (+ هر خواهر سایه‌انداز) |
| ‏logsource ‏registry_set | ‏`<if_sid>61615</if_sid>` |
| ‏`Image|endswith` یا `OriginalFileName` | ‏`<field name="win.eventdata.originalFileName" type="pcre2">(?i)^reg\.exe$</field>` |
| فهرست مقدار (OR) | تناوب در regex : `(?:save|export)` |
| چند کلید در یک selection (AND) | چند `<field>` در یک rule، هر کدام با نام متفاوت |
| دو شرط روی یک field | یک regex با lookahead، چون دو `<field>` هم‌نام در یک rule را این کتاب استفاده نمی‌کند (L1-07) |
| ‏`and not filter` روی یک field | ‏`negate="yes"` |
| ‏`and not filter` که باید دیده شود | ‏rule فرزند با level پایین (مثل 103211 و 103250) |
| ‏`level: high` | ‏level 10 تا 12 (جدول بخش 2.8) |
| ‏`tags: attack.t1003.002` | ‏`<mitre><id>T1003.002</id></mitre>` |

### 2.7 چارچوب ADS

‏rule جواب «چه چیزی match شود» را می‌دهد.
‏analyst ساعت سه صبح سؤال‌های دیگری دارد : «این چرا مهم است؟»، «کجا اشتباه می‌کند؟»، «حالا چه کنم؟».
‏ADS ‏(Alerting and Detection Strategy) از تیم IR ‏Palantir جواب این‌هاست.

ده بخش، به همان ترتیب Palantir :

| بخش | جواب می‌دهد به | اگر خالی بماند |
|---|---|---|
| ‏Goal | چه رفتاری و چرا | ‏rule ای که کسی نمی‌داند برای چیست |
| ‏Categorization | کجای ATT&CK، با نسخه | ‏coverage map دروغ می‌گوید |
| ‏Strategy Abstract | منطق در چند خط | باید rule را رمزگشایی کنی |
| ‏Technical Context | ‏analyst بدون متخصص چه بداند | هر alert به Tier 3 می‌رسد |
| ‏Blind Spots and Assumptions | کجا fire نمی‌کند | فکر می‌کنی پوشش داری |
| ‏False Positives | ‏FP‌ها و مدیریتشان | هر Tier 1 از نو کشفشان می‌کند |
| ‏Validation | چطور یک TP بسازی | کسی نمی‌داند هنوز کار می‌کند |
| ‏Priority | ‏severity و قاعده‌ی آن | همه چیز «high» است |
| ‏Response | گام‌های بعدی | ‏triage هر بار متفاوت |
| ‏Additional Resources | منبع | – |

قاعده‌ی Palantir : هر ADS قبل از production کامل است، FP‌هایش تا جای ممکن کم شده، validation مثبت دارد و یک همکار آن را تأیید کرده.

باارزش‌ترین بخش برای من Blind Spots است.
‏rule همیشه می‌گوید چه چیزی را می‌بیند. ADS باید بگوید چه چیزی را نمی‌بیند.
‏L3-08 گفت use-case catalog از همین ساختار الهام گرفته؛ این‌جا خود ADS را کامل می‌نویسیم : `L3-02-ads.md`.

### 2.8 severity، confidence و priority

سه چیز متفاوت‌اند و junior معمولاً آن‌ها را یکی می‌کند :

- ‏severity : اگر این alert درست باشد، اثرش چقدر است؟ به تکنیک و دارایی بستگی دارد.
- ‏confidence : چقدر احتمال دارد این alert درست باشد؟ همان precision تاریخی rule.
- ‏priority : ترتیب کار در صف. ترکیب دو قبلی، به‌علاوه‌ی اهمیت دارایی.

مثال : dump ‏LSASS روی DC01 ‏severity بحرانی دارد. اگر rule آن هر روز روی ابزار backup هم fire کند، confidence پایین است.
‏priority نه «بحرانی» است و نه «نادیده»؛ یعنی rule باید tune شود تا confidence بالا برود.

ماتریس priority این lab :

| ‏severity ↓ / confidence → | پایین | متوسط | بالا |
|---|---|---|---|
| بحرانی | P2 | P1 | P1 |
| بالا | P3 | P2 | P1 |
| متوسط | P4 | P3 | P2 |
| پایین | ‏dashboard | P4 | P3 |

قاعده‌ی دارایی : روی Tier 0 ‏(DC01) یک پله بالاتر.

نگاشت به level ‏Wazuh و Sigma در این کتاب :

| ‏Sigma ‏level | ‏Wazuh level | معنی در صف |
|---|---|---|
| ‏informational | 3 | ‏context، قابل جست‌وجو، بیرون از صف |
| ‏low | 5 تا 6 | ‏dashboard |
| ‏medium | 7 تا 10 | صف عادی |
| ‏high | 11 تا 12 | صف با اولویت |
| ‏critical | 13 تا 15 | فوری |

صف Tier 1 از این فصل : `rule.level >= 7 and not rule.groups:l302_suppressed`.
دسته‌بندی رنگی dashboard ‏Wazuh را برای levelها از حافظه می‌دانم و تأیید نکردم (بخش 10.4)؛ برای همین صف را با عدد تعریف کردیم، نه با رنگ.

‏confidence کجا نوشته شود؟
‏Sigma فیلدی برای آن ندارد. `level` در Sigma چیزی بین severity و اطمینان است و تیم‌ها آن را متفاوت می‌فهمند.
در این فصل confidence در inventory ‏(`L3-02-detection-inventory.csv`) و در group ‏Wazuh ‏(`l302_conf_high`، `l302_conf_med`) است.
‏confidence عدد ثابتی نیست. هر ماه از precision ‏30 روز گذشته دوباره حساب می‌شود.

### 2.9 مدیریت false positive

اول تعریف‌ها از L1-01 :
‏false positive یعنی rule چیزی را گرفت که آن رفتار نبود.
‏benign true positive یعنی رفتار واقعاً رخ داد، ولی مجاز بود (admin، change ticket).
این تفاوت مهم است : FP یعنی منطق اشتباه است. BTP یعنی منطق درست است و context کم است.

علت‌های رایج :

| علت | مثال | درمان |
|---|---|---|
| منطق گشاد | ‏`contains 'hklm\system'` که زیرکلیدها را هم می‌گیرد | منطق دقیق‌تر |
| ‏context ناکافی | ‏admin با change ticket | ‏enrichment یا BTP با ticket |
| رفتار عادی خاص این محیط | ‏inventory agent با `-EncodedCommand` | ‏allowlist دقیق با مالک و انقضا، یا تغییر در منبع |
| کیفیت داده | ‏field خالی، parse اشتباه | اصلاح decoder یا pipeline |

سلسله‌مراتب درمان، از بهتر به بدتر :

1. رفع در منبع : از مالک نرم‌افزار بخواه رفتارش را عوض کند (مثلاً `-File` با اسکریپت امضاشده به‌جای `-EncodedCommand`).
2. منطق دقیق‌تر : شرطی که رفتار مخرب را نگه دارد و رفتار عادی را بیرون بگذارد.
3. ‏allowlist دقیق : چند شرط با هم، ترجیحاً شرطی که مهاجم نتواند بدون دیده شدن تقلید کند. با مالک، ticket و تاریخ انقضا.
4. تجمیع : یک alert برای N رخداد، وقتی تک‌رخداد ارزش ندارد.
5. پایین آوردن level یا مسیر : از صف به dashboard.
6. ‏retire.

ضدالگوها :

- ‏allowlist روی یک field گشاد : «parent ‏svchost» یا «کاربر SYSTEM». مهاجم با scheduled task دقیقاً همان‌جاست.
- ‏allowlist روی پیشوند : مهاجم پیشوند را کپی می‌کند و چیزی اضافه می‌کند (TP-MIMIC در بخش 4).
- بالا بردن آستانه بدون دلیل : تک‌رخداد مخرب گم می‌شود.
- حذف کامل به‌جای پایین آوردن level : دیگر نمی‌دانی چند بار رخ داده و allowlist کور می‌شود.
- ‏allowlist بی‌تاریخ : یک کور شدن دائمی. L3-01 همین را برای beacon گفت.

‏suppression با دید : در Wazuh، rule فرزند با level 3 و group ‏`l302_suppressed`.
‏event هنوز index می‌شود، قابل شمارش است، و اگر روزی حجمش عجیب شد، می‌بینی.
همان بلاک بی‌صدا با level 0 این امکان را از تو می‌گیرد.

### 2.10 metric پوشش

پرتکرارترین metric : «چند درصد ATT&CK را پوشش می‌دهیم؟»
مشکلش : یک rule ‏untested با یک rule تست‌شده یک خانه را رنگ می‌کنند.
و پوشش یک تکنیک یعنی یک procedure از آن، نه همه‌ی شکل‌هایش. DE-2027-001 فقط reg.exe را می‌بیند، نه کپی از shadow copy.

‏metric‌های این فصل، از `L3-02-coverage.py` :

| ‏metric | چه می‌گوید | تله |
|---|---|---|
| تکنیک‌های اولویت‌دار با حداقل یک rule | ‏gap روشن | پوشش یک procedure است، نه تکنیک |
| درصد detection با TP ‏validation موفق | چند تا واقعاً کار می‌کنند | ‏test ساختگی ممکن است با واقعیت فرق کند |
| سن آخرین validation | چند تا شاید از کار افتاده‌اند | بالای 90 روز = مشکوک |
| درصد ADS کامل | چند تا قابل استفاده‌اند | کامل بودن یعنی پر بودن، نه درست بودن |
| ‏alert در روز برای هر rule | بار صف | ‏rule پرحجم یعنی ساعت انسان |
| ‏precision ‏30 روزه (TP ÷ همه) | ‏confidence واقعی | بدون verdict درست در ticket بی‌معنی است |
| ‏rule‌های بی‌fire در 90 روز | یا محیط تمیز است یا rule کور | فقط validation جواب می‌دهد |

نمره‌ی layer ‏Navigator در این فصل : 1 = ‏rule هست، 2 = تست شده، 3 = تست شده و ADS کامل و در production.
‏DeTT&CT با کیفیت data source و نمره‌ی visibility در L3-03 می‌آید. این‌جا فقط rule‌ها.

‏metric مفید در برابر نمایشی همان بحث L3-08 است.
«تعداد rule» نمایشی است.
«درصد rule‌های تست‌شده که در 90 روز گذشته validation داشته‌اند» مفید است.

## 3. SOC in Action

پنج detection، هر کدام از یک منبع داده‌ی متفاوت، با همان زنجیره :
کار مهاجم، شبیه‌سازی در lab، telemetry خام، Sigma، تبدیل، ترجمه‌ی Wazuh، تست، و تأیید true positive.
اول ابزار و repo را آماده می‌کنیم، بعد pipeline ‏pySigma، بعد پنج detection، بعد deploy و یک retire.

| ‏ID | رفتار | داده | ‏ATT&CK v20.1 | مسیر تبدیل |
|---|---|---|---|---|
| ‏DE-2027-001 | ‏reg save ‏hive‌های credential | ‏Sysmon 1 | ‏T1003.002 | ‏Lucene کامل، Wazuh دستی |
| ‏DE-2027-002 | ‏exclusion ‏Defender | ‏Defender 5007 | ‏T1685 | ‏Lucene با فاصله‌ی معنایی، Wazuh دستی |
| ‏DE-2027-003 | افزودن به گروه sudo | ‏auditd | ‏T1098.007 | ‏Lucene ناقص، Wazuh دستی |
| ‏DE-2027-004 | روشن کردن RDP با registry | ‏Sysmon 13 | ‏T1021.001 | ‏Lucene کامل، Wazuh دستی |
| ‏DE-2027-005 | ‏dump با comsvcs | ‏Sysmon 1 | ‏T1003.001 | ‏Lucene کامل، Wazuh دستی |

### 3.1 توپولوژی

```mermaid
flowchart LR
  subgraph LAN["corp.internal : 10.10.10.0/24"]
    DC["DC01<br/>10.10.10.10<br/>agent 001"]
    W1["WS01<br/>10.10.10.21<br/>agent 002"]
    W2["WS02<br/>10.10.10.22<br/>agent 004<br/>شبیه‌سازی Windows"]
    L["SRV-LNX01<br/>10.10.10.30<br/>agent 003<br/>repo، sigma-cli، CI، شبیه‌سازی auditd"]
    WZ["wazuh<br/>10.10.10.50<br/>manager، indexer، API"]
  end
  DC & W1 & W2 & L -->|"agent 1514"| WZ
  L -->|"55000 logtest"| WZ
  L -->|"9200 backtest (فقط از 10.10.10.30)"| WZ
  L -->|"22 deploy، کاربر detdeploy"| WZ
```

- ‏Security Onion و attacker segment در این فصل لازم نیستند. هیچ ترافیکی به 10.10.99.0/24 نمی‌رود.
- ‏SRV-LNX01 تنها ماشینی است که به 9200 دسترسی دارد (L1-03 بخش 3.8). repo و CI همان‌جاست.

### 3.2 آماده‌سازی

#### 3.2.1 ابزار روی SRV-LNX01

‏LAN به اینترنت راه ندارد، جز در پنجره‌ی build ‏FW01 (L1-03 بخش 3.14).
بسته‌های Ubuntu را در یک پنجره‌ی کوتاه نصب کن و پنجره را ببند. ثبت تغییر : CHG-2027-029.

```bash
# SRV-LNX01، با sudo، پنجره‌ی build باز
sudo apt install -y git python3-venv python3-yaml libxml2-utils jq
```

‏sigma-cli و backend را مثل as-built (یافته‌ی B) روی یک VM جدا با اینترنت دانلود کن، نه روی ماشین lab :

```bash
# VM دانلود (Ubuntu 24.04، Python 3.12، بیرون از lab)
python3 -m venv /tmp/dl && . /tmp/dl/bin/activate
pip download -d sigma-wheels "sigma-cli==4.1.2" "pySigma==2.4.0" pySigma-backend-opensearch
sha256sum sigma-wheels/* > sigma-wheels/SHA256SUMS
```

بعد پوشه را به SRV-LNX01 منتقل کن و همان‌جا نصب کن :

```bash
# SRV-LNX01، کاربر analyst
cd ~/sigma-wheels && sha256sum -c SHA256SUMS
python3 -m venv ~/venv-sigma && . ~/venv-sigma/bin/activate
pip install --no-index --find-links ~/sigma-wheels sigma-cli pySigma-backend-opensearch
sigma version; sigma list targets | grep -i opensearch
```

- ‏`--no-index --find-links` : فقط از پوشه‌ی محلی نصب می‌کند و سراغ اینترنت نمی‌رود.
- ‏`sigma plugin install opensearch` همان کار را می‌کند، ولی فهرست plugin را از اینترنت می‌خواند. در lab ایزوله کار نمی‌کند.
- تأیید : `sigma list targets` باید `opensearch` و `opensearch-ppl` را نشان دهد. اگر pySigma 2.4.0 با نسخه‌ی backend جور نبود، pip همین‌جا خطا می‌دهد. سازگاری این دو را تأیید نکرده‌ام (بخش 10.4).
- اگر `sigma version` وجود نداشت، `pip show sigma-cli` همان را می‌گوید.

#### 3.2.2 repo

```bash
# SRV-LNX01
sudo install -d -o analyst -g analyst -m 750 /srv/git
git init --bare /srv/git/detections.git
git clone /srv/git/detections.git ~/detections && cd ~/detections
mkdir -p rules/sigma rules/wazuh pipelines tests docs config
cp ~/L3-02/L3-02-sigma-rules.yml rules/sigma/ ; cp ~/L3-02/L3-02-wazuh-rules.xml rules/wazuh/
cp ~/L3-02/L3-02-pysigma-wazuh-pipeline.yml pipelines/ ; cp ~/L3-02/L3-02-test-events.jsonl tests/
cp ~/L3-02/L3-02-ads*.md docs/ ; cp ~/L3-02/L3-02-agent-conf-additions.xml config/
cp ~/L3-02/L3-02-ci.sh ~/L3-02/L3-02-run-tests.py ~/L3-02/L3-02-coverage.py ~/L3-02/L3-02-*.csv .
printf 'build/\n*.pyc\n' > .gitignore
./L3-02-ci.sh install-hooks
git add -A && git commit -m "L3-02: initial detection repo (DE-2027-001..005)"
git push origin HEAD:main
```

‏bare repo مرجع است؛ در lab تک‌نفره review را خودت با فاصله انجام می‌دهی (بخش 6).
در تیم واقعی، repo روی Gitea یا GitLab داخلی است و merge به main فقط با تأیید نفر دوم.

#### 3.2.3 کاربر API برای logtest

‏logtest به یک کاربر API نیاز دارد. از `wazuh-wui` استفاده نکن؛ دسترسی زیادی دارد.
یک کاربر با تنها یک اجازه می‌سازیم : `logtest:run`.

```bash
# wazuh، root. password ها از vault ‏SOC-LAB، نه در خط فرمان
read -rs WUI; TOKEN=$(curl -sk -u wazuh-wui:"$WUI" -X POST "https://10.10.10.50:55000/security/user/authenticate?raw=true"); unset WUI
H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')
umask 077; read -rs P; printf '{"username":"l302_ci","password":"%s"}' "$P" > /root/u.json; unset P
curl -sk "${H[@]}" -X POST https://10.10.10.50:55000/security/users -d @/root/u.json | jq '.data.affected_items[0].id'; shred -u /root/u.json
curl -sk "${H[@]}" -X POST https://10.10.10.50:55000/security/policies \
  -d '{"name":"l302_logtest","policy":{"actions":["logtest:run"],"resources":["*:*:*"],"effect":"allow"}}' | jq '.data.affected_items[0].id'
curl -sk "${H[@]}" -X POST https://10.10.10.50:55000/security/roles -d '{"name":"l302_logtest"}' | jq '.data.affected_items[0].id'
# با ID هایی که سه دستور بالا چاپ کردند :
curl -sk "${H[@]}" -X POST "https://10.10.10.50:55000/security/roles/<ROLE_ID>/policies?policy_ids=<POLICY_ID>"
curl -sk "${H[@]}" -X POST "https://10.10.10.50:55000/security/users/<USER_ID>/roles?role_ids=<ROLE_ID>"
```

- ‏`actions` و `resources` : نام اجازه‌ی `logtest:run` و شکل `*:*:*` را از مستندات RBAC ‏Wazuh به خاطر دارم و در 4.14.11 اجرا نکرده‌ام (بخش 10.4). اگر خطا داد، فهرست actionها را از `GET /security/actions` بخوان.
- تأیید : با `l302_ci` یک token بگیر و یک `PUT /logtest` بزن. باید 200 بگیری. `GET /agents` باید 403 بدهد.
- ‏password ‏l302_ci را در vault بگذار. CI آن را از متغیر `WAZUH_API_PASS` یا prompt می‌گیرد.

#### 3.2.4 کاربر deploy روی manager

```bash
# wazuh، root
useradd -m -s /bin/bash detdeploy && install -d -o detdeploy -m 700 /home/detdeploy/incoming /home/detdeploy/.ssh
# کلید عمومی analyst@SRV-LNX01 را در /home/detdeploy/.ssh/authorized_keys بگذار (chmod 600)
# متن wrapper و خط sudoers را از SRV-LNX01 بگیر : ./L3-02-ci.sh print-wrapper
install -o root -g root -m 750 l302-install-rules /usr/local/sbin/l302-install-rules
visudo -f /etc/sudoers.d/detdeploy
```

- ‏detdeploy فقط یک دستور با sudo دارد : wrapper. نه shell ‏root، نه cp دلخواه.
- ‏wrapper قبل از نصب backup می‌گیرد، `wazuh-analysisd -t` می‌زند و اگر شکست خورد، فایل قبلی را برمی‌گرداند.
- ‏ufw ‏manager از قبل 22 را از LAN باز دارد (L1-03).

#### 3.2.5 آمادگی داده

قبل از هر منطق، داده. این جدول همان پنج سؤال L3-01 است :

| ‏ID | ‏event | تولید می‌شود؟ | جمع می‌شود؟ | ‏field لازم | چک |
|---|---|---|---|---|---|
| ‏DE-2027-001 | ‏Sysmon 1 | ‏sysmon-modular همه‌ی process‌ها را log می‌کند، جز exclude‌های پرتکرار | گروه `windows` | ‏`commandLine`، `originalFileName` | ‏query پایین |
| ‏DE-2027-002 | ‏Defender 5007 | ‏Defender روشن روی WS01، WS02 و DC01 | گروه `windows` از L1-05 | ‏`win.system.message` | ‏`Get-MpComputerStatus` و query |
| ‏DE-2027-003 | ‏auditd ‏execve | ‏BASE-02-audit.rules، key ‏`base02_exec` | گروه `linux` | ‏EXECVE ‏a0..aN در full log | ‏`auditctl -l` |
| ‏DE-2027-004 | ‏Sysmon 13 | فقط اگر config این کلید را include کند | گروه `windows` | ‏`targetObject`، `details` | ‏`Sysmon64.exe -c` |
| ‏DE-2027-005 | ‏Sysmon 1 | مثل 001 | گروه `windows` | ‏`commandLine` | مثل 001 |

‏query آمادگی، روی archives (روشن از L3-01) :
دوشنبه 2027-04-05 08:30، Wazuh dashboard، Indexer management، Dev Tools.

```json
GET wazuh-archives-4.x-*/_search
{
  "size": 0,
  "query": { "range": { "timestamp": { "gte": "2027-03-22T08:00:00Z", "lt": "2027-04-05T08:00:00Z" } } },
  "aggs": { "host": { "terms": { "field": "agent.name", "size": 10 },
    "aggs": { "ev": { "filters": { "filters": {
      "sysmon1":  { "bool": { "filter": [ { "term": { "data.win.system.channel": "Microsoft-Windows-Sysmon/Operational" } }, { "term": { "data.win.system.eventID": "1" } } ] } },
      "sysmon13": { "bool": { "filter": [ { "term": { "data.win.system.channel": "Microsoft-Windows-Sysmon/Operational" } }, { "term": { "data.win.system.eventID": "13" } } ] } },
      "def5007":  { "bool": { "filter": [ { "term": { "data.win.system.channel": "Microsoft-Windows-Windows Defender/Operational" } }, { "term": { "data.win.system.eventID": "5007" } } ] } },
      "auditexec":{ "term": { "data.audit.key": "base02_exec" } } } } } } } }
}
```

- ‏`filters` : چهار شمارش جدا در یک درخواست.
- ‏`term` روی `eventID` با رشته‌ی "1" : در template ‏Wazuh این field رشته (keyword) است. اگر خالی برگشت، `_mapping/field/data.win.system.eventID` را چک کن.

خلاصه‌ی پاسخ نمونه :

| ‏host | ‏Sysmon 1 | ‏Sysmon 13 | ‏5007 | ‏auditd ‏exec |
|---|---|---|---|---|
| ‏DC01 | 118,402 | 61,377 | 4 | 0 |
| ‏WS01 | 86,935 | 40,102 | 3 | 0 |
| ‏WS02 | 94,210 | 44,868 | 3 | 0 |
| ‏SRV-LNX01 | 0 | 0 | 0 | 512,904 |

- هر سه host ویندوز Sysmon 1 و 13 دارند. auditd فقط روی SRV-LNX01، که درست است.
- ‏5007 کم است، که طبیعی است. سه تا چهار تغییر config در دو هفته، احتمالاً به‌روزرسانی platform. قبل از نوشتن rule آن‌ها را بخوان؛ همین‌ها benign test تو هستند.
- این عددها archives‌اند. در `wazuh-alerts-*` این‌ها را نمی‌بینی، چون event‌های level 0 آن‌جا نیستند (L3-01 بخش 2.6).

چک داده‌ی DE-2027-004 روی WS02 :

```powershell
# WS02، CORP\it.admin، elevated
& "$env:windir\Sysmon64.exe" -c | Select-String -Pattern 'Terminal Server|fDenyTSConnections' -Context 0,1
```

خروجی نمونه :

```text
>         TargetObject  filter: contains  value: 'SYSTEM\CurrentControlSet\Control\Terminal Server\'
          TargetObject  filter: end with  value: '\fDenyTSConnections'
```

- اگر هیچ خطی نیامد، config این کلید را log نمی‌کند و DE-2027-004 کور است. اول config را اصلاح کن (یک include در بخش RegistryEvent)، بعد rule بنویس.
- شکل دقیق خروجی `-c` و این‌که sysmon-modular این کلید را دارد، فرض این فصل است و آن را تأیید نکرده‌ام (بخش 10.4). نتیجه‌ی همین دستور حرف آخر است.

‏snapshot قبل از شبیه‌سازی : `pre_L302_20270407` با `L1-03-pve-snapshots.sh` برای DC01، WS01، WS02، SRV-LNX01 و wazuh.

### 3.3 repo و CI در عمل

‏`L3-02-ci.sh` در lab بدون CI server، خود pipeline است. مراحلش :

| مرحله | کجا اجرا می‌شود | چه چیزی را ثابت می‌کند | چه چیزی را ثابت نمی‌کند |
|---|---|---|---|
| ‏`lint` | ‏SRV-LNX01، pre-commit | ‏XML و YAML سالم، UUID یکتا، field‌های اجباری، tag ‏ATT&CK، ADS و inventory برای هر DE-ID، بازه‌ی ID | این‌که منطق درست است |
| ‏`sigma` | ‏SRV-LNX01، pre-push | ‏Sigma قابل تبدیل است | این‌که query درست کار می‌کند |
| ‏`test` | ‏manager (staging با rollback) و API ‏logtest | ‏XML بارگذاری می‌شود و هر test event به rule مورد انتظار می‌رسد | این‌که event واقعی همین شکل را دارد |
| ‏`backtest` | ‏indexer | حجم و FP روی داده‌ی واقعی گذشته | ‏TP، اگر رفتار در گذشته رخ نداده |
| ‏`deploy` | ‏manager | ‏restart سالم، tag ‏Git | این‌که agent‌ها داده را می‌فرستند |
| شبیه‌سازی زنده | ‏WS02، SRV-LNX01 | زنجیره‌ی کامل از host تا alert | – |

هیچ مرحله‌ای همه چیز را ثابت نمی‌کند. برای همین همه هستند.

یک اجرای lint، سه‌شنبه 2027-04-06 16:10 :

```text
$ ./L3-02-ci.sh lint

== lint
  docs/L3-02-ads.md: no section '## DE-2027-005'
  6 Sigma rules, 8 Wazuh rules, 5 detection IDs, 1 problems
```

- ‏lint نوشتن ADS ‏DE-2027-005 را یادآوری کرد. commit رد شد. این همان قاعده‌ی «rule بدون ADS ‏merge نمی‌شود» است، این بار خودکار.
- ‏hook با `git commit --no-verify` دور زده می‌شود. hook یادآور است، نه کنترل. کنترل واقعی review است.

#### staging : trade-off این lab

‏logtest روی rule‌های **روی دیسک** manager اجرا می‌شود.
پس برای تست rule تازه باید فایل را روی manager بگذاری.
در تیم واقعی این یک manager جدا (staging) است. در lab یک manager داریم.
تصمیم : wrapper فایل را نصب می‌کند، `wazuh-analysisd -t` می‌زند، و **restart نمی‌کند**. analysisd در حال اجرا هنوز ruleset قبلی را دارد، ولی هر session تازه‌ی logtest ‏ruleset روی دیسک را بارگذاری می‌کند (L1-02 بخش 3.4، که آن را تأییدنشده علامت زده بود).
اگر logtest شکست خورد، rollback. اگر نه، `deploy` ‏restart می‌کند.
ریسک : اگر manager در فاصله‌ی test و deploy به هر دلیلی restart شود، rule ‏تست‌نشده‌ی کامل بارگذاری می‌شود. در lab پذیرفتنی است. نزد مشتری، staging جدا.

### 3.4 pipeline ‏pySigma برای Wazuh

فایل : `L3-02-pysigma-wazuh-pipeline.yml`.
سه کار می‌کند :

1. ‏field‌های Sigma را به field‌های سند Wazuh در indexer تغییر نام می‌دهد. هر event رمزگشایی‌شده زیر `data.` است.
2. برای هر logsource شرط واقعی را اضافه می‌کند. مثلاً `process_creation` یعنی channel ‏Sysmon و `eventID` برابر 1.
3. برای auditd شرط `type: EXECVE` را حذف می‌کند (پایین‌تر).

بخشی از نگاشت :

| ‏Sigma | ‏Wazuh indexer |
|---|---|
| ‏`CommandLine` | ‏`data.win.eventdata.commandLine` |
| ‏`OriginalFileName` | ‏`data.win.eventdata.originalFileName` |
| ‏`TargetObject` | ‏`data.win.eventdata.targetObject` |
| ‏`Details` | ‏`data.win.eventdata.details` |
| ‏`NewValue` (Defender) | ‏`data.win.system.message` |
| ‏`a0`..`a5` (auditd) | ‏`data.audit.execve.a0`..`a5` |
| ‏`EventID` | ‏`data.win.system.eventID` |

اجرا روی SRV-LNX01 :

```bash
cd ~/detections && . ~/venv-sigma/bin/activate
sigma convert -t opensearch -p pipelines/L3-02-pysigma-wazuh-pipeline.yml rules/sigma/L3-02-sigma-rules.yml
```

- ‏`-t opensearch` : backend ‏Lucene. `-t opensearch-ppl` همان را به PPL می‌دهد.
- ‏`-p` : مسیر فایل pipeline. می‌شود چند `-p` داد؛ pySigma آن‌ها را به ترتیب `priority` اجرا می‌کند.
- بدون `-f`، خروجی query ساده است، یکی در هر خط برای هر rule.

خروجی نمونه برای DE-2027-001 (شکل نمونه است؛ ترتیب و escape خروجی تو ممکن است فرق کند) :

```text
data.win.system.channel:Microsoft\-Windows\-Sysmon\/Operational AND data.win.system.eventID:1 AND (data.win.eventdata.image:*\\reg.exe OR data.win.eventdata.originalFileName:reg.exe) AND (data.win.eventdata.commandLine:*\ save\ * OR data.win.eventdata.commandLine:*\ export\ *) AND (data.win.eventdata.commandLine:*hklm\\sam\ * OR data.win.eventdata.commandLine:*hklm\\sam\"* OR ...)
```

- ‏`\-`، `\/` و `\ ` : escape کاراکترهای خاص Lucene. بدون آن‌ها query خطا می‌دهد یا معنای دیگری پیدا می‌کند.
- ‏`*...*` : همان `contains`. wildcard ابتدای رشته روی indexer گران است. روی 14 روز lab مشکلی نیست؛ روی 90 روز یک مشتری 5,000 نفره هست.

#### چهار فاصله‌ی معنایی که باید بشناسی

1. حروف بزرگ و کوچک.
   ‏Sigma قول می‌دهد case-insensitive باشد.
   ‏field‌های `data.win.eventdata.*` در template ‏Wazuh از نوع keyword‌اند، و wildcard روی keyword به حروف حساس است.
   نتیجه : backtest ممکن است `REG.EXE SAVE "HKLM\SECURITY"` را نبیند، در حالی که rule ‏Wazuh با `(?i)` آن را می‌گیرد.
   برای همین test event ‏DE001-TP-02 عمداً با حروف بزرگ است. این‌که backend نسخه‌ی تو برای این کار چه می‌کند را تأیید نکرده‌ام؛ همین test جواب می‌دهد (بخش 3.5).
2. ‏`|re`.
   ‏regex در Lucene ‏`\s`، `(?i)` و lookaround ندارد و به کل term لنگر شده است.
   برای همین Sigma این فصل تا جای ممکن `contains` و `endswith` دارد. DE-2027-002 ‏(rule دوم) و DE-2027-003 عمداً `|re` دارند تا اثرش را ببینی.
3. مدل یک record در auditd.
   ‏Sigma یک record را یک event می‌داند (BASE-02). Wazuh چند record را یک سند می‌کند. پس `type: EXECVE` در Wazuh هیچ‌وقت درست نیست و pipeline آن را حذف می‌کند.
4. ‏field ‏Defender.
   ‏`NewValue` به متن کامل پیام نگاشت شده. پیام بلند ممکن است از `ignore_above` ‏keyword بیشتر باشد و اصلاً index نشود. تأیید نکرده‌ام.

قاعده : تبدیل خودکار، ترجمه‌ی وفادار نیست. هر query تبدیل‌شده را با یک event معلوم تست کن.

### 3.5 DE-2027-001 : ذخیره‌ی hive‌های credential با reg.exe

#### کار مهاجم

مهاجم با دسترسی admin محلی، hive‌های SAM و SYSTEM را روی دیسک کپی می‌کند و بیرون می‌برد.
با این دو فایل، hash ‏NT حساب‌های محلی offline استخراج می‌شود. اگر admin محلی روی چند host یکی باشد، lateral movement با pass-the-hash باز است (L2-06).
‏ATT&CK v20.1 : T1003.002، tactic ‏TA0006 Credential Access.

#### شبیه‌سازی

چهارشنبه 2027-04-07، 09:31، روی WS02 با CORP\it.admin ‏elevated :

```powershell
cd C:\Tools\L3-02
.\L3-02-Invoke-DetectionTests.ps1 -Action D1 -Mode Both
```

- اسکریپت فقط در دامنه‌ی corp.internal و با elevation اجرا می‌شود.
- نکته‌ی محرمانگی : فایل `sam.hiv` برای چند ثانیه hash حساب‌های محلی WS02 را دارد. پوشه فقط به Administrators و SYSTEM دسترسی دارد و فایل در `finally` پاک می‌شود. هرگز آن را کپی نکن.
- خروجی اسکریپت زمان هر گام را به UTC چاپ می‌کند. همان زمان‌ها را در ticket تست بنویس.

#### telemetry خام

‏Sysmon 1 روی WS02، همان سندی که در `wazuh-archives-*` می‌بینی (فشرده) :

```json
{
  "timestamp": "2027-04-07T09:31:09.012+0000",
  "agent": { "id": "004", "name": "WS02", "ip": "10.10.10.22" },
  "data": { "win": {
    "system": { "providerName": "Microsoft-Windows-Sysmon", "eventID": "1",
                "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "WS02.corp.internal",
                "systemTime": "2027-04-07T09:31:08.4416210Z" },
    "eventdata": {
      "utcTime": "2027-04-07 09:31:08.437",
      "processId": "6120",
      "image": "C:\\Windows\\System32\\reg.exe",
      "originalFileName": "reg.exe",
      "commandLine": "\"C:\\Windows\\system32\\reg.exe\" save HKLM\\SAM C:\\ProgramData\\L302Test\\sam.hiv /y",
      "user": "CORP\\it.admin",
      "logonId": "0x34e7c1b",
      "integrityLevel": "High",
      "parentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "parentProcessId": "5872" } } }
}
```

| ‏field | مقدار | عادی یا مشکوک |
|---|---|---|
| ‏`originalFileName` | ‏reg.exe | از PE header است. rename مهاجم آن را عوض نمی‌کند |
| ‏`commandLine` | ‏save HKLM\SAM ... | ‏`reg save` روی SAM در کار روزانه‌ی workstation تقریباً هیچ‌وقت نیست |
| ‏`integrityLevel` | ‏High | لازم است. با Medium شکست می‌خورد، ولی همان تلاش هم شاهد است |
| ‏`user` و `logonId` | ‏CORP\it.admin، 0x34e7c1b | با 4624 به session برمی‌گردد : interactive یا شبکه؟ |
| ‏`parentImage` | ‏powershell.exe | در حمله واقعی معمولاً cmd، PowerShell، یا یک implant |
| ‏`timestamp` در برابر `systemTime` | 09:31:09 و 09:31:08 | اولی زمان رسیدن به Wazuh است، دومی زمان رخداد روی host |

#### Sigma

اولین تلاش خودم این بود :

```yaml
  selection_hive:
    CommandLine|contains:
      - 'hklm\sam'
      - 'hklm\system'
      - 'hklm\security'
```

‏backtest همین نسخه روی 14 روز archives، 37 hit داد. همه از یک جا :

```text
"C:\Windows\system32\reg.exe" query HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment /v PATH
```

یک اسکریپت login ‏it.admin که PATH را می‌خواند. `hklm\system` زیرکلیدها را هم می‌گیرد.
راه حل : یک فاصله یا کوتیشن بعد از نام hive، و فعل `save` یا `export`. نسخه‌ی نهایی در `L3-02-sigma-rules.yml` همین است.
این یک FP از نوع «منطق گشاد» است (بخش 2.9). allowlist لازم نبود؛ منطق باید دقیق می‌شد.

#### تبدیل و backtest

```bash
./L3-02-ci.sh sigma
./L3-02-ci.sh backtest 2027-03-22T08:00:00Z 2027-04-05T08:00:00Z
```

خروجی نمونه (بخش مربوط) :

```text
query                                         hits  top hosts / days
L3-02-sigma-rules-0                              0  -  (0 days with hits)
```

‏backtest صفر است. این یعنی FP روی گذشته نبود. **TP را ثابت نمی‌کند**.
پس همان query را روی بازه‌ی شبیه‌سازی هم بزن :

```bash
python3 L3-02-run-tests.py backtest --queries build/lucene --from 2027-04-07T09:30:00Z --to 2027-04-07T09:35:00Z --show 5
```

```text
L3-02-sigma-rules-0                              1  WS02=1  (1 days with hits)
    2027-04-07T09:31:09.012+0000 WS02 {"win": {"eventdata": {"commandLine": "\"C:\\Windows\\system32\\reg.exe\" save HKLM\\SAM ...
```

فقط یک hit، در حالی که شبیه‌سازی دو TP ساخت.
دومی `REG.EXE SAVE "HKLM\SECURITY"` با حروف بزرگ بود. همان فاصله‌ی شماره‌ی 1 بخش 3.4.
نتیجه‌ی عملی :
- ‏backtest در این lab تخمین FP است، نه اثبات منطق.
- منطق را logtest ثابت می‌کند، که همان موتور real-time است.
- در inventory نوشتم : «backtest ‏Lucene به case حساس است».

#### ترجمه‌ی Wazuh

```xml
<rule id="103201" level="12">
  <if_sid>61603, 61618, 100100</if_sid>
  <field name="win.eventdata.originalFileName" type="pcre2">(?i)^reg\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\s(?:save|export)\s+"?(?:hklm|hkey_local_machine)\\(?:sam|system|security)"?\s</field>
  ...
</rule>
```

- ‏`61603, 61618` : parent‌های Sysmon 1، مثل BASE-01 و L1-07.
- ‏`100100` : ‏rule دیداری BASE-01 که هر Sysmon 1 را level 3 می‌کند. خواهر rule ماست و زودتر بارگذاری می‌شود. اگر زودتر match شود، rule ما امتحان نمی‌شود. با آوردنش در `if_sid`، rule ما فرزند آن هم هست.
- ‏`(?i)` : ‏pcre2 بدون آن به حروف حساس است.
- ‏`Image|endswith` در Sigma ترجمه نشد. فقط `originalFileName` ماند، چون rename را می‌گیرد و `image` چیزی اضافه نمی‌کند. این تفاوت آگاهانه است و در ADS ثبت شده.

#### تست

```bash
./L3-02-ci.sh test
```

خروجی نمونه :

```text
== test (staging on the lab manager, rollback on failure)
PASS  DE001-TP-01          DE-2027-001     final=103201  L12  ok
PASS  DE001-TP-02          DE-2027-001     final=103201  L12  ok
PASS  DE001-BN-01          DE-2027-001     final=100100  L3   ok (final 100100)
PASS  DE001-BN-02          DE-2027-001     final=100100  L3   ok (final 100100)
...
```

- ‏TP-02 با حروف بزرگ در Wazuh ‏PASS است. همان event در backtest ‏Lucene دیده نشد.
- ‏BN‌ها به 100100 رسیدند : یعنی event به rule دیداری رسید و rule ما match نکرد. دقیقاً همان‌چه می‌خواستیم.
- اگر TP‌ها به 100100 رسیدند و نه به 103201، سایه است و `if_sid` اشتباه است. با `wazuh-logtest -v` ببین «Trying rule: 103201» هست یا نه.

#### تأیید true positive در کار واقعی

1. ‏Sysmon 11 همان host در همان ثانیه : فایل خروجی کجا نوشته شد؟
2. ‏logonId را در 4624 پیدا کن : logon از کجا؟
3. ‏change ticket یا کار admin ثبت‌شده هست؟ اگر نه، فرض کن hash‌های محلی لو رفته‌اند.
4. ‏ADS ‏DE-2027-001 بخش Response همین گام‌ها را دارد.

‏severity بالا، confidence بالا، P1. Wazuh level 12.

### 3.6 DE-2027-002 : exclusion ‏Defender

#### کار مهاجم

قبل از گذاشتن payload، مسیر یا پسوند آن را از scan ‏Defender بیرون می‌برد : `Add-MpPreference -ExclusionPath`، GPO، یا نوشتن مستقیم registry.
‏ATT&CK v20.1 : T1685 Disable or Modify Tools، tactic ‏TA0112 Defense Impairment. تا v18 این T1562.001 زیر Defense Evasion بود.

#### شبیه‌سازی

2027-04-07، 09:41، WS02 :

```powershell
.\L3-02-Invoke-DetectionTests.ps1 -Action D2 -Mode Both
```

- دو exclusion ساخته می‌شود : یک پوشه‌ی خالی، و `C:\Users\Public\`. هر کدام 20 ثانیه می‌ماند و در `finally` حذف می‌شود.
- تا وقتی هستند، Defender آن مسیرها را scan نمی‌کند. هیچ فایلی در آن‌ها نگذار.
- ‏benign : `SignatureUpdateInterval` عوض و برگردانده می‌شود. یک 5007 دیگر برای تست منفی.
- ‏Tamper Protection روی Windows 11 جلوی exclusion محلی را به‌طور پیش‌فرض نمی‌گیرد، مگر در دستگاه مدیریت‌شده با MDE و تنظیم مخصوص. در lab ما MDE نیست. این رفتار را از دانش کلی می‌گویم و در 24H2 تست نکرده‌ام.

#### telemetry خام

‏`data.win.system.message` در سند archives :

```text
"Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.
	Old value: 
	New value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\ProgramData\L302Excl = 0x0"
```

| بخش | معنی |
|---|---|
| ‏`Old value:` خالی | قبلاً نبود. exclusion تازه است |
| ‏`New value:` | کلید registry ای که Defender نوشت |
| ‏`Exclusions\Paths\` | نوع exclusion. بقیه : `Extensions`، `Processes`، `IpAddresses` |
| ‏`= 0x0` | مقدار DWORD. برای exclusion محلی 0 است؛ معنای مقدار را بررسی نکرده‌ام و rule به آن وابسته نیست |
| بدون نام کاربر | ‏5007 نمی‌گوید چه کسی. برای آن 4103/4104 یا Sysmon 13 لازم است |

متن دقیق پیام و جای `Old value` و `New value` را از نمونه‌های عمومی و حافظه نوشته‌ام (بخش 10.4). اولین 5007 واقعی lab را با این مقایسه کن.

#### Sigma و تبدیل

دو rule :
اولی `NewValue|contains: '\Microsoft\Windows Defender\Exclusions\'`. ساده، قابل‌حمل.
دومی `NewValue|re|i` برای exclusion گسترده : ریشه‌ی درایو، پوشه‌های قابل‌نوشتن، پسوند اجرایی.

تبدیل rule دوم با backend ‏OpenSearch، در lab من (خروجی نمونه) :

```text
data.win.system.channel:Microsoft\-Windows\-Windows\ Defender\/Operational AND data.win.system.eventID:5007 AND data.win.system.message:/.*\\Windows Defender\\Exclusions\\(Paths\\([A-Z]:\\? |[A-Z]:\\(Users|...)\\)|...).*/
```

مشکل‌ها :
- ‏`|i` در regex ‏Lucene معادل ندارد.
- ‏regex ‏Lucene به کل term لنگر است؛ backend برای `contains` معنایی `.*` دو طرف گذاشته.
- ‏`[A-Z]` در Lucene یعنی فقط حروف بزرگ، که با `c:\` کوچک کار نمی‌کند.
نتیجه : rule دوم در backtest فقط روی شکل‌های دقیق کار می‌کند. در inventory : «backtest ‏103203 ناقص».
این‌که backend با `|i` چه می‌کند (نادیده، خطا، یا هشدار) را تأیید نکرده‌ام. خروجی نسخه‌ی خودت را بخوان.

#### ترجمه‌ی Wazuh

- ‏parent : 62100، 62101، 62102 (Defender اطلاعات، هشدار، خطا؛ همان L1-07) و 62154.
- ‏62154 را بلاگ رسمی Wazuh درباره‌ی ASR به‌عنوان parent ‏5007 به کار برده. تعریف دقیقش را از فایل ruleset نخواندم. اگر آن rule همان rule داخلی 5007 باشد و ما فقط فرزند 62100 باشیم، سایه می‌خوریم. با آوردن هر دو، در هر دو حالت امن است.
- ‏match روی `win.system.message`، نه روی field تجزیه‌شده‌ی «New Value». نام آن field را تأیید نکردم؛ همان بلاگ آن را با فاصله نوشته (`new Value`).
- ‏103203 فرزند 103202 است : alert گسترده همیشه یک exclusion هم هست.

#### تست و backtest

```text
PASS  DE002-TP-01          DE-2027-002     final=103202  L12  ok
PASS  DE002-TP-02          DE-2027-002     final=103203  L14  ok
PASS  DE002-BN-01          DE-2027-002     final=62100   L0   ok (final 62100)
```

‏backtest 14 روز : صفر برای هر دو.
چهار 5007 ‏DC01 و سه تای هر workstation همه تغییر `Signature Updates` یا platform بودند.

‏DE002-BN-01 به 62100 با level 0 رسید. یعنی rule داخلی Wazuh برای این 5007 هیچ alert ای نمی‌سازد. اگر در lab تو 62154 یا rule دیگری برنده شد، همان را در `if_sid` نگه دار.

#### تأیید true positive

1. مسیر را از پیام بخوان. با `Get-MpPreference | Select-Object -ExpandProperty ExclusionPath` روی host (فقط خواندن) ببین هنوز هست.
2. چه کسی : 4103 با `Add-MpPreference` ‏(L1-07 rule 101733) یا Sysmon 13 روی کلید Policies، در همان دقیقه.
3. از آن لحظه چه فایلی در آن مسیر نوشته یا اجرا شده؟ Sysmon 11 و 1.
4. بدون ticket : IR. Tier 1 خودش exclusion را حذف نمی‌کند.

‏severity بالا، confidence بالا. 103202 level 12، 103203 level 14.

### 3.7 DE-2027-003 : افزودن حساب به گروه sudo روی لینوکس

#### کار مهاجم

مهاجمی که یک بار root گرفته، برای ماندگاری یک حساب عادی را به گروه `sudo` اضافه می‌کند. دفعه‌ی بعد با همان حساب و `sudo -i` برمی‌گردد.
‏ATT&CK v20.1 : T1098.007 Additional Local or Domain Groups، tactic‌های TA0003 و TA0004.

#### شبیه‌سازی

2027-04-07، 10:15، SRV-LNX01، کاربر sysadmin (auid 1000) :

```bash
sudo bash L3-02-detection-tests-linux.sh tp
sudo bash L3-02-detection-tests-linux.sh benign
sudo bash L3-02-detection-tests-linux.sh cleanup
```

- حساب `l302test` یک حساب system با password قفل و shell ‏`nologin` است. حتی در گروه sudo راه ورود ندارد.
- بعد از اجرا، record خام را ببین :

```bash
sudo ausearch -k base02_exec -ts 10:15 -te 10:20 -i | grep -E 'type=EXECVE.*(usermod|gpasswd)'
```

‏`-i` مقدارها را تفسیر می‌کند (uid به نام). `-ts` و `-te` بازه به وقت محلی host است که در lab ‏UTC است.

#### telemetry خام

همان یک خط که agent با `log_format` برابر audit به manager می‌فرستد (BASE-02) :

```text
type=SYSCALL msg=audit(1807092922.411:52817): arch=c000003e syscall=59 success=yes exit=0 ... ppid=48211 pid=48212 auid=1000 uid=0 ... tty=pts0 ses=12 comm="usermod" exe="/usr/sbin/usermod" key="base02_exec" type=EXECVE msg=audit(1807092922.411:52817): argc=4 a0="usermod" a1="-aG" a2="sudo" a3="l302test" type=CWD ... cwd="/home/sysadmin" type=PATH ... name="/usr/sbin/usermod" ...
```

| ‏field | مقدار | معنی |
|---|---|---|
| ‏`audit(1807092922.411:52817)` | 2027-04-07 10:15:22 UTC، شماره‌ی event ‏52817 | همه‌ی record‌های یک event همین شماره را دارند |
| ‏`auid=1000` | ‏sysadmin | کاربر واقعی پشت sudo. مهم‌ترین field |
| ‏`uid=0` | ‏root | چون از sudo آمده. به‌تنهایی چیزی نمی‌گوید |
| ‏`exe` | ‏/usr/sbin/usermod | ‏binary واقعی، نه نامی که کاربر تایپ کرد |
| ‏`a1="-aG" a2="sudo"` | افزودن به گروه sudo | ‏`-a` بدون `-G` معنی ندارد؛ `-G` بدون `-a` گروه‌های قبلی را پاک می‌کند |
| ‏`ses=12` | ‏session | با `ausearch --session 12` همه‌ی کارهای همان session |

#### Sigma

```yaml
  selection_tool:
    type: 'EXECVE'
    a0|endswith: ['usermod', 'gpasswd', 'adduser']
  selection_group:
    - a1|re: '^(.*,)?(sudo|admin|wheel)(,.*)?$'
    - a2|re: ...
```

‏Sigma برای «یکی از argument‌ها» راه کوتاهی ندارد. باید a1 تا a5 را جدا بنویسی.
این زشتی، واقعیت مدل یک record است، نه ضعف نوشتن.

#### تبدیل : backend ‏Wazuh نیست، و Lucene هم کامل نیست

- ‏Wazuh : ترجمه‌ی دستی. هیچ backend ای نیست.
- ‏Lucene : pipeline ‏`type` را حذف می‌کند و `a0`..`a5` را به `data.audit.execve.a0`..`a5` نگاشت می‌کند.
  اما این‌که decoder ‏auditd ‏Wazuh چند argument را جدا استخراج می‌کند، تأیید نشده. اگر فقط a0 تا a3 را بدهد، `gpasswd -a l302test sudo` که sudo را در a3 دارد پیدا می‌شود، ولی شکل‌های بلندتر نه.
  ‏`a0|endswith` هم با `adduser` کار نمی‌کند (پایین‌تر).
- پس backtest این rule را یک «حداقل» بدان.

#### ترجمه‌ی Wazuh

```xml
<rule id="103210" level="10">
  <if_sid>100200</if_sid>
  <field name="audit.exe" type="pcre2">^/usr/s?bin/(?:usermod|gpasswd|adduser)$</field>
  <regex type="pcre2">\sa[1-9]\d*="?(?:[^"\s]*,)?(?:sudo|admin|wheel)(?:,[^"\s]*)?"?(?:\s|$)</regex>
  ...
</rule>
<rule id="103211" level="3">
  <if_sid>103210</if_sid>
  <regex type="pcre2">\sa1="?(?:-d|--delete)"?\s</regex>
  ...
</rule>
```

- ‏parent ‏100200 ‏(BASE-02) : هر execve با key ما. در production اگر 100200 را level 0 کنی، فرزندانش هنوز کار می‌کنند.
- ‏`<regex>` روی کل log : مستقل از این‌که decoder چند argument را جدا کرده.
- ‏103211 به‌جای `not filter` : حذف از گروه هم دیده می‌شود (level 3)، ولی در صف نیست. این همان «suppression با دید» بخش 2.9 است.
- تله‌ی adduser : `adduser` یک اسکریپت perl است. kernel برای اسکریپت، interpreter را اجرا می‌کند. پس در SYSCALL ‏`exe="/usr/bin/perl"` است و a0 هم perl. خود adduser گرفته نمی‌شود. ولی adduser برای افزودن به گروه usermod یا gpasswd را صدا می‌زند و آن گرفته می‌شود. این را از رفتار کلی شبیه‌سازی و نه از تست 24.04 می‌گویم (بخش 10.4).

#### تست و backtest

```text
PASS  DE003-TP-01          DE-2027-003     final=103210  L10  ok
PASS  DE003-TP-02          DE-2027-003     final=103210  L10  ok
PASS  DE003-BN-01          DE-2027-003     final=100200  L3   ok (final 100200)
PASS  DE003-BN-02          DE-2027-003     final=103211  L3   ok
```

‏backtest 14 روز، روی Lucene :

```text
L3-02-sigma-rules-3                              1  SRV-LNX01=1  (1 days with hits)
    2027-03-25T13:42:07.553+0000 SRV-LNX01 {"audit": {"exe": "/usr/sbin/usermod", "execve": {"a0": "usermod", "a1": "-aG", "a2": "sudo", "a3": "analyst"} ...
```

یک hit : 2027-03-25، افزودن `analyst` به sudo برای اسکریپت‌های hunt ‏L3-01. change ticket ‏CHG-2027-024 دارد.
‏verdict : benign true positive. منطق درست است؛ context فرقش را می‌گوید.
تصمیم : allowlist حساب نمی‌گذاریم. این کار کم‌تکرار است و هر بار باید ticket داشته باشد.

#### تأیید true positive

1. ‏`auid` و `ses`. چه کسی پشت sudo بود؟
2. ‏`sudo ausearch --session 12 -i` : بقیه‌ی کارهای session.
3. حساب تازه است؟ `useradd` قبلش؟ کلید SSH تازه (BASE-02)؟
4. ‏ticket ؟ اگر نه، IR.

‏severity متوسط، confidence متوسط. level 10.

### 3.8 DE-2027-004 : روشن کردن RDP با registry

#### کار مهاجم

برای دسترسی تعاملی پایدار، `fDenyTSConnections` را 0 می‌کند و معمولاً firewall را هم باز می‌کند.
‏ATT&CK v20.1 : T1021.001، tactic ‏TA0008 Lateral Movement. نوشتن registry خودش T1112 است؛ tactic آن را بعد از تقسیم v19 تأیید نکرده‌ام.

#### شبیه‌سازی

2027-04-07، 09:52، WS02 :

```powershell
.\L3-02-Invoke-DetectionTests.ps1 -Action D4 -Mode Both
```

- مقدار اصلی خوانده، 0 می‌شود، و در `finally` برمی‌گردد. firewall دست نمی‌خورد.
- کلید Policies فقط اگر از قبل نبود، با reg.exe ساخته و پاک می‌شود. اگر GPO آن را دارد، اسکریپت کنار می‌کشد.

#### telemetry خام

```json
"eventdata": {
  "eventType": "SetValue",
  "utcTime": "2027-04-07 09:52:40.115",
  "processId": "7004",
  "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "targetObject": "HKLM\\System\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections",
  "details": "DWORD (0x00000000)",
  "user": "CORP\\it.admin" }
```

| ‏field | معنی | نکته |
|---|---|---|
| ‏`eventType` | ‏SetValue | ‏Sysmon 13 حتی وقتی مقدار تکراری نوشته شود ثبت می‌کند |
| ‏`targetObject` | کلید کامل با نام value | ‏Sysmon ‏`HKLM\System\...` می‌نویسد، نه `HKEY_LOCAL_MACHINE` |
| ‏`details` | ‏`DWORD (0x00000000)` | شکل متنی Sysmon برای DWORD. مقایسه‌ی رشته‌ای، نه عددی |
| ‏`image` | چه کسی نوشت | ‏SystemPropertiesRemote.exe یعنی GUI؛ WmiPrvSE یعنی WMI؛ svchost روی Policies یعنی GPO |

#### Sigma، تبدیل، Wazuh

‏Sigma ‏`TargetObject|endswith` و `Details` دقیق دارد و بدون `|re` است. تبدیل Lucene کامل است.
در Wazuh دو rule : 103220 برای کلید Terminal Server از هر process، و 103221 برای کلید Policies با `negate="yes"` روی svchost.

```xml
<field name="win.eventdata.image" type="pcre2" negate="yes">(?i)^c:\\windows\\system32\\svchost\.exe$</field>
```

- ‏`negate` به‌جای rule فرزند : این‌جا لازم نیست حالت حذف‌شده را ببینیم؛ GPO دلیل خودش را دارد و در 4739 یا GPMC ثبت است.
- مسیر کامل svchost، نه فقط نام : یک svchost جعلی در `C:\Users\Public\` از این شرط رد نمی‌شود. BASE-01 همین را درباره‌ی svchost گفت.

#### تست

```text
PASS  DE004-TP-01          DE-2027-004     final=103220  L10  ok
PASS  DE004-TP-02          DE-2027-004     final=103221  L10  ok
PASS  DE004-BN-01          DE-2027-004     final=61615   L0   ok (final 61615)
PASS  DE004-BN-02          DE-2027-004     final=61615   L0   ok (final 61615)
```

‏BN-01 (svchost روی Policies) فقط در logtest است، چون در corp.internal هیچ GPO ای این مقدار را نمی‌نویسد.
‏backtest 14 روز : صفر.

#### تأیید true positive

1. ‏image و user. parent همان ProcessGuid در Sysmon 1.
2. ‏firewall در همان بازه : Sysmon 1 برای `netsh advfirewall`، یا 4946/4947 اگر audit ‏MPSSVC روشن است.
3. ‏4624 با LogonType 10 روی همان host از آن لحظه : کسی وصل شده؟ از کجا؟

‏severity متوسط، confidence متوسط. روی DC01 یک پله بالاتر.

### 3.9 DE-2027-005 : dump با comsvcs.dll

#### کار مهاجم

‏`rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> <file> full` : یک DLL داخلی ویندوز که حافظه‌ی یک process را dump می‌کند. با PID ‏LSASS، همه‌ی credential‌های session‌های آن host.
‏ATT&CK v20.1 : T1003.001، tactic ‏TA0006.

#### شبیه‌سازی : شکل بدون خطر

2027-04-07، 10:03، WS02 :

```powershell
.\L3-02-Invoke-DetectionTests.ps1 -Action D5 -Mode Both
```

- هدف notepad است که خود اسکریپت باز می‌کند. هرگز LSASS. Sysmon 1 برای هر دو یک شکل دارد، و detection فقط به command line نگاه می‌کند.
- ‏Defender ممکن است با رفتار comsvcs ‏MiniDump آن را block کند و 1116 بنویسد. Sysmon 1 قبل از آن ثبت شده. اگر block شد، همان هم شاهد است.
- اسکریپت `Start-Process` با یک رشته‌ی argument به کار می‌برد. در PowerShell، `a.dll, MiniDump` بدون کوتیشن یک آرایه می‌شود و کاما ناپدید می‌شود. شبیه‌سازی‌ای که شکل واقعی را نسازد، هیچ چیزی را تست نمی‌کند.

#### telemetry خام و Sigma

```text
commandLine : "C:\Windows\system32\rundll32.exe" C:\Windows\System32\comsvcs.dll, MiniDump 8844 C:\ProgramData\L302Test\notepad.dmp full
originalFileName : RUNDLL32.EXE
parentImage : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
integrityLevel : High
```

- ‏`8844` : ‏PID هدف. command line نام process را نمی‌گوید. با Sysmon 1 قبلی همان host یا Sysmon 10 ‏(L2-06) آن را به Image برگردان.
- ‏`RUNDLL32.EXE` : ‏OriginalFileName با حروف بزرگ. rule باید case-insensitive باشد.

‏Sigma سه selection دارد : rundll32، رشته‌ی `comsvcs`، و `minidump` یا ordinal ‏`#24` و شکل‌های آن.
‏ordinal ‏`#-4294967272` شکل مکمل دوی 24 در 32 بیت است که در گزارش‌های عمومی دیده شده. از حافظه آورده‌ام و آن را روی rundll32 ‏24H2 تست نکرده‌ام (بخش 10.4).

#### Wazuh

```xml
<field name="win.eventdata.commandLine" type="pcre2">(?i)comsvcs(?:\.dll)?["']?\s*[,\s]\s*(?:minidump|#[+-]?0*(?:24|4294967272)\b)</field>
```

- ‏`[,\s]` : کاما یا فاصله بعد از نام DLL. rundll32 هر دو را می‌پذیرد.
- ‏`#[+-]?0*` : ‏`#24`، `#+24`، `#024`.
- ‏`\b` بعد از 24 : `#240` را نمی‌گیرد.

#### تست

```text
PASS  DE005-TP-01          DE-2027-005     final=103230  L13  ok
PASS  DE005-TP-02          DE-2027-005     final=103230  L13  ok
PASS  DE005-BN-01          DE-2027-005     final=100100  L3   ok (final 100100)
```

‏backtest 14 روز : صفر.

#### تأیید true positive

1. ‏PID را به Image برگردان. اگر lsass.exe : حادثه، فوراً IR.
2. فایل dump : Sysmon 11. بیرون رفته؟
3. همه‌ی حساب‌هایی که آن لحظه session داشتند را لورفته فرض کن (L2-06).

‏severity بالا، confidence بالا. level 13.

### 3.10 deploy و تأیید زنده

پنجشنبه 2027-04-08، 13:30. change ticket : CHG-2027-030.

```bash
# SRV-LNX01، ~/detections
export WAZUH_API_PASS; read -rs WAZUH_API_PASS
./L3-02-ci.sh deploy
```

خروجی نمونه، خلاصه :

```text
== lint
  6 Sigma rules, 8 Wazuh rules, 5 detection IDs, 0 problems
== sigma
  (this sigma-cli has no 'check' sub-command; lint() covered the structure)
  L3-02-sigma-rules-0.txt ... L3-02-sigma-rules-5.txt
== test (staging on the lab manager, rollback on failure)
...
18 PASS, 0 FAIL of 18
== deploy
  deployed. Smoke test: run one simulation (chapter 3.10) and check Threat Hunting: rule.groups:l302
```

- ‏18 test : خط‌های DE001 تا DE005 در `L3-02-test-events.jsonl`. فایل نهایی 26 خط دارد؛ هفت خط DE006 در 14 آوریل و یک خط retire در 9 آوریل اضافه شدند.
- عددهای lint ‏(6 و 8 و 5) مال 8 آوریل‌اند. فایل‌های نهایی همین فصل 7 Sigma، 12 rule ‏Wazuh، یک tombstone و 6 detection دارند.
- ‏`git tag` بعد از deploy : هر نسخه‌ی production یک نام دارد و rollback یعنی checkout همان tag و deploy دوباره.

آزمون زنده، 14:00، همه‌ی شبیه‌سازی‌ها پشت هم :

```powershell
# WS02، CORP\it.admin، elevated
.\L3-02-Invoke-DetectionTests.ps1 -Action All -Mode Both
```

```bash
# SRV-LNX01
sudo bash L3-02-detection-tests-linux.sh tp; sudo bash L3-02-detection-tests-linux.sh cleanup
```

‏Threat Hunting، بازه‌ی 30 دقیقه :

```text
rule.groups:l302
```

| زمان | ‏host | ‏rule.id | ‏level | توضیح |
|---|---|---|---|---|
| 2027-04-08 14:02:11 | ‏WS02 | 103201 | 12 | ‏credential hive saved with reg.exe ... save HKLM\SAM ... |
| 2027-04-08 14:02:13 | ‏WS02 | 103201 | 12 | ‏... REG.EXE SAVE "HKLM\SECURITY" ... |
| 2027-04-08 14:03:40 | ‏WS02 | 103202 | 12 | ‏Microsoft Defender exclusion added on WS02.corp.internal |
| 2027-04-08 14:04:01 | ‏WS02 | 103203 | 14 | ‏BROAD Microsoft Defender exclusion ... |
| 2027-04-08 14:05:10 | ‏WS02 | 103220 | 10 | ‏RDP enabled through the registry ... powershell.exe |
| 2027-04-08 14:05:16 | ‏WS02 | 103221 | 10 | ‏RDP policy value enabled outside Group Policy ... reg.exe |
| 2027-04-08 14:06:30 | ‏WS02 | 103230 | 13 | ‏process memory dump via comsvcs.dll ... MiniDump |
| 2027-04-08 14:06:36 | ‏WS02 | 103230 | 13 | ‏... comsvcs.dll #24 ... |
| 2027-04-08 14:10:05 | ‏SRV-LNX01 | 103210 | 10 | ‏account added to a sudo/admin/wheel group ... usermod |
| 2027-04-08 14:10:09 | ‏SRV-LNX01 | 103211 | 3 | ‏account REMOVED from a sudo/admin/wheel group ... |
| 2027-04-08 14:10:12 | ‏SRV-LNX01 | 103210 | 10 | ‏... gpasswd |
| 2027-04-08 14:10:16 | ‏SRV-LNX01 | 103211 | 3 | ‏account REMOVED ... |

- هر detection حداقل یک TP زنده دارد. inventory : `last_validated` برابر 2027-04-08.
- ‏Defender روی WS02 در 14:06:31 یک 1116 هم نوشت (rule داخلی 62123، level 12). یعنی Defender رفتار comsvcs را می‌شناسد. یک لایه‌ی دوم مستقل، که خوب است. ولی rule ما نباید به آن تکیه کند؛ روی hostی که Defender خاموش است، فقط rule ما هست.
- ‏`timestamp` alert‌ها حدود یک ثانیه بعد از `systemTime` است. تأخیر بیشتر از یک دقیقه یعنی مشکل در صف agent (L1-02).

‏coverage :

```bash
./L3-02-ci.sh coverage
```

```text
# Detection coverage report (2027-04-08)

Sigma rules: 6   Wazuh rules: 8   tombstones: 0   detections in inventory: 5

| det | title | state | severity | confidence | TP test | ADS | last validated | alerts/day | precision |
|---|---|---|---|---|---|---|---|---|---|
| DE-2027-001 | Credential hive saved with reg.exe | production | high | high | yes | yes | 2027-04-08 | 0 | - |
...
tested: 5/5 (100%)   ADS complete: 5/5

priority techniques covered (rule exists): 5/18
not covered: T1003.003, T1003.006, T1021.002, T1047, T1053.005, T1059.001, T1136.002, T1490, T1558.003, T1566.001, T1572, T1219, T1048

Navigator layer: build/l302-navigator-layer.json
```

- ‏5 از 18 ترسناک به نظر می‌رسد، ولی بیشترِ «پوشش‌داده‌نشده‌ها» در فصل‌های قبل rule دارند : T1490 در L2-02، T1558.003 در L2-06، T1053.005 در L3-01، T1059.001 در L1-07.
- آن rule‌ها در این repo نیستند و tag ‏ATT&CK در قالب Sigma ندارند. coverage فقط چیزی را می‌شمرد که در repo است.
- درس : تا همه‌ی rule‌های lab در یک repo با metadata یکسان نباشند، هر عدد coverage یا کم‌شماری است یا حدس. مهاجرت آن‌ها کار بخش 10 است.
- ‏T1219 و T1048 در هیچ فصلی rule ندارند و در backlog ‏L3-01 هستند.
- هیچ‌وقت عدد coverage را بدون این جمله گزارش نکن : «این تعداد تکنیک حداقل یک procedure پوشش‌داده‌شده دارند». پوشش برای procedure است، نه برای کل تکنیک.
- ‏Navigator layer را در ATT&CK Navigator با «Open Existing Layer» و «Upload from local» باز کن. رنگ سبز یعنی rule تست شده، ADS دارد و در production است.

### 3.11 چرخه‌ی عمر در عمل : retire کردن 103110

‏L3-01 گفت rule ‏103110 ‏(curl با `-k`) برای هر اجرا یک alert می‌سازد : 96 در روز برای هر host ای که beacon دارد. و 103111 و analytic ‏103120 همان رفتار را بهتر می‌گیرند.
دو هفته داده‌ی صف همین را تأیید کرد : 103110 هیچ verdict ای نداشت که 103111 همان را نداشته باشد.
تصمیم : retire. ticket : ENG-2027-044، جمعه 2027-04-09.

سؤال‌های قبل از retire :

| سؤال | جواب |
|---|---|
| چه چیزی جایش را می‌گیرد؟ | ‏103111 (task که script از پوشه‌ی قابل‌نوشتن اجرا می‌کند) و 103120 (beacon) |
| چه کسی به آن وابسته است؟ | ‏`grep -rn 103110 /var/ossec/etc/rules/` : هیچ rule ای آن را parent نکرده. هیچ dashboard ای |
| داده‌اش می‌ماند؟ | بله. Sysmon 1 در archives هست. فقط alert نمی‌سازد |
| ‏Sigma چه می‌شود؟ | ‏`status: deprecated` در بازنگری بعدی L3-01. در inventory ردیف RET-103110 |

اجرا بدون ویرایش فایل L3-01 :

```xml
<rule id="103110" level="0" overwrite="yes">
  <if_sid>61603, 61618</if_sid>
  <field name="win.eventdata.commandLine">^L302-RETIRED-NEVER-MATCHES$</field>
  <description>L3-01 (H-2027-002): RETIRED by L3-02 on 2027-04-09 ...</description>
</rule>
```

- ‏tombstone : rule همان ID را نگه می‌دارد، ولی شرطش هرگز درست نیست. پس نه alert می‌سازد و نه خواهری را سایه می‌اندازد.
- چرا level 0 کافی نبود؟ یک rule با level 0 که match شود، هنوز برنده‌ی خواهرهاست و فرزندانش را امتحان می‌کند. همان کاری که 61619 با svchost می‌کند (BASE-01).
- این‌که overwrite همه‌ی `<field>`‌های قبلی را جایگزین می‌کند یا به آن‌ها اضافه می‌کند را تأیید نکرده‌ام. test ‏RET-103110-01 دقیقاً همین را می‌پرسد.

```text
PASS  RET-103110-01        retired:103110  final=100100  L3   ok (final 100100)
```

### 3.12 پاک‌سازی

```powershell
# WS02، CORP\it.admin، elevated
.\L3-02-Invoke-DetectionTests.ps1 -Action Remove
```

```bash
# SRV-LNX01
sudo bash L3-02-detection-tests-linux.sh cleanup
```

- ‏Remove پوشه‌ی `C:\ProgramData\L302Test`، task‌های یک‌باره و exclusion‌های تست را پاک می‌کند. inventory agent را نه؛ آن مال سناریوی بخش 4 است.
- ‏rule‌ها در production می‌مانند. این‌ها detection واقعی lab هستند، نه تمرین یک‌باره.
- یا : همه‌ی VM‌ها با هم به `pre_L302_20270407` (قاعده‌ی L1-03 بخش 2.9). در این حالت rule‌های روی manager هم برمی‌گردند؛ repo روی SRV-LNX01 هم. قبلش `git push` به جایی بیرون از snapshot.

## 4. سناریو : rule ای که روزی 430 alert می‌سازد

### 4.1 صورت مسئله

دوشنبه 2027-04-12، 08:30. ticket ‏ENG-2027-040 از سرپرست Tier 1 :

> «‏101705 از دو هفته پیش روزی حدود 430 alert می‌سازد. همه شبیه هم‌اند. بچه‌ها دیگر بازشان نمی‌کنند و دسته‌ای می‌بندند. یا خاموشش کنید یا درستش کنید.»

‏101705 ‏rule ‏L1-07 است : «encoded PowerShell با هر parent»، level 10.
هر Sysmon 1 که process آن powershell یا pwsh باشد و command line آن `-e` یا شکل‌های دیگرش را با یک blob ‏base64 داشته باشد.
این rule تکنیک واقعی مهاجم را می‌گیرد (T1059.001 و T1027.010). خاموش کردنش گزینه نیست.

‏rule ای که دسته‌ای بسته می‌شود از rule خاموش بدتر است. خاموش حداقل صادق است.

### 4.2 خواسته‌ها

1. حجم صف به عددی برسد که Tier 1 واقعاً هر alert را بخواند.
2. هیچ true positive ای که امروز گرفته می‌شود، فردا از دست نرود. این باید با تست ثابت شود، نه با استدلال.
3. هیچ داده‌ای حذف نشود. هر چیزی که از صف بیرون می‌رود باید قابل جستجو بماند.
4. فایل L1-07 ویرایش نشود. همه‌ی تغییر در فایل L3-02 است.
5. نتیجه ADS، inventory و یک change ticket داشته باشد.

### 4.3 حل گام‌به‌گام

#### گام 1 : قبل از دست زدن، اندازه بگیر

بازه : 2027-03-29 10:00 تا 2027-04-12 08:00، یعنی از نصب inventory agent تا امروز.
روی `wazuh-alerts-4.x-*`، چون 101705 ‏level 10 است و alert ساخته. Dev Tools :

```json
GET wazuh-alerts-4.x-*/_search
{
  "size": 0,
  "track_total_hits": true,
  "query": { "bool": { "filter": [
    { "term": { "rule.id": "101705" } },
    { "range": { "timestamp": { "gte": "2027-03-29T10:00:00Z", "lt": "2027-04-12T08:00:00Z" } } } ] } },
  "aggs": {
    "host":   { "terms": { "field": "agent.name", "size": 10 } },
    "user":   { "terms": { "field": "data.win.eventdata.user", "size": 10 } },
    "parent": { "terms": { "field": "data.win.eventdata.parentImage", "size": 10 } },
    "cmd":    { "terms": { "field": "data.win.eventdata.commandLine", "size": 10 } }
  }
}
```

- ‏`track_total_hits` : بدون آن، OpenSearch بالای 10,000 فقط «بیشتر از 10,000» می‌گوید.
- ‏`terms` روی `commandLine` : اگر command line از `ignore_above` آن field بلندتر باشد، index نمی‌شود و در این aggregation نمی‌آید. سقف template ‏Wazuh را تأیید نکرده‌ام. عدد bucket‌ها را با total جمع بزن : اگر کمتر بود، بقیه همین‌جا گم شده‌اند.
- نکته‌ی محرمانگی : command line‌ها ممکن است password یا token داشته باشند. خروجی این query را در ticket کپی نکن؛ خلاصه بنویس.

خلاصه‌ی پاسخ :

| بُعد | ‏bucket | تعداد |
|---|---|---|
| کل | – | 6,043 |
| ‏host | ‏DC01 / WS01 / WS02 | 2,006 / 2,033 / 2,004 |
| ‏user | ‏NT AUTHORITY\SYSTEM | 6,012 |
| ‏user | ‏CORP\it.admin | 29 |
| ‏user | ‏CORP\t0.admin | 2 |
| ‏parent | ‏svchost.exe | 6,012 |
| ‏parent | ‏explorer.exe | 29 |
| ‏parent | ‏cmd.exe | 2 |
| ‏commandLine | ‏`...-EncodedCommand JgAgACcAQwA6AFwA...` (یک مقدار) | 6,012 |

‏6,012 از 6,043، یعنی 99.5%، یک command line است. یک blob، یک parent، یک کاربر.
‏14 روز و 2 ساعت ضرب در 144 اجرا در روز ضرب در 3 host تقریباً همین است.
زمان : با 40 ثانیه برای هر alert، حدود 4.8 ساعت کار Tier 1 در روز روی یک چیز تکراری.

#### گام 2 : خوشه‌ها را بفهم، نه فقط بشمار

| خوشه | تعداد | چیست | ‏verdict |
|---|---|---|---|
| ‏A | 6,012 | ‏task ‏`\CORP-IT\Inventory-Agent`، SYSTEM، هر 10 دقیقه، از 2027-03-29 روی سه host | ‏benign. change ‏CHG-2027-026، مالک CORP-IT |
| ‏B | 29 | ‏it.admin روی WS01 از explorer : یک shortcut ‏helpdesk که `hostname` را encoded اجرا می‌کند | ‏benign، ولی شکل بد |
| ‏C | 2 | ‏t0.admin روی DC01 از cmd، 2027-04-02 | ‏benign بعد از بررسی؛ تست دستی L2-06 |

‏blob خوشه‌ی A را decode کن. روی SRV-LNX01 :

```bash
echo 'JgAgACcAQwA6AFwAUAByAG8AZwByAGEAbQAgAEYAaQBsAGUAcwBcAEMAbwByAHAASQBuAHYAZQBuAHQAbwByAHkAXABpAG4AdgAuAHAAcwAxACcA' | base64 -d | iconv -f UTF-16LE -t UTF-8; echo
```

```text
& 'C:\Program Files\CorpInventory\inv.ps1'
```

- ‏`-EncodedCommand` همیشه UTF-16LE است. بدون `iconv` بین هر حرف یک بایت صفر می‌بینی.
- نتیجه‌ی مهم : blob خودش کاری نمی‌کند. یک فایل را اجرا می‌کند. اعتماد به blob یعنی اعتماد به آن فایل.

چرا vendor ‏encoded می‌نویسد؟ چون نقل‌قول و فاصله‌ی مسیر در Task Scheduler دردسر دارد. دلیل امنیتی ندارد.
پس یک درخواست به مالک هم جزو جواب است (گام 9).

#### گام 3 : قبل از طراحی، مجموعه‌ی true positive را بساز

«بدون از دست دادن TP» فقط وقتی معنی دارد که TP‌ها را داشته باشی.
در 14 روز گذشته هیچ حمله‌ای نبود. پس پنج TP از شکل‌هایی می‌سازیم که مهاجم واقعاً استفاده می‌کند و طراحی‌های تنبل را می‌شکنند :

| ‏test | شکل | چرا در مجموعه است |
|---|---|---|
| ‏TP-SCHTASK | ‏task یک‌باره، SYSTEM، `-EncodedCommand` با blob دیگر | ‏persistence رایج. دقیقاً همان parent و user خوشه‌ی A |
| ‏TP-CMD | ‏`cmd /c powershell -ec ...` | شکل رایج بعد از دسترسی اولیه |
| ‏TP-WMI | ‏`Win32_Process.Create`، parent ‏WmiPrvSE | ‏lateral movement و اجرای remote |
| ‏TP-MIMIC | ‏launcher ‏inventory به‌علاوه‌ی `;whoami`، از یک task | مهاجمی که allowlist را دیده و از آن تقلید می‌کند |
| ‏TP-SLASH | ‏`powershell /e ...` | شکل windash. rule بد آن را از دست می‌دهد |

‏blob ‏TP-MIMIC :
همان blob تأییدشده است، به‌علاوه‌ی `OwB3AGgAbwBhAG0AaQA=`.
یعنی **پیشوندش دقیقاً blob تأییدشده است**.
این تصادف نیست : launcher ‏42 کاراکتر است، یعنی 84 بایت UTF-16LE. 84 بر 3 بخش‌پذیر است و base64 هر 3 بایت را جدا به 4 کاراکتر تبدیل می‌کند. پس 112 کاراکتر اول هر متنی که با این launcher شروع شود، همان blob تأییدشده است.
اگر طول بخش‌پذیر نبود، فقط یکی دو کاراکتر آخر فرق می‌کرد.
هر allowlist با `startswith` این را رد می‌کند.

اجرای مجموعه روی WS02، 2027-04-12 11:00، بعد از نصب نسخه‌ی شبیه‌سازی inventory agent :

```powershell
# WS02، CORP\it.admin، elevated
.\L3-02-Invoke-DetectionTests.ps1 -Action Noise
.\L3-02-Invoke-DetectionTests.ps1 -Action Regression
```

- ‏Noise ‏blob را از launcher حساب می‌کند و با blob کتاب مقایسه می‌کند. اگر برابر نبود، نصب نمی‌کند. یک کاراکتر اشتباه یعنی rule هرگز match نمی‌شود و آزمون بی‌معنی است.
- هر پنج TP فقط `whoami` اجرا می‌کنند. TP-WMI و TP-SCHTASK روی همان WS02 اجرا می‌شوند، نه remote.
- همه‌ی پنج event همان لحظه در test events آمده‌اند : `DE006-TP-*` در `L3-02-test-events.jsonl`.

#### گام 4 : گزینه‌ها را روی داده بسنج، نه روی حدس

هر گزینه را به دو عدد ترجمه کن : alert در صف در 14 روز، و TP گرفته‌شده از 5.
اولی را backtest روی همان بازه می‌دهد. دومی را logtest روی مجموعه‌ی گام 3.

| گزینه | ‏alert در صف (14 روز) | ‏TP از 5 | چرا |
|---|---|---|---|
| ‏101705 فعلی | 6,043 | 5 | – |
| ‏level را 3 کن | 0 | 0 | ‏rule را از صف خاموش کرده‌ای. همه‌ی TP‌ها هم رفتند |
| ‏parent ‏svchost ‏Schedule را حذف کن | 31 | 3 | ‏TP-SCHTASK و TP-MIMIC هم از Task Scheduler می‌آیند |
| کاربر SYSTEM را حذف کن | 31 | 3 | همان دو. مهاجم با task همیشه SYSTEM است |
| ‏`frequency` : فقط بیش از 10 بار در ساعت | 0 | 0 | ‏agent ‏6 بار در ساعت است. حمله 1 بار. هر دو زیر آستانه |
| ‏allowlist با `startswith` روی blob | 31 | 4 | ‏TP-MIMIC با همان پیشوند رد می‌شود |
| ‏attribute ‏`ignore` ‏(600 ثانیه) | حدود 2,000 | حدود 1 | ‏ignore برای کل rule است، نه برای هر host. هر TP که در آن 10 دقیقه بیفتد گم می‌شود. عدد تقریبی است |
| ‏**نهایی** : blob دقیق + SYSTEM + Schedule، و دو rule سطح‌دار و FIM | **31** | **5** | پایین |

دو نکته از این جدول :
- سه گزینه‌ی اول همان کارهایی است که زیر فشار ticket اول به ذهن می‌رسد. هر سه حجم را حل می‌کنند و TP می‌کشند. بدون مجموعه‌ی گام 3 این را نمی‌دیدی؛ backtest به‌تنهایی برای همه‌شان «عالی» نشان می‌داد.
- ‏`ignore` و `frequency` ابزار سیل‌اند، نه ابزار allowlist. برای «یک منبع شناخته‌شده که مدام تکرار می‌شود» ابزار درست exception دقیق است.

#### گام 5 : طراحی

```mermaid
flowchart TD
  E["Sysmon 1<br/>powershell -e ..."] --> R["101705 L10<br/>(L1-07، دست‌نخورده)"]
  R -->|"SYSTEM و parent دقیق Schedule و command line دقیق، هر دو سر لنگر"| S["103250 L3<br/>l302_suppressed<br/>بیرون از صف، قابل جستجو"]
  R -->|"SYSTEM و Schedule، blob دیگر"| H["103251 L12<br/>task مشکوک"]
  R -->|"parent ‏WmiPrvSE یا wsmprovhost"| W["103252 L13<br/>اجرای remote"]
  R -->|"هیچ‌کدام"| B["101705 L10<br/>صف عادی"]
  F["FIM: C:\Program Files\CorpInventory"] --> I["103260 L12<br/>فایل allowlist عوض شد"]
```

تصمیم‌های طراحی :

| تصمیم | چرا |
|---|---|
| ‏rule فرزند، نه ویرایش 101705 | فایل L1-07 مال فصل خودش است. rollback یعنی حذف یک فایل |
| سه شرط با هم : کاربر، parent دقیق، command line دقیق | هر شرط به‌تنهایی جعل‌پذیرتر است. مهاجم باید هر سه را بسازد، یعنی همان کاری که agent واقعی می‌کند |
| ‏`^...$` روی command line | ‏TP-MIMIC و هر چیز اضافه‌ای در ابتدا یا انتها match نمی‌شود |
| ‏level 3 و group ‏`l302_suppressed`، نه level 0 | ‏alert در indexer می‌ماند و در hunt دیده می‌شود. level 0 یعنی فقط در archives |
| ترتیب : 103250 اول | بین خواهرها اولین match برنده است. اگر 103251 اول بود، agent واقعی هم L12 می‌شد |
| ‏103251 در level 12 | ‏task ‏SYSTEM با blob ناشناخته شدیدتر از 101705 عادی است. ارتقا، نه فقط حذف |
| ‏103252 برای WMI و WinRM | ‏parent ‏WmiPrvSE تقریباً همیشه یعنی اجرای remote یا WMI. confidence بالا |
| ‏FIM روی `inv.ps1` با 103260 | ‏blob دقیق است، ولی فایلی که اجرا می‌کند قابل‌نوشتن برای admin‌هاست. اعتماد به آن فایل منتقل شده؛ پس آن را نگاه کن |
| تاریخ بازبینی 2027-07-14 | ‏exception بدون تاریخ انقضا همیشگی می‌شود (بخش 2.9) |

چرا خوشه‌ی B و C در allowlist نیستند؟
‏B یک shortcut انسانی است. allowlist کردن یک blob که هر admin می‌تواند تایپ کند، یعنی یک راه فرار رایگان. جواب درست حذف shortcut است (گام 9).
‏C دو بار در دو هفته است. ارزش خواندن دارد.

#### گام 6 : پیاده‌سازی

‏rule‌ها در `L3-02-wazuh-rules.xml`، گروه DE-2027-006. خط کلیدی 103250 :

```xml
<field name="win.eventdata.parentCommandLine" type="pcre2">(?i)\\svchost\.exe"?\s+-k\s+netsvcs\s+-p\s+-s\s+Schedule$</field>
<field name="win.eventdata.commandLine" type="pcre2">(?i)^"?C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe"?\s+-NoProfile\s+-NonInteractive\s+-ExecutionPolicy\s+Bypass\s+-EncodedCommand\s+JgAgACcAQwA6AFwA...$</field>
```

- ‏`-k netsvcs -p -s Schedule` : سرویس Task Scheduler در Windows 10 و 11 این‌طور اجرا می‌شود. شکل دقیق را از Sysmon همین lab بخوان (بخش 10.4).
- ‏`"?` در دو جا : Task Scheduler مسیر را گاهی با کوتیشن و گاهی بدون آن می‌نویسد. شکل دقیق را تأیید نکرده‌ام.
- اگر یکی از این‌ها در lab تو فرق داشت، 103250 هیچ‌وقت match نمی‌شود و 101705 مثل قبل alert می‌دهد. **شکست بلند، نه بی‌صدا**. این خاصیت عمدی طراحی است.

‏FIM در `L3-02-agent-conf-additions.xml` :
آن را در Wazuh dashboard، Server management، Endpoint Groups، گروه `windows`، فایل `agent.conf` اضافه کن.
‏agent‌ها config گروه را در چند دقیقه می‌گیرند. تأیید روی WS02 :

```powershell
Select-String -Path 'C:\Program Files (x86)\ossec-agent\shared\agent.conf' -Pattern 'CorpInventory'
```

#### گام 7 : تست

```bash
./L3-02-ci.sh test
```

```text
PASS  DE006-INV-01         DE-2027-006     final=103250  L3   ok
PASS  DE006-TP-SCHTASK     DE-2027-006     final=103251  L12  ok
PASS  DE006-TP-CMD         DE-2027-006     final=101705  L10  ok
PASS  DE006-TP-WMI         DE-2027-006     final=103252  L13  ok
PASS  DE006-TP-MIMIC       DE-2027-006     final=103251  L12  ok
PASS  DE006-TP-SLASH       DE-2027-006     final=101705  L10  ok
PASS  DE006-RES-01         DE-2027-006     final=101705  L10  ok
PASS  RET-103110-01        retired:103110  final=100100  L3   ok (final 100100)

26 PASS, 0 FAIL of 26
```

- پنج TP از پنج. دو تا ارتقا گرفتند، یکی L13 شد، دو تا در همان L10 ماندند. هیچ‌کدام پایین نرفت.
- ‏RES-01 ‏(shortcut ‏helpdesk) عمداً هنوز alert است.
- ‏26 : هجده test ‏DE001 تا DE005، هفت test ‏DE006 و test ‏retire. یعنی تغییر تازه نه پنج detection قبلی را شکسته و نه tombstone را.

#### گام 8 : قبل و بعد روی داده‌ی واقعی

‏backtest با منطق تازه، همان 14 روز، روی `wazuh-alerts-4.x-*` :

```json
GET wazuh-alerts-4.x-*/_count
{
  "query": { "bool": {
    "filter": [ { "term": { "rule.id": "101705" } },
                { "range": { "timestamp": { "gte": "2027-03-29T10:00:00Z", "lt": "2027-04-12T08:00:00Z" } } } ],
    "must_not": [ { "bool": { "filter": [
      { "term": { "data.win.eventdata.user": "NT AUTHORITY\\SYSTEM" } },
      { "wildcard": { "data.win.eventdata.parentCommandLine": { "value": "*-s Schedule" } } },
      { "term": { "data.win.eventdata.commandLine": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand JgAgACcAQwA6AFwAUAByAG8AZwByAGEAbQAgAEYAaQBsAGUAcwBcAEMAbwByAHAASQBuAHYAZQBuAHQAbwByAHkAXABpAG4AdgAuAHAAcwAxACcA" } } ] } } ] } }
}
```

- ‏`must_not` با یک `bool` درونی : «سه شرط با هم نباشند». سه `must_not` جدا معنای دیگری دارد : «هیچ‌کدام نباشد»، که همان گزینه‌ی تنبل است.
- ‏`term` دقیق : همان «هر دو سر لنگر» rule. اگر command line واقعی با کوتیشن ثبت شده بود، این term صفر برمی‌گرداند و count همان 6,043 می‌ماند. پس نتیجه‌ی 6,043 یعنی query را با شکل واقعی سند تطبیق بده، نه این‌که rule بد است.
- این یک شبیه‌سازی منطق Wazuh در Lucene است، نه خود آن. داور نهایی logtest و replay است.

```text
{ "count": 31, ... }
```

‏6,043 به 31. 99.5% کاهش. هر 31 تا خوشه‌های B و C‌اند.

‏replay واقعی، 2027-04-14 10:20 بعد از deploy (CHG-2027-032) :

```powershell
# WS02
.\L3-02-Invoke-DetectionTests.ps1 -Action Regression
```

| زمان | ‏rule | ‏level | ‏test |
|---|---|---|---|
| 10:20:14 | 103251 | 12 | ‏TP-SCHTASK |
| 10:20:23 | 101705 | 10 | ‏TP-CMD |
| 10:20:24 | 103252 | 13 | ‏TP-WMI |
| 10:20:38 | 103251 | 12 | ‏TP-MIMIC |
| 10:20:47 | 101705 | 10 | ‏TP-SLASH |
| 10:30:00 | 103250 | 3 | ‏inventory agent واقعی، اجرای بعدی |

و حجم صف بعد از یک هفته (2027-04-14 تا 2027-04-21) :

| ‏rule | تعداد | در صف |
|---|---|---|
| 103250 | 3,024 | نه |
| 101705 | 14 | بله (shortcut ‏helpdesk، تا وقتی CHG-2027-031 اجرا شد) |
| 103251، 103252 | 0 | – |

#### گام 9 : علت را هم درست کن

‏rule فقط علامت را درمان می‌کند. دو درخواست :
- به CORP-IT : ‏task را به `-File "C:\Program Files\CorpInventory\inv.ps1"` تغییر دهید. همان کار، بدون encoded، و دیگر هیچ rule ای به آن گیر نمی‌دهد. اگر انجام شد، 103250 را retire کن.
- به helpdesk ‏(CHG-2027-031) : shortcut ‏encoded را با یک اسکریپت امضاشده جایگزین کنید.

#### گام 10 : مستند کن

- ‏ADS ‏DE-2027-006 در `L3-02-ads.md` : بخش Blind Spots صریحاً می‌گوید «هر کسی که بتواند `inv.ps1` را بنویسد allowlist را به ارث می‌برد؛ 103260 آن را می‌بیند، ولی مهاجمی که FIM agent را خاموش کند نه».
- ‏inventory : ردیف DE-2027-006 با `alerts_per_day_30d` برابر 2.2، یادداشت «before: 432 alerts/day» و `review_due` برابر 2027-07-14.
- صف Tier 1 : query صف `rule.level >= 7 and not rule.groups:l302_suppressed` است. level 3 خودش از صف بیرون است؛ شرط group محافظ است برای روزی که کسی level را عوض کند.
- ‏ticket ‏ENG-2027-040 با جدول گام 4 بسته می‌شود. آن جدول جواب سؤال «چرا level را پایین نیاوردید؟» است.

### 4.4 راستی‌آزمایی

| پرسش | چطور ثابت شد | نتیجه |
|---|---|---|
| حجم پایین آمد؟ | ‏backtest گام 8 و یک هفته داده‌ی صف | حدود 430 در روز به حدود 2 در روز |
| ‏TP از دست نرفت؟ | ‏logtest با پنج TP و replay زنده | 5 از 5، دو ارتقا، یک L13 |
| داده حذف نشد؟ | ‏`rule.id:103250` در Threat Hunting | هر اجرا به‌صورت level 3 هست |
| پنج detection قبلی سالم‌اند؟ | ‏test کامل CI | ‏26 از 26 |
| ‏allowlist سوءاستفاده‌پذیر نیست؟ | ‏TP-MIMIC و FIM 103260 | ‏MIMIC به 103251 رسید. تغییر `inv.ps1` در تست یک alert ‏103260 داد |

تست FIM، 2027-04-14 10:35 :

```powershell
# WS02، elevated
Add-Content -Path 'C:\Program Files\CorpInventory\inv.ps1' -Value '# l302 fim test'
```

‏103260 در 10:35:04 آمد (realtime؛ بدون realtime تا scan بعدی صبر می‌کنی). بعد `-Action NoiseRemove` و `-Action Noise` فایل اصلی را برمی‌گرداند.

### 4.5 خلاصه‌ی روش

1. اندازه بگیر : خوشه‌ها، نه فقط جمع.
2. هر خوشه را بفهم، حتی decode کن. «تکراری» یعنی benign نیست؛ یعنی هنوز نخوانده‌ای.
3. مجموعه‌ی TP بساز، با شکل‌هایی که طراحی تنبل را می‌شکنند.
4. هر گزینه را با دو عدد بسنج : حجم و TP.
5. ‏exception دقیق و چندشرطی، نه گسترده.
6. ‏suppress با دید، نه حذف.
7. اعتماد را دنبال کن و جایی که منتقل شد نگاهش کن (FIM).
8. علت را از مالک بخواه.
9. همه را در ADS و inventory و ticket بنویس، با تاریخ انقضا.

## 5. اشتباهات رایج و نکته‌های میدانی

- ‏rule بدون TP test : «backtest صفر داد، پس درست است». صفر یعنی FP نبود، نه این‌که rule کار می‌کند. هر rule حداقل یک TP شبیه‌سازی‌شده یا یک event واقعی می‌خواهد.
- اعتماد به تبدیل خودکار : query تبدیل‌شده با Sigma هم‌معنا نیست. حروف بزرگ و کوچک، regex و مدل record در هر backend فرق دارند. یک event معلوم از هر شکل از آن رد کن.
- ‏rule سایه‌خورده : rule در logtest ‏PASS است ولی در production هیچ‌وقت fire نمی‌شود، چون یک خواهر زودتر match می‌شود. در ruleset خودت `if_sid` را با rule‌های دیداری مقایسه کن و یک TP زنده بعد از deploy بگیر.
- ‏rule روی داده‌ای که نیست : DE-2027-004 بدون include کلید در Sysmon config کور است. اول چک داده، بعد منطق.
- ‏allowlist روی یک ویژگی : «parent ‏svchost» یا «کاربر SYSTEM» همان چیزی است که مهاجم با یک task دارد. چند شرط با هم، و دقیق.
- ‏`startswith` یا `contains` در allowlist : مهاجم به انتها اضافه می‌کند. allowlist را دو سر لنگر کن.
- ‏level 0 به‌جای suppression : داده از indexer ‏alert‌ها می‌رود. level 3 با یک group جدا هم صف را خالی می‌کند و هم ردپا نگه می‌دارد.
- ‏exception بدون مالک و تاریخ : شش ماه بعد هیچ‌کس نمی‌داند چرا هست. ADS و inventory باید `owner` و `review_due` داشته باشند.
- ‏frequency به‌جای منطق : آستانه‌ی تکرار برای brute force است. حمله‌ی واقعی اغلب یک بار است.
- اشتباه گرفتن severity و confidence : «‏comsvcs شدید است، پس level 15». severity یعنی اگر درست باشد چقدر بد است. confidence یعنی چقدر احتمال دارد درست باشد. اولویت از هر دو می‌آید.
- ‏ATT&CK ‏ID بدون نسخه : T1562.001 در v20.1 دیگر رایج نیست و به T1685 تبدیل شده. ID را همیشه با نسخه بنویس.
- ‏retire با پاک کردن : rule ای که پاک شود، ID آزاد می‌شود و یک روز کس دیگری با همان ID چیز دیگری می‌نویسد. tombstone یا `status: deprecated`، و ردیف inventory بماند.
- دور زدن hook : `--no-verify` کار می‌کند. hook یادآور است؛ کنترل review و CI روی سرور است.
- نکته‌ی میدانی : در محیط مشتری، backtest را روی index ‏alert‌ها و archives با بازه‌ی کوتاه شروع کن. wildcard ابتدای رشته روی 90 روز یک indexer مشترک، کار بقیه‌ی تیم را کند می‌کند.
- نکته‌ی میدانی : test event از داده‌ی واقعی مشتری می‌آید. قبل از commit در repo، نام کاربر، host، IP و هر رشته‌ی محرمانه را با مقدار ساختگی عوض کن. repo ‏detection معمولاً دسترسی گسترده‌تری از SIEM دارد.

## 6. نگاه senior در برابر junior

### بینش 1 : rule سالم در تست، کور در production

- موقعیت : rule ‏103201 روی یک manager آزمایشی تازه، که rule‌های فصل‌های قبل را ندارد، با همه‌ی TP‌ها PASS است. بعد از deploy روی manager ‏lab، شبیه‌سازی زنده هیچ alert ای نمی‌سازد.
- ‏junior : «‏logtest پاس شد، پس مشکل از agent است» و سراغ ossec.conf می‌رود.
- ‏senior : `wazuh-logtest -v` را با همان event اجرا می‌کند و دنبال «Trying rule: 103201» می‌گردد. می‌بیند event به 100100 ‏BASE-01 رسیده و rule ما امتحان نشده. یک خواهر سایه انداخته. 100100 را به `if_sid` اضافه می‌کند.
- درس : ‏logtest با ruleset ناقص چیزی را ثابت نمی‌کند؛ با ruleset کامل production تست کن و یک TP زنده بگیر.

### بینش 2 : allowlist با یک ویژگی

- موقعیت : 6,000 alert از یک task ‏SYSTEM. فشار سرپرست برای «همین امروز».
- ‏junior : یک `<field name="win.eventdata.user" negate="yes">SYSTEM</field>` اضافه می‌کند. حجم صفر می‌شود و ticket بسته.
- ‏senior : قبل از هر تغییر پنج TP می‌سازد که یکی از آن‌ها task ‏SYSTEM است. می‌بیند گزینه‌ی junior دو TP را می‌کشد. سه شرط را با هم و دقیق می‌خواهد.
- درس : ‏exception باید چیزی باشد که فقط آن منبع خاص دارد، نه چیزی که مهاجم هم به‌طور طبیعی دارد.

### بینش 3 : پیشوند base64

- موقعیت : یک allowlist روی blob، با `startswith` «برای این‌که اگر vendor پارامتر اضافه کرد نشکند».
- ‏junior : انعطاف را خوب می‌داند.
- ‏senior : می‌داند base64 بلوک‌های 3 بایتی را جدا رمز می‌کند و launcher‌ای که بعدش `;whoami` آمده همان پیشوند را دارد. allowlist را دو سر لنگر می‌کند و می‌پذیرد که تغییر vendor یعنی یک alert و یک بازبینی.
- درس : ‏allowlist که برای راحتی گشاد شده، برای مهاجم هم گشاد است.

### بینش 4 : backtest در برابر موتور real-time

- موقعیت : backtest ‏Lucene برای DE-2027-001 یک hit می‌دهد، در حالی که دو TP اجرا شده.
- ‏junior : rule را «نیمه‌کاره» می‌نامد و Sigma را عوض می‌کند.
- ‏senior : می‌بیند event گم‌شده با حروف بزرگ است و field ‏keyword در Lucene به حروف حساس است. منطق را به logtest می‌سپارد، و backtest را فقط تخمین FP می‌داند. فاصله را در inventory می‌نویسد.
- درس : هر ابزار تست چیزی را ثابت می‌کند و چیزی را نه؛ بدان کدام را.

### بینش 5 : داده قبل از منطق

- موقعیت : rule ‏RDP نوشته شده و logtest آن را تأیید کرده.
- ‏junior : deploy می‌کند و آن را در گزارش coverage سبز می‌کند.
- ‏senior : قبل از نوشتن، `Sysmon64.exe -c` را می‌خواند و query ‏archives برای Sysmon 13 روی آن کلید می‌زند. اگر کلید log نمی‌شود، اول config.
- درس : ‏rule روی داده‌ای که جمع نمی‌شود، پوشش نیست؛ خطای خوش‌بینانه در Navigator است.

### بینش 6 : suppression با دید

- موقعیت : یک منبع benign تأییدشده که باید از صف بیرون برود.
- ‏junior : level 0. «دیگر مزاحم نیست».
- ‏senior : level 3 و group ‏`l302_suppressed`، با مالک و تاریخ انقضا در ADS. alert در indexer می‌ماند و یک hunt ماهانه روی همان group نگاه می‌کند که الگو عوض شده یا نه.
- درس : ‏suppression یعنی از صف بیرون، نه از دید بیرون.

### بینش 7 : severity و confidence

- موقعیت : یک rule برای افزودن حساب به گروه sudo روی سرور.
- ‏junior : «‏privilege escalation است، level 14».
- ‏senior : severity را بالا می‌داند ولی confidence را متوسط، چون admin‌ها هم این کار را می‌کنند و backtest یک BTP با ticket نشان داد. level 10 می‌دهد و در Response می‌نویسد که اول ticket را چک کن.
- درس : ‏level در Wazuh باید اولویت باشد، یعنی severity ضرب در confidence، نه فقط ترس از تکنیک.

### بینش 8 : interpreter و exe

- موقعیت : rule ‏auditd روی `exe` برای `adduser`.
- ‏junior : `exe="/usr/sbin/adduser"` می‌نویسد و تست را با `usermod` انجام می‌دهد.
- ‏senior : می‌داند adduser اسکریپت perl است و در SYSCALL ‏`exe` همان perl است. می‌پذیرد که rule آن را از ابزاری که adduser صدا می‌زند (usermod یا gpasswd) می‌گیرد، و این را در Blind Spots ثبت می‌کند.
- درس : قبل از نوشتن شرط روی field، بدان آن field از کجا پر می‌شود.

## 7. جدول دستورها و query‌ها

| کار | دستور یا query | کجا | تأیید |
|---|---|---|---|
| نصب offline ابزار | ‏`pip install --no-index --find-links ~/sigma-wheels sigma-cli pySigma-backend-opensearch` | ‏SRV-LNX01، داخل `~/venv-sigma` | ‏`sigma list targets` شامل opensearch |
| فهرست backend و pipeline | ‏`sigma list targets` و `sigma list pipelines` | ‏SRV-LNX01 | نام opensearch در خروجی |
| تبدیل به Lucene | ‏`sigma convert -t opensearch -p pipelines/L3-02-pysigma-wazuh-pipeline.yml rules/sigma/L3-02-sigma-rules.yml` | ‏SRV-LNX01 | یک query برای هر rule، بدون خطا |
| تبدیل به PPL | ‏`sigma convert -t opensearch-ppl -p ... rules/sigma/L3-02-sigma-rules.yml` | ‏SRV-LNX01 | ‏query با `source=` |
| تست Sigma روی event | ‏`sigma match -F jsonl -e build/sigma-events/process_creation.jsonl rules/sigma/L3-02-sigma-rules.yml` | ‏SRV-LNX01 | ‏TP‌ها match، BN‌ها نه |
| ‏lint repo | ‏`./L3-02-ci.sh lint` | ‏SRV-LNX01 | ‏`0 problems` |
| تست Wazuh | ‏`./L3-02-ci.sh test` | ‏SRV-LNX01، به manager | ‏`N PASS, 0 FAIL` |
| ‏backtest | ‏`./L3-02-ci.sh backtest 2027-03-22T08:00:00Z 2027-04-05T08:00:00Z` | ‏SRV-LNX01، به 9200 | تعداد hit و host برای هر rule |
| ‏deploy | ‏`./L3-02-ci.sh deploy` | ‏SRV-LNX01 | ‏`deployed` و یک git tag |
| ‏coverage | ‏`./L3-02-ci.sh coverage` | ‏SRV-LNX01 | گزارش و `build/l302-navigator-layer.json` |
| ‏logtest دستی | ‏`/var/ossec/bin/wazuh-logtest -v` و چسباندن event | ‏wazuh، root | ‏`**Phase 3: Completed filtering (rules).` و rule ‏id |
| بررسی syntax ‏ruleset | ‏`/var/ossec/bin/wazuh-analysisd -t` | ‏wazuh، root | ‏exit 0 بدون خطا |
| ‏logtest با API | ‏`PUT https://10.10.10.50:55000/logtest` با `{"event":...,"log_format":"eventchannel","location":"EventChannel"}` | ‏SRV-LNX01 | ‏`data.output.rule.id` |
| پیدا کردن وابستگی rule | ‏`grep -rn '103110' /var/ossec/etc/rules/ /var/ossec/ruleset/rules/` | ‏wazuh | هیچ `if_sid` دیگری |
| ‏decode blob | ‏`echo '<blob>' \| base64 -d \| iconv -f UTF-16LE -t UTF-8` | ‏SRV-LNX01 | متن خوانا |
| چک config ‏Sysmon | ‏`& "$env:windir\Sysmon64.exe" -c \| Select-String 'Terminal Server'` | ‏WS02، elevated | خط include ‏TargetObject |
| شبیه‌سازی Windows | ‏`.\L3-02-Invoke-DetectionTests.ps1 -Action All -Mode Both` | ‏WS02، it.admin ‏elevated | ‏alert‌های `rule.groups:l302` |
| شبیه‌سازی Linux | ‏`sudo bash L3-02-detection-tests-linux.sh tp` | ‏SRV-LNX01 | ‏103210 در dashboard |
| ‏record خام auditd | ‏`sudo ausearch -k base02_exec -ts 10:15 -te 10:20 -i` | ‏SRV-LNX01 | ‏EXECVE با a0..aN |
| خوشه‌بندی alert | ‏aggregation ‏`terms` روی agent.name، user، parentImage، commandLine با `rule.id:101705` | ‏Dev Tools | جمع bucket‌ها برابر total |
| ‏backtest منطق تازه | ‏`_count` با `must_not` و `bool` درونی سه‌شرطی | ‏Dev Tools | ‏31 |
| صف Tier 1 | ‏`rule.level >= 7 and not rule.groups:l302_suppressed` | ‏Threat Hunting | ‏103250 دیده نمی‌شود |
| دید suppression | ‏`rule.groups:l302_suppressed` | ‏Threat Hunting | ‏144 در روز برای هر host |
| تست FIM | ‏`Add-Content 'C:\Program Files\CorpInventory\inv.ps1' '# l302 fim test'` | ‏WS02، elevated | ‏103260 در چند ثانیه |
| ‏regression ‏TP | ‏`.\L3-02-Invoke-DetectionTests.ps1 -Action Regression` | ‏WS02 | ‏103251، 101705، 103252، 103251، 101705 |

## 8. آزمون

پاسخ‌ها در «کلید آزمون» در انتهای فصل.

**1. چندگزینه‌ای.** ترتیب درست مرحله‌های چرخه‌ی عمر detection کدام است؟
- الف) ‏logic، data، test، deploy، idea، tune، retire
- ب) ‏idea، data، logic، test، deploy، tune، retire
- ج) ‏idea، logic، deploy، test، tune، data، retire
- د) ‏data، idea، logic، deploy، retire، test، tune

**2. صحیح یا غلط.** اگر backtest یک rule روی 14 روز archives صفر hit بدهد، rule درست کار می‌کند.

**3. چندگزینه‌ای.** چرا در lab این فصل، Sigma به Wazuh rule با دست ترجمه شد؟
- الف) چون Sigma فقط برای Splunk است
- ب) چون backend رسمی pySigma برای زبان rule ‏Wazuh وجود ندارد
- ج) چون sigma-cli روی Ubuntu نصب نمی‌شود
- د) چون Wazuh از regex پشتیبانی نمی‌کند

**4. جای خالی.** در Sigma، modifier ‏`______` شکل‌های `-e`، `/e` و خط تیره‌های Unicode را هم‌ارز می‌کند.

**5. کوتاه‌پاسخ.** ده بخش ADS ‏Palantir را به ترتیب نام ببر.

**6. چندگزینه‌ای.** در Wazuh دو rule خواهر، هر دو با `if_sid` برابر 61603، یک event را match می‌کنند. کدام برنده است؟
- الف) آن که level بالاتری دارد
- ب) آن که ID بزرگ‌تری دارد
- ج) اولی به ترتیب بارگذاری
- د) هر دو alert می‌سازند

**7. کوتاه‌پاسخ.** چرا pipeline ‏pySigma این فصل شرط `type: EXECVE` را در rule ‏auditd حذف می‌کند؟

**8. صحیح یا غلط.** severity و confidence یک چیزند و می‌شود یکی را به‌جای دیگری گذاشت.

**9. چندگزینه‌ای.** کدام بهترین راه کم کردن FP یک rule است، وقتی FP از منطق گشاد می‌آید؟
- الف) ‏allowlist کاربر
- ب) کم کردن level
- ج) دقیق‌تر کردن منطق
- د) ‏`frequency`

**10. کوتاه‌پاسخ.** ‏tombstone در retire کردن rule ‏Wazuh چیست و چرا level 0 به‌تنهایی کافی نیست؟

**11. سناریو.** ‏rule جدید ‏«افزودن exclusion ‏Defender» در logtest ‏PASS است، ولی در یک ماه هیچ alert ای نداده. یک admin می‌گوید دیروز با `Add-MpPreference` یک exclusion اضافه کرده. چهار چیزی که به ترتیب بررسی می‌کنی را بنویس.

**12. چندگزینه‌ای.** ‏`sigma convert -t opensearch` روی rule ای با `CommandLine|contains: 'hklm\sam'` اجرا شده. کدام event را احتمالاً در backtest از دست می‌دهی؟
- الف) ‏`reg save hklm\sam c:\x`
- ب) ‏`REG SAVE HKLM\SAM C:\X`
- ج) ‏`reg.exe save hklm\sam "c:\x"`
- د) هیچ‌کدام

**13. کوتاه‌پاسخ (به سبک مصاحبه، از بخش 6).** ‏6,000 alert در دو هفته از یک task که با SYSTEM اجرا می‌شود. همکارت پیشنهاد می‌دهد کاربر SYSTEM را از rule حذف کنی. چه می‌گویی؟

**14. کوتاه‌پاسخ (به سبک مصاحبه، از بخش 6).** چرا allowlist روی یک blob ‏base64 با `startswith` خطرناک است؟

**15. کوتاه‌پاسخ (به سبک مصاحبه، از بخش 6).** ‏rule تو در logtest پاس است، ولی بعد از deploy شبیه‌سازی زنده alert نمی‌سازد. اولین فرضیه و اولین دستور تو چیست؟

**16. جای خالی.** در ATT&CK v20.1، «Disable or Modify Tools» شناسه‌ی ‏`______` دارد و زیر tactic ‏`______` است.

**17. چندگزینه‌ای.** کدام metric برای coverage مفید است؟
- الف) تعداد کل rule‌ها
- ب) درصد تکنیک‌های اولویت‌دار با حداقل یک rule تست‌شده و validation در 90 روز گذشته
- ج) تعداد alert در ماه
- د) تعداد سلول‌های رنگی Navigator

**18. سناریو.** یک rule ‏Sysmon 13 برای `fDenyTSConnections` نوشته‌ای. logtest ‏PASS است. شبیه‌سازی روی WS02 مقدار را 0 می‌کند، ولی در archives هیچ Sysmon 13 ای برای آن کلید نیست. مشکل کجاست و چطور ثابتش می‌کنی؟

**19. صحیح یا غلط.** ‏suppression با level 3 و یک group جدا، alert را از indexer حذف می‌کند.

**20. کوتاه‌پاسخ.** چرا در سناریوی بخش 4، FIM روی `C:\Program Files\CorpInventory` بخشی از طراحی detection است؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «کلید مصاحبه» بعد از کلید آزمون.

1. ‏[L1] یک alert ‏103201 می‌بینی : `reg save HKLM\SAM`. اولین سه کار تو چیست؟
2. ‏[L1] فرق یک alert با level 3 در group ‏`l302_suppressed` و یک event در archives که alert نشده چیست؟
3. ‏[L1] یک rule روزی 400 alert می‌دهد و همه شبیه هم‌اند. آیا می‌شود همه را با هم بست؟
4. ‏[L2] ‏Sigma چیست و چرا یک SOC با یک SIEM باید به آن اهمیت بدهد؟
5. ‏[L2] ‏detection-as-code را توضیح بده. حداقل‌های یک pipeline سالم کدام‌اند؟
6. ‏[L2] چطور ثابت می‌کنی یک rule تازه true positive را می‌گیرد، وقتی هیچ حمله‌ای در داده‌ی گذشته نیست؟
7. ‏[L2] یک rule داری که FP زیاد دارد. بهترین ابزار Wazuh برای کم کردنش `frequency` است یا `ignore`؟
8. ‏[L2] ‏ADS چیست و کدام بخشش از همه مهم‌تر است؟
9. ‏[L3] تیم تو 300 rule دارد. مدیر می‌پرسد «پوشش ATT&CK ما چند درصد است؟». چه جواب می‌دهی؟
10. ‏[L3] چه وقت یک rule را retire می‌کنی و چطور؟
11. ‏[L3] یک vendor ‏PowerShell ‏encoded اجرا می‌کند و rule تو را پر کرده. vendor حاضر به تغییر نیست. طراحی تو چیست؟
12. ‏[L3] ‏Sigma را به یک backend تبدیل کرده‌ای. چه فاصله‌هایی بین معنای Sigma و query نهایی انتظار داری و چطور پیدایشان می‌کنی؟
13. ‏[L3] ‏level ‏Wazuh را برای یک detection جدید چطور انتخاب می‌کنی؟

## 10. افزوده‌ها، نسخه‌ها و منابع

### 10.1 نسخه‌ها و فرض‌ها

| مورد | نسخه در این فصل | آخرین نسخه‌ای که دیدم | یادداشت |
|---|---|---|---|
| ‏Sigma specification | 2.1.0 | 2.1.0 (2025-08-02) | ‏correlation در 2.1.0 ‏value_sum، value_avg و value_percentile را اضافه کرده |
| ‏sigma-cli | 4.1.2 | 4.1.2 (2026-12-04) | ‏Python 3.11 یا بالاتر لازم دارد. Ubuntu 24.04 نسخه‌ی 3.12 دارد |
| ‏pySigma | 2.4.0 | 2.4.0 (2026-12-05) | – |
| ‏pySigma-backend-opensearch | بدون pin | نسخه را نتوانستم بخوانم | صفحه‌ی PyPI در دسترس نبود. README در GitHub را خواندم |
| ‏Wazuh | 4.14.11 | – | ‏as-built ‏L1-03 |
| ‏MITRE ATT&CK | ‏v20.1 | ‏v20.1 | ‏TA0112 و T1685 تازه‌اند |
| ‏ATT&CK Navigator layer | ‏layer 4.5، navigator 5.1.0 | – | تأیید نکردم؛ بخش 10.4 |
| چارچوب ADS | ‏Palantir، مخزن GitHub | – | قالب فارسی در `L3-02-ads-template.md` |

فرض‌هایی که به‌جای پرسیدن گرفتم :
- ‏lab همان as-built ‏L1-03 است، با archives روشن از L3-01 و کاربر `hunt_ro`.
- ‏repo ‏Git محلی روی SRV-LNX01 است، چون Gitea یا GitLab در lab نصب نشده. review را خودت با فاصله‌ی زمانی انجام می‌دهی.
- ‏staging جدا نیست و logtest روی manager اصلی با rollback انجام می‌شود (بخش 3.3).
- ‏rule پرسروصدای سناریو 101705 از L1-07 است، و inventory agent ‏CORP-IT یک برنامه‌ی ساختگی برای این فصل است.
- همه‌ی rule‌ها در یک فایل `L3-02-wazuh-rules.xml` هستند. در repo واقعی هر detection فایل خودش را دارد.
- ‏D5 هرگز LSASS را dump نمی‌کند. هدف notepad است.
- چیزی که عمداً نیامده : شکل‌های تازه‌ی فرار از تشخیص comsvcs یا reg save، بیشتر از آنچه در rule‌های عمومی SigmaHQ هست. دلیل : برای defender لازم نیست و فقط به مهاجم کمک می‌کند. به‌جایش detection روی شکل‌های شناخته‌شده و پوشش لایه‌ی دوم (Sysmon 10 در L2-06) آمده.

### 10.2 افزوده‌ها

- «افزوده» FIM روی هدف allowlist : rule ‏103260 و `L3-02-agent-conf-additions.xml`. syllabus آن را نخواسته بود. بدون آن، allowlist سناریو یک راه فرار است.
- «افزوده» ‏retire با tombstone : بخش 3.11. چرخه‌ی عمر بدون نمونه‌ی واقعی retire فقط نظریه است.
- «افزوده» ‏`sigma match` و فرمان `sigma-events` در `L3-02-run-tests.py` : تست خود Sigma روی همان test event‌ها، جدا از Wazuh.
- «افزوده» ‏deploy با wrapper و rollback : کاربر `detdeploy` با یک دستور sudo، به‌جای shell ‏root برای CI.
- «افزوده» ‏`L3-02-detection-inventory.csv` : یک جدول برای همه‌ی detection‌ها، با state، مالک، آخرین validation و تاریخ بازبینی. coverage از آن خوانده می‌شود.
- «افزوده» ‏`L3-02-priority-techniques.csv` : فهرست 18 تکنیک اولویت‌دار lab با دلیل. coverage بدون فهرست اولویت معنی ندارد.
- «افزوده» گزارش coverage و Navigator layer خودکار با `L3-02-coverage.py`.
- «افزوده» ‏regression set برای rule پرسروصدا : پنج TP در `-Action Regression` و هفت test در jsonl.
- «افزوده» ایده برای بعد : یک watch ‏auditd روی `/etc/group` و `/etc/gshadow` با `-p wa`. هر روش افزودن به گروه sudo را می‌گیرد، حتی ویرایش مستقیم یا ابزاری که در rule ‏103210 نیست. نیامده، چون rule ‏BASE-02 روی sudoers نزدیک به همین است و باید با هم طراحی شوند.
- «افزوده» کار بعدی : همه‌ی rule‌های BASE تا L3-01 را با metadata یکسان (Sigma یا حداقل ردیف inventory با tag ‏ATT&CK) به همین repo بیاور. تا آن روز عدد coverage بخش 3.10 کم‌شماری است.
- «افزوده» ‏L3-03 همین detection‌ها را با Atomic Red Team دوباره تست می‌کند. شبیه‌سازی‌های این فصل حداقل‌اند، نه جایگزین آن.

### 10.3 منابعی که چک کردم

- ‏sigma-cli در PyPI : https://pypi.org/project/sigma-cli/ — نسخه‌ی 4.1.2، تاریخ، و نیاز Python.
- ‏pySigma در PyPI : https://pypi.org/project/pySigma/ — نسخه‌ی 2.4.0.
- ‏README ‏sigma-cli : https://github.com/SigmaHQ/sigma-cli — فرمان‌های convert، match، list و plugin و گزینه‌هایشان. فرمان `check` و `analyze` را آن‌جا ندیدم.
- ‏README ‏pySigma-backend-opensearch : https://github.com/SigmaHQ/pySigma-backend-opensearch — target‌های opensearch و opensearch-ppl و format‌ها.
- مشخصات Sigma : https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html و https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html — field‌ها، status، level، modifier‌ها و انواع correlation.
- مستندات قدیمی pySigma درباره‌ی processing pipeline : https://sigmahq-pysigma.readthedocs.io/en/v1.1.0/Processing_Pipelines.html و gist ‏Thomas Patzke : https://gist.github.com/thomaspatzke/815a492eef8082484a3717e1ab28b395 — صفحه‌ی نسخه‌ی latest در دسترس نبود.
- ‏Wazuh forum درباره‌ی Sigma : https://groups.google.com/g/wazuh/c/VuRel-u0U3Y — نبودن backend رسمی.
- ‏ADS ‏Palantir : https://github.com/palantir/alerting-detection-strategy-framework/blob/master/ADS-Framework.md — ده بخش و شرط‌های production.
- ‏rule syntax ‏Wazuh : https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html — بازه‌ی level و id، frequency، timeframe، ignore، overwrite، noalert، list و options.
- ‏CDB list : https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html
- تست ruleset و wazuh-logtest : https://documentation.wazuh.com/current/user-manual/ruleset/testing.html و https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html
- بلاگ Wazuh درباره‌ی ASR ‏Defender : https://wazuh.com/blog/detecting-windows-attacks-with-microsoft-defender-asr-and-wazuh/ — rule ‏62154 و field ‏«new Value».
- ‏MITRE : https://attack.mitre.org/techniques/T1685/ و https://attack.mitre.org/tactics/TA0112 و صفحه‌های T1003.001، T1003.002، T1098.007، T1021.001.
- ‏CTID Mappings Explorer برای T1685 : https://center-for-threat-informed-defense.github.io/mappings-explorer/
- ‏Sophos درباره‌ی tactic پانزدهم : https://www.sophos.com/en-us/blog/mitre-enterprise-attack-grew-15th-tactic-practical-dfir-field-guide
- ‏Microsoft MC1227621 : https://mc.merill.net/message/MC1227621 — نگه نداشتن مقدار exclusion در registry محلی روی دستگاه‌های MDE.
- ‏rule ‏SigmaHQ ‏«Windows Defender Exclusions Added» : https://detection.fyi/sigmahq/sigma/windows/builtin/windefend/win_defender_config_change_exclusion_added/
- مستندات exclusion ‏Defender : https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview

### 10.4 جزئیاتی که مطمئن نیستم

- وجود `sigma check` در sigma-cli 4.1.2 : در README نیست. CI در هر دو حالت کار می‌کند.
- ‏key‌های YAML ‏pipeline، به‌خصوص `drop_detection_item` و شکل شرط‌های logsource : از مستندات قدیمی و حافظه. با `sigma convert` روی یک rule ساده چک کن.
- رفتار backend ‏OpenSearch با حروف بزرگ و کوچک روی field ‏keyword، و با `|re|i`.
- متن دقیق پیام 5007، جای «Old value» و «New value»، و نام field تجزیه‌شده در Wazuh.
- نقش دقیق 62154 در ruleset ‏Windows ‏Defender.
- این‌که 100100 ‏BASE-01 واقعاً سایه می‌اندازد، و این‌که آوردن یک ID ناموجود در `if_sid` خطای بارگذاری می‌دهد یا نادیده گرفته می‌شود.
- این‌که `overwrite="yes"` همه‌ی `<field>`‌های قبلی را جایگزین می‌کند. test ‏RET-103110-01 همین را می‌سنجد.
- شکل command line ای که Task Scheduler برای action ثبت می‌کند (کوتیشن دور مسیر)، و parent command line سرویس Schedule در 24H2.
- شکل `details` در Sysmon 13 برای DWORD.
- این‌که sysmon-modular کلید `fDenyTSConnections` را log می‌کند.
- این‌که decoder ‏auditd ‏Wazuh چند argument EXECVE را جدا استخراج می‌کند و logtest چند record را با هم گروه می‌کند.
- رفتار adduser در Ubuntu 24.04 (perl و فراخوانی usermod یا gpasswd).
- نام اجازه‌ی RBAC ‏`logtest:run` و شکل resource.
- این‌که هر session تازه‌ی logtest ‏ruleset روی دیسک را بارگذاری می‌کند.
- نسخه‌های layer و navigator در فایل Navigator.
- ‏tactic ‏T1112 بعد از تقسیم Defense Evasion در v19، و نام دقیق T1219 در v20.1.
- رفتار Tamper Protection با `Add-MpPreference` بدون MDE.
- ‏ordinal‌های منفی و مثبت comsvcs روی rundll32 ‏24H2.
- دامنه‌ی attribute ‏`ignore` : برای کل rule یا برای هر agent. عدد گزینه‌ی ignore در جدول بخش 4 تقریبی است.
- سقف `ignore_above` برای field‌های keyword در template ‏Wazuh، و اثرش روی command line‌های بلند و پیام 5007.
- سازگاری pySigma 2.4.0 با نسخه‌ی فعلی pySigma-backend-opensearch.

## کلید آزمون

1. ب. داده قبل از منطق، تست قبل از deploy، و tune و retire بعد از آن.
2. غلط. صفر یعنی روی گذشته FP نبود. TP را ثابت نمی‌کند، چون شاید رفتار در گذشته رخ نداده، و شاید query به خاطر فاصله‌ی معنایی (مثل حروف بزرگ) چیزی را نمی‌بیند. TP را شبیه‌سازی و logtest ثابت می‌کنند.
3. ب. pySigma برای زبان rule ‏XML ‏Wazuh backend رسمی ندارد. برای indexer از backend ‏OpenSearch استفاده شد.
4. ‏`windash`.
5. ‏Goal، Categorization، Strategy Abstract، Technical Context، Blind Spots and Assumptions، False Positives، Validation، Priority، Response، Additional Resources.
6. ج. اولین rule به ترتیب بارگذاری که match شود برنده است و بقیه‌ی خواهرها امتحان نمی‌شوند. level و ID ترتیب را تعیین نمی‌کنند.
7. چون Wazuh همه‌ی record‌های یک event ‏auditd را در یک سند جمع می‌کند و field ‏type آن سند همیشه EXECVE نیست. پس شرط هیچ‌وقت درست نمی‌شود و query صفر برمی‌گرداند. مدل Sigma یک record را یک event می‌داند.
8. غلط. severity یعنی اگر درست باشد چقدر بد است. confidence یعنی چقدر احتمال دارد درست باشد. priority از هر دو می‌آید.
9. ج. FP از منطق گشاد با منطق دقیق‌تر حل می‌شود، مثل مثال `hklm\system` در بخش 3.5. allowlist برای منبع benign مشخص است، نه برای منطق بد.
10. ‏tombstone همان ID را با `overwrite="yes"` و شرطی که هرگز درست نیست بازنویسی می‌کند. یک rule ‏level 0 که match شود هنوز برنده‌ی خواهرهاست و آن‌ها را سایه می‌اندازد. tombstone نه alert می‌سازد و نه سایه می‌اندازد، و ID را رزرو نگه می‌دارد.
11. به ترتیب : (1) ‏rule واقعاً روی manager بارگذاری شده؟ `wazuh-analysisd -t` و تاریخ restart. (2) ‏5007 دیروز از آن host در archives رسیده؟ query روی channel ‏Defender و eventID ‏5007. (3) اگر رسیده، همان event واقعی را در `wazuh-logtest -v` بده : به کدام rule رسید؟ سایه یا parent اشتباه؟ (4) متن واقعی پیام را با regex مقایسه کن : شکل «New value»، مسیر Policies، نوع exclusion. بعد آن event را به test‌ها اضافه کن.
12. ب. field ‏keyword در Lucene به حروف حساس است و wildcard نسخه‌ی کوچک، `HKLM\SAM` را نمی‌گیرد. الف و ج می‌خورند.
13. ‏task ‏persistence مهاجم هم معمولاً با SYSTEM اجرا می‌شود. حذف SYSTEM یعنی همان TP‌ها از دست می‌روند. اول یک مجموعه‌ی TP می‌سازم، بعد exception دقیق با چند شرط (کاربر، parent دقیق، command line دقیق با دو سر لنگر)، با level 3، مالک و تاریخ انقضا.
14. ‏base64 هر 3 بایت را جدا رمز می‌کند. پس اگر طول launcher مضرب 3 بایت باشد، هر چیزی که به انتهایش اضافه شود همان پیشوند را دارد. مهاجم `;whoami` را اضافه می‌کند و از allowlist رد می‌شود. allowlist باید دو سر لنگر باشد.
15. فرضیه‌ی اول : یک rule خواهر زودتر match می‌شود، یا manager تست rule‌های production را نداشت. دستور اول : `wazuh-logtest -v` روی manager ‏production با همان event و جستجوی «Trying rule» برای ID من. اگر امتحان نشده، ID برنده را به `if_sid` اضافه می‌کنم.
16. ‏T1685، و tactic ‏TA0112 Defense Impairment.
17. ب. عدد rule و رنگ Navigator نمایشی‌اند. تست، تازگی validation و فهرست اولویت آن را مفید می‌کنند.
18. مشکل داده است، نه منطق. logtest فقط منطق را روی یک event ساختگی ثابت می‌کند. اثبات : روی WS02 با `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=13}` ببین event محلی هست یا نه. اگر نیست، `Sysmon64.exe -c` نشان می‌دهد config کلید را include نکرده. اگر محلی هست ولی در archives نیست، مشکل جمع‌آوری agent است.
19. غلط. alert با level 3 در indexer می‌ماند و با `rule.groups:l302_suppressed` قابل جستجوست. فقط از صف Tier 1 بیرون است.
20. ‏exception به blob دقیق اعتماد می‌کند، ولی blob فقط `inv.ps1` را اجرا می‌کند. هر کسی که آن فایل را تغییر دهد، کد خودش را زیر allowlist اجرا می‌کند. FIM با 103260 جایی را نگاه می‌کند که اعتماد به آن منتقل شده.

## کلید مصاحبه

**1. ‏[L1] ‏alert ‏103201**
- مدل پاسخ : ‏host، کاربر و logonId را می‌خوانم. با Sysmon 11 مسیر فایل خروجی را پیدا می‌کنم و با 4624 منشأ logon را. بعد change ticket را چک می‌کنم. بدون ticket، فرض می‌کنم hash‌های محلی لو رفته‌اند و به L2 escalate می‌کنم.
- چه چیزی سنجیده می‌شود : دنبال کردن زنجیره، نه فقط بستن alert.
- پاسخ ضعیف : «‏reg یک ابزار ویندوز است، پس benign».
- سؤال بعدی : اگر فایل hive از host بیرون رفته باشد، چه حساب‌هایی در خطرند؟

**2. ‏[L1] ‏suppressed در برابر archives**
- مدل پاسخ : alert ‏suppressed در index ‏alert‌ها هست، با level 3، و در hunt و dashboard دیده می‌شود. event در archives هیچ rule ای را بالای level 0 نزده و فقط اگر archives روشن باشد هست.
- چه چیزی سنجیده می‌شود : فهم این‌که suppression حذف نیست.
- پاسخ ضعیف : «هر دو یعنی نادیده گرفته شده».
- سؤال بعدی : اگر archives خاموش بود، فرقش چه می‌شد؟

**3. ‏[L1] بستن دسته‌ای (پاسخ بدیهی غلط است)**
- پاسخ بدیهی : «بله، همه یکی‌اند».
- مدل پاسخ : نه قبل از این‌که ثابت کنم واقعاً یکی‌اند. بر اساس command line، parent و کاربر خوشه‌بندی می‌کنم. خوشه‌ی اصلی را یک بار کامل بررسی می‌کنم، و هر چیزی که در خوشه نیست جدا می‌خوانم. TP-MIMIC بخش 4 دقیقاً شبیه خوشه‌ی اصلی بود. بعد ticket ‏tuning باز می‌کنم، چون بستن دسته‌ای مشکل را فردا تکرار می‌کند.
- چه چیزی سنجیده می‌شود : این‌که شباهت ظاهری را با یکسانی اشتباه نگیری.
- پاسخ ضعیف : «بله» یا «باید همه را یکی‌یکی باز کرد».
- سؤال بعدی : خوشه‌بندی را با چه query ای انجام می‌دهی؟

**4. ‏[L2] ‏Sigma**
- مدل پاسخ : قالب YAML مستقل از SIEM برای منطق detection. حتی با یک SIEM، یک زبان مشترک برای review، اشتراک با جامعه (SigmaHQ)، و مهاجرت SIEM بدون بازنویسی منطق می‌دهد. ولی تبدیل خودکار همیشه وفادار نیست و هر query تبدیل‌شده باید تست شود.
- چه چیزی سنجیده می‌شود : دانستن ارزش و محدودیت با هم.
- پاسخ ضعیف : «یک ابزار تبدیل است که همه‌ی SIEM‌ها را پشتیبانی می‌کند».
- سؤال بعدی : برای Wazuh چه کردی، وقتی backend نبود؟

**5. ‏[L2] ‏detection-as-code**
- مدل پاسخ : rule‌ها در Git با review، lint، تست خودکار با event‌های TP و benign، deploy خودکار با rollback و نسخه‌ی tag‌شده. حداقل : هیچ rule بدون TP test و ADS ‏merge نمی‌شود، و production فقط از main می‌آید.
- چه چیزی سنجیده می‌شود : فهم این‌که Git به‌تنهایی کافی نیست؛ تست و review مهم‌اند.
- پاسخ ضعیف : «یعنی rule‌ها را در GitHub نگه داریم».
- سؤال بعدی : hook محلی یا CI روی سرور؟ چرا؟

**6. ‏[L2] اثبات TP بدون داده‌ی گذشته**
- مدل پاسخ : شبیه‌سازی کنترل‌شده در lab با snapshot، با شکل‌های واقعی رفتار. event آن را به مجموعه‌ی test اضافه می‌کنم و در CI با logtest می‌سنجم. بعد از deploy یک TP زنده. برای پوشش گسترده‌تر Atomic Red Team ‏(L3-03).
- چه چیزی سنجیده می‌شود : فرق اثبات FP و اثبات TP.
- پاسخ ضعیف : «‏backtest صفر داد».
- سؤال بعدی : چه کسی شبیه‌سازی را تأیید می‌کند و کجا اجرا می‌شود؟

**7. ‏[L2] ‏frequency یا ignore (پاسخ بدیهی غلط است)**
- پاسخ بدیهی : یکی از این دو را انتخاب کردن.
- مدل پاسخ : هیچ‌کدام. هر دو ابزار کنترل سیل‌اند. frequency حمله‌ی یک‌باره را زیر آستانه می‌برد. ignore برای چند دقیقه کل rule را کور می‌کند و TP در آن پنجره گم می‌شود. FP را با منطق دقیق‌تر یا exception دقیق و چندشرطی حل می‌کنم.
- چه چیزی سنجیده می‌شود : تشخیص ابزار درست از ابزار در دسترس.
- پاسخ ضعیف : «‏ignore، چون ساده‌تر است».
- سؤال بعدی : کجا frequency درست است؟ (brute force، تعداد شکست login.)

**8. ‏[L2] ‏ADS**
- مدل پاسخ : قالب ده‌بخشی ‏Palantir برای مستند کردن هر detection. مهم‌ترین بخش در عمل Blind Spots and Assumptions است، چون می‌گوید rule چه چیزی را نمی‌بیند. بعد از آن Response، چون analyst ساعت 3 صبح به آن نیاز دارد.
- چه چیزی سنجیده می‌شود : این‌که ADS را ابزار عملیاتی بدانی، نه کاغذبازی.
- پاسخ ضعیف : «یک سند توضیح rule».
- سؤال بعدی : یک blind spot واقعی از یکی از rule‌هایت بگو.

**9. ‏[L3] درصد پوشش (پاسخ بدیهی غلط است)**
- پاسخ بدیهی : یک درصد از Navigator.
- مدل پاسخ : یک عدد واحد نمی‌دهم، چون پوشش در سطح procedure است، نه تکنیک. می‌گویم از N تکنیک اولویت‌دار ما، چندتا حداقل یک procedure با rule تست‌شده، داده‌ی تأییدشده و validation در 90 روز گذشته دارند، و gap‌های مهم کدام‌اند. فهرست اولویت را هم از threat model خودمان می‌آورم، نه کل ماتریس.
- چه چیزی سنجیده می‌شود : صداقت در metric و دفاع از آن جلوی مدیر.
- پاسخ ضعیف : «‏60% چون 120 تکنیک رنگی داریم».
- سؤال بعدی : مدیر اصرار می‌کند فقط یک عدد بدهی. چه عددی؟

**10. ‏[L3] ‏retire**
- مدل پاسخ : وقتی rule دیگری همان رفتار را بهتر می‌گیرد، داده‌اش دیگر نمی‌رسد، یا هزینه‌اش بیشتر از ارزشش است و tuning جواب نداده. اول وابستگی‌ها (فرزندان، dashboard)، بعد جایگزین، بعد tombstone یا deprecated، و ردیف inventory با دلیل و تاریخ.
- چه چیزی سنجیده می‌شود : چرخه‌ی عمر کامل.
- پاسخ ضعیف : «پاکش می‌کنم».
- سؤال بعدی : چرا ID را آزاد نمی‌کنی؟

**11. ‏[L3] ‏vendor ‏encoded**
- مدل پاسخ : یک TP set می‌سازم، exception دقیق با کاربر، parent و command line دو سر لنگر در level 3 با group جدا، ارتقای بقیه‌ی شکل‌ها، FIM روی فایلی که blob اجرا می‌کند، مالک و تاریخ انقضا. و درخواست رسمی تغییر از vendor با ثبت ریسک اگر نپذیرفت.
- چه چیزی سنجیده می‌شود : سناریوی بخش 4 و دنبال کردن اعتماد.
- پاسخ ضعیف : «hash ‏powershell.exe را allowlist می‌کنم».
- سؤال بعدی : اگر vendor هر هفته blob را عوض کند؟

**12. ‏[L3] فاصله‌ی معنایی تبدیل**
- مدل پاسخ : حروف بزرگ و کوچک روی keyword، پشتیبانی ناقص regex، مدل record متفاوت (auditd)، field‌های نگاشت‌شده به متن کامل، و field‌های index نشده به خاطر طول. برای هر rule یک event معلوم با شکل‌های مختلف از query تبدیل‌شده و موتور real-time رد می‌کنم، و فاصله را در inventory ثبت می‌کنم.
- چه چیزی سنجیده می‌شود : تجربه‌ی واقعی تبدیل، نه دانش کتابی.
- پاسخ ضعیف : «‏pySigma خودش درست تبدیل می‌کند».
- سؤال بعدی : یک مثال از فاصله‌ای که خودت دیده‌ای.

**13. ‏[L3] انتخاب level**
- مدل پاسخ : ‏severity و confidence را جدا تخمین می‌زنم و از ماتریس priority به level می‌رسم (بخش 2.8). بعد با backtest حجم را می‌سنجم : اگر level بالا و حجم زیاد است، مشکل در confidence است، نه level. نقش host را هم حساب می‌کنم؛ DC01 یک پله بالاتر.
- چه چیزی سنجیده می‌شود : این‌که level ابزار اولویت‌بندی صف است.
- پاسخ ضعیف : «هر چه تکنیک خطرناک‌تر، level بالاتر».
- سؤال بعدی : چه وقت level 15 می‌دهی؟


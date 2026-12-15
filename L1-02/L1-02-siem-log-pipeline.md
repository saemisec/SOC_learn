# L1-02 : SIEM and the log pipeline

> نسخه‌ها و مرجع‌های این فصل : Wazuh 4.14.11 (manager، indexer و dashboard روی یک VM در 10.10.10.50)، Sysmon 15.21 با schema 4.91 (همان BASE-01)، Windows 11 24H2 روی WS01 و WS02، Windows Server 2022 روی DC01، RouterOS 7.x روی MikroTik (با مستندات 7.25 چک شده)، OPNsense روی FW01 (نسخه‌ی 26.x فرض شده)، Security Onion 2.4 (در این فصل استفاده نمی‌شود)، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود. تفاوت نسخه‌ها با baseline در ابتدای بخش 10 آمده و فهرست منابع چک‌شده و موارد نامطمئن در انتهای بخش 10 است.
> نمونه‌ها ساختگی هستند : همه‌ی log‌ها، alert‌ها، خروجی wazuh-logtest، خروجی tcpdump و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با فصل L1-01 سازگارند.
> اسکریپت‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> پیش‌نیاز : BASE-01 (Sysmon، audit policy، agent ویندوز)، BASE-02 (agent لینوکس، decoder ‏sshd)، BASE-04 (regex و API ‏Wazuh)، L1-01 (روش triage و پرونده‌ی T-1027). lab استاندارد در L1-03 ساخته می‌شود. این فصل فرض می‌کند Wazuh و agent‌ها از فصل‌های BASE نصب شده‌اند.
> فایل‌های همراه در پوشه‌ی `L1-02/` :
> `L1-02-wazuh-decoders.xml`، `L1-02-wazuh-rules.xml`، `L1-02-wazuh-manager-ossec.xml`، `L1-02-mikrotik-logging.rsc`، `L1-02-wef-subscription.xml`، `L1-02-wazuh-agent-wef-collector.xml`، `L1-02-wazuh-ism-retention-policy.json`، `L1-02-pipeline-check.sh`، `L1-02-Test-WazuhWindowsSource.ps1`، `L1-02-source-silence-check.py`، `L1-02-sample-logs.txt`.

## 1. هدف فصل

‏SIEM فقط به اندازه‌ی log‌هایی که به دستش می‌رسد خوب است.
بیشتر «detection‌های از دست رفته» در واقع log‌های از دست رفته‌اند : event اصلاً ثبت نشد، ثبت شد ولی نرسید، رسید ولی parse نشد، parse شد ولی هیچ rule‌ای رویش ننشست.
در این فصل یاد می‌گیری یک event را از لحظه‌ی تولید روی host تا ردیف alert در dashboard دنبال کنی و بدانی در هر hop کجا را نگاه کنی.
با decoder و rule در Wazuh کار می‌کنی، log ‏MikroTik و firewall را وارد می‌کنی، decoder و rule خودت را می‌نویسی و با wazuh-logtest تست می‌کنی.
این دقیقاً کار روز اول پروژه‌ی «استقرار SIEM» یا «ارزیابی log readiness» برای مشتری است، و در مصاحبه هم سؤال کلاسیک است : «یک log source ناگهان ساکت شد. چه می‌کنی؟»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : سفر یک 4625

در L1-01 پرونده‌ی T-1027 را کار کردیم.
‏event کلیدی یک 4624 روی WS01 بود، ساعت 05:38:15Z روز 7 دسامبر 2026.
آن event از کجا تا کجا رفت تا ما در dashboard دیدیمش؟

```mermaid
flowchart LR
  A["WS01<br/>LSASS می‌نویسد<br/>Security channel"] -->|"1 : ثبت<br/>audit policy"| B["Wazuh agent<br/>logcollector<br/>eventchannel"]
  B -->|"2 : ارسال<br/>TCP 1514، رمز شده"| C["wazuh-remoted<br/>10.10.10.50"]
  C --> D["wazuh-analysisd<br/>pre-decode، decode، rule"]
  D -->|"level >= log_alert_level"| E["alerts.json"]
  D -.->|"فقط اگر logall_json"| F["archives.json"]
  E -->|"Filebeat"| G["wazuh-indexer<br/>wazuh-alerts-4.x-2026.12.07"]
  G --> H["dashboard<br/>Threat Hunting"]
```

هر فلش یک جای شکست است.
اگر audit policy ‏Logon را ثبت نکند، فلش 1 نیست.
اگر agent آن channel را نخواند، فلش 2 نیست.
اگر decoder نخورد یا rule ‏level صفر بدهد، alerts.json خالی است.
اگر Filebeat گیر باشد، alert روی دیسک manager هست ولی در dashboard نیست.
و اگر بازه‌ی زمانی dashboard اشتباه باشد، همه چیز درست است و تو هیچ نمی‌بینی.

قاعده‌ی این فصل : هر وقت چیزی دیده نمی‌شود، hop به hop از مبدأ جلو برو. اولین hop خالی محل شکست است.
جای حدس زدن نیست. هر hop یک دستور مشخص برای اثبات دارد. بخش 3.9 و فایل `L1-02-pipeline-check.sh` همین را اجرا می‌کنند.

### 2.2 جمع‌آوری با agent و بدون agent

| روش | مثال در lab | مزیت | ضعف |
|---|---|---|---|
| ‏agent | ‏Wazuh agent روی WS01، WS02، DC01، SRV-LNX01 | رمزنگاری و صف محلی، خواندن مستقیم channel و فایل، FIM، inventory، پاسخ فعال | باید نصب، به‌روز و پایش شود. روی تجهیزات شبکه نصب نمی‌شود |
| ‏syslog مستقیم | ‏MikroTik و FW01 به UDP 514 روی manager | روی هر تجهیزی هست، بدون نصب | معمولاً UDP و بی‌رمز، بدون صف، فرمت ناهمگون، زمان بدون سال و time zone |
| ‏forwarding بومی ویندوز (WEF) | ‏WS01 و DC01 به collector ‏WS02 | بدون نصب نرم‌افزار روی source، کنترل با GPO | خودش یک خط لوله‌ی دوم است که باید پایش شود. هنوز یک agent روی collector لازم است |
| ‏API و pull | ‏Microsoft 365، Entra ID، cloud (فصل L2-08) | برای SaaS تنها راه است | محدودیت نرخ، تأخیر، تغییر schema توسط vendor |
| ‏relay | ‏rsyslog روی SRV-LNX01 که از چند تجهیز می‌گیرد و به manager می‌فرستد | صف و TLS اضافه می‌کند، UDP را به TCP تبدیل می‌کند | یک hop دیگر برای شکست، و اگر درست تنظیم نشود IP منبع را عوض می‌کند |

نکته‌ای که تازه‌کار جا می‌اندازد : «agentless» یعنی «بدون agent روی source»، نه «بدون جزء اضافه».
در WEF، collector و agent روی collector همان جزء اضافه‌اند.
در syslog، خود manager نقش collector را دارد و اگر down باشد، UDP هیچ‌جا ذخیره نمی‌شود.

### 2.3 Syslog از نگاه SOC

‏syslog دو فرمت اصلی دارد.
فرمت قدیمی BSD در RFC 3164 :

```text
<174>Dec 14 07:20:05 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, ...
```

فرمت جدیدتر در RFC 5424 :

```text
<134>1 2026-12-14T12:10:05+03:30 FW01.corp.internal filterlog 51234 - [meta sequenceId="18"] 5,,,...
```

| جزء | RFC 3164 | RFC 5424 | چرا برای SOC مهم است |
|---|---|---|---|
| ‏PRI | `<174>` | `<134>` | ‏PRI = facility × 8 + severity. ‏174 یعنی local5 (21) و info (6). از روی آن می‌شود پیام‌ها را route کرد |
| زمان | ‏`Dec 14 07:20:05`، بدون سال و بدون time zone | ‏ISO 8601 با offset | با 3164 نمی‌دانی ساعت فرستنده روی کدام منطقه است. باید از قبل بدانی |
| ‏host | نام یا IP که فرستنده می‌نویسد | همان | قابل جعل است. منبع واقعی IP بسته است، که Wazuh آن را در `location` می‌گذارد |
| ‏tag یا app | ‏`filterlog[51234]:` یا هر چیزی | فیلد جدا | ‏MikroTik به‌جای tag استاندارد، topic‌ها را می‌نویسد : `firewall,info` |
| پیام | متن آزاد | متن آزاد به‌علاوه‌ی structured data | ‏parse همیشه با تو است |

انتقال :

- ‏UDP 514 : پیش‌فرض، بی‌صدا گم می‌شود. اگر manager restart شود، پیام‌های آن چند ثانیه رفته‌اند و هیچ‌کس خبردار نمی‌شود.
- ‏TCP 514 یا 601 : تحویل مطمئن‌تر. ولی بیشتر تجهیزات شبکه صف محلی ندارند.
- ‏TLS روی 6514 : رمز و احراز هویت. ‏Wazuh 4.x روی listener ‏syslog خودش TLS ندارد (تا جایی که در مستندات remote دیدم). راه رایج یک relay مثل rsyslog با TLS است.

دو نکته‌ی امنیتی :
‏syslog روی UDP بدون احراز هویت است. هر کسی در شبکه می‌تواند با IP جعلی برای manager پیام بفرستد.
‏`allowed-ips` در Wazuh فیلتر است، نه احراز هویت.
پس log تجهیزات شبکه را در segment مدیریت نگه دار و مهاجمی که داخل شبکه است را به‌عنوان کسی که می‌تواند log جعلی تزریق کند در نظر بگیر.

### 2.4 Windows Event Forwarding

‏WEF قابلیت داخلی ویندوز است : source‌ها event‌ها را با WinRM به یک collector می‌فرستند و collector آن‌ها را در channel ‏`ForwardedEvents` می‌نویسد.

```mermaid
flowchart LR
  GPO["GPO<br/>Configure target Subscription Manager"] -.-> W1
  GPO -.-> DC
  W1["WS01<br/>WinRM client"] -->|"HTTP 5985، Kerberos، رمز شده"| COL["WS02 در lab<br/>Windows Event Collector<br/>ForwardedEvents"]
  DC["DC01"] -->|"HTTP 5985"| COL
  COL --> AG["Wazuh agent 004<br/>localfile ForwardedEvents"] --> WZ["Wazuh manager<br/>10.10.10.50"]
```

دو مدل subscription :

- ‏source-initiated : source‌ها خودشان سراغ collector می‌آیند، با GPO. برای تعداد زیاد مناسب است. مدل این فصل همین است.
- ‏collector-initiated : collector فهرست source‌ها را دارد و از آن‌ها می‌کشد. برای چند سرور ثابت.

چیزهایی که باید بدانی :

- با HTTP روی 5985 هم ترافیک WinRM در دامنه با Kerberos رمز می‌شود. HTTPS روی 5986 برای source‌های خارج از دامنه لازم است.
- برای فرستادن Security log، حساب `NETWORK SERVICE` روی هر source باید عضو گروه `Event Log Readers` باشد (Microsoft Learn، صفحه‌ی source-initiated subscription). این مرحله‌ی فراموش‌شده‌ی معروف است : System و Application می‌آیند، Security نمی‌آید.
- مهم‌ترین تله برای تحلیل‌گر : در Wazuh، `agent.name` می‌شود collector ‏(WS02)، ولی host واقعی در `data.win.system.computer` است. هر query که با `agent.name:WS01` دنبال event‌های forward شده بگردد، هیچ چیز پیدا نمی‌کند.
- ‏WEF یک خط لوله‌ی دوم است. وقتی source ساکت می‌شود، باید `wecutil gr` را روی collector هم نگاه کنی.

چه موقع WEF و چه موقع agent؟
‏agent روی هر host، خط لوله‌ی ساده‌تر و FIM و inventory می‌دهد. در lab و در بیشتر مشتری‌های کوچک همین بهتر است.
‏WEF وقتی ارزش دارد که اجازه‌ی نصب agent روی همه‌ی host‌ها را نداری، یا می‌خواهی یک لایه‌ی دوم و مستقل از agent داشته باشی.
در این فصل WEF فقط یک تمرین جانبی است (بخش 3.8). خط لوله‌ی اصلی lab همان agent است.

### 2.5 Parsing و normalization

همین IP مهاجم، 10.10.99.5، در سه منبع این‌طور می‌آید :

| منبع | فیلد خام | فیلد در Wazuh بعد از decode |
|---|---|---|
| ‏4625 روی WS01 | `IpAddress` در EventData | `data.win.eventdata.ipAddress` |
| ‏MikroTik | ‏`10.10.99.5:40208->` در متن | `data.srcip` (با decoder این فصل) |
| ‏FW01 ‏filterlog | ستون نوزدهم CSV | `data.srcip` (با decoder داخلی pf) |
| ‏sshd روی SRV-LNX01 | `from 10.10.99.5` در متن | `data.srcip` |

‏parsing یعنی بیرون کشیدن فیلد از متن.
‏normalization یعنی هم‌نام کردن فیلدهای هم‌معنی از منابع مختلف.
‏Wazuh برای log‌های متنی چند فیلد ثابت دارد، مثل `srcip`، `dstip`، `srcport`، `dstport`، `srcuser`، `dstuser`، `protocol`، `action`، `id`، `url`.
هر decoder که از این نام‌ها استفاده کند، خودبه‌خود با بقیه هم‌نام می‌شود و با `same_srcip` در rule‌ها کار می‌کند.
فیلدهای event ویندوز ولی با ساختار JSON خود event می‌آیند و هم‌نام نمی‌شوند.
یعنی query «همه‌ی فعالیت 10.10.99.5» در Wazuh باید هر دو را بپرسد :

```text
data.srcip:10.10.99.5 or data.win.eventdata.ipAddress:10.10.99.5
```

این همان query است که در L1-01 بخش 3.4 مرحله‌ی 5 دیدی.
در SIEM‌های دیگر یک schema مشترک این کار را می‌کند، مثل ECS در Elastic و Security Onion، یا ASIM در Microsoft Sentinel.
‏Wazuh 4.x چنین لایه‌ای ندارد. ‏Wazuh 5.0 که هنوز در مرحله‌ی RC است موتور decoder جدید و schema جدید دارد (بخش 10).

قاعده‌ی عملی : برای هر SIEM یک جدول «مفهوم ← نام فیلد در هر منبع» نگه دار.
بدون آن، query‌های hunt بی‌صدا ناقص‌اند.

### 2.6 Decoder و rule در Wazuh

هر event در `wazuh-analysisd` سه مرحله را می‌گذراند.
‏wazuh-logtest همین سه مرحله را با نام Phase 1 تا Phase 3 نشان می‌دهد.

```mermaid
flowchart TB
  IN["event خام<br/>full_log"] --> P1["Phase 1 : pre-decoding<br/>اگر شبیه syslog است : timestamp، hostname، program_name"]
  P1 --> P2["Phase 2 : decoding<br/>decoder ریشه با program_name یا prematch<br/>بعد decoder‌های فرزند با regex و order"]
  P2 --> P3["Phase 3 : rule matching<br/>درخت rule، از ریشه به برگ<br/>اولین فرزند منطبق برنده است"]
  P3 --> L{"level نهایی >= log_alert_level<br/>و no_log ندارد؟"}
  L -->|بله| AL["alerts.json"]
  L -->|نه| X["هیچ alertی<br/>فقط در archives اگر روشن باشد"]
```

#### Decoder

‏decoder دو کار می‌کند : تشخیص این‌که event مال کدام منبع است، و بیرون کشیدن فیلدها.

```xml
<decoder name="mikrotik-login-fail">
  <prematch type="pcre2">login failure for user \S+ from </prematch>
  <regex type="pcre2">login failure for user (\S+) from ([0-9a-fA-F.:]+) via (\S+)</regex>
  <order>dstuser, srcip, login_service</order>
</decoder>
```

| تگ | کار |
|---|---|
| `program_name` | ‏decoder فقط برای event‌هایی امتحان می‌شود که pre-decoder این نام را برایشان پیدا کرده. سریع‌ترین فیلتر |
| `prematch` | الگویی که باید در event باشد تا decoder انتخاب شود. در log شبیه syslog فقط روی بخش بعد از header امتحان می‌شود |
| `parent` | این decoder فرزند decoder دیگری است و فقط بعد از انطباق آن امتحان می‌شود. فرزند نمی‌تواند خودش parent باشد |
| `regex` | گروه‌های پرانتزی، به ترتیب در فیلدهای `order` می‌روند |
| `order` | نام فیلدها. نام‌های ثابت مثل `srcip` به فیلد ثابت می‌روند، بقیه فیلد پویا می‌شوند و با `data.<name>` دیده می‌شوند |
| `type="pcre2"` | به‌جای regex ساده‌ی قدیمی OSSEC از PCRE2 استفاده کن. از Wazuh 4.3 به بعد |

چرا PCRE2؟ regex قدیمی OSSEC (نوع پیش‌فرض) مثلاً `\d` را دارد ولی `[0-9]{17}`، گروه بدون capture و بسیاری از چیزهایی که از BASE-04 بلدی را ندارد.
یک نکته‌ی ظریف : ترتیب اعمال decoder‌ها مهم است. decoder‌های داخلی (`ruleset/decoders`) اول load می‌شوند و decoder‌های تو در `etc/decoders` بعد.
اگر یک decoder داخلی log تو را بگیرد، decoder تو هیچ‌وقت امتحان نمی‌شود. wazuh-logtest نام decoder برنده را در Phase 2 نشان می‌دهد.

#### Rule

```xml
<rule id="101206" level="10" frequency="5" timeframe="120" ignore="60">
  <if_matched_sid>101205</if_matched_sid>
  <same_srcip />
  <description>L1-02: MikroTik brute force from $(srcip) (5 failures in 120 s)</description>
  <mitre><id>T1110.001</id></mitre>
</rule>
```

‏rule‌ها یک درخت می‌سازند.
‏rule بدون `if_sid` یا `if_group` یا `if_matched_*` یک ریشه است و روی هر event امتحان می‌شود (البته با شرط‌های خودش مثل `decoded_as`).
‏rule با `if_sid` فرزند است و فقط وقتی امتحان می‌شود که parent منطبق شده باشد.

| گزینه | یعنی چه |
|---|---|
| `level` | ‏0 تا 16. صفر یعنی «شناختم و alert نمی‌خواهم» |
| `if_sid` | فرزند این rule است |
| `if_group` | فرزند هر rule‌ای است که این group را دارد |
| `decoded_as` | فقط event‌هایی که این decoder رویشان نشسته |
| `field name="..."` | فیلد decode‌شده باید با الگو بخواند. `negate="yes"` برعکسش می‌کند |
| ‏`frequency` و `timeframe` | این rule وقتی fire می‌شود که rule `if_matched_sid` به این تعداد در این چند ثانیه دیده شده باشد |
| `if_matched_sid` | ‏rule همبستگی : به event‌های قبلی که این rule را خورده‌اند نگاه کن |
| ‏`same_srcip`، `same_field`، `different_dstport` | شرط روی event‌های قبلی همبسته |
| `ignore` | بعد از fire، این چند ثانیه دوباره fire نکن. برای کم کردن سیل alert |
| ‏`options` با `no_log` | ‏rule منطبق می‌شود ولی alert نوشته نمی‌شود |
| `overwrite="yes"` | ‏rule داخلی با همین id را با نسخه‌ی تو جایگزین کن، بدون دست زدن به فایل داخلی |

مهم‌ترین قاعده‌ی درخت، که سناریوی این فصل روی آن ساخته شده :
وقتی یک parent منطبق شد، فرزندانش به ترتیب امتحان می‌شوند و **اولین فرزند منطبق برنده است**.
‏rule‌های تو در `etc/rules` بعد از rule‌های داخلی load می‌شوند، پس در فهرست فرزندان آخرند.
اگر یک فرزند داخلی همان event را بگیرد، فرزند تو هرگز امتحان نمی‌شود.
پس rule خود را به دقیق‌ترین rule داخلی منطبق وصل کن، نه به ریشه‌ی گروه.
و همیشه با `wazuh-logtest -v` ببین کدام rule‌ها امتحان شدند.

محدوده‌ی id : Wazuh بازه‌ی 100000 تا 120000 را برای rule‌های کاربر گذاشته.
در این کتاب هر فصل یک زیربازه دارد : BASE-01 ‏1001xx، BASE-02 ‏1002xx، BASE-03 ‏1003xx، BASE-04 ‏1004xx، BASE-05 ‏1005xx، و L1-02 ‏1012xx.
یک تصحیح نسبت به L1-01 : آن‌جا rule فرضی «Possible Mimikatz execution» شماره‌ی 100210 داشت. این شماره در BASE-02 برای rule دیگری استفاده شده. نسخه‌ی اصلاح‌شده‌ی آن rule در این فصل 101220 و 101221 است.

#### Level و آستانه‌ی alert

در `ossec.conf` ‏manager این بلوک هست :

```xml
<alerts>
  <log_alert_level>3</log_alert_level>
  <email_alert_level>12</email_alert_level>
</alerts>
```

هر event که level نهایی‌اش کمتر از 3 باشد به alerts.json نمی‌رود و در نتیجه هرگز به indexer و dashboard نمی‌رسد.
عدد 3 مقداری است که در نصب‌های 4.x دیده‌ام. در lab خودت چک کن.
بالا بردن این عدد برای «کم کردن نویز» یکی از خطرناک‌ترین تغییرهاست : همه‌ی rule‌های level پایین را بی‌صدا می‌کشد، از جمله heartbeat‌ها و logon موفق 4624 که در L1-01 کلید پرونده بود.

### 2.7 Indexing و retention

در lab تک‌VM ‏Wazuh سه نوع داده‌ی ذخیره‌شده داری :

| داده | کجا | چه چیزی | پیش‌فرض |
|---|---|---|---|
| ‏alerts | `/var/ossec/logs/alerts/alerts.json` و `alerts.log` | فقط event‌هایی که alert شدند | روشن. فایل‌ها روزانه rotate و در پوشه‌ی سال و ماه فشرده می‌شوند |
| ‏archives | `/var/ossec/logs/archives/archives.json` | همه‌ی event‌ها، با یا بی alert | خاموش (`logall` و `logall_json` برابر `no`) |
| ‏indexer | ‏index‌های روزانه‌ی `wazuh-alerts-4.x-YYYY.MM.DD` | همان alerts، قابل جست‌وجو | بدون policy حذف، تا پر شدن دیسک |

دو چیز که باید بدانی :

- ‏dashboard فقط alerts را نشان می‌دهد. event ای که alert نشد، در Threat Hunting نیست. برای جست‌وجوی event‌های خام باید archives را روشن کنی و Filebeat را برای ارسال archives هم تنظیم کنی و index pattern ‏`wazuh-archives-*` بسازی. این حجم را چند برابر می‌کند. در lab فقط موقع عیب‌یابی روشنش کن.
- ‏retention در indexer با ISM ‏(Index State Management) تعریف می‌شود. مستندات Wazuh مثال 90 روز دارد. فایل `L1-02-wazuh-ism-retention-policy.json` یک policy ‏lab با 30 روز داغ و حذف در 90 روز است.
- ‏ISM فقط index‌ها را حذف می‌کند. فایل‌های فشرده‌ی alerts روی دیسک manager را پاک نمی‌کند (گزارش انجمن Wazuh، در موارد نامطمئن). برای آن‌ها یک cron جدا لازم است.

‏retention را چه چیزی تعیین می‌کند؟
سه سؤال :

1. الزام قانونی و قراردادی مشتری چیست؟ این سقف و کف را می‌دهد. این را مشتری و مشاور حقوقی‌اش تعیین می‌کنند، نه تو.
2. ‏dwell time واقعی چقدر است؟ گزارش‌های عمومی حادثه چند هفته تا چند ماه را نشان می‌دهند. اگر داده‌ی 30 روز داری و نفوذ 60 روز پیش شروع شده، شروع حمله را هرگز نمی‌بینی.
3. هزینه‌ی دیسک چقدر است؟ داده‌ی داغ (قابل جست‌وجوی سریع) گران است. داده‌ی سرد (فشرده، فقط برای بازیابی) ارزان.

یک الگوی رایج : 30 تا 90 روز داغ، 12 ماه یا بیشتر سرد.
عددها پیشنهاد عمومی‌اند، نه استاندارد.

نکته‌ی محرمانگی : log‌ها داده‌ی شخصی دارند : نام کاربر، IP، URL، command line.
‏retention طولانی‌تر یعنی ریسک نشت بزرگ‌تر. در پروژه‌ی مشتری، مدت نگهداری، محل نگهداری و روش امحا را مکتوب کن.

### 2.8 همگام‌سازی زمان

در L1-01 گفتیم syslog کلاسیک سال و time zone ندارد.
این‌جا مکانیسم کامل را می‌بینیم.

یک alert در Wazuh چند زمان دارد :

| فیلد | از کجا | یعنی |
|---|---|---|
| `timestamp` | ساعت manager، لحظه‌ی پردازش | زمانی که SIEM دید. dashboard بر اساس همین مرتب می‌کند |
| `predecoder.timestamp` | ‏header ‏syslog ‏فرستنده | زمانی که فرستنده ادعا می‌کند. بدون time zone |
| `data.win.system.systemTime` | ساعت host ویندوز، به UTC | زمان واقعی event روی host |
| ‏`UtcTime` در Sysmon | ساعت host، به UTC | زمان event ‏Sysmon |

‏dashboard و جست‌وجوی بازه‌ای بر اساس `timestamp` کار می‌کنند.
یعنی اگر ساعت FW01 سه و نیم ساعت جلو باشد، alert در dashboard در زمان درست (زمان دریافت) دیده می‌شود، ولی متن log زمان غلط دارد.
وقتی timeline می‌سازی و log خام را کنار 4624 می‌گذاری، این اختلاف تو را گمراه می‌کند.
و اگر agent ای یک ساعت قطع بوده و event‌های صف‌شده‌اش را یکجا بفرستد، `timestamp` همه‌شان زمان رسیدن است، نه زمان وقوع.

ساختار درست زمان در lab :

```mermaid
flowchart TB
  EXT["NTP بیرونی<br/>در lab ایزوله : ساعت hypervisor"] --> PDC["DC01<br/>PDC emulator<br/>w32time"]
  PDC --> WS["WS01، WS02<br/>NT5DS از دامنه"]
  PDC --> MT["MikroTik<br/>NTP client به 10.10.10.10"]
  PDC --> FW["FW01<br/>NTP به 10.10.10.10"]
  PDC --> LX["SRV-LNX01 و Wazuh manager<br/>chrony به 10.10.10.10"]
```

قاعده‌ها :

- همه‌ی تجهیزات و سرورها به UTC، یا حداقل همه‌ی log‌ها با offset.
- یک منبع زمان برای همه : در دامنه، PDC emulator.
- اختلاف ساعت را پایش کن. ‏Kerberos به‌طور پیش‌فرض تا 5 دقیقه اختلاف را تحمل می‌کند، ولی timeline به دقت ثانیه نیاز دارد.
- تغییر ساعت خودش event دارد : 4616 در Security. مهاجمی که ساعت را عوض می‌کند timeline را خراب می‌کند.

### 2.9 Event ID‌های کلیدی ویندوز

جدول زیر Event ID‌هایی است که یک Tier 1 باید بدون مرجع بشناسد (همان فهرست دروازه‌ی L1 در soc-syllabus.md، به‌علاوه‌ی چند مورد مرتبط).
ستون آخر می‌گوید کدام subcategory ‏audit باید روشن باشد. اگر خاموش باشد، event وجود ندارد، هر چقدر هم rule خوب باشد.

| Event ID | channel | معنی | کجا ثبت می‌شود | ‏audit subcategory لازم |
|---|---|---|---|---|
| 4624 | Security | ‏logon موفق. فیلدهای مهم : `LogonType`، `IpAddress`، `TargetLogonId`، `AuthenticationPackageName` | ‏host مقصد | ‏Logon : Success |
| 4625 | Security | ‏logon ناموفق. `Status` و `SubStatus` دلیل را می‌گویند | ‏host مقصد | ‏Logon : Failure |
| 4634 و 4647 | Security | ‏logoff، و logoff به دست کاربر | ‏host مقصد | ‏Logoff |
| 4648 | Security | ‏logon با credential صریح، مثل `runas` یا اتصال با نام کاربری دیگر | ‏host مبدأ | ‏Logon : Success |
| 4672 | Security | ‏privilege ویژه به logon جدید داده شد. یعنی حساب admin‌مانند | ‏host مقصد | ‏Special Logon |
| 4688 | Security | ساخت process. command line فقط اگر ProcessCreationIncludeCmdLine روشن باشد | ‏host | ‏Process Creation |
| 4697 | Security | نصب service | ‏host | ‏Security System Extension |
| 4698 | Security | ساخت scheduled task | ‏host | ‏Other Object Access Events |
| 4719 | Security | تغییر audit policy. مهاجمی که audit را خاموش می‌کند | ‏host | ‏Audit Policy Change |
| 4720، 4722، 4724، 4725، 4726 | Security | ساخت، فعال‌سازی، reset ‏password، غیرفعال‌سازی، حذف حساب | ‏DC برای حساب دامنه | ‏User Account Management |
| 4728، 4732، 4756 | Security | عضو جدید در گروه global، local و universal | ‏DC یا host | ‏Security Group Management |
| 4740 | Security | قفل شدن حساب | ‏DC (PDC emulator) | ‏User Account Management |
| 4768 | Security | درخواست TGT ‏(Kerberos AS) | ‏DC | ‏Kerberos Authentication Service |
| 4769 | Security | درخواست service ticket ‏(Kerberos TGS). پایه‌ی تشخیص Kerberoasting در L2-06 | ‏DC | ‏Kerberos Service Ticket Operations |
| 4771 | Security | شکست pre-authentication ‏Kerberos | ‏DC | ‏Kerberos Authentication Service |
| 4776 | Security | اعتبارسنجی credential با NTLM | ‏DC برای حساب دامنه، host برای حساب محلی | ‏Credential Validation |
| 4616 | Security | تغییر ساعت سیستم | ‏host | ‏Security State Change |
| 1102 | Security | پاک شدن Security log | ‏host | همیشه ثبت می‌شود |
| 104 | System | پاک شدن یک log دیگر (مثلاً System) | ‏host | همیشه ثبت می‌شود |
| 7045 | System | نصب service، از Service Control Manager | ‏host | بدون audit policy |
| 4104 | PowerShell/Operational | ‏script block logging | ‏host | ‏GPO ‏ScriptBlockLogging (BASE-01) |

یادآوری کدهای 4625 که در triage زیاد می‌بینی : `0xc000006a` یعنی password غلط، `0xc0000064` یعنی کاربر وجود ندارد، `0xc0000234` یعنی حساب قفل است، `0xc0000072` یعنی حساب غیرفعال است.
یادآوری `LogonType` : 2 پای کنسول، 3 شبکه، 4 batch، 5 service، 7 unlock، 10 RemoteInteractive یعنی RDP، 11 cached.

یک تله : 4776 روی DC برای logon شبکه‌ای که روی WS01 رخ داده ثبت می‌شود، با workstation اعلام‌شده توسط کلاینت.
در L1-01 همین را دیدی : 4625 روی WS01، و 4776 روی DC01 برای همان تلاش‌ها.

### 2.10 رویدادهای Sysmon

‏Sysmon در BASE-01 نصب شد، با config ‏sysmon-modular.
جدول کامل Event ID‌ها (طبق صفحه‌ی Sysmon در Microsoft Learn؛ عنوان‌ها انگلیسی‌اند، چون در config و rule با همین نام‌ها کار می‌کنی) :

| ID | نام | کاربرد اصلی در SOC | پرسروصدا؟ |
|---|---|---|---|
| 1 | ProcessCreate | ‏process tree، command line، hash، `OriginalFileName` | متوسط |
| 2 | FileCreateTime | ‏timestomping | کم |
| 3 | NetworkConnect | ‏process به مقصد. C2 و lateral movement | زیاد، باید فیلتر شود |
| 4 | Sysmon service state changed | توقف Sysmon | کم، مهم |
| 5 | ProcessTerminate | طول عمر process | متوسط |
| 6 | DriverLoad | ‏driver آسیب‌پذیر یا ناشناس | کم |
| 7 | ImageLoad | ‏DLL ‏sideloading | خیلی زیاد |
| 8 | CreateRemoteThread | ‏injection | کم |
| 9 | RawAccessRead | خواندن مستقیم دیسک، مثلاً NTDS.dit | کم |
| 10 | ProcessAccess | دسترسی به LSASS و credential dumping | زیاد بدون فیلتر |
| 11 | FileCreate | ‏drop فایل | زیاد |
| 12، 13، 14 | RegistryEvent | ساخت و حذف key، set value، rename. ‏persistence در Run key | زیاد |
| 15 | FileCreateStreamHash | ‏ADS و Zone.Identifier فایل دانلودی | کم |
| 16 | ServiceConfigurationChange | تغییر config خود Sysmon | کم، مهم |
| 17، 18 | PipeEvent | ‏named pipe، ابزارهای C2 | متوسط |
| 19، 20، 21 | WmiEvent | ‏persistence با WMI subscription | کم |
| 22 | DNSEvent | ‏DNS query به ازای process | زیاد |
| 23 | FileDelete | حذف فایل با آرشیو کردن نسخه‌ی حذف‌شده | زیاد و پرحجم |
| 24 | ClipboardChange | تغییر clipboard | خاموش مگر لازم |
| 25 | ProcessTampering | ‏process hollowing و herpaderping | کم |
| 26 | FileDeleteDetected | حذف فایل بدون آرشیو | متوسط |
| 27 | FileBlockExecutable | جلوگیری از نوشتن فایل اجرایی | کم |
| 28 | FileBlockShredding | جلوگیری از shred کردن فایل | کم |
| 29 | FileExecutableDetected | تشخیص ساخت فایل اجرایی (از Sysmon 15) | متوسط |
| 255 | Error | خطای داخلی Sysmon | کم، ولی نشانه‌ی سلامت |

دو چیز درباره‌ی Sysmon در خط لوله :

- ‏Sysmon فقط چیزی را ثبت می‌کند که config بخواهد. نبودن Event 10 برای LSASS ممکن است یعنی config آن را فیلتر کرده، نه این‌که اتفاقی نیفتاده.
- ‏Event 4 و 16 سلامت خود Sysmon‌اند. rule برایشان داشته باش.

نکته‌ی نسخه : Microsoft از فوریه‌ی 2026 یک Sysmon داخلی در Windows 11 را آزمایش کرده که پیش‌فرض خاموش است. طبق گزارش‌ها، قبل از فعال کردن آن باید Sysmon مستقل حذف شود. در lab این کتاب Sysmon مستقل BASE-01 می‌ماند. جزئیات در بخش 10.

### 2.11 Baseline ‏audit policy

‏audit policy تعیین می‌کند ویندوز اصلاً چه چیزی بنویسد.
پیش‌فرض ویندوز برای SOC کافی نیست. مثلاً Process Creation پیش‌فرض خاموش است.

اسکریپت‌های پیاده‌سازی از قبل در کتاب هستند :

- ‏`BASE-01/BASE-01-Set-AuditPolicy.ps1` : کلاینت و سرور عضو.
- ‏`BASE-03/BASE-03-Set-DCAuditPolicy.ps1` : تنظیم‌های مخصوص domain controller.

این فصل فقط منطق و راه بررسی را اضافه می‌کند :

| subcategory | کلاینت و سرور عضو | ‏DC | چرا |
|---|---|---|---|
| ‏Credential Validation | ‏Success، Failure | ‏Success، Failure | ‏4776. روی DC حجم بالا |
| ‏Kerberos Authentication Service | – | ‏Success، Failure | ‏4768، 4771 |
| ‏Kerberos Service Ticket Operations | – | ‏Success، Failure | 4769 |
| ‏Logon | ‏Success، Failure | ‏Success، Failure | 4624، 4625 |
| ‏Logoff | ‏Success | ‏Success | 4634 برای طول session |
| ‏Account Lockout | ‏Failure | ‏Failure | 4625 با کد قفل |
| ‏Special Logon | ‏Success | ‏Success | 4672 |
| ‏Process Creation | ‏Success | ‏Success | 4688، به‌علاوه‌ی command line |
| ‏User Account Management | ‏Success، Failure | ‏Success، Failure | ‏4720 تا 4726، 4740 |
| ‏Security Group Management | ‏Success | ‏Success | 4728، 4732، 4756 |
| ‏Audit Policy Change | ‏Success | ‏Success | 4719 |
| ‏Security System Extension | ‏Success | ‏Success | 4697 |
| ‏Other Object Access Events | ‏Success، Failure | ‏Success، Failure | ‏4698 تا 4702 |
| ‏Directory Service Changes | – | ‏Success | ‏5136، تغییر object در AD (L2-06) |

این جدول با جهت کلی توصیه‌ی Microsoft در صفحه‌ی Audit Policy Recommendations هم‌خوان است، ولی جدول‌های آن صفحه را خط به خط مقایسه نکرده‌ام (بخش 10).

سه نکته‌ی عملی :

- اگر audit policy هم با «basic» و هم با «advanced» تنظیم شود، نتیجه غیرقابل پیش‌بینی است. گزینه‌ی `Audit: Force audit policy subcategory settings` را روشن کن (BASE-01 این کار را می‌کند).
- ‏GPO برنده است. تغییر محلی با `auditpol` در refresh بعدی GPO برمی‌گردد. اول `gpresult /h` ببین.
- اندازه‌ی Security log پیش‌فرض کوچک است. اگر agent یک ساعت قطع باشد و log پر و بازنویسی شود، event‌ها برای همیشه رفته‌اند. روی DC حداقل چند صد مگابایت بگذار.

بررسی سریع روی هر host، در PowerShell با دسترسی admin :

```powershell
auditpol /get /category:* /r | ConvertFrom-Csv | Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' } | Select-Object Subcategory
```

خروجی فهرست subcategory‌های خاموش است.
اگر Logon یا Process Creation در آن باشد، این host برای SOC کور است.
روی ویندوز غیرانگلیسی، نام ستون‌ها ترجمه می‌شود. اسکریپت `L1-02-Test-WazuhWindowsSource.ps1` به همین دلیل با GUID کار می‌کند.

### 2.12 پایش سلامت log source

‏SIEM برای چیزی که نمی‌رسد alert نمی‌دهد.
سکوت را باید خودت به یک یافته تبدیل کنی.

سه روش، از ساده به دقیق :

1. ‏agent : Wazuh برای قطع شدن agent rule دارد (agent disconnected). ولی agent وصل با channel خالی را نمی‌گیرد.
2. ‏heartbeat : هر source در فاصله‌ی ثابت یک پیام شناخته‌شده بفرستد. MikroTik در این فصل هر 5 دقیقه `SIEM-HEARTBEAT` می‌فرستد و rule 101260 آن را با level 3 ثبت می‌کند.
3. ‏silence check : یک اسکریپت آخرین event هر source را از indexer می‌پرسد و با حداکثر سکوت مجاز مقایسه می‌کند : `L1-02-source-silence-check.py`.

یک قاعده که در بخش 5 و 6 دوباره می‌آید : سکوت یک source از نگاه مهاجم هم جذاب است.
‏audit policy خاموش (4719)، Security log پاک‌شده (1102)، Sysmon متوقف (Event 4)، agent متوقف. تکنیک‌های مرتبط در ATT&CK v20.1 : ‏T1562.002 برای خاموش کردن event logging، T1562.001 برای از کار انداختن ابزار امنیتی مثل Sysmon یا agent، و T1070.001 برای پاک کردن log ویندوز.
از v19 به بعد tactic قدیمی Defense Evasion دو تکه شده : Stealth با همان TA0005، و یک tactic تازه با TA0112 برای تضعیف دفاع.
این‌که هر کدام از این تکنیک‌ها دقیقاً زیر کدام tactic رفته را در این فصل روی سایت ATT&CK چک نکردم. حدس من این است که T1562 زیر TA0112 است، ولی قبل از map کردن rule، صفحه‌ی خود تکنیک را ببین (بخش 10).

## 3. SOC in Action

در این بخش دو منبع syslog را وارد Wazuh می‌کنیم، decoder و rule می‌نویسیم و تست می‌کنیم، دو کار عقب‌افتاده از L1-01 را می‌بندیم، و یک log source گم‌شده را قدم به قدم پیدا می‌کنیم.

### 3.1 توپولوژی

فقط ماشین‌هایی که این فصل استفاده می‌کند.
فرض این فصل : FW01 یک firewall ‏OPNsense است، لبه‌ی lab بین LAN و بیرون، با interface ‏LAN ‏`vtnet1` روی 10.10.10.2 و WAN ‏`vtnet0`.
این ماشین در L1-03 ساخته می‌شود و این فصل نام و آدرسش را تعیین می‌کند. نام interface‌ها به hypervisor بستگی دارد (`vtnet` در KVM و Proxmox، `em` یا `hn` در بقیه).

```mermaid
flowchart LR
  subgraph ATK["attacker segment 10.10.99.0/24"]
    K["attacker<br/>10.10.99.5"]
  end
  R["MikroTik<br/>10.10.10.1<br/>ether3 : attacker<br/>ether2 : LAN"]
  subgraph LAN["corp.internal 10.10.10.0/24"]
    FW["FW01 OPNsense<br/>LAN 10.10.10.2"]
    DC["DC01<br/>10.10.10.10<br/>agent 001"]
    W1["WS01<br/>10.10.10.21<br/>agent 002"]
    W2["WS02<br/>10.10.10.22<br/>agent 004<br/>WEF collector"]
    L["SRV-LNX01<br/>10.10.10.30<br/>agent 003"]
    WZ["Wazuh 4.14.11<br/>10.10.10.50<br/>manager، indexer، dashboard"]
  end
  K --> R
  R --> W1
  R --> FW
  R -. "syslog UDP 514" .-> WZ
  FW -. "syslog UDP 514" .-> WZ
  W1 -. "agent TCP 1514" .-> WZ
  W2 -. "agent TCP 1514" .-> WZ
  DC -. "agent TCP 1514" .-> WZ
  L -. "agent TCP 1514" .-> WZ
  W1 -. "WEF 5985، فقط بخش 3.8" .-> W2
  DC -. "NTP" .-> R
  DC -. "NTP" .-> FW
```

### 3.2 نقشه‌ی hop‌ها و ابزار هر hop

این جدول ستون فقرات کل فصل است.
در بخش 3.9 و سناریوی بخش 4 دقیقاً به همین ترتیب جلو می‌رویم.

| ‏hop | سؤال | کجا | دستور یا محل نگاه |
|---|---|---|---|
| 1. تولید | ‏event روی source نوشته شد؟ | ‏host یا تجهیز | ‏`Get-WinEvent`، `auditpol`، `/log print` در RouterOS، صفحه‌ی Log Files در OPNsense |
| 2. جمع‌آوری | ‏agent آن را می‌خواند یا تجهیز آن را می‌فرستد؟ | ‏host یا تجهیز | ‏`ossec.conf` و `shared\agent.conf` روی agent، `/system logging print` در RouterOS |
| 3. انتقال | به manager رسید؟ | ‏manager | ‏`tcpdump -ni any udp port 514 and host 10.10.10.1`، `agent_control -i 004` |
| 4. پذیرش | ‏remoted قبولش کرد؟ | ‏manager | ‏`allowed-ips`، `/var/ossec/var/run/wazuh-remoted.state`، archives اگر روشن است |
| 5. decode | ‏decoder درستی رویش نشست؟ | ‏manager | ‏`wazuh-logtest`، Phase 1 و 2 |
| 6. rule | کدام rule برنده شد و level چند است؟ | ‏manager | ‏`wazuh-logtest -v`، Phase 3 |
| 7. نوشتن alert | ‏level از آستانه بالاتر است و `no_log` ندارد؟ | ‏manager | ‏`log_alert_level` در ossec.conf، `alerts.json` |
| 8. indexing | به indexer رسید؟ | ‏manager و indexer | ‏`filebeat test output`، `_cat/indices`، دیسک |
| 9. نمایش | در dashboard پیدا می‌شود؟ | مرورگر | بازه‌ی زمانی، time zone، index pattern، فیلترهای پین‌شده |

اسکریپت `L1-02-pipeline-check.sh` ‏hop‌های 3 تا 8 را روی manager یکجا اجرا می‌کند.
اسکریپت `L1-02-Test-WazuhWindowsSource.ps1` ‏hop‌های 1 تا 3 را روی host ویندوز.

### 3.3 آماده‌سازی manager

همه‌ی دستورهای این بخش روی Wazuh manager ‏(10.10.10.50)، با کاربر root، در bash.
فرض : فایل‌های پوشه‌ی `L1-02/` را در `/root/L1-02/` کپی کرده‌ای.

اول از ossec.conf نسخه‌ی پشتیبان بگیر :

```bash
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-$(date +%F)
```

بلوک syslog را از `L1-02-wazuh-manager-ossec.xml` در `/var/ossec/etc/ossec.conf` اضافه کن.
خلاصه‌اش :

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <local_ip>10.10.10.50</local_ip>
  <allowed-ips>10.10.10.1</allowed-ips>
  <allowed-ips>10.10.10.2</allowed-ips>
</remote>
```

نکته‌ها :

- ‏`allowed-ips` اجباری است. طبق مستندات syslog در Wazuh، بدون آن تنظیم اثر نمی‌کند.
- این بلوک کنار بلوک `secure` ‏(1514) قرار می‌گیرد، نه به‌جایش.
- ‏`local_ip` اختیاری است. پیش‌فرض همه‌ی interface‌هاست.

نصب decoder و rule :

```bash
cp /root/L1-02/L1-02-wazuh-decoders.xml /var/ossec/etc/decoders/
cp /root/L1-02/L1-02-wazuh-rules.xml    /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/decoders/L1-02-wazuh-decoders.xml /var/ossec/etc/rules/L1-02-wazuh-rules.xml
chmod 660 /var/ossec/etc/decoders/L1-02-wazuh-decoders.xml /var/ossec/etc/rules/L1-02-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t
```

‏`wazuh-analysisd -t` پیکربندی و همه‌ی decoder و rule‌ها را load می‌کند و بدون اجرای سرویس خطا را چاپ می‌کند.
اگر خروجی خالی است و exit code صفر است، پیکربندی سالم است.
اگر خطای XML یا id تکراری داشته باشی، این‌جا می‌بینی، نه بعد از restart و down شدن manager.

باز کردن پورت روی firewall خود manager (اگر ufw فعال است) و restart :

```bash
ufw allow from 10.10.10.1 to any port 514 proto udp
ufw allow from 10.10.10.2 to any port 514 proto udp
systemctl restart wazuh-manager
ss -ulnp | grep ':514 '
```

خروجی مورد انتظار :

```text
UNCONN 0  0  10.10.10.50:514  0.0.0.0:*  users:(("wazuh-remoted",pid=2214,fd=11))
```

یعنی `wazuh-remoted` روی UDP 514 روی آدرس درست گوش می‌دهد.
اگر چیزی نیست، `tail -n 50 /var/ossec/logs/ossec.log` را ببین. خطای رایج : پورت را سرویس دیگری مثل rsyslog گرفته.
‏rsyslog روی Ubuntu به‌طور پیش‌فرض روی 514 گوش نمی‌دهد، مگر ماژول `imudp` در آن فعال شده باشد.

### 3.4 آشنایی با wazuh-logtest

‏wazuh-logtest یک event را دقیقاً از همان مسیر analysisd رد می‌کند، بدون این‌که alert واقعی بنویسد.
ابزار اصلی تو برای نوشتن و عیب‌یابی decoder و rule است.

اجرا روی manager :

```bash
/var/ossec/bin/wazuh-logtest
```

سوئیچ‌های مهم :

- ‏`-v` : همه‌ی rule‌هایی که امتحان شدند را نشان می‌دهد. برای فهمیدن «چرا rule من نخورد» حیاتی است.
- ‏`-q` : خروجی کوتاه‌تر.
- ‏`-U rule_id:level:decoder` : برای تست خودکار، اگر نتیجه با این سه مقدار جور نباشد exit code غیرصفر می‌دهد. این سوئیچ را از مستندات reference ‏wazuh-logtest به خاطر دارم و در 4.14.11 اجرا نکرده‌ام.

هر بار که logtest را باز می‌کنی یک session جدید با ruleset فعلی روی دیسک ساخته می‌شود.
یعنی برای تست rule جدید لازم نیست manager را restart کنی. فقط logtest را ببند و دوباره باز کن.
این رفتار مستند است، ولی اگر نتیجه با فایل جدیدت نمی‌خواند، اول همین را شک کن.

#### تست اول : خط MikroTik قبل از decoder این فصل

فرض کن فایل decoder را هنوز کپی نکرده‌ای.
این خط را از `L1-02-sample-logs.txt` بخش [A] paste کن :

```text
Dec 14 07:20:05 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac 08:00:27:5a:99:05, proto TCP (SYN), 10.10.99.5:40208->10.10.10.21:445, len 60
```

خروجی :

```text
**Phase 1: Completed pre-decoding.
	full event: 'Dec 14 07:20:05 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac 08:00:27:5a:99:05, proto TCP (SYN), 10.10.99.5:40208->10.10.10.21:445, len 60'
	timestamp: 'Dec 14 07:20:05'
	hostname: 'MikroTik'

**Phase 2: Completed decoding.
	No decoder matched.
```

خواندن خروجی :

- ‏Phase 1 ‏header را شناخت : زمان و hostname. ‏`program_name` ندارد، چون بعد از hostname یک tag به شکل `name:` یا `name[pid]:` نیامده. ‏MikroTik به‌جایش topic‌ها را می‌نویسد.
- ‏Phase 2 هیچ decoder ای پیدا نکرد. یعنی Phase 3 هم اجرا نمی‌شود، و این event در Wazuh فقط یک خط بی‌نام است که هیچ rule ای رویش نمی‌نشیند.
- این همان وضعیتی است که «log می‌رسد ولی alert نمی‌آید» را می‌سازد.

یک نکته‌ی نسخه : نمی‌دانم ruleset ‏4.14.11 یک decoder داخلی برای MikroTik دارد یا نه. در ruleset ‏Wazuh که دیده‌ام نبود. اگر Phase 2 در lab تو نام یک decoder داخلی را نشان داد، decoder این فصل را با همان مقایسه کن.

#### تست دوم : بعد از نصب decoder و rule

همان خط بعد از بخش 3.3 :

```text
**Phase 1: Completed pre-decoding.
	full event: 'Dec 14 07:20:05 MikroTik firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac 08:00:27:5a:99:05, proto TCP (SYN), 10.10.99.5:40208->10.10.10.21:445, len 60'
	timestamp: 'Dec 14 07:20:05'
	hostname: 'MikroTik'

**Phase 2: Completed decoding.
	name: 'mikrotik-fw'
	chain: 'forward'
	conn_state: 'new'
	dstip: '10.10.10.21'
	dstport: '445'
	in_if: 'ether3'
	out_if: 'ether2'
	proto_detail: 'SYN'
	protocol: 'TCP'
	srcip: '10.10.99.5'
	srcmac: '08:00:27:5a:99:05'
	srcport: '40208'

**Phase 3: Completed filtering (rules).
	id: '101201'
	level: '3'
	description: 'L1-02: MikroTik forward from attacker segment 10.10.99.5:40208 -> 10.10.10.21:445 TCP'
	groups: '['local', 'l102', 'mikrotik', 'firewall', 'lab_only']'
	firedtimes: '1'
	mail: 'False'
**Alert to be generated.
```

خواندن خروجی :

- ‏`name: 'mikrotik-fw'` : ‏decoder ما برنده شد.
- فیلدها : `srcip`، `dstip`، `srcport`، `dstport` و `protocol` فیلد ثابت‌اند و در alert زیر `data.srcip` و مانند آن می‌آیند. بقیه پویا هستند و زیر `data.chain`، `data.in_if` و مانند آن.
- ‏`id: '101201'` با level 3 : به آستانه‌ی alert رسید.
- ‏`**Alert to be generated.` : این event در محیط واقعی در alerts.json نوشته می‌شد.
- ‏`firedtimes` در logtest مال همین session است، نه آمار manager.

#### تست سوم : `-v` برای دیدن مسیر rule

```bash
/var/ossec/bin/wazuh-logtest -v
```

همان خط، فقط بخش Phase 3 :

```text
**Phase 3: Completed filtering (rules).
	Trying rule: 1 - Generic template for all syslog rules.
		*Rule 1 matched
		*Trying child rules
	Trying rule: 101200 - L1-02: MikroTik firewall log entry (grouping rule)
		*Rule 101200 matched
		*Trying child rules
	Trying rule: 101201 - L1-02: MikroTik forward from attacker segment $(srcip):$(srcport) -> $(dstip):$(dstport) $(protocol)
		*Rule 101201 matched
		*Trying child rules
	Trying rule: 101202 - L1-02: possible port scan from $(srcip) through MikroTik (15 ports in 60 s)
```

خروجی واقعی خیلی بلندتر است، چون صدها rule ریشه امتحان می‌شوند. این‌جا خلاصه شده.
شکل دقیق خط‌ها (مثلاً نام rule ‏1) را از حافظه نوشته‌ام. منطق همین است : از ریشه پایین می‌رود و می‌گوید کجا خورد و کجا نخورد.
‏101202 یک rule همبستگی است و با یک event نمی‌خورد. برای تستش باید چند event در همان session بفرستی.

### 3.5 ورود log از MikroTik

#### گام 1 : تنظیم router

روی MikroTik ‏(10.10.10.1)، در terminal ‏RouterOS ‏(WinBox، New Terminal، یا SSH از LAN) فایل `L1-02-mikrotik-logging.rsc` را اجرا کن :

```text
/import file-name=L1-02-mikrotik-logging.rsc
```

قبلش فایل را با WinBox در Files آپلود کن.
کاری که فایل می‌کند :

| بخش | دستور | چرا |
|---|---|---|
| ساعت | `/system clock set time-zone-name=UTC` و NTP به 10.10.10.10 | ‏BSD syslog زمان بدون time zone می‌دهد. پس ساعت فرستنده باید UTC باشد |
| ‏action | `/system logging action add name=wazuh target=remote remote=10.10.10.50 remote-port=514 remote-log-format=syslog syslog-time-format=bsd-syslog syslog-facility=local5` | بدون `remote-log-format=syslog`، ‏RouterOS هیچ header ای نمی‌فرستد (بخش [E] فایل نمونه) |
| ‏topic‌ها | ‏`firewall`، `account`، `critical`، `script` | ‏log فایروال، logon موفق، logon ناموفق، heartbeat |
| ‏rule فایروال | ‏`chain=forward in-interface=ether3 out-interface=ether2 connection-state=new action=log log-prefix="ATK-SEG" place-before=0` | فقط log می‌کند و به rule بعدی می‌رود. چیزی باز یا بسته نمی‌کند |
| ‏heartbeat | ‏scheduler هر 5 دقیقه `:log info "SIEM-HEARTBEAT src=MikroTik seq=N"` | برای پایش سکوت در بخش 3.10 |

نکته‌ی نسخه : پارامتر `remote-log-format` در مستندات RouterOS 7.25 هست، با مقدارهای `default`، `syslog` و `cef`. مقدار `cef` در 7.18 اضافه شد.
در نسخه‌های قدیمی‌تر 7.x معادلش `bsd-syslog=yes` بود. اول با `/system logging action print detail` ببین router تو کدام را دارد.
مستندات MikroTik برای وقتی که ساعت router و سرور در دو منطقه‌اند `syslog-time-format=iso8601` را توصیه می‌کند. در lab ما همه UTC‌اند، پس BSD کافی است. اگر iso8601 را انتخاب کردی، اول با wazuh-logtest ببین Phase 1 آن را می‌شناسد.
طبق همان مستندات، syslog در RouterOS همیشه روی UDP است و TCP و TLS فقط با فرمت CEF کار می‌کنند.

تأیید روی router :

```text
/system logging action print detail where name=wazuh
/system logging print where action=wazuh
/ip firewall filter print stats where comment~"L1-02"
/log print where message~"SIEM-HEARTBEAT"
```

در خروجی دوم باید چهار سطر با topic‌های بالا ببینی.
در خروجی سوم ستون packets بعد از هر اتصال از attacker segment بالا می‌رود.

#### گام 2 : آیا بسته‌ها می‌رسند؟

روی manager :

```bash
tcpdump -ni any -c 3 -A 'udp port 514 and host 10.10.10.1'
```

خروجی نمونه :

```text
07:35:00.004113 ens18 In  IP 10.10.10.1.51022 > 10.10.10.50.514: SYSLOG local5.info, length: 66
E..^..@.@......
<174>Dec 14 07:35:00 MikroTik script,info SIEM-HEARTBEAT src=MikroTik seq=87
```

‏`<174>` یعنی local5.info، همان چیزی که تنظیم کردیم.
اگر این‌جا هیچ نیست، مشکل در router یا مسیر شبکه است و هیچ تغییری در Wazuh کمکی نمی‌کند.

#### گام 3 : شبیه‌سازی

این شبیه‌سازی فقط در lab ایزوله‌ی خودت اجرا می‌شود.
روی هیچ شبکه‌ای بدون مجوز کتبی scan یا حدس password اجرا نکن.
قبل از شروع از router و WS01 snapshot بگیر.

‏scan، روی ماشین attacker ‏(10.10.99.5)، در bash با root :

```bash
nmap -sS -Pn -n -p 20-60,135,139,445,3389,5985 10.10.10.21
```

پارامترها : `-sS` یعنی SYN scan، `-Pn` یعنی ping نکن و فرض کن host زنده است، `-n` یعنی DNS نپرس، `-p` فهرست پورت‌ها (46 پورت).
روی MikroTik هر SYN جدید از ether3 به ether2 یک خط log می‌سازد.
‏rule ‏101202 بعد از 15 پورت مقصد متفاوت از یک منبع در 60 ثانیه fire می‌شود.

حدس password روی SSH خود router، با یک حساب lab که فقط برای همین تمرین می‌سازی.
روی router :

```text
/user add name=labtest group=read password="Lab-Only-2026!" comment="L1-02 exercise, delete after"
```

فرض lab : سرویس SSH ‏router از ether3 قابل دسترس است. در شبکه‌ی واقعی نباید باشد.
روی attacker :

```bash
for i in 1 2 3 4 5; do
  sshpass -p "Wrong-$i" ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o PubkeyAuthentication=no labtest@10.10.10.1 exit
  sleep 7
done
sshpass -p 'Lab-Only-2026!' ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o PubkeyAuthentication=no labtest@10.10.10.1 '/system identity print'
```

‏`sshpass -p` ‏password را به ssh می‌دهد. فقط در lab، چون password در process list و history دیده می‌شود.
بعد از تمرین، روی router : `/user remove [find name=labtest]`.

#### گام 4 : alert‌ها

در dashboard، Threat Hunting، تب Events، بازه‌ی 07:15 تا 07:40 UTC روز 14 دسامبر 2026، با DQL :

```text
rule.groups:l102 and location:10.10.10.1 and rule.level >= 5
```

نتیجه :

```text
time (UTC)            rule    level  description
2026-12-14 07:20:06   101202  10     L1-02: possible port scan from 10.10.99.5 through MikroTik (15 ports in 60 s)
2026-12-14 07:31:02   101205  5      L1-02: MikroTik login failure for labtest from 10.10.99.5 via ssh
...                   101205  5      (چهار سطر دیگر، 07:31:09 تا 07:31:30)
2026-12-14 07:31:30   101206  10     L1-02: MikroTik brute force from 10.10.99.5 (5 failures in 120 s)
2026-12-14 07:31:40   101208  12     L1-02: MikroTik login success for labtest from 10.10.99.5 after brute force
```

چرا 101209 ‏(login از attacker segment) نیامد، در حالی که شرطش درست است؟
چون 101208 و 101209 هر دو فرزند 101207 هستند و 101208 زودتر تعریف شده. اولین فرزند منطبق برنده است.
این‌جا مشکلی نیست، چون 101208 شدیدتر است. ولی همین قاعده در سناریوی بخش 4 یک alert را کامل می‌کشد.

‏alert ‏101208 به شکل JSON (در dashboard سطر را باز کن، تب JSON) :

```json
{
  "timestamp": "2026-12-14T07:31:40.512+0000",
  "rule": {
    "level": 12,
    "description": "L1-02: MikroTik login success for labtest from 10.10.99.5 after brute force",
    "id": "101208",
    "mitre": { "id": ["T1110.001", "T1078"] },
    "firedtimes": 1,
    "groups": ["local", "l102", "mikrotik", "authentication"]
  },
  "agent": { "id": "000", "name": "wazuh" },
  "manager": { "name": "wazuh" },
  "id": "1797233500.3318842",
  "full_log": "Dec 14 07:31:40 MikroTik system,info,account user labtest logged in from 10.10.99.5 via ssh",
  "predecoder": { "hostname": "MikroTik", "timestamp": "Dec 14 07:31:40" },
  "decoder": { "name": "mikrotik-login-ok" },
  "data": { "srcip": "10.10.99.5", "dstuser": "labtest", "login_service": "ssh" },
  "location": "10.10.10.1"
}
```

| فیلد | مقدار | یعنی چه | نکته |
|---|---|---|---|
| `timestamp` | 07:31:40.512+0000 | زمان پردازش در manager | ‏dashboard بر اساس همین مرتب می‌کند |
| `predecoder.timestamp` | ‏Dec 14 07:31:40 | زمانی که router نوشته | بدون سال و zone. اختلافش با `timestamp` باید زیر یک ثانیه باشد. اختلاف 3.5 ساعت یعنی ساعت router روی تهران است |
| ‏`agent.id` و `agent.name` | ‏000، wazuh | خود manager | همه‌ی syslog‌ها «از manager» می‌آیند. برای فهمیدن منبع، `location` را ببین، نه `agent.name` |
| `location` | 10.10.10.1 | ‏IP فرستنده‌ی بسته | قابل اعتمادتر از `predecoder.hostname`، که فرستنده خودش می‌نویسد |
| `predecoder.hostname` | MikroTik | ‏identity ‏router | اگر identity را عوض نکرده باشی، همه‌ی MikroTik‌ها `MikroTik` هستند. یک identity یکتا بگذار |
| `decoder.name` | mikrotik-login-ok | ‏decoder این فصل | – |
| `data.srcip` | 10.10.99.5 | فیلد ثابت | با `same_srcip` همبسته شد |
| `data.dstuser` | labtest | حسابی که وارد شد | در ticket نام حساب را بنویس، password را هرگز |
| `rule.mitre.id` | ‏T1110.001، T1078 | ‏map به ATT&CK | ‏Wazuh نام tactic را از پایگاه ATT&CK داخلی خودش اضافه می‌کند، که ممکن است از v20.1 قدیمی‌تر باشد (بخش 10) |

در L1-01، `agent.name` برای event‌های ویندوز معنی host را داشت.
این‌جا ندارد. یکی از رایج‌ترین خطاهای query برای syslog همین است.

### 3.6 ورود log از firewall ‏(FW01)

#### گام 1 : تنظیم OPNsense

در رابط وب FW01 ‏(https://10.10.10.2) :

1. ساعت : System، Settings، General. ‏Timezone را `Etc/UTC` بگذار. در Services، Network Time، سرور 10.10.10.10 را اضافه کن.
2. ‏log پیش‌فرض block : در Firewall، Settings، Advanced (یا Firewall، Log Files، Settings بسته به نسخه) گزینه‌ی log کردن default block را روشن نگه دار. نام دقیق منو بین نسخه‌ها جابه‌جا شده.
3. مقصد remote : System، Settings، Logging، تب Remote، یک target جدید :

| فیلد | مقدار | چرا |
|---|---|---|
| ‏Transport | ‏UDP(4) | ‏listener ما UDP است |
| ‏Applications | ‏filter (filterlog) | فقط log فایروال. بقیه را بعداً با decoder خودشان اضافه کن |
| ‏Levels | ‏info و بالاتر | ‏filterlog در سطح info است |
| ‏Hostname | 10.10.10.50 | – |
| ‏Port | 514 | – |
| ‏RFC5424 | خاموش | ‏decoder داخلی pf روی فرمت BSD نوشته شده. با RFC 5424 اول با logtest تست کن |
| ‏Description | ‏L1-02 Wazuh | – |

یک گزارش انجمن OPNsense نشان می‌دهد که از 2024 فرمت log محلی filterlog به header شبیه RFC 5424 رفته، ولی بخش CSV همان است. برای ارسال remote، همان checkbox تعیین‌کننده است. منبع این ادعا رسمی نیست (بخش 10).

#### گام 2 : یک خط filterlog را بشناس

از `L1-02-sample-logs.txt` بخش [D] :

```text
Dec  9 08:40:05 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,64,41522,0,DF,6,tcp,60,10.10.99.5,10.10.10.2,49822,3389,0,S,3189024411,,64240,,mss;sackOK;TS;nop;wscale
```

این خط از سناریوی بخش 4 است (چهارشنبه 9 دسامبر). در فایل نمونه زمانش 12:10:05 است، چون آن روز ساعت FW01 روی تهران مانده بود. این‌جا با ساعت درست UTC نوشته شده.
‏BSD syslog روز یک‌رقمی را با یک فاصله‌ی اضافه پر می‌کند : `Dec  9`. ‏regex ای که فقط یک فاصله فرض کند، نُه روز اول هر ماه می‌شکند.

ستون‌های مهم، به ترتیب (طبق مستند Raw Filter Log Format در Netgate، که OPNsense همان را استفاده می‌کند) :

| ستون | مقدار | یعنی چه |
|---|---|---|
| 1 ‏rule number | 5 | شماره‌ی rule در ruleset ‏pf |
| 4 ‏tracker | ‏02f4...c131 | شناسه‌ی پایدار rule. در OPNsense یک hash است. با آن rule را در GUI پیدا می‌کنی |
| 5 ‏interface | vtnet1 | ‏LAN در این lab |
| 6 ‏reason | match | ‏packet با یک rule جور شد |
| 7 ‏action | block | – |
| 8 ‏direction | in | ورودی به interface |
| 9 ‏ip version | 4 | – |
| 17 ‏protocol | tcp | – |
| 19 و 20 | ‏10.10.99.5 و 10.10.10.2 | مبدأ و مقصد |
| 21 و 22 | ‏49822 و 3389 | پورت مبدأ و مقصد |
| 24 ‏tcp flags | S | ‏SYN، یعنی تلاش برای اتصال جدید |

چرا 10.10.99.5 به 10.10.10.2 روی 3389؟
‏attacker از MikroTik به LAN می‌رسد و interface ‏LAN ‏FW01 را scan می‌کند. rule پیش‌فرض LAN در OPNsense فقط از «LAN net» اجازه می‌دهد، و anti-lockout فقط پورت‌های مدیریت. پس بقیه block و log می‌شوند.

#### گام 3 : logtest

```text
**Phase 1: Completed pre-decoding.
	full event: 'Dec  9 08:40:05 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,...'
	timestamp: 'Dec  9 08:40:05'
	hostname: 'FW01.corp.internal'
	program_name: 'filterlog'

**Phase 2: Completed decoding.
	name: 'pf'
	action: 'block'
	dstip: '10.10.10.2'
	dstport: '3389'
	protocol: 'tcp'
	srcip: '10.10.99.5'
	srcport: '49822'
```

این‌جا `program_name` پیدا شد، چون `filterlog[51234]:` یک tag استاندارد است.
‏decoder داخلی `pf` از روی همین program_name انتخاب شد.
فهرست دقیق فیلدهایی که decoder ‏pf در 4.14.11 بیرون می‌کشد را در lab خودت با همین خروجی چک کن. من فهرست بالا را از روی رفتار رایج نوشته‌ام.
‏Phase 3 را عمداً این‌جا نشان نمی‌دهم. سناریوی بخش 4 درباره‌ی همان است.

تمرین کوچک : خط RFC 5424 در پایان بخش [D] فایل نمونه را هم در logtest بده.
اگر Phase 1 ‏`program_name: 'filterlog'` را نشان داد، decoder ‏pf کار می‌کند. اگر نه، یا checkbox ‏RFC5424 را خاموش کن یا decoder جدا بنویس.

### 3.7 نوشتن decoder و rule سفارشی

#### 3.7.1 روش کار

```mermaid
flowchart LR
  S["5 تا 10 خط واقعی<br/>از tcpdump یا archives"] --> R["regex را جدا تست کن<br/>regex101 با PCRE2، یا Python"]
  R --> D["decoder"] --> T1["wazuh-logtest<br/>Phase 2"]
  T1 --> RU["rule"] --> T2["wazuh-logtest -v<br/>Phase 3"]
  T2 --> C["wazuh-analysisd -t"] --> RS["restart"] --> G["event واقعی بساز"] --> DB["dashboard"]
  T1 -.->|"اشتباه"| D
  T2 -.->|"اشتباه"| RU
```

دو قاعده :

- با log واقعی شروع کن، نه با مثالی که در اینترنت دیدی. فرمت بین نسخه‌ها و تنظیم‌ها فرق می‌کند (مثل `remote-log-format`).
- هم خط مثبت تست کن، هم خط منفی. decoder ای که هر خطی را بگیرد از decoder ای که هیچ را نگیرد خطرناک‌تر است.

نکته‌ی محرمانگی : log واقعی مشتری را در سایت‌های عمومی تست regex ‏paste نکن. IP و نام کاربر را با مقدار ساختگی عوض کن، یا regex را محلی با Python تست کن (BASE-04).

#### 3.7.2 decoder ‏MikroTik، خط به خط

فایل : `L1-02-wazuh-decoders.xml`.

```xml
<decoder name="mikrotik-fw">
  <prematch type="pcre2">(?:forward|input|output|srcnat|dstnat|prerouting|postrouting): in:\S+ out:</prematch>
  <regex type="pcre2">(forward|input|output|srcnat|dstnat|prerouting|postrouting): in:(\S+) out:([^,]+),(?: connection-state:([^\s,]+))?(?: src-mac ([0-9a-fA-F:]{17}),)? proto (\w+)(?: \(([^)]*)\))?, ([0-9.]+)(?::(\d+))?->([0-9.]+)(?::(\d+))?</regex>
  <order>chain, in_if, out_if, conn_state, srcmac, protocol, proto_detail, srcip, srcport, dstip, dstport</order>
</decoder>
```

| بخش | چه می‌گیرد | چرا این شکل |
|---|---|---|
| `prematch` | نام chain و بعد `: in:` | این متن همیشه در بدنه‌ی log فایروال RouterOS هست، صرف‌نظر از log-prefix |
| ‏عدم استفاده از `program_name` | – | ‏MikroTik ‏tag استاندارد ندارد (تست اول بخش 3.4). decoder باید روی بدنه تکیه کند |
| ‏`(?: connection-state:...)?` | ‏new، established | فقط وقتی rule ‏`connection-state` داشته باشد در log می‌آید |
| ‏`(?: src-mac ...)?` | ‏MAC مبدأ | روی interface ‏ethernet هست، روی tunnel نیست |
| ‏`(?: \(([^)]*)\))?` | ‏`SYN` یا `type 8, code 0` | جزئیات protocol. برای ICMP پورت نداریم |
| ‏`(?::(\d+))?` | پورت | برای ICMP نیست، پس اختیاری |

یک محدودیت : این regex فقط IPv4 را می‌گیرد. اگر IPv6 در شبکه داری، یک decoder جدا بنویس. یکی کردنشان regex را ناخوانا می‌کند.
یک نکته‌ی نامطمئن : رفتار Wazuh با گروه اختیاری‌ای که match نشده (مثلاً پورت در ICMP) را روی 4.14.11 تست نکرده‌ام. خط ICMP در بخش [A] فایل نمونه را در logtest بده و ببین `srcport` خالی می‌آید یا اصلاً نمی‌آید.

#### 3.7.3 rule‌های MikroTik

فایل : `L1-02-wazuh-rules.xml`، گروه `mikrotik`.

```mermaid
flowchart TB
  A["101200 level 0<br/>decoded_as mikrotik-fw"] --> B["101201 level 3<br/>forward از 10.10.99.0/24"]
  B -.->|"if_matched_sid<br/>15 پورت متفاوت در 60 ثانیه"| C["101202 level 10<br/>port scan<br/>T1046"]
  D["101205 level 5<br/>login failure"] -.->|"5 در 120 ثانیه<br/>same_srcip"| E["101206 level 10<br/>brute force<br/>T1110.001"]
  F["101207 level 3<br/>login success"] --> G["101208 level 12<br/>success بعد از 101206<br/>same_srcip، 600 ثانیه"]
  F --> H["101209 level 12<br/>login از attacker segment"]
  E -.-> G
```

انتخاب‌های طراحی :

- ‏101200 ‏level صفر دارد. کارش فقط گروه‌بندی است تا بقیه به آن وصل شوند.
- ‏101201 در lab ‏level 3 دارد تا هر اتصال از attacker segment دیده شود. در محیط مشتری این rule حجم زیادی می‌سازد. آن‌جا level را صفر کن و فقط rule همبستگی را نگه دار. گروه `lab_only` برای همین است.
- ‏`ignore="120"` روی 101202 : بعد از fire، دو دقیقه سکوت. بدون آن یک scan هزار پورتی ده‌ها alert تکراری می‌سازد.
- ‏101208 ‏frequency ندارد. ‏`if_matched_sid` به‌تنهایی یعنی «یک بار در timeframe کافی است».

#### 3.7.4 بستن کار عقب‌افتاده‌ی L1-01 : موفقیت بعد از شکست روی ویندوز

در L1-01 بخش 3.4 کلید پرونده یک 4624 با level 3 بود که هیچ‌کس ندید.
درخواست tuning همان ticket این بود : «correlation rule: successful logon after 60204 from the same source».

```xml
<rule id="101210" level="12" timeframe="300">
  <if_group>authentication_success</if_group>
  <if_matched_sid>60204</if_matched_sid>
  <field name="win.system.eventID">^4624$</field>
  <field name="win.eventdata.logonType">^(3|10)$</field>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>L1-02: successful logon for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress) after multiple failures (60204)</description>
  <mitre><id>T1110.001</id><id>T1078.002</id></mitre>
</rule>
```

| خط | منطق |
|---|---|
| `if_group authentication_success` | فرزند rule‌های logon موفق، از جمله 60106 |
| `if_matched_sid 60204` | در 300 ثانیه‌ی گذشته 60204 (چند شکست) fire شده باشد |
| ‏`field eventID 4624` و `logonType 3 یا 10` | فقط logon شبکه و RDP. logon پای کنسول از همان کاربر بعد از چند اشتباه تایپ، BTP رایج است |
| `same_field win.eventdata.ipAddress` | ‏IP مبدأ موفقیت همان IP شکست‌ها باشد |

چرا rule داخلی 40112 ‏(«چند شکست و بعد موفقیت») این کار را نکرد؟
آن rule روی `same_source_ip` کار می‌کند، یعنی فیلد ثابت `srcip`.
‏event‌های eventchannel آدرس را در `win.eventdata.ipAddress` دارند، نه در `srcip`.
این توضیح را از رفتار رایج نوشته‌ام و روی 4.14.11 با logtest ثابت نکرده‌ام (بخش 10). همین تست زیر جوابش را می‌دهد.

تست با پرونده‌ی L1-01 : event‌های eventchannel را نمی‌شود درست در CLI ‏logtest داد، چون CLI آن‌ها را با فرمت پیش‌فرض می‌فرستد، نه با `log_format` برابر `eventchannel`.
راه درست API ‏logtest است. احراز هویت API را در BASE-04 دیدی.
روی manager، در bash :

```bash
TOKEN=$(curl -sk -u wazuh-wui:'<password>' -X POST "https://10.10.10.50:55000/security/user/authenticate?raw=true")
EV=$(sed -n '/^{"win".*"eventID":"4625"/p' /root/L1-02/L1-02-sample-logs.txt | head -n1)
for i in 1 2 3 4 5 6 7 8; do
  jq -n --arg e "$EV" --arg t "${SESSION:-}" '{event:$e, log_format:"eventchannel", location:"EventChannel"} + (if $t=="" then {} else {token:$t} end)' > /tmp/lt.json
  OUT=$(curl -sk -X PUT "https://10.10.10.50:55000/logtest" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @/tmp/lt.json)
  SESSION=$(echo "$OUT" | jq -r '.data.token')
  echo "$OUT" | jq -c '{n:'"$i"', rule:.data.output.rule.id, level:.data.output.rule.level}'
done
```

بعد همان حلقه را یک بار با خط 4624 تکرار کن، با همان `SESSION`.
خروجی مورد انتظار :

```text
{"n":1,"rule":"60122","level":5}
...
{"n":8,"rule":"60204","level":10}
{"n":9,"rule":"101210","level":12}
```

نکته‌ها :

- ‏`token` در بدنه همان session ‏logtest است. بدون آن هر درخواست session تازه است و rule همبستگی هیچ‌وقت نمی‌خورد. تازه‌کار همین‌جا گیر می‌کند.
- شماره‌ی rule شکست تکی (این‌جا 60122) را از حافظه نوشته‌ام. هر چه lab نشان داد، همان درست است.
- پنجره‌ی زمانی همبستگی با زمان رسیدن event به analysisd شمرده می‌شود، نه با `systemTime` داخل event. به همین دلیل یک replay سریع event‌های 7 دسامبر امروز هم correlate می‌شود. همین رفتار یعنی event‌هایی که با تأخیر زیاد می‌رسند (agent قطع بوده) ممکن است بی‌دلیل همبسته شوند یا نشوند. این رفتار را با دانش کلی موتور Wazuh نوشته‌ام و در بخش 10 علامت زده‌ام.
- ‏password ‏API را در فایل اسکریپت نگذار. `history -d` یا متغیر محیطی.

#### 3.7.5 بستن کار عقب‌افتاده‌ی دوم : rule ‏mimikatz

در L1-01 بخش 3.5، ‏alert ‏A2 یک FP بود : rule روی کلمه‌ی `mimikatz` در command line ‏notepad زده بود.
اصلاح، در همان فایل rule :

| rule | منطق | چرا بهتر است |
|---|---|---|
| 101220 | ‏`originalFileName` برابر `mimikatz.exe` | نام داخل PE header است. rename کردن فایل آن را عوض نمی‌کند |
| 101221 | ‏command line با الگوی `module::command` مثل `sekurlsa::logonpasswords`، به شرطی که image ویرایشگر متن نباشد | ‏syntax خود ابزار را می‌گیرد، حتی اگر binary اسم دیگری داشته باشد |

تست FP قدیمی : event بخش [G] فایل نمونه را با همان روش API و `log_format` ‏eventchannel بده.
نتیجه‌ی مورد انتظار : rule ‏61603 با level 0. هیچ alert ای.
یعنی notepad دیگر به‌عنوان mimikatz گزارش نمی‌شود.

حد این اصلاح را هم بدان :
‏mimikatz با `OriginalFileName` دست‌کاری‌شده یا اجرا در حافظه، از هر دو rule رد می‌شود.
‏detection محکم‌تر روی رفتار است : Sysmon 10 با `TargetImage` برابر `lsass.exe` و `GrantedAccess` مشکوک. این در L1-07 و L2-06 می‌آید.
یک پیام مهم‌تر هم در کامنت فایل rule هست : rule‌های داخلی Sysmon در Wazuh (فایل `0800-sysmon_id_1.xml`) هم به همین event وصل‌اند. اگر یکی از آن‌ها زودتر بخورد، 101220 امتحان نمی‌شود. با `-v` چک کن.

شبیه‌سازی مثبت با خود mimikatz در این فصل انجام نمی‌شود. تست مثبت با Atomic Red Team برای T1003.001 در L3-03 می‌آید، در lab ایزوله و با snapshot.

### 3.8 تمرین جانبی : Windows Event Forwarding

هدف : دیدن WEF و تله‌اش در Wazuh. خط لوله‌ی اصلی lab بعد از این تمرین همان agent می‌ماند.
فرض lab : collector روی WS02 است، چون lab سرور اضافه ندارد. در محیط واقعی collector یک سرور عضو اختصاصی است، نه DC و نه ایستگاه کاربر.

روی WS02، در PowerShell با دسترسی admin :

```powershell
wecutil qc /q
New-Item -ItemType Directory -Force C:\Tools\L1-02 | Out-Null
# L1-02-wef-subscription.xml را در C:\Tools\L1-02 کپی کن
wecutil cs C:\Tools\L1-02\L1-02-wef-subscription.xml
wecutil gs L1-02-Security-Baseline
```

‏`wecutil qc` سرویس Windows Event Collector را راه می‌اندازد و WinRM را آماده می‌کند.
‏`wecutil cs` ‏subscription را از فایل می‌سازد. `gs` تنظیمش را نشان می‌دهد.

روی source‌ها، با GPO لینک‌شده به OU ‏WS01 ‏(و اگر خواستی DC01) :

```text
Computer Configuration > Policies > Administrative Templates > Windows Components > Event Forwarding
  Configure target Subscription Manager : Enabled
    Server=http://WS02.corp.internal:5985/wsman/SubscriptionManager/WEC,Refresh=60
```

و روی هر source، برای Security log، در PowerShell با دسترسی admin :

```powershell
Add-LocalGroupMember -Group 'Event Log Readers' -Member 'NT AUTHORITY\NETWORK SERVICE'
gpupdate /force
```

روی DC، گروه `Event Log Readers` یک گروه builtin دامنه است و برای همه‌ی DC‌ها اعمال می‌شود. آن‌جا از `net localgroup "Event Log Readers" "NT AUTHORITY\NETWORK SERVICE" /add` استفاده کن.
بعد از تغییر عضویت، سرویس WinRM روی source را restart کن، یا host را reboot کن، تا token سرویس عضویت جدید را بگیرد.

تأیید روی WS02 :

```powershell
wecutil gr L1-02-Security-Baseline
Get-WinEvent -LogName ForwardedEvents -MaxEvents 5 | Select-Object TimeCreated, Id, MachineName
```

در خروجی `gr` هر source با `RunTimeStatus` برابر `Active` باید دیده شود.
در خروجی دوم ستون `MachineName` باید `WS01.corp.internal` باشد.

سمت Wazuh : فایل `L1-02-wazuh-agent-wef-collector.xml` را طبق کامنت بالای فایل در group ‏`wef-collector` بگذار و WS02 را با **append** به آن group اضافه کن، نه با جایگزینی.
بعد در Threat Hunting :

```text
agent.name:WS02 and data.win.system.computer:WS01.corp.internal
```

همین‌جا تله را می‌بینی : `agent.name` ‏WS02 است ولی event مال WS01 است.
و تله‌ی دوم : WS01 خودش agent دارد. هر event اکنون دو بار در Wazuh است، یک بار از agent ‏WS01 و یک بار از WS02. rule‌های frequency دو برابر می‌شمارند.
بعد از تمرین subscription را غیرفعال کن : `wecutil ss L1-02-Security-Baseline /e:false`.

### 3.9 عیب‌یابی یک log source گم‌شده، قدم به قدم

#### وضعیت

دوشنبه 14 دسامبر 2026، ساعت 08:10Z ‏(11:40 تهران).
‏`s.karimi`، تحلیل‌گر شیفت صبح، اسکریپت سکوت را روی SRV-LNX01 اجرا می‌کند :

```bash
python3 L1-02-source-silence-check.py --insecure
```

```text
source                 state   detail
DC01 agent             OK      last 2026-12-14 08:09:31Z, 0 min ago
WS01 agent             OK      last 2026-12-14 08:07:12Z, 2 min ago
WS02 agent             OK      last 2026-12-14 08:08:55Z, 1 min ago
WS02 Sysmon            SILENT  last 2026-12-11 16:02:44Z, 3787 min ago (max 60)
SRV-LNX01 agent        OK      last 2026-12-14 08:05:40Z, 4 min ago
MikroTik heartbeat     OK      last 2026-12-14 08:05:00Z, 4 min ago
FW01 syslog            OK      last 2026-12-14 08:09:58Z, 0 min ago
```

‏agent ‏WS02 زنده است ولی از Sysmon همان host حدود 63 ساعت هیچ چیزی نرسیده.
جمعه 11 دسامبر بعدازظهر تا الان.

#### قدم 1 : مسئله را دقیق تعریف کن

قبل از هر چیز، دقیقاً چه چیزی گم شده؟
در Threat Hunting، بازه‌ی 7 روز :

```text
agent.name:WS02 and rule.groups:sysmon
```

آخرین event : 2026-12-11 16:02:44Z.

```text
agent.name:WS02 and data.win.system.channel:Security
```

‏event‌ها تا همین الان می‌آیند.
نتیجه : اتصال agent، کلید و شبکه سالم‌اند. مشکل مخصوص یک channel است.
این قدم ده‌ها احتمال را حذف می‌کند : firewall، client.keys، DNS و manager.

#### قدم 2 : روی host، آیا event نوشته می‌شود؟

روی WS02، در PowerShell با دسترسی admin :

```powershell
.\L1-02-Test-WazuhWindowsSource.ps1
```

خلاصه‌ی خروجی :

```text
Step         Check                                                   Status Detail
----         -----                                                   ------ ------
1 written    audit: Logon                                            OK     now: Success and Failure | baseline: Success and Failure
1 written    Sysmon service                                          OK     Sysmon64 is Running
1 written    newest event in Microsoft-Windows-Sysmon/Operational    OK     2026-12-14 08:09:02Z (id 3, 1 min ago)
1 written    newest event in Security                                OK     2026-12-14 08:09:40Z (id 4624, 0 min ago)
2 configured localfile for Security                                  OK     present
2 configured localfile for Microsoft-Windows-Sysmon/Operational      FAIL   not in ossec.conf nor shared\agent.conf: check the agent groups on the manager
2 configured localfile for Microsoft-Windows-PowerShell/Operational  FAIL   not in ossec.conf nor shared\agent.conf: check the agent groups on the manager
3 shipped    WazuhSvc                                                OK     Running
3 shipped    TCP 1514 to 10.10.10.50                                 OK     TcpTestSucceeded = True
4 clock      offset to DC01.corp.internal                            OK     0.0021 s (Kerberos tolerance is 5 min by default; timelines need < 2 s)

Host WS02: 2 FAIL, 0 WARN. The first FAIL in step order is where the pipeline breaks.
```

‏hop ‏1 سالم است : Sysmon می‌نویسد.
‏hop ‏2 شکسته : agent دیگر channel ‏Sysmon را نمی‌خواند. PowerShell/Operational هم همین‌طور.
هر دو channel از `BASE-01-wazuh-agent-windows-channels.xml` می‌آمدند، که در group ‏`windows` روی manager است.
فرض این فصل : آن فایل در group ‏`windows` گذاشته شده. BASE-01 اجازه داده بود در `default` بگذاری. اگر چنین کرده‌ای، هر جا `windows` آمده `default` بخوان.

#### قدم 3 : روی manager، group‌های agent

```bash
/var/ossec/bin/agent_groups -s -i 004
```

```text
The agent 'WS02' with ID '004' belongs to groups: wef-collector.
```

‏WS02 دیگر در group ‏`windows` نیست.
چه کسی و کی؟ لاگ API روی manager :

```bash
grep -h '/agents/004/group' /var/ossec/logs/api.log* | tail -n 3
```

```text
2026-12-11 16:02:31 wazuh-wui 10.10.10.22 "PUT /agents/004/group/wef-collector" with parameters {"force_single_group": true} and body {} done in 0.081s: 200
```

یک نفر هنگام تمرین WEF ‏(بخش 3.8) group را با گزینه‌ی «فقط یک group» از dashboard عوض کرده.
‏agent ‏config ادغام‌شده‌ی جدید را گرفته و localfile‌های Sysmon و PowerShell را از دست داده.
زمان این خط (16:02:31Z) با آخرین event ‏Sysmon ‏(16:02:44Z) جور است.
شکل دقیق خط api.log و نام پارامتر `force_single_group` را از حافظه نوشته‌ام. منطق مهم است : تغییر config روی manager را با زمان شروع سکوت مقایسه کن.

#### قدم 4 : رفع

```bash
/var/ossec/bin/agent_groups -a -i 004 -g windows -q
/var/ossec/bin/agent_groups -s -i 004
```

```text
The agent 'WS02' with ID '004' belongs to groups: wef-collector, windows.
```

‏agent ‏config جدید را در pull بعدی می‌گیرد (چند دقیقه). برای سرعت، روی WS02 : `Restart-Service WazuhSvc`.
تأیید روی WS02 : `Select-String -Path 'C:\Program Files (x86)\ossec-agent\shared\agent.conf' -Pattern 'Sysmon'`.
تأیید در Threat Hunting، بازه‌ی 15 دقیقه : `agent.name:WS02 and rule.groups:sysmon`.

#### قدم 5 : شکاف را ببند

رفع خط لوله event‌های گذشته را برنمی‌گرداند.
تا جایی که از مستندات localfile می‌دانم، agent برای channel تازه فقط event‌های جدید را می‌خواند. پس 63 ساعت Sysmon ‏WS02 در SIEM نیست.
ولی هنوز روی دیسک WS02 هست، اگر log بازنویسی نشده باشد.
روی WS02 :

```powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select-Object MaximumSizeInBytes, FileSize, RecordCount
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -Oldest | Select-Object TimeCreated
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Tools\L1-02\WS02-sysmon-gap.evtx "/q:*[System[TimeCreated[@SystemTime>='2026-12-11T16:00:00.000Z' and @SystemTime<='2026-12-14T08:20:00.000Z']]]"
```

اگر قدیمی‌ترین event از 16:02Z روز 11 دسامبر جدیدتر است، بخشی از شکاف برای همیشه رفته. این را در ticket بنویس.
فایل evtx را با `BASE-04-evtx2json.py` به JSON تبدیل کن و برای شکاف یک بررسی سریع انجام بده : process‌های جدید، اتصال‌های بیرونی، فایل‌های اجرایی جدید.
نکته‌ی محرمانگی : این فایل evidence است. hash بگیر (`Get-FileHash`)، در پوشه‌ی پرونده نگه دار، و روی سرویس عمومی نبر.

#### قدم 6 : جلوی تکرار را بگیر

- تغییر group ‏agent را هم audit کن : خطوط `PUT /agents/.../group` در api.log.
- ‏silence check را با cron هر 15 دقیقه اجرا کن (بخش 3.10).
- اگر Sysmon برای detection‌های تو حیاتی است، یک rule روی «agent ویندوز وصل ولی بدون Sysmon» در لایه‌ی بالاتر بساز. این همان کار اسکریپت سکوت است.

#### خلاصه‌ی روش

```mermaid
flowchart TD
  A["چه چیزی دقیقاً گم شده؟<br/>host، channel، از کی"] --> B{"بقیه‌ی همین host می‌آید؟"}
  B -->|نه| N["اتصال agent یا syslog<br/>hop 3 و 4"]
  B -->|بله| C{"event روی host نوشته می‌شود؟"}
  C -->|نه| P["audit policy، Sysmon، config، اندازه‌ی log"]
  C -->|بله| D{"agent آن channel را می‌خواند؟"}
  D -->|نه| G["ossec.conf، group‌ها، shared agent.conf"]
  D -->|بله| E{"wazuh-logtest روی event خام؟"}
  E -->|"decoder یا rule"| R["decoder، درخت rule، level"]
  E -->|"alert ساخته می‌شود"| F["alerts.json، Filebeat، indexer، dashboard"]
  A --> T["زمان شروع سکوت را با change‌ها مقایسه کن"]
```

### 3.10 زمان، retention و پایش سکوت

#### بررسی زمان

روی هر منبع، دستور خودش :

| منبع | کجا | دستور | چه چیزی را ببین |
|---|---|---|---|
| ‏DC01 | ‏PowerShell | `w32tm /query /status` | ‏`Source` و `Last Successful Sync Time` |
| ‏WS01، WS02 | ‏PowerShell | `w32tm /stripchart /computer:DC01.corp.internal /samples:3 /dataonly` | ‏offset زیر یک ثانیه |
| ‏MikroTik | ‏terminal | `/system clock print` و `/system ntp client print` | ‏`time-zone-name: UTC` و status ‏synchronized |
| ‏FW01 | رابط وب | ‏Services، Network Time، Status | ‏peer ‏10.10.10.10 با علامت انتخاب‌شده |
| ‏manager و SRV-LNX01 | bash | `chronyc tracking` | ‏`System time` زیر یک ثانیه |

یک بررسی مستقیم روی خود alert‌ها : اختلاف زمان header ‏syslog با زمان دریافت.
روی manager :

```bash
jq -r 'select(.location=="10.10.10.1" or .location=="10.10.10.2") | [.location, .timestamp, .predecoder.timestamp] | @tsv' /var/ossec/logs/alerts/alerts.json | tail -n 4
```

```text
10.10.10.1	2026-12-14T08:05:00.114+0000	Dec 14 08:05:00
10.10.10.2	2026-12-14T08:09:58.402+0000	Dec 14 08:09:58
```

اختلاف زیر یک ثانیه است. خوب.
اگر ستون سوم 3:30 ساعت جلوتر باشد، ساعت منبع روی تهران است.

#### Retention

‏policy ‏lab را از `L1-02-wazuh-ism-retention-policy.json` اعمال کن.
قبلش کلید `_comment` را از فایل حذف کن، چون ISM کلید ناشناس را رد می‌کند. روی manager :

```bash
jq 'del(._comment)' /root/L1-02/L1-02-wazuh-ism-retention-policy.json > /tmp/ism.json
curl -sk -u admin -X PUT 'https://127.0.0.1:9200/_plugins/_ism/policies/l102-alerts-retention' -H 'Content-Type: application/json' -d @/tmp/ism.json
curl -sk -u admin -X POST 'https://127.0.0.1:9200/_plugins/_ism/add/wazuh-alerts-*' -H 'Content-Type: application/json' -d '{"policy_id":"l102-alerts-retention"}'
curl -sk -u admin 'https://127.0.0.1:9200/_plugins/_ism/explain/wazuh-alerts-*?pretty' | grep -E '"index"|policy_id|"state"' | head -n 9
```

‏`curl -u admin` بدون password آن را می‌پرسد و در history نمی‌ماند.
‏`ism_template` فقط به index‌هایی که بعد از ساخت policy ساخته می‌شوند وصل می‌شود. دستور دوم index‌های موجود را هم وصل می‌کند.
تأیید : خروجی explain برای هر index ‏`policy_id: l102-alerts-retention` نشان بدهد.
‏ISM به‌طور دوره‌ای اجرا می‌شود، نه لحظه‌ای. تغییر state ممکن است چند ساعت طول بکشد.

دیسک را هم پایش کن. وقتی دیسک indexer از آستانه‌ی flood stage بگذرد، index‌ها read-only می‌شوند و alert جدید نوشته نمی‌شود. گزارش انجمن Wazuh می‌گوید در این حالت خود ISM هم گیر می‌کند :

```bash
curl -sk -u admin 'https://127.0.0.1:9200/_cat/allocation?v'
```

#### پایش سکوت

روی SRV-LNX01، با کاربر غیر root، crontab :

```text
*/15 * * * * WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=silencecheck bash -c 'WAZUH_INDEXER_PASS="$(cat ~/.wazuh-silence-pass)" python3 ~/L1-02/L1-02-source-silence-check.py --insecure >> ~/silence.log 2>&1 || logger -t silence-check "log source silent or check failed, see ~/silence.log"'
```

یک کاربر فقط‌خواندنی به نام `silencecheck` در indexer بساز که فقط به `wazuh-alerts-*` دسترسی read دارد. از admin استفاده نکن.
فایل password با `chmod 600`.
‏`logger` یک خط در syslog ‏SRV-LNX01 می‌نویسد که agent آن را به Wazuh می‌برد. یعنی سکوت یک source خودش یک event در Wazuh می‌شود.
‏rule برای آن خط را به‌عنوان تمرین خودت بنویس (سؤال 12 آزمون).

## 4. سناریوی عملی : log فایروال می‌رسد ولی هیچ alert ای fire نمی‌شود

این سناریو چند روز قبل از بخش 3.9 اتفاق افتاده، وقتی FW01 تازه به Wazuh وصل شده بود.
فایل‌های این فصل نسخه‌ی اصلاح‌شده‌اند. برای بازسازی وضعیت خراب در lab، پایین همین بخش راهنما آمده.

### 4.1 صورت مسئله

‏ticket ‏T-1035، چهارشنبه 9 دسامبر 2026، ساعت 09:05Z ‏(12:35 تهران). ثبت‌کننده : `s.karimi`. صف : SOC engineering. مالک : تو.

```text
Title    : FW01 block alerts never fire
Reported : 2026-12-09 09:05 UTC by s.karimi
Context  : FW01 (OPNsense, 10.10.10.2) was connected to Wazuh on 2026-12-08 by h.ahmadi (IT).
           h.ahmadi added rule 101239 "FW01: blocked traffic from attacker segment".
Test     : 2026-12-09 08:40 UTC, from 10.10.99.5:
           nmap -sS -Pn -p 22,3389,445,5985 10.10.10.2
           Expected: one 101239 alert per blocked port. Got: nothing in Threat Hunting.
h.ahmadi : "Logs arrive. I can see them in archives.json, so Wazuh is fine.
            Maybe the dashboard is broken."
```

شواهدی که همراه ticket است :

۱. یک خط از archives.json که h.ahmadi فرستاده :

```json
{"timestamp":"2026-12-09T08:40:05.871+0000","agent":{"id":"000","name":"wazuh"},"manager":{"name":"wazuh"},"id":"1796805605.9921344","full_log":"Dec  9 12:10:05 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,64,41522,0,DF,6,tcp,60,10.10.99.5,10.10.10.2,49822,3389,0,S,3189024411,,64240,,mss;sackOK;TS;nop;wscale","predecoder":{"program_name":"filterlog","timestamp":"Dec  9 12:10:05","hostname":"FW01.corp.internal"},"decoder":{"name":"pf"},"data":{"srcip":"10.10.99.5","dstip":"10.10.10.2","srcport":"49822","dstport":"3389","protocol":"tcp","action":"block"},"location":"10.10.10.2"}
```

۲. rule ‏h.ahmadi در `/var/ossec/etc/rules/local_rules.xml` :

```xml
<group name="local,fw01,">
  <rule id="101239" level="10">
    <if_sid>87700</if_sid>
    <srcip>10.10.99.0/24</srcip>
    <description>FW01: blocked traffic from attacker segment</description>
  </rule>
</group>
```

۳. یادداشت h.ahmadi در changelog تیم IT :

```text
2026-12-08 13:20 UTC  FW01 remote syslog -> 10.10.10.50:514/udp, allowed-ips 10.10.10.2 added
2026-12-08 13:35 UTC  logall_json yes (to see FW01 lines)
2026-12-08 13:41 UTC  dashboard too noisy, raised log_alert_level 3 -> 6
2026-12-08 13:52 UTC  rule 101239 added, manager restarted
```

### 4.2 خواسته‌ها

1. همه‌ی نقطه‌های شکست را پیدا کن، نه فقط اولی را.
2. هر نقطه را با یک دستور و خروجی ثابت کن، نه با حدس.
3. رفع کن و با یک تست تکرارپذیر نشان بده درست شد.
4. اثر جانبی خرابی را روی بقیه‌ی SOC بسنج.
5. ‏ticket را با ریشه، شواهد، اقدام و پیشگیری ببند.

### 4.3 حل

#### hop 3 و 4 : آیا بسته می‌رسد و پذیرفته می‌شود؟

خط archives خودش بیشتر این را ثابت می‌کند : `location` برابر 10.10.10.2 است، پس remoted پذیرفته.
با این حال یک بار مستقیم ببین، چون archives مال دیروز است و ممکن است چیزی عوض شده باشد.
روی manager :

```bash
./L1-02-pipeline-check.sh 10.10.10.2
```

بخش‌های مهم خروجی :

```text
==== 3. Syslog: is 10.10.10.2 allowed and are packets arriving? (max 30 s / 5 packets) ====
allowed-ips in ossec.conf:
41:    <allowed-ips>10.10.10.2</allowed-ips>
09:12:44.208170 ens18 In  IP 10.10.10.2.514 > 10.10.10.50.514: SYSLOG local0.info, length: 241
<134>Dec  9 12:42:44 FW01.corp.internal filterlog[51234]: 72,,,a8c2d71e5f0b49e1c2f3a4b5c6d7e8f9,vtnet1,match,pass,in,...
```

دو چیز این‌جا دیده می‌شود.
بسته‌ها می‌رسند و از allowed-ips رد می‌شوند. hop ‏3 و 4 سالم.
و header ‏`12:42:44` است در حالی که ساعت manager ‏`09:12:44` است. سه و نیم ساعت اختلاف. ساعت FW01 روی تهران است.
این را یادداشت کن، ولی دنبالش نرو. alert‌های Wazuh با `timestamp` ‏manager مرتب می‌شوند، پس این اختلاف alert را پنهان نمی‌کند. فقط timeline را خراب می‌کند. یافته‌ی جانبی شماره‌ی 3.

#### hop 5 : decoder

همان خط را در logtest بده :

```bash
/var/ossec/bin/wazuh-logtest -v
```

‏Phase 1 ‏`program_name: 'filterlog'` و Phase 2 ‏`name: 'pf'` با `srcip: '10.10.99.5'` و `action: 'block'`.
‏decoder سالم است. فیلد `srcip` هم پر است، پس شرط `<srcip>` در rule ‏h.ahmadi باید بخورد.

#### hop 6 : rule

‏Phase 3 در حالت verbose، خلاصه‌شده :

```text
**Phase 3: Completed filtering (rules).
	Trying rule: 1 - Generic template for all syslog rules.
		*Rule 1 matched
		*Trying child rules
	...
	Trying rule: 87700 - pfSense firewall rules grouped.
		*Rule 87700 matched
		*Trying child rules
	Trying rule: 87701 - pfSense firewall drop event.
		*Rule 87701 matched
		*Trying child rules
	Trying rule: 87702 - Multiple pfSense firewall blocks events from same source.
	id: '87701'
	level: '5'
	description: 'pfSense firewall drop event.'
	groups: '['pfsense', 'firewall_block']'
	firedtimes: '1'
	mail: 'False'
```

چیزی که این‌جا نیست مهم‌تر از چیزی است که هست : خط `Trying rule: 101239` اصلاً نیامده.
‏87700 خورد. فرزندانش به ترتیب امتحان شدند. اولین فرزند، 87701 ‏(block)، خورد و برنده شد. موتور به فرزندان 87701 رفت و دیگر سراغ بقیه‌ی فرزندان 87700 نرفت.
‏101239 فرزند 87700 است و چون بعد از ruleset داخلی load شده، آخر صف است. هرگز امتحان نمی‌شود.

و چرا 87701 خودش alert نساخت؟
در ruleset داخلی، 87701 گزینه‌ی `no_log` دارد. یعنی rule برنده است ولی alert نوشته نمی‌شود.
این را از ruleset و چند گزارش انجمن Wazuh می‌دانم. در lab خودت ببین :

```bash
grep -rn -A8 'id="87701"' /var/ossec/ruleset/rules/
```

اگر `<options>no_log</options>` را دیدی، تأیید شد.
‏87702 (همبستگی چند block از یک منبع) هم وجود دارد ولی آستانه‌اش بیشتر از سه block تست ‏s.karimi است. شماره و آستانه‌اش را با همین grep ببین.

ریشه‌ی شماره‌ی 1 : ‏rule سفارشی به parent گروه وصل شده، نه به دقیق‌ترین فرزند منطبق. یک فرزند داخلی همان event را می‌گیرد و rule سفارشی سایه می‌خورد.

#### رفع شماره‌ی 1

‏rule ‏h.ahmadi را از local_rules.xml بردار و rule‌های 101230 و 101231 از `L1-02-wazuh-rules.xml` را استفاده کن :

```xml
<rule id="101230" level="3">
  <if_sid>87701</if_sid>
  <srcip>10.10.99.0/24</srcip>
  <description>L1-02: FW01 blocked $(srcip) -> $(dstip):$(dstport) (attacker segment)</description>
  <group>lab_only,</group>
</rule>

<rule id="101231" level="10" frequency="20" timeframe="60" ignore="120">
  <if_matched_sid>101230</if_matched_sid>
  <same_srcip />
  <description>L1-02: FW01 burst of blocked connections from $(srcip) (20 in 60 s)</description>
  <mitre><id>T1046</id></mitre>
</rule>
```

چرا level ‏101230 سه است و نه ده، برخلاف rule ‏h.ahmadi؟
یک block تکی از یک segment ‏lab ارزش آگاهی دارد، ولی ارزش page کردن تحلیل‌گر ندارد. alert با level بالا برای الگو است : 101231.
اگر واقعاً می‌خواهی هر block یک alert جدی باشد، باید با تیم درباره‌ی حجمش حرف بزنی. در شبکه‌ی مشتری، block‌های اینترنت هزاران در ساعت‌اند.

تست، با logtest تازه :

```text
	Trying rule: 87701 - pfSense firewall drop event.
		*Rule 87701 matched
		*Trying child rules
	Trying rule: 87702 - Multiple pfSense firewall blocks events from same source.
	Trying rule: 101230 - L1-02: FW01 blocked $(srcip) -> $(dstip):$(dstport) (attacker segment)
		*Rule 101230 matched
		*Trying child rules
	id: '101230'
	level: '3'
	description: 'L1-02: FW01 blocked 10.10.99.5 -> 10.10.10.2:3389 (attacker segment)'
**Alert to be generated.
```

بعد :

```bash
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

و تست زنده، ساعت 10:05Z، از attacker، همان nmap.
نتیجه در Threat Hunting با `location:10.10.10.2` : هیچ.

#### hop 7 : آیا alert نوشته می‌شود؟

‏logtest می‌گوید rule درست است. dashboard هنوز خالی است.
پس شکست بعد از Phase 3 است.
روی manager :

```bash
grep -c '"location":"10.10.10.2"' /var/ossec/logs/alerts/alerts.json
grep -n -A3 '<alerts>' /var/ossec/etc/ossec.conf
```

```text
0
112:  <alerts>
113-    <log_alert_level>6</log_alert_level>
114-    <email_alert_level>12</email_alert_level>
115-  </alerts>
```

حتی در alerts.json هم نیست. پس مشکل در Filebeat و indexer نیست.
‏`log_alert_level` شش است. ‏101230 با level سه زیر آستانه است و نوشته نمی‌شود.
‏logtest این را نشان نداد، چون logtest ثابت می‌کند decoder و rule چه می‌کنند، نه این‌که manager آن را روی دیسک می‌نویسد یا نه. (این‌که logtest آستانه را هرگز اعمال نمی‌کند را در 4.14.11 تست نکرده‌ام. در این سناریو فرض شده.)

ریشه‌ی شماره‌ی 2 : آستانه‌ی سراسری alert بالا برده شده.

#### رفع شماره‌ی 2 و سنجش اثر جانبی

```bash
sed -i 's|<log_alert_level>6</log_alert_level>|<log_alert_level>3</log_alert_level>|' /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

حالا سؤال مهم‌تر : از 2026-12-08 13:41Z تا الان چه چیز دیگری نوشته نشد؟
همه‌ی rule‌های level 3 تا 5، روی همه‌ی agent‌ها.
از جمله 4624، همان logon موفقی که کلید پرونده‌ی T-1027 در L1-01 بود.
یعنی حدود 20 ساعت، SOC هیچ logon موفقی در dashboard نداشت، و هیچ‌کس متوجه نشد چون «سکوت» alert نمی‌دهد.

خبر خوب : `logall_json` از 13:35Z دیروز روشن بوده. پس event‌های خام در archives هستند.
یک بررسی گذشته‌نگر برای پنجره‌ی کور، روی manager :

```bash
zcat -f /var/ossec/logs/archives/2026/Dec/ossec-archive-08.json.gz /var/ossec/logs/archives/archives.json 2>/dev/null \
 | jq -c 'select(.data.win.system.eventID=="4624" and (.data.win.eventdata.logonType=="3" or .data.win.eventdata.logonType=="10"))
          | select(.data.win.eventdata.ipAddress | test("^10\\.10\\.10\\.") | not)
          | {t:.timestamp, host:.agent.name, user:.data.win.eventdata.targetUserName, ip:.data.win.eventdata.ipAddress, type:.data.win.eventdata.logonType}'
```

این query ‏logon‌های شبکه و RDP از بیرون LAN را در پنجره‌ی کور پیدا می‌کند. فیلتر `test(...) | not` فقط منبع‌های خارج از 10.10.10.0/24 را نگه می‌دارد.
نام و مسیر فایل‌های rotate‌شده‌ی archives (`ossec-archive-08.json.gz`) را از ساختار رایج نوشته‌ام. اول `ls /var/ossec/logs/archives/2026/Dec/` بزن.
در این سناریو خروجی خالی است. نتیجه را با query و بازه در ticket بنویس، چون «خالی» هم یک یافته است.
اگر archives روشن نبود، تنها راه، رفتن سراغ Security log خود host‌ها بود، با همان روش قدم 5 بخش 3.9.

#### یافته‌های جانبی

- ساعت FW01 : در OPNsense، System، Settings، General، ‏Timezone را `Etc/UTC` بگذار و NTP را به 10.10.10.10 ببر.
- ‏`logall_json` : بعد از بررسی گذشته‌نگر، به `no` برگردان. archives حجم را چند برابر می‌کند و داده‌ی حساس دارد.
- ‏rule داخلی را دست نزن : راه دیگر این بود که 87701 را با `overwrite="yes"` و بدون `no_log` بازنویسی کنی. کار می‌کند ولی هر block را log می‌کند، و بعد از upgrade باید با نسخه‌ی جدید rule داخلی مقایسه شود. فرزند گرفتن تمیزتر است.

#### تأیید نهایی

تست زنده، ساعت 10:32Z، از attacker، همان nmap.
در Threat Hunting، بازه‌ی 10:30 تا 10:40 UTC، DQL :

```text
location:10.10.10.2 and rule.id:101230
```

```text
time (UTC)            rule    level  description
2026-12-09 10:32:14   101230  3      L1-02: FW01 blocked 10.10.99.5 -> 10.10.10.2:3389 (attacker segment)
2026-12-09 10:32:14   101230  3      L1-02: FW01 blocked 10.10.99.5 -> 10.10.10.2:445 (attacker segment)
2026-12-09 10:32:14   101230  3      L1-02: FW01 blocked 10.10.99.5 -> 10.10.10.2:5985 (attacker segment)
```

سه پورت، سه alert. پورت 22 ‏block نشد چون rule ‏anti-lockout ‏OPNsense اجازه‌اش را می‌دهد. این هم با انتظار جور است.
در JSON یکی از این alert‌ها، `predecoder.timestamp` حالا `Dec  9 10:32:14` است، هم‌زمان با `timestamp`. ساعت FW01 درست شد.
تست 101231 : `nmap -sS -Pn --top-ports 100 10.10.10.2`. باید یک alert با level 10 بیاید و ignore ‏120 ثانیه جلوی تکرارش را بگیرد.

### 4.4 بستن ticket

```text
Ticket ID   : T-1035
Status      : Resolved
Root causes :
  1. Rule 101239 was a child of 87700. Built-in child 87701 (block, no_log) matches first,
     so 101239 was never evaluated. Proof: wazuh-logtest -v, no "Trying rule: 101239".
  2. log_alert_level raised 3 -> 6 on 2026-12-08 13:41Z. All level 3-5 alerts on ALL agents
     were not written for ~20 h. Proof: alerts.json count 0, ossec.conf line 113.
Side findings:
  3. FW01 clock on Asia/Tehran (+03:30). Fixed: Etc/UTC + NTP 10.10.10.10.
  4. logall_json left on since 2026-12-08 13:35Z. Used for the retro check, then turned off.
Actions     : 101239 removed; 101230/101231 deployed (L1-02-wazuh-rules.xml);
              log_alert_level back to 3; FW01 time fixed; logall_json off.
Retro check : archives 2026-12-08 13:41Z - 2026-12-09 10:25Z, 4624 type 3/10 from outside
              10.10.10.0/24: no results (query in attachment).
Verification: 2026-12-09 10:32Z nmap from 10.10.99.5 -> three 101230 alerts, as expected.
Prevention  : changes to ossec.conf and rules go through review + wazuh-logtest -v evidence;
              silence check per source; a "canary" test event per rule after each change.
```

### 4.5 بازسازی سناریو در lab

اگر می‌خواهی خودت این سناریو را حل کنی (پیشنهاد می‌شود)، روی manager :

1. از ossec.conf و local_rules.xml نسخه‌ی پشتیبان بگیر.
2. در `L1-02-wazuh-rules.xml` ‏rule‌های 101230 و 101231 را comment کن و 101239 را از comment بیرون بیاور.
3. ‏`log_alert_level` را 6 کن. FW01 را روی Asia/Tehran بگذار.
4. ‏restart، و از attacker همان nmap چهارپورتی.
5. بدون نگاه به بخش 4.3 حل کن. بعد همه را برگردان.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏`agent.name` برای syslog : همه‌ی event‌های syslog زیر agent ‏000 یعنی خود manager می‌آیند. منبع را با `location` پیدا کن.
- ‏`agent.name` برای WEF : همه زیر collector می‌آیند. host واقعی در `data.win.system.computer` است.
- «در archives هست، پس Wazuh سالم است» : archives فقط ثابت می‌کند remoted پذیرفته. درباره‌ی decoder، rule و آستانه چیزی نمی‌گوید.
- ‏rule به parent گروه وصل شده : سایه‌ی فرزند داخلی. همیشه `wazuh-logtest -v`.
- بالا بردن `log_alert_level` برای کم کردن نویز : همه‌ی rule‌های پایین را بی‌صدا می‌کشد. نویز را با tuning ‏rule کم کن.
- ‏logtest با session جدا برای هر event : rule‌های همبستگی هرگز نمی‌خورند و تو فکر می‌کنی rule خراب است.
- ‏decoder با یک خط تست‌شده : خط ICMP، روز یک‌رقمی (`Dec  9`)، IPv6 و log با prefix متفاوت را هم تست کن.
- ‏syslog بدون header : RouterOS با `remote-log-format=default` فقط topic و پیام می‌فرستد. Phase 1 ‏hostname و زمان ندارد.
- ساعت تجهیز روی time zone محلی : timeline را سه و نیم ساعت جابه‌جا می‌کند. alert‌ها پنهان نمی‌شوند، ولی تحلیل غلط می‌شود.
- ‏audit policy محلی که GPO آن را برمی‌گرداند : امروز `auditpol` درست نشان می‌دهد، فردا نه.
- ‏Security log کوچک روی DC : قطعی چندساعته‌ی agent یعنی event‌هایی که دیگر وجود ندارند.
- ‏`allowed-ips` جا افتاده : syslog بی‌صدا دور ریخته می‌شود. در ossec.log هم ممکن است خط واضحی نبینی.
- ‏UDP و restart ‏manager : هر restart چند ثانیه log تجهیزات شبکه را می‌برد. restart را در log تغییرات ثبت کن.
- گروه agent را از dashboard «جایگزین» کردن به‌جای «اضافه» کردن : localfile‌های گروه قبلی بی‌صدا حذف می‌شوند (بخش 3.9).
- ‏ISM بدون پایش دیسک : flood stage، index‌ها را read-only می‌کند و alert‌ها بی‌صدا نوشته نمی‌شوند.
- نگه داشتن `logall_json` روشن بعد از عیب‌یابی : حجم، هزینه و داده‌ی حساس.
- اعتماد به `predecoder.hostname` : فرستنده هر چیزی می‌تواند بنویسد. `location` آدرس واقعی بسته است، و آن هم در UDP قابل جعل است.
- فرض این‌که rule داخلی همان است که در مستندات دیدی : بعد از هر upgrade، فرزندان rule‌هایی که به آن‌ها وصل شده‌ای را دوباره با logtest چک کن.

## 6. بینش‌های senior در برابر junior

### 6.1 «در archives هست»

موقعیت : یک log source ‏alert نمی‌دهد، و کسی می‌گوید log در archives هست.
‏junior : نتیجه می‌گیرد Wazuh سالم است و مشکل dashboard یا indexer است. روی Filebeat وقت می‌گذارد.
‏senior : می‌داند archives بعد از remoted و قبل از decoder و rule است. مستقیم logtest ‏-v می‌زند، و اگر rule درست بود، alerts.json را می‌شمارد. hop به hop، بدون پرش.
درس : هر شاهد فقط hop خودش را ثابت می‌کند.

### 6.2 Rule درست، جای غلط

موقعیت : یک rule سفارشی که منطقش درست است هرگز fire نمی‌شود.
‏junior : شرط‌ها را عوض می‌کند، regex را ساده می‌کند، level را بالا می‌برد، چند بار restart می‌کند.
‏senior : با `-v` نگاه می‌کند rule اصلاً امتحان شده یا نه. اگر خط `Trying rule` نیست، مشکل جای rule در درخت است، نه محتوایش. به دقیق‌ترین فرزند داخلی منطبق وصلش می‌کند.
درس : اول ببین rule امتحان شد، بعد ببین چرا نخورد.

### 6.3 کم کردن نویز با آستانه‌ی سراسری

موقعیت : dashboard پر از alert با level پایین است و تیم کلافه است.
‏junior : ‏`log_alert_level` را بالا می‌برد. dashboard آرام می‌شود و همه راضی‌اند.
‏senior : پرسروصداترین rule‌ها را می‌شمارد و تک‌تک tune می‌کند. می‌داند level پایین یعنی «به‌تنهایی مهم نیست»، نه «بی‌ارزش». rule‌های همبستگی و triage به همین event‌ها نیاز دارند. 4624 در L1-01 همین بود.
درس : نویز را در rule درست کن، نه در آستانه‌ی کل سیستم.

### 6.4 سکوت هم یک یافته است

موقعیت : یک source چند روز چیزی نفرستاده و هیچ alert ای نیامده.
‏junior : تا وقتی کسی دنبال event خاصی بگردد و پیدا نکند، متوجه نمی‌شود.
‏senior : برای هر source یک حداکثر سکوت تعریف کرده و آن را خودکار پایش می‌کند. heartbeat برای syslog، silence check برای channel‌ها. و وقتی سکوت پیدا شد، زمان شروعش را با تغییرهای config مقایسه می‌کند.
درس : SIEM برای چیزی که نمی‌رسد alert نمی‌دهد. سکوت را خودت alert کن.

### 6.5 رفع خط لوله، شکاف را پر نمی‌کند

موقعیت : یک خرابی سه‌روزه رفع شده و event‌ها دوباره می‌آیند.
‏junior : ‏ticket را می‌بندد : «fixed».
‏senior : می‌پرسد در پنجره‌ی کور چه چیزی دیده نشد. event‌ها را از archives یا از خود host‌ها بیرون می‌کشد، یک بررسی گذشته‌نگر سریع انجام می‌دهد، و هر بخشی را که برای همیشه رفته در ticket می‌نویسد.
درس : هر خرابی خط لوله یک پنجره‌ی کور دارد، و مهاجم برای همان پنجره دعا می‌کند.

### 6.6 اعتماد به منبع اعلام‌شده

موقعیت : یک alert ‏syslog با hostname ‏`FW01.corp.internal` آمده.
‏junior : ‏hostname داخل log را منبع می‌داند.
‏senior : به `location` نگاه می‌کند، و می‌داند حتی آن هم روی UDP جعل‌پذیر است. برای تصمیم مهم، شاهد دوم از یک منبع مستقل می‌گیرد : log ‏MikroTik، Sysmon 3، یا NSM.
درس : هر فیلدی که فرستنده پر می‌کند، ادعای فرستنده است.

### 6.7 تست همبستگی

موقعیت : یک rule همبستگی نوشته شده و در logtest هیچ‌وقت نمی‌خورد.
‏junior : نتیجه می‌گیرد `if_matched_sid` یا `same_field` در این نسخه کار نمی‌کند.
‏senior : می‌داند همبستگی حالت دارد. همه‌ی event‌های زنجیره را در یک session ‏logtest می‌فرستد (در API با `token`). و می‌داند پنجره‌ی زمانی با زمان رسیدن شمرده می‌شود، نه با زمان داخل event.
درس : rule همبستگی را با زنجیره تست کن، نه با یک event.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | هدف | مثال آماده |
|---|---|---|---|
| ‏`wazuh-analysisd -t` | ‏bash روی manager | تست config، decoder و rule قبل از restart | `/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager` |
| ‏`wazuh-logtest` | ‏bash روی manager | دیدن Phase 1 تا 3 برای یک خط | `/var/ossec/bin/wazuh-logtest` |
| ‏`wazuh-logtest -v` | ‏bash روی manager | دیدن همه‌ی rule‌های امتحان‌شده | `/var/ossec/bin/wazuh-logtest -v` |
| ‏API ‏logtest | ‏curl روی manager | تست eventchannel و زنجیره با session | `curl -sk -X PUT https://10.10.10.50:55000/logtest -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @/tmp/lt.json` |
| ‏listener ‏syslog | ‏bash روی manager | ‏remoted روی 514 گوش می‌دهد؟ | `ss -ulnp \| grep ':514 '` |
| ‏tcpdump | ‏bash روی manager | بسته‌ی syslog می‌رسد؟ | `tcpdump -ni any -c 5 -A 'udp port 514 and host 10.10.10.1'` |
| وضعیت agent | ‏bash روی manager | وصل است؟ نسخه؟ | `/var/ossec/bin/agent_control -i 004` |
| ‏group‌های agent | ‏bash روی manager | کدام config را می‌گیرد؟ | `/var/ossec/bin/agent_groups -s -i 004` |
| اضافه به group | ‏bash روی manager | ‏append، نه جایگزینی | `/var/ossec/bin/agent_groups -a -i 004 -g windows -q` |
| تست agent.conf | ‏bash روی manager | ‏XML ‏config مرکزی سالم است؟ | `/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/windows/agent.conf` |
| شمارش alert یک منبع | ‏bash روی manager | ‏hop 7 | `grep -c '"location":"10.10.10.2"' /var/ossec/logs/alerts/alerts.json` |
| آستانه‌ی alert | ‏bash روی manager | ‏`log_alert_level` چند است؟ | `grep -n -A3 '<alerts>' /var/ossec/etc/ossec.conf` |
| اختلاف زمان syslog | ‏jq روی manager | ‏header در برابر زمان دریافت | `jq -r 'select(.location=="10.10.10.1") \| [.timestamp,.predecoder.timestamp] \| @tsv' /var/ossec/logs/alerts/alerts.json \| tail -n 3` |
| ‏Filebeat به indexer | ‏bash روی manager | ‏hop 8 | `filebeat test output` |
| ‏index‌های alert | ‏curl روی manager | ‏index امروز ساخته شده؟ | `curl -sk -u admin 'https://127.0.0.1:9200/_cat/indices/wazuh-alerts-*?v&s=index'` |
| وضعیت ISM | ‏curl روی manager | ‏policy وصل است؟ | `curl -sk -u admin 'https://127.0.0.1:9200/_plugins/_ism/explain/wazuh-alerts-*?pretty'` |
| بررسی خط لوله | ‏bash روی manager | ‏hop 3 تا 8 یکجا | `./L1-02-pipeline-check.sh 10.10.10.2` |
| بررسی host ویندوز | ‏PowerShell روی host | ‏hop 1 تا 3 و ساعت | `.\L1-02-Test-WazuhWindowsSource.ps1` |
| ‏subcategory‌های خاموش | ‏PowerShell روی host | ‏audit policy | `auditpol /get /category:* /r \| ConvertFrom-Csv \| Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' }` |
| آخرین event یک channel | ‏PowerShell روی host | ‏hop 1 | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1` |
| ‏export شکاف | ‏PowerShell روی host | ‏evidence برای پنجره‌ی کور | `wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Tools\L1-02\gap.evtx "/q:*[System[TimeCreated[@SystemTime>='2026-12-11T16:00:00.000Z']]]"` |
| ساعت ویندوز | ‏PowerShell روی host | ‏offset با DC | `w32tm /stripchart /computer:DC01.corp.internal /samples:3 /dataonly` |
| ‏WEF، وضعیت source‌ها | ‏PowerShell روی WS02 | ‏source‌ها Active‌اند؟ | `wecutil gr L1-02-Security-Baseline` |
| ‏logging ‏MikroTik | ‏RouterOS terminal | ‏action و topic‌ها | `/system logging print where action=wazuh` |
| شمارنده‌ی rule ‏MikroTik | ‏RouterOS terminal | ‏rule log ‏hit می‌خورد؟ | `/ip firewall filter print stats where comment~"L1-02"` |
| ساعت MikroTik | ‏RouterOS terminal | ‏UTC و NTP | `/system clock print` |
| ‏DQL یک IP در همه‌ی منابع | ‏dashboard، Threat Hunting | ‏normalization دستی | `data.srcip:10.10.99.5 or data.win.eventdata.ipAddress:10.10.99.5` |
| ‏DQL ‏event‌های WEF | ‏dashboard، Threat Hunting | ‏host واقعی | `agent.name:WS02 and data.win.system.computer:WS01.corp.internal` |
| ‏DQL سکوت Sysmon | ‏dashboard، Threat Hunting | آخرین event یک channel | `agent.name:WS02 and rule.groups:sysmon` |
| ‏silence check | ‏Python روی SRV-LNX01 | ‏source‌های ساکت | `python3 L1-02-source-silence-check.py --insecure` |

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» در انتهای فصل است. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای).** در یک alert که از syslog ‏MikroTik آمده، کدام فیلد قابل اعتمادترین نشانه‌ی فرستنده است؟
الف) `agent.name` ب) `predecoder.hostname` ج) `location` د) `manager.name`

**سؤال 2 (چندگزینه‌ای).** یک پیام syslog با `<134>` شروع می‌شود. facility و severity آن چیست؟
الف) local5 و info ب) local0 و info ج) local0 و notice د) user و error

**سؤال 3 (پاسخ کوتاه).** سه phase خروجی wazuh-logtest را نام ببر و بگو هر کدام دقیقاً چه چیزی را ثابت می‌کند و چه چیزی را ثابت نمی‌کند.

**سؤال 4 (چندگزینه‌ای).** یک event روی rule با level 2 می‌نشیند. ‏`log_alert_level` برابر 3 و `logall_json` برابر `no` است. این event کجا دیده می‌شود؟
الف) در dashboard با فیلتر level ب) فقط در alerts.json ج) هیچ‌جا روی manager، فقط روی خود source د) در archives.json

**سؤال 5 (سبک مصاحبه).** همکارت پیشنهاد می‌کند `log_alert_level` را از 3 به 6 ببرید چون dashboard شلوغ است. جواب تو چیست؟ با یک مثال از L1-01.

**سؤال 6 (خواندن log).** این alert را بخوان و بگو چه مشکلی می‌بینی و چه اثری دارد :

```json
{"timestamp":"2026-12-14T07:31:40.512+0000","rule":{"id":"101208","level":12},"full_log":"Dec 14 11:01:40 MikroTik system,info,account user labtest logged in from 10.10.99.5 via ssh","predecoder":{"hostname":"MikroTik","timestamp":"Dec 14 11:01:40"},"location":"10.10.10.1"}
```

**سؤال 7 (نوشتن decoder و rule).** ‏RouterOS این خط را هنگام خروج کاربر می‌نویسد :

```text
Dec 14 07:40:12 MikroTik system,info,account user labtest logged out from 10.10.99.5 via ssh
```

یک decoder و یک rule با level 3 بنویس که `dstuser`، `srcip` و `login_service` را بگیرد. id ‏rule را از بازه‌ی L1-02 انتخاب کن.

**سؤال 8 (نوشتن rule).** یک rule همبستگی بنویس که وقتی یک منبع در 60 ثانیه به حداقل 10 مقصد متفاوت روی FW01 ‏block شد (یعنی horizontal scan)، با level 10 fire شود. از rule ‏101230 استفاده کن.

**سؤال 9 (چندگزینه‌ای).** بعد از راه‌اندازی WEF، event‌های System از WS01 روی collector می‌رسند ولی Security نمی‌رسد. محتمل‌ترین علت؟
الف) WinRM روی WS01 خاموش است ب) `NETWORK SERVICE` روی WS01 عضو `Event Log Readers` نیست ج) collector در دامنه نیست د) پورت 5986 بسته است

**سؤال 10 (پاسخ کوتاه).** در Wazuh، برای event‌هایی که از WEF آمده‌اند، host واقعی را از کدام فیلد پیدا می‌کنی؟ یک DQL برای همه‌ی 4625‌های forward‌شده‌ی WS01 بنویس.

**سؤال 11 (خواندن خروجی).** خروجی `wazuh-logtest -v` برای یک خط FW01 :

```text
	Trying rule: 87700 - pfSense firewall rules grouped.
		*Rule 87700 matched
		*Trying child rules
	Trying rule: 87701 - pfSense firewall drop event.
		*Rule 87701 matched
		*Trying child rules
	Trying rule: 87702 - Multiple pfSense firewall blocks events from same source.
	id: '87701'
	level: '5'
```

‏rule سفارشی تو `<if_sid>87700</if_sid>` و `<srcip>10.10.99.0/24</srcip>` دارد. چرا در خروجی نیست؟ دو راه رفع بگو و بگو کدام را ترجیح می‌دهی.

**سؤال 12 (نوشتن rule).** اسکریپت سکوت در بخش 3.10 این خط را در syslog ‏SRV-LNX01 می‌نویسد که agent آن را به Wazuh می‌برد :

```text
Dec 14 08:15:01 SRV-LNX01 silence-check: log source silent or check failed, see ~/silence.log
```

یک rule با level 10 بنویس که روی آن fire شود. آیا decoder جدید لازم است؟

**سؤال 13 (چندگزینه‌ای).** یک policy ‏ISM با `ism_template` برای `wazuh-alerts-*` ساختی. یک هفته بعد می‌بینی index‌های قدیمی هنوز حذف نشده‌اند. محتمل‌ترین علت؟
الف) ISM فقط روی index‌های ساخته‌شده بعد از policy اعمال شد ب) Filebeat ‏policy را override می‌کند ج) `min_index_age` باید به ساعت باشد د) ISM فقط روی archives کار می‌کند

**سؤال 14 (پاسخ کوتاه).** چهار Event ID ‏Sysmon نام ببر که در triage بیشترین استفاده را دارند و بگو هر کدام چه سؤالی را جواب می‌دهد. بعد بگو چرا «Sysmon 10 برای LSASS نداریم» به معنی «کسی به LSASS دست نزده» نیست.

**سؤال 15 (خواندن log).** روی DC01 در 10 دقیقه 300 event ‏4625 می‌بینی، همه با `SubStatus` ‏`0xc0000064`، از 10.10.99.5، با 300 نام کاربری متفاوت. این چه می‌گوید و با الگوی `0xc000006a` چه فرقی دارد؟

**سؤال 16 (سبک مصاحبه).** یک rule همبستگی نوشته‌ای و با API ‏logtest هشت event شکست و یک event موفق فرستاده‌ای. ‏rule همبستگی نمی‌خورد. اولین چیزی که چک می‌کنی چیست؟

**سؤال 17 (سبک مصاحبه).** یک خرابی سه‌روزه در خط لوله‌ی Sysmon یک host را رفع کرده‌ای و event‌ها دوباره می‌آیند. مدیرت می‌پرسد «تمام شد؟». جواب تو؟

**سؤال 18 (نوشتن query).** یک DQL بنویس که همه‌ی 4624‌های RDP ‏(logon type 10) روی همه‌ی host‌ها را نشان بدهد که منبعشان خارج از 10.10.10.0/24 است. یک دام مربوط به نوع فیلد را هم توضیح بده.

**سؤال 19 (سناریو).** صبح شنبه 19 دسامبر 2026 متوجه می‌شوی از ساعت 18:00Z پنجشنبه هیچ alert ‏60122 یا 60204 ‏(شکست logon) از DC01 نیامده. agent ‏DC01 وصل است و 4624 و 4769 از آن می‌رسند. قدم به قدم چه می‌کنی و محتمل‌ترین علت‌ها کدام‌اند؟

**سؤال 20 (سناریو).** یک MikroTik تازه در شعبه با IP ‏10.10.20.1 به Wazuh وصل شده. روی manager این را می‌بینی :

```text
# tcpdump -ni any -c 1 -A 'udp port 514 and host 10.10.20.1'
10:02:11.520114 ens18 In  IP 10.10.20.1.39211 > 10.10.10.50.514: SYSLOG local5.info, length: 118
<174>firewall,info BRANCH forward: in:ether1 out:ether2, connection-state:new proto TCP (SYN), 10.10.20.55:51022->10.10.10.10:445, len 52
```

و `grep -c '"location":"10.10.20.1"' archives.json` (با logall_json روشن) صفر می‌دهد. همه‌ی نقطه‌های شکست را پیدا کن.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل است.

1. ‏[L1] فرق event، alert و archive در Wazuh چیست؟ اگر eventی را می‌خواهی که alert نشده، کجا دنبالش می‌گردی؟
2. ‏[L1] قدم به قدم بگو یک 4624 از یک workstation چطور به dashboard ‏SIEM می‌رسد.
3. ‏[L1] یک log source ناگهان ساکت شده. اول چه چیزی را چک می‌کنی؟
4. ‏[L1] چند Event ID ویندوز نام ببر که در هر SIEM باید جمع شوند، و بگو چرا 4688 بدون یک تنظیم اضافه کم‌ارزش است.
5. ‏[L2] برای log فایروال یک مشتری، syslog روی UDP، TCP یا TLS پیشنهاد می‌کنی؟ چرا؟
6. ‏[L2] یک decoder سفارشی را چطور می‌نویسی و تست می‌کنی؟
7. ‏[L2] ‏rule سفارشی تو هیچ‌وقت fire نمی‌شود ولی logtest نشان می‌دهد decoder درست کار می‌کند. قدم بعدی؟
8. ‏[L2] ‏agent یا Windows Event Forwarding؟ کی کدام؟
9. ‏[L2] در یک investigation با log ویندوز، فایروال و Linux، با time zone‌ها چه می‌کنی؟
10. ‏[L2] ‏Sysmon نصب است. هنوز به 4688 نیاز داری؟
11. ‏[L3] ‏retention ‏log را برای یک مشتری چطور تعیین می‌کنی؟
12. ‏[L3] پایش سلامت log source را برای یک مشتری با 300 endpoint و چند تجهیز شبکه طراحی کن.
13. ‏[L3] چطور جلوی این را می‌گیری که یک تغییر در config ‏SIEM ‏detection را بی‌صدا بشکند؟
14. ‏[L1 و L2] از تجربه‌ات بگو : یک بار که خط لوله‌ی log را عیب‌یابی کردی.

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با نسخه‌های رسمی فعلی

تاریخ بررسی : 11 دسامبر 2026. ‏baseline ‏lab همان می‌ماند. فقط اثر تفاوت‌ها گفته شده.

| مورد | ‏baseline پروژه | وضعیت رسمی فعلی | اثر روی این فصل |
|---|---|---|---|
| ‏Wazuh | ‏4.x، فصل‌های قبل با 4.14.11 | ‏4.14.11 در 25 نوامبر 2026 آخرین نسخه‌ی پایدار است. 5.0 طبق منابع انجمن در مرحله‌ی RC1 است و GA آن را پیدا نکردم. upgrade درجا از 4.x به 5.0 طبق مستندات beta پشتیبانی نمی‌شود | بدون تغییر. decoder و rule‌های XML این فصل برای 4.x‌اند. این‌که در 5.0 قالب decoder عوض می‌شود را از مستندات رسمی چک نکردم. قبل از هر upgrade دوباره بررسی کن |
| ‏Security Onion | 2.4 | آخرین نسخه‌ی 2.4 که دیدم 2.4.211 (مارس 2026) است. وبلاگ Security Onion پایان پشتیبانی 2.4 را 1 اکتبر 2026 اعلام کرده. Security Onion 3.2.0 در 29 ژوئیه 2026 منتشر شده و فقط Oracle Linux 9 را پشتیبانی می‌کند | این فصل Security Onion را استفاده نمی‌کند. ولی sensor ‏lab روی نسخه‌ای است که دیگر به‌روزرسانی امنیتی نمی‌گیرد. تصمیمش با توست و در L1-03 باید گرفته شود |
| ‏Sysmon | ‏15.21، schema 4.91 (BASE-01) | صفحه‌ی Sysmon در Microsoft Learn تاریخ انتشار 17 ژوئن 2026 دارد. یک منبع غیررسمی از 15.22 در سپتامبر 2026 نام می‌برد که تأییدش نکردم. Microsoft از فوریه‌ی 2026 یک Sysmon داخلی در Windows 11 را آزمایش کرده، پیش‌فرض خاموش | جدول Event ID‌های بخش 2.10 تغییری نمی‌کند. اگر Sysmon داخلی را فعال کنی، باید Sysmon مستقل را حذف کنی و channel و schema را دوباره بسنجی |
| ‏MITRE ATT&CK | ‏v20 (13 اکتبر 2026) | صفحه‌ی updates هم v20 و هم v20.1 را نشان می‌دهد | این فصل با v20.1 نوشته شده، مثل فصل‌های قبل |
| ‏RouterOS | ‏v7 | مستندات تا 7.25 دیده شد | ‏`remote-log-format` با مقدار `syslog` در فایل .rsc استفاده شده. روی نسخه‌های قدیمی‌تر 7.x شاید `bsd-syslog=yes` لازم باشد |
| ‏OPNsense | تعریف نشده | ‏changelog رسمی 26.7 را پیدا نکردم | ‏FW01 در این فصل تعریف شد. منوها را با نسخه‌ی خودت تطبیق بده |

### 10.2 افزوده‌های این فصل

- افزوده : heartbeat روی MikroTik و rule ‏101260، و اسکریپت `L1-02-source-silence-check.py`. دلیل : خط لوله‌ای که پایش نشود، بی‌صدا می‌میرد. پیاده‌سازی در بخش 3.5 و 3.10.
- افزوده : اسکریپت `L1-02-pipeline-check.sh` برای hop‌های 3 تا 8 روی manager، و `L1-02-Test-WazuhWindowsSource.ps1` برای hop‌های 1 تا 3 روی ویندوز. دلیل : روش hop به hop باید تکرارپذیر باشد، نه وابسته به حافظه‌ی تحلیل‌گر.
- افزوده : بستن دو کار عقب‌افتاده‌ی L1-01 : rule همبستگی 101210 (موفقیت بعد از شکست) و اصلاح rule ‏mimikatz به 101220 و 101221. تست هر دو با همان evidence پرونده‌ی L1-01 (بخش 3.7.4 و 3.7.5).
- افزوده : تصحیح شماره‌ی rule فرضی L1-01. ‏100210 در BASE-02 استفاده شده. نسخه‌ی اصلاح‌شده 101220 است.
- افزوده : تست eventchannel با API ‏logtest و session ثابت. دلیل : CLI ‏logtest مسیر eventchannel را دقیق شبیه‌سازی نمی‌کند و rule‌های همبستگی بدون session ثابت هرگز نمی‌خورند.
- افزوده : policy ‏retention آماده در `L1-02-wazuh-ism-retention-policy.json`، با هشدار درباره‌ی ism_template و flood stage.
- افزوده : تمرین WEF با دو تله‌ی واقعی : `agent.name` اشتباه و event تکراری (بخش 3.8).
- افزوده : بررسی گذشته‌نگر پنجره‌ی کور با archives در سناریو. دلیل : رفع خرابی بدون بستن شکاف، نصف کار است.
- افزوده : راهنمای بازسازی سناریو در lab (بخش 4.5)، تا سناریو را بدون پاسخ حل کنی.
- افزوده : تعریف FW01 ‏(OPNsense، 10.10.10.2، LAN ‏vtnet1). L1-03 باید همین را بسازد.
- افزوده : جدول «مفهوم ← نام فیلد در هر منبع» به‌عنوان یک عادت (بخش 2.5). پیشنهاد : این جدول را در repo خودت نگه دار و با هر منبع جدید کاملش کن.
- افزوده : پیشنهاد برای فصل‌های بعد : در L3-02 ‏(detection-as-code) تست خودکار rule‌ها با `wazuh-logtest -U` یا API ‏logtest در CI. این‌جا فقط اشاره شد.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏documentation.wazuh.com، release notes ‏4.14.11 | آخرین نسخه‌ی 4.14، تاریخ 25 نوامبر 2026 |
| ‏documentation.wazuh.com، Testing decoders and rules و reference ‏wazuh-logtest | سه phase، سوئیچ `-v`، بخش `<rule_test>`، API ‏`PUT /logtest` و `DELETE /logtest/sessions/{token}` |
| ‏documentation.wazuh.com، ossec.conf ‏remote و Configuring syslog | ‏`allowed-ips` اجباری است، `local_ip` پیش‌فرض همه‌ی interface‌ها |
| ‏documentation.wazuh.com، Rules Syntax ‏4.14 | ‏`if_matched_sid`، `timeframe`، `same_field`، `different_field` |
| ‏documentation.wazuh.com، Decoders Syntax ‏4.14 | ‏`program_name` با pcre2، `prematch` بعد از header ‏syslog، رابطه‌ی parent و child، الزام `order` همراه `regex` |
| ‏documentation.wazuh.com، Index lifecycle management ‏4.14 | ‏ISM، مثال 90 روز، ism_template برای `wazuh-alerts-*` |
| ‏Wazuh Google Group (چند thread) | فقط برای رفتار مشاهده‌شده : rule‌های 87700 و 87701 و `no_log`، رفتار ISM با flood stage و فایل‌های alert، prematch با program_name خالی، وضعیت 5.0 |
| ‏help.mikrotik.com و manual.mikrotik.com ‏(7.25) | ‏`remote-log-format` با default، syslog و cef، اضافه شدن CEF در 7.18، `syslog-time-format`، syslog فقط روی UDP |
| ‏learn.microsoft.com، صفحه‌ی Sysmon و Understanding Sysmon events | ‏Event‌های 27 تا 29، تاریخ انتشار صفحه |
| ‏Sysinternals blog و گزارش‌های خبری (The Register، TechRepublic) | ‏Sysmon for Linux ‏1.5، آزمایش Sysmon داخلی در Windows 11. منبع خبری، نه مستند رسمی |
| ‏learn.microsoft.com، Setting up a Source Initiated Subscription | ‏`NETWORK SERVICE` در `Event Log Readers` برای Security log |
| ‏learn.microsoft.com، Audit Policy Recommendations | ‏scope توصیه‌ها و این‌که DS Access فقط روی DC ثبت می‌شود. جدول‌ها خط به خط مقایسه نشد |
| ‏attack.mitre.org، Updates October 2026 | ‏v20 در 13 اکتبر 2026، و وجود v20.1 |
| ‏docs.securityonion.net و blog.securityonion.net | ‏2.4.211، پایان پشتیبانی 2.4 در 1 اکتبر 2026، Security Onion 3.2.0 |
| ‏forum.opnsense.org | تغییر header ‏filterlog به شکل RFC 5424 از 2024. پست کاربر، نه مستند رسمی |
| ‏docs.netgate.com، Raw Filter Log Format | ترتیب ستون‌های CSV ‏filterlog |

### 10.4 موارد نامطمئن برای تأیید در lab

1. رفتار pre-decoder روی خط MikroTik : این‌که `program_name` خالی می‌ماند و decoder فقط با prematch انتخاب می‌شود. و رفتار decoder بدون program_name وقتی pre-decoder یک program_name پیدا کرده یا خالی گذاشته.
2. این‌که ruleset ‏4.14.11 decoder داخلی برای MikroTik دارد یا نه.
3. فیلدهایی که decoder داخلی `pf` بیرون می‌کشد، شماره‌ها و توضیح rule‌های 87700، 87701، 87702، وجود `no_log` روی 87701، و آستانه‌ی 87702.
4. شکل دقیق خروجی wazuh-logtest : خط‌های `Trying rule`، نام rule ‏1، ترتیب فیلدها، ظاهر شدن `**Alert to be generated.` برای rule با `no_log`، و این‌که logtest آستانه‌ی `log_alert_level` را اعمال نمی‌کند.
5. سوئیچ `-U` در wazuh-logtest و قالبش.
6. این‌که هر session جدید logtest ‏ruleset را از دیسک دوباره load می‌کند.
7. رفتار Wazuh با گروه اختیاری PCRE2 که match نشده (پورت در خط ICMP).
8. شماره‌ی rule‌های 60106 و 60122، رفتار 40112 با `same_source_ip` روی event‌های eventchannel، و پایه بودن 61603 برای Sysmon 1.
9. این‌که پنجره‌ی زمانی همبستگی با زمان رسیدن event شمرده می‌شود.
10. نام گزینه‌های `different_dstport` و `different_dstip` در 4.14.
11. وجود `predecoder.timestamp` در alert ‏JSON، و نسخه‌ی پایگاه ATT&CK داخلی Wazuh که نام tactic را می‌سازد.
12. ‏topic‌های RouterOS برای login failure ‏(`system,error,critical`) و login success ‏(`account`)، topic پیام `:log info` در scheduler، نسخه‌ای که `remote-log-format` در آن اضافه شد، و شکل دقیق متن login در 7.x.
13. مسیر منوهای OPNsense، نام checkbox ‏RFC5424، رفتار پیش‌فرض log برای default block، و rule ‏anti-lockout.
14. شکل خط‌های `/var/ossec/logs/api.log`، نام پارامتر `force_single_group`، و متن خروجی `agent_groups -s`.
15. این‌که agent برای localfile ‏eventchannel تازه فقط event‌های جدید را می‌خواند.
16. نام فیلدهای فایل‌های `wazuh-remoted.state` و `wazuh-analysisd.state`.
17. نام فایل‌های rotate‌شده‌ی archives (`ossec-archive-08.json.gz`).
18. این‌که ISM فایل‌های alert روی دیسک manager را پاک نمی‌کند، و گیر کردن ISM در flood stage (هر دو گزارش انجمن).
19. ‏GUID‌های subcategory برای Credential Validation، Kerberos Authentication Service، Kerberos Service Ticket Operations، Logoff و Account Lockout در اسکریپت ویندوز.
20. نسخه‌ی 15.22 ‏Sysmon و جزئیات Sysmon داخلی Windows 11.
21. ‏tactic دقیق T1562 و T1070 بعد از تقسیم Defense Evasion در v19.
22. نیاز به restart ‏WinRM بعد از اضافه کردن `NETWORK SERVICE` به `Event Log Readers`.
23. نوع فیلد `data.win.eventdata.ipAddress` در index template ‏Wazuh ‏(keyword یا ip) و رفتار wildcard و CIDR در DQL.
24. شکل decode ‏tcpdump برای SYSLOG.
25. پیش‌فرض `log_alert_level` برابر 3 در نصب 4.14.11.
26. نبود TLS روی listener ‏syslog خود Wazuh.
27. این‌که rule با `<program_name>` روی event بدون decoder هم امتحان می‌شود (پاسخ سؤال 12).
28. این‌که tcpdump بسته را قبل از firewall محلی manager می‌بیند (پاسخ سؤال 20). این رفتار عمومی Linux است، ولی در lab خودت با یک ufw deny تست کن.

## پاسخ‌نامه‌ی آزمون

**پاسخ 1 : ج.**
‏`location` ‏IP فرستنده‌ی بسته است که remoted ثبت کرده.
‏`agent.name` برای همه‌ی syslog‌ها خود manager است. `predecoder.hostname` را فرستنده می‌نویسد. `manager.name` نام manager است.
یادت باشد روی UDP حتی `location` هم جعل‌پذیر است.

**پاسخ 2 : ب.**
134 = 16 × 8 + 6. facility ‏16 یعنی local0 و severity ‏6 یعنی info. این همان PRI ‏FW01 در سناریو است.
‏local5.info می‌شود 174، که MikroTik ما می‌فرستد.

**پاسخ 3.**
‏Phase 1 ‏(pre-decoding) : ثابت می‌کند header شناخته شد (زمان، hostname، program_name). درباره‌ی محتوا چیزی نمی‌گوید.
‏Phase 2 ‏(decoding) : ثابت می‌کند کدام decoder برنده شد و چه فیلدهایی بیرون آمد. نمی‌گوید rule ای می‌خورد.
‏Phase 3 ‏(filtering) : ثابت می‌کند کدام rule برنده شد و level چند است. ثابت نمی‌کند event در alerts.json نوشته می‌شود (آستانه)، به indexer می‌رسد یا در dashboard دیده می‌شود.
و هیچ‌کدام ثابت نمی‌کند event اصلاً به manager می‌رسد. logtest خط را از تو می‌گیرد، نه از شبکه.

**پاسخ 4 : ج.**
‏level زیر آستانه به alerts.json نمی‌رود. archives خاموش است. پس روی manager هیچ اثری نمی‌ماند.
فقط روی خود source هست، و برای syslog ‏UDP حتی آن‌جا هم معمولاً نیست.

**پاسخ 5.**
نه. آستانه‌ی سراسری همه‌ی rule‌های زیر 6 را روی همه‌ی agent‌ها بی‌صدا حذف می‌کند.
در L1-01، کلید پرونده‌ی T-1027 یک 4624 با level 3 بود. با آستانه‌ی 6 حتی در جست‌وجو هم پیدا نمی‌شد.
راه درست : ده rule پرسروصدا را پیدا کن (`rule.id` با بیشترین تعداد در هفته)، و برای هر کدام exception دقیق یا level پایین‌تر بگذار، یا آن‌ها را از صف triage بیرون ببر بدون این‌که از index حذف شوند (فیلتر صف با `rule.level >= 10`، نه آستانه‌ی نوشتن).

**پاسخ 6.**
‏`timestamp` ‏07:31:40Z است ولی `predecoder.timestamp` ‏11:01:40. اختلاف دقیقاً 3:30.
ساعت router روی Asia/Tehran است، نه UTC.
اثر : alert در dashboard در جای درست است، چون با زمان manager مرتب می‌شود. ولی هر کس متن `full_log` را در timeline کنار event‌های UTC ویندوز بگذارد، رویداد را سه و نیم ساعت جابه‌جا می‌کند.
رفع : `/system clock set time-zone-name=UTC` و NTP به DC01.

**پاسخ 7.**

```xml
<decoder name="mikrotik-logout">
  <prematch type="pcre2">user \S+ logged out from </prematch>
  <regex type="pcre2">user (\S+) logged out from ([0-9a-fA-F.:]+) via (\S+)</regex>
  <order>dstuser, srcip, login_service</order>
</decoder>

<rule id="101203" level="3">
  <decoded_as>mikrotik-logout</decoded_as>
  <description>L1-02: MikroTik logout of $(dstuser) from $(srcip) via $(login_service)</description>
  <group>local,l102,mikrotik,authentication,</group>
</rule>
```

تست : خط سؤال در logtest. Phase 2 باید `name: 'mikrotik-logout'` و سه فیلد را نشان بدهد. Phase 3 ‏`id: '101203'`.
یک تست منفی هم : خط login success نباید این decoder را بخورد.
101203 در بازه‌ی L1-02 آزاد است.
کاربرد : طول session با فاصله‌ی login و logout. session یک‌ثانیه‌ای از attacker segment همان الگوی T-1027 است.

**پاسخ 8.**

```xml
<rule id="101232" level="10" frequency="10" timeframe="60" ignore="120">
  <if_matched_sid>101230</if_matched_sid>
  <same_srcip />
  <different_dstip />
  <description>L1-02: FW01 horizontal scan from $(srcip): 10 destinations in 60 s</description>
  <mitre><id>T1046</id></mitre>
  <group>local,l102,opnsense,firewall,recon,</group>
</rule>
```

‏`same_srcip` یعنی همه از یک منبع. `different_dstip` یعنی مقصدها متفاوت. این فرق horizontal scan ‏(یک پورت، چند host) با vertical scan ‏(یک host، چند پورت، 101231) است.
یک محدودیت : 101230 فقط block‌های attacker segment را می‌گیرد. برای منبع‌های دیگر باید به 87701 وصل شوی و حجم را بسنجی.
‏tactic ‏Discovery است. شماره‌ی technique ‏T1046 (Network Service Discovery).

**پاسخ 9 : ب.**
‏System و Application را هر کسی می‌تواند بخواند. Security نیاز به عضویت `NETWORK SERVICE` در `Event Log Readers` دارد.
بعد از اضافه کردن، WinRM را restart کن یا host را reboot کن.

**پاسخ 10.**
‏`data.win.system.computer`. `agent.name` نام collector ‏(WS02) است.

```text
agent.name:WS02 and data.win.system.computer:WS01.corp.internal and data.win.system.eventID:4625
```

**پاسخ 11.**
‏87700 خورد و فرزندانش به ترتیب امتحان شدند. 87701 اولین فرزند منطبق بود و برنده شد. موتور دیگر سراغ فرزندان بعدی 87700، از جمله rule تو، نرفت.
‏87701 ‏`no_log` دارد، پس alert هم نوشته نمی‌شود.
راه اول : ‏rule را فرزند 87701 کن (`<if_sid>87701</if_sid>`). تمیز، بدون دست زدن به ruleset داخلی، پایدار در upgrade.
راه دوم : 87701 را با `overwrite="yes"` بدون `no_log` بازنویسی کن. همه‌ی block‌ها را log می‌کند و بعد از هر upgrade باید با نسخه‌ی داخلی جدید مقایسه شود.
ترجیح : راه اول. بعدش با `-v` ببین `Trying rule` ‏rule تو آمده.

**پاسخ 12.**

```xml
<rule id="101261" level="10">
  <program_name>silence-check</program_name>
  <match>log source silent</match>
  <description>L1-02: silence check on SRV-LNX01 reports a silent log source or a failed check</description>
  <group>local,l102,siem_health,</group>
</rule>
```

‏decoder جدید لازم نیست، چون pre-decoder ‏`program_name` را از `silence-check:` بیرون می‌کشد و rule با `<program_name>` روی آن فیلتر می‌کند.
در logtest تأیید کن. اگر یک decoder داخلی دیگر این خط را گرفت و rule ‏101261 امتحان نشد، `-v` نشان می‌دهد.
‏level ‏10 چون سکوت یک source یعنی SOC بخشی از محیط را نمی‌بیند. این خودش یک حادثه‌ی عملیاتی است و شاید امنیتی.

**پاسخ 13 : الف.**
‏`ism_template` فقط به index‌هایی وصل می‌شود که بعد از ساخت policy ساخته شده‌اند.
برای index‌های موجود : `POST _plugins/_ism/add/wazuh-alerts-*` با `policy_id`. بعد با `_plugins/_ism/explain` تأیید کن.
اگر policy وصل است و باز حذف نمی‌شود، flood stage دیسک را چک کن.

**پاسخ 14.**
‏1 ‏ProcessCreate : چه چیزی، با چه command line، از کدام parent اجرا شد.
‏3 ‏NetworkConnect : کدام process به کجا وصل شد.
‏11 ‏FileCreate : چه فایلی کجا نوشته شد.
‏13 ‏RegistryEvent ‏(set value) : ‏persistence در Run key و مشابه.
پاسخ‌های قابل قبول دیگر : Sysmon 10، 22 و 7.
نبود Sysmon 10 برای LSASS دلیل‌های دیگری هم می‌تواند داشته باشد : config، Event 10 را برای LSASS فیلتر کرده یا فقط `GrantedAccess` خاص را ثبت می‌کند؛ agent آن channel را نمی‌خواند؛ rule آن event را level صفر داده؛ یا dump با روشی انجام شده که handle ‏process باز نمی‌کند. «ندیدم» را با بررسی config و خط لوله ثابت کن، نه با فرض.

**پاسخ 15.**
‏`0xc0000064` یعنی نام کاربر وجود ندارد. 300 نام متفاوت از یک IP یعنی user enumeration یا spray با فهرست نام حدسی (T1110.003 یا T1087).
‏`0xc000006a` یعنی کاربر هست ولی password غلط است. اگر در spray ‏`0xc000006a` ببینی، یعنی مهاجم نام‌های واقعی را دارد. این بدتر است، چون یعنی قبلاً enumeration موفق داشته یا فهرست را از جای دیگری گرفته.
قدم بعدی : آیا برای هر کدام از این حساب‌ها از 10.10.99.5 یک 4624 یا 4768 موفق هست؟

**پاسخ 16.**
اول : آیا همه‌ی درخواست‌ها در یک session بودند؟ یعنی `token` برگشتی از اولین درخواست در بدنه‌ی درخواست‌های بعدی فرستاده شد؟
بدون آن هر event در session تازه است و حافظه‌ی همبستگی خالی است.
بعد : timeframe. اگر بین درخواست‌ها بیشتر از پنجره صبر کردی، شمارش از نو است.
و آخر : با `-v` ببین rule همبستگی اصلاً امتحان شد یا یک فرزند دیگر جلوتر خورد.

**پاسخ 17.**
نه، نصف کار تمام شده.
باید بپرسم در پنجره‌ی کور چه چیزی دیده نشد : event‌ها را از خود host بیرون بکشم (`wevtutil epl` با بازه‌ی زمانی)، hash بگیرم، و یک بررسی سریع روی process‌ها، اتصال‌ها و فایل‌های اجرایی جدید انجام بدهم.
اگر log بازنویسی شده، بخشی از پنجره برای همیشه رفته و این باید در ticket ثبت شود.
بعد پیشگیری : silence check و audit تغییرهای config.

**پاسخ 18.**

```text
data.win.system.eventID:4624 and data.win.eventdata.logonType:10 and not data.win.eventdata.ipAddress:10.10.10.*
```

دام : اگر `data.win.eventdata.ipAddress` در index template از نوع keyword باشد، CIDR ‏(`10.10.10.0/24`) کار نمی‌کند و باید wildcard بزنی. اگر از نوع ip باشد، برعکس : CIDR کار می‌کند و wildcard نه.
نوع را چک کن : `GET wazuh-alerts-*/_mapping/field/data.win.eventdata.ipAddress`.
یک دام دیگر : مقدارهای `-` و `127.0.0.1` هم «خارج از 10.10.10.*» حساب می‌شوند. آن‌ها را هم صریح کنار بگذار.

**پاسخ 19.**
1. دامنه را دقیق کن : فقط 4625 از DC01 گم شده. اتصال agent و channel ‏Security سالم‌اند (4624 و 4769 می‌آیند).
2. روی DC01 ببین event نوشته می‌شود : `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 1`.
3. اگر آخرین 4625 روی خود DC هم مال پنجشنبه است : audit policy. `auditpol /get /subcategory:"Logon"`، و مهم‌تر، 4719 روی DC01 حوالی پنجشنبه 18:00Z. ‏subject آن event می‌گوید چه کسی. `gpresult /h` و تغییر GPO (5136 روی object ‏GPO اگر Directory Service Changes روشن است).
4. اگر 4625 روی DC هست ولی در Wazuh نیست : config ‏agent ‏(query ‏XPath در localfile ‏Security که 4625 را حذف کرده)، group‌های agent، rule محلی با `overwrite` که 60122 را level صفر کرده، یا `log_alert_level`.
5. ‏severity : خاموش شدن failure auditing روی DC می‌تواند کار مهاجم باشد (T1562.002). تا ثابت نشده change مجاز بوده، به Tier 2 خبر بده.
محتمل‌ترین علت‌ها به ترتیب : تغییر GPO ‏audit، تغییر config ‏agent یا rule روی manager، و در آخر عمل عمدی مهاجم. ولی سومی را با شاهد رد کن، نه با احتمال.

**پاسخ 20.**
شکست 1 : پذیرش. بسته در tcpdump هست ولی در archives نیست. یعنی remoted آن را قبول نکرده یا به آن نرسیده.
علت‌های محتمل : 10.10.20.1 در `allowed-ips` نیست، یا firewall محلی manager ‏(ufw) آن را می‌اندازد. tcpdump بسته را قبل از firewall محلی می‌بیند، پس دیدن بسته ثابت نمی‌کند به socket ‏remoted رسیده.
شکست 2 : فرمت. پیام بعد از `<174>` بلافاصله `firewall,info` است : بدون زمان و hostname. یعنی روی این router ‏`remote-log-format` روی default است. رفع : `remote-log-format=syslog`، و ساعت روی UTC.
یک نکته : decoder ‏`mikrotik-fw` این فصل روی بدنه کار می‌کند و احتمالاً همین خط را هم decode می‌کند. ولی rule ‏101201 فقط منبع 10.10.99.0/24 را می‌گیرد. پس حتی بعد از رفع، برای ترافیک شعبه alert ای نمی‌آید، که درست است. اگر مشتری الگوی دیگری می‌خواهد، rule جدا لازم است.
و identity ‏router را یکتا کن (مثلاً `BR1-RTR`)، نه `MikroTik`.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : event، alert، archive

پاسخ نمونه :
- ‏event هر خطی است که به analysisd رسید.
- ‏alert ‏eventی است که rule برنده‌اش level ‏>= `log_alert_level` داشت و `no_log` نداشت. فقط alert‌ها به alerts.json و indexer و dashboard می‌روند.
- ‏archive همه‌ی event‌هاست، فقط اگر `logall` یا `logall_json` روشن باشد.
- ‏eventی که alert نشد : در archives اگر روشن است، وگرنه روی خود source. برای تست منطق، همان خط را در wazuh-logtest می‌دهم.

ممتحن واقعاً چه چیزی را می‌سنجد : آیا می‌دانی dashboard همه‌ی داده نیست.
پاسخ ضعیف : «همه چیز در SIEM هست، فقط باید جست‌وجو کرد.» نشان می‌دهد هرگز دنبال eventی نگشته که نبوده.
سؤال بعدی محتمل : «چرا archives را همیشه روشن نگه نمی‌داری؟» پاسخ کوتاه : حجم چند برابر، هزینه‌ی دیسک، و داده‌ی حساس بیشتر. فقط موقع عیب‌یابی یا با retention کوتاه.

### پاسخ 2 ‏[L1] : سفر یک 4624

پاسخ نمونه :
- ‏LSASS روی host آن را در Security می‌نویسد، اگر audit ‏Logon ‏Success روشن باشد.
- ‏agent با localfile ‏eventchannel آن را می‌خواند و روی TCP 1514، رمزشده، به manager می‌فرستد.
- ‏remoted می‌گیرد، analysisd ‏decode می‌کند (decoder ‏windows_eventchannel) و rule ‏logon موفق رویش می‌نشیند.
- اگر level از آستانه بالاتر است، در alerts.json نوشته می‌شود، Filebeat به indexer می‌برد و در dashboard دیده می‌شود.
- در هر hop یک راه اثبات دارم، از `Get-WinEvent` تا `filebeat test output`.

ممتحن واقعاً چه چیزی را می‌سنجد : این‌که جزءها را می‌شناسی و می‌توانی hop به hop عیب‌یابی کنی.
پاسخ ضعیف : «agent می‌فرستد به SIEM.» هیچ نقطه‌ی شکستی را نمی‌شناسد.
سؤال بعدی محتمل : «اگر agent یک ساعت قطع باشد چه می‌شود؟» پاسخ کوتاه : agent بعد از وصل شدن ادامه می‌دهد، ولی `timestamp` ‏alert زمان رسیدن است. اگر Security log در آن مدت بازنویسی شده باشد، event برای همیشه رفته.

### پاسخ 3 ‏[L1] : یک source ساکت شده

پاسخ نمونه :
- اول restart نمی‌کنم. restart ممکن است شاهد را از بین ببرد و علت را پنهان کند.
- دقیق می‌کنم چه چیزی ساکت شده : کل host یا یک channel؟ از کی؟
- اگر فقط یک channel است، اتصال سالم است و مشکل در تولید یا config است.
- بعد hop به hop از مبدأ : event روی host نوشته می‌شود؟ agent آن را می‌خواند؟ به manager می‌رسد؟ decoder و rule؟
- زمان شروع سکوت را با change‌ها مقایسه می‌کنم : GPO، config ‏agent، group، rule.
- و در آخر، شکاف را می‌بندم و ثبت می‌کنم چه چیزی برای همیشه رفته.

ممتحن واقعاً چه چیزی را می‌سنجد : روش، نه حدس. و این‌که سکوت را به‌عنوان یک ریسک امنیتی هم می‌بینی.
پاسخ ضعیف : «agent را restart می‌کنم.» پاسخ آشکار و ناقص. شاید درست شود، ولی نمی‌دانی چرا خراب شد، شکاف را نمی‌بینی، و اگر کار مهاجم بوده، شاهد را از دست داده‌ای.
سؤال بعدی محتمل : «اگر سکوت کار مهاجم باشد، چه چیزی می‌بینی؟» پاسخ کوتاه : 4719، 1102، Sysmon Event 4 یا 16، توقف سرویس agent (7036 در System)، و یک قطع ناگهانی وسط فعالیت عادی.

### پاسخ 4 ‏[L1] : Event ID‌های اصلی و 4688

پاسخ نمونه :
- ‏4624 و 4625 ‏logon، 4672 ‏logon با privilege، 4688 ‏process، 4720 ساخت حساب، 4728 و 4732 و 4756 عضویت گروه، 4740 قفل حساب، 4768 و 4769 ‏Kerberos، 4776 ‏NTLM، 7045 نصب service، 1102 پاک شدن log، 4719 تغییر audit.
- ‏4688 بدون `Include command line in process creation events` فقط نام process را دارد. `powershell.exe` بدون آرگومان تقریباً هیچ نمی‌گوید.

ممتحن واقعاً چه چیزی را می‌سنجد : شناخت پایه و این‌که می‌دانی event‌ها پیش‌شرط تنظیمی دارند.
پاسخ ضعیف : فهرست حفظی بدون این‌که بداند کدام روی DC و کدام روی host ثبت می‌شود.
سؤال بعدی محتمل : «4776 روی کجا ثبت می‌شود؟» پاسخ کوتاه : برای حساب دامنه روی DC، برای حساب محلی روی خود host.

### پاسخ 5 ‏[L2] : UDP، TCP یا TLS

پاسخ نمونه :
- ‏UDP ساده‌ترین است ولی بی‌صدا گم می‌شود، رمز ندارد و فرستنده جعل‌پذیر است.
- ‏TCP تحویل را بهتر می‌کند. TLS رمز و احراز هویت اضافه می‌کند.
- پیشنهادم : اگر تجهیز TLS دارد، TLS به یک relay مثل rsyslog یا syslog-ng، و از relay به SIEM. relay صف هم می‌دهد.
- اگر تجهیز فقط UDP دارد (مثلاً syslog در RouterOS)، syslog را در segment مدیریت نگه می‌دارم، allowed-ips را محدود می‌کنم و heartbeat می‌گذارم تا گم شدن را ببینم.

ممتحن واقعاً چه چیزی را می‌سنجد : این‌که trade-off را می‌بینی، نه این‌که یک جواب حفظی بدهی.
پاسخ ضعیف : «همیشه TLS.» بدون توجه به این‌که خیلی تجهیزات ندارند و SIEM هم ممکن است listener ‏TLS نداشته باشد.
سؤال بعدی محتمل : «Wazuh خودش TLS روی syslog دارد؟» پاسخ کوتاه : تا جایی که در مستندات 4.x دیدم نه. راه رایج relay است یا agent روی یک سرور که فایل syslog را می‌خواند.

### پاسخ 6 ‏[L2] : نوشتن و تست decoder

پاسخ نمونه :
- با 5 تا 10 خط واقعی شروع می‌کنم، شامل حالت‌های لبه : ICMP، روز یک‌رقمی، IPv6.
- در logtest می‌بینم Phase 1 چه چیزی را شناخت. اگر program_name هست، decoder را با آن فیلتر می‌کنم.
- ‏prematch را روی متنی می‌گذارم که همیشه هست. regex را با PCRE2 و جدا تست می‌کنم.
- از نام‌های ثابت مثل srcip و dstip استفاده می‌کنم تا normalization و `same_srcip` کار کند.
- تست مثبت و منفی در logtest، بعد `wazuh-analysisd -t`، restart، و یک event واقعی تا dashboard.

ممتحن واقعاً چه چیزی را می‌سنجد : روش تست، و شناخت محدودیت‌ها.
پاسخ ضعیف : «یک regex می‌نویسم که خط را بگیرد.» بدون تست منفی، بدون فکر به normalization.
سؤال بعدی محتمل : «decoder تو درست است ولی Phase 2 نام decoder دیگری را نشان می‌دهد. چرا؟» پاسخ کوتاه : یک decoder داخلی زودتر load شده و همان خط را گرفته. یا decoder خودم را فرزند آن کنم یا شرط تشخیص را دقیق‌تر.

### پاسخ 7 ‏[L2] : rule نمی‌خورد ولی decoder درست است

پاسخ نمونه :
- ‏`wazuh-logtest -v` می‌زنم و دنبال خط `Trying rule: <id من>` می‌گردم.
- اگر نیست، مشکل جای rule در درخت است : یک فرزند داخلی جلوتر خورده. rule را به دقیق‌ترین rule داخلی منطبق وصل می‌کنم.
- اگر هست و نخورده، شرط‌ها را با فیلدهای Phase 2 مقایسه می‌کنم : نام فیلد ثابت یا پویا، حروف بزرگ و کوچک، anchor‌های regex.
- اگر خورده و alert نمی‌بینم، hop بعد : آستانه، alerts.json، indexer.

ممتحن واقعاً چه چیزی را می‌سنجد : شناخت درخت rule و «اولین فرزند منطبق برنده است».
پاسخ ضعیف : «regex ‏rule را عوض می‌کنم.» پاسخ آشکار و ناقص. ممکن است rule اصلاً امتحان نشود و هر تغییری بی‌اثر باشد.
سؤال بعدی محتمل : «چرا 87701 را overwrite نمی‌کنی؟» پاسخ کوتاه : می‌شود، ولی بعد از هر upgrade باید با نسخه‌ی داخلی جدید مقایسه شود. فرزند گرفتن تمیزتر است.

### پاسخ 8 ‏[L2] : agent یا WEF

پاسخ نمونه :
- ‏agent : یک خط لوله‌ی ساده، به‌علاوه‌ی FIM، inventory و پاسخ فعال. پیش‌فرض من.
- ‏WEF : وقتی اجازه‌ی نصب agent روی همه را ندارم، یا یک مسیر دوم مستقل می‌خواهم، یا برای DC‌هایی که مالکشان نصب نرم‌افزار سوم را نمی‌پذیرد.
- ‏WEF هزینه دارد : collector، WinRM، `Event Log Readers`، پایش `wecutil gr`، و این‌که در SIEM ‏host واقعی در فیلد computer است.

ممتحن واقعاً چه چیزی را می‌سنجد : trade-off و شناخت تله‌های عملیاتی.
پاسخ ضعیف : «WEF بهتر است چون agentless است.» نمی‌داند collector و agent روی collector همان جزء اضافه‌اند.
سؤال بعدی محتمل : «اگر هر دو را داشته باشی چه می‌شود؟» پاسخ کوتاه : event تکراری، و rule‌های frequency دو برابر می‌شمارند. باید یکی را برای آن event‌ها کنار بگذاری.

### پاسخ 9 ‏[L2] : time zone در investigation

پاسخ نمونه :
- همه را به UTC تبدیل می‌کنم و منبع هر زمان را می‌نویسم : زمان host یا زمان دریافت SIEM.
- برای syslog ‏BSD که time zone ندارد، از قبل می‌دانم ساعت هر تجهیز روی چه منطقه‌ای است، یا اختلاف `predecoder.timestamp` و `timestamp` را اندازه می‌گیرم.
- یک event مشترک بین دو منبع پیدا می‌کنم (مثلاً اتصال 445 در MikroTik و 4624 روی WS01) و اختلاف را کالیبره می‌کنم.
- اختلاف ساعت host‌ها با منبع زمان را هم چک می‌کنم، و 4616 را برای تغییر ساعت.

ممتحن واقعاً چه چیزی را می‌سنجد : دقت در timeline.
پاسخ ضعیف : «زمان را از SIEM می‌خوانم.» نمی‌داند SIEM چند زمان دارد و کدام زمان رسیدن است.
سؤال بعدی محتمل : «dashboard زمان را به چه وقتی نشان می‌دهد؟» پاسخ کوتاه : به time zone مرورگر، مگر در تنظیمات dashboard عوض شده باشد. در ticket همیشه UTC بنویس.

### پاسخ 10 ‏[L2] : Sysmon و 4688

پاسخ نمونه :
- پاسخ آشکار «نه، Sysmon 1 بهتر است» ناقص است.
- ‏Sysmon 1 غنی‌تر است : hash، `OriginalFileName`، parent کامل.
- ولی Sysmon یک سرویس است که می‌شود متوقف یا config‌اش را خراب کرد، و config ممکن است process‌هایی را فیلتر کند.
- ‏4688 از خود سیستم‌عامل است و یک منبع مستقل دوم. اگر Sysmon ساکت شد و 4688 هنوز می‌آید، هم شاهد داری و هم نشانه‌ی دست‌کاری.
- حجم را می‌سنجم. اگر هزینه مسئله است، 4688 را روی host‌های حساس نگه می‌دارم.

ممتحن واقعاً چه چیزی را می‌سنجد : فکر کردن به افزونگی و مقاومت در برابر تضعیف دفاع.
پاسخ ضعیف : «نه، تکراری است.» حجم را دیده، مقاومت را ندیده.
سؤال بعدی محتمل : «اگر Sysmon را متوقف کنند چه ثبت می‌شود؟» پاسخ کوتاه : Sysmon Event 4 (اگر فرصت نوشتن داشته باشد)، 7036 در System برای تغییر وضعیت service، و سکوت ناگهانی channel.

### پاسخ 11 ‏[L3] : تعیین retention

پاسخ نمونه :
- اول الزام قانونی و قراردادی مشتری. این را مشتری و مشاورش تعیین می‌کنند، نه من.
- بعد سؤال investigation : اگر نفوذ دو ماه پیش شروع شده باشد، داده‌ی کافی داریم؟ dwell time در گزارش‌های عمومی معمولاً هفته‌ها تا ماه‌هاست.
- بعد هزینه : داغ برای جست‌وجوی روزانه، سرد برای بازیابی.
- و ریسک : log داده‌ی شخصی دارد. نگهداری بیشتر یعنی نشت بزرگ‌تر. محل نگهداری و امحا را مکتوب می‌کنم.
- یک پیشنهاد معمول : 30 تا 90 روز داغ، 12 ماه یا بیشتر سرد. عدد نهایی را مشتری امضا می‌کند.

ممتحن واقعاً چه چیزی را می‌سنجد : این‌که retention تصمیم کسب‌وکار است، نه تنظیم فنی.
پاسخ ضعیف : «90 روز، چون پیش‌فرض است.»
سؤال بعدی محتمل : «اگر دیسک پر شود چه می‌شود؟» پاسخ کوتاه : در Wazuh indexer بعد از flood stage، index‌ها read-only می‌شوند و alert جدید نوشته نمی‌شود. دیسک را پایش کن، نه فقط retention را.

### پاسخ 12 ‏[L3] : پایش سلامت source برای 300 endpoint

پاسخ نمونه :
- یک inventory منبع با حداکثر سکوت مجاز هر کدام. DC‌ها چند دقیقه، کلاینت‌ها بیشتر، و کلاینت خاموش در شب قابل انتظار است.
- برای agent : وضعیت اتصال، و جدا از آن آخرین event به ازای channel کلیدی (Security، Sysmon).
- برای syslog : heartbeat از هر تجهیز.
- یک job دوره‌ای که از indexer آخرین event هر منبع را می‌پرسد و سکوت را به یک event در خود SIEM تبدیل می‌کند.
- ‏baseline حجم : افت ناگهانی 80 درصدی هم یک نشانه است، حتی اگر صفر نشده.
- و پایش زنجیره‌ی خود SIEM : صف analysisd، event‌های dropped، Filebeat، دیسک indexer.

ممتحن واقعاً چه چیزی را می‌سنجد : طراحی در مقیاس و فکر به false positive‌های همین پایش.
پاسخ ضعیف : «alert ‏agent disconnected کافی است.» agent وصل با channel خالی را نمی‌بیند.
سؤال بعدی محتمل : «لپ‌تاپ‌هایی که شب خاموش‌اند را چطور از سکوت مشکوک جدا می‌کنی؟» پاسخ کوتاه : حداکثر سکوت جدا برای کلاس دستگاه، و مقایسه با event‌های shutdown ‏(6006 یا 1074) قبل از سکوت.

### پاسخ 13 ‏[L3] : جلوگیری از شکستن بی‌صدای detection

پاسخ نمونه :
- ‏config و rule‌ها در Git، با review.
- برای هر rule مهم یک «canary» : یک خط نمونه که باید همان rule و level را بدهد. CI آن را با API ‏logtest تست می‌کند.
- بعد از هر تغییر یا upgrade، همان canary‌ها روی manager زنده.
- ‏`wazuh-analysisd -t` قبل از هر restart.
- پایش سکوت و حجم به ازای rule گروه : اگر rule ای که هر روز صد بار می‌خورد یک روز صفر شد، alert.
- تغییرهای سراسری مثل `log_alert_level` فقط با change ‏request.

ممتحن واقعاً چه چیزی را می‌سنجد : detection-as-code و این‌که detection را نرم‌افزار می‌بینی که تست می‌خواهد.
پاسخ ضعیف : «با دقت تغییر می‌دهیم.»
سؤال بعدی محتمل : «یک مثال از شکستن بی‌صدا؟» پاسخ کوتاه : rule سفارشی که فرزند parent گروه است و فرزند داخلی جدیدی در upgrade جلویش سبز می‌شود.

### پاسخ 14 ‏[L1 و L2] : تجربه‌ی عیب‌یابی خط لوله

پاسخ نمونه (از lab، با صداقت درباره‌ی این‌که lab است) :
- ‏firewall ‏OPNsense را به Wazuh وصل کردم. log در archives بود ولی rule سفارشی من هیچ‌وقت alert نمی‌داد.
- ‏hop به hop رفتم : tcpdump، archives، logtest.
- با `wazuh-logtest -v` دیدم rule من اصلاً امتحان نمی‌شود، چون فرزند parent گروه بود و یک فرزند داخلی با `no_log` زودتر می‌خورد.
- ‏rule را فرزند همان rule داخلی کردم. بعد هنوز alert نیامد، و دیدم آستانه‌ی alert در ossec.conf بالا برده شده بود. آن هم یک پنجره‌ی کور 20 ساعته ساخته بود.
- با archives یک بررسی گذشته‌نگر روی 4624‌های آن پنجره انجام دادم.
- درس : هر شاهد فقط hop خودش را ثابت می‌کند، و هر خرابی خط لوله یک پنجره‌ی کور دارد.

ممتحن واقعاً چه چیزی را می‌سنجد : این‌که واقعاً دست به کار شده‌ای، روش داری و درس عمومی می‌گیری.
پاسخ ضعیف : داستان کلی بدون دستور، زمان یا نتیجه. یا ادعای تجربه‌ی محیط عملیاتی که با دو سؤال فرو می‌ریزد.
سؤال بعدی محتمل : «از کجا فهمیدی rule امتحان نشده؟» پاسخ کوتاه : در خروجی `-v` خط `Trying rule` با id من نبود، در حالی که parent ‏matched بود.

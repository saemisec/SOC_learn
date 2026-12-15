# L1-05 : Network security monitoring

> جست‌وجوی وب در نوشتن این فصل انجام شد (11 دسامبر 2026). فهرست منابع و چیزهایی که چک شد در بخش 10.3 است.
> نسخه‌ها در این فصل : Security Onion 2.4.211 (همان L1-03؛ ‏2.4 از 1 اکتبر 2026 ‏EOL است)، Suricata 8.0.x داخل SO (طبق release notes، ‏2.4.201 آن را به 8.0.3 برد)، Zeek 8.0.x داخل SO (طبق وبلاگ SO، ‏2.4.210 آن را به 8.0.6 برد)، مستندات Suricata 8.0.3 برای syntax ‏rule و threshold، Wazuh 4.14.11، Sysmon 15.21 با schema 4.91، Windows 11 24H2 روی WS01، Ubuntu 24.04 روی SRV-LNX01، Windows PowerShell 5.1، MITRE ATT&CK v20.1.
> همه‌ی نمونه‌ها ساختگی‌اند : alert‌ها، رکوردهای Zeek، تکه‌های PCAP، event‌های Sysmon و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با فصل‌های L1-01 تا L1-04 سازگارند.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست.
> زمان‌ها به UTC. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : ‏SOC in Action یکشنبه 13 دسامبر 2026. سناریو (ticket ‏T-1052) دوشنبه 14 دسامبر 2026.
> پیش‌نیاز : L1-03 (lab، Security Onion و mirror)، BASE-05 (خواندن DNS، HTTP و TLS در PCAP، الگوی beacon، tshark)، L1-01 (verdict و ticket)، L1-02 (rule ‏Wazuh و shadowing). این فصل نصب lab را توضیح نمی‌دهد.
> فایل‌های همراه در پوشه‌ی `L1-05/` :
> `L1-05-suricata.rules`، `L1-05-threshold.conf`، `L1-05-Set-LabDnsZone.ps1`، `L1-05-lab-http-server.py`، `L1-05-Invoke-UaSimulation.ps1`، `L1-05-nsm-pivot.sh`، `L1-05-alert-noise-report.py`، `L1-05-wazuh-rules.xml`، `L1-05-nsm-triage-checklist.md`.

## 1. هدف فصل

یک alert ‏IDS فقط می‌گوید یک رشته از روی سیم رد شد.
نمی‌گوید کدام process آن را فرستاد، اتصال موفق بود یا نه، چند بار تکرار شد، و چه چیزی برگشت.
این فصل یاد می‌دهد از یک alert ‏Suricata در Security Onion شروع کنی، با Zeek به metadata همان اتصال برسی، با PCAP محتوای واقعی را ببینی، و با Sysmon به process روی host برسی.
یاد می‌گیری یک rule ‏Suricata را فیلد به فیلد بخوانی، و یک rule پرسروصدا را درست ساکت کنی، بدون این‌که مهاجم را هم ساکت کنی.
در SOC واقعی این کار روزمره‌ی Tier 1 روی کنسول NSM است، و همان سؤالی است که در مصاحبه می‌پرسند : «یک alert ‏ET TROJAN داری؛ از کجا می‌فهمی host واقعاً آلوده است؟»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : alert ای که چیزی را ثابت نمی‌کند

صبح دوشنبه، در صف Alerts ‏Security Onion این را می‌بینی :

```text
L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)   count 1
source 10.10.10.21 -> destination 10.10.99.5:80
```

یک junior دو نتیجه‌ی سریع می‌گیرد.
اول : «count یک است، پس یک بار اتفاق افتاده، احتمالاً اتفاقی.»
دوم : «UA مخرب دیده شده، پس WS01 آلوده است.»
هر دو می‌تواند غلط باشد.

‏count یک است چون rule ‏threshold دارد و فقط اولین alert هر ساعت را نشان می‌دهد. Zeek در همان ساعت 32 درخواست ثبت کرده.
و «UA مخرب دیده شد» یعنی یک رشته در header بود. هر برنامه‌ای می‌تواند هر UA ای بفرستد : یک تحلیل‌گر با curl، یک scanner، یک ابزار تست.

‏alert یک ادعاست. evidence چیزی است که آن ادعا را ثابت یا رد می‌کند.
کل این فصل درباره‌ی فاصله‌ی این دو است.

### 2.2 سه لایه‌ی داده‌ی NSM

‏BASE-05 بخش 2.2 این سه را از دید PCAP توضیح داد. این‌جا از دید کنسول SOC :

| لایه | ابزار در SO | به چه سؤالی جواب می‌دهد | به چه سؤالی جواب نمی‌دهد | نگهداری معمول |
|---|---|---|---|---|
| ‏alert | ‏Suricata | آیا ترافیکی با یک الگوی شناخته‌شده جور شد؟ | موفق بود؟ چند بار؟ کدام process؟ | طولانی، کم‌حجم |
| ‏metadata | ‏Zeek (و رکوردهای protocol ‏Suricata) | چه کسی با چه کسی، کی، چقدر، با چه protocol و چه نتیجه‌ای حرف زد؟ | دقیقاً چه بایت‌هایی رفت؟ | متوسط، چند هفته |
| ‏full content | ‏PCAP | دقیقاً چه چیزی روی سیم بود؟ | چه چیزی داخل TLS بود؛ کدام process روی host | کوتاه، چند روز، حجیم |

قاعده‌ی کار : از alert شروع کن، با metadata قضاوت کن، با PCAP اثبات کن.
‏PCAP اول از همه پاک می‌شود. اگر alert قدیمی است، اول ببین PCAP هنوز هست یا نه.
در lab ‏retention ‏PCAP به اندازه‌ی دیسک `/nsm` بستگی دارد. عدد واقعی را در SO خودت ببین؛ در این فصل فرض نشده.

### 2.3 ‏Suricata چه می‌کند

‏Suricata ترافیک mirror را از `bond0` روی so01 می‌خواند (L1-03 بخش 3.12).
بسته‌ها را به flow تبدیل می‌کند، stream ‏TCP را دوباره سرهم می‌کند، protocol لایه‌ی کاربرد را تشخیص می‌دهد (app-layer)، و rule‌ها را روی buffer‌های parse‌شده اجرا می‌کند.
یعنی rule ‏`http.user_agent` روی header ‏User-Agent یک درخواست HTTP اجرا می‌شود، نه روی بایت‌های خام یک بسته.
برای همین Suricata ‏HTTP روی پورت 5985 را هم HTTP می‌بیند. تشخیص protocol بر اساس محتواست، نه پورت.

خروجی اصلی‌اش `eve.json` است : هر خط یک JSON.
نوع خط در `event_type` است : `alert`، `http`، `dns`، `tls`، `flow`، `fileinfo` و غیره.
‏SO این‌ها را ingest می‌کند. alert‌ها در صفحه‌ی Alerts می‌آیند، بقیه در Hunt و Dashboards.

دو نکته که روی triage اثر مستقیم دارد :

- ‏Suricata در این lab فقط تشخیص می‌دهد (IDS). ‏`alert.action` همیشه `allowed` است. یعنی alert هیچ چیزی را block نکرده.
- ‏TLS را باز نمی‌کند. روی HTTPS فقط SNI، certificate و fingerprint‌ها را می‌بیند (BASE-05 بخش 2.6). ‏rule ‏`http.user_agent` روی ترافیک HTTPS هرگز fire نمی‌شود.

### 2.4 آناتومی rule ‏Suricata

‏rule اصلی این فصل، از `L1-05-suricata.rules` :

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)"; flow:established,to_server; http.user_agent; content:"Mozilla/5.0 (Windows NT 10.0|3B|Win64|3B| x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"; startswith; endswith; reference:url,wiki.corp.internal/intel/TR-2026-118; classtype:trojan-activity; metadata:created_at 2026_12_13, chapter L1-05, confidence High, mitre_tactic_id TA0011, mitre_technique_id T1071.001; sid:1130020; rev:1;)
```

‏rule دو بخش دارد : header تا پرانتز، و option‌ها داخل پرانتز.

#### Header

| بخش | مقدار | معنی | تله |
|---|---|---|---|
| ‏action | `alert` | فقط هشدار بده | ‏`drop` و `reject` فقط در حالت IPS معنی دارند. `pass` یعنی بقیه‌ی rule‌ها را برای این ترافیک اجرا نکن؛ ابزار tuning نیست |
| ‏protocol | `http` | فقط روی ترافیکی که app-layer آن HTTP تشخیص داده شده | با `tcp`، ‏sticky buffer‌های HTTP کار نمی‌کنند |
| ‏source | `$HOME_NET any` | از هر IP داخل 10.10.10.0/24، هر پورت | اگر HOME_NET غلط باشد، rule بی‌صدا هیچ‌وقت fire نمی‌شود |
| جهت | `->` | از source به destination. `<>` یعنی هر دو جهت | جهت rule با جهت alert یکی نیست؛ بخش 2.8 |
| ‏destination | `$EXTERNAL_NET any` | هر IP بیرون از HOME_NET | در این lab ‏10.10.99.0/24 بیرونی است، عمداً |

#### Option‌ها

| ‏option | این‌جا | معنی |
|---|---|---|
| ‏`msg` | ‏`"L1-05 USER_AGENTS ..."` | متن alert. همان `rule.name` در SO. فقط برچسب است، شاهد نیست |
| ‏`flow` | ‏`established,to_server` | فقط بعد از handshake کامل، و فقط بسته‌های client به server |
| ‏`http.user_agent` | ‏sticky buffer | از این‌جا به بعد هر `content` روی مقدار header ‏User-Agent اجرا می‌شود. بدون نام header و بدون CRLF |
| ‏`content` | ‏رشته‌ی UA | بایت‌هایی که باید باشد. `;` و `"` و `\` باید hex نوشته شوند : `\|3B\|` یعنی `;` |
| ‏`startswith` و `endswith` | – | ‏content باید از اول buffer شروع و در آخر آن تمام شود. با هم یعنی تطابق کامل، نه زیررشته |
| ‏`reference` | ‏`url,...` | منبع rule. این‌جا گزارش TI داخلی. اولین چیزی که موقع triage باز می‌کنی |
| ‏`classtype` | ‏`trojan-activity` | دسته. از `classification.config` نام «A Network Trojan was detected» و priority ‏1 می‌گیرد |
| ‏`metadata` | ‏کلید و مقدار | اطلاعات آزاد : تاریخ، confidence، ATT&CK. ‏ET از همین برای `signature_severity` و `attack_target` استفاده می‌کند |
| ‏`sid` | 1130020 | شناسه‌ی یکتا. محدوده‌ی 1000000 تا 1999999 برای استفاده‌ی محلی است. ‏ET از 2000000 به بالا. بازه‌ی این فصل 1130020 تا 1130029 |
| ‏`rev` | 1 | نسخه‌ی rule. هر تغییر یعنی rev بعدی. alert همیشه rev را دارد؛ با آن می‌فهمی کدام نسخه fire کرده |
| ‏`gid` | پیش‌فرض 1 | در rule نوشته نشده. در threshold و suppress لازم است : `gen_id 1` |

‏option‌هایی که در این rule نیست ولی زیاد می‌بینی :

- ‏`fast_pattern` : به engine می‌گوید کدام content را برای فیلتر اولیه‌ی سریع استفاده کند. روی کارایی اثر دارد، نه روی منطق.
- ‏`nocase` : حساس نبودن به حروف بزرگ و کوچک. روی UA عمداً نگذاشتیم؛ مهاجم UA را عیناً کپی می‌کند و حروفش بخشی از اثر انگشت است.
- ‏`threshold` و `detection_filter` : کنترل تعداد alert داخل خود rule. بخش 2.9.
- ‏`flowbits` : یک rule علامت می‌گذارد، rule دیگر آن را چک می‌کند. برای چندمرحله‌ای‌ها.
- ‏`pcre` : regex. کند است و معمولاً بعد از یک `content` می‌آید تا فقط روی کاندیداها اجرا شود.

چرا این rule دقیق است : اثر انگشتش یک خطای تایپی است.
‏Chrome واقعی می‌نویسد `Windows NT 10.0; Win64; x64`. در UA این loader بعد از `10.0;` فاصله نیست.
یک مرورگر واقعی Chrome 96 این rule را fire نمی‌کند. فقط کلاینتی که این رشته را عیناً hard-code کرده.

پیش‌نویس بد همین rule، به‌عنوان مثال منفی، در انتهای فایل rule به‌صورت comment هست (SID ‏1130029). سؤال 9 آزمون درباره‌ی آن است.

### 2.5 ‏Zeek : پنج log که هر روز می‌خوانی

‏Zeek هیچ alert ای نمی‌دهد. از هر اتصال و هر protocol یک رکورد ساختاریافته می‌نویسد.
هر اتصال یک `uid` دارد، مثل `CHk2wq3Lr8VnT0bJ5d`. همه‌ی log‌های همان اتصال همین uid را دارند.
فایل‌ها یک `fuid` دارند، مثل `FpRk3s1aW9oQ2mN7xb`.

#### conn.log

| فیلد | معنی | نرمال | مشکوک |
|---|---|---|---|
| ‏`id.orig_h`، `id.orig_p` | شروع‌کننده و پورتش | – | – |
| ‏`id.resp_h`، `id.resp_p` | پاسخ‌دهنده و پورتش | – | – |
| ‏`service` | ‏protocol تشخیص‌داده‌شده | ‏http روی 80 | ‏http روی پورت غیرعادی، یا خالی روی 443 |
| ‏`duration` | طول اتصال | – | خیلی کوتاه و تکراری، یا چندساعته |
| ‏`orig_bytes`، `resp_bytes` | بایت payload هر جهت | دانلود : ‏resp بزرگ‌تر | ‏orig خیلی بزرگ‌تر از resp به مقصد بیرونی |
| ‏`conn_state` | نتیجه‌ی اتصال | ‏SF | ‏S0 و REJ تکراری |
| ‏`history` | دنباله‌ی رویدادهای TCP | ‏`ShADadFf` یا `ShADadfF` | ‏`S` تنها، یا `R` زودهنگام |
| ‏`missed_bytes` | بایت‌هایی که sensor ندید | 0 | بیشتر از 0 یعنی mirror ناقص؛ به evidence کمتر اعتماد کن |
| ‏`community_id` | ‏hash استاندارد 5-tuple | – | کلید join با Suricata |

‏`conn_state`‌های پرکاربرد، طبق مستندات Zeek :

| مقدار | معنی | در triage یعنی |
|---|---|---|
| ‏S0 | ‏SYN دیده شد، جوابی نه | تلاش ناموفق. مقصد نبود یا drop شد |
| ‏REJ | ‏SYN و بعد RST از مقصد | پورت بسته |
| ‏S1 | برقرار شد، هنوز بسته نشده | اتصال باز در زمان نوشتن log |
| ‏SF | برقرار و عادی بسته شد | اتصال کامل. داده می‌تواند رد و بدل شده باشد |
| ‏RSTO و RSTR | برقرار شد، شروع‌کننده یا پاسخ‌دهنده RST زد | قطع ناگهانی |
| ‏SH | فقط SYN و FIN از شروع‌کننده | اسکن یا ترافیک ناقص |
| ‏OTH | ‏handshake دیده نشد | ‏sensor وسط اتصال رسید، یا مسیر نامتقارن |

حروف `history` : بزرگ = شروع‌کننده، کوچک = پاسخ‌دهنده.
‏`S` ‏SYN، `h` ‏SYN-ACK، `A` ‏ACK، `D` و `d` داده، `F` و `f` ‏FIN، `R` و `r` ‏RST، `T` و `t` ‏retransmission، `^` یعنی Zeek جهت را برعکس کرده.
مثال : `ShADadfF` یعنی handshake، داده از هر دو طرف، اول سرور FIN زد بعد کلاینت. این شکل سرور HTTP/1.0 است که بعد از هر پاسخ اتصال را می‌بندد.

#### dns.log

فیلدهای مهم : `query`، `qtype_name`، `rcode_name`، `answers`، `TTLs`، `AA`، و `id.resp_h` یعنی resolver ای که جواب داد.
نکته‌ی lab : در دامنه، کلاینت از DC01 می‌پرسد. پس در dns.log ‏`id.orig_h` همان host واقعی است.
اگر sensor فقط ترافیک لبه را ببیند، همه‌ی query‌ها از DNS server می‌آیند و host واقعی گم می‌شود (L1-03 بخش 6.4).

#### http.log

فیلدهای مهم : `method`، `host` (header ‏Host)، `uri`، `user_agent`، `request_body_len`، `response_body_len`، `status_code`، `orig_mime_types` و `resp_mime_types`، `orig_fuids` و `resp_fuids`.
‏`trans_depth` شماره‌ی درخواست داخل همان اتصال است. با keep-alive چند درخواست یک uid دارند.
‏`request_body_len` بالا به مقصد بیرونی، یعنی کلاینت داده فرستاده. این جهت را همیشه چک کن.

#### ssl.log

فیلدهای مهم : `server_name` (SNI)، `version`، `established`، `ja3` یا `ja4` اگر package آن فعال باشد، `cert_chain_fps`.
‏subject و issuer در Zeek‌های جدید در x509.log هستند و با `cert_chain_fps` به ssl.log وصل می‌شوند.
نبودن رکورد ssl برای یک مقصد هم یافته است : یعنی آن ترافیک رمز نشده بود و محتوایش در PCAP خواناست.

#### files.log

هر فایل یا body که Zeek دید : `fuid`، `uid`، `source` (مثلاً HTTP)، `is_orig`، `mime_type`، `seen_bytes`، `total_bytes`، و hash‌ها اگر hashing فعال باشد.
‏`is_orig = T` یعنی فایل را شروع‌کننده فرستاده، یعنی upload. ‏`F` یعنی download.
تغییر نسخه : تا Zeek 5.0 این log فیلدهای `tx_hosts`، `rx_hosts` و `conn_uids` داشت. از Zeek 5.1 حذف شدند و `uid` و `id` جایشان آمد. query‌ها و parser‌های قدیمی که دنبال `tx_hosts` می‌گردند در Zeek 8 داخل SO خالی برمی‌گردند.

### 2.6 کلیدهای join : چطور از alert به PCAP و به host می‌رسی

```mermaid
flowchart LR
  A["Suricata alert<br/>sid 1130020<br/>community_id"] -->|community_id| C["Zeek conn<br/>uid"]
  C -->|uid| H["Zeek http<br/>UA، uri، status"]
  C -->|uid| D["Zeek dns<br/>همان host، قبل از اتصال"]
  H -->|resp_fuids / orig_fuids| F["Zeek files<br/>fuid، mime، bytes"]
  C -->|"5-tuple + زمان"| P["PCAP<br/>action PCAP در SO"]
  C -->|"src IP + src port + زمان"| S["Sysmon 3 روی WS01<br/>process"]
  S -->|ProcessGuid| S1["Sysmon 1<br/>parent، command line، user"]
```

| کلید | از کجا به کجا | دقت |
|---|---|---|
| ‏`community_id` | ‏Suricata به Zeek و برعکس | بالا. هر دو ابزار در SO آن را می‌نویسند. مستقل از جهت |
| ‏`uid` | بین log‌های Zeek | دقیق، فقط داخل Zeek |
| ‏`fuid` | ‏http یا smtp به files | دقیق |
| ‏5-tuple و زمان | ‏Zeek به PCAP | دقیق اگر ساعت sensor درست باشد |
| ‏src IP، src port و زمان | شبکه به Sysmon 3 | خوب. پورت مبدأ بعد از مدتی دوباره استفاده می‌شود، پس زمان هم لازم است |
| ‏IP | شبکه به host | ضعیف. ‏DHCP، NAT و VPN آن را عوض می‌کنند. در این lab آدرس‌ها ثابت‌اند |

### 2.7 ‏Security Onion 2.4 : صفحه‌هایی که در triage استفاده می‌کنی

طبق مستندات 2.4 :

| صفحه | کار | نکته‌ی triage |
|---|---|---|
| ‏Alerts | صف alert‌ها. پیش‌فرض group by ‏`rule.name` و `event.module`، بازه‌ی 24 ساعت | ‏count بعد از group شدن، تعداد alert است، نه تعداد اتصال |
| ‏Hunt | جست‌وجوی آزاد روی همه‌ی داده با OQL | ‏Lucene به‌علاوه‌ی `\| groupby`، `\| sortby`، `\| table` |
| ‏Dashboards | همان داده با نمودار | برای دید کلی، نه triage تک‌تک |
| ‏Cases | پرونده. alert با escalate وارد آن می‌شود | در این lab ticket اصلی در قالب L1-01 است؛ Case کپی evidence است |
| ‏PCAP | گرفتن و نمایش stream | از action ‏PCAP روی یک رکورد، یا دکمه‌ی + با فیلتر |
| ‏Detections | مدیریت rule‌ها از 2.4.70 به بعد | ‏rule جدید، فعال و غیرفعال، و تب TUNING |

‏action‌های روی هر مقدار در Alerts و Hunt : Hunt، Add to Case، Correlate، PCAP، و چند گزینه‌ی دیگر.
‏Correlate طبق مستندات log‌های مرتبط را با Community ID، uid، fuid و مانند آن پیدا می‌کند. این سریع‌ترین راه از alert به Zeek است.
دو آیکن روی هر گروه alert : زنگ برای Acknowledge، و علامت تعجب آبی برای Escalate به Case.
‏Acknowledge یعنی «دیدم». هیچ چیزی را حل یا tune نمی‌کند. alert بعدی همان rule دوباره می‌آید.

نام فیلدها در SO با نام فیلد خام Zeek فرق دارد. مثلاً `id.orig_h` در SO ‏`source.ip` است.
نام‌هایی که در این فصل استفاده می‌کنم : `event.dataset`، `source.ip`، `destination.ip`، `destination.port`، `network.community_id`، `rule.name`، `rule.uuid` (همان SID)، `http.useragent`، `http.virtual_host`، `http.uri`، `dns.query.name`، `log.id.uid`.
مثال‌های رسمی مستندات `event.dataset:conn` را نشان می‌دهند. بقیه‌ی نام‌ها را از منابع غیررسمی و حافظه دارم.
روش مطمئن در lab خودت : یک رکورد را در Hunt باز کن و نام فیلدها را از همان‌جا بخوان. در بخش 10.4 هم آمده.

### 2.8 ‏alert در برابر evidence

| چیزی که داری | چه چیزی را ثابت می‌کند | چه چیزی را ثابت نمی‌کند |
|---|---|---|
| ‏alert ‏UA | یک درخواست HTTP با این header از این IP به آن IP رفت | موفق بود. کدام برنامه. چند بار. مخرب بود |
| ‏conn با SF و بایت در هر دو جهت | اتصال برقرار شد و داده رد و بدل شد | محتوا |
| ‏http با status 200 | سرور جواب موفق داد | جواب چه بود و اجرا شد یا نه |
| ‏http با request_body_len بالا | کلاینت داده فرستاد | چه داده‌ای |
| ‏PCAP | دقیقاً چه بایت‌هایی رفت و برگشت | کدام process. اجرا شدن پاسخ روی host |
| ‏Sysmon 3 با همان پورت مبدأ | کدام process این اتصال را باز کرد | چرا آن process اجرا شد |
| ‏Sysmon 1 و 4698 | ‏parent، command line، persistence | از کجا وارد شد |

یک تله‌ی همیشگی : جهت alert.
‏rule ای که روی پاسخ سرور fire می‌شود (`to_client`)، alert را با source = سرور نشان می‌دهد. canary ‏2100498 در L1-03 دقیقاً همین بود.
پس «source» در alert یعنی source بسته‌ای که match شد، نه لزوماً شروع‌کننده‌ی اتصال.
برای شروع‌کننده‌ی واقعی به conn.log نگاه کن : `id.orig_h`.

قاعده‌ی verdict در این فصل : برای TP ‏compromise دست‌کم سه چیز مستقل لازم است.
۱. فعالیت واقعاً رخ داد و موفق بود (conn، http، PCAP).
۲. فعالیت از یک process غیرمجاز روی host بود (Sysmon).
۳. توضیح مجاز برای آن وجود ندارد (change، تست، ابزار امنیتی، کار تحلیل‌گر).
اگر ۱ هست و ۳ هم هست، BTP است. اگر ۱ نیست، alert دروغ نگفته ولی «compromise» ثابت نشده.

### 2.9 ‏tuning : ساکت کردن درست

‏rule پرسروصدا دو نوع است.
نوع اول : ‏FP. ‏rule روی چیزی fire می‌شود که اصلاً آن رفتار نیست. راه درست اصلاح rule است.
نوع دوم : ‏BTP یا TP پرحجم. ‏rule درست کار می‌کند، ولی منبعش مجاز است یا تعداد alert زیاد است. راه درست suppress محدود یا threshold است.

ابزارها، از دقیق به خشن :

| ابزار | چه می‌کند | کجا | ریسک |
|---|---|---|---|
| اصلاح rule (Modify) | ‏content، buffer یا شرط را دقیق‌تر می‌کند | ‏Detections، TUNING، Modify با regex | ‏rev را بالا ببر و offline تست کن |
| ‏suppress با IP | ‏alert برای یک SID و یک IP یا شبکه را حذف می‌کند | ‏TUNING، Suppress؛ در threshold.conf | اگر آن IP آلوده شود، کور هستی |
| ‏threshold | تعداد alert را در بازه‌ی زمانی محدود می‌کند | ‏TUNING، Threshold؛ در threshold.conf | تعداد alert دیگر معیار حجم نیست |
| ‏disable | ‏rule اجرا نمی‌شود | ‏Status در Detections یا disableRegex | برای همه‌ی منابع کور هستی |
| ‏suppress بدون IP | ‏rule را برای همه `noalert` می‌کند | فقط در فایل | همان disable، ولی پنهان در فایلی که کسی نمی‌خواند |
| ‏BPF | ترافیک را قبل از Suricata دور می‌ریزد | تنظیمات BPF در SO | هیچ rule و هیچ log ای آن ترافیک را نمی‌بیند. Zeek هم نه |
| ‏`pass` rule | برای آن ترافیک بقیه‌ی rule‌ها را اجرا نمی‌کند | ‏rule محلی | هر rule دیگری روی آن ترافیک هم ساکت می‌شود |

‏syntax در threshold.conf، طبق مستندات Suricata 8.0.3 :

```text
threshold gen_id <gid>, sig_id <sid>, type <threshold|limit|both>, track <by_src|by_dst|by_rule|by_both|by_flow>, count <N>, seconds <T>
suppress gen_id <gid>, sig_id <sid>
suppress gen_id <gid>, sig_id <sid>, track <by_src|by_dst|by_either>, ip <ip|subnet|addressvar>
```

سه نوع threshold :

- ‏`limit` : حداکثر N ‏alert در هر T ثانیه. بقیه ساکت. برای TP پرحجم.
- ‏`threshold` : به ازای هر N تطابق در T ثانیه یک alert. برای «اگر زیاد شد خبرم کن».
- ‏`both` : اولین بار که N تطابق در T ثانیه رسید یک alert، و تا پایان بازه دیگر نه.

‏`detection_filter` داخل rule فرق دارد : بعد از رسیدن به N، برای هر تطابق بعدی alert می‌دهد.
‏`backoff` فقط داخل rule و فقط با `track by_flow` است، نه در threshold.conf.

چهار رفتار که باید بدانی، از همان مستندات :

- ‏threshold در threshold.conf برای یک SID، ‏threshold داخل خود rule را override می‌کند.
- ‏suppress فقط alert را حذف می‌کند. اگر rule ‏flowbit ست کند، آن هنوز انجام می‌شود.
- ‏suppress بدون `track` و `ip`، ‏rule را `noalert` می‌کند. یعنی disable پنهان.
- ‏`by_either` فقط برای suppress است. UI ‏SO ‏2.4 فقط `by_src` و `by_dst` را پیشنهاد می‌کند.

در SO ‏2.4 فایل را دستی ویرایش نمی‌کنی.
‏Detections، باز کردن rule، تب TUNING، دکمه‌ی + آبی، انتخاب Suppress یا Threshold یا Modify، و CREATE.
‏SO خودش خط را در threshold.conf می‌نویسد.
‏`L1-05-threshold.conf` نسخه‌ی مستند و قابل بازبینی همان چیزی است که در UI وارد کرده‌ای، همراه ticket، مالک و تاریخ انقضا.

### 2.10 نگاشت ATT&CK این فصل (v20.1)

| تکنیک | ‏ID | ‏tactic | در این فصل |
|---|---|---|---|
| ‏Application Layer Protocol : Web Protocols | ‏T1071.001 | ‏Command and Control ‏TA0011 | ‏beacon ‏HTTP با UA ثابت |
| ‏Scheduled Task/Job : Scheduled Task | ‏T1053.005 | ‏Execution، Persistence، Privilege Escalation | ‏task ‏`\SyncHealthCheck` |
| ‏Command and Scripting Interpreter : PowerShell | ‏T1059.001 | ‏Execution | ‏powershell.exe پنهان |
| ‏System Information Discovery | ‏T1082 | ‏Discovery | ‏build سیستم‌عامل در body ثبت |
| ‏System Owner/User Discovery | ‏T1033 | ‏Discovery | نام کاربر در body ثبت |
| ‏Network Service Discovery | ‏T1046 | ‏Discovery | اسکن NSE در بخش tuning |

‏T1071.004 ‏(DNS) این‌جا نیست. resolve کردن نام سرور C2 خودش C2 روی DNS نیست؛ بخش 5.

## 3. SOC in Action

سه تمرین پشت سر هم، همه یکشنبه 13 دسامبر 2026 :
بخش A : یک beacon ‏HTTP با UA بد روی WS01 می‌سازی و از alert تا PCAP و process دنبالش می‌کنی.
بخش B : همان rule را فیلد به فیلد روی بایت‌های واقعی PCAP چک می‌کنی.
بخش C : یک rule پرسروصدا را با suppress محدود ساکت می‌کنی و ثابت می‌کنی مهاجم هنوز دیده می‌شود.

### 3.1 توپولوژی این فصل

```mermaid
flowchart LR
  subgraph LAN["vmbr1 : LAN 10.10.10.0/24 (mirror کامل به so01)"]
    WS01["WS01<br/>10.10.10.21<br/>m.ahmadi، Sysmon، agent 002"]
    SRV["SRV-LNX01<br/>10.10.10.30<br/>تحلیل و scanner مجاز"]
    DC01["DC01<br/>10.10.10.10<br/>DNS، zone static-cdn-sync.test"]
    WZ["Wazuh<br/>10.10.10.50"]
    SO["so01<br/>mgmt 10.10.10.60<br/>sniff ens19 / bond0"]
  end
  MT["MikroTik<br/>10.10.10.1 / 10.10.99.1"]
  KALI["Kali<br/>10.10.99.5<br/>نقش سرور C2 بیرونی"]
  WS01 -- "DNS" --> DC01
  WS01 -- "HTTP :80 beacon" --> MT --> KALI
  SRV -. "NSE scan :80 / :5985" .-> DC01
  WS01 -. "Sysmon" .-> WZ
  LAN -. "OVS mirror span-lan" .-> SO
```

- ‏10.10.99.0/24 خارج از HOME_NET است. برای Suricata و Zeek همان «اینترنت» است.
- ‏vmbr2 ‏mirror نمی‌شود (as-built، محدودیت 8). ترافیک را فقط وقتی می‌بینی که از LAN رد شود. برای این فصل کافی است.
- ‏SO به Wazuh وصل نیست (as-built، محدودیت 4). همبستگی شبکه و host در این فصل دستی است، با زمان، IP و پورت. بخش 10 می‌گوید چرا این فصل آن را عوض نکرد.

### 3.2 آماده‌سازی (04:40)

#### snapshot

روی Proxmox host :

```bash
/root/L1-03/L1-03-pve-snapshots.sh snapshot pre_l105_20261213 "L1-05 before NSM lab"
/root/L1-03/L1-03-pve-snapshots.sh list pre_l105_20261213
```

‏snapshot با VM خاموش گرفته می‌شود و همه‌ی VM‌ها را با هم می‌گیرد (L1-03 بخش 2.9). بعد `start-all`.

#### دامنه‌ی lab روی DC01

روی DC01، PowerShell با دسترسی admin، با حساب `CORP\t0.admin` :

```powershell
.\L1-05-Set-LabDnsZone.ps1
Resolve-DnsName static-cdn-sync.test -Server 10.10.10.10
```

خروجی مورد انتظار :

```text
Created zone static-cdn-sync.test
A @.static-cdn-sync.test -> 10.10.99.5 (TTL 300)
A www.static-cdn-sync.test -> 10.10.99.5 (TTL 300)

Name                     Type   TTL   Section    IPAddress
----                     ----   ---   -------    ---------
static-cdn-sync.test     A      300   Answer     10.10.99.5
```

- چرا zone و نه فایل hosts : با hosts هیچ query ای روی شبکه نمی‌رود. dns.log، Sysmon 22 و SID ‏1130022 خالی می‌مانند.
- چرا `.test` : این TLD رزرو شده و هرگز روی اینترنت وجود ندارد (RFC 6761). همان انتخاب BASE-05.
- ‏TTL ‏300 : کلاینت هر 5 دقیقه دوباره می‌پرسد. در dns.log ریتم 5 دقیقه‌ای می‌بینی، نه ریتم beacon.

#### rule‌ها در Security Onion

اول offline روی SRV-LNX01 تست syntax :

```bash
suricata -T -S ~/L1-05/L1-05-suricata.rules -c /etc/suricata/suricata.yaml
```

خط آخر باید `Configuration provided was successfully loaded` باشد. اگر خطای parse دیدی، اول دنبال `;` بدون `|3B|` داخل content بگرد.

بعد در مرورگر روی WS01، ‏`https://10.10.10.60` :
‏Detections، دکمه‌ی + آبی، Language : Suricata، یک rule را paste کن، CREATE. برای هر چهار rule فعال (1130020 تا 1130023) تکرار کن.
طبق مستندات 2.4، detection در چرخه‌ی 15 دقیقه‌ای بعدی روی grid می‌نشیند.
فایل را در `/nsm/rules/custom-local-repos/local-suricata` هم کپی نکن. مستندات هشدار می‌دهد فایلی که آن‌جا بماند در هر sync دوباره import می‌شود و می‌تواند تغییرات UI را بازنویسی کند. یک روش، نه دو روش.

تأیید : در Detections فیلتر `Custom Detections` را بزن. چهار rule با Status فعال باید باشند.

#### rule‌های Wazuh

روی Wazuh manager ‏(10.10.10.50)، با root :

```bash
cp L1-05-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L1-05-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L1-05-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

‏`wazuh-analysisd -t` باید بی‌خطا برگردد. بعد یک event واقعی Sysmon 1 را با logtest تست کن، مثل L1-02 بخش 3.7.4، تا shadowing را رد کنی.
اگر rule‌های BASE-05 را هم بار کرده‌ای، 100511 و 100520 همین beacon را از سمت Sysmon 3 می‌گیرند. فایل L1-05 عمداً rule ‏Sysmon 3 دوم اضافه نمی‌کند.

#### سرور lab روی Kali

روی Kali ‏(10.10.99.5) :

```bash
sudo python3 L1-05-lab-http-server.py --bind 10.10.99.5 --port 80 --minutes 120 | tee ~/l105-server.log
```

```text
2026-12-13T04:58:02.11Z L1-05 lab responder on 10.10.99.5:80, auto-stop in 120 min
```

این سرور فقط متن برمی‌گرداند : `{"t":0}` یعنی «کاری نیست». هیچ دستور یا فایلی نمی‌فرستد.
اگر `--bind` بیرون از 10.10.99.0/24 باشد، اجرا نمی‌شود.

### 3.3 بخش A : از alert تا process

#### A1. شبیه‌سازی روی WS01 (05:02)

روی WS01، با کاربر عادی `CORP\m.ahmadi`، یک پنجره‌ی PowerShell معمولی :

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\L1-05-Invoke-UaSimulation.ps1 -Install -Minutes 20
```

```text
Installed \SyncHealthCheck for CORP\m.ahmadi, starts at 2026-12-13 05:03:10Z UTC, runs 20 min.
C2 name static-cdn-sync.test -> 10.10.99.5. Watch: SO Alerts (sid 1130020-1130022), Zeek http, Wazuh rules 101500-101501.
```

اسکریپت چه می‌کند :
یک فایل `C:\ProgramData\SyncHealth\synchealth.ps1` می‌نویسد، و یک scheduled task برای همین کاربر می‌سازد که آن را با `-WindowStyle Hidden` اجرا کند.
فایل یک POST ‏register با نام host، کاربر و build سیستم‌عامل می‌فرستد، و بعد هر 50 تا 70 ثانیه یک GET.
این همان شکل یک loader ساده است : persistence، ثبت، و polling. ولی هیچ پاسخی را اجرا نمی‌کند.

لاگ سرور روی Kali، چند دقیقه بعد :

```text
2026-12-13T05:03:11.68Z 10.10.10.21 REGISTER /cdn/v2/register bytes=31 body=b'h=WS01;u=CORP\\m.ahmadi;b=26100'
2026-12-13T05:03:11.69Z 10.10.10.21 "POST /cdn/v2/register HTTP/1.1" 200 -
2026-12-13T05:04:12.40Z 10.10.10.21 GET /cdn/v2/health?id=WS01-7f3a ua="Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36"
2026-12-13T05:04:12.40Z 10.10.10.21 "GET /cdn/v2/health?id=WS01-7f3a HTTP/1.1" 200 -
```

سرور IP واقعی WS01 را می‌بیند، چون MikroTik در ‏config ‏L1-03 برای مسیر LAN به attacker ‏srcnat ندارد.
در شبکه‌ی واقعی، بین client و اینترنت NAT هست. سرور C2 و هر sensor بیرون از NAT فقط IP عمومی سازمان را می‌بینند.
درس : sensor داخل LAN ‏IP واقعی host را می‌بیند. جای sensor تعیین می‌کند چه کسی قابل شناسایی است (L1-03 بخش 6.4).

#### A2. ‏alert در Security Onion (05:09)

‏Alerts، بازه‌ی Last 1 hour. گروه‌بندی پیش‌فرض :

```text
Count  rule.name                                                                      event.module  event.severity_label
6      L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)     suricata      high
2      L1-05 TROJAN DNS query for C2 domain static-cdn-sync.test (TR-2026-118)         suricata      high
1      L1-05 TROJAN C2 registration POST /cdn/v2/register (TR-2026-118)                suricata      high
```

- ‏6 برای UA : یک POST و پنج GET تا این لحظه. هنوز threshold نداریم، پس هر درخواست یک alert است.
- ‏2 برای DNS : یک بار در 05:03 و یک بار بعد از انقضای TTL در 05:08. هر query ‏A یک alert. Windows کنار A یک AAAA هم می‌پرسد؛ این rule روی هر دو fire می‌شود چون فقط نام را چک می‌کند. اگر 4 دیدی، دلیلش همین است.
- ‏severity ‏high از priority ‏1 در classtype ‏`trojan-activity` می‌آید. نگاشت دقیق priority به برچسب SO را در مستندات ندیدم؛ در lab ببین.

روی گروه UA کلیک کن تا رکوردها باز شوند، و یکی را expand کن. اگر فیلد `event.original` یا `message` را باز کنی، خط eve خام را می‌بینی :

```json
{"timestamp":"2026-12-13T05:03:11.322190+0000","flow_id":1739503827661934,"in_iface":"bond0","event_type":"alert",
 "src_ip":"10.10.10.21","src_port":49871,"dest_ip":"10.10.99.5","dest_port":80,"proto":"TCP","pkt_src":"wire/pcap",
 "community_id":"1:Yc2N0r8dJ4kW7sQ1mT9vB3xL6pE=","tx_id":0,
 "alert":{"action":"allowed","gid":1,"signature_id":1130020,"rev":1,
          "signature":"L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)",
          "category":"A Network Trojan was detected","severity":1,
          "metadata":{"created_at":["2026_12_13"],"chapter":["L1-05"],"confidence":["High"],
                      "mitre_tactic_id":["TA0011"],"mitre_technique_id":["T1071.001"]}},
 "http":{"hostname":"static-cdn-sync.test","url":"/cdn/v2/register",
         "http_user_agent":"Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36",
         "http_method":"POST","protocol":"HTTP/1.1","length":0},
 "app_proto":"http","direction":"to_server",
 "flow":{"pkts_toserver":4,"pkts_toclient":1,"bytes_toserver":600,"bytes_toclient":74,
         "start":"2026-12-13T05:03:11.317402+0000","src_ip":"10.10.10.21","dest_ip":"10.10.99.5","src_port":49871,"dest_port":80}}
```

فیلد به فیلد :

- ‏`timestamp` : زمان بسته‌ای که rule را کامل کرد. با `+0000`، یعنی UTC. اگر offset دیگری دیدی، ساعت sensor را چک کن.
- ‏`flow_id` : شناسه‌ی flow داخل Suricata. فقط داخل همین sensor معنی دارد. برای join بیرونی از `community_id` استفاده کن.
- ‏`in_iface` ‏`bond0` : رابط sniffing ‏SO (L1-03).
- ‏`src_ip`، `src_port` : این‌جا همان شروع‌کننده است، چون rule ‏`to_server` است. پورت 49871 کلید join با Sysmon 3 است.
- ‏`community_id` : ‏hash استاندارد 5-tuple. همان مقدار در conn.log ‏Zeek می‌آید.
- ‏`alert.action` ‏`allowed` : ‏IDS است. هیچ چیز block نشد.
- ‏`alert.rev` : نسخه‌ی rule. اگر بعداً rule را عوض کنی، alert‌های قدیم rev قبلی را دارند.
- ‏`alert.severity` ‏1 : از priority ‏classtype. بالاترین.
- ‏`http.length` ‏0 : طول body پاسخ تا لحظه‌ی alert. پاسخ هنوز نیامده. alert روی header درخواست زده شد، قبل از body و قبل از پاسخ.
- ‏`http.http_user_agent` : همان رشته‌ی کامل. ببین `10.0;Win64` بدون فاصله است.
- ‏`flow.bytes_toclient` ‏74 : تا این لحظه فقط SYN-ACK از سرور آمده. alert درباره‌ی موفق بودن چیزی نمی‌گوید.

نتیجه‌ی این قدم : یک درخواست با این UA و این URI از 10.10.10.21 رفت. همین. موفقیت، تکرار و process هنوز معلوم نیست.

#### A3. ‏Correlate : رسیدن به Zeek

روی مقدار `network.community_id` در همان رکورد کلیک کن، Actions، Correlate.
‏SO یک Hunt با رکوردهای مرتبط باز می‌کند. در lab من انتظار این‌ها را دارم :

```text
event.dataset   event.module  توضیح
alert           suricata      1130020 و 1130021 (هر دو روی همین flow)
conn            zeek          یک رکورد
http            zeek          یک رکورد
file            zeek          دو رکورد : body درخواست و body پاسخ
http            suricata      رکورد protocol ‏Suricata برای همین تراکنش، اگر فعال باشد
```

نام dataset فایل‌ها (`file` یا `files`) و وجود رکورد http از Suricata را در 2.4.211 تأیید نکرده‌ام. با `| groupby event.dataset event.module` روی همین query ببین.

همان query دستی، اگر Correlate را نمی‌خواهی :

```text
network.community_id:"1:Yc2N0r8dJ4kW7sQ1mT9vB3xL6pE=" | groupby event.dataset event.module
```

رکورد conn ‏Zeek. روی so01 خام به این شکل است (با `L1-05-nsm-pivot.sh zeek`، بخش A6) :

```json
{"ts":"2026-12-13T05:03:11.317402Z","uid":"CjT8vX2mR5kQ1nW9pa","id.orig_h":"10.10.10.21","id.orig_p":49871,
 "id.resp_h":"10.10.99.5","id.resp_p":80,"proto":"tcp","service":"http","duration":0.372118,
 "orig_bytes":313,"resp_bytes":154,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,
 "history":"ShADadfF","orig_pkts":6,"orig_ip_bytes":565,"resp_pkts":4,"resp_ip_bytes":326,
 "community_id":"1:Yc2N0r8dJ4kW7sQ1mT9vB3xL6pE="}
```

- ‏`conn_state` ‏SF و `history` ‏`ShADadfF` : اتصال کامل، داده از هر دو طرف، اول سرور بست. حالا می‌دانی موفق بود.
- ‏`orig_bytes` ‏313 در برابر `resp_bytes` ‏154 : کلاینت بیشتر از سرور فرستاد. برای یک وب‌گردی عادی برعکس است. یک POST کوچک توضیحش می‌دهد؛ ببینیم چه بود.
- ‏`duration` ‏0.37 ثانیه : برای یک درخواست کوچک در LAN طولانی است. در PCAP دلیلش را می‌بینی : ‏`Expect: 100-continue`.
- ‏`missed_bytes` ‏0 : sensor همه‌ی بایت‌ها را دید. می‌توانی به PCAP همین flow اعتماد کنی.
- ‏`local_orig` ‏true و `local_resp` ‏false : Zeek مبدأ را داخلی و مقصد را بیرونی می‌داند. این از تنظیم شبکه‌های محلی Zeek در SO می‌آید، هم‌راستا با HOME_NET.
- ‏`ts` : در این نمونه ISO نوشته‌ام. این‌که Zeek داخل SO ‏`ts` را ISO می‌نویسد یا epoch، در BASE-05 هم نامطمئن ماند. اسکریپت pivot با هر دو کار می‌کند چون فقط مقایسه‌ی رشته‌ای نمی‌کند.

#### A4. ‏http، files، dns و ssl

رکورد http ‏Zeek همین uid :

```json
{"ts":"2026-12-13T05:03:11.322190Z","uid":"CjT8vX2mR5kQ1nW9pa","id.orig_h":"10.10.10.21","id.orig_p":49871,
 "id.resp_h":"10.10.99.5","id.resp_p":80,"trans_depth":1,"method":"POST","host":"static-cdn-sync.test",
 "uri":"/cdn/v2/register","version":"1.1",
 "user_agent":"Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36",
 "request_body_len":31,"response_body_len":24,"status_code":200,"status_msg":"OK","tags":[],
 "orig_fuids":["FpL0c4Wq9vT2mS7dXa"],"orig_mime_types":["text/plain"],
 "resp_fuids":["Fh3K8nZ1yB6rQ0wE5c"],"resp_mime_types":["text/json"]}
```

- ‏`status_code` ‏200 : سرور قبول کرد. اگر 404 یا 403 بود، داستان فرق داشت : سرور خاموش، sinkhole یا مسیر اشتباه.
- ‏`request_body_len` ‏31 : کلاینت 31 بایت داده فرستاد. اولین چیزی که باید در PCAP ببینی.
- ‏`response_body_len` ‏24 : جواب کوچک. هنوز نمی‌دانی چه بود.
- ‏`version` ‏1.1 : نسخه‌ی درخواست. نسخه‌ی پاسخ را http.log نمی‌گوید؛ PCAP می‌گوید.
- ‏mime type‌ها را Zeek از محتوا حدس می‌زند، نه از header. `text/json` و `text/plain` حدس من برای این body‌هاست؛ ممکن است در lab تو چیز دیگری یا خالی باشد.

رکورد files برای body درخواست :

```json
{"ts":"2026-12-13T05:03:11.674930Z","fuid":"FpL0c4Wq9vT2mS7dXa","uid":"CjT8vX2mR5kQ1nW9pa",
 "id.orig_h":"10.10.10.21","id.orig_p":49871,"id.resp_h":"10.10.99.5","id.resp_p":80,
 "source":"HTTP","depth":0,"analyzers":[],"mime_type":"text/plain","duration":0.0,
 "is_orig":true,"seen_bytes":31,"total_bytes":31,"missing_bytes":0,"overflow_bytes":0,"timedout":false}
```

- ‏`is_orig` ‏true : ‏upload. این داده از WS01 بیرون رفت.
- ‏`ts` ‏05:03:11.674 : 352 میلی‌ثانیه بعد از header درخواست. همان تأخیر 100-continue.
- اگر hashing در SO فعال باشد، `md5`، `sha1` یا `sha256` هم می‌آیند و `analyzers` پر می‌شود. در نمونه خالی گذاشتم چون تنظیم پیش‌فرض SO را تأیید نکرده‌ام.

رکورد dns، چند میلی‌ثانیه قبل از اتصال :

```json
{"ts":"2026-12-13T05:03:11.208311Z","uid":"CgS1d7Vt0mXk4rP2fa","id.orig_h":"10.10.10.21","id.orig_p":61742,
 "id.resp_h":"10.10.10.10","id.resp_p":53,"proto":"udp","trans_id":18233,"rtt":0.000812,
 "query":"static-cdn-sync.test","qclass":1,"qclass_name":"C_INTERNET","qtype":1,"qtype_name":"A",
 "rcode":0,"rcode_name":"NOERROR","AA":true,"TC":false,"RD":true,"RA":true,"Z":0,
 "answers":["10.10.99.5"],"TTLs":[300.0],"rejected":false}
```

- ‏uid ‏DNS با uid ‏HTTP فرق دارد. DNS یک اتصال جدا به DC01 است. join این دو با IP مبدأ و زمان است، نه uid.
- ‏`AA` ‏true : DC01 برای این نام authoritative است. در دنیای واقعی، یک دامنه‌ی «بیرونی» که DC داخلی authoritative آن باشد، خودش عجیب است. در lab دلیلش zone خودمان است. این را در ticket واقعی هرگز نادیده نگیر.
- ‏`TTLs` ‏300 : ریتم query‌های بعدی.

‏ssl : query بزن و هیچ نتیجه‌ای نگیر.

```text
event.dataset:ssl AND destination.ip:10.10.99.5
```

صفر رکورد. یعنی این کانال رمز نشده. یعنی body‌ها در PCAP خوانا هستند. این یک یافته است، نه یک جست‌وجوی بی‌نتیجه.

#### A5. تکرار : یک بار بود یا ریتم دارد؟

در Hunt :

```text
event.dataset:http AND source.ip:10.10.10.21 AND destination.ip:10.10.99.5 | groupby http.method http.uri http.useragent
```

```text
Count  http.method  http.uri                         http.useragent
15     GET          /cdn/v2/health?id=WS01-7f3a      Mozilla/5.0 (Windows NT 10.0;Win64; x64) ... Safari/537.36
1      POST         /cdn/v2/register                 Mozilla/5.0 (Windows NT 10.0;Win64; x64) ... Safari/537.36
```

(در 05:19. برای خوانایی UA را کوتاه کرده‌ام.)

فاصله‌ها را با اسکریپت روی so01 ببین. SSH به 10.10.10.60 :

```bash
./L1-05-nsm-pivot.sh zeek /nsm/zeek/logs/current ip 10.10.99.5
```

بخش conn خروجی، چند خط اول :

```text
===== conn =====
2026-12-13T05:03:11.317402Z  CjT8vX2mR5kQ1nW9pa  10.10.10.21  49871  10.10.99.5  80  tcp  http  0.372118  313  154  SF  ShADadfF  1:Yc2N0r8dJ4kW7sQ1mT9vB3xL6pE=
2026-12-13T05:04:12.391877Z  C7bQ2nF5sW0vK8mL3d  10.10.10.21  49874  10.10.99.5  80  tcp  http  0.006214  224  136  SF  ShADadfF  1:pV7xL2cN9mQ4wK0sT3bY8rE1fJd=
2026-12-13T05:05:16.104552Z  CwR9tJ4kD1pX6nB2qe  10.10.10.21  49879  10.10.99.5  80  tcp  http  0.005891  224  136  SF  ShADadfF  1:Q3mT8vW1kN5bR0xC7pL2sJ9yF4g=
2026-12-13T05:06:13.877019Z  CbN1qP6wL8sV3mT0ka  10.10.10.21  49883  10.10.99.5  80  tcp  http  0.006033  224  136  SF  ShADadfF  1:Z8kR3nB6wQ1vT4mX0cJ7pL2sF9h=
```

- هر GET یک uid جدا دارد چون سرور HTTP/1.0 جواب می‌دهد و اتصال را می‌بندد.
- ‏`orig_bytes` همیشه 224 و `resp_bytes` همیشه 136 : درخواست و پاسخ یکسان. یعنی هیچ «کاری» از سرور نیامده. اگر یک روز `resp_bytes` بزرگ شد، همان روزی است که tasking رسیده.
- فاصله‌ها : 61، 64 و 57 ثانیه. jitter ‏±10 ثانیه دور 60. روش آماری کامل در BASE-05 بخش 2.9.
- مسیر `/nsm/zeek/logs/current` را از مستندات قدیمی‌تر دارم و در 2.4.211 تأیید نکرده‌ام. اگر نبود، `sudo ls /nsm/zeek/logs/` را ببین.

#### A6. ‏PCAP : چه چیزی واقعاً رفت و برگشت

روی رکورد conn ‏POST در Hunt، Actions، PCAP.
‏SO یک job می‌سازد، stream را از full packet capture بیرون می‌کشد و transcript را نشان می‌دهد :

```text
POST /cdn/v2/register HTTP/1.1
User-Agent: Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36
Content-Type: text/plain
Host: static-cdn-sync.test
Content-Length: 31
Expect: 100-continue
Connection: Keep-Alive

h=WS01;u=CORP\m.ahmadi;b=26100

HTTP/1.0 200 OK
Server: nginx/1.24.0
Date: Sun, 13 Dec 2026 05:03:11 GMT
Content-Type: application/json
Content-Length: 24

{"id":"7f3a","sleep":60}
```

خط به خط :

- ‏body درخواست : نام host، دامنه و کاربر، و build ‏26100. یعنی شناسه‌ی قربانی به بیرون رفت. این از «یک UA عجیب» خیلی جدی‌تر است.
- ‏`Expect: 100-continue` : ‏.NET ‏HttpWebRequest پیش‌فرض این را برای POST می‌فرستد. Windows PowerShell 5.1 ‏`Invoke-WebRequest` روی همین ساخته شده. مرورگر Chrome واقعی این header را نمی‌فرستد. پس UA می‌گوید Chrome، ولی رفتار می‌گوید .NET. این ناسازگاری خودش evidence است.
- ترتیب header‌ها : ‏UA اول، Host بعد. مرورگرها و curl معمولاً Host را اول می‌فرستند. این هم اثر انگشت client است، نه UA.
- ‏`HTTP/1.0 200 OK` با `Server: nginx/1.24.0` : nginx واقعی به درخواست 1.1 با 1.1 جواب می‌دهد. سرور دروغ می‌گوید. header ‏Server شاهد نیست.
- ‏`{"id":"7f3a","sleep":60}` : سرور یک شناسه به کلاینت داد و گفت هر 60 ثانیه بیا. همان id در URI‌های GET بعدی می‌آید : `/cdn/v2/health?id=WS01-7f3a`.

یک GET و پاسخش :

```text
GET /cdn/v2/health?id=WS01-7f3a HTTP/1.1
User-Agent: Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36
Host: static-cdn-sync.test
Connection: Keep-Alive

HTTP/1.0 200 OK
Server: nginx/1.24.0
Date: Sun, 13 Dec 2026 05:04:12 GMT
Content-Type: application/json
Content-Length: 7

{"t":0}
```

حالا PCAP را برای کل بازه دانلود کن. در صفحه‌ی PCAP، دکمه‌ی + : sensor ‏so01، source ‏10.10.10.21، destination ‏10.10.99.5، بازه‌ی 05:00 تا 05:25.
این‌که فیلد پورت را می‌شود خالی گذاشت تا همه‌ی stream‌ها بیایند، در 2.4.211 تأیید نکرده‌ام. اگر نشد، stream‌ها را یکی‌یکی بگیر.
دکمه‌ی دانلود سمت راست بالای جدول فایل pcap را می‌دهد.

هشدار داده : این PCAP نام کاربر و host دارد. در دنیای واقعی می‌تواند cookie، token و محتوای شخصی داشته باشد. فقط در پوشه‌ی evidence همان ticket، با hash.

روی SRV-LNX01 :

```bash
mkdir -p ~/cases/T-1050 && mv ~/Downloads/so01-*.pcap ~/cases/T-1050/t1050-ws01.pcap
cd ~/cases/T-1050 && ~/L1-05/L1-05-nsm-pivot.sh pcap t1050-ws01.pcap ~/L1-05/L1-05-suricata.rules
```

```text
4b1e0c7a92d35f6618e0a4c2b7d9f1e3a5c6b8d0e2f4a6c8b0d2e4f6a8c0e2f4  t1050-ws01.pcap
===== HTTP requests (UTC) =====
1797138191.322190  0  10.10.10.21  10.10.99.5  POST  static-cdn-sync.test  /cdn/v2/register             Mozilla/5.0 (Windows NT 10.0;Win64; x64) ...  31
1797138252.391877  1  10.10.10.21  10.10.99.5  GET   static-cdn-sync.test  /cdn/v2/health?id=WS01-7f3a  Mozilla/5.0 (Windows NT 10.0;Win64; x64) ...
...
===== Suricata offline alerts (/home/.../L1-05-suricata.rules) =====
     20 1130020  L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)  10.10.10.21  10.10.99.5
      1 1130021  L1-05 TROJAN C2 registration POST /cdn/v2/register (TR-2026-118)  10.10.10.21  10.10.99.5
```

- خط اول sha256 فایل است. همان را در ticket بنویس. هر تحلیل بعدی باید روی همین hash باشد.
- ستون اول epoch است. ‏`date -u -d @1797138191` می‌دهد `Sun Dec 13 05:03:11 UTC 2026`. UA را برای خوانایی کوتاه کرده‌ام.
- ‏replay ‏offline با همان rule‌ها همان SID‌ها را می‌دهد. این ثابت می‌کند alert کنسول از همین بایت‌ها آمده، نه از ترافیک دیگری.
- ‏DNS در این PCAP نیست چون فیلتر را روی 10.10.99.5 گذاشتی. DNS بین WS01 و DC01 بود. این یک تله‌ی رایج است : PCAP فقط چیزی را دارد که فیلترش اجازه داده.

#### A7. از شبکه به host : کدام process؟

در Wazuh dashboard، Threat Hunting، بازه‌ی 05:00 تا 05:25 :

```text
agent.name:WS01 AND data.win.system.eventID:3 AND data.win.eventdata.destinationIp:10.10.99.5 AND data.win.eventdata.sourcePort:49871
```

‏Sysmon 3، فیلدهای مهم :

```text
UtcTime          : 2026-12-13 05:03:11.319
ProcessGuid      : {6c1f2a9e-0b8e-675b-5d04-000000000a00}
ProcessId        : 5216
Image            : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User             : CORP\m.ahmadi
Protocol         : tcp
Initiated        : true
SourceIp         : 10.10.10.21
SourcePort       : 49871
DestinationIp    : 10.10.99.5
DestinationPort  : 80
DestinationPortName : http
```

- ‏`SourcePort` ‏49871 همان `id.orig_p` در Zeek و `src_port` در Suricata است. با زمان، این اتصال شبکه به یک process گره خورد.
- ‏`Initiated` ‏true : همین process اتصال را شروع کرد.
- ‏`DestinationHostname` را نیاوردم؛ Sysmon آن را با reverse lookup پر می‌کند و برای 10.10.99.5 ‏PTR نداریم. نام دامنه را از Sysmon 22 بگیر.
- ‏Sysmon 3 ممکن است با تأخیر ثبت شود. برای join یک پنجره‌ی چندثانیه‌ای بگذار، نه تطابق میلی‌ثانیه.

حالا ProcessGuid را در Sysmon 1 بگرد :

```text
agent.name:WS01 AND data.win.system.eventID:1 AND data.win.eventdata.processGuid:"{6c1f2a9e-0b8e-675b-5d04-000000000a00}"
```

```text
UtcTime           : 2026-12-13 05:03:10.412
ProcessId         : 5216
Image             : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine       : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\SyncHealth\synchealth.ps1"
User              : CORP\m.ahmadi
IntegrityLevel    : Medium
ParentProcessId   : 1376
ParentImage       : C:\Windows\System32\svchost.exe
ParentCommandLine : C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
```

- ‏parent ‏`svchost.exe ... -s Schedule` : سرویس Task Scheduler. پس این powershell را یک scheduled task اجرا کرده، نه کاربر.
- ‏`-WindowStyle Hidden` و `-File` از `C:\ProgramData` : پنجره‌ی پنهان و اسکریپت در پوشه‌ای که هر کاربر می‌تواند در آن بنویسد.
- ‏`IntegrityLevel` ‏Medium : با دسترسی کاربر عادی. هنوز privilege escalation ای دیده نمی‌شود.
- همین event، ‏rule ‏101501 را fire می‌کند. Sysmon 22 همان process ‏(ProcessId 5216، QueryName ‏static-cdn-sync.test، QueryResults ‏`::ffff:10.10.99.5;`) ‏rule ‏101500 را.

یک query کوتاه برای همه‌ی rule‌های مرتبط :

```text
agent.name:WS01 AND rule.id:(101500 OR 101501 OR 100511 OR 100520)
```

حالا زنجیره کامل است :
‏task ← powershell پنهان (PID 5216) ← DNS ‏static-cdn-sync.test ← اتصال 49871 به 10.10.99.5:80 ← POST با هویت host ← پاسخ 200 با id ← GET هر 60 ثانیه.
هر حلقه یک evidence مستقل دارد. alert فقط اولین اشاره بود.

### 3.4 بخش B : خواندن rule روی بایت‌های واقعی

‏rule ‏1130020 را در بخش 2.4 فیلد به فیلد خواندی. حالا ثابت کن هر شرطش روی همین PCAP درست است.

روی SRV-LNX01 :

```bash
tshark -n -r ~/cases/T-1050/t1050-ws01.pcap -Y 'http.request and tcp.stream==0' -T fields -e http.user_agent | xxd | head -n 3
```

```text
00000000: 4d6f 7a69 6c6c 612f 352e 3020 2857 696e  Mozilla/5.0 (Win
00000010: 646f 7773 204e 5420 3130 2e30 3b57 696e  dows NT 10.0;Win
00000020: 3634 3b20 7836 3429 2041 7070 6c65 5765  64; x64) AppleWe
```

- بایت `3b` بعد از `10.0` و بلافاصله `57` (حرف W). هیچ `20` (فاصله) بینشان نیست. این همان `|3B|Win64` در rule است.
- بعد از `Win64` بایت `3b 20` می‌آید : `;` و فاصله. در rule : `Win64|3B| x64`.

حالا سه تغییر کوچک را offline امتحان کن تا بفهمی هر option چه می‌کند. فایل موقت روی SRV-LNX01 :

```bash
cd /tmp && cp ~/L1-05/L1-05-suricata.rules l105-test.rules
# الف) startswith و endswith را بردار: باز هم 20 alert. چون UA دقیقاً همین است، anchor فرقی نمی‌کند.
# ب) یک فاصله بعد از "10.0|3B|" اضافه کن: صفر alert. rule دیگر رشته‌ی Chrome واقعی را می‌خواهد.
# ج) flow را به to_client عوض کن: صفر alert. UA فقط در درخواست است.
suricata -r ~/cases/T-1050/t1050-ws01.pcap -S /tmp/l105-test.rules -k none -l /tmp/l105-b && \
  jq -r 'select(.event_type=="alert")|.alert.signature_id' /tmp/l105-b/eve.json | sort | uniq -c
```

هر بار بعد از ویرایش sid را عوض نکن، rev را بالا ببر. این عادتی است که در کار واقعی لازم داری.
‏anchor‌ها (الف) روی این PCAP فرقی نمی‌کنند. ارزششان روز دیگری است : وقتی برنامه‌ای همین رشته را وسط یک UA بلندتر داشته باشد. با anchor آن را نمی‌گیری، و این عمدی است. اگر می‌خواهی بگیری، rule دوم بی‌anchor با level پایین‌تر بنویس.

در SO همین rule را در Detections باز کن. تب‌ها طبق مستندات 2.4 : OVERVIEW، OPERATIONAL NOTES، DETECTION SOURCE، TUNING، PLAYBOOKS، HISTORY.
در OPERATIONAL NOTES بنویس : «exact UA from TR-2026-118. Hit = escalate. Verify process via Sysmon 3 source port.»
این یادداشت را analyst بعدی ساعت 3 صبح می‌خواند.

### 3.5 بخش C : rule پرسروصدا، و ساکت کردن درست

#### C1. منبع سروصدا : scanner مجاز (05:30)

این فصل یک نقش به SRV-LNX01 اضافه می‌کند : scanner داخلی مجاز.
فرض این فصل : هر یکشنبه 05:30 تا 06:30 یک اسکن وب سبک روی LAN اجرا می‌شود، با change record ‏`CHG-2026-031`. این را در as-built بنویس (بخش 10).

‏nmap روی SRV-LNX01 نصب نیست و lab اینترنت ندارد.
پنجره‌ی build روی FW01 را طبق L1-03 بخش 3.14 موقت باز کن (rule شماره‌ی 4)، روی SRV-LNX01 ‏`sudo apt-get install -y nmap` بزن، و پنجره را دوباره ببند و با `Test-NetConnection 1.1.1.1 -Port 443` روی WS01 ‏False را تأیید کن.

اسکن، روی SRV-LNX01 :

```bash
nmap -Pn -sT -p 80,5985 --script "http-* and safe" -oN ~/scans/web-20261213.txt 10.10.10.1 10.10.10.2 10.10.10.10 10.10.10.60
```

- ‏`-sT` : ‏connect scan، بدون root.
- ‏`--script "http-* and safe"` : فقط script‌های HTTP که در دسته‌ی safe هستند. هر کدام یک یا چند درخواست HTTP با UA پیش‌فرض NSE می‌فرستند.
- پورت 5985 : ‏WinRM روی HTTP. Suricata آن را HTTP تشخیص می‌دهد و UA را می‌بیند. پورت‌های HTTPS را عمداً نگذاشتم؛ UA داخل TLS برای Suricata دیده نمی‌شود.
- مقصدها : MikroTik ‏(webfig)، FW01، DC01 و so01.

#### C2. اندازه‌ی سروصدا (05:45)

‏Alerts :

```text
Count  rule.name                                       event.module  event.severity_label
236    L1-05 SCAN Nmap Scripting Engine User-Agent     suricata      medium
```

در Hunt :

```text
event.dataset:alert AND rule.uuid:1130023 | groupby source.ip destination.ip destination.port
```

```text
Count  source.ip     destination.ip  destination.port
97     10.10.10.30   10.10.10.10     5985
53     10.10.10.30   10.10.10.60     80
44     10.10.10.30   10.10.10.1      80
42     10.10.10.30   10.10.10.2      80
```

اگر rule ‏ET معادل NSE در ruleset تو فعال باشد، همین تعداد را دو بار می‌بینی : یک بار از ‏1130023 و یک بار از ET. SID آن را در Detections با جست‌وجوی «Nmap Scripting Engine» پیدا کن؛ من آن را تأیید نکرده‌ام. روش tuning دقیقاً یکی است.

#### C3. تصمیم با داده، نه با حس

‏PCAP اسکن را از صفحه‌ی PCAP بگیر (source ‏10.10.10.30، بازه‌ی 05:30 تا 05:40)، روی SRV-LNX01 replay کن و گزارش سروصدا را بساز :

```bash
mkdir -p ~/cases/T-1051 && mv ~/Downloads/so01-*.pcap ~/cases/T-1051/t1051-scan.pcap
~/L1-05/L1-05-nsm-pivot.sh pcap ~/cases/T-1051/t1051-scan.pcap ~/L1-05/L1-05-suricata.rules
python3 ~/L1-05/L1-05-alert-noise-report.py --eve /tmp/l105-suri.Xa81Qe/eve.json --min-count 20
```

مسیر `/tmp/l105-suri.XXXXXX` را از سطر آخر خروجی اسکریپت pivot بردار.

```text
sid      count  n_src  n_dst  n_pair  top_src(share)     top_dst(share)     suggestion                                                                name
1130023  236    1      4      4       10.10.10.30(100%)  10.10.10.10(41%)   suppress-candidate by_src 10.10.10.30 (one source, many targets: scanner?)  L1-05 SCAN Nmap Scripting Engine User-Agent
```

اگر SO در نسخه‌ی تو خروجی CSV از Alerts یا Hunt می‌دهد، `--csv` هم کار می‌کند. اسکریپت چند نام ستون رایج را امتحان می‌کند.

همین اسکریپت را روی eve بخش A (‏`t1050-ws01.pcap`) هم بزن :

```text
1130020  20  1  1  1  10.10.10.21(100%)  10.10.99.5(100%)  investigate-first single pair 10.10.10.21->10.10.99.5 (beacon?) then threshold limit by_src  L1-05 USER_AGENTS Known loader ...
```

ببین اسکریپت چه چیزی را عمداً پیشنهاد نمی‌دهد : suppress برای یک جفت ثابت.
«یک host، یک مقصد، تکرار مداوم» شکل beacon است. ساکت کردنش یعنی ساکت کردن C2.

چک‌لیست قبل از suppress :

- منبع شناخته‌شده و مجاز است؟ ‏SRV-LNX01، ‏`CHG-2026-031`. بله.
- همه‌ی alert‌ها داخل پنجره‌ی مجاز است؟ 05:30:04 تا 05:37:41. بله.
- چیزی جز UA ‏NSE از این منبع هست؟ Hunt روی `source.ip:10.10.10.30 AND event.dataset:alert` در همان بازه : فقط 1130023. بله.
- دامنه‌ی کوچک‌ترین ممکن چیست؟ یک SID و یک IP مبدأ. نه کل subnet، نه کل rule.

#### C4. ساختن suppress در SO (05:50)

‏Detections، جست‌وجوی `1130023`، باز کردن rule، تب TUNING، دکمه‌ی + آبی :

```text
Type   : Suppress
Track  : by_src
IP     : 10.10.10.30
```

‏CREATE. ‏SO خط زیر را در threshold.conf می‌نویسد :

```text
suppress gen_id 1, sig_id 1130023, track by_src, ip 10.10.10.30
```

همان خط با دلیل، ticket ‏T-1051، مالک و تاریخ انقضای 2027-03-13 در `L1-05-threshold.conf` ثبت است.
در OPERATIONAL NOTES همان rule هم بنویس : «suppressed for 10.10.10.30 (authorized scanner, CHG-2026-031, T-1051, expires 2027-03-13)».
تاریخ انقضا برای این است که suppress بعد از عوض شدن نقش host خودبه‌خود زیر سؤال برود.

#### C5. اثبات : scanner ساکت، مهاجم پیدا (06:08)

بعد از sync، اسکن را دوباره از SRV-LNX01 بزن (همان دستور C1).
‏Alerts با بازه‌ی 06:05 تا 06:15 و query `rule.uuid:1130023` : صفر.

ولی داده گم نشده. Hunt :

```text
event.dataset:http AND source.ip:10.10.10.30 AND http.useragent:*Nmap* | groupby destination.ip
```

```text
Count  destination.ip
94     10.10.10.10
52     10.10.10.60
43     10.10.10.1
42     10.10.10.2
```

‏suppress فقط alert را حذف کرد. Zeek همه را دارد.
یک wildcard با `*` در اول عبارت روی index بزرگ کند است. در lab مهم نیست؛ در production عبارت دقیق بنویس.

حالا همان کار از سمت مهاجم. روی Kali (06:12) :

```bash
nmap -Pn -sT -p 5985 --script http-title,http-headers 10.10.10.10
```

‏Alerts :

```text
Count  rule.name                                       source.ip     destination.ip
6      L1-05 SCAN Nmap Scripting Engine User-Agent     10.10.99.5    10.10.10.10
```

این ردیف کل ارزش tuning درست است.
اگر rule را disable کرده بودی، یا suppress را روی `10.10.10.0/24` گذاشته بودی، یا روی `by_dst 10.10.10.10`، این 6 alert نمی‌آمد.

#### C6. ‏threshold برای TP پرحجم : 1130020 (06:15)

مسئله‌ی دیگر : 1130020 برای هر beacon یک alert می‌دهد. یک host آلوده در یک ساعت 60 alert می‌سازد و صف را می‌پوشاند.
این‌جا suppress غلط است : rule درست کار می‌کند و منبع مجاز نیست.
راه درست : threshold از نوع limit.

‏Detections، ‏1130020، تب TUNING، + :

```text
Type    : Threshold
Threshold type : limit
Track   : by_src
Count   : 1
Seconds : 3600
```

خط حاصل :

```text
threshold gen_id 1, sig_id 1130020, type limit, track by_src, count 1, seconds 3600
```

- برای هر IP مبدأ، حداکثر یک alert در هر 3600 ثانیه.
- دو host آلوده، دو alert. یعنی scope از دست نمی‌رود.
- بهایش : تعداد alert دیگر تعداد درخواست نیست. در OPERATIONAL NOTES بنویس : «alert count is throttled - count requests in Zeek http».
- ‏ticket ‏T-1050، تاریخ انقضا 2027-01-13. در `L1-05-threshold.conf` ثبت است.

سناریوی بخش 4 دقیقاً بهای همین تصمیم را نشان می‌دهد.

#### C7. چیزهایی که در tuning انجام نمی‌دهی

- ‏canary‌های L1-03 (‏2100498 و 1130001) را هرگز suppress یا threshold نکن. اسکریپت گزارش آن‌ها را `canary-never-tune` علامت می‌زند.
- ‏BPF برای حذف ترافیک scanner نگذار. BPF ترافیک را از Zeek و PCAP هم حذف می‌کند. روزی که scanner آلوده شد، هیچ evidence ای نداری.
- ‏rule را با `pass` ‏whitelist نکن. ‏pass همه‌ی rule‌های دیگر را هم برای آن ترافیک خاموش می‌کند.
- برای rule ای که روی شبکه‌ی تو FP می‌دهد ولی منطقش برای تو معنی ندارد (مثلاً rule یک سرویس که نداری)، disable با دلیل نوشته‌شده بهتر از ده suppress است. disable با Status در Detections، یا با disableRegex در Administration، Configuration، `soc > config > server > modules > suricataengine` برای گروهی از rule‌ها.

### 3.6 پاک‌سازی (06:30)

روی WS01، همان کاربر :

```powershell
.\L1-05-Invoke-UaSimulation.ps1 -Remove
Get-ScheduledTask -TaskName SyncHealthCheck -ErrorAction SilentlyContinue
```

دستور دوم نباید چیزی برگرداند.
سرور Kali بعد از 120 دقیقه خودش متوقف می‌شود، یا Ctrl+C.
‏zone ‏DNS، rule‌ها و tuning را برای سناریوی بخش 4 نگه دار. در پایان فصل : `.\L1-05-Set-LabDnsZone.ps1 -Remove` روی DC01.
‏rollback به `pre_l105_20261213` برای WS01 تنها مجاز نیست؛ snapshot مجموعه‌ای است (L1-03 بخش 2.9). اگر rollback می‌خواهی، کل lab را برگردان و بعد rule‌های SO را دوباره چک کن، چون SO هم در همان snapshot است.

## 4. سناریوی عملی : UA مخرب، آلودگی یا نه؟

### 4.1 صورت مسئله

دوشنبه 14 دسامبر 2026، ساعت 07:02.
‏ticket ‏T-1052 از شیفت روز (s.karimi) به تو می‌رسد. یادداشت ticket تا این لحظه :

```text
Ticket ID  : T-1052
Title      : L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 on WS01 - 10.10.10.21
Severity   : P3 (initial)
Analyst    : s.karimi (day)  -> handover 07:02 to you
Alert time : 2026-12-14T06:12:21Z     Ack time : 2026-12-14T06:44:10Z

06:44 Only 1 alert for the loader UA from WS01 in 30 min, so a single request. Checked TR-2026-118:
      UA belongs to a commodity loader. 
06:52 Tested the URL from SRV-LNX01 with curl and the same UA:
      curl -s -A "<UA from TR>" http://static-cdn-sync.test/cdn/v2/health  -> {"t":0}
      Endpoint returns nothing useful, looks dead or benign. Leaning FP / one-off.
```

صف Alerts در SO، بازه‌ی Last 24 hours، در 07:02 :

```text
Count  rule.name                                                                   source.ip(s)
12     L1-05 TROJAN DNS query for C2 domain static-cdn-sync.test (TR-2026-118)      10.10.10.21 (11), 10.10.10.30 (1)
2      L1-05 USER_AGENTS Known loader User-Agent TR-2026-118 (malformed Chrome 96)  10.10.10.21 (1), 10.10.10.30 (1)
1      L1-05 TROJAN C2 registration POST /cdn/v2/register (TR-2026-118)             10.10.10.21 (1)
```

محیط : همان lab ‏L1-03، با rule‌ها، zone ‏DNS و tuning بخش 3. tuning ‏1130020 (‏limit by_src، 1 در 3600 ثانیه، T-1050) و suppress ‏1130023 (‏T-1051) فعال‌اند.
در lab خودت : از یک همکار بخواه بدون خبر دادن به تو `L1-05-Invoke-UaSimulation.ps1 -Install -Minutes 90` را روی WS01 اجرا کند، و 40 دقیقه بعد همان curl بالا را از SRV-LNX01 بزند. بعد ticket را کور کار کن.

### 4.2 خواسته‌ها

1. ثابت یا رد کن که WS01 آلوده است. «آلوده» یعنی کد غیرمجاز با persistence و کانال ارتباطی فعال.
2. برای هر IP مبدأ جدا verdict بده.
3. ‏process، کاربر و مکانیزم اجرا را روی WS01 پیدا کن.
4. ‏scope : چه host‌های دیگری، از کی.
5. بگو چه چیزی بیرون رفته و چه چیزی وارد شده.
6. اقدام بعدی و escalation را با زمان بنویس.
7. بگو tuning فعلی 1130020 بماند یا عوض شود.

### 4.3 حل

#### گام 1 : یادداشت قبلی را evidence فرض نکن (07:02)

دو ادعای یادداشت را جدا کن.
«یک alert، پس یک درخواست» : یک ادعای قابل چک است.
«endpoint جواب مفیدی نمی‌دهد» : نتیجه‌ی یک تست است، و خود تست یک رویداد امنیتی است.

اول rule را باز کن. Detections، ‏1130020، تب TUNING :

```text
Threshold  limit  by_src  count 1  seconds 3600   (T-1050)
```

پس count در Alerts یعنی «حداکثر یک بار در ساعت برای هر مبدأ». ادعای اول همین‌جا بی‌پایه شد.
‏alert دوم 1130020 از 10.10.10.30 هم دیده می‌شود. ساعتش 06:52:08 است. یعنی همان curl خود s.karimi.

#### گام 2 : حجم واقعی از Zeek (07:05)

```text
event.dataset:http AND http.useragent:"Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36" | groupby source.ip http.method http.uri
```

بازه‌ی 06:00 تا 07:05 :

```text
Count  source.ip     http.method  http.uri
49     10.10.10.21   GET          /cdn/v2/health?id=WS01-c21e
1      10.10.10.21   POST         /cdn/v2/register
1      10.10.10.30   GET          /cdn/v2/health
```

‏49 درخواست، نه یکی. و `id=WS01-c21e` در URI یعنی WS01 یک شناسه از سرور گرفته.
درخواست SRV-LNX01 شناسه ندارد. این client پروتکل را نمی‌شناسد؛ فقط UA را کپی کرده.

#### گام 3 : موفق بود؟ چه چیزی رفت و آمد؟ (07:08)

روی so01 :

```bash
./L1-05-nsm-pivot.sh zeek /nsm/zeek/logs/current ip 10.10.99.5 > ~/T-1052-zeek.tsv
awk -F'\t' '$1 ~ /^2026-12-14/ && $3=="10.10.10.21" {print $10, $11, $12}' ~/T-1052-zeek.tsv | sort | uniq -c
```

خط awk فقط روی بخش conn معنی دارد : ستون 10 و 11 بایت هر جهت، ستون 12 ‏conn_state.

```text
     49 224 136 SF
      1 313 154 SF
```

- همه SF. کانال برقرار و فعال است.
- هر 49 پاسخ دقیقاً 136 بایت. یعنی body همیشه 7 بایت : `{"t":0}`. هیچ tasking ای نیامده، یا دست‌کم از این کانال نیامده.
- یک POST با 313 بایت. همان register.

‏PCAP همان POST، از action ‏PCAP روی رکورد conn آن (‏uid ‏`CHk2wq3Lr8VnT0bJ5d`، پورت مبدأ 50112) :

```text
POST /cdn/v2/register HTTP/1.1
User-Agent: Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36
Content-Type: text/plain
Host: static-cdn-sync.test
Content-Length: 31
Expect: 100-continue
Connection: Keep-Alive

h=WS01;u=CORP\m.ahmadi;b=26100

HTTP/1.0 200 OK
Server: nginx/1.24.0
Date: Mon, 14 Dec 2026 06:12:21 GMT
Content-Type: application/json
Content-Length: 24

{"id":"c21e","sleep":60}
```

بیرون رفت : نام host، کاربر و build. وارد شد : یک شناسه و دستور «هر 60 ثانیه بیا».

‏PCAP درخواست SRV-LNX01، پورت مبدأ 41826 :

```text
GET /cdn/v2/health HTTP/1.1
Host: static-cdn-sync.test
User-Agent: Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36
Accept: */*

HTTP/1.0 200 OK
Server: nginx/1.24.0
...
{"t":0}
```

‏UA یکی است، ولی client نه : Host اول، `Accept: */*`، بدون `Connection: Keep-Alive`. این شکل پیش‌فرض curl است.
در WS01 ‏UA قبل از Host است و `Expect: 100-continue` برای POST هست : شکل .NET و PowerShell.

#### گام 4 : روی WS01 چه چیزی اجرا می‌شود؟ (07:12)

‏Wazuh، Threat Hunting، بازه‌ی 06:00 تا 07:15 :

```text
agent.name:WS01 AND data.win.system.eventID:3 AND data.win.eventdata.destinationIp:10.10.99.5 AND data.win.eventdata.sourcePort:50112
```

```text
UtcTime 2026-12-14 06:12:21.514   ProcessId 6148   Image C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User CORP\m.ahmadi   SourceIp 10.10.10.21   SourcePort 50112   DestinationIp 10.10.99.5   DestinationPort 80
```

بعد Sysmon 1 همان process :

```text
UtcTime           2026-12-14 06:12:20.377
ProcessId         6148
CommandLine       "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\SyncHealth\synchealth.ps1"
User              CORP\m.ahmadi
ParentProcessId   1388
ParentCommandLine C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule
```

و alert‌های Wazuh :

```text
agent.name:WS01 AND rule.id:(101500 OR 101501 OR 100511 OR 100520)
```

```text
2026-12-14T06:12:20Z  101501  L1-05: hidden PowerShell script from ProgramData started by a scheduled task on WS01 user CORP\m.ahmadi ...
2026-12-14T06:12:21Z  101500  L1-05: C:\...\powershell.exe on WS01 resolved C2 domain static-cdn-sync.test (TR-2026-118)
2026-12-14T06:12:21Z  100511  BASE-05 LAB: PowerShell web connection from corp LAN to attacker segment 10.10.99.5
2026-12-14T06:27:44Z  100520  BASE-05: repeated PowerShell web connections from one host to 10.10.99.5 (15 in 30 min) - check for beaconing
```

‏100511 و 100520 فقط اگر rule‌های BASE-05 را بار کرده باشی.

‏task : اگر audit ‏Other Object Access در baseline ‏BASE-01 روشن باشد، event ‏4698 روی WS01 در 06:11:20 هست :

```text
agent.name:WS01 AND data.win.system.eventID:4698
```

```text
SubjectUserName : m.ahmadi      TaskName : \SyncHealthCheck
TaskContent     : ... <Exec><Command>powershell.exe</Command><Arguments>-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\SyncHealth\synchealth.ps1"</Arguments></Exec> ...
```

اگر 4698 نبود، ‏`Get-ScheduledTask -TaskName SyncHealthCheck | Format-List *` را از طریق تیم endpoint بخواه. خودت روی host قربانی login نکن مگر playbook اجازه داده باشد.
اسم فرایند ایجادکننده‌ی task، یعنی منشأ آلودگی، سؤال L2 است. در lab خودت آن‌جا `L1-05-Invoke-UaSimulation.ps1` را می‌بینی؛ در پرونده‌ی واقعی همان‌جا phishing، دانلود یا دسترسی از راه دور پیدا می‌شود.

#### گام 5 : scope (07:17)

سه query، بازه‌ی 7 روز :

```text
event.dataset:http AND http.useragent:"Mozilla/5.0 (Windows NT 10.0;Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36" | groupby source.ip
event.dataset:dns AND dns.query.name:"static-cdn-sync.test" | groupby source.ip
event.dataset:conn AND destination.ip:10.10.99.5 | groupby source.ip destination.port
```

```text
source.ip     UA     DNS    conn :80
10.10.10.21   85     18     85
10.10.10.30   1      1      1
```

‏DNS برای WS01 فقط query‌های A شمرده شده‌اند. اگر AAAA هم در dataset باشد، عدد تقریباً دو برابر می‌شود.

ولی بازه را باز کن و ببین WS01 از کی :

```text
event.dataset:http AND source.ip:10.10.10.21 AND destination.ip:10.10.99.5 | groupby -sankey source.ip http.uri
```

دو دسته می‌بینی : یکشنبه 05:03 تا 05:23 با `id=WS01-7f3a`، و دوشنبه از 06:12 با `id=WS01-c21e`.
یکشنبه همان T-1050 بود : تمرین مستند، با پاک‌سازی ثبت‌شده در 06:30.
دوشنبه id جدید است، یعنی register جدید، یعنی task جدید. هیچ ticket یا change ای آن را پوشش نمی‌دهد.
درس : scope ای که با تمرین‌ها و تست‌های مستند تطبیق داده نشود، یا شلوغ می‌شود یا غلط.

#### گام 6 : حکم (07:24)

‏WS01 ‏(10.10.10.21) : ‏True Positive. آلودگی ثابت شد.
سه شاهد مستقل، طبق قاعده‌ی بخش 2.8 :
۱. فعالیت رخ داد و موفق بود : 50 اتصال SF، ‏POST با 200، id دریافت‌شده.
۲. از process غیرمجاز : powershell پنهان از scheduled task، ‏PID 6148، کاربر m.ahmadi، اسکریپت در ProgramData.
۳. توضیح مجاز ندارد : تمرین T-1050 یکشنبه بسته شده بود. هیچ change ای برای دوشنبه نیست.
چیزی که ثابت نشد : اجرای فرمان از سرور. همه‌ی پاسخ‌ها 7 بایت بودند. این را با «امن است» اشتباه نگیر؛ یعنی «تا این لحظه، از این کانال، tasking ای ندیدیم».

‏SRV-LNX01 ‏(10.10.10.30) : ‏Benign True Positive. ‏rule درست کار کرد. فعالیت کار خود تحلیل‌گر بود.
شاهد : یادداشت 06:52 در ticket، شکل header ‏curl، نبودن id، یک درخواست تنها.
ولی یک finding فرایندی جدا دارد : تماس مستقیم با زیرساخت مهاجم از شبکه‌ی سازمان. بخش 6.

#### گام 7 : اقدام و escalation (07:26)

‏Escalate به L2 با P2. دلیل : آلودگی تأییدشده، کاربر عادی، بدون نشانه‌ی lateral movement یا privilege escalation تا این لحظه.
اگر یکی از این‌ها دیده شود، P1.

پیشنهاد به L2، به ترتیب :

1. قبل از قطع : حافظه‌ی WS01 اگر playbook می‌خواهد (L2-03). در lab، snapshot با vmstate طبق L1-03 : `qm snapshot 121 ir_t1052_20261214 --vmstate 1`.
2. ‏isolate ‏WS01 : در lab ‏`qm set 121 --net0 virtio,bridge=vmbr1,firewall=0,link_down=1`. MAC فعلی را از `qm config 121` بردار و در همین دستور بگذار، وگرنه Proxmox ‏MAC تازه می‌سازد. در شبکه‌ی واقعی، isolation ‏EDR یا ‏port shutdown روی switch.
3. ‏block ‏egress به 10.10.99.5 و نام static-cdn-sync.test برای کل LAN، تا اگر host دیگری آلوده باشد هم قطع شود. sensor همچنان تلاش‌ها را می‌بیند : S0 در conn.log.
4. ‏reset ‏password ‏m.ahmadi بعد از روشن شدن منشأ.
5. منشأ task : L2، با Sysmon 1 در بازه‌ی 06:00 تا 06:12 روی WS01.

قطع کردن قبل از این‌که بدانی چه چیزی را از دست می‌دهی، اشتباه رایج است. ولی صبر بی‌پایان هم نه : کانال فعال است و هر 60 ثانیه می‌تواند فرمان بگیرد.

#### گام 8 : بازبینی tuning (07:30)

‏threshold ‏1130020 باید بماند؟
بله، با دو اصلاح.
با limit، کسی که فقط Alerts را نگاه کند حجم را نمی‌بیند. ولی بدون آن، 60 alert در ساعت برای هر host صف را می‌بلعد، و Zeek در هر حال همه را دارد.
اصلاح اول : یادداشت OPERATIONAL NOTES روی rule (بخش 3.4) که بگوید count محدود شده است. در T-1052 تحلیل‌گر آن را نخوانده بود.
اصلاح دوم : ‏1130021 (register) و 1130022 (DNS) بدون threshold بمانند. register یک بار در هر آلودگی fire می‌شود. سیگنال کم‌حجم و پرارزش را هرگز throttle نکن.

### 4.4 تأیید

- ‏`L1-05-nsm-pivot.sh pcap` روی PCAP دانلودی WS01 همان SID‌ها را offline تولید کرد : 50 بار 1130020، یک بار 1130021. یعنی alert‌ها از همین بایت‌ها آمده‌اند.
- شمارش Zeek ‏(50) با شمارش لاگ سرور Kali برای 10.10.10.21 در همان بازه یکی است. در lab این را می‌توانی چک کنی؛ در دنیای واقعی لاگ سرور مهاجم را نداری.
- بعد از isolate، در Hunt ‏`source.ip:10.10.10.21 AND destination.ip:10.10.99.5` بعد از 07:31 هیچ رکوردی نیست. اگر block را به‌جای isolate زده بودی، رکوردهای S0 می‌دیدی : beacon هنوز زنده است و تلاش می‌کند.
- ‏Wazuh : ‏101501 دیگر تکرار نمی‌شود چون task یک بار اجرا شد و loop داخل همان process است. این را با «تمام شد» اشتباه نگیر. task هنوز وجود دارد.

### 4.5 ‏ticket نهایی

در قالب L1-01 :

```text
Ticket ID        : T-1052
Title            : Loader UA TR-2026-118 beacon on WS01 - CORP\m.ahmadi
Severity         : P3 -> P2 (confirmed C2 channel + persistence, standard user, no lateral movement seen)
Status           : Escalated
Analyst / shift  : s.karimi (day) -> <you> (day, from 07:02)
Alert time (UTC) : 2026-12-14T06:12:21Z
Ack time (UTC)   : 2026-12-14T06:44:10Z
Verdict time(UTC): 2026-12-14T07:24:00Z

1. SUMMARY
   WS01 runs a hidden PowerShell script from a scheduled task (\SyncHealthCheck, user m.ahmadi) that registered
   with static-cdn-sync[.]test (10.10.99[.]5) at 06:12:21 and polls it every ~60 s over plain HTTP. TP.
   Second source SRV-LNX01 = analyst curl test at 06:52:08. BTP + process finding.

2. ALERT
   Rule ID / name / level : Suricata 1130020 rev1 (UA), 1130021 (register POST), 1130022 (DNS); high
   Log source             : Security Onion so01, Suricata 8.0.x, mirror span-lan
   Why it fired           : exact User-Agent match from TR-2026-118 (missing space after "10.0;")
   NOTE: 1130020 has threshold limit by_src 1/3600 (T-1050). Alert count != request count.

3. CONTEXT
   Host   : WS01 10.10.10.21, Windows 11 24H2, workstation, agent 002
   User   : CORP\m.ahmadi, standard user
   Dest   : static-cdn-sync[.]test -> 10.10.99[.]5:80 (outside HOME_NET)
   Approved change or test in this window : no. T-1050 lab run on 2026-12-13 05:02-06:30 is closed and different id (7f3a vs c21e)

4. EVIDENCE
   - 06:11:20 WS01 4698 task \SyncHealthCheck created by m.ahmadi (powershell -WindowStyle Hidden -File C:\ProgramData\SyncHealth\synchealth.ps1)
   - 06:12:20 WS01 Sysmon 1 PID 6148 powershell.exe, parent svchost.exe -s Schedule (Wazuh 101501)
   - 06:12:21 Zeek dns 10.10.10.21 -> 10.10.10.10 A static-cdn-sync.test = 10.10.99.5, TTL 300 (Wazuh 101500)
   - 06:12:21 Zeek conn uid CHk2wq3Lr8VnT0bJ5d 10.10.10.21:50112 -> 10.10.99.5:80 SF 313/154; Sysmon 3 same port, PID 6148
   - 06:12:21 PCAP POST /cdn/v2/register body "h=WS01;u=CORP\m.ahmadi;b=26100", 200 {"id":"c21e","sleep":60}
   - 06:13-07:05 Zeek http 49x GET /cdn/v2/health?id=WS01-c21e, all SF 224/136 (no tasking seen)
   - 06:52:08 SRV-LNX01 curl GET /cdn/v2/health same UA, header order of curl, no id (analyst s.karimi)
   - PCAP sha256: <hash of downloaded file>
   Queries used :
   - event.dataset:http AND http.useragent:"<UA>" | groupby source.ip http.method http.uri
   - agent.name:WS01 AND data.win.system.eventID:3 AND data.win.eventdata.sourcePort:50112

5. ANALYSIS
   Did the activity really happen : yes (Zeek SF, PCAP)
   Did it succeed                 : yes (200, id issued, ongoing polling); no tasking observed in 50 responses
   Scope (other hosts / users)    : only WS01 (7 days, UA + DNS + dest IP). SRV-LNX01 = analyst test
   ATT&CK (v20.1)                 : T1053.005, T1059.001, T1071.001, T1082, T1033

6. VERDICT
   WS01: True Positive. SRV-LNX01: Benign True Positive.
   Reason : persistence + hidden PowerShell + successful registration and polling to TI-listed C2, no authorized explanation.

7. ACTIONS
   Taken (who, when UTC)  : escalated to L2 07:26
   Recommended            : memory/vmstate snapshot, isolate WS01, block egress to IOC for whole LAN,
                            find task creator (L2), reset m.ahmadi after origin known
   Escalated to / at      : L2 on-call, 2026-12-14T07:26Z
   Tuning / root-cause    : keep 1130020 threshold, add operational note; never threshold 1130021/1130022.
                            Process: no direct contact with adversary infrastructure (s.karimi briefed)

8. NOT CHECKED / OPEN QUESTIONS
   - origin of the task (process that created it) -> L2
   - other channels (HTTPS, other domains) from PID 6148 -> L2, Sysmon 3 for all destinations of that PID
   - whether the operator noticed the 06:52 probe

9. IOCs
   - static-cdn-sync[.]test   - 10.10.99[.]5 (lab)   - UA "Mozilla/5.0 (Windows NT 10.0;Win64; x64) ... Chrome/96.0.4664.110 Safari/537.36"
   - URI /cdn/v2/register, /cdn/v2/health?id=<HOST>-<4 hex>   - task \SyncHealthCheck   - C:\ProgramData\SyncHealth\synchealth.ps1
```

### 4.6 خلاصه‌ی روش

1. ‏rule و tuning آن را بخوان، قبل از این‌که به count اعتماد کنی.
2. حجم و شکل را از Zeek بگیر : چند بار، چه مسیری، چه اندازه‌ای.
3. موفقیت را از conn و http ثابت کن، محتوا را از PCAP.
4. ‏process را با پورت مبدأ و زمان در Sysmon پیدا کن، parent و persistence را بعد.
5. ‏scope را با UA، DNS و IP مقصد بگیر و با تست‌های مستند تطبیق بده.
6. برای هر مبدأ جدا حکم بده.
7. ‏tuning را بعد از پرونده بازبینی کن، نه وسط آن.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏msg را evidence دانستن : `msg` برچسبی است که نویسنده‌ی rule انتخاب کرده. «TROJAN» در نام یعنی نیت نویسنده، نه حقیقت ترافیک. همیشه متن rule و payload را با هم ببین.
- ‏count را تعداد رخداد دانستن : group by در Alerts، threshold و suppress همه count را عوض می‌کنند. حجم را از Zeek بشمار.
- جهت alert : در rule ‏`to_client`، source همان سرور است. شروع‌کننده را از `id.orig_h` در conn.log بخوان.
- ‏HOME_NET غلط : اگر 10.10.99.0/24 را به HOME_NET اضافه کنی، rule‌های `$HOME_NET -> $EXTERNAL_NET` برای beacon به attacker بی‌صدا می‌شوند. هر تغییر HOME_NET یعنی تست دوباره‌ی canary‌ها.
- ‏UA روی HTTPS : ‏rule‌های `http.*` روی ترافیک رمزشده کور هستند. نبودن alert ‏UA یعنی «در HTTP ندیدم»، نه «نبود». برای TLS از ssl.log، SNI و JA4 استفاده کن (BASE-05).
- ‏Zeek ‏`host` همان header است : مهاجم هر چیزی می‌نویسد. ‏Host ‏`www.microsoft.com` به IP مهاجم کاملاً ممکن است. نام را با `id.resp_h` و dns.log تطبیق بده.
- ‏DNS ‏uid با HTTP ‏uid یکی نیست : DNS اتصال جداست. join با IP مبدأ و زمان است. اگر resolver بین host و sensor باشد، این join ممکن نیست.
- ‏PCAP فیلترشده : PCAP ای که با `host 10.10.99.5` گرفتی، DNS را ندارد. قبل از نتیجه گرفتن از «نبودن در PCAP»، فیلتر را بخوان.
- ‏PCAP منقضی : full packet capture زودتر از همه پاک می‌شود. اگر alert قدیمی است و PCAP ندارد، با metadata کار کن و در ticket بنویس که محتوا قابل اثبات نبود.
- ‏missed_bytes و packet loss : ‏`missed_bytes` بیشتر از صفر در conn.log، یا افت بسته در so-status، یعنی sensor همه چیز را ندید. «Suricata چیزی نگفت» آن موقع ارزشی ندارد.
- ‏checksum offload در offline : PCAP گرفته‌شده از mirror ممکن است checksum غلط داشته باشد. Suricata بدون `-k none` آن بسته‌ها را نادیده می‌گیرد و replay ‏offline بی‌دلیل خالی برمی‌گردد.
- ‏Acknowledge به‌جای tuning : زنگ Acknowledge فقط برای همین alert است. alert بعدی همان rule برمی‌گردد. اگر rule هر روز ack می‌شود، یا tune لازم دارد یا آموزش.
- ‏suppress بدون IP : `suppress gen_id 1, sig_id X` بدون track یعنی rule برای همه `noalert`. disable پنهان در فایلی که کسی نمی‌خواند.
- ‏tuning وسط حادثه : وسط T-1052 به rule ‏1130020 دست نزن. tuning بعد از پرونده، با شاهد. وگرنه evidence و alert‌های حادثه با هم ناسازگار می‌شوند.
- دو console، دو ساعت : SO و Wazuh جدا هستند. هر دو باید UTC و هم‌زمان باشند (L1-03 بخش 2.8). اختلاف چندثانیه‌ای join پورت مبدأ را خراب می‌کند.
- ‏T1071.004 برای هر DNS : resolve کردن نام C2 تکنیک DNS ‏C2 نیست. T1071.004 یعنی خود فرمان و داده داخل DNS حرکت کنند، مثل tasking در TXT.

## 6. بینش‌های senior در برابر junior

### 6.1 ‏count ای که throttle شده

موقعیت : یک rule ‏high-fidelity ‏threshold ‏limit دارد. Alerts برای یک host ‏count ‏1 نشان می‌دهد.
‏junior : «یک بار بود، احتمالاً اتفاقی.» با همین P3 می‌گذارد و می‌رود.
‏senior : اول تب TUNING همان rule را باز می‌کند. بعد حجم را از Zeek می‌شمارد : 49 درخواست، نه یکی. چون tuning برای کم کردن صف است، نه برای توصیف رخداد.
درس : تعداد alert ویژگی tuning است؛ تعداد رخداد را از metadata بشمار.

### 6.2 ‏curl به سرور مهاجم

موقعیت : TI یک URL و UA داده. تحلیل‌گر می‌خواهد بداند سرور «زنده» است.
‏junior : از سرور تحلیل داخل شبکه با همان UA ‏curl می‌زند و از جواب نتیجه می‌گیرد سرور بی‌خطر است.
‏senior : به زیرساخت مهاجم وصل نمی‌شود. اپراتور لاگ دارد : یک درخواست بدون id، از IP سازمان، چند دقیقه بعد از آلودگی، یعنی «ما را دیدند». جواب سرور هم چیزی را ثابت نمی‌کند؛ سرور می‌تواند به ناشناس‌ها جواب بی‌خطر بدهد. senior از metadata و PCAP موجود استفاده می‌کند، و اگر واقعاً لازم باشد، با تأیید، از محیط ایزوله با egress غیرقابل انتساب.
درس : تست تو روی زیرساخت مهاجم یک رویداد در لاگ مهاجم است.

### 6.3 ‏suppress ای که مهاجم را هم ساکت می‌کند

موقعیت : rule ‏NSE ‏UA هر هفته صدها alert از scanner مجاز می‌دهد.
‏junior : rule را disable می‌کند، یا suppress را روی کل 10.10.10.0/24 یا روی `by_dst` می‌گذارد چون «همه‌اش داخلی است».
‏senior : suppress را روی یک SID و یک IP مبدأ می‌گذارد، با ticket و تاریخ انقضا. بعد با یک اسکن از Kali ثابت می‌کند rule هنوز مهاجم را می‌بیند. اسکن داخلی دقیقاً همان چیزی است که lateral movement از یک host آلوده تولید می‌کند.
درس : دامنه‌ی tuning را کوچک بگیر و بعدش مهاجم را تست کن، نه فقط سکوت را.

### 6.4 ‏source ای که شروع‌کننده نیست

موقعیت : alert ‏`GPL ATTACK_RESPONSE id check returned root` با source ‏10.10.99.5 و destination ‏10.10.10.21.
‏junior : «10.10.99.5 به WS01 حمله کرده.» دنبال اتصال ورودی به WS01 می‌گردد.
‏senior : متن rule را می‌خواند : ‏`flow:established,to_client` یعنی alert روی پاسخ سرور است. شروع‌کننده WS01 بود که از سرور چیزی گرفت. در conn.log ‏`id.orig_h` را چک می‌کند. سؤال درست «WS01 چرا این را دریافت کرد» است، نه «چه کسی به WS01 حمله کرد».
درس : جهت alert جهت بسته‌ی match شده است، نه جهت اتصال.

### 6.5 ‏UA درست، client غلط

موقعیت : دو مبدأ با یک UA ‏byte به byte یکسان.
‏junior : «هر دو آلوده‌اند»، یا «هر دو یک چیزند».
‏senior : header‌های کامل را در PCAP مقایسه می‌کند : ترتیب Host و UA، ‏`Accept`، ‏`Expect: 100-continue`، ‏`Connection`. ‏UA یک رشته است که هر کسی کپی می‌کند؛ رفتار کتابخانه‌ی HTTP سخت‌تر جعل می‌شود. در T-1052 یکی .NET بود و یکی curl، و فقط یکی پروتکل C2 را می‌شناخت (id داشت).
درس : ‏UA ادعای client درباره‌ی خودش است؛ header‌های دیگر و رفتار پروتکل شاهدند.

### 6.6 «سکوت Suricata» وقتی sensor کور است

موقعیت : EDR روی یک host ‏beacon نشان می‌دهد، ولی Suricata هیچ alert ای نداده.
‏junior : «rule نداریم» و یک rule جدید می‌نویسد.
‏senior : اول sensor را چک می‌کند : `so-status`، افت بسته، `missed_bytes` در conn.log همان بازه، و این‌که اصلاً اتصال در conn.log هست یا نه. اگر conn.log هم خالی است، مسئله mirror است، نه rule (L1-03 بخش 6.4). اگر conn هست و TLS است، rule ‏HTTP هیچ‌وقت نمی‌توانست fire شود.
درس : قبل از نوشتن rule، ثابت کن sensor آن ترافیک را دیده.

### 6.7 ‏scope ای که با تمرین‌ها تطبیق نخورده

موقعیت : جست‌وجوی 7 روزه روی IOC، فعالیت دیروز همان host را هم نشان می‌دهد.
‏junior : یا دیروز را شروع آلودگی می‌گیرد و timeline را غلط می‌سازد، یا کل یافته را «تست بوده» می‌خواند و می‌بندد.
‏senior : هر دسته را با change و ticket‌ها تطبیق می‌دهد. دیروز T-1050 بود، با پاک‌سازی ثبت‌شده و id متفاوت. امروز id تازه است و هیچ سندی ندارد. یک شاخص ریز (id جلسه) دو رخداد را جدا کرد.
درس : تمرین مستند نشده با آلودگی واقعی قابل تشخیص نیست؛ و تمرین مستند هم آلودگی امروز را توجیه نمی‌کند.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | هدف | مثال آماده |
|---|---|---|---|
| ‏`suricata -T` | ‏Suricata روی SRV-LNX01 | تست syntax ‏rule قبل از بارگذاری | `suricata -T -S ~/L1-05/L1-05-suricata.rules -c /etc/suricata/suricata.yaml` |
| ‏`suricata -r` | ‏Suricata روی SRV-LNX01 | ‏replay ‏PCAP با rule‌ها | `suricata -r t1050-ws01.pcap -S L1-05-suricata.rules -k none -l /tmp/l105` |
| ‏`jq` روی eve | ‏SRV-LNX01 | فهرست alert‌های eve | `jq -r 'select(.event_type=="alert")\|[.timestamp,.src_ip,.dest_ip,.alert.signature_id]\|@tsv' /tmp/l105/eve.json` |
| ‏Hunt، alert یک SID | ‏SO، Hunt | مبدأ و مقصد یک rule | `event.dataset:alert AND rule.uuid:1130023 \| groupby source.ip destination.ip destination.port` |
| ‏Hunt، community id | ‏SO، Hunt | همه‌ی log‌های یک flow | `network.community_id:"1:Yc2N0r8dJ4kW7sQ1mT9vB3xL6pE=" \| groupby event.dataset event.module` |
| ‏Hunt، UA | ‏SO، Hunt | حجم و scope یک UA | ‏`event.dataset:http AND http.useragent:"<UA کامل>" \| groupby source.ip http.method http.uri` |
| ‏Hunt، DNS | ‏SO، Hunt | چه کسی یک نام را پرسید | `event.dataset:dns AND dns.query.name:"static-cdn-sync.test" \| groupby source.ip` |
| ‏Hunt، conn به یک IP | ‏SO، Hunt | همه‌ی اتصال‌ها به مقصد | `event.dataset:conn AND destination.ip:10.10.99.5 \| groupby source.ip destination.port` |
| ‏Hunt، نبود TLS | ‏SO، Hunt | آیا کانال رمز شده؟ | `event.dataset:ssl AND destination.ip:10.10.99.5` |
| ‏Correlate و PCAP | ‏SO، منوی Actions | از رکورد به log‌های مرتبط و stream | روی `network.community_id` : Actions، Correlate؛ روی رکورد conn : Actions، PCAP |
| ‏`L1-05-nsm-pivot.sh zeek` | ‏bash روی so01 | ‏pivot روی Zeek خام | `./L1-05-nsm-pivot.sh zeek /nsm/zeek/logs/current ip 10.10.99.5` |
| ‏`L1-05-nsm-pivot.sh pcap` | ‏bash روی SRV-LNX01 | خلاصه‌ی HTTP و DNS و replay | `./L1-05-nsm-pivot.sh pcap ~/cases/T-1052/t1052-ws01.pcap ~/L1-05/L1-05-suricata.rules` |
| ‏tshark ‏UA به hex | ‏SRV-LNX01 | دیدن بایت دقیق UA | `tshark -n -r t1050-ws01.pcap -Y 'http.request and tcp.stream==0' -T fields -e http.user_agent \| xxd \| head -n 3` |
| ‏`L1-05-alert-noise-report.py` | ‏Python روی SRV-LNX01 | پیشنهاد نوع tuning | `python3 L1-05-alert-noise-report.py --eve /tmp/l105/eve.json --min-count 20` |
| ‏suppress | ‏SO، Detections، TUNING | ساکت کردن یک SID برای یک IP | `suppress gen_id 1, sig_id 1130023, track by_src, ip 10.10.10.30` |
| ‏threshold | ‏SO، Detections، TUNING | محدود کردن حجم TP | `threshold gen_id 1, sig_id 1130020, type limit, track by_src, count 1, seconds 3600` |
| ‏Wazuh، Sysmon 3 با پورت | ‏Wazuh، Threat Hunting | ‏process پشت اتصال | `agent.name:WS01 AND data.win.system.eventID:3 AND data.win.eventdata.sourcePort:50112` |
| ‏Wazuh، rule‌های فصل | ‏Wazuh، Threat Hunting | سمت host ‏beacon | `agent.name:WS01 AND rule.id:(101500 OR 101501 OR 100511 OR 100520)` |
| ‏`so-status` | ‏SSH روی so01 | سلامت sensor قبل از «چیزی نبود» | `sudo so-status` |
| ‏`Set-LabDnsZone` | ‏PowerShell روی DC01 | ‏zone ‏lab | ‏`.\L1-05-Set-LabDnsZone.ps1` و در پایان `-Remove` |
| ‏`Invoke-UaSimulation` | ‏PowerShell روی WS01 | شبیه‌سازی beacon | ‏`.\L1-05-Invoke-UaSimulation.ps1 -Install -Minutes 20` و `-Remove` |
| سرور lab | ‏Python روی Kali | سرور متنی C2 | `sudo python3 L1-05-lab-http-server.py --bind 10.10.99.5 --port 80 --minutes 120` |
| ‏nmap ‏NSE مجاز | ‏SRV-LNX01 | تولید سروصدای scanner | `nmap -Pn -sT -p 80,5985 --script "http-* and safe" 10.10.10.1 10.10.10.2 10.10.10.10 10.10.10.60` |

در متن خام جدول، `\|` escape ‏Markdown است. اگر از فایل خام کپی می‌کنی، آن را `|` کن.

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» در انتهای فصل.

**سؤال 1 (چندگزینه‌ای، آسان)**
در conn.log ‏Zeek کدام `conn_state` یعنی SYN فرستاده شد و هیچ جوابی نیامد؟
الف) REJ ‏ ب) S0 ‏ ج) SF ‏ د) OTH

**سؤال 2 (کوتاه)**
‏`history` برابر `ShADadfF` است. اتصال را در دو خط توصیف کن. چه کسی اول بست؟

**سؤال 3 (چندگزینه‌ای)**
یک rule با `flow:established,to_client` روی alert ای با source ‏10.10.99.5 و destination ‏10.10.10.22 fire شده. شروع‌کننده‌ی اتصال به احتمال زیاد کیست؟
الف) 10.10.99.5 ‏ ب) 10.10.10.22 ‏ ج) نمی‌شود گفت، باید conn.log دید ‏ د) هر دو

**سؤال 4 (کوتاه)**
سه لایه‌ی داده‌ی NSM را نام ببر. کدام زودتر از همه پاک می‌شود و این روی triage یک alert سه‌روزه چه اثری دارد؟

**سؤال 5 (نوشتن rule)**
یک rule ‏Suricata با SID ‏1130024 بنویس : ‏HTTP ‏POST از HOME_NET به EXTERNAL_NET، که URI آن با `/api/v1/beacon` شروع شود و header ‏Host آن به `update-check.test` ختم شود. جهت flow را درست بگذار.

**سؤال 6 (خواندن log)**

```json
{"timestamp":"2026-12-14T09:41:07.220114+0000","event_type":"alert","src_ip":"10.10.10.22","src_port":51544,
 "dest_ip":"10.10.99.5","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":1130020,"rev":1},
 "http":{"hostname":"static-cdn-sync.test","url":"/cdn/v2/health","http_method":"GET","length":0},
 "flow":{"pkts_toserver":3,"pkts_toclient":1,"bytes_toserver":402,"bytes_toclient":74}}
```

الف) شروع‌کننده کیست؟ ب) از همین JSON می‌توانی بگویی سرور جواب 200 داد؟ ج) چه چیزی Suricata را block کرد؟

**سؤال 7 (نوشتن query)**
یک query ‏OQL برای Hunt بنویس : همه‌ی رکوردهای http ‏Zeek که UA آن‌ها شامل `curl` است و مقصدشان بیرون از 10.10.10.0/24 است، گروه‌بندی بر اساس IP مبدأ و مقصد.

**سؤال 8 (چندگزینه‌ای)**
‏SID ‏1130023 از scanner مجاز 10.10.10.30 سروصدا می‌کند. کدام تغییر scanner را ساکت می‌کند و Kali ‏(10.10.99.5) را نه؟
الف) disable کردن rule ‏ ب) `suppress gen_id 1, sig_id 1130023, track by_dst, ip 10.10.10.10` ‏ ج) `suppress gen_id 1, sig_id 1130023, track by_src, ip 10.10.10.30` ‏ د) BPF ‏`not host 10.10.10.30`

**سؤال 9 (کوتاه)**
این پیش‌نویس rule سه مشکل دارد. نام ببر.

```text
alert http any any -> any any (msg:"bad UA rule"; content:"Chrome/96.0.4664.110"; http_user_agent; sid:1130029; rev:1;)
```

**سؤال 10 (چندگزینه‌ای)**
کدام نوع threshold به ازای هر N تطابق در T ثانیه یک alert می‌دهد؟
الف) limit ‏ ب) threshold ‏ ج) both ‏ د) backoff

**سؤال 11 (خواندن log)**

```json
{"ts":"2026-12-14T10:02:44.918Z","fuid":"Fq7Rn2cW0aK4mT8sLd","uid":"CzP5wN1qB7vL3kT9xe","id.orig_h":"10.10.10.22",
 "id.resp_h":"10.10.99.5","source":"HTTP","mime_type":"application/zip","is_orig":true,
 "seen_bytes":48213,"total_bytes":48213,"missing_bytes":0}
```

در دو خط بگو چه اتفاقی افتاد و قدم بعدی‌ات چیست.

**سؤال 12 (کوتاه)**
پاسخ سرور `HTTP/1.0 200 OK` با `Server: nginx/1.24.0` است، در جواب درخواست HTTP/1.1. این چه می‌گوید و چقدر به آن وزن می‌دهی؟

**سؤال 13 (کوتاه)**
چرا rule ‏`http.user_agent` روی یک beacon ‏HTTPS هرگز fire نمی‌شود؟ برای همان beacon از چه داده‌ای استفاده می‌کنی؟

**سؤال 14 (نوشتن tuning)**
برای SID ‏1130022 (‏DNS) یک خط threshold.conf بنویس که حداکثر 5 alert در هر 10 دقیقه بدهد. بعد بگو چرا `track by_dst` برای این rule انتخاب بدی است.

**سؤال 15 (چندگزینه‌ای)**
یک implant نام سرور C2 را با DNS معمولی resolve می‌کند و بعد روی HTTP فرمان می‌گیرد. نگاشت درست lookup در ATT&CK v20.1 کدام است؟
الف) T1071.004 ‏ ب) T1071.001، بخشی از همان کانال وب ‏ ج) T1568.002 ‏ د) T1048

**سؤال 16 (مصاحبه‌ای، از بخش 6)**
‏analyst ‏Tier 1 تیمت می‌گوید : «برای 1130020 روی WS01 فقط یک alert در یک ساعت داریم. پس یک درخواست تصادفی بوده. می‌بندم.» چه جوابی می‌دهی و چه چیزی را چک می‌کنی؟

**سؤال 17 (مصاحبه‌ای، از بخش 6)**
همکارت برای «تأیید» یک IOC از سرور تحلیل داخلی با همان UA به URL مهاجم curl زده و جواب `{"t":0}` گرفته. دو مشکل این کار چیست؟

**سؤال 18 (مصاحبه‌ای، از بخش 6)**
دو host یک UA کاملاً یکسان به یک مقصد فرستاده‌اند. چطور ثابت می‌کنی client پشت آن‌ها یکی است یا نه، بدون دسترسی به host؟

**سؤال 19 (سناریو)**
دوشنبه 2026-12-14 ساعت 07:40، بعد از block ‏egress به 10.10.99.5 برای کل LAN.
‏alert ‏1130022 ‏(DNS ‏static-cdn-sync.test) از WS02 ‏(10.10.10.22، کاربر s.rahimi). شواهد :

```text
Zeek dns   07:40:12  10.10.10.22 -> 10.10.10.10  A static-cdn-sync.test  NOERROR  10.10.99.5
Zeek conn  07:40:12  10.10.10.22:51990 -> 10.10.99.5:443  S0  history S
Zeek conn  07:40:15  10.10.10.22:51990 -> 10.10.99.5:443  S0  history S
Zeek conn  07:40:12  10.10.10.22:51991 -> 10.10.99.5:80   S0  history S
Zeek http  (هیچ رکوردی از 10.10.10.22)
Sysmon 22 WS02 07:40:12  Image C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe  QueryName static-cdn-sync.test
Sysmon 1  WS02  (هیچ powershell یا task جدیدی در 24 ساعت)
Exchange   07:38  s.rahimi received the SOC awareness mail "Do not open static-cdn-sync.test" (domain NOT defanged)
```

‏verdict و دلیلش؟ چه چیزی را اصلاح می‌کنی؟

**سؤال 20 (سناریو)**
سه هفته بعد، سه‌شنبه 2027-01-05 ساعت 14:10. ‏alert ‏1130023 ‏(NSE UA) با 38 مورد از 10.10.10.22 ‏(WS02) به 10.10.10.10:5985 و 10.10.10.30:80. یک analyst پیشنهاد می‌دهد suppress موجود را از `ip 10.10.10.30` به `ip 10.10.10.0/24` گسترش دهد «چون اسکن داخلی است». چه می‌کنی؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل، بعد از پاسخ‌نامه‌ی آزمون.

1. ‏[L1] فرق یک alert ‏IDS با evidence چیست؟
2. ‏[L1] یک alert ‏`ET MALWARE` روی یک workstation آمده. قدم به قدم triage را توضیح بده.
3. ‏[L1] ‏Zeek و Suricata چه فرقی دارند و چرا Security Onion هر دو را دارد؟
4. ‏[L1] ‏community_id چیست و به چه دردی می‌خورد؟
5. ‏[L2] یک alert ‏Suricata روی hostی آمده که EDR آن را تمیز نشان می‌دهد. اول چه چیزی را چک می‌کنی؟
6. ‏[L2] یک signature پرسروصدا را چطور tune می‌کنی بدون این‌که نقطه‌ی کور بسازی؟
7. ‏[L2] مشتری فقط NetFlow دارد، نه PCAP و نه Zeek. چه چیزی را نمی‌توانی ثابت کنی؟
8. ‏[L2] «اگر Suricata برای C2 هیچ alert ای نداده، یعنی C2 نبوده، درست است؟»
9. ‏[L2] «یک UA شناخته‌شده‌ی مخرب از یک host دیده شده. پس host آلوده است و باید فوراً isolate شود، درست است؟»
10. ‏[L2] تجربه : یک بار را تعریف کن که یک alert شبکه را تا process روی host دنبال کردی.
11. ‏[L3] برای مشتری‌ای با سه سایت و یک datacenter، sensor‌ها را کجا می‌گذاری و چرا؟
12. ‏[L3] یک مشتری کوچک روزی 5000 alert ‏Suricata دارد. چطور آن را قابل مدیریت می‌کنی بدون این‌که پوشش از دست برود؟
13. ‏[L3] 90 درصد ترافیک رمز شده است. NSM هنوز به چه دردی می‌خورد؟

## 10. افزوده‌ها

### 10.1 تفاوت نسخه‌ها با baseline

دستور این فصل «Web search: required» بود، نه بررسی کامل baseline. این تفاوت‌ها حین جست‌وجو پیدا شد و روی فصل اثر دارد. ‏baseline ‏lab همان ماند.

| مورد | ‏baseline یا فصل‌های قبل | وضعیت فعلی رسمی | اثر روی این فصل |
|---|---|---|---|
| ‏Security Onion | ‏2.4.211 (L1-03) | ‏2.4 از 1 اکتبر 2026 ‏EOL. خط فعلی 3.x (L1-03 بخش 10.1) | منوها و مسیرهای این فصل از مستندات 2.4 است. در 3.x دوباره چک کن |
| ‏PCAP در SO | ‏L1-03 فرض کرده بود رفتن از Stenographer به Suricata فقط در 3.x است | ‏Suricata PCAP از 2.4.60 به‌صورت BETA آمد. اعلامیه‌ی 2.4.200 آن را ابزار پیشنهادی گفت و حذف Stenographer را برای سال بعد اعلام کرد. 3.0 دیگر Stenographer ندارد | ‏lab ‏2.4.211 می‌تواند هر کدام را داشته باشد. action ‏PCAP در UI برای هر دو یکی است. موتور lab خودت را در so-status یا Configuration ببین و در as-built بنویس |
| ‏rule محلی در SO | ‏L1-04 در فایل rule خود `so-rule-update` را نام برده بود | مستندات NIDS ‏2.4 می‌گوید در 2.4.200 وابستگی به idstools حذف و همه‌چیز به SOC منتقل شد. `so-rule-update` به‌عنوان دستور فعلی مستند نیست | در این فصل فقط Detections استفاده شده. روش فایل L1-04 را هم با Detections جایگزین کن |
| ‏Suricata | ‏BASE-05 : ‏8.0.x | ‏SO ‏2.4.201 آن را به 8.0.3 برد. مستندات upstream تا 8.0.6 در نتایج جست‌وجو بود. نسخه‌ی Suricata در 2.4.210 و 2.4.211 را پیدا نکردم | ‏syntax این فصل با مستندات 8.0.3 نوشته شد و فقط از keyword‌هایی استفاده می‌کند که در 7 هم هستند |
| ‏Zeek | ‏BASE-05 : ‏8.0.x | طبق وبلاگ SO، ‏2.4.210 آن را به 8.0.6 برد. ‏upstream ‏LTS ‏8.0.9 (BASE-05) | ‏files.log بدون `tx_hosts`، `rx_hosts`، `conn_uids` (از 5.1) |
| ‏Wazuh | ‏4.14.11 | تغییری ندیدم | – |
| ‏ATT&CK | ‏v20.1 (L1-03) | در این جلسه دوباره چک نشد | ‏ID‌های این فصل قدیمی و پایدارند؛ نام‌ها را در سایت چک کن |

### 10.2 افزوده‌های این فصل

- افزوده : rule‌های 1130021 (register) و 1130022 (DNS) کنار rule ‏UA. دلیل : ‏UA ارزان‌ترین چیزی است که مهاجم عوض می‌کند. اگر فقط rule ‏UA داشته باشی، با یک تغییر رشته کور می‌شوی. مسیر و نام دامنه دیرتر عوض می‌شوند.
- افزوده : `L1-05-alert-noise-report.py` با منطق `investigate-first`. دلیل : ابزار ساده‌ی «کدام SID پرسروصداست» معمولاً beacon را هم «یک مبدأ غالب» می‌بیند و suppress پیشنهاد می‌دهد. این اسکریپت جفت ثابت مبدأ و مقصد را عمداً از suppress جدا می‌کند و canary‌های L1-03 را هرگز پیشنهاد نمی‌دهد.
- افزوده : `L1-05-nsm-pivot.sh`. دلیل : همان pivot ‏UI از shell، برای وقتی که UI کند است و برای خروجی متنی که مستقیم در ticket می‌رود. حالت pcap ‏replay ‏offline هم دارد، که ثابت می‌کند alert کنسول از همان بایت‌ها آمده.
- افزوده : `L1-05-threshold.conf` به‌عنوان نسخه‌ی مستند tuning، با ticket، مالک، تاریخ انقضا و شاهد برای هر خط. دلیل : tuning بدون سابقه بعد از شش ماه کسی نمی‌داند چرا هست، و کسی جرئت پاک کردنش را ندارد.
- افزوده : یادداشت OPERATIONAL NOTES روی هر rule ‏throttle‌شده. دلیل : درس اصلی T-1052.
- افزوده : `L1-05-nsm-triage-checklist.md`، یک صفحه کنار چک‌لیست L1-01.
- افزوده : تست «مهاجم هنوز دیده می‌شود» بعد از هر suppress. پیشنهاد برای چک‌لیست سلامت L1-03، ردیف جدید : «بعد از هر تغییر tuning در SO : ‏NSE از Kali به DC01:5985، و alert ‏1130023 با source ‏10.10.99.5 در Alerts».
- افزوده : تصمیم درباره‌ی محدودیت 4 ‏as-built (SO به Wazuh وصل نیست). این فصل آن را عمداً حل نکرد. دلیل : SO ‏2.4 ‏EOL است و روش خروجی گرفتن از SO در 3.x فرق می‌کند؛ هر integration الان باید بعد از مهاجرت دوباره ساخته شود. به‌جایش کلیدهای همبستگی دستی (زمان، IP، پورت مبدأ، ProcessGuid) در بخش 2.6 و 3.3 مستند شد، و rule‌های Wazuh این فصل سمت host همان داستان را می‌دهند. پیشنهاد : integration در زمان رفتن lab به SO 3، یا در فصل detection engineering.
- افزوده : به‌روزرسانی as-built ‏L1-03 (خودت اعمال کن، این فصل بیرون از `L1-05/` چیزی نمی‌نویسد) :
  - ‏SRV-LNX01 : نقش جدید «scanner داخلی مجاز»، nmap نصب‌شده، پنجره‌ی یکشنبه 05:30 تا 06:30، ‏`CHG-2026-031`.
  - ‏DC01 : ‏zone موقت `static-cdn-sync.test` (حذف در پایان فصل).
  - ‏SO : ‏rule‌های محلی 1130020 تا 1130023، suppress ‏T-1051، threshold ‏T-1050. موتور PCAP ‏(Stenographer یا Suricata).
  - ‏Wazuh : ‏`L1-05-wazuh-rules.xml` ‏(101500، 101501).
- افزوده : بلوک پیشنهادی برای `HANDBOOK_STATE.md`، برای کپی دستی :

```text
### L1-05
- Tools added: none new; nmap on SRV-LNX01 (authorized scanner role, CHG-2026-031, Sun 05:30-06:30 UTC).
- Versions: SO 2.4.211, Suricata 8.0.x (8.0.3 since SO 2.4.201), Zeek 8.0.x (8.0.6 since SO 2.4.210), Wazuh 4.14.11, Sysmon 15.21/4.91, ATT&CK v20.1.
- Files: L1-05-suricata.rules (SIDs 1130020-1130029), L1-05-threshold.conf, L1-05-wazuh-rules.xml (101500-101599),
  L1-05-Set-LabDnsZone.ps1, L1-05-lab-http-server.py, L1-05-Invoke-UaSimulation.ps1, L1-05-nsm-pivot.sh,
  L1-05-alert-noise-report.py, L1-05-nsm-triage-checklist.md.
- Addresses/names: lab zone static-cdn-sync.test -> 10.10.99.5 (temporary, on DC01).
- Evidence to keep: T-1050 (lab run 2026-12-13 05:02-06:30, id 7f3a, src port 49871), T-1051 (suppress 1130023 for 10.10.10.30),
  T-1052 (2026-12-14, WS01 PID 6148, task \SyncHealthCheck created 06:11:20, register 06:12:21 src port 50112,
  uid CHk2wq3Lr8VnT0bJ5d, id c21e; SRV-LNX01 curl 06:52:08 by s.karimi; escalated 07:26, isolated 07:31).
- Uncertain: see L1-05 section 10.4.
```

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏docs.securityonion.net/en/2.4، Detections | تب‌های OVERVIEW تا HISTORY؛ TUNING با Modify، Suppress، Threshold؛ ساخت rule جدید با + و Language ‏Suricata؛ چرخه‌ی 15 دقیقه‌ای؛ فیلتر Custom Detections؛ ‏disableRegex و enableRegex؛ هشدار درباره‌ی `/nsm/rules/custom-local-repos/local-suricata` |
| ‏docs.securityonion.net/en/2.4، NIDS | ‏override‌ها در threshold.conf، مثال‌های `suppress ... track by_src, ip ...` و `threshold ... type limit`، متغیر `$SCANNERS`، حذف idstools در 2.4.200 |
| ‏docs.securityonion.net/en/2.4، PCAP | ‏pivot با action ‏PCAP از Alerts، Dashboards و Hunt؛ دکمه‌ی + برای جست‌وجوی مستقیم؛ دانلود pcap؛ کش job در `/nsm/soc/jobs/`؛ Stenographer یا Suricata |
| ‏docs.securityonion.net/en/2.4، Alerts | گروه‌بندی پیش‌فرض rule.name و event.module، بازه‌ی 24 ساعت، Acknowledge و Escalate، فهرست Actions، تعریف Correlate |
| ‏docs.securityonion.net/en/2.4، Dashboards (OQL) | ‏OQL، مثال `event.dataset:conn`، ‏`groupby`، ‏`-sankey`، ‏`sortby`، یک `table` در هر query |
| ‏docs.securityonion.net/en/2.4، Community ID و Zeek | ‏community_id فعال در Zeek و processor برای بقیه |
| ‏blog.securityonion.net، 2.4.210 و hotfix 2.4.211 | ‏Zeek 8.0.6 در 2.4.210؛ hotfix ‏BPF ‏Suricata در حالت TRANSITION |
| ‏docs.securityonion.net و blog، Suricata PCAP | ‏BETA از 2.4.60، پیشنهاد در 2.4.200، نبودن Stenographer در 3.0 |
| ‏docs.suricata.io، 8.0.3، Global-Thresholds | ‏syntax ‏threshold، suppress و rate_filter؛ track‌های مجاز؛ ‏by_either فقط برای suppress؛ suppress بدون ip برابر noalert؛ اجرای flowbit زیر suppress؛ override شدن threshold داخل rule |
| ‏docs.suricata.io، 8.0.3، Thresholding Keywords | چهار نوع threshold با backoff، backoff فقط با by_flow، تفاوت detection_filter |
| ‏docs.zeek.org، files.log و اسکریپت deprecated-txhosts-rxhosts-connuids | حذف `tx_hosts`، `rx_hosts`، `conn_uids` در 5.1 و جایگزینی با `uid` و `id` |
| ‏gist عمومی یک توسعه‌دهنده‌ی SO (غیررسمی) | فقط تأیید رفتار : استفاده از `http.useragent` و `http.virtual_host` در Hunt |
| صفحه‌ی امضای IPS ‏Juniper و آرشیو nmap-dev (غیررسمی برای این منظور) | فقط تأیید این‌که UA پیش‌فرض NSE شامل `Nmap Scripting Engine` است |
| ‏L1-03 و BASE-05 همین کتاب | نسخه‌ی SO، ‏HOME_NET، bond0، ‏Suricata 8.0.3 در 2.4.201، روش canary |

جدول `conn_state` و حروف `history` در بخش 2.5 از مستندات Zeek است که در جلسه‌های قبلی خوانده‌ام و در این جلسه دوباره باز نکردم.

### 10.4 جزئیات نامطمئن، برای تأیید در lab

1. نام فیلدهای SO ‏2.4.211 در Hunt : `rule.uuid` به‌عنوان SID، `http.useragent`، `http.virtual_host`، `dns.query.name`، `log.id.uid`، و مقدار `event.dataset` برای files.log (`file` یا `files`).
2. این‌که Correlate رکورد http ‏Suricata را هم کنار Zeek نشان می‌دهد.
3. مسیر Zeek خام روی so01 ‏(`/nsm/zeek/logs/current` و پوشه‌های تاریخ‌دار) و این‌که `ts` در JSON آن ISO است یا epoch.
4. این‌که فرم + صفحه‌ی PCAP اجازه می‌دهد پورت را خالی بگذاری و همه‌ی stream‌های یک جفت IP را بگیری.
5. نگاشت priority ‏classtype به `event.severity_label` در SO (‏high برای 1 و medium برای 3).
6. ‏SID ‏ET برای «Nmap Scripting Engine User-Agent» و فعال بودن دسته‌های ET ‏SCAN و POLICY به‌صورت پیش‌فرض در SO ‏2.4.211.
7. زمان اعمال override‌های TUNING ‏(همان چرخه‌ی 15 دقیقه‌ای rule‌های سفارشی یا نه).
8. ‏mime type ای که Zeek برای body‌های کوچک JSON و متن ساده می‌نویسد (`text/json`، `text/plain` یا خالی).
9. فعال بودن hashing فایل در Zeek ‏SO به‌صورت پیش‌فرض، و کدام hash‌ها.
10. این‌که Windows PowerShell 5.1 ‏`Invoke-WebRequest` برای POST ‏`Expect: 100-continue` می‌فرستد، و ترتیب header‌ها (UA قبل از Host).
11. این‌که سرور Python با `protocol_version = "HTTP/1.0"` جواب 100 Continue نمی‌دهد و کلاینت .NET حدود 350 میلی‌ثانیه صبر می‌کند.
12. این‌که کاربر عادی می‌تواند task را در ریشه‌ی Task Scheduler با `LogonType Interactive` ثبت کند.
13. ‏ParentCommandLine دقیق task‌ها در Windows 11 24H2 ‏(`svchost.exe -k netsvcs -p -s Schedule`).
14. نام group ‏`sysmon_event_22` در Wazuh 4.14.11، پشتیبانی lookahead در `type="pcre2"` روی field، و این‌که یک rule داخلی 92xxx برای PowerShell پنهان، rule ‏101501 را shadow نمی‌کند.
15. فعال بودن audit ‏Other Object Access در baseline ‏BASE-01، یعنی وجود 4698.
16. این‌که Windows کنار A یک AAAA هم می‌پرسد و rule ‏1130022 برای هر دو fire می‌شود.
17. شکل `QueryResults` در Sysmon 22 برای رکورد A ‏(`::ffff:10.10.99.5;`) و خالی بودن `DestinationHostname` در Sysmon 3 بدون PTR.
18. باز بودن HTTP روی 10.10.10.1 ‏(webfig)، 10.10.10.2 و 10.10.10.60 برای SRV-LNX01، و دسترسی Kali به DC01:5985 از نظر Windows Firewall.
19. تعداد درخواست‌های `--script "http-* and safe"` (عدد 236 ساختگی است) و درست بودن این عبارت NSE.
20. رفتار wildcard ‏`*Nmap*` روی فیلد keyword در Hunt (حساسیت به حروف و کارایی).
21. کار کردن `| groupby -sankey` در Hunt (مستندات آن را برای Dashboards گفته).
22. ‏query ‏CIDR روی فیلد IP در Hunt (پاسخ سؤال 7).
23. ترکیب `startswith; endswith;` به معنی تطابق کامل در Suricata 8.
24. ‏syntax ‏`qm set ... link_down=1` و لزوم تکرار MAC.
25. وجود خروجی CSV در Alerts یا Hunt ‏SO ‏2.4.211.
26. ‏ATT&CK v20.1 : این جلسه دوباره چک نشد. tactic‌های T1053.005 و نام دقیق T1071.001 را در سایت ببین.
27. نسخه‌ی دقیق Suricata در SO ‏2.4.210 و 2.4.211.
28. موتور PCAP پیش‌فرض یک نصب تازه‌ی 2.4.211 ‏(Stenographer یا Suricata).

## پاسخ‌نامه‌ی آزمون

**پاسخ 1** : ب) S0.
‏REJ یعنی SYN و بعد RST از مقصد. SF یعنی برقرار و عادی بسته شد. OTH یعنی handshake دیده نشد.

**پاسخ 2** :
‏handshake کامل (`S`، `h`، `A`)، داده از هر دو طرف (`D`، `d`).
اول پاسخ‌دهنده FIN زد (`f`)، بعد شروع‌کننده (`F`). یعنی سرور بست؛ شکل رایج سرور HTTP/1.0.

**پاسخ 3** : ب) 10.10.10.22.
‏`to_client` یعنی بسته‌ی match شده از سرور به client بود. source در alert فرستنده‌ی همان بسته است، یعنی سرور.
گزینه‌ی ج روش تأیید است : ‏`id.orig_h` در conn.log. ولی سؤال «به احتمال زیاد» پرسیده و منطق rule جوابش را می‌دهد.

**پاسخ 4** :
‏alert، ‏metadata ‏(Zeek)، ‏full content ‏(PCAP).
‏PCAP زودتر از همه پاک می‌شود.
برای alert سه‌روزه اول retention ‏PCAP را چک کن. اگر نیست، با Zeek قضاوت کن و در ticket بنویس که محتوا قابل اثبات نبود.

**پاسخ 5** :

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"L1-05 EXAM POST /api/v1/beacon to update-check.test"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/api/v1/beacon"; startswith; http.host; content:"update-check.test"; endswith; classtype:trojan-activity; sid:1130024; rev:1;)
```

- ‏`flow:established,to_server` : درخواست، بعد از handshake.
- ‏`http.host` در Suricata normalize و lowercase است و پورت را ندارد. content را با حروف کوچک بنویس. این رفتار را از حافظه دارم؛ در مستندات http.host نسخه‌ی خودت چک کن.
- ‏`endswith` روی host یعنی `x.update-check.test` هم match می‌شود. اگر فقط خود دامنه را می‌خواهی، `startswith` هم اضافه کن.

**پاسخ 6** :
الف) 10.10.10.22. ‏rule ‏1130020 ‏`to_server` است و `src_ip` همان client است.
ب) نه. `http.length` ‏0 و `bytes_toclient` ‏74 یعنی تا لحظه‌ی alert فقط SYN-ACK از سرور آمده. status را از http.log ‏Zeek بگیر.
ج) هیچ چیز. ‏`action` ‏`allowed` است؛ IDS است، نه IPS.

**پاسخ 7** :

```text
event.dataset:http AND http.useragent:curl* AND NOT destination.ip:"10.10.10.0/24" | groupby source.ip destination.ip
```

- ‏UA ‏curl با `curl/` شروع می‌شود. `curl*` از `*curl*` سریع‌تر است. اگر می‌خواهی curl ای که UA را عوض کرده هم بیاید، این query آن را نمی‌گیرد؛ آن کار PCAP و ترتیب header است (سؤال 18).
- ‏query ‏CIDR روی فیلد IP در Elasticsearch کار می‌کند. در Hunt ‏2.4.211 تأییدش نکرده‌ام (بخش 10.4).

**پاسخ 8** : ج.
الف همه را کور می‌کند. ب ‏Kali را هم وقتی DC01 را اسکن کند ساکت می‌کند. د ترافیک scanner را از Zeek و PCAP هم حذف می‌کند.

**پاسخ 9** : هر سه از این‌ها :
- ‏`any any -> any any` : نه HOME_NET، نه جهت. روی هر ترافیکی در هر جهت.
- بدون `flow:established,to_server`.
- ‏content خیلی عام : هر Chrome 96 واقعی را می‌گیرد، نه رشته‌ی خراب loader را. FP روی کیوسک‌ها و مرورگرهای قدیمی.
- ‏`http_user_agent` شکل قدیمی content modifier است؛ sticky buffer ‏`http.user_agent` خواناتر است. بدون classtype، reference و metadata، analyst نمی‌داند منبع چیست.

**پاسخ 10** : ب) threshold.
‏limit حداکثر N در بازه. both اولین بار که به N رسید یکی، و بعد ساکت تا پایان بازه. backoff فقط داخل rule و با by_flow.

**پاسخ 11** :
‏WS02 یک فایل ZIP به حجم 48 KB را روی HTTP به 10.10.99.5 فرستاد. `is_orig` ‏true یعنی upload، و `missing_bytes` ‏0 یعنی کامل.
این شکل exfiltration است. قدم بعد : http.log همان uid برای method، URI و UA؛ ‏PCAP برای بیرون کشیدن خود ZIP به‌عنوان evidence (داده‌ی حساس، فقط در پوشه‌ی پرونده)؛ Sysmon 3 برای process؛ escalate.

**پاسخ 12** :
‏header ‏Server را سرور هر چه بخواهد می‌نویسد. nginx واقعی به درخواست 1.1 با 1.1 جواب می‌دهد، پس این سرور دروغ می‌گوید یا یک سرور سفارشی است.
وزن کم به‌تنهایی. ولی برای hunt مفید است : همین ناسازگاری روی IP‌های دیگر، سرورهای دیگر همان اپراتور را نشان می‌دهد.

**پاسخ 13** :
‏TLS کل HTTP، از جمله header‌ها را رمز می‌کند. Suricata فقط handshake را می‌بیند.
به‌جایش : ssl.log ‏(SNI، JA3 یا JA4)، x509.log، ریتم و بایت‌ها در conn.log، dns.log، و سمت host ‏Sysmon 3 و 22. ‏BASE-05 بخش 2.6 تا 2.9.

**پاسخ 14** :

```text
threshold gen_id 1, sig_id 1130022, type limit, track by_src, count 5, seconds 600
```

‏`by_dst` برای این rule بد است چون مقصد همه‌ی query‌ها DC01 است. همه‌ی client‌ها در یک سطل می‌افتند. بعد از 5 alert، host ششم آلوده هیچ alert ای نمی‌دهد و scope گم می‌شود.

**پاسخ 15** : ب.
‏T1071.004 برای وقتی است که خود C2 داخل DNS حرکت کند. resolve معمولی نام سرور بخشی از کانال وب است. T1568.002 ‏DGA است و T1048 exfiltration روی protocol دیگر.

**پاسخ 16** :
«count این rule ‏throttle شده. تب TUNING را باز کن : ‏limit، یکی در ساعت برای هر مبدأ.»
حجم را از Zeek بشمار : `event.dataset:http AND http.useragent:"<UA>" | groupby source.ip http.uri`. در T-1052 ‏49 درخواست بود.
بعد موفقیت (conn، status)، بعد process ‏(Sysmon 3 با پورت مبدأ). بستن بر اساس count ممنوع.

**پاسخ 17** :
یک : ‏OPSEC. درخواست تو در لاگ مهاجم است، با IP سازمان، بدون id پروتکل، چند دقیقه بعد از آلودگی. اپراتور می‌فهمد دیده شده و ممکن است زیرساخت را عوض کند یا کار مخرب‌تری انجام دهد.
دو : ارزش evidence صفر است. سرور می‌تواند به client ناشناس جواب بی‌خطر بدهد. به‌علاوه یک alert ‏BTP تازه ساختی که scope را شلوغ می‌کند.
اگر بررسی زیرساخت لازم است : منابع passive و TI، و فقط با تأیید، از محیط ایزوله با egress غیرقابل انتساب.

**پاسخ 18** :
‏header‌های کامل را در PCAP مقایسه کن : ترتیب Host و UA، `Accept`، `Expect`، `Connection`، نسخه‌ی HTTP.
رفتار پروتکل : کدام یکی id یا مسیر register دارد. ریتم : polling منظم یا یک درخواست.
اگر HTTPS است، JA3 یا JA4. اگر لازم شد، ویژگی‌های TCP مثل TTL و window.
‏UA را هر کسی کپی می‌کند؛ کتابخانه‌ی HTTP را سخت‌تر.

**پاسخ 19** :
‏verdict : ‏Benign True Positive. rule درست کار کرد، lookup واقعاً رخ داد، ولی compromise نیست.
دلیل : process ‏msedge.exe، دو دقیقه بعد از ایمیل SOC با دامنه‌ی defang‌نشده؛ اتصال‌ها S0 چون egress بسته است؛ هیچ http، هیچ powershell، هیچ task.
قبل از بستن : parent ‏msedge (کلیک از Outlook) را در Sysmon 1 ببین، و چک کن دانلودی نبوده.
اصلاح : هر IOC در هر ایمیل، ticket و chat ‏defang شود (`static-cdn-sync[.]test`). همان query را برای همه‌ی گیرنده‌های آن ایمیل بزن.
اگر block نبود، این کلیک یک اتصال واقعی به سرور مهاجم می‌ساخت.

**پاسخ 20** :
گسترش نده.
‏WS02 ‏scanner مجاز نیست. ‏NSE از یک workstation دقیقاً شکل network service discovery ‏(T1046) از یک host آلوده است، یا یک ابزار admin غیرمجاز.
‏triage کن : Sysmon 1 روی WS02 برای nmap.exe یا هر process با اتصال به 5985 و 80، کاربر و زمان، و Zeek برای بقیه‌ی مقصدها.
اگر IT مجاز بود، یک entry جدا برای همان IP با ticket و تاریخ انقضا. suppress روی /24 دقیقاً همین را کور می‌کرد.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : alert در برابر evidence

پاسخ نمونه :
‏alert یعنی ترافیکی با یک الگو جور شد.
یک ادعا درباره‌ی یک رشته در یک بسته است.
‏evidence چیزی است که ادعا را ثابت یا رد می‌کند : conn برای موفقیت، PCAP برای محتوا، Sysmon برای process.
برای حکم آلودگی سه چیز می‌خواهم : فعالیت رخ داد و موفق بود، از process غیرمجاز بود، و توضیح مجاز ندارد.

چه چیزی را می‌سنجد : این‌که از روی msg حکم می‌دهی یا evidence جمع می‌کنی.
پاسخ ضعیف : «alert یعنی evidence است، چون Suricata آن را دیده.» نمی‌فهمد alert موفقیت و process را نمی‌گوید.
سؤال بعدی : «یک مثال بزن که alert درست بود ولی آلودگی نبود.» پاسخ کوتاه : curl تحلیل‌گر با همان UA؛ یا کلیک روی دامنه‌ای که egress آن بسته بود.

### پاسخ 2 ‏[L1] : triage یک ET MALWARE

پاسخ نمونه :
۱. متن rule را می‌خوانم : buffer، flow، reference. روی درخواست است یا پاسخ؟
۲. با community_id به Zeek می‌روم : conn برای موفقیت و حجم، http یا dns یا ssl برای جزئیات.
۳. تکرار : یک بار یا ریتم؟ در 7 روز چند host؟
۴. اگر metadata کافی نیست، PCAP همان stream.
۵. ‏Sysmon 3 با IP و پورت مبدأ و زمان، برای process. بعد Sysmon 1 برای parent.
۶. حکم برای هر مبدأ، و escalate با evidence.

چه چیزی را می‌سنجد : ترتیب و روش، نه دانستن نام ابزار.
پاسخ ضعیف : «IP مقصد را در VirusTotal می‌زنم و اگر قرمز بود host را isolate می‌کنم.» reputation شاهد آلودگی host نیست.
سؤال بعدی : «PCAP نداری. چه کار می‌کنی؟» پاسخ کوتاه : با Zeek و host قضاوت می‌کنم و می‌نویسم محتوا قابل اثبات نبود.

### پاسخ 3 ‏[L1] : Zeek و Suricata

پاسخ نمونه :
‏Suricata ‏rule‌محور است : ترافیک را با signature مقایسه می‌کند و alert می‌دهد.
‏Zeek رفتارمحور و ثبت‌کننده است : برای هر اتصال و protocol یک رکورد ساختاریافته می‌نویسد، بدون قضاوت.
‏Suricata می‌گوید «این شبیه بد است». Zeek می‌گوید «دقیقاً چه اتفاقی افتاد».
‏SO هر دو را دارد چون triage هر دو را می‌خواهد، و PCAP سومی است.

چه چیزی را می‌سنجد : این‌که تفاوت detection و visibility را می‌فهمی.
پاسخ ضعیف : «Zeek هم یک IDS است، فقط قدیمی‌تر.» نقش metadata را نمی‌بیند.
سؤال بعدی : «اگر فقط یکی را بتوانی نگه داری؟» پاسخ کوتاه : به هدف بستگی دارد. برای تحقیق و hunt ‏Zeek، برای alert فوری Suricata. خود Suricata هم رکورد protocol می‌نویسد، ولی به غنای Zeek نیست.

### پاسخ 4 ‏[L1] : community_id

پاسخ نمونه :
یک hash استاندارد از 5-tuple، مستقل از جهت.
‏Suricata و Zeek هر دو آن را می‌نویسند.
با آن، alert ‏Suricata را بدون حدس زمان به conn و http ‏Zeek وصل می‌کنم.
‏Correlate در SO از همین استفاده می‌کند.

چه چیزی را می‌سنجد : کار عملی با چند ابزار.
پاسخ ضعیف : «ID داخلی Suricata است.» آن `flow_id` است که فقط داخل یک sensor معنی دارد.
سؤال بعدی : «community_id دو اتصال جدا می‌تواند یکی باشد؟» پاسخ کوتاه : بله، اگر 5-tuple تکرار شود، مثلاً بعد از استفاده‌ی دوباره از پورت مبدأ. زمان را هم چک کن.

### پاسخ 5 ‏[L2] : alert شبکه، EDR تمیز

پاسخ نمونه :
اول ثابت می‌کنم IP در آن زمان واقعاً مال همان host بود : DHCP، NAT، VPN.
بعد conn.log : اتصال موفق بود؟ مقصد و پورت؟
بعد سمت host : اتصال با همان پورت مبدأ در telemetry ‏EDR یا Sysmon هست؟ اگر نیست، یا EDR آن نوع اتصال را ثبت نمی‌کند، یا ترافیک از host دیگری با همان IP بود، یا EDR روی آن host سالم نیست.
‏EDR «تمیز» یعنی «چیزی پیدا نکردم»، نه «چیزی نبود».

چه چیزی را می‌سنجد : این‌که به یک ابزار کورکورانه اعتماد نمی‌کنی، هیچ‌کدام.
پاسخ ضعیف : «EDR تمیز است، پس alert شبکه FP است.»
سؤال بعدی : «اگر IP مال یک VM ‏guest بود که EDR ندارد؟» پاسخ کوتاه : همین یافته است. host بدون EDR را escalate می‌کنم و با شبکه scope می‌گیرم.

### پاسخ 6 ‏[L2] : tune بدون نقطه‌ی کور

پاسخ نمونه :
اول نوع سروصدا : FP یا BTP و TP پرحجم.
‏FP : اصلاح rule، با rev جدید و تست offline.
‏BTP از منبع مجاز : suppress روی همان SID و همان IP، نه subnet.
‏TP پرحجم : threshold ‏limit به ازای مبدأ، و یادداشت روی rule.
هر entry : ticket، مالک، شاهد، تاریخ انقضا.
بعد از tune ثابت می‌کنم مهاجم هنوز دیده می‌شود : همان رفتار از Kali.
هرگز BPF یا pass rule برای tuning.

چه چیزی را می‌سنجد : این‌که tuning را مهندسی می‌دانی، نه پاک کردن صف.
پاسخ ضعیف : «rule را disable می‌کنم چون فقط FP می‌دهد.»
سؤال بعدی : «suppress و threshold چه فرقی دارند؟» پاسخ کوتاه : suppress برای یک IP هیچ alert ای نمی‌دهد؛ threshold تعداد را کم می‌کند ولی برای هر مبدأ هنوز دست‌کم یکی می‌دهد.

### پاسخ 7 ‏[L2] : فقط NetFlow

پاسخ نمونه :
‏NetFlow می‌گوید چه کسی با چه کسی، کی، چند بایت، چند بار.
نمی‌تواند بگوید : چه URI، چه UA، چه نامی، چه فایلی، چه محتوایی.
پس beacon و exfiltration حجمی را می‌توانم نشان دهم، ولی نه این‌که چه چیزی رفت.
‏NetFlow نمونه‌برداری‌شده ممکن است اتصال‌های کوچک را اصلاً نداشته باشد.
در گزارش سطح اطمینان را همین‌طور می‌نویسم.

چه چیزی را می‌سنجد : فهم محدودیت داده و صداقت در گزارش.
پاسخ ضعیف : «با NetFlow هم همه‌چیز را می‌شود فهمید.»
سؤال بعدی : «sampling چه اثری دارد؟» پاسخ کوتاه : beacon‌های کوچک و کوتاه ممکن است در 1 به 1000 اصلاً دیده نشوند. نبودن در flow ثابت نمی‌کند نبوده.

### پاسخ 8 ‏[L2] : «Suricata ساکت بود، پس C2 نبود»

پاسخ نمونه :
نه. این پاسخ بدیهی غلط است.
‏signature فقط چیزی را می‌گیرد که برایش نوشته شده و روی buffer ای که می‌بیند.
‏C2 روی TLS، ‏rule‌های HTTP را کور می‌کند. C2 سفارشی rule ندارد.
و قبل از همه : sensor آن ترافیک را دید؟ conn.log، ‏missed_bytes، افت بسته.
‏NSM برای C2 بی‌signature با metadata کار می‌کند : ریتم، حجم، SNI، JA4، دامنه‌ی جوان.

چه چیزی را می‌سنجد : این‌که نبود alert را با نبود فعالیت یکی نمی‌گیری.
پاسخ ضعیف : «بله، ET ‏ruleset خیلی کامل است.»
سؤال بعدی : «اولین چیزی که چک می‌کنی؟» پاسخ کوتاه : این‌که اتصال در conn.log هست یا نه. اگر نیست، مسئله دید است.

### پاسخ 9 ‏[L2] : UA بد، پس isolate فوری؟

پاسخ نمونه :
نه به این سادگی. پاسخ بدیهی ناقص است.
‏UA یک رشته است. تحلیل‌گر با curl، scanner، ابزار تست، یا حتی یک FP در rule همان را می‌سازند.
اول در چند دقیقه : موفقیت (conn و status)، تکرار (Zeek)، process ‏(Sysmon). در T-1052 یکی از دو مبدأ BTP بود.
ولی اگر evidence سریع آلودگی را نشان داد و کانال فعال است، isolate با تصمیم و بعد از گرفتن آنچه از دست می‌رود، مثل حافظه.
نه فوری کورکورانه، نه صبر بی‌پایان.

چه چیزی را می‌سنجد : تعادل سرعت و دقت، و فهم این‌که containment هزینه دارد.
پاسخ ضعیف : «بله، isolate، بعد بررسی.» یا برعکس «اول کامل تحلیل می‌کنم» بدون توجه به کانال فعال.
سؤال بعدی : «containment چه چیزی را از بین می‌برد؟» پاسخ کوتاه : حالت حافظه و اتصال‌های زنده، و شاید هشدار به اپراتور. برای همین ترتیب را playbook تعیین می‌کند.

### پاسخ 10 ‏[L2] : تجربه، از alert شبکه تا process

پاسخ نمونه (از lab این فصل) :
در lab خانگی‌ام یک beacon ‏HTTP با UA یک loader را روی یک workstation شبیه‌سازی کردم و بعد مثل یک ticket کور کار کردم.
از alert ‏Suricata در Security Onion با community_id به conn و http ‏Zeek رسیدم. 49 درخواست دیدم در حالی که Alerts فقط یکی نشان می‌داد، چون rule ‏threshold داشت.
‏PCAP نشان داد body ‏POST شامل نام host و کاربر بود، و header‌ها شکل .NET داشتند نه Chrome.
با پورت مبدأ به Sysmon 3 رسیدم، و از ProcessGuid به Sysmon 1 : powershell پنهان از scheduled task.
یک درخواست دیگر با همان UA از سرور تحلیل بود؛ با ترتیب header فهمیدم curl یک همکار است.
درسم : count را باور نکن، و به زیرساخت مهاجم دست نزن.

چه چیزی را می‌سنجد : این‌که واقعاً کار کرده‌ای و می‌توانی جزئیات قابل‌چک بدهی.
پاسخ ضعیف : کلی‌گویی بدون یک فیلد، یک عدد یا یک اشتباه.
سؤال بعدی : «اگر SO و SIEM جدا بودند، چطور join کردی؟» پاسخ کوتاه : زمان UTC هم‌زمان، IP و پورت مبدأ، با پنجره‌ی چندثانیه‌ای.

### پاسخ 11 ‏[L3] : جای sensor در سه سایت و یک datacenter

پاسخ نمونه :
اول سؤال : از چه چیزی می‌ترسیم و کدام ترافیک را الان هیچ‌کس نمی‌بیند.
‏egress هر سایت، قبل از NAT : تا IP داخلی host دیده شود. بعد از NAT فقط IP عمومی است.
‏datacenter : ‏east-west بین سرورها و هسته‌ی AD؛ حرکت جانبی آن‌جا دیده می‌شود.
‏link‌های بین سایت، اگر رمز نشده‌اند.
‏DNS را جایی ببین که client واقعی را نشان دهد، یا log ‏DNS server را جمع کن.
محدودیت : hairpin، مسیر نامتقارن، ظرفیت SPAN، و ترافیک رمزشده. هر کدام را در scope بنویس.

چه چیزی را می‌سنجد : طراحی بر اساس سؤال، نه بر اساس محصول.
پاسخ ضعیف : «یک sensor پشت firewall اینترنت کافی است.» ‏east-west و هویت host را از دست می‌دهد.
سؤال بعدی : «بودجه فقط برای یک sensor است؟» پاسخ کوتاه : ‏datacenter و هسته‌ی AD، به‌علاوه‌ی log ‏DNS و firewall از سایت‌ها.

### پاسخ 12 ‏[L3] : 5000 alert در روز

پاسخ نمونه :
اندازه‌گیری قبل از tuning : ‏top SID‌ها، مبدأ و مقصد هر کدام، و شکل : scanner، update server، یا جفت ثابت.
معمولاً ده SID اول بیشتر حجم است.
‏rule‌هایی که به محیط مشتری ربط ندارند : disable با دلیل نوشته‌شده.
منبع مجاز : suppress محدود با انقضا.
‏TP پرحجم : threshold.
جفت ثابت تکراری را قبل از هر tuning ‏triage می‌کنم؛ شکل beacon است.
بعد ثابت می‌کنم پوشش ماند : تست حمله از یک host آزمایشی.
گزارش ماهانه : تعداد، tuning‌ها، و entry‌های منقضی.

چه چیزی را می‌سنجد : روش داده‌محور و آگاهی از هزینه‌ی tuning.
پاسخ ضعیف : «severity پایین‌ها را خاموش می‌کنم.» severity نویسنده‌ی rule ربطی به ریسک این مشتری ندارد.
سؤال بعدی : «از کجا می‌دانی چیزی گم نکردی؟» پاسخ کوتاه : تست قبل و بعد از tuning، و این‌که metadata همچنان ثبت می‌شود و hunt روی آن ممکن است.

### پاسخ 13 ‏[L3] : 90 درصد رمز شده

پاسخ نمونه :
‏NSM هنوز می‌بیند چه کسی با چه کسی، کی، چند بار، چقدر.
‏TLS هنوز SNI ‏(تا وقتی ECH نیست)، certificate، ‏JA3 یا JA4 و JA4S را نشان می‌دهد.
‏DNS، ریتم beacon، نسبت بایت upload به download، دامنه‌ی تازه‌ثبت‌شده، self-signed certificate.
ترافیک داخلی اغلب رمز نشده‌تر است : SMB، LDAP، Kerberos، WinRM.
و NSM مستقل از host است : اگر EDR خاموش شد، شبکه هنوز می‌بیند.

چه چیزی را می‌سنجد : فهم واقع‌بینانه‌ی ارزش NSM، نه رد کامل و نه تبلیغ.
پاسخ ضعیف : «باید TLS را decrypt کنیم وگرنه NSM بی‌فایده است.» هزینه، حریم خصوصی و شکستن pinning را نمی‌بیند.
سؤال بعدی : «ECH چه چیزی را عوض می‌کند؟» پاسخ کوتاه : SNI واقعی پنهان می‌شود. وزن DNS، IP مقصد، JA4 و ریتم بیشتر می‌شود (BASE-05).

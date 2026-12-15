# L2-05 : Network forensics

> ‏Web search در این فصل انجام شد (13 دسامبر 2026). منبع‌ها و چیزهایی که چک کردم در بخش 10.3 آمده‌اند.
> همه‌ی نمونه‌ها ساختگی‌اند : رکوردهای Zeek، خروجی RITA و nfdump، رکوردهای flow، تکه‌های PCAP و alert‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند.
> ‏evidence سناریوی بخش 4 را اسکریپت `L2-05-make-sample-data.py` به شکل قطعی (deterministic) می‌سازد. عددهایی که از آن نقل کرده‌ام را با دست از همان فرمول‌ها حساب کرده‌ام، چون در محیط نوشتن اجرای اسکریپت ممکن نبود. اگر خروجی تو فرق کرد، اسکریپت مرجع است و در بخش 10.4 ثبتش کن.
> پیش‌نیاز : L1-03 ‏(lab، Security Onion، mirror، MikroTik)، BASE-05 ‏(DNS و TLS در PCAP، JA4، ریاضی beacon)، L1-05 ‏(Hunt، رفتن از alert به PCAP)، L2-01 ‏(evidence log، نقش‌ها)، L2-04 ‏(حادثه‌ی INC-2027-004 روی SRV-LNX01). این فصل نصب lab پایه را توضیح نمی‌دهد.
> تاریخ‌ها : ‏SOC in Action چهارشنبه 3 فوریه 2027. سناریو : حادثه‌ی INC-2027-005، شب پنجشنبه 4 به جمعه 5 فوریه 2027، ticket ‏T-2050. همه‌ی زمان‌ها UTC.
> فایل‌های همراه (همه در پوشه‌ی `L2-05/`) :
> ‏`L2-05-mikrotik-traffic-flow.rsc`، `L2-05-cisco-flexible-netflow.cfg`، `L2-05-anl01-setup.sh`، `L2-05-flow-report.sh`، `L2-05-Set-LabDnsZones.ps1`، `L2-05-netsim.sh`، `L2-05-lab-sink.py`، `L2-05-nethunt.py`، `L2-05-extract-files.zeek`، `L2-05-suricata.rules`، `L2-05-sigma-rules.yml`، `L2-05-wazuh-rules.xml`، `L2-05-make-sample-data.py`، `L2-05-exfil-triage-checklist.md`.

نسخه‌هایی که این فصل بر اساسشان نوشته شده :

| جزء | نسخه | توضیح |
|---|---|---|
| ‏Security Onion | ‏2.4.211 | ‏baseline ‏lab. طبق L1-03 از 1 اکتبر 2026 ‏EOL است |
| ‏Zeek داخل SO | ‏8.0.6 | طبق release notes ‏SO 2.4.211. نسخه‌ی LTS فعلی Zeek ‏9.0.2 است (2 دسامبر 2026) |
| ‏Zeek روی ANL01 | ‏8.0 LTS | عمداً هم‌خانواده‌ی sensor، برای اجرای offline |
| ‏Suricata | ‏7.x داخل SO | ‏minor دقیق را با `suricata -V` روی so01 ببین |
| ‏RITA | ‏v5.1.2 | آخرین نسخه‌ی پایدار در GitHub. ‏v5.1.3 در زمان بررسی pre-release بود |
| ‏nfdump | ‏1.7.10 ‏upstream | بسته‌ی Ubuntu 24.04 قدیمی‌تر است. با `nfcapd -V` ببین |
| ‏RouterOS | ‏7.x ‏lab (as-built : ‏7.20.4) | مستندات Traffic Flow نسخه‌ی 7.26 |
| ‏Cisco IOS XE | ‏17.x | فقط مرجع برای مشتری. در lab نیست |
| ‏Wazuh | ‏4.14.11 | ‏baseline |
| ‏MITRE ATT&CK | ‏v20.1 | ‏v20 در 13 اکتبر 2026. تاریخ محتوای 20.1 طبق changelog در L2-04 : ‏5 نوامبر 2026 |
| ‏Sigma specification | ‏2.1.0 | ‏value_sum و correlation‌های تازه از این نسخه |

## 1. هدف فصل

سؤال اول مدیر بعد از هر نفوذ همیشه یکی است : «داده بیرون رفت؟».
این فصل یاد می‌دهد آن سؤال را فقط با داده‌ی شبکه جواب بدهی : full PCAP، ‏metadata ‏Zeek، و flow از router.
یاد می‌گیری beacon را با RITA پیدا کنی و عددش را بفهمی، DNS tunneling را از شکل query‌ها بشناسی، و exfiltration روی HTTPS را بدون رمزگشایی اندازه بگیری.
یاد می‌گیری فایل را از PCAP بیرون بکشی، و flow یک MikroTik یا Cisco را طوری جمع کنی که در گزارش حادثه قابل دفاع باشد.
این کار Tier 2 است در هر حادثه‌ای که host کور شده، agent نداشته، یا مشتری می‌پرسد «چقدر برده‌اند؟».

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : سروری که دیگر حرف نمی‌زند

ساعت 21:47 ‏agent ‏Wazuh روی SRV-LNX01 ساکت می‌شود.
صبح، مالک سرور می‌پرسد : «اطلاعات portal بیرون رفت؟».
روی host هیچ log ای از آن ساعت به بعد نداری.
ولی sensor ‏SO هنوز همه‌ی ترافیک LAN را می‌دید، و MikroTik هر بسته‌ای را که از LAN به بیرون route کرد شمرد.
یعنی دو شاهد داری که مهاجم به آن‌ها دسترسی نداشت.

این همان ایده‌ی اصلی network forensics است :
‏host دروغ می‌گوید، خاموش می‌شود، یا پاک می‌شود.
شبکه چیزی را که از سیم رد شده فراموش نمی‌کند، به شرطی که کسی آن را نگه داشته باشد.

### 2.2 سه نوع داده‌ی شبکه

| – | ‏full PCAP | ‏Zeek metadata | ‏flow ‏(NetFlow، IPFIX) |
|---|---|---|---|
| چه چیزی | خود بسته‌ها، با payload | یک رکورد ساختاریافته برای هر اتصال و هر تراکنش پروتکل | یک رکورد برای هر جریان یک‌طرفه : 5-tuple، بایت، بسته، زمان، flag |
| کجا ساخته می‌شود | ‏sensor ‏(so01) | ‏sensor ‏(so01) | ‏router یا firewall یا switch |
| حجم نسبی | خیلی زیاد | معمولاً درصد کوچکی از PCAP | از همه کمتر |
| ‏retention معمول | ساعت تا چند روز | هفته‌ها تا ماه‌ها | ماه‌ها، گاهی سال |
| جواب می‌دهد | دقیقاً چه بایت‌هایی رفت. فایل را carve کن | چه کسی، به کجا، با چه پروتکلی، چه نامی، چقدر، با چه SNI و UA | چه کسی با چه کسی، چقدر، کی |
| جواب نمی‌دهد | داخل TLS، کدام process | محتوا، کدام process | نام دامنه، SNI، URL، محتوا |
| نقطه‌ی کور | ‏retention کوتاه، drop زیر بار | همان چیزی که sensor ندید | ترافیکی که از آن دستگاه route نشد |

عدد دقیق حجم به ترافیک بستگی دارد.
یک قاعده‌ی سرانگشتی رایج این است که metadata چند درصد PCAP است و flow باز هم کمتر. این را از تجربه‌ی عمومی دارم، نه از یک benchmark؛ روی sensor خودت اندازه بگیر.

```mermaid
flowchart TB
  W["سیم : بسته‌ها"] --> P["full PCAP<br/>همه چیز، کوتاه‌مدت"]
  W --> Z["Zeek<br/>conn، dns، ssl، http، files"]
  R["router : جدول flow"] --> F["IPFIX / NetFlow<br/>5-tuple، bytes، زمان"]
  P -->|"اثبات محتوا"| Q["سؤال حادثه"]
  Z -->|"قضاوت و pivot"| Q
  F -->|"حجم و تأیید مستقل"| Q
```

قاعده‌ی کار در این فصل :
با Zeek قضاوت کن و pivot کن.
با flow حجم را تأیید کن و جاهای خالی Zeek را پر کن.
با PCAP محتوا را ثابت کن، اگر هنوز هست و رمز نشده.

### 2.3 هر شاهد چه چیزی را نمی‌بیند

مهم‌ترین جمله‌ی گزارش network forensics این است : «این منبع چه چیزی را نمی‌توانست ببیند».

| منبع در این lab | می‌بیند | نمی‌بیند |
|---|---|---|
| ‏so01 روی mirror ‏vmbr1 | همه‌ی ترافیک LAN، هم east-west هم به attacker segment | ترافیک داخل vmbr2. هر چیزی در زمانی که Zeek یا sensor پایین بود |
| ‏MikroTik ‏traffic-flow | ترافیک routed بین ether2 و ether3، و ترافیک خود router | ترافیک داخل 10.10.10.0/24، مثل SRV-LNX01 به DC01. هیچ نام و محتوایی |
| ‏PCAP روی so01 | محتوای هر چیزی که هنوز پاک نشده | ‏TLS. هر چیزی قدیمی‌تر از retention |

نتیجه‌ی عملی‌ای که junior‌ها نمی‌بینند :
‏DNS ‏SRV-LNX01 به DC01 هیچ‌وقت از MikroTik رد نمی‌شود.
پس flow فقط leg دوم را می‌بیند : DC01 که از name server بیرونی می‌پرسد.
اگر فقط flow داشته باشی، DNS tunnel از SRV-LNX01 مثل exfiltration از DC01 به نظر می‌رسد.

### 2.4 ‏Zeek برای forensics : کلیدها و فیلدهایی که حکم را عوض می‌کنند

‏BASE-05 بخش 2.10 log‌ها و `uid` را معرفی کرد. ‏L1-05 بخش 2.6 ‏community_id را.
این‌جا فقط چیزهایی که در تحقیق exfiltration نتیجه را عوض می‌کنند.

کلیدهای join :

| کلید | وصل می‌کند | نکته |
|---|---|---|
| ‏`uid` | ‏conn به dns، ssl، http، ssh، files | فقط داخل همان sensor یکتاست |
| ‏`community_id` | ‏Zeek به Suricata و به هر ابزاری که 5-tuple دارد | از policy script ‏`community-id-logging` می‌آید. ‏SO آن را روشن دارد |
| ‏`fuid` | ‏files.log به http.log ‏(`resp_fuids`) و به فایل استخراج‌شده | اسم فایل carve‌شده در اسکریپت این فصل همین است |
| ‏5-tuple و زمان | ‏Zeek به flow و به PCAP | به ساعت درست همه‌ی دستگاه‌ها وابسته است |

فیلدهای conn.log که اشتباه خواندنشان حکم را عوض می‌کند (مستندات Zeek، current) :

| فیلد | معنی | تله |
|---|---|---|
| ‏`ts` | زمان **اولین** بسته | ‏Zeek اتصال را وقتی log می‌کند که تمام شود. یک session ‏15 ساعته با ts صبح، شب در فایل log ظاهر می‌شود |
| ‏`duration` | طول اتصال | پایان واقعی = `ts + duration` |
| ‏`orig_bytes`، `resp_bytes` | بایت payload هر طرف | برای TCP از sequence number حساب می‌شود و در اتصال‌های بزرگ ممکن است دقیق نباشد |
| ‏`orig_ip_bytes`، `resp_ip_bytes` | بایت در سطح IP، با header | به flow نزدیک‌تر است تا `orig_bytes` |
| ‏`missed_bytes` | بایت‌هایی که sensor ندید (gap) | بیشتر از صفر یعنی packet loss. carve و حجم را مشکوک کن |
| ‏`conn_state` | ‏SF کامل، S0 بدون جواب، REJ رد شد، RSTO و RSTR قطع با RST، OTH وسط اتصال | ‏S0 یعنی «تلاش کرد»، نه «فرستاد» |
| ‏`history` | حرف بزرگ از originator، کوچک از responder | ‏`d` بدون `D` یعنی فقط سرور داده فرستاد |
| ‏`local_orig`، `local_resp` | داخلی بودن طبق `Site::local_nets` | اگر local_nets درست تنظیم نشده، خالی یا غلط است |

جهت مهم است.
‏`orig` کسی است که اتصال را **شروع** کرد، نه کسی که داده فرستاد.
اگر مهاجم با SSH به سرور وصل شود و فایل بکشد، بایت‌های خروجی در `resp_bytes` همان اتصال ورودی‌اند.

### 2.5 الگوهای C2 در شبکه

یک implant باید با اپراتورش حرف بزند. چهار شکل رایج :

| الگو | در داده چه شکلی است | کجا پیدایش می‌کنی | ‏ATT&CK v20.1 |
|---|---|---|---|
| ‏beacon کوتاه | اتصال‌های کوتاه منظم، اندازه‌ی تقریباً ثابت، روز و شب | ‏conn.log، ‏RITA beacon | ‏T1071.001، T1573.002 |
| ‏long connection | یک اتصال ساعت‌ها باز، بایت کم | ‏conn.log بعد از بسته شدن، RITA long connections، flow با active timeout | ‏T1071.001، T1095 |
| ‏C2 روی DNS | نام‌های یکتای زیاد زیر یک دامنه، TXT یا NULL یا CNAME | ‏dns.log، RITA C2 over DNS | ‏T1071.004، T1572 |
| ‏C2 روی سرویس مشروع | ‏TLS به cloud یا CDN معروف، نسبت بایت غیرعادی | ‏ssl.log، flow، proxy | ‏T1102، T1567 |

دو یادآوری از BASE-05 :
‏beacon با jitter هنوز beacon است. آمار دامنه‌ی پخش را می‌بیند، نه تساوی.
ریتم DNS ریتم TTL است، مگر TTL از sleep کوتاه‌تر باشد. آن وقت DNS همان ریتم beacon را تکرار می‌کند. سناریوی این فصل همین است : ‏TTL ‏60 و sleep ‏300.

### 2.6 ‏RITA : عدد از کجا می‌آید

‏RITA (Real Intelligence Threat Analytics، از Active Countermeasures) log ‏Zeek را می‌خواند و رابطه‌های میان host‌ها را امتیاز می‌دهد.
نسخه‌ی 5 بازنویسی کامل است و در Docker اجرا می‌شود. release notes ‏v5.0.8 از health check ‏ClickHouse حرف می‌زند، پس backend ‏ClickHouse است؛ README این را صریح نمی‌گوید.
‏README می‌گوید Zeek را با TSV یا JSON می‌خواند.

امتیاز beacon در v5، طبق `default_config.hjson` :

| جزء | وزن پیش‌فرض | چه چیزی را می‌سنجد |
|---|---|---|
| ‏timestamp score | 0.25 | نظم فاصله‌ی اتصال‌ها |
| ‏data size score | 0.25 | ثابت بودن اندازه‌ی داده |
| ‏duration score | 0.25 | پوشش زمانی : چند ساعت از بازه دیده شده |
| ‏histogram score | 0.25 | الگوی «چند بخش صاف» در نمودار اتصال در طول زمان |

جمع وزن‌ها باید 1 باشد.
فرمول دقیق هر زیرامتیاز در مستندات نیست؛ در کد است. من آن را نخوانده‌ام.

پیش‌فرض‌هایی که روی نتیجه اثر می‌گذارند :

| تنظیم | پیش‌فرض | اثر |
|---|---|---|
| ‏`unique_connection_threshold` | 4 | کمتر از 4 اتصال، تحلیل beacon نمی‌شود |
| ‏`duration_min_hours_seen` | 6 | ‏duration score زیر 6 ساعت دیده‌شدن ضعیف است |
| ‏`histogram_bimodal_min_hours_seen` | 11 | تشخیص الگوی دوحالته حداقل 11 ساعت داده می‌خواهد |
| آستانه‌های امتیاز beacon | ‏base 50، low 70، medium 90، high 100 | ‏severity ستون اول از همین‌جاست |
| ‏long connection (ثانیه) | ‏base 3600، low 14400، medium 28800، high 43200 | ‏session یک‌ساعته حداقل شرط است |
| ‏C2 over DNS (تعداد subdomain) | ‏base 100، low 500، medium 800، high 1000 | ‏tunnel کوتاه 615 query‌ای در «low» می‌نشیند |
| ‏`filtering.internal_subnets` | ‏10.0.0.0/8، 172.16.0.0/12، 192.168.0.0/16، fd00::/8 | داخلی به داخلی و بیرونی به بیرونی حذف می‌شود |
| ‏`filter_external_to_internal` | true | اتصال‌های **ورودی** از بیرون تحلیل نمی‌شوند |

‏threat modifier‌ها امتیاز نهایی را بالا یا پایین می‌برند : ‏prevalence (کمتر از 2 درصد host‌ها +0.15، بیشتر از 50 درصد −0.15)، first seen (فقط در dataset ‏rolling)، missing host header، rare signature، C2 over DNS بدون اتصال مستقیم، MIME type mismatch، و threat intel.

دو تله‌ی همین جدول در این lab :
‏attacker segment یعنی 10.10.99.0/24 داخل 10.0.0.0/8 است. با config پیش‌فرض، RITA ترافیک SRV-LNX01 به مهاجم را «داخلی به داخلی» می‌بیند و **حذف می‌کند**. بخش 3.7 این را درست می‌کند.
‏SSH ورودی مهاجم با `filter_external_to_internal` پیش‌فرض اصلاً تحلیل نمی‌شود. RITA برای C2 خروجی ساخته شده است.

‏rolling در برابر غیر rolling (README) :
برای log‌های کمتر از 24 ساعت که مرتب اضافه می‌شوند، `--rolling` در ساخت و در هر import.
برای log‌های قدیمی‌تر، مثل evidence یک حادثه، **بدون** `--rolling`. ‏README می‌گوید rolling روی log قدیمی ممکن است نتیجه‌ی غلط بدهد.

امتیاز beacon یعنی «منظم». منظم یعنی بدخواه نیست.
‏NTP، agent ‏Wazuh، update و backup همه منظم‌اند.
ستون مهم بعد از امتیاز، prevalence است : چند host با همین مقصد حرف می‌زنند.

### 2.7 ‏DNS tunneling

مهاجم داده را در **نام** می‌گذارد و جواب را در رکورد برمی‌گرداند :

```text
4f1c9e0a7b2d4e61a81f3c07e92d5b40c4b87f13d9a2f3685c2a9d17e0f4.0001.s7.t.cdn-telemetry-sync.test   TXT ?
```

- برچسب اول : 30 بایت داده، hex شده، 60 کاراکتر. طول هر برچسب DNS حداکثر 63 است.
- ‏`0001` : شماره‌ی تکه، تا گیرنده ترتیب را بسازد.
- ‏`s7` : شناسه‌ی session.
- ‏`t.cdn-telemetry-sync.test` : دامنه‌ای که name server آن مال مهاجم است.

مسیر query :

```mermaid
sequenceDiagram
    participant S as SRV-LNX01 10.10.10.30
    participant D as DC01 10.10.10.10 (resolver)
    participant N as NS مهاجم 10.10.99.41
    S->>D: TXT <data>.0001.s7.t.cdn-telemetry-sync.test
    Note over S,D: east-west : فقط Zeek می‌بیند
    D->>N: همان query (recursion)
    Note over D,N: routed : Zeek و flow هر دو می‌بینند
    N-->>D: TXT "ok"
    D-->>S: TXT "ok"
```

‏firewall فقط DC01 را می‌بیند که به یک name server حرف می‌زند. این کاری است که resolver هر روز می‌کند.
برای همین DNS tunneling از firewall‌هایی که DNS را «مجاز» گذاشته‌اند رد می‌شود.

علامت‌ها، به ترتیب قدرت :

| علامت | چرا | ‏false positive |
|---|---|---|
| تعداد خیلی زیاد نام **یکتا** زیر یک base domain از یک client | هر تکه یک نام تازه است | ‏CDN، سرویس‌های reputation که hash را در نام می‌فرستند |
| برچسب‌های بلند با entropy بالا (hex، base32) | داده‌ی encode‌شده | ‏DKIM، بعضی telemetry |
| ‏TXT، NULL یا CNAME زیاد | جا برای جواب | ‏SPF و DKIM هم TXT‌اند، ولی کم |
| ‏TTL صفر یا خیلی کوتاه | ‏cache نشود تا هر query به مهاجم برسد | ‏CDN‌ها TTL کوتاه دارند |
| ‏NXDOMAIN زیاد | الگوی DGA، نه لزوماً tunnel | ‏typo و نرم‌افزار خراب |

ظرفیت را حساب کن، چون مدیر می‌پرسد «چقدر؟» :
هر query در این سناریو 30 بایت داده می‌برد.
615 query یعنی حداکثر 18,450 بایت، حدود 18 KB.
برای کلید SSH، فایل `.env` و password ‏DB کافی است. برای dump دیتابیس نه.
پس tunnel معمولاً برای راز کوچک است، یا وقتی راه دیگری نیست.

‏DGA ‏(T1568.002) با tunnel فرق دارد :
‏DGA نام‌های **دامنه‌ی** تازه می‌سازد تا سرور C2 را پیدا کند. بیشترشان NXDOMAIN می‌گیرند.
‏tunnel زیر **یک** دامنه‌ی ثابت هزاران subdomain می‌سازد، و جواب می‌گیرد.

ابزارهای معروف tunnel مثل iodine و dnscat2 را فقط با نام می‌آورم. در lab از اسکریپت `L2-05-netsim.sh` استفاده می‌کنی که فقط شکل ترافیک را می‌سازد، با داده‌ی canary.

### 2.8 ‏exfiltration روی HTTPS

‏TLS محتوا را می‌پوشاند. این‌ها را نمی‌پوشاند :

| قابل دیدن | منبع | چه می‌گوید |
|---|---|---|
| ‏SNI | ‏ssl.log | نامی که client خواست. با DNS همان دقیقه جفتش کن |
| بایت هر طرف | ‏conn.log، flow | حجم. نسبت بالا به پایین |
| مدت و ریتم | ‏conn.log، flow | ‏chunk‌های هم‌اندازه با فاصله‌ی ثابت = خودکار |
| ‏JA4 | ‏ssl.log اگر فعال است (SO 2.4.170 به بعد، با پذیرش license ‏FoxIO، BASE-05 2.8) | کتابخانه‌ی client. curl، Python، Go |
| ‏certificate | فقط TLS 1.2 و قبل‌تر | در TLS 1.3 رمز شده (BASE-05 2.6) |

نسبت upload به download را بشناس :
مرور وب معمولاً download است : درخواست کوچک، جواب بزرگ.
‏exfiltration برعکس است : ‏`orig_bytes` چند مگابایت، `resp_bytes` چند کیلوبایت.
سرور لینوکسی که شب 60 MB به یک IP تازه upload می‌کند، باید توضیح داشته باشد.

مهاجم حجم را خرد می‌کند تا از آستانه‌ها پایین بماند : ‏T1030 ‏(Data Transfer Size Limits).
یا در ساعت مشخص می‌فرستد : ‏T1029 ‏(Scheduled Transfer).
پس هم «یک session بزرگ» را بگرد، هم «جمع یک جفت در یک ساعت».

سخت‌ترین حالت : ‏exfiltration به سرویس ابری مشروع ‏(T1567.002).
‏SNI همان SNI است که کل سازمان هر روز می‌زند.
آن‌جا تنها چیزی که می‌ماند **رفتار host** است : این سرور اصلاً با این سرویس کار دارد؟ قبلاً داشته؟ این حجم عادی است؟

### 2.9 ‏file carving

‏carving یعنی بیرون کشیدن فایل از بسته‌ها.
فقط از پروتکل‌هایی که رمز نشده‌اند : HTTP، FTP، SMB بدون encryption، SMTP، TFTP.
از TLS فقط با کلید session، که در forensics شبکه تقریباً هیچ‌وقت نداری.

ابزارها :

| ابزار | کجا | خوبی | محدودیت |
|---|---|---|---|
| ‏`tshark --export-objects` | ‏ANL01 | سریع، برای HTTP، SMB، TFTP، IMF | فقط پروتکل‌هایی که Wireshark ‏object export دارد |
| ‏Zeek با script استخراج | ‏ANL01، offline | همان منطق sensor، hash در files.log، فیلتر mime | باید script بنویسی (`L2-05-extract-files.zeek`) |
| ‏Zeek و Strelka روی SO | ‏so01 | خودکار. طبق مستندات 2.4 فایل‌ها بعد از تحلیل به `/nsm/strelka/processed/` می‌روند | ‏mime‌های پیش‌فرض و راه دریافت فایل در مستندات 2.4 نیامده |
| ‏NetworkMiner (نسخه‌ی رایگان) | ‏Windows | رابط گرافیکی، فایل و certificate | ‏Windows؛ روی ANL01 نه |

سه قاعده :
- فایل carve‌شده ممکن است بدافزار زنده باشد. فقط hash و `file`. باز کردن و اجرا مال شبکه‌ی ایزوله‌ی L2-07 است.
- ‏`missing_bytes` در files.log بیشتر از صفر یعنی فایل ناقص است. ‏hash آن با hash فایل واقعی یکی نمی‌شود، و این دلیل بی‌گناهی نیست.
- ‏hash فایل carve‌شده را با threat intel ‏(L1-06) بسنج، نه با حدس.

### 2.10 ‏NetFlow و IPFIX به‌عنوان evidence

‏flow را router می‌سازد. نسخه‌ها :

| نسخه | ویژگی |
|---|---|
| ‏NetFlow v5 | قالب ثابت، فقط IPv4. قدیمی ولی هنوز در دستگاه‌های قدیمی |
| ‏NetFlow v9 | قالب template‌دار. پیش‌فرض FNF ‏Cisco (مستندات Cisco) |
| ‏IPFIX | استاندارد IETF، ساخته‌شده بر پایه‌ی v9. ‏MikroTik آن را با `version=ipfix` می‌فرستد |

چند ویژگی که در گزارش باید بدانی :

- **یک‌طرفه** : هر رکورد یک جهت است. یک session ‏TCP دست‌کم دو رکورد دارد. مستندات Cisco صریحاً flow را «unidirectional» تعریف می‌کند.
- ‏**active timeout** : ‏flow ای که هنوز باز است، هر بار که این زمان بگذرد export می‌شود. پیش‌فرض MikroTik ‏30m. در Cisco از خلاصه‌ی راهنما 1800 ثانیه برداشت کردم (بخش 10.4). این فصل آن را 1m می‌گذارد.
- ‏**inactive timeout** : بعد از این مدت سکوت export می‌شود. پیش‌فرض MikroTik ‏15s.
- ‏**cache** : ‏flow‌های باز در حافظه‌ی router‌اند. reboot یعنی از دست رفتن همه‌ی flow‌های export‌نشده.
- ‏**بایت IP** : ‏flow بایت سطح IP را می‌شمارد، با header. ‏`orig_bytes` ‏Zeek بایت payload است. این دو هیچ‌وقت دقیقاً برابر نیستند.
- ‏**sampling** : اگر روشن باشد، عددها تخمین‌اند. MikroTik پیش‌فرض `packet-sampling=no`.
- ‏**فقط CPU** : مستندات MikroTik می‌گوید ترافیک hardware-offloaded در traffic-flow دیده نمی‌شود. روی CHR مهم نیست، روی switch‌های CRS مهم است.

چرا flow در گزارش ارزش دارد :
مستقل از sensor است. اگر Zeek چیزی را ندید، flow ممکن است دیده باشد.
مستقل از host است. مهاجمی که root گرفت، به router دسترسی نداشت.
‏retention آن ماه‌هاست. وقتی PCAP رفته، flow هنوز هست.

چرا باید با احتیاط دفاعش کنی :
‏export روی UDP است و احراز هویت ندارد. هر کسی در LAN می‌تواند بسته‌ی IPFIX جعلی با IP ‏router بفرستد. ‏ufw روی ANL01 فقط IP مبدأ را چک می‌کند، که قابل جعل است.
بسته‌ی UDP گم می‌شود و دوباره فرستاده نمی‌شود.
ساعت router باید درست باشد. MikroTik در lab از DC01 می‌گیرد (L1-02).
پس در گزارش بنویس flow از کجا، با چه تنظیمی، با چه ساعتی جمع شد، و hash فایل‌ها کی گرفته شد. ‏`L2-05-flow-report.sh` همه را با هم ثبت می‌کند.

### 2.11 تکنیک‌های این فصل در ATT&CK v20.1

| ‏ID | نام | ‏tactic | در این فصل |
|---|---|---|---|
| ‏T1071.001 | ‏Application Layer Protocol: Web Protocols | ‏Command and Control | ‏beacon روی HTTPS |
| ‏T1071.004 | ‏Application Layer Protocol: DNS | ‏Command and Control | ‏tunnel روی DNS |
| ‏T1572 | ‏Protocol Tunneling | ‏Command and Control | داده داخل DNS |
| ‏T1573.002 | ‏Encrypted Channel: Asymmetric Cryptography | ‏Command and Control | ‏TLS |
| ‏T1132.001 | ‏Data Encoding: Standard Encoding | ‏Command and Control | ‏hex در نام DNS |
| ‏T1105 | ‏Ingress Tool Transfer | ‏Command and Control | دانلود `sync.tar.gz` |
| ‏T1041 | ‏Exfiltration Over C2 Channel | ‏Exfiltration | ‏upload روی همان کانال beacon. در lab بخش 3 |
| ‏T1048.002 | ‏Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | ‏Exfiltration | ‏upload روی HTTPS به مقصدی جدا از C2. سناریوی بخش 4 |
| ‏T1048.003 | ‏Exfiltration Over Unencrypted Non-C2 Protocol | ‏Exfiltration | داده روی DNS، جدا از کانال C2 |
| ‏T1030 | ‏Data Transfer Size Limits | ‏Exfiltration | ‏chunk‌های 5 MiB |
| ‏T1029 | ‏Scheduled Transfer | ‏Exfiltration | فاصله‌ی ثابت 218 ثانیه، اگر عمدی باشد |
| ‏T1567.002 | ‏Exfiltration to Cloud Storage | ‏Exfiltration | فقط در مفهوم و مصاحبه |
| ‏T1568.002 | ‏Domain Generation Algorithms | ‏Command and Control | تفاوت با tunnel |
| ‏T1685 | ‏Disable or Modify Tools | ‏Defense Impairment ‏(TA0112) | ‏stop کردن agent ‏Wazuh |

همه‌ی این ID‌ها را روی سایت ATT&CK در نسخه‌ی v20.1 دیدم، فعال و بدون deprecate.
‏T1685 در v19 همراه با tactic تازه‌ی TA0112 آمد. rule‌های قدیمی همین رفتار را T1562.001 می‌نامند (L1-03 بخش 2.11). وضعیت فعلی صفحه‌ی T1562.001 را نتوانستم بخوانم.

## 3. SOC in Action

این بخش یک روز کامل lab است، چهارشنبه 3 فوریه 2027.
خودت ترافیک C2 و exfiltration را از SRV-LNX01 می‌سازی، و بعد با هر سه نوع داده دنبالش می‌گردی.
چون خودت ساختی، ground truth داری : log اسکریپت. هر جا sensor‌ها چیز دیگری گفتند، یا تو اشتباه خواندی یا sensor چیزی را ندید. هر دو درس است.

### 3.1 توپولوژی این فصل

```mermaid
flowchart LR
  subgraph LAN["vmbr1 : LAN 10.10.10.0/24 (mirror به so01)"]
    SRV["SRV-LNX01<br/>10.10.10.30<br/>L2-05-netsim.sh"]
    DC["DC01<br/>10.10.10.10<br/>DNS، zone l205lab.test"]
    ANL["ANL01 (تازه)<br/>10.10.10.40<br/>nfcapd، RITA، Zeek، tshark"]
    SO["so01<br/>10.10.10.60<br/>Zeek، Suricata، PCAP"]
    WZ["wazuh<br/>10.10.10.50"]
  end
  MT["MikroTik<br/>10.10.10.1 / 10.10.99.1<br/>traffic-flow IPFIX"]
  K["Kali<br/>10.10.99.5<br/>L2-05-lab-sink.py"]
  SRV -->|"DNS"| DC
  DC -->|"recursion t.l205lab.test"| MT
  SRV -->|"HTTPS، HTTP"| MT
  MT --> K
  MT -. "IPFIX udp/2055" .-> ANL
  MT -. "syslog udp/514" .-> WZ
  SO -. "کپی log و PCAP (scp)" .-> ANL
```

### 3.2 چیزی که این فصل به lab اضافه می‌کند

| جزء | تغییر | فایل |
|---|---|---|
| ‏ANL01 | ‏VM تازه : ‏ID 140، ‏Ubuntu Server 24.04، ‏4 vCPU، 12 GB RAM، 120 GB، روی vmbr1، آدرس 10.10.10.40، ‏agent ‏Wazuh 006 در گروه linux (اختیاری) | `L2-05-anl01-setup.sh` |
| ‏MikroTik | ‏traffic-flow روشن، export ‏IPFIX به 10.10.10.40:2055، active timeout ‏1m، و topic ‏system به Wazuh | `L2-05-mikrotik-traffic-flow.rsc` |
| ‏DC01 | ‏zone ‏`l205lab.test` با TTL ‏60 و delegation برای `t.l205lab.test` به 10.10.99.5 | `L2-05-Set-LabDnsZones.ps1` |
| ‏Kali | سرویس‌های sink روی 443، 53 و 8080 | `L2-05-lab-sink.py` |
| ‏Wazuh | ‏rule‌های 102500 تا 102502 | `L2-05-wazuh-rules.xml` |
| ‏so01 | ‏rule‌های 1130050 تا 1130054 | `L2-05-suricata.rules` |

چرا یک VM تازه، و نه همان SRV-LNX01 که as-built آن را «ماشین تحلیل» نامیده؟
چون در سناریوی همین فصل SRV-LNX01 خودش مظنون است.
ابزار تحلیل و collector ‏flow روی host مظنون یعنی مهاجم می‌تواند evidence را عوض کند. این قاعده را از همین‌جا عادت کن.

ساخت VM، روی Proxmox host :

```bash
qm create 140 --name anl01 --memory 12288 --cores 4 --cpu host \
  --net0 virtio,bridge=vmbr1,firewall=0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:120 \
  --ide2 local:iso/ubuntu-24.04-live-server-amd64.iso,media=cdrom --ostype l26 --onboot 1
qm start 140
```

- اسم ISO نمونه است. نام فایل خودت را بنویس.
- ‏12 GB برای RITA و ClickHouse است. سند System Requirements ‏RITA را برای عدد رسمی ببین؛ من آن را نخواندم.

نصب Ubuntu را مثل SRV-LNX01 در L1-03 انجام بده : آدرس ثابت 10.10.10.40/24، gateway ‏10.10.10.1، DNS ‏10.10.10.10، hostname ‏`anl01`.
رکورد DNS روی DC01، در PowerShell با `CORP\t0.admin` :

```powershell
Add-DnsServerResourceRecordA -ZoneName corp.internal -Name anl01 -IPv4Address 10.10.10.40
Resolve-DnsName anl01.corp.internal -Server 10.10.10.10
```

بعد پنجره‌ی build ‏FW01 را باز کن (L1-03 بخش 3.6، rule 4)، اسکریپت را روی ANL01 اجرا کن، و پنجره را ببند :

```bash
sudo timedatectl set-timezone UTC
sudo bash L2-05-anl01-setup.sh --zeek
```

- ‏`timedatectl` : ‏nfdump زمان را به ساعت محلی چاپ می‌کند. ANL01 باید UTC باشد، وگرنه هر ردیف گزارش جابه‌جاست.
- ‏`--zeek` : ‏Zeek ‏8.0 را از مخزن رسمی OBS نصب می‌کند، برای carving و اجرای offline. آدرس مخزن را قبل از اجرا با صفحه‌ی get-zeek مقایسه کن.
- اسکریپت nfcapd را با یک unit ‏systemd به نام `l205-nfcapd` بالا می‌آورد، و ufw را طوری می‌بندد که فقط 10.10.10.1 بتواند به 2055 بفرستد.

تأیید :

```bash
systemctl is-active l205-nfcapd
sudo ss -ulpn | grep 2055
sudo ufw status | grep 2055
chronyc tracking | grep 'Reference ID'
```

باید `active` ببینی، nfcapd روی `10.10.10.40:2055`، و Reference ID ‏DC01.

### 3.3 ‏IPFIX از MikroTik

فایل `L2-05-mikrotik-traffic-flow.rsc` را خط به خط بخوان و import کن :

```text
/import file-name=L2-05-mikrotik-traffic-flow.rsc
/ip traffic-flow print
/ip traffic-flow target print detail
```

- ‏`interfaces=ether2,ether3` : فقط دو interface که بینشان route می‌شود.
- ‏`active-flow-timeout=1m` : یک SSH سه‌ساعته 180 رکورد در هر جهت می‌شود. حجم بیشتر، ولی دقیقه به دقیقه و با کمترین ضرر در reboot.
- ‏`version=ipfix` : قالب IPFIX. nfcapd ‏v5، v9 و IPFIX را می‌خواند.
- ‏`src-address=10.10.10.1` : آدرس مبدأ export ثابت می‌شود. همان چیزی که ufw و گزارش به آن تکیه می‌کنند.

پنج دقیقه صبر کن (`-t 300` ‏nfcapd)، بعد روی ANL01 :

```bash
ls -l /var/lib/nfcapd/mikrotik/2027/02/03/
nfdump -r /var/lib/nfcapd/mikrotik/2027/02/03 -c 3 -o "fmt:%ts %td %pr %sa %sp %da %dp %pkt %byt"
```

خروجی نمونه :

```text
-rw-r----- 1 nfcapd nfcapd   4120 Feb  3 07:35 nfcapd.202702030730
-rw-r----- 1 nfcapd nfcapd   3988 Feb  3 07:40 nfcapd.202702030735
Date first seen         Duration  Proto  Src IP Addr:Port      Dst IP Addr:Port     Packets  Bytes
2027-02-03 07:31:00.004    0.000  UDP    10.10.10.1:514     -> 10.10.10.50:514            1    112
2027-02-03 07:31:12.880    0.001  UDP    10.10.10.10:52114  -> 10.10.99.5:53              1     61
2027-02-03 07:31:12.881    0.000  UDP    10.10.99.5:53      -> 10.10.10.10:52114          1     77
```

- اسم فایل `nfcapd.YYYYMMddhhmm` شروع بازه‌ی 5 دقیقه‌ای است (man page ‏nfcapd).
- ردیف اول : خود router ‏syslog به Wazuh می‌فرستد. ترافیک output chain هم ثبت می‌شود.
- ردیف دوم و سوم : یک DNS از DC01 به Kali و جوابش. دو رکورد، یک‌طرفه.
- چیزی از SRV-LNX01 به DC01 نمی‌بینی. east-west از router رد نمی‌شود.
- شکل دقیق ستون‌ها و قالب Duration در نسخه‌ی nfdump تو ممکن است فرق کند. این خروجی ساختگی است.

اگر فایل‌ها صفر بایت ماندند، این ترتیب را چک کن :
‏`/ip traffic-flow monitor` روی MikroTik (active-flows باید بالا برود)، `tcpdump -ni any udp port 2055` روی ANL01، و بعد ufw.

### 3.4 شبیه‌سازی

ایمنی قبل از شروع :
- ‏snapshot ‏`pre_L205_20270203` از SRV-LNX01، DC01 و Kali با `L1-03-pve-snapshots.sh`.
- ‏`L2-05-netsim.sh` فقط به نام‌های زیر `l205lab.test` وصل می‌شود و اگر نام به 10.10.99.0/24 نرسد، کار نمی‌کند.
- داده‌ای که می‌فرستد canary است : بایت تصادفی که خودش می‌سازد، با یک خط marker. هیچ فایل واقعی‌ای را نمی‌فرستد.
- ‏sink روی Kali داده را دور می‌ریزد و فقط اندازه را log می‌کند.

روی DC01، PowerShell با `CORP\t0.admin` :

```powershell
.\L2-05-Set-LabDnsZones.ps1
Resolve-DnsName c2.l205lab.test -Server 10.10.10.10
```

باید `10.10.99.5` با TTL ‏60 ببینی.

روی Kali، سه terminal :

```bash
cd ~/l205
sudo python3 L2-05-lab-sink.py https --cert cert.pem --key key.pem
sudo python3 L2-05-lab-sink.py dns
sudo python3 L2-05-lab-sink.py http --dir ~/l205/serve
```

ساخت cert و فایل نمونه‌ی carving در docstring همان اسکریپت است.
بعد از بالا آمدن dns، روی DC01 : `Resolve-DnsName test1.t.l205lab.test -Type TXT -Server 10.10.10.10` باید `ok` بدهد.

روی SRV-LNX01، به‌عنوان کاربر عادی، طبق این برنامه :

| زمان | دستور | چه چیزی می‌سازد |
|---|---|---|
| 07:55 | `./L2-05-netsim.sh fetch` | دانلود HTTP برای carving ‏(3.10) |
| 07:58 | `./L2-05-netsim.sh mkcanary 20` | ‏canary ‏20 MiB |
| 08:00 | `nohup ./L2-05-netsim.sh beacon 240 120 20 > /var/tmp/l205/beacon.log 2>&1 &` | ‏beacon هر 96 تا 144 ثانیه، حدود 8 ساعت |
| 10:30 | `./L2-05-netsim.sh dns 16384 0.5 > /var/tmp/l205/dns.log` | ‏16 KB روی DNS ‏TXT |
| 13:00 | `./L2-05-netsim.sh exfil 4 120 > /var/tmp/l205/exfil.log` | ‏upload در chunk‌های 4 MB |

چرا 8 ساعت beacon؟ چون RITA زیر 6 ساعت دیده‌شدن duration score کامل نمی‌دهد (بخش 2.6). یک beacon نیم‌ساعته در RITA عدد ضعیف می‌گیرد، و این درس خودش است.

‏ground truth، تکه‌ای از log‌های netsim (ساختگی) :

```text
2027-02-03T07:55:12.418Z fetch http://10.10.99.5:8080/l205-sample.tar.gz -> 200 152 bytes
2027-02-03T07:55:12.421Z sha256 6e0b3d1f9a27c48e5b1d7f20a39c6e84d12b5f7a0c93e6d48b21f5a7c09e3d64  /var/tmp/l205/l205-sample.tar.gz
2027-02-03T07:58:40.102Z canary /var/tmp/l205/canary.bin 20971595 bytes sha256 0d4e...
2027-02-03T08:00:05.733Z beacon 1/240 c2.l205lab.test -> 200
2027-02-03T08:01:53.910Z beacon 2/240 c2.l205lab.test -> 200
2027-02-03T10:30:00.415Z dns tunnel start: 16384 bytes, 30 bytes per query, TXT *.s1.t.l205lab.test via 10.10.10.10
2027-02-03T10:34:38.906Z dns tunnel end
2027-02-03T13:00:35.002Z upload part.000 4194304 bytes -> 200
2027-02-03T13:03:09.611Z upload part.001 4194304 bytes -> 200
2027-02-03T13:05:44.207Z upload part.002 4194304 bytes -> 200
2027-02-03T13:08:18.790Z upload part.003 4194304 bytes -> 200
2027-02-03T13:10:53.386Z upload part.004 4194304 bytes -> 200
2027-02-03T13:12:53.611Z upload part.005 75 bytes -> 200
```

- ‏canary ‏20971595 بایت است : 20 MiB به‌علاوه‌ی 75 بایت خط marker. ‏`split -b 4M` پس پنج تکه‌ی کامل و یک تکه‌ی 75 بایتی می‌سازد. در Zeek شش upload می‌بینی، نه پنج.
- هر upload ‏4 MiB حدود 34 ثانیه طول کشید. این سقف 1 Mbit/s ‏CHR رایگان است (as-built، محدودیت 2). روی شبکه‌ی واقعی چند ثانیه است.
- ‏16384 بایت DNS یعنی 546 query کامل 30 بایتی و یک query آخر 4 بایتی : 547 query.

### 3.5 ‏pivot در Zeek با Hunt

ساعت 16:10، در SOC ‏(https://10.10.10.60)، Hunt، بازه‌ی 07:30 تا 16:30.
زبان query ‏OQL است : ‏Lucene، و بعد segment‌هایی مثل `| groupby` (مستندات Dashboards ‏2.4).

گام 1 : همه‌ی مقصدهای بیرونی SRV-LNX01 :

```text
event.dataset:conn AND source.ip:10.10.10.30 AND NOT destination.ip:"10.10.10.0/24" | groupby destination.ip destination.port
```

نتیجه‌ی نمونه :

```text
destination.ip   destination.port   count
10.10.99.5       443                  246
10.10.99.5       8080                   1
```

- ‏246 = ‏240 beacon و 6 upload. هر دو روی یک IP و یک پورت. با conn تنها از هم جدا نمی‌شوند.
- ‏DNS اینجا نیست، چون مقصد DNS ‏SRV-LNX01 ‏DC01 است، داخلی.
- ‏syntax ‏CIDR داخل Lucene روی فیلد IP در OpenSearch کار می‌کند؛ اگر در SO تو خطا داد، `NOT destination.ip:10.10.10.*` را امتحان کن.

گام 2 : نام سرور در TLS :

```text
event.dataset:ssl AND source.ip:10.10.10.30 | groupby ssl.server_name destination.ip
```

```text
ssl.server_name    destination.ip   count
c2.l205lab.test    10.10.99.5         240
up.l205lab.test    10.10.99.5           6
```

حالا دو کانال جدا شدند : یکی با 240 اتصال، یکی با 6.
نام فیلد `ssl.server_name` در SO ‏2.4 را تأیید نکرده‌ام. اگر نتیجه خالی بود، روی یک رکورد ssl باز کن و نام فیلد SNI را بخوان.

گام 3 : یک upload را باز کن. روی یک رکورد `up.l205lab.test`، Actions، Correlate روی `network.community_id`.
در رکورد conn همان اتصال این‌ها را بخوان (نام فیلدهای بایت در SO را از خود رکورد بخوان؛ از حافظه نمی‌نویسم) :

```text
log.id.uid       CJr8tQ2wLm5Kx9VbNd
source.ip        10.10.10.30          source.port      51882
destination.ip   10.10.99.5           destination.port 443
duration         34.602
orig_bytes       4201431              resp_bytes        4402
conn_state       SF                   history           ShADadFf
missed_bytes     0
```

- ‏`orig_bytes` حدود 4.2 MB، `resp_bytes` حدود 4 KB. نسبت حدود 950 به 1. ‏upload، نه مرور.
- ‏4201431 از 4194304 بیشتر است : ‏header‌های HTTP و overhead رکوردهای TLS.
- ‏`SF` و `missed_bytes 0` : ‏session کامل دیده شد. می‌شود به حجمش تکیه کرد.

گام 4 : ‏DNS، چه کسی نام‌های `l205lab.test` را پرسید :

```text
event.dataset:dns AND dns.query.name:*l205lab.test | groupby source.ip destination.ip
```

```text
source.ip     destination.ip   count
10.10.10.30   10.10.10.10        795
10.10.10.10   10.10.99.5         547
```

- ردیف اول : ‏SRV-LNX01 از DC01. ‏547 tunnel، 240 بار `c2` (TTL ‏60 از sleep کوتاه‌تر است)، 6 بار `up`، و 2 بار `guard()` خود اسکریپت.
- ردیف دوم : ‏DC01 فقط برای `t.l205lab.test` به Kali رفت، چون c2 و up را خودش جواب می‌دهد.
- ‏wildcard اول عبارت در Lucene کند است. روی داده‌ی بزرگ، بازه را کوچک کن.

### 3.6 ‏Zeek خام روی ANL01

‏Hunt برای قضاوت سریع خوب است. برای جمع بایت، آمار ریتم و گزارش، log خام را می‌خواهی.

روی so01 ‏(SSH به 10.10.10.60) :

```bash
sudo ls /nsm/zeek/logs/
sudo tar -C /nsm/zeek/logs -czf /tmp/so01-zeek-20270203.tgz 2027-02-03
sha256sum /tmp/so01-zeek-20270203.tgz
```

- مستندات 2.4 می‌گوید log‌های Zeek در `/nsm/zeek/logs` و به قالب JSON‌اند. نام پوشه‌ی روزانه را از `ls` بخوان؛ من فقط `current` را در مستندات دیدم.
- ‏hash را همین‌جا بگیر، قبل از هر انتقال.

روی ANL01 :

```bash
mkdir -p /cases/lab-l205/zeek && cd /cases/lab-l205
scp analyst@10.10.10.60:/tmp/so01-zeek-20270203.tgz .
sha256sum so01-zeek-20270203.tgz
tar -xzf so01-zeek-20270203.tgz -C zeek --strip-components=1
chmod -R a-w zeek
```

- دو hash باید یکی باشند. اگر نیستند، فایل را دور بریز و دوباره بیاور.
- ‏`chmod a-w` : کپی کاری را هم read-only کن. ابزارها فقط می‌خوانند.
- اگر SSH از ANL01 به so01 بسته بود، firewall ‏SO را از Administration، Configuration، firewall، hostgroups باز کن (L1-03 بخش 3.12).

سه سؤال سریع با `jq`، بدون ابزار خاص :

```bash
zcat -f zeek/conn.*log* | jq -r 'select(."id.orig_h"=="10.10.10.30" and ."id.resp_h"=="10.10.99.5") | [."id.resp_p", .orig_bytes] | @tsv' \
  | awk '{n[$1]++; b[$1]+=$2} END {for (p in n) print p, n[p], b[p]}'
zcat -f zeek/ssl.*log* | jq -r 'select(."id.orig_h"=="10.10.10.30") | .server_name' | sort | uniq -c
zcat -f zeek/dns.*log* | jq -r 'select(.qtype_name=="TXT") | ."id.orig_h"' | sort | uniq -c | sort -rn | head
```

همین‌ها را `L2-05-nethunt.py` مرتب‌تر انجام می‌دهد. بخش 4 تمام زیرفرمان‌هایش را روی evidence سناریو اجرا می‌کند.

### 3.7 ‏RITA

نصب، روی ANL01، در پنجره‌ی build :

```bash
sudo apt-get install -y docker.io docker-compose-v2
curl -LO https://github.com/activecm/rita/releases/download/v5.1.2/rita-v5.1.2-installer.tar.gz
tar -xf rita-v5.1.2-installer.tar.gz
./rita-v5.1.2-installer/install_rita.sh
rita --version
```

- ‏README ‏RITA ‏Docker Engine با plugin ‏Compose می‌خواهد و installer را برای Ubuntu 22.04 و 24.04 روی amd64 پشتیبانی می‌کند.
- الگوی اسم فایل `rita-<version>-installer.tar.gz` از README است. این‌که `<version>` با `v` شروع می‌شود را از صفحه‌ی release ببین.
- بسته‌ی Docker اوبونتو را برای سادگی نوشتم. اگر installer خودش Docker را از مخزن Docker می‌خواهد، از آن پیروی کن.

مهم‌ترین گام، قبل از اولین import :
‏config را در `/etc/rita/config.hjson` باز کن و بخش filtering را برای این lab بنویس :

```text
filtering: {
  internal_subnets: ["10.10.10.0/24"]
  ...
}
```

- با مقدار پیش‌فرض، 10.10.99.0/24 هم «داخلی» است و همه‌ی ترافیک SRV-LNX01 به Kali حذف می‌شود. نتیجه : یک RITA خالی و یک analyst که فکر می‌کند beacon نبود.
- بقیه‌ی کلیدهای filtering را دست نزن. ساختار دقیق فایل را از `default_config.hjson` همان نسخه بخوان.
- مستندات Configuration می‌گوید تغییر config روی dataset ‏rolling کامل اعمال نمی‌شود مگر 24 ساعت بعد، یا با `--rebuild`.

‏import، بدون `--rolling`، چون این log‌ها از قبل کامل‌اند :

```bash
rita import --database=l205_lab_20270203 --logs=/cases/lab-l205/zeek
rita view l205_lab_20270203
rita view --stdout l205_lab_20270203 > /cases/lab-l205/rita-l205_lab_20270203.txt
```

- ‏`--database` : اسم dataset. یک اسم برای هر تحقیق، با تاریخ.
- ‏`--logs` : پوشه‌ی بالای log‌ها.
- ‏`view` بدون flag یک رابط متنی است. با `--stdout` (یا `-o`) خروجی متنی می‌دهد. طبق README، flag باید قبل از اسم dataset بیاید.
- اگر import خطای ts داد، احتمالاً قالب زمان JSON ‏SO با انتظار RITA جور نیست (بخش 10.4). یک بار با یک فایل کوچک تست کن.

خروجی نمونه، خلاصه‌شده (ساختگی، ستون‌ها از README؛ شکل دقیق خروجی را ندیده‌ام) :

| ‏Severity | ‏Source | ‏Destination | ‏Beacon | ‏Duration | ‏Subdomains | ‏Threat Intel |
|---|---|---|---|---|---|---|
| ‏High | 10.10.10.30 | 10.10.99.5 | 91.3% | – | 0 | false |
| ‏Low | 10.10.10.10 | ‏l205lab.test | – | – | 549 | false |

خواندن ردیف اول :
- ‏beacon ‏91.3 درصد با jitter ‏20 درصد. ‏timestamp score کامل نیست، چون فاصله‌ها بین 96 و 144 پخش‌اند؛ ولی data size تقریباً ثابت و پوشش 8 ساعته است.
- ‏6 upload داخل همین جفت‌اند. RITA در v5 جفت را با IP مقصد می‌سنجد؛ این‌که SNI را جدا ردیف می‌کند را تأیید نکرده‌ام. اگر نکند، upload‌ها کمی از نظم beacon کم می‌کنند.

خواندن ردیف دوم :
- ‏549 subdomain یکتا زیر `l205lab.test` : ‏547 tunnel، `c2`، `up`.
- در آستانه‌ی «low» نشسته، چون low از 500 شروع می‌شود.
- ‏source ‏DC01 است، نه SRV-LNX01. RITA ‏C2 over DNS را از dns.log می‌سازد و filtering روی dns اعمال نمی‌شود. ولی اگر sensor فقط leg بیرونی را دیده بود، client واقعی را نمی‌دانستی.

جست‌وجو داخل view، طبق README :

```text
src:10.10.10.30 beacon:>=70 sort:beacon-desc
```

### 3.8 ‏DNS tunneling

‏Suricata، در Alerts همان روز، با rule‌های این فصل :

```text
rule.name : L2-05 DNS query with long hex label (possible DNS tunneling)       source.ip 10.10.10.30  destination.ip 10.10.10.10  count 1
rule.name : L2-05 resolver forwards long hex labels to an external name server source.ip 10.10.10.10  destination.ip 10.10.99.5   count 1
```

- ‏1130050 با threshold ‏`type both` ‏(20 بار در 300 ثانیه) فقط یک alert داد، نه 547. این عمدی است.
- ‏1130051 روی leg ‏DC01 است. این alert به‌تنهایی می‌گوید «resolver tunnel را جلو می‌برد»، نه «DC01 آلوده است».

روی ANL01، شکل query‌ها :

```bash
python3 L2-05-nethunt.py dns -z /cases/lab-l205/zeek
```

خروجی نمونه (ساختگی، برای روز lab) :

```text
client          base_domain                queries unique avg_len max_label avg_ent  qtypes
10.10.10.30     l205lab.test                   795    549    61.7        60     2.9  TXT:547,A:248
10.10.10.10     l205lab.test                   547    547    82.9        60     3.8  TXT:547
10.10.10.21     corp.internal                  412      9    21.4         9     2.6  A:301,SRV:84,AAAA:27
```

- ‏`unique` نزدیک `queries` روی یک base domain : هر query نام تازه است. ‏tunnel یا CDN بد.
- ‏`max_label 60` : برچسب 60 کاراکتری hex. سقف برچسب 63 است، پس ابزار تا مرز پر کرده.
- ‏`avg_ent 3.8` روی leg ‏DC01 : نزدیک log2(16) = 4، یعنی hex تصادفی. نام‌های عادی زیر 3 می‌مانند. ردیف SRV-LNX01 پایین‌تر است چون 248 query ‏`c2` و `up` با entropy یک میانگین را پایین کشیده‌اند.
- ‏WS01 با 9 نام یکتا زیر corp.internal همان چیزی است که یک کلاینت دامنه باید باشد.

حجم را حساب کن : ‏547 query، حداکثر 30 بایت در هر کدام، یعنی حداکثر 16,410 بایت. با log ‏netsim ‏(16384) جور است.

### 3.9 ‏exfiltration روی HTTPS

```bash
python3 L2-05-nethunt.py exfil -z /cases/lab-l205/zeek
```

خروجی نمونه :

```text
== outbound: internal originator -> external responder (Zeek conn, payload bytes) ==
orig_h          resp_h          port/proto   conns     orig_bytes     resp_bytes      ratio  first                 last
10.10.10.30     10.10.99.5      443/tcp        246     21,295,840      1,082,931      19.66  2027-02-03T08:00:05Z  2027-02-03T15:59:17Z
10.10.10.10     10.10.99.5      53/udp         547         55,195         63,400       0.87  2027-02-03T10:30:00Z  2027-02-03T10:34:38Z
10.10.10.30     10.10.99.5      8080/tcp         1             87            389       0.22  2027-02-03T07:55:12Z  2027-02-03T07:55:12Z
total outbound payload bytes to external: 21,351,122
```

- ردیف اول نسبت 19.66 دارد. ولی این میانگین 240 beacon کوچک و 6 upload بزرگ است. میانگین‌گیری روی یک جفت upload را پنهان می‌کند.
- برای جدا کردن، به SNI یا اندازه‌ی هر session برگرد : Hunt گام 2 در 3.5، یا Sigma ‏`l205_zeek_conn_large_outbound`.
- ‏Suricata ‏1130054 همین را زنده گرفت، ولی با دو alert، نه پنج.
- دلیل : ‏threshold ‏`limit` یک alert در هر 10 دقیقه برای هر مبدأ می‌دهد، و upload‌ها هر حدود 2.5 دقیقه بودند. alert اول حدود 13:00:32، دومی حدود 13:10:50.
- پس تعداد alert تعداد session نیست. برای شمردن session به conn.log برگرد.

### 3.10 ‏file carving از PCAP

دانلود ساعت 07:55 روی HTTP ساده بود. پس محتوایش در PCAP هست.

گرفتن PCAP : در Hunt رکورد conn پورت 8080 را پیدا کن، Actions، PCAP. بعد دکمه‌ی دانلود.
یا در صفحه‌ی PCAP دکمه‌ی + : ‏sensor ‏so01، source ‏10.10.10.30، destination ‏10.10.99.5، بازه‌ی 07:54 تا 07:57.

نکته‌ی نسخه : مستندات 2.4 می‌گوید در نصب **تازه**ی Eval یا Standalone، full packet capture را Suricata در `/nsm/suripcap/` می‌نویسد، نه Stenographer. ‏so01 در L1-03 تازه نصب شده، پس احتمالاً همین است. از رابط PCAP استفاده کن؛ برای هر دو موتور کار می‌کند. دستور `so-pcap-export` مال Stenographer است.

روی ANL01 :

```bash
mkdir -p /cases/lab-l205/carve && chmod 700 /cases/lab-l205/carve && cd /cases/lab-l205/carve
cp ~/Downloads/sensoroni_*.pcap ./l205-fetch.pcap 2>/dev/null || scp analyst@10.10.10.21:Downloads/*.pcap ./l205-fetch.pcap
sha256sum l205-fetch.pcap
tshark -n -r l205-fetch.pcap -Y 'http.request or http.response' -T fields -e frame.time_epoch -e ip.src -e http.request.uri -e http.response.code -e http.content_length
tshark -n -r l205-fetch.pcap --export-objects http,./http_objects
ls -l http_objects/ && sha256sum http_objects/* && file http_objects/*
```

- مسیر دانلود PCAP به مرورگرت بستگی دارد. اسم فایل را از پوشه‌ی Downloads بخوان.
- ‏`-n` : بدون name resolution. روی PCAP مشتری هیچ‌وقت DNS واقعی نفرست (BASE-05 2.3).
- ‏`--export-objects http,<dir>` هر body ‏HTTP را با اسمی که از URI گرفته می‌نویسد.

خروجی نمونه :

```text
1801641312.419371  10.10.10.30  /l205-sample.tar.gz
1801641312.421027  10.10.99.5                      200  152
-rw-r--r-- 1 analyst analyst 152 Feb  3 16:41 l205-sample.tar.gz
6e0b3d1f9a27c48e5b1d7f20a39c6e84d12b5f7a0c93e6d48b21f5a7c09e3d64  http_objects/l205-sample.tar.gz
http_objects/l205-sample.tar.gz: gzip compressed data, from Unix, original size modulo 2^32 10240
```

- ‏hash فایل carve‌شده با log ‏netsim در 3.4 یکی است. یعنی carving کامل بود.
- ‏`file` نوع را از بایت‌ها می‌گوید، نه از اسم.
- ‏epoch ‏1801641312 یعنی 2027-02-03 07:55:12 UTC. تبدیل : `date -u -d @1801641312`.

همان کار با Zeek، که hash و mime را در files.log هم می‌نویسد :

```bash
/opt/zeek/bin/zeek -C -r l205-fetch.pcap /cases/tools/L2-05-extract-files.zeek
jq -c '{fuid, mime_type, seen_bytes, missing_bytes, sha256, extracted}' files.log
ls -l extract_files/
```

```text
{"fuid":"FpT4kW9nLq2Rz7XbVs","mime_type":"application/x-gzip","seen_bytes":152,"missing_bytes":0,"sha256":"6e0b3d1f9a27c48e5b1d7f20a39c6e84d12b5f7a0c93e6d48b21f5a7c09e3d64","extracted":"HTTP-FpT4kW9nLq2Rz7XbVs.bin"}
```

- ‏`-C` : ‏checksum را نادیده بگیر. PCAP از mirror اغلب checksum غلط دارد (offload)؛ بدون آن Zeek ممکن است بسته‌ها را دور بریزد و carve خالی برگردد.
- ‏`missing_bytes 0` : فایل کامل است.
- ‏`extracted` : اسم فایل روی دیسک. همان fuid، پس از فایل به files.log، به http.log و به conn.log می‌رسی.

‏upload‌های 13:00 را نمی‌توانی carve کنی. داخل TLS‌اند. ‏tshark روی آن‌ها هیچ object ‏HTTP پیدا نمی‌کند. این را در گزارش صریح بنویس : «محتوا قابل بازیابی نبود، رمز شده بود».

### 3.11 ‏flow به‌عنوان evidence

روی ANL01، همه‌ی ترافیک SRV-LNX01 که از LAN بیرون رفت، جمع‌شده بر اساس مقصد و پورت :

```bash
nfdump -r /var/lib/nfcapd/mikrotik/2027/02/03 -t 2027/02/03.07:30:00-2027/02/03.16:30:00 -N \
  -A srcip,dstip,dstport -O bytes 'src ip 10.10.10.30 and not dst net 10.10.10.0/24' \
  -o "fmt:%ts %td %sa %da %dp %pkt %byt %fl"
```

- ‏`-r <dir>` : پوشه، با زیرپوشه‌ها.
- ‏`-t` : بازه. man page آن را legacy می‌نامد و فیلتر `first seen` / `last seen` را پیشنهاد می‌کند؛ هنوز کار می‌کند.
- ‏`-A srcip,dstip,dstport` : جمع رکوردها با این کلید.
- ‏`-O bytes` : مرتب بر اساس بایت. ‏`-N` : عدد بدون K و M، برای گزارش.
- فیلتر : ‏`src ip` و `not dst net`، شبیه tcpdump.

خروجی نمونه :

```text
Date first seen          Duration     Src IP Addr     Dst IP Addr     Dst Pt  Packets     Bytes  Flows
2027-02-03 08:00:05.712  28752.004    10.10.10.30     10.10.99.5        443    16437  22047903    246
2027-02-03 07:55:12.402      0.021    10.10.10.30     10.10.99.5       8080        7       612      1
```

- ‏22,047,903 بایت IP در flow، در برابر 21,295,840 بایت payload در Zeek. اختلاف حدود 3.5 درصد header‌های IP و TCP است.
- ‏246 flow برای 246 session. چون هیچ session‌ای از 1 دقیقه طولانی‌تر نبود، هر کدام یک رکورد شد.
- قالب ستون Duration را از man page مطمئن نیستم. این خروجی ساختگی است.

حالا بسته‌ی evidence :

```bash
./L2-05-flow-report.sh -c LAB-2027-205 -H 10.10.10.30 -s 2027/02/03.07:30:00 -e 2027/02/03.16:30:00 -o /cases/lab-l205
```

```text
[L2-05] 494 flow records -> /cases/lab-l205/LAB-2027-205-flows-10.10.10.30-20270203T164812Z/LAB-2027-205-flows-10.10.10.30-20270203073000-20270203163000.csv
[L2-05] summary -> /cases/lab-l205/LAB-2027-205-flows-10.10.10.30-20270203T164812Z/LAB-2027-205-flows-10.10.10.30-summary.txt
```

- ‏494 رکورد = ‏246 خروجی، 246 برگشتی، و 2 برای 8080 (یک رکورد در هر جهت). فیلتر `host` هر دو جهت را می‌گیرد. ‏DNS ‏SRV-LNX01 در آن نیست، چون هیچ‌وقت از router رد نشد.
- اسکریپت دستورها، نسخه‌ی nfdump و تنظیم collector را کنار CSV می‌نویسد، و از هر سه فایل hash می‌گیرد.
- قبل از اولین استفاده، token‌های `csv:` را یک بار با `-o long` مقایسه کن (توضیح در خود اسکریپت). نام token‌ها را از خلاصه‌ی man page دارم.

ثبت در evidence log، مثل L2-01 بخش 3.6 : فایل‌ها را به پوشه‌ی case روی WS01 کپی کن و هر کدام را با `L2-01-New-EvidenceItem.ps1` ثبت کن.
اگر این یک حادثه‌ی واقعی بود، این ردیف evidence log جمله‌ای مثل این دارد :
«IPFIX از MikroTik ‏10.10.10.1، active timeout ‏1m، ساعت router از DC01، جمع‌آوری nfcapd روی ANL01، export با nfdump، hash ‏SHA256 در SHA256SUMS».

### 3.12 همان کار روی Cisco، برای مشتری

‏lab ‏Cisco ندارد. ولی در پروژه‌ی مشتری بیشتر با Cisco روبه‌رو می‌شوی تا MikroTik.
فایل `L2-05-cisco-flexible-netflow.cfg` همان منطق را در Flexible NetFlow می‌نویسد :

| مفهوم | ‏MikroTik | ‏Cisco IOS XE FNF |
|---|---|---|
| چه چیزی کلید flow است | ثابت | ‏`flow record` با `match` |
| چه چیزی شمرده می‌شود | ‏`/ip traffic-flow ipfix` | ‏`collect counter bytes long` و غیره |
| مقصد export | ‏`/ip traffic-flow target` | ‏`flow exporter` |
| ‏timeout | ‏`active-flow-timeout` | ‏`cache timeout active` در `flow monitor` |
| کجا اعمال شود | ‏`interfaces=` | ‏`ip flow monitor <name> input/output` روی interface |
| تأیید | ‏`/ip traffic-flow monitor` | ‏`show flow monitor <name> cache`، `show flow exporter statistics` |

دو تفاوت که در جلسه با مشتری مهم است :
- در Cisco جهت را خودت انتخاب می‌کنی. ‏`input` روی interface اینترنت فقط ورودی را می‌بیند. برای exfiltration جهت خروجی لازم است.
- هر تغییر روی router مشتری change management می‌خواهد. قبل از حادثه بپرس «NetFlow دارید؟ کجا جمع می‌شود؟ چند روز نگه می‌دارید؟». وسط حادثه دیگر دیر است : flow گذشته را هیچ‌کس نمی‌تواند از router بیرون بکشد.

‏cleanup ‏lab در پایان روز :
- روی SRV-LNX01 : ‏`pkill -f L2-05-netsim.sh; rm -rf /var/tmp/l205`.
- روی DC01 : ‏`.\L2-05-Set-LabDnsZones.ps1 -Remove`.
- روی Kali : ‏sink‌ها را با Ctrl+C ببند.
- ‏flow export را نگه دار. سناریوی بخش 4 و فصل‌های بعد به آن تکیه می‌کنند.

## 4. سناریوی عملی : exfiltration از SRV-LNX01، فقط با Zeek و flow

### 4.1 صورت مسئله

جمعه 5 فوریه 2027، ساعت 06:10.
‏`s.karimi` ‏(Tier 1) شیفت را شروع می‌کند و در صف دو چیز از شب قبل می‌بیند :
‏alert ‏102501 در 21:47:31 : «Wazuh agent on SRV-LNX01 was stopped».
و اعلام silence check ‏L1-02 : ‏agent ‏003 از 21:47 هیچ event ای نفرستاده.
‏SOC این lab شیفت شب ندارد. alert ‏21:47 تا صبح دیده نشده.
‏ticket ‏T-2050 باز می‌شود و ساعت 06:18 به `b.tehrani` ‏(Tier 2 و incident lead) می‌رود.

‏context :
- ‏SRV-LNX01 بعد از INC-2027-004 ‏(L2-04) در 2 فوریه از نقطه‌ی سالم بازسازی شد و portal دوباره بالا آمد. فرض این فصل.
- مالک portal اجازه‌ی هیچ کاری روی host را قبل از 10:00 نمی‌دهد : جلسه‌ی مدیریت ساعت 09:00 است و تا آن موقع سرور نباید دست بخورد.
- مدیر IT تا 09:00 یک جواب می‌خواهد : «داده بیرون رفت؟ چقدر؟ کجا؟ هنوز ادامه دارد؟».
- ادمین SO می‌گوید Zeek روی so01 دیشب یک بار restart شده. ساعتش را نمی‌داند.

‏evidence که در اختیار داری :
- ‏E-001 : log‌های Zeek ‏so01 از 2027-02-04 21:00 تا 2027-02-05 06:30، قالب JSON.
- ‏E-002 : رکوردهای IPFIX ‏MikroTik همان بازه، خروجی `L2-05-flow-report.sh`.
- ‏agent ‏session ‏Wazuh هم در E-001 هست، چون Zeek آن را مثل هر اتصال دیگری دید.

هیچ دسترسی‌ای به host نداری. نه log، نه حافظه، نه دیسک.

### 4.2 خواسته‌ها

1. داده از SRV-LNX01 بیرون رفت؟ چقدر، به کجا، کی، و از چه کانال‌هایی؟
2. مهاجم چطور وارد شد و چطور کنترل را نگه داشت، تا جایی که شبکه نشان می‌دهد؟
3. ‏DC01 درگیر است؟
4. ‏evidence چه چیزی را نشان **نمی‌دهد** و چرا؟
5. ‏IOC‌ها و پیشنهاد containment فوری.
6. هر چیزی که export کردی با hash در evidence log.

### 4.3 راه‌حل

#### گام 0 : تحویل evidence

در lab، ‏evidence این سناریو را اسکریپت می‌سازد. روی ANL01 :

```bash
sudo install -d -g analysts -m 2775 /cases/tools
cp ~/L2-05/L2-05-*.py ~/L2-05/L2-05-*.zeek /cases/tools/     # همان فایل‌های این فصل؛ بخش 3.10 هم از این مسیر استفاده می‌کند
sudo install -d -g analysts -m 2770 /cases/INC-2027-005/{evidence,work}
cd /cases/INC-2027-005/evidence
python3 /cases/tools/L2-05-make-sample-data.py -o /cases/INC-2027-005/evidence/sample
(cd sample && sha256sum -c SHA256SUMS)
```

خروجی خود اسکریپت (شمار خط‌ها). بعد از آن `sha256sum -c` باید برای هر هفت فایل `OK` بدهد :

```text
   1751 lines  zeek/conn.log
   1600 lines  zeek/dns.log
    114 lines  zeek/ssl.log
      1 lines  zeek/http.log
      1 lines  zeek/files.log
      1 lines  zeek/ssh.log
   1907 lines  flows/mikrotik-flows.csv
```

در حادثه‌ی واقعی E-001 از tar روی so01 می‌آمد (بخش 3.6) و E-002 از `L2-05-flow-report.sh` (بخش 3.11). روش ثبت یکی است :

```bash
tar -czf INC-2027-005-so01-zeek-20270204T2100Z-20270205T0630Z.tar.gz -C sample zeek
cp sample/flows/mikrotik-flows.csv INC-2027-005-mikrotik-flows-20270204T2100Z-20270205T0630Z.csv
sha256sum INC-2027-005-*
cp -r sample/zeek sample/flows ../work/ && chmod -R a-w ../work
```

- دو فایل اول evidence‌اند. روی WS01 با `L2-01-New-EvidenceItem.ps1` به‌عنوان E-001 و E-002 ثبت می‌شوند، با `-Sensitivity CONFIDENTIAL`.
- تحلیل فقط روی `../work`، که read-only است.

#### گام 1 : اول حجم، بعد داستان

مدیر عدد می‌خواهد. پس اول همه‌ی بایت‌هایی که از LAN بیرون رفت :

```bash
cd /cases/INC-2027-005/work
python3 /cases/tools/L2-05-nethunt.py exfil -z zeek
```

```text
== outbound: internal originator -> external responder (Zeek conn, payload bytes) ==
orig_h          resp_h          port/proto   conns     orig_bytes     resp_bytes      ratio  first                 last
10.10.10.30     10.10.99.41     443/tcp         11     55,667,324         48,268    1153.30  2027-02-05T03:12:40Z  2027-02-05T03:52:38Z
10.10.10.30     10.10.99.23     443/tcp        103         93,936        458,200       0.21  2027-02-04T21:52:10Z  2027-02-05T06:27:10Z
10.10.10.10     10.10.99.41     53/udp         729         73,598         91,436       0.80  2027-02-04T21:52:10Z  2027-02-05T06:27:10Z
10.10.10.30     10.10.99.23     8080/tcp         1             96      1,843,982       0.00  2027-02-04T21:49:05Z  2027-02-04T21:49:05Z
total outbound payload bytes to external: 55,834,954

== inbound: external originator -> internal responder (bytes sent BY the internal host = resp_bytes) ==
orig_h          resp_h          port/proto   conns     resp_bytes     orig_bytes  first
10.10.99.23     10.10.10.30     22/tcp           1        412,880         48,212  2027-02-04T21:44:12Z
```

ردیف به ردیف :
- ‏10.10.99.41:443 : ‏11 اتصال، 55.7 MB بالا، 48 KB پایین. نسبت 1153 به 1. این upload است.
- ‏10.10.99.23:443 : ‏103 اتصال کوچک در 8.5 ساعت. نسبت 0.21 : بیشتر گرفته تا داده. شکل beacon.
- ‏DC01 به 10.10.99.41:53 : ‏729 query. ‏DC01 در این بازه هیچ اتصال بیرونی دیگری ندارد. گام 6 این را باز می‌کند.
- ‏10.10.99.23:8080 : یک دانلود 1.8 MB، روی HTTP ساده. یعنی محتوا در PCAP هست، اگر هنوز پاک نشده.
- بخش ورودی : یک SSH از 10.10.99.23 که سرور در آن 412,880 بایت فرستاده. اگر فقط جدول اول را نگاه کنی، این را نمی‌بینی.

دو IP بیرونی، هر دو در attacker segment. هیچ‌کدام در lab سرویس مشروعی ندارند.

#### گام 2 : شاهد دوم، flow

```bash
python3 /cases/tools/L2-05-nethunt.py flows -f flows/mikrotik-flows.csv -z zeek
```

```text
== flows leaving the home network (src internal), per service port ==
src             dst             svc       role   records tuples          bytes  first                     last_end
10.10.10.30     10.10.99.41     443/TCP   client      12     12     63,109,240  2027-02-05T03:12:40.902Z  2027-02-05T03:53:04.806Z
10.10.10.30     10.10.99.23     22/TCP    server      48      1        428,621  2027-02-04T21:44:12.304Z  2027-02-04T22:31:40.914Z
10.10.10.30     10.10.99.23     443/TCP   client     104    104        121,992  2027-02-04T21:52:10.448Z  2027-02-05T06:27:10.688Z
10.10.10.10     10.10.99.41     53/UDP    client     731    731         94,152  2027-02-04T21:52:10.444Z  2027-02-05T06:27:10.445Z
10.10.10.30     10.10.99.23     8080/TCP  client       1      1         33,324  2027-02-04T21:49:05.771Z  2027-02-04T21:49:07.673Z

== flows vs Zeek (unique 5-tuples; bytes: flow IP bytes vs Zeek orig_ip_bytes / orig_bytes) ==
src             dst             svc       flow_tuples zeek_tuples missing     flow_bytes  zeek_ip_bytes     zeek_bytes
10.10.10.30     10.10.99.41     443/TCP            12          11       1     63,109,240     57,668,856     55,667,324
10.10.10.30     10.10.99.23     22/TCP              1           1       0        428,621        428,636        412,880
10.10.10.30     10.10.99.23     443/TCP           104         103       1        121,992        120,820         93,936
10.10.10.10     10.10.99.41     53/UDP            731         729       2         94,152         94,010         73,598
10.10.10.30     10.10.99.23     8080/TCP            1           1       0         33,324         33,324             96

== TCP flows with NO Zeek record (sensor gap? capture loss? different path?) ==
2027-02-05T03:41:44.902Z  10.10.10.30:47250 -> 10.10.99.41:443  TCP  5,440,384 B  3631 pkts
2027-02-05T03:42:10.448Z  10.10.10.30:54330 -> 10.10.99.23:443  TCP  1,172 B  5 pkts
```

خواندن جدول اول :
- ‏SSH : ‏48 رکورد برای **یک** session. active timeout ‏1m آن را دقیقه به دقیقه تکه کرده. ستون `tuples` همین را نشان می‌دهد : یک 5-tuple.
- ‏SSH در نقش `server` است : ‏SRV-LNX01 از پورت 22 به مهاجم داده فرستاده. همان resp_bytes گام 1، این بار از router.
- ‏443 به 10.10.99.41 : ‏12 رکورد. ‏Zeek ‏11 تا داشت.

خواندن جدول دوم :
- ‏`flow_bytes` و `zeek_ip_bytes` تقریباً برابرند : هر دو بایت سطح IP‌اند. اختلاف 15 بایتی SSH از گرد کردن تکه‌های یک‌دقیقه‌ای است.
- ‏`zeek_bytes` کمتر است : فقط payload. اختلاف این دو حدود 3.5 درصد است، همان header‌ها.
- سه ردیف `missing` دارند. یک chunk ‏upload، یک beacon، و دو DNS.

#### گام 3 : جای خالی Zeek

‏flow می‌گوید یک upload ‏5.4 MB در 03:41:44 بود که Zeek ندید. قبل از هر نتیجه، باید بفهمی چرا.

فاصله‌های بلند بین رکوردهای conn :

```bash
jq -rs 'map(.ts) | sort | . as $t | [range(1; length) | {a: $t[.-1], b: $t[.], d: ($t[.] - $t[.-1])}]
        | map(select(.d > 300)) | .[] | "\(.a|floor|todate) -> \(.b|floor|todate)  \(.d|floor) s"' zeek/conn.log
```

```text
2027-02-04T06:12:03Z -> 2027-02-04T21:00:13Z  53290 s
2027-02-05T03:38:06Z -> 2027-02-05T03:44:13Z  366 s
```

- خط اول gap نیست. اولین رکورد فایل یک اتصال با ts ساعت 06:12 صبح روز قبل است. گام 5 می‌گوید چرا.
- خط دوم gap واقعی است : شش دقیقه بدون هیچ رکوردی، در حالی که query‌های DNS ‏WS01 و WS02 به‌طور عادی هر 4 دقیقه می‌آیند.
- ‏flow در همین بازه چهار رکورد دارد که Zeek ندارد : ‏chunk 03:41:44، ‏beacon 03:42:10، و DNS هر کدام.
- ادمین SO با `so-status` و log container تأیید می‌کند : ‏Zeek از 03:40:12 تا 03:43:55 بالا نبود. حالا مرز دقیق داری.

نتیجه :
‏Zeek در این 4 دقیقه کور بود، نه شبکه.
‏Zeek می‌گوید 11 upload. حقیقت 12 تاست.
هر عددی که فقط از Zeek بیاید، این‌جا 5.25 MB کم دارد.

#### گام 4 : کانال‌ها

‏TLS، چه نام‌هایی :

```bash
jq -r '[."id.resp_h", .server_name, .version] | @tsv' zeek/ssl.log | sort | uniq -c
```

```text
    103 10.10.99.23	api.pkg-mirror-cdn.test	TLSv13
     11 10.10.99.41	upload.files-share-cdn.test	TLSv13
```

- دو SNI، دو IP، هر دو TLS 1.3. ‏certificate در PCAP رمز شده است (BASE-05 2.6).
- اسم‌ها شبیه CDN و mirror ساخته شده‌اند. یک سرور لینوکس داخلی هیچ دلیلی برای هیچ‌کدام ندارد.

ریتم :

```bash
python3 /cases/tools/L2-05-nethunt.py beacon -z zeek
```

```text
orig_h          resp_h          port/proto   conns med_int_s     cv   mad_s bowley   med_bytes span_h  score
10.10.10.30     10.10.99.41     443/tcp         11     218.0  0.273     0.0   0.00   5,251,572   0.67  1.000
10.10.10.30     10.10.99.23     443/tcp        103     300.0  0.126    18.0   0.00         912   8.58  0.985
(2 pair(s) with >= 10 connections; score = mean of 4 subscores, 1.0 = perfectly regular)
```

اول ردیف دوم را بخوان، چون C2 همین است :
- میانه‌ی فاصله 300 ثانیه، MAD ‏18 ثانیه، Bowley صفر : ‏sleep ‏300 با jitter متقارن.
- ‏`cv 0.126` : پخش حدود ±10 درصد. با jitter یکنواخت ±30 ثانیه، CV نظری 30 ÷ √3 ÷ 300 ≈ 0.058 است. ‏CV اندازه‌گیری‌شده دو برابر است، چون یک فاصله‌ی 636 ثانیه‌ای وسط داده هست : ‏beacon گم‌شده در gap. میانه و MAD به آن حساس نیستند؛ CV هست.
- ‏`med_bytes 912` : هر beacon دقیقاً 912 بایت. ‏implant در هر بار همان درخواست را می‌فرستد.
- ‏`span_h 8.58` : از 21:52 تا 06:27، شب کامل. انسان این کار را نمی‌کند.

حالا ردیف اول، که امتیاز بالاتری گرفت :
- ‏`score 1.000` : کاملاً منظم. فاصله‌ی ثابت 218 ثانیه، اندازه‌ی ثابت 5,251,572 بایت.
- ولی `span_h 0.67` : فقط 40 دقیقه. این beacon نیست. یک کار batch است : فایل را تکه کرده و پشت سر هم فرستاده.
- ‏T1030 ‏(chunk‌های 5 MiB) و احتمالاً T1029. ‏RITA با duration score همین را پایین می‌کشید، چون زیر 6 ساعت است.

‏DNS :

```bash
python3 /cases/tools/L2-05-nethunt.py dns -z zeek
```

```text
client          base_domain                queries unique avg_len max_label avg_ent  qtypes
10.10.10.10     cdn-telemetry-sync.test        615    615    94.0        60     3.8  TXT:615
10.10.10.30     cdn-telemetry-sync.test        615    615    94.0        60     3.8  TXT:615
10.10.10.21     corp.internal                   71      3    18.3         5     2.1  A:71
10.10.10.22     corp.internal                   71      3    25.0         9     2.5  A:71
10.10.10.10     pkg-mirror-cdn.test            103      1    23.0         3     1.6  A:103
10.10.10.30     pkg-mirror-cdn.test            103      1    23.0         3     1.6  A:103
10.10.10.10     files-share-cdn.test            11      1    27.0         6     2.6  A:11
10.10.10.30     files-share-cdn.test            11      1    27.0         6     2.6  A:11
```

- ‏`cdn-telemetry-sync.test` : ‏615 نام یکتا در 615 query، همه TXT، برچسب 60 کاراکتری با entropy ‏3.8. ‏tunnel.
- دقیقاً همان عدد از SRV-LNX01 و از DC01. ‏DC01 فقط تکرار می‌کند.
- ‏pkg-mirror-cdn و files-share-cdn : یک نام، دقیقاً به تعداد اتصال‌ها (103 و 11). یعنی TTL کوتاه‌تر از فاصله‌ی اتصال است. ببین :

```bash
jq -r 'select(.query=="api.pkg-mirror-cdn.test" and ."id.orig_h"=="10.10.10.30") | [.answers[0], .TTLs[0]] | @tsv' zeek/dns.log | sort | uniq -c
jq -r 'select(.query|endswith(".t.cdn-telemetry-sync.test")) | select(."id.orig_h"=="10.10.10.30") | .ts' zeek/dns.log | sort -n | sed -n '1p;$p'
```

```text
    103 10.10.99.23	60
1801793222.219554
1801793541.499554
```

- ‏TTL ‏60. مهاجم TTL را کوتاه گذاشته تا هر بار بتواند IP را عوض کند.
- اولین query ‏tunnel ‏02:07:02.2، آخری ‏02:12:21.5. تبدیل : `date -u -d @1801793222`.
- ظرفیت : ‏615 × 30 بایت = 18,450 بایت حداکثر.

#### گام 5 : شروع ماجرا

اتصال‌های طولانی :

```bash
python3 /cases/tools/L2-05-nethunt.py long -z zeek --min-duration 1800
```

```text
start                 end                    duration_s orig_h          resp_h          port/proto   state
2027-02-04T06:12:03Z  2027-02-04T21:47:31Z    56128.284 10.10.10.30     10.10.10.50     1514/tcp     SF
2027-02-04T21:44:12Z  2027-02-04T22:31:40Z     2848.611 10.10.99.23     10.10.10.30     22/tcp       SF
```

ردیف اول، session ‏agent ‏Wazuh :
- از 06:12 صبح باز بود و 21:47:31 بسته شد. ‏SF : بسته شدن عادی با FIN، نه قطع شبکه.
- ‏Zeek آن را فقط وقتی log کرد که تمام شد. ‏ts آن 06:12 است، برای همین در گام 3 اولین رکورد فایل بود.
- بعد از 21:47:31 هیچ اتصال تازه‌ای از SRV-LNX01 به 1514 نیست. ‏agent دوباره وصل نشد.
- این ثابت می‌کند alert ‏102501 درست بود، بدون هیچ log ای از host. ‏ATT&CK ‏T1685.

ردیف دوم، SSH ورودی. همه‌ی log‌های این اتصال :

```bash
python3 /cases/tools/L2-05-nethunt.py pivot -z zeek --uid CmZ7pQ1sVe4Rk9LwXa
```

```text
2027-02-04T21:44:12.304Z  conn  {"uid":"CmZ7pQ1sVe4Rk9LwXa","id.orig_h":"10.10.99.23","id.orig_p":50214,"id.resp_h":"10.10.10.30","id.resp_p":22,"proto":"tcp","service":"ssh","duration":2848.611,"orig_bytes":48212,"resp_bytes":412880,"conn_state":"SF","local_orig":false,"local_resp":true,"missed_bytes":0,"history":"ShADadFf","orig_pkts":178,"orig_ip_bytes":57468,"resp_pkts":303,"resp_ip_bytes":428636,"community_id":"1:…"}
2027-02-04T21:44:12.304Z  ssh   {"uid":"CmZ7pQ1sVe4Rk9LwXa","id.orig_h":"10.10.99.23","id.orig_p":50214,"id.resp_h":"10.10.10.30","id.resp_p":22,"version":2,"auth_success":true,"auth_attempts":1,"direction":"INBOUND","client":"SSH-2.0-OpenSSH_9.9p1 Debian-1","server":"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5","cipher_alg":"chacha20-poly1305@openssh.com","mac_alg":"umac-64-etm@openssh.com","compression_alg":"none","kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519"}
```

- مقدار `community_id` را کوتاه کرده‌ام. خروجی واقعی کامل است.
- ‏`auth_success true`، `auth_attempts 1` : یک تلاش، موفق. ‏brute force نبود. مهاجم credential درست داشت.
- ‏Zeek این را از الگوی بسته‌ها **حدس** می‌زند، چون SSH رمز شده است. در مستندات Zeek این فیلد استنباطی است؛ آن را «احتمال قوی» بنویس، نه واقعیت.
- نام کاربر در ssh.log نیست. شبکه نمی‌گوید کدام حساب. این را `auth.log` روی host می‌گوید، که فعلاً نداری.
- ‏client ‏`OpenSSH_9.9p1 Debian` : یک ماشین Debian یا Kali. با بقیه‌ی شواهد جور است، ولی banner قابل جعل است.

دانلود ساعت 21:49 :

```bash
jq -c '{method, host, uri, user_agent, status_code, response_body_len, resp_mime_types}' zeek/http.log
jq -c '{fuid, uid, mime_type, total_bytes, missing_bytes, sha256}' zeek/files.log
```

```text
{"method":"GET","host":"10.10.99.23:8080","uri":"/sync.tar.gz","user_agent":"curl/8.5.0","status_code":200,"response_body_len":1843771,"resp_mime_types":["application/x-gzip"]}
{"fuid":"FhR3kT8wLq2Nz6XbVm","uid":"CbT5nH8kPw2Jx6QzRf","mime_type":"application/x-gzip","total_bytes":1843771,"missing_bytes":0,"sha256":"3b7e1c9a5d2f48e06a1c7b3d9e5f2a8c4b6d0e2f7a9c1b3d5e7f9a2c4e6b8d0f"}
```

- ‏curl ‏8.5.0 همان نسخه‌ای است که Ubuntu 24.04 دارد. یعنی دستور روی خود SRV-LNX01 اجرا شد، وسط session ‏SSH.
- ‏`missing_bytes 0` : فایل کامل منتقل شد. اگر PCAP آن ساعت هنوز هست، می‌شود با روش 3.10 ‏carve کرد. ‏hash را با threat intel ‏(L1-06) بسنج.
- سه دقیقه بعد، 21:52:10، اولین beacon. شبکه نمی‌تواند ثابت کند sync.tar.gz همان implant است. ولی ترتیب زمانی و نبود هیچ رویداد دیگری آن را قوی‌ترین فرضیه می‌کند.

#### گام 6 : ‏DC01 درگیر است؟

یک junior که فقط flow دارد این را می‌بیند : ‏DC01، ‏731 رکورد به 10.10.99.41. «DC هم آلوده است!»
اگر این را به مدیر بگویی، یک حادثه‌ی P2 را P1 کرده‌ای و یک DC را بی‌دلیل از سرویس بیرون کشیده‌ای.

آزمایش :

```bash
jq -r 'select(."id.orig_h"=="10.10.10.30" and ."id.resp_h"=="10.10.10.10") | .query' zeek/dns.log \
  | grep -E '(cdn-telemetry-sync|pkg-mirror-cdn|files-share-cdn)\.test$' | sort > /tmp/srv-q.txt
jq -r 'select(."id.orig_h"=="10.10.10.10" and ."id.resp_h"=="10.10.99.41") | .query' zeek/dns.log | sort > /tmp/dc-q.txt
wc -l /tmp/srv-q.txt /tmp/dc-q.txt
diff /tmp/srv-q.txt /tmp/dc-q.txt && echo IDENTICAL
```

```text
  729 /tmp/srv-q.txt
  729 /tmp/dc-q.txt
 1458 total
IDENTICAL
```

- هر query که DC01 به بیرون فرستاد، 0.3 تا 0.4 میلی‌ثانیه قبلش از SRV-LNX01 آمده بود. ‏DC01 هیچ query مستقلی به آن name server ندارد.
- ‏DC01 در گام 1 هیچ اتصال بیرونی دیگری ندارد.
- نتیجه : ‏DC01 کار عادی resolver را کرد. شاهدی از compromise آن در داده‌ی شبکه نیست.
- جمله‌ی دقیق برای گزارش : «در Zeek و flow هیچ شاهدی از فعالیت مستقل DC01 دیده نشد. این compromise ‏DC01 را رد نمی‌کند؛ فقط می‌گوید در این داده نیست.»

#### گام 7 : جواب سؤال‌ها

‏timeline، همه UTC :

| زمان | رویداد | منبع |
|---|---|---|
| 2027-02-04 06:12:03 | ‏session ‏agent ‏SRV-LNX01 به wazuh:1514 باز می‌شود | ‏Zeek conn (در پایان log شد) |
| 21:44:12 | ‏SSH ورودی از 10.10.99.23، یک تلاش، موفق | ‏Zeek ssh و conn، flow |
| 21:47:31 | ‏session ‏agent عادی بسته می‌شود و دیگر برنمی‌گردد. ‏alert ‏102501 | ‏Zeek conn، Wazuh |
| 21:49:05 | دانلود `sync.tar.gz` از 10.10.99.23:8080، ‏1,843,771 بایت، curl | ‏Zeek http و files، flow |
| 21:52:10 | اولین beacon به api.pkg-mirror-cdn.test ‏(10.10.99.23:443)، هر 300 ثانیه | ‏Zeek ssl و conn، flow |
| 22:31:40 | ‏SSH بسته می‌شود، بعد از 47.5 دقیقه | ‏Zeek conn، flow |
| 02:06:40 | ‏beacon با جواب 9,876 بایتی به‌جای 4,310 : احتمالاً دستور | ‏Zeek conn |
| 02:07:02 تا 02:12:21 | ‏615 query ‏TXT به *.t.cdn-telemetry-sync.test از راه DC01 | ‏Zeek dns، flow ‏(leg ‏DC01) |
| 03:07:22 | ‏beacon با جواب 11,204 بایتی : احتمالاً دستور | ‏Zeek conn |
| 03:12:40 تا 03:53:04 | ‏12 upload به upload.files-share-cdn.test ‏(10.10.99.41:443) | ‏flow ‏(12)، Zeek ‏(11) |
| 03:40:12 تا 03:43:55 | ‏Zeek روی so01 پایین. یک upload و یک beacon فقط در flow | ‏flow، ادمین SO |
| 06:10 | ‏T-2050 باز می‌شود | ‏ticket |
| 06:27:10 | آخرین beacon در داده. ‏implant هنوز فعال است | ‏Zeek conn، flow |

جواب 1 : بله، با اطمینان بالا.
- ‏HTTPS به 10.10.99.41 : ‏12 session، ‏63,109,240 بایت IP در flow. ‏payload تخمینی 60.9 MB : ‏55,667,324 بایت در Zeek برای 11 session، به‌علاوه‌ی session گم‌شده با همان اندازه‌ی 5,251,572.
- یعنی حدود 58 MiB داده‌ی رمزشده : ‏11 تکه‌ی 5 MiB و یک تکه‌ی 3 MiB. حجم با یک dump فشرده‌ی دیتابیس portal جور است، ولی این فقط فرضیه است.
- ‏DNS از راه DC01 : حداکثر 18,450 بایت، بین 02:07 و 02:12.
- ‏SSH ورودی : سرور 412,880 بایت فرستاد. بخشی از آن خروجی terminal است. چقدرش فایل بود را شبکه نمی‌گوید.
- ‏beacon‌ها : ‏93,936 بایت بالا در کل شب. ناچیز.
- جمع، سقف : حدود 61.4 MB به زیرساخت مهاجم.

جواب 2 :
- ورود با SSH و credential معتبر، یک تلاش. ‏T1021.004 و احتمالاً T1078.
- دانلود ابزار روی HTTP ‏(T1105)، بعد C2 روی HTTPS با sleep ‏300 ‏(T1071.001، T1573.002).
- ‏stop کردن agent ‏(T1685) سه دقیقه بعد از ورود.
- ‏DNS tunnel برای داده‌ی کوچک ‏(T1071.004، T1572، T1048.003، T1132.001)، بعد upload تکه‌تکه به مقصدی جدا از C2 ‏(T1048.002، T1030). اگر بعداً معلوم شود 10.10.99.41 جزو همان زیرساخت C2 است، T1041 هم درست است؛ شبکه فقط می‌گوید IP و SNI جدا بودند.
- از کجا credential را داشت؟ شبکه نمی‌گوید. فرضیه : داده‌ای که در INC-2027-004 برده شد. بررسی‌اش با host و با تیم L2-04.

جواب 3 : شاهدی از compromise ‏DC01 نیست. فقط recursion. گام 6.

جواب 4 : چیزهایی که این evidence نمی‌گوید :
- محتوای هیچ upload‌ای. همه TLS 1.3.
- کدام process، کدام کاربر، کدام فایل.
- حساب SSH.
- آیا `sync.tar.gz` همان implant است.
- چهار دقیقه‌ی 03:40:12 تا 03:43:55 فقط از flow دیده شده : نام، SNI و محتوای DNS آن بازه را نداری.
- هر ترافیکی از SRV-LNX01 که از router رد نشده و در همان چهار دقیقه بوده، از هر دو منبع پنهان است. در این lab فقط یک DNS پس‌زمینه و یک query DNS ‏beacon در آن بازه می‌شناسیم.

جواب 5 : ‏IOC و containment.

| ‏IOC | نوع | منبع |
|---|---|---|
| 10.10.99.23 | ‏IP، C2 و SSH و دانلود | conn، ssh، http |
| 10.10.99.41 | ‏IP، upload و name server | conn، dns |
| api.pkg-mirror-cdn.test | دامنه، SNI ‏C2 | ssl، dns |
| upload.files-share-cdn.test | دامنه، SNI ‏upload | ssl، dns |
| *.t.cdn-telemetry-sync.test | الگوی نام، tunnel | dns |
| 3b7e1c9a5d2f48e06a1c7b3d9e5f2a8c4b6d0e2f7a9c1b3d5e7f9a2c4e6b8d0f | ‏SHA256، sync.tar.gz | files |
| ‏`/sync.tar.gz` با UA ‏`curl/8.5.0` روی پورت 8080 | الگوی HTTP | http |

پیشنهاد به incident lead، به این ترتیب :
1. ‏P1 : احتمال قوی خروج داده (جدول severity در L2-01). مدیر IT و حقوقی همین حالا خبردار شوند، نه 09:00.
2. قبل از قطع : ‏snapshot با RAM از SRV-LNX01 ‏(`post_L205_20270205`، L2-03). این به host دست نمی‌زند و اجازه‌ی مالک را نقض نمی‌کند؛ ولی تصمیمش با incident lead است.
3. ‏block روی MikroTik، با log، تا هم مسیر بسته شود هم تلاش‌های بعدی دیده شوند :

```text
/ip firewall address-list add list=INC-2027-005 address=10.10.99.23
/ip firewall address-list add list=INC-2027-005 address=10.10.99.41
/ip firewall filter add chain=forward action=drop dst-address-list=INC-2027-005 log=yes log-prefix="INC-2027-005" place-before=0 comment="INC-2027-005 block egress"
/ip firewall filter add chain=forward action=drop src-address-list=INC-2027-005 log=yes log-prefix="INC-2027-005" place-before=0 comment="INC-2027-005 block ingress"
```

4. روی DC01، سه دامنه را sinkhole کن تا SRV-LNX01 و هر host دیگر به جای مهاجم به هیچ‌جا برسند. در lab : یک primary zone محلی برای هر کدام بدون رکورد.
5. ‏block مهاجم را خبردار می‌کند. چون داده رفته و implant فعال است، containment ارزش آن را دارد. این تصمیم incident lead است، نه analyst (L2-01 بخش 2.4).
6. بعد از 10:00 : ‏live response و image ‏(L2-04)، تغییر همه‌ی credential‌هایی که روی SRV-LNX01 بودند، و بستن password authentication ‏SSH.
7. ‏hunt روی همه‌ی LAN برای همان IOC‌ها : Hunt ‏`event.dataset:dns AND dns.query.name:*cdn-telemetry-sync.test | groupby source.ip`، و nfdump ‏`'dst ip 10.10.99.23 or dst ip 10.10.99.41'` برای همه‌ی host‌ها.

جواب 6 : ‏E-001 و E-002 در گام 0. خروجی‌های گام 1 تا 6 را با `> /cases/INC-2027-005/work/<name>.txt` ذخیره کن و hash بگیر. این خروجی‌ها evidence نیستند، محصول کارند. ولی گزارش به آن‌ها ارجاع می‌دهد، پس hash لازم دارند.

#### گام 8 : کدام detection زودتر می‌گرفت

| ‏detection | کی | چرا دیده نشد |
|---|---|---|
| ‏102501، agent stopped | 21:47:31 | شیفت شب نبود |
| ‏silence check ‏L1-02 | حدود 22:00 | همان |
| ‏Suricata 1130050 و 1130051، DNS tunnel | 02:07 | همان |
| ‏Suricata 1130054، upload بزرگ از SRV-LNX01 | حدود 03:13 | همان |
| ‏Sigma value_sum بیشتر از 50 MB در ساعت | حدود 03:45 | به backend تبدیل نشده بود |
| ‏RITA روزانه | صبح روز بعد | ‏cron ‏import تنظیم نشده بود |

درس اصلی : detection کم نبود. کسی نگاه نمی‌کرد.
برای یک سازمان کوچک بدون 24/7، یا containment خودکار برای چند alert با اطمینان خیلی بالا لازم است (مثلاً 102501 روی سرور حیاتی)، یا یک on-call که alert سطح 12 به گوشی‌اش برسد.

### 4.4 ‏verification

هر عدد مهم را با دو منبع مستقل چک کن :

| ادعا | منبع 1 | منبع 2 | جور است؟ |
|---|---|---|---|
| 12 ‏upload | ‏flow ‏12 | ‏Zeek ‏11 به‌علاوه‌ی gap ثابت‌شده | بله |
| حجم upload | ‏flow ‏63,109,240 بایت IP | ‏Zeek ‏57,668,856 بایت IP برای 11، به‌علاوه‌ی 5,440,384 در flow برای گم‌شده = 63,109,240 | دقیقاً |
| تعداد beacon | ‏flow ‏104 | ‏Zeek ‏103 به‌علاوه‌ی یکی در gap؛ فاصله‌ی 636 ثانیه‌ای | بله |
| ‏DNS از راه DC01 | ‏Zeek leg داخلی 729 | ‏Zeek leg بیرونی 729، flow ‏731 با دو تا در gap | بله |
| ‏agent stopped | ‏Zeek : ‏SF در 21:47:31 و دیگر اتصالی نیست | ‏Wazuh ‏102501 در 21:47:31 | بله |
| ‏SSH | ‏Zeek : ‏2848.6 ثانیه، 412,880 بایت از سرور | ‏flow : ‏48 رکورد، 428,621 بایت IP | بله |

اگر یکی از این‌ها جور نبود، گزارش را نفرست. اول اختلاف را توضیح بده.

سه چک فنی قبل از تحویل :
- ‏`missed_bytes` همه‌ی اتصال‌های upload صفر است : `jq 'select(."id.resp_h"=="10.10.99.41" and .proto=="tcp") | .missed_bytes' zeek/conn.log | sort -u` باید فقط `0` بدهد. اگر نه، حجم Zeek کمتر از واقع است.
- ساعت دو منبع : ‏ts اولین chunk در Zeek ‏03:12:40.902 است و در flow هم 03:12:40.902. اختلاف بیش از یکی دو ثانیه یعنی یکی از ساعت‌ها جابه‌جاست و timeline را باید با offset بنویسی.
- ‏hash‌ها : ‏`sha256sum -c` روی E-001 و E-002 در پایان کار، تا ثابت کنی تحلیل روی همان چیزی بود که ثبت شد.

‏checklist همین سناریو، برای استفاده در حادثه‌ی بعدی : `L2-05-exfil-triage-checklist.md`.

## 5. اشتباه‌های رایج و نکته‌های میدانی

| اشتباه | چرا غلط است | کار درست |
|---|---|---|
| ‏`orig_bytes` را «خروجی host داخلی» بخوانی | ‏`orig` یعنی شروع‌کننده. در SSH ورودی، داده‌ی بیرون‌رفته در `resp_bytes` است | جهت را از `local_orig` و `local_resp` بخوان، و هر دو بخش exfil و inbound را نگاه کن |
| ‏RITA را با config پیش‌فرض روی lab اجرا کنی | ‏10.0.0.0/8 داخلی است. ‏10.10.99.0/24 حذف می‌شود و RITA خالی برمی‌گردد | ‏`internal_subnets` را با شبکه‌ی واقعی بنویس. قبل از import |
| ‏evidence قدیمی را با `--rolling` وارد کنی | ‏README می‌گوید rolling برای log زنده است و روی log قدیمی ممکن است نتیجه‌ی غلط بدهد | برای هر حادثه یک dataset جدا، بدون rolling |
| ‏beacon score بالا را «C2» بنامی | ‏backup، agent، NTP و batch upload همه منظم‌اند | ‏span، prevalence، SNI و اندازه را هم ببین |
| ‏flow ‏DC01 به name server بیرونی را compromise ‏DC01 بخوانی | ‏DNS داخلی از router رد نمی‌شود. فقط leg ‏recursion را می‌بینی | ‏leg داخلی را در Zeek پیدا کن و query‌ها را تطبیق بده |
| فکر کنی «در Zeek نیست» یعنی «اتفاق نیفتاد» | ‏Zeek restart، drop زیر بار، mirror ناقص | ‏flow را کنار Zeek بگذار و gap را پیدا کن |
| بایت flow و Zeek را مستقیم مقایسه کنی | ‏flow بایت IP است، `orig_bytes` بایت payload | ‏flow را با `orig_ip_bytes` مقایسه کن |
| ‏SSH ‏48 رکوردی را 48 session بشماری | ‏active timeout یک session بلند را تکه می‌کند | با 5-tuple جمع کن : ‏`-A` در nfdump، ستون `tuples` در nethunt |
| یک session ‏15 ساعته را در timeline با ts صبح بگذاری و تمام | ‏ts زمان شروع است. پایان `ts + duration` است | هر دو زمان را در timeline بنویس. پایان agent ‏session همان لحظه‌ی حادثه است |
| تعداد alert ‏Suricata را تعداد session بگیری | ‏threshold ‏`limit` و `both` alert را کم می‌کنند | برای شمردن به conn.log برگرد |
| ‏PCAP ‏TLS را برای carving بفرستی و ساعت‌ها صبر کنی | ‏TLS 1.3 بدون کلید باز نمی‌شود | از اول بنویس «محتوا رمز شده بود». وقت را روی حجم و زمان بگذار |
| فایل carve‌شده را روی ANL01 باز کنی | ممکن است بدافزار زنده باشد | فقط hash و `file`. بقیه در شبکه‌ی ایزوله‌ی L2-07 |
| ‏flow را وسط حادثه روشن کنی و انتظار گذشته داشته باشی | ‏router گذشته را نگه نمی‌دارد | ‏flow را قبل از حادثه روشن کن. این فصل همین را در lab انجام داد |
| ‏timezone ‏ANL01 محلی باشد | ‏nfdump زمان را محلی چاپ می‌کند. timeline چند ساعت جابه‌جا می‌شود | همه‌ی ابزار تحلیل UTC |

نکته‌های میدانی :
- ‏retention را قبل از حادثه بدان : ‏PCAP چند ساعت؟ Zeek چند روز؟ flow چند ماه؟ ‏so01 در lab با دیسک کوچک PCAP را زود پاک می‌کند. سؤال اول هر حادثه‌ی شبکه : «PCAP آن ساعت هنوز هست؟». اگر هست، همین حالا export کن.
- ‏evidence شبکه **حساس** است. ‏conn.log و dns.log نشان می‌دهند هر کاربر کی به کجا رفت. ‏PCAP ممکن است password روی HTTP ساده، ایمیل و فایل داشته باشد. همه با `-Sensitivity CONFIDENTIAL`، روی ANL01 با دسترسی گروه analysts، و هیچ‌وقت در ticket عمومی یا ایمیل.
- ‏IOC را در هیچ ابزار آنلاین نزن که مشتری را لو بدهد. ‏hash را جست‌وجو کن، IP داخلی و نام host را نه.
- ‏DNS سرور مشتری را در Zeek حتماً ببین. ‏DNS ‏tunnel که از resolver داخلی رد می‌شود، در flow و firewall به اسم resolver ثبت می‌شود.
- ‏SO 2.4 از 1 اکتبر 2026 ‏EOL است (L1-03). اگر روی 2.4 کار می‌کنی، یعنی parser و rule دیگر به‌روز نمی‌شوند. در گزارش بنویس.
- یک عدد را همیشه با «کمینه» یا «حداکثر» گزارش کن، نه با دقتی که نداری. «حدود 61 MB بایت IP، کمینه‌ی 58 MiB داده‌ی رمزشده» بهتر از «60,918,896 بایت داده‌ی portal» است.

## 6. ‏Senior در برابر junior

**بینش 1 : ‏RITA خالی**
- وضعیت : ‏RITA را روی log ‏lab اجرا کردی. هیچ beacon ای نیست، در حالی که می‌دانی SRV-LNX01 هشت ساعت با Kali حرف زده.
- ‏junior : نتیجه می‌گیرد beacon شکل درستی نداشت، یا RITA خراب است. شاید هم گزارش می‌دهد «RITA چیزی پیدا نکرد».
- ‏senior : اول filtering را نگاه می‌کند. ‏`internal_subnets` پیش‌فرض 10.0.0.0/8 را داخلی می‌داند و جفت داخلی به داخلی را دور می‌ریزد. config را درست می‌کند و dataset را از نو می‌سازد. چرا : هر ابزار تحلیل یک «تعریف دنیا» دارد. اگر آن را چک نکنی، خروجی خالی را به‌جای «ندیدم» به‌عنوان «نبود» گزارش می‌کنی.
- درس : خروجی خالی یک ابزار، اول یعنی «تنظیمش را چک کن».

**بینش 2 : ‏DC01 در flow**
- وضعیت : فقط flow داری. ‏DC01 در یک ساعت 731 رکورد UDP به 10.10.99.41:53 دارد.
- ‏junior : ‏DC01 را compromised اعلام می‌کند و ایزوله‌اش را پیشنهاد می‌دهد. ‏AD کل سازمان پایین می‌رود.
- ‏senior : می‌پرسد «DC01 به‌عنوان resolver به نیابت از چه کسی این را پرسید؟». ‏leg داخلی را در Zeek dns.log پیدا می‌کند. اگر Zeek نبود، log ‏DNS debug خود DC01 را می‌خواهد. چرا : ‏flow ترافیک east-west را نمی‌بیند. resolver همیشه مقصد بعدی را جلوی چشم می‌گذارد، نه مبدأ اصلی.
- درس : در DNS، کسی که به بیرون می‌پرسد اغلب کسی نیست که می‌خواهد بداند.

**بینش 3 : ‏session بلند و ts**
- وضعیت : ‏agent ‏Wazuh ساعت 21:47 ساکت شد. در conn.log دنبال اتصال SRV-LNX01 به 1514 در حوالی 21:47 می‌گردی و چیزی پیدا نمی‌کنی.
- ‏junior : فیلتر زمان را 21:40 تا 21:50 می‌گذارد و نتیجه می‌گیرد Zeek اتصال agent را ندید.
- ‏senior : می‌داند Zeek اتصال را در پایانش log می‌کند و `ts` شروع آن است. فیلتر را روی `ts + duration` می‌گذارد، یا بازه‌ی جست‌وجو را یک روز عقب می‌برد. رکورد 06:12 تا 21:47:31 با `SF` را پیدا می‌کند. چرا : زمانی که رکورد در فایل نوشته شد، زمان شروع رویداد نیست. timeline با زمان پایان ساخته می‌شود.
- درس : برای session‌های بلند، پایان را حساب کن، نه شروع را.

**بینش 4 : بالاترین امتیاز beacon**
- وضعیت : ابزار beacon دو ردیف دارد. اولی score ‏1.000 با 11 اتصال، دومی 0.985 با 103 اتصال.
- ‏junior : ردیف اول را «C2 اصلی» می‌نامد و block می‌کند. ردیف دوم را چون امتیازش کمتر است، بعداً می‌بیند.
- ‏senior : ستون span را می‌خواند. ‏0.67 ساعت با 5 MB در هر اتصال batch ‏upload است. ‏8.6 ساعت با 912 بایت ثابت، C2 است که هنوز زنده است. هر دو را block می‌کند، ولی C2 را اولویت می‌دهد، چون کانال فرمان است. چرا : امتیاز نظم را می‌سنجد، نه نقش را. RITA هم با duration score دقیقاً این تفاوت را وارد عدد می‌کند.
- درس : ‏beacon یعنی منظم **و** طولانی. منظم و کوتاه یعنی کار batch.

**بینش 5 : جای خالی Zeek**
- وضعیت : ‏Zeek ‏11 ‏upload نشان می‌دهد. مدیر عدد می‌خواهد.
- ‏junior : می‌نویسد «11 upload، 55.7 MB» و گزارش را می‌فرستد.
- ‏senior : قبل از هر عدد، Zeek را با flow تطبیق می‌دهد. یک 5-tuple در flow هست که در Zeek نیست، و یک gap شش‌دقیقه‌ای در conn.log. با ادمین SO مرز دقیق restart را تأیید می‌کند و عدد را 12 و حدود 61 MB می‌کند. چرا : هر sensor زمان کوری دارد. اگر آن را پیدا نکنی، کمینه را به‌جای کل گزارش کرده‌ای، و روزی که مهاجم یا دادستان عدد بزرگ‌تری بیاورد، اعتبار کل گزارش می‌رود.
- درس : «در Zeek نیست» یک جمله درباره‌ی Zeek است، نه درباره‌ی شبکه.

**بینش 6 : داده در اتصال ورودی**
- وضعیت : جست‌وجوی exfiltration روی conn.log با `local_orig=true` و `orig_bytes` بزرگ. ‏SSH ورودی مهاجم در نتیجه نیست.
- ‏junior : فقط upload‌های HTTPS را گزارش می‌کند.
- ‏senior : جفت دوم را هم می‌سازد : مبدأ بیرونی، مقصد داخلی، `resp_bytes` بزرگ. ‏412 KB از SSH را پیدا می‌کند و در گزارش جدا می‌نویسد که چقدرش فایل بود را شبکه نمی‌گوید. چرا : ‏scp و `cat` روی یک shell ورودی داده را از سمت responder می‌فرستند. هر rule ‏exfiltration که فقط به orig نگاه کند این را نمی‌بیند.
- درس : ‏exfiltration جهت داده است، نه جهت اتصال.

**بینش 7 : کدام بایت در گزارش**
- وضعیت : ‏flow می‌گوید 63,109,240 بایت. ‏Zeek می‌گوید 55,667,324. مدیر یک عدد می‌خواهد.
- ‏junior : عدد بزرگ‌تر را می‌گذارد چون «امن‌تر است»، یا عدد کوچک‌تر را چون «از Zeek است و دقیق‌تر».
- ‏senior : هر دو را با واحدش می‌گوید. ‏flow بایت IP است، Zeek بایت payload، و یک session در Zeek نیست. بعد یک جمله برای مدیر : «حدود 61 MB، یعنی حدود 58 MiB داده‌ی رمزشده؛ محتوا نامعلوم». چرا : عددی که در گزارش حادثه نوشته شود به حقوقی، بیمه و شاید ناظر می‌رود. تعریف واحد جزو عدد است.
- درس : عدد بدون واحد و منبع، عدد نیست.

## 7. جدول دستورها و query‌ها

| دستور | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ‏`/ip traffic-flow set` | ‏RouterOS 7 | روشن کردن flow و timeout | `/ip traffic-flow set enabled=yes interfaces=ether2,ether3 active-flow-timeout=1m inactive-flow-timeout=15s` |
| ‏`/ip traffic-flow target add` | ‏RouterOS 7 | مقصد IPFIX | `/ip traffic-flow target add dst-address=10.10.10.40 port=2055 version=ipfix src-address=10.10.10.1` |
| ‏`/ip traffic-flow monitor` | ‏RouterOS 7 | تأیید زنده | `/ip traffic-flow monitor once` |
| ‏`show flow monitor` | ‏Cisco IOS XE | ‏cache و آمار FNF | `show flow monitor L205-MON cache` |
| ‏`show flow exporter statistics` | ‏Cisco IOS XE | تأیید ارسال | `show flow exporter L205-EXP statistics` |
| ‏`nfcapd` | ‏nfdump 1.7 | ‏collector | `nfcapd -w /var/lib/nfcapd/mikrotik -S 1 -t 300 -p 2055 -b 10.10.10.40 -I mikrotik` |
| ‏`nfdump -A` | ‏nfdump 1.7 | جمع flow با کلید | `nfdump -r /var/lib/nfcapd/mikrotik/2027/02/05 -N -A srcip,dstip,dstport -O bytes 'src ip 10.10.10.30 and not dst net 10.10.10.0/24'` |
| ‏`nfdump -s` | ‏nfdump 1.7 | ‏top N | `nfdump -r /var/lib/nfcapd/mikrotik/2027/02/05 -s dstip/bytes -n 10 'src net 10.10.10.0/24'` |
| ‏`nfdump -o csv:` | ‏nfdump 1.7 | ‏export برای evidence | `nfdump -r <dir> -o "csv:%ts,%te,%pr,%sa,%sp,%da,%dp,%pkt,%byt" 'host 10.10.10.30' > flows.csv` |
| ‏`L2-05-flow-report.sh` | ‏bash و nfdump | بسته‌ی evidence با hash | `./L2-05-flow-report.sh -c INC-2027-005 -H 10.10.10.30 -s 2027/02/04.21:00:00 -e 2027/02/05.06:30:00 -o /cases/INC-2027-005/evidence` |
| ‏`rita import` | ‏RITA v5.1 | ساخت dataset | `rita import --database=inc2027005 --logs=/cases/INC-2027-005/work/zeek` |
| ‏`rita view` | ‏RITA v5.1 | نتیجه، متنی | `rita view --stdout inc2027005 > rita-inc2027005.txt` |
| جست‌وجوی view | ‏RITA v5.1 | ‏beacon‌های قوی یک host | `src:10.10.10.30 beacon:>=90 sort:beacon-desc` |
| ‏`nethunt exfil` | ‏`L2-05-nethunt.py` | حجم خروجی و ورودی هر جفت | `python3 L2-05-nethunt.py exfil -z zeek` |
| ‏`nethunt beacon` | ‏`L2-05-nethunt.py` | ریتم و امتیاز آموزشی | `python3 L2-05-nethunt.py beacon -z zeek --min-conns 10` |
| ‏`nethunt dns` | ‏`L2-05-nethunt.py` | شکل query به تفکیک client و domain | `python3 L2-05-nethunt.py dns -z zeek --depth 2` |
| ‏`nethunt long` | ‏`L2-05-nethunt.py` | ‏session‌های بلند با پایان واقعی | `python3 L2-05-nethunt.py long -z zeek --min-duration 1800` |
| ‏`nethunt flows` | ‏`L2-05-nethunt.py` | ‏flow در برابر Zeek و tuple‌های گم‌شده | `python3 L2-05-nethunt.py flows -f flows/mikrotik-flows.csv -z zeek` |
| ‏`nethunt pivot` | ‏`L2-05-nethunt.py` | همه‌ی log‌های یک uid یا IP | `python3 L2-05-nethunt.py pivot -z zeek --uid CmZ7pQ1sVe4Rk9LwXa` |
| ‏`jq` روی conn | ‏jq | ‏gap در Zeek | `jq -rs 'map(.ts)\|sort\|. as $t\|[range(1;length)\|{a:$t[.-1],d:($t[.]-$t[.-1])}]\|map(select(.d>300))\|.[]\|"\(.a\|floor\|todate) \(.d\|floor)"' zeek/conn.log` |
| ‏`jq` روی ssl | ‏jq | ‏SNI به تفکیک مقصد | `jq -r '[."id.resp_h", .server_name] \| @tsv' zeek/ssl.log \| sort \| uniq -c` |
| ‏OQL ‏conn | ‏SO 2.4 Hunt | مقصدهای بیرونی یک host | `event.dataset:conn AND source.ip:10.10.10.30 AND NOT destination.ip:"10.10.10.0/24" \| groupby destination.ip destination.port` |
| ‏OQL ‏dns | ‏SO 2.4 Hunt | چه کسی یک دامنه را پرسید | `event.dataset:dns AND dns.query.name:*cdn-telemetry-sync.test \| groupby source.ip destination.ip` |
| ‏`tshark --export-objects` | ‏tshark 4.x | ‏carving ‏HTTP | `tshark -n -r l205-fetch.pcap --export-objects http,./http_objects` |
| ‏`zeek -r` با script | ‏Zeek 8.0 | ‏carving با hash | `/opt/zeek/bin/zeek -C -r l205-fetch.pcap /cases/tools/L2-05-extract-files.zeek` |
| ‏`suricata -r` | ‏Suricata 7 | تست offline ‏rule‌ها | `suricata -r l205.pcap -S L2-05-suricata.rules -k none -l /tmp/l205-suri` |
| ‏`sha256sum` | ‏coreutils | ثبت و تأیید evidence | `sha256sum INC-2027-005-* > SHA256SUMS && sha256sum -c SHA256SUMS` |
| ‏`date -u -d @` | ‏coreutils | تبدیل epoch ‏Zeek | `date -u -d @1801793222` |

‏`\|` در جدول یعنی `|`. در terminal بدون backslash بنویس.

## 8. سؤال‌های آزمون

اول خودت حل کن. کلید جواب آخر فصل است.

**سؤال 1 (چندگزینه‌ای)** : فیلد `ts` در یک رکورد conn.log ‏Zeek برای اتصال TCP چیست؟
الف) زمان آخرین بسته ب) زمان اولین بسته ج) زمانی که رکورد در فایل نوشته شد د) زمان SYN-ACK

**سؤال 2 (چندگزینه‌ای)** : در lab این فصل، ‏IPFIX ‏MikroTik کدام را **نمی‌بیند**؟
الف) ‏HTTPS از SRV-LNX01 به Kali ب) ‏DNS از DC01 به Kali ج) ‏DNS از SRV-LNX01 به DC01 د) ‏syslog خود router به Wazuh

**سؤال 3 (چندگزینه‌ای)** : ‏RITA v5.1.2 با config پیش‌فرض روی log ‏lab اجرا شد و هیچ ردیفی برای SRV-LNX01 به 10.10.99.5 نشان نداد. محتمل‌ترین دلیل؟
الف) ‏`unique_connection_threshold` ب) ‏`internal_subnets` شامل 10.0.0.0/8 است ج) ‏`filter_external_to_internal` د) ‏`duration_min_hours_seen`

**سؤال 4 (چندگزینه‌ای)** : یک DNS tunnel با 615 subdomain یکتا در RITA v5 با آستانه‌های پیش‌فرض در کدام سطح می‌نشیند؟
الف) زیر base ب) ‏low ج) ‏medium د) ‏high

**سؤال 5 (پاسخ کوتاه)** : برای یک session ‏TCP، چرا عدد بایت flow از `orig_bytes` ‏Zeek بیشتر است؟ با کدام فیلد Zeek باید مقایسه‌اش کنی؟

**سؤال 6 (پاسخ کوتاه)** : یک SSH سه‌ساعته با `active-flow-timeout=1m` در IPFIX ‏MikroTik تقریباً چند رکورد می‌سازد، و در گزارش چطور آن را یک session می‌شماری؟

**سؤال 7 (خواندن log)** :

```text
{"ts":1801700000.1,"uid":"CaB1cD2eF3gH4iJ5kL","id.orig_h":"10.10.99.23","id.orig_p":51022,"id.resp_h":"10.10.10.30","id.resp_p":22,"proto":"tcp","service":"ssh","duration":1903.2,"orig_bytes":21840,"resp_bytes":212774112,"conn_state":"SF","local_orig":false,"local_resp":true,"missed_bytes":0,"history":"ShADadFf"}
```

چه اتفاقی افتاده؟ چرا یک hunt که فقط `local_orig:true` و `orig_bytes` بزرگ را می‌گردد آن را نمی‌بیند؟

**سؤال 8 (خواندن log)** : در dns.log در 10 دقیقه 1,200 query از 10.10.10.30 دیدی، همه TXT، همه زیر یک دامنه، و برچسب اول هر کدام 48 کاراکتر hex. حداکثر چند بایت داده با این query‌ها رفته؟ محاسبه را بنویس.

**سؤال 9 (نوشتن query)** : یک query ‏OQL برای Hunt در SO 2.4 بنویس که نشان دهد کدام host‌ها نام `upload.files-share-cdn.test` را پرسیده‌اند و از کدام resolver.

**سؤال 10 (نوشتن query)** : یک دستور nfdump بنویس که همه‌ی flow‌های هر host داخلی به 10.10.99.41 در روز 2027-02-05 را با کلید مبدأ جمع کند و بر اساس بایت مرتب کند. پوشه‌ی داده `/var/lib/nfcapd/mikrotik` است.

**سؤال 11 (نوشتن rule)** : یک rule ‏Sigma بنویس که هر query DNS در Zeek به زیر `cdn-telemetry-sync.test` را با level ‏high بگیرد. ‏logsource و نام فیلد را درست بنویس.

**سؤال 12 (پاسخ کوتاه)** : چرا upload سناریو در ATT&CK v20.1 به T1048.002 نگاشت شد و نه T1041؟ چه چیزی نگاشت را عوض می‌کند؟

**سؤال 13 (پاسخ کوتاه)** : در files.log مقدار `missing_bytes` برای یک فایل carve‌شده 14,600 است. این برای hash آن فایل و نتیجه‌گیری از threat intel چه معنایی دارد؟

**سؤال 14 (خواندن خروجی)** :

```text
== TCP flows with NO Zeek record (sensor gap? capture loss? different path?) ==
2027-02-05T03:41:44.902Z  10.10.10.30:47250 -> 10.10.99.41:443  TCP  5,440,384 B  3631 pkts
2027-02-05T03:42:10.448Z  10.10.10.30:54330 -> 10.10.99.23:443  TCP  1,172 B  5 pkts
```

سه توضیح ممکن برای این دو خط بده و بگو هر کدام را با چه شاهدی رد یا تأیید می‌کنی.

**سؤال 15 (interview، از بخش 6 بینش 2)** : فقط flow داری و DC01 در یک ساعت صدها query به یک name server ناشناس در attacker segment فرستاده. همکارت می‌گوید DC01 را ایزوله کن. جوابت چیست؟

**سؤال 16 (interview، از بخش 6 بینش 5)** : ‏Zeek ‏11 ‏upload نشان می‌دهد و گزارش باید یک ساعت دیگر برود. قبل از نوشتن عدد چه کار می‌کنی و چرا؟

**سؤال 17 (interview، از بخش 6 بینش 4)** : دو جفت در ابزار beacon داری : امتیاز 1.000 با span ‏0.67 ساعت، و 0.985 با span ‏8.6 ساعت. کدام C2 است و کدام را اول block می‌کنی؟

**سؤال 18 (پاسخ کوتاه)** : چرا collector ‏flow و ابزار تحلیل این فصل روی ANL01 نصب شدند و نه روی SRV-LNX01؟ دو دلیل بده.

**سؤال 19 (سناریو)** : مشتری یک Cisco ISR با IOS XE در لبه دارد. NetFlow روشن نیست. sensor شبکه ندارد. امروز فهمیده‌اند هفته‌ی پیش احتمالاً داده از یک file server بیرون رفته. از کدام منبع‌ها هنوز می‌شود چیزی گرفت؟ چه چیزی را همین امروز روشن می‌کنی؟ و در گزارش درباره‌ی «چقدر» چه جمله‌ای می‌نویسی؟

**سؤال 20 (سناریو)** : ‏Zeek نشان می‌دهد یک سرور فایل هر شب بین 01:00 و 02:00 حدود 40 اتصال TLS به SNI یک سرویس ذخیره‌سازی ابری معروف دارد که کل سازمان هم از آن استفاده می‌کند. جمع `orig_bytes` یک شب 1.9 GB است. چطور تصمیم می‌گیری exfiltration است یا backup؟ قدم‌هایت را با شاهد هر قدم بنویس.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در کلید مصاحبه، آخر فصل.

1. ‏(L1) ‏full PCAP، ‏Zeek و flow چه فرقی دارند؟ وقتی alert ‏exfiltration می‌آید، اول کدام را می‌خواهی؟
2. ‏(L1) ‏`uid` در Zeek چه کاری برایت می‌کند؟ ‏`community_id` چه فرقی با آن دارد؟
3. ‏(L2) ‏walk me through : فقط با داده‌ی شبکه ثابت کن داده از یک سرور بیرون رفته یا نرفته.
4. ‏(L2) ‏beacon چیست و وقتی implant ‏jitter ‏30 درصد دارد، چطور پیدایش می‌کنی؟
5. ‏(L2) ‏«بالاترین امتیاز beacon در RITA همان C2 است». موافقی؟ (جواب واضح غلط است)
6. ‏(L2) نشانه‌های DNS tunneling را بگو، و بگو حجم داده‌ی رفته را چطور تخمین می‌زنی.
7. ‏(L2) ‏«همه‌چیز TLS 1.3 است، پس network forensics برای exfiltration بی‌فایده است». این جمله کجا غلط است؟ (جواب واضح غلط است)
8. ‏(L2) ‏flow یک router را در گزارش حادثه به‌عنوان evidence چطور قابل دفاع می‌کنی؟
9. ‏(L2) ‏exfiltration زنده می‌بینی. IP مقصد را همین حالا block می‌کنی؟ (جواب واضح ناقص است)
10. ‏(L3) برای یک شرکت 500 نفره با دو site، یک MikroTik و یک Cisco در لبه، چه telemetry شبکه‌ای و با چه retention ای طراحی می‌کنی؟
11. ‏(L3) ‏exfiltration به یک سرویس ابری که کل سازمان استفاده می‌کند را چطور می‌گیری؟
12. ‏(L2) از lab خودت یک مورد بگو که یک منبع شبکه ناقص بود و چطور فهمیدی.
13. ‏(L3) عدد حجم exfiltration را برای مدیر و حقوقی چطور می‌نویسی؟

## 10. افزوده‌ها

### 10.1 بررسی baseline و تغییرهای فصل

- ‏**افزوده** : موتور PCAP در SO 2.4. ‏L1-03 فرض کرده بود full packet capture با Stenographer است. مستندات 2.4 می‌گوید در نصب تازه‌ی Eval و Standalone، Suricata در `/nsm/suripcap/` می‌نویسد، و Stenographer فقط در نصب‌های قدیمی‌تر ارتقایافته می‌ماند. اثر : `so-pcap-export` در lab احتمالاً کار نمی‌کند. بخش 3.10 از رابط PCAP استفاده می‌کند که برای هر دو موتور کار می‌کند.
- ‏**افزوده** : نسخه‌ی Zeek. ‏SO 2.4.211 با Zeek 8.0.6 می‌آید. ‏LTS فعلی Zeek ‏9.0.2 است (2 دسامبر 2026) و 8.0 ‏LTS قبلی است. ‏ANL01 عمداً روی 8.0 است تا تحلیل offline با sensor یکی باشد. هیچ فیلدی که این فصل استفاده می‌کند بین 8.0 و 9.0 تغییرش را ندیدم؛ release notes ‏9.0 را خط به خط نخواندم.
- ‏**افزوده** : ‏SO 2.4 از 1 اکتبر 2026 ‏EOL است (L1-03). این فصل روی 2.4 ماند چون baseline ‏lab است. مهاجرت به نسخه‌ی بعدی موضوع این فصل نیست.
- ‏**افزوده** : ‏ANL01 ‏(10.10.10.40، VM ‏140، agent ‏006). در L1-03 نبود. دلیل در بخش 3.2 : ابزار تحلیل و collector روی host مظنون نه.
- ‏**افزوده** : ‏TA0005 در ATT&CK v20.1 ‏Stealth نام دارد و T1685 زیر TA0112 ‏(Defense Impairment) است. ‏rule‌های قدیمی‌تر lab ممکن است هنوز T1562.001 بنویسند.
- ‏**افزوده** : در 4.3 گام 7، upload سناریو به T1048.002 نگاشت شد، نه T1041. دلیل : مقصد و SNI از کانال beacon جدا بودند. ‏rule ‏Suricata ‏1130053 هم به همین شکل.

### 10.2 افزوده‌های اجراشده

- ‏**افزوده** : ‏ANL01 به‌عنوان ایستگاه تحلیل شبکه، با `L2-05-anl01-setup.sh`. دلیل : جدا کردن evidence از host مظنون، و یک جای ثابت برای nfcapd، RITA، Zeek و tshark.
- ‏**افزوده** : ‏active timeout ‏1m روی MikroTik به‌جای پیش‌فرض 30m. دلیل : ‏session‌های بلند زودتر و ریزتر export می‌شوند؛ ‏reboot ‏router کمتر داده می‌برد. هزینه : رکورد بیشتر.
- ‏**افزوده** : قالب Cisco FNF در `L2-05-cisco-flexible-netflow.cfg`. دلیل : مشتری‌ها بیشتر Cisco دارند. فقط مرجع است؛ در lab اجرا نشد.
- ‏**افزوده** : ‏`L2-05-make-sample-data.py`. دلیل : یک evidence قطعی و تکرارپذیر برای سناریو، که هر خواننده عین همان عددها را بسازد.
- ‏**افزوده** : ‏`L2-05-nethunt.py`. دلیل : ‏RITA جهت ورودی را تحلیل نمی‌کند، flow را با Zeek مقایسه نمی‌کند، و فرمولش در مستندات نیست. اسکریپت یک ابزار آموزشی شفاف است، نه جایگزین RITA. امتیاز beacon آن با RITA قابل مقایسه نیست.
- ‏**افزوده** : ‏`L2-05-flow-report.sh`. دلیل : ‏flow وقتی evidence است که دستور، نسخه، تنظیم collector و hash کنارش باشد.
- ‏**افزوده** : ‏rule‌های Wazuh ‏102500 تا 102502. دلیل : دو چیزی که evidence شبکه را کور می‌کنند باید خودشان alert باشند : تغییر traffic-flow روی router، و stop شدن agent روی سرور. شماره‌ها در بازه‌ی 102500 تا 102599.
- ‏**افزوده** : ‏Sigma با correlation ‏`value_sum` ‏(spec 2.1.0). دلیل : ‏exfiltration تکه‌تکه (T1030) از rule تک‌رویدادی رد می‌شود؛ جمع یک جفت در یک ساعت نه. همه‌ی backend‌ها هنوز value_sum را پشتیبانی نمی‌کنند.
- ‏**افزوده** : ‏Sigma برای اتصال ورودی با `resp_bytes` بزرگ. دلیل : بینش 6.
- ‏**افزوده** : ‏rule‌های Suricata ‏1130050 تا 1130054، با threshold. دلیل : بدون threshold، یک tunnel ‏615 alert می‌سازد و Tier 1 را غرق می‌کند.
- ‏**افزوده** : ‏`L2-05-extract-files.zeek` با فیلتر mime و hash همه‌ی فایل‌ها. دلیل : ‏carving قابل تکرار با همان منطق sensor.
- ‏**افزوده** : ‏`L2-05-exfil-triage-checklist.md`. دلیل : سؤال «داده بیرون رفت؟» زیر فشار پرسیده می‌شود؛ ترتیب ثابت از جا افتادن gap و جهت ورودی جلوگیری می‌کند.
- ‏**افزوده** : ‏sink و netsim با guard روی `.l205lab.test` و 10.10.99.0/24، و داده‌ی canary. دلیل : شبیه‌سازی نباید بتواند به بیرون lab برسد یا داده‌ی واقعی بفرستد.
- ‏**افزوده** : پیشنهاد on-call یا containment خودکار برای alert‌های سطح 12 روی سرورهای حیاتی (4.3 گام 8). دلیل : در سناریو detection کم نبود؛ کسی نگاه نمی‌کرد. این تصمیم مدیریتی است، نه فنی.

### 10.3 منابع بررسی‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏github.com/activecm/rita، README | ‏v5، Docker و Compose، Ubuntu 22.04 و 24.04 روی amd64، Zeek ‏TSV و JSON، rolling و rebuild، `import` و `view`، `--stdout`، syntax جست‌وجو |
| ‏github.com/activecm/rita، releases | ‏v5.1.2 آخرین پایدار، v5.1.3 ‏pre-release، health check ‏ClickHouse در v5.0.8 |
| ‏github.com/activecm/rita، docs/Configuration.md و default_config.hjson | ‏`/etc/rita/config.hjson`، وزن‌های 0.25، آستانه‌های beacon و long connection و C2 over DNS، internal_subnets، filter_external_to_internal، modifier‌ها |
| ‏help.mikrotik.com، Traffic Flow ‏(7.26) | پیش‌فرض‌ها (active 30m، inactive 15s، cache، port 2055)، نسخه‌های 1، 5، 9 و ipfix، ندیدن hardware offload |
| ‏help.mikrotik.com، CLI ‏(7.24) | ساختار دستورها |
| ‏man page ‏nfcapd و nfdump ‏1.7.10، و GitHub ‏phaag/nfdump releases | گزینه‌های `-w`، `-S`، `-t`، `-p`، `-I`، `-z`؛ `-r`، `-t`، `-A`، `-O`، `-s`، `-N`، `-o fmt:` و `csv:`؛ نسخه‌ی 1.7.10 |
| ‏docs.zeek.org، conn.log و Conn::Info | معنای ts، duration، bytes از sequence number، conn_state، history، ip_proto از 7.1 |
| zeek.org/get-zeek | ‏9.0.2 ‏LTS و 8.0 ‏LTS قبلی، بسته‌های OBS |
| ‏docs.securityonion.net ‏2.4 : zeek، pcap، stenographer، strelka، so-import-pcap، hunt، directory، eol، release-notes، netflow، dashboards، elastic-agent | ‏log ‏JSON در /nsm/zeek/logs، Suricata ‏PCAP در /nsm/suripcap، Strelka در /nsm/strelka/processed، OQL ‏groupby و table، NetFlow با Elastic Agent، EOL |
| ‏blog.securityonion.net، Suricata PCAP در 2.4.60 و EOL ‏2.4 | تغییر موتور PCAP، تاریخ EOL |
| ‏attack.mitre.org، نسخه‌ها، به‌روزرسانی‌ها و صفحه‌های technique | فعال بودن T1041، T1048، T1048.002، T1048.003، T1071.001، T1071.004، T1572، T1573، T1573.002، T1030، T1029، T1567، T1567.002، T1132.001، T1560.001، T1568.002، T1095، T1105، T1020، T1074.001، T1505.003، T1685 و TA0112؛ نام Stealth برای TA0005 |
| github.com/SigmaHQ/sigma-specification | ‏spec 2.1.0، modifier‌های عددی، correlation‌ها با value_sum، logsource ‏zeek dns در taxonomy |
| ‏cisco.com، سند 226065 (به‌روزشده 17 ژوئن 2026) | ‏flow record، exporter، monitor، v9 پیش‌فرض، active بزرگ‌تر یا برابر inactive، unidirectional، دستورهای show |
| ‏cisco.com، راهنمای FNF ‏Catalyst 9500 ‏(cisco.com/go/q200fnf) | پیش‌فرض timeout، فقط از خلاصه |

### 10.4 جزئیات نامطمئن، برای چک در lab

1. اسکریپت‌های این فصل اجرا نشدند، حتی syntax-check. اول `bash -n`، `python3 -m py_compile`، `zeek -a` و `suricata -T` بزن. خروجی‌های بخش 3 و 4 با دست از فرمول‌ها حساب شده‌اند؛ اگر `L2-05-make-sample-data.py` چیز دیگری داد، اسکریپت مرجع است.
2. نام فیلدها در SO 2.4 : ‏`ssl.server_name`، `dns.query.name` و نام فیلدهای بایت conn را از یک رکورد واقعی بخوان.
3. نام پوشه‌ی روزانه‌ی Zeek زیر `/nsm/zeek/logs` و قالب ts در JSON ‏SO (epoch یا ISO). ‏`L2-05-nethunt.py` هر دو را می‌خواند؛ RITA را مطمئن نیستم.
4. ‏RITA : این‌که backend ‏ClickHouse است (از release notes برداشت شده)، ستون‌های دقیق `view`، نگاشت severity به آستانه‌ها، اسم فایل installer با یا بدون `v`، جدا شدن ردیف بر اساس SNI، و نیاز RAM رسمی.
5. ‏RITA و `filter_external_to_internal` : این‌که با false کردنش SSH ورودی سناریو در کدام جدول می‌نشیند.
6. ‏nfdump : token‌های `csv:` و `fmt:` (از خلاصه‌ی man page)، شکل دقیق خروجی و ستون Duration، نسخه‌ی بسته‌ی Ubuntu 24.04 و پشتیبانی `-n` در آن.
7. ‏Zeek : قالب جواب TXT در dns.log ‏(`"TXT 2 ok"` را فرض کرده‌ام)، نام mime ‏`application/x-gzip`، و مقدار `kex_alg` برای OpenSSH 9.9 در برابر 9.6.
8. ‏Zeek ‏`ssh.log` : ‏`auth_success` استنباطی است. دقتش روی OpenSSH 9.x با `mlkem768x25519` را تست نکرده‌ام.
9. ‏MikroTik : معنای دقیق topic ‏`system` برای تغییر traffic-flow و متن log آن، که rule ‏102500 با pcre2 به آن تکیه می‌کند. با یک تغییر تستی و `wazuh-logtest` ببین.
10. ‏MikroTik : پشتیبانی `once` در `/ip traffic-flow monitor`.
11. ‏Wazuh : متن و شماره‌ی rule ‏506 ‏(agent stopped) در 4.14.11، که 102502 child آن است.
12. ‏Cisco : پیش‌فرض timeout‌ها (1800 و 15 ثانیه، از خلاصه) و پشتیبانی `format table` در `show flow monitor ... cache`.
13. ‏ATT&CK : ‏T1102، T1021.004 و T1078 را روی سایت چک نکردم. صفحه‌های T1562.001 و T1070.002 خالی برگشتند. تاریخ دقیق محتوای 20.1 را از L2-04 آوردم.
14. ‏`Add-DnsServerZoneDelegation` در `L2-05-Set-LabDnsZones.ps1` : رفتار با glue record وقتی name server زیر همان delegation است.
15. ‏recursion روی DC01 : فرض کرده‌ام DC01 بدون forwarder ‏recursion می‌کند و برای `t.l205lab.test` به 10.10.99.5 می‌رود. اگر forwarder دارد، leg دوم به forwarder می‌رود و در flow شکل دیگری دارد.
16. آدرس مخزن OBS ‏Zeek در `L2-05-anl01-setup.sh`. قبل از اجرا با zeek.org/get-zeek مقایسه کن.
17. مستندات SO برای راه دریافت فایل‌های Strelka و mime‌های پیش‌فرض extraction چیزی نگفت.
18. رفتار CIDR در Lucene روی فیلد IP در Hunt (بخش 3.5).
19. ‏Suricata ‏`stream_size:client,>,4000000` روی session‌هایی که وسط کار sensor restart شده.
20. همه‌ی hash‌ها، UID‌ها، پورت‌ها و epoch‌ها ساختگی‌اند. epoch‌ها با 2027-02-03 07:55:12 = 1801641312 و 2027-02-05 02:07:02 = 1801793222 حساب شده‌اند. با `date -u -d @` چک کن.

## کلید جواب آزمون

**1** : ب. ‏`ts` زمان اولین بسته است. ‏Zeek رکورد را وقتی می‌نویسد که اتصال تمام شود، پس زمان نوشته شدن رکورد (ج) می‌تواند ساعت‌ها بعد باشد. پایان واقعی `ts + duration` است.

**2** : ج. ‏SRV-LNX01 و DC01 هر دو در 10.10.10.0/24 هستند و ترافیکشان از router رد نمی‌شود. ‏traffic-flow ترافیک routed بین ether2 و ether3 و ترافیک خود router را می‌بیند (الف، ب و د).

**3** : ب. ‏10.10.99.0/24 داخل 10.0.0.0/8 است، پس RITA جفت SRV-LNX01 و Kali را داخلی به داخلی می‌بیند و حذف می‌کند. (الف) نیست چون صدها اتصال هست. (ج) فقط اتصال‌های ورودی را حذف می‌کند. (د) امتیاز را پایین می‌آورد ولی ردیف را حذف نمی‌کند.

**4** : ب. آستانه‌های C2 over DNS پیش‌فرض : ‏base 100، low 500، medium 800، high 1000. ‏615 بین 500 و 800 است. درس : یک tunnel کوتاه که فقط 18 KB برد، در RITA «low» است، و همان 18 KB می‌تواند کلید SSH و password دیتابیس باشد.

**5** : ‏flow بایت سطح IP را می‌شمارد، با header‌های IP و TCP. ‏`orig_bytes` فقط payload است. پس flow خروجی را با `orig_ip_bytes` مقایسه کن و flow برگشتی را با `resp_ip_bytes`. در سناریو : ‏57,668,856 در برابر 55,667,324، حدود 3.5 درصد header.

**6** : سه ساعت یعنی 180 دقیقه، پس حدود 180 رکورد در هر جهت، حدود 360 در کل. در گزارش با 5-tuple جمع کن : در nfdump با `-A srcip,srcport,dstip,dstport,proto`، و در nethunt ستون `tuples`. یک 5-tuple یعنی یک session، به شرطی که پورت مبدأ در همان بازه دوباره استفاده نشده باشد.

**7** : ‏SSH ورودی از 10.10.99.23، با بسته شدن عادی (SF)، که در آن سرور 212,774,112 بایت فرستاد و فقط 21,840 بایت گرفت. نرخ : ‏212,774,112 × 8 ÷ 1903.2 ≈ 0.89 Mbit/s، نزدیک سقف 1 Mbit/s ‏CHR. یعنی یک انتقال حجیم، نه کار تعاملی : احتمالاً `scp` یا `sftp` از سمت مهاجم. hunt با `local_orig:true` آن را نمی‌بیند چون شروع‌کننده بیرونی است و داده در `resp_bytes` است. جهت داده با جهت اتصال یکی نیست. محتوا رمز شده است؛ چه فایلی بود را host می‌گوید.

**8** : ‏48 کاراکتر hex یعنی 24 بایت. ‏1,200 × 24 = 28,800 بایت، حدود 28 KB. این **حداکثر** است : فرض می‌کند همه‌ی برچسب اول داده است، و query‌های تکراری یا آخرین تکه‌ی ناقص را حساب نمی‌کند. برچسب‌های دیگر (شماره‌ی تکه، session) داده نیستند.

**9** :

```text
event.dataset:dns AND dns.query.name:"upload.files-share-cdn.test" | groupby source.ip destination.ip
```

ردیفی که destination آن resolver داخلی است client واقعی را نشان می‌دهد. ردیفی که source آن resolver است فقط leg ‏recursion است. نام فیلد را از یک رکورد واقعی SO تأیید کن (10.4).

**10** :

```bash
nfdump -r /var/lib/nfcapd/mikrotik/2027/02/05 -N -A srcip -O bytes 'dst ip 10.10.99.41 and src net 10.10.10.0/24'
```

- ‏`-r` روی پوشه‌ی روز، با `-S 1` ‏nfcapd پوشه‌ها `%Y/%m/%d`اند.
- ‏`-A srcip` : جمع با کلید مبدأ. ‏`-O bytes` : مرتب بر اساس بایت. ‏`-N` : عدد کامل برای گزارش.
- تأیید : در سناریو دو ردیف باید ببینی، 10.10.10.30 ‏(upload، 443) و 10.10.10.10 ‏(DNS، 53).

**11** :

```yaml
title: Zeek DNS Query To INC-2027-005 Tunnel Domain
id: 6b1d3a2e-7c4f-4e8a-9d0b-2f1e3c4d5a61
status: experimental
description: IOC rule for INC-2027-005. Any DNS query under cdn-telemetry-sync.test.
references:
    - INC-2027-005
author: L2-05 lab
date: 2027-02-05
tags:
    - attack.command-and-control
    - attack.t1071.004
    - attack.exfiltration
    - attack.t1048.003
logsource:
    product: zeek
    service: dns
detection:
    selection:
        query|endswith: '.cdn-telemetry-sync.test'
    condition: selection
falsepositives:
    - None expected. Lab IOC domain.
level: high
```

- ‏logsource ‏`product: zeek` و `service: dns` در taxonomy ‏Sigma هست. فیلد نام query در Zeek ‏`query` است.
- ‏`endswith` با نقطه‌ی اول، تا `xcdn-telemetry-sync.test` را نگیرد. خود دامنه‌ی بدون subdomain را هم اگر می‌خواهی، یک selection دوم با تساوی اضافه کن.
- ‏rule ‏IOC تاریخ انقضا لازم دارد. در Sigma فیلد استاندارد برایش نیست؛ در `description` یا در فرآیند deploy بنویس.

**12** : ‏upload به IP و SNI دیگری رفت (10.10.99.41، `upload.files-share-cdn.test`) و نه روی کانال beacon ‏(10.10.99.23). پس «Exfiltration Over Alternative Protocol» است، زیرروش رمزگذاری نامتقارن غیر C2 : ‏TLS. اگر ثابت شود upload روی همان session‌های C2 یا با همان implant به همان زیرساخت فرمان رفته، T1041 درست است. شبکه فقط جدا بودن IP و SNI را نشان می‌دهد؛ host یا تحلیل implant نگاشت را قطعی می‌کند. ‏T1030 هم برای chunk‌ها اضافه می‌شود.

**13** : ‏sensor ‏14,600 بایت از فایل را ندید. فایل carve‌شده ناقص است و hash آن با hash فایل واقعی یکی نیست. پس «threat intel این hash را نمی‌شناسد» هیچ چیزی درباره‌ی بی‌خطر بودن نمی‌گوید. کار درست : در گزارش ناقص بودن را بنویس، `capture_loss` و `missed_bytes` همان conn را ببین، و فایل را از منبع دیگری بگیر : ‏PCAP یک sensor دیگر، host، یا سرور مبدأ.

**14** :
- ‏Zeek پایین یا restart بود. شاهد : ‏gap در conn.log برای **همه**ی host‌ها در همان دقیقه‌ها، مثل DNS ‏WS01 و WS02، و log container یا `so-status` روی so01. در سناریو همین بود.
- ‏packet loss روی sensor یا mirror. شاهد : بقیه‌ی host‌ها در همان دقیقه در Zeek هستند ولی این دو نه؛ `missed_bytes` بزرگ در اتصال‌های نزدیک؛ آمار drop در sensor.
- ترافیک از مسیری رفت که mirror نمی‌دید، یا رکورد flow جعلی است. شاهد : ‏interface‌های in و out در رکورد flow، این‌که mirror کدام bridge را می‌بیند، و IP مبدأ بسته‌های IPFIX روی ANL01. جعل در LAN ممکن است، چون IPFIX احراز هویت ندارد.
- این‌که هر دو خط در یک بازه‌ی چهاردقیقه‌ای‌اند و به دو مقصد متفاوت، فرضیه‌ی اول را قوی می‌کند.

**15** : نه، هنوز نه. ‏DC01 ‏resolver است. وقتی یک client داخلی نامی زیر یک دامنه‌ی بیرونی می‌پرسد، DC01 همان را از name server آن دامنه می‌پرسد. ‏flow ‏leg داخلی را نمی‌بیند چون از router رد نمی‌شود. اول Zeek ‏dns.log را برای query‌های همان دامنه با مقصد DC01 می‌گردم، یا اگر Zeek نیست log ‏DNS ‏DC01 را. اگر همه‌ی query‌ها از یک client آمده‌اند، مبدأ آن client است. ایزوله کردن DC01 کل احراز هویت را پایین می‌آورد و tunnel را هم نمی‌بندد، چون client به resolver دیگری می‌رود. کار درست فوری : ‏sinkhole دامنه روی DC01.

**16** : ‏Zeek را با flow مقایسه می‌کنم : تعداد 5-tuple‌ها و بایت IP هر جفت. اگر flow ‏tuple ای دارد که Zeek ندارد، در conn.log دنبال gap می‌گردم و مرز آن را با ادمین sensor تأیید می‌کنم. بعد عدد را با منبعش می‌نویسم : ‏12 ‏upload، حدود 61 MB بایت IP طبق flow، که یکی فقط در flow است. چرا : گزارش اول حادثه به مدیریت و حقوقی می‌رود. اگر بعداً عدد بزرگ‌تری پیدا شود، اعتبار کل گزارش می‌رود. یک ساعت برای این مقایسه کافی است؛ `nethunt flows` چند ثانیه طول می‌کشد.

**17** : جفت 0.985 با span ‏8.6 ساعت C2 است : ‏sleep ثابت، اندازه‌ی ثابت کوچک، کل شب، و هنوز فعال. جفت 1.000 با span ‏0.67 ساعت یک کار batch است : ‏upload تکه‌تکه، که تمام شده. هر دو IP را با هم در یک address-list می‌گذارم، ولی اگر باید یکی را اول کرد، C2، چون کانال فرمان زنده است و upload بعدی از همان می‌آید. امتیاز نظم را می‌سنجد، نه نقش؛ RITA با duration score همین را وارد عدد می‌کند.

**18** :
- ‏SRV-LNX01 مظنون است. مهاجمی با root روی آن می‌تواند داده‌ی flow و خروجی ابزارها را عوض یا پاک کند. evidence روی host مظنون ارزش اثباتی ندارد.
- وقتی host خاموش، ایزوله یا image‌برداری شود، collector هم می‌رود. و هر کار تحلیلی روی آن حالت host را عوض می‌کند.
- دلیل سوم، اختیاری : ‏RITA و ClickHouse منابع زیادی می‌خواهند. روی یک سرور production جا ندارند.

**19** :
- منبع‌های باقی‌مانده : log ‏firewall یا ISR اگر logging داشت (ACL با `log`، NAT translation log)، log ‏DNS سرور داخلی اگر فعال بود، log ‏proxy اگر هست، audit دسترسی فایل روی خود file server ‏(Windows 4663 اگر SACL داشت)، EDR اگر هست، و شمارنده‌های interface ‏ISR (`show interfaces`، فقط جمع از آخرین clear، بدون مقصد). ‏ISP ممکن است flow داشته باشد؛ دسترسی به آن فرآیند حقوقی دارد.
- همین امروز : ‏FNF روی interface اینترنت ‏ISR، **input و output**، به یک collector خارج از file server؛ ‏sensor ‏Zeek روی SPAN لبه؛ ‏DNS logging. هر کدام با change management، ولی به‌عنوان تغییر اضطراری.
- جمله‌ی گزارش : «برای بازه‌ی X تا Y داده‌ی شبکه‌ای که حجم انتقال را نشان دهد وجود ندارد. حجم از منبع شبکه قابل تعیین نیست. نتیجه‌گیری‌ها بر پایه‌ی [منبع‌های واقعاً موجود] است». هیچ عددی را از شمارنده‌ی کل interface برون‌یابی نکن.

**20** :
1. ‏baseline : این سرور در 30 روز گذشته هم به این SNI وصل می‌شد؟ از کی شروع شد؟ ‏Zeek تاریخی یا flow. اگر از دیروز شروع شده، یعنی رفتار تازه.
2. ‏prevalence : کدام سرورهای دیگر همین الگو را دارند؟ اگر همه‌ی سرورها با یک agent ‏backup همین کار را می‌کنند، احتمال backup بالا می‌رود.
3. ‏fingerprint : ‏JA4 ‏client این اتصال‌ها را با JA4 نرم‌افزار backup رسمی مقایسه کن. ‏curl یا Python ‏requests روی یک file server با backup agent تجاری جور نیست.
4. ‏DNS و SNI : بعضی سرویس‌ها نام host مخصوص tenant یا منطقه دارند. نام را با tenant سازمان مقایسه کن.
5. حجم : ‏1.9 GB با اندازه‌ی backup افزایشی یا کامل آن سرور جور است؟
6. منبع غیر شبکه : تنظیم job ‏backup روی host، log سمت سرویس ابری (tenant سازمان)، و CASB یا proxy با TLS inspection اگر هست. آخر سر فقط log سمت cloud می‌گوید داده به tenant سازمان رفت یا به tenant دیگر.
- نتیجه : شبکه به‌تنهایی می‌تواند بگوید «غیرعادی نسبت به baseline» یا «سازگار با backup»، نه «exfiltration ‏T1567.002 هست یا نیست».

## کلید جواب مصاحبه

### پرسش 1 : ‏PCAP، Zeek و flow

پاسخ نمونه :
- ‏PCAP خود بسته‌هاست. محتوا را ثابت می‌کند، ولی retention آن کوتاه است و TLS را باز نمی‌کند.
- ‏Zeek برای هر اتصال و هر تراکنش یک رکورد ساختاریافته می‌سازد : چه کسی، به کجا، چقدر، با چه نام، SNI و UA. با آن قضاوت و pivot می‌کنم.
- ‏flow را router می‌سازد : ‏5-tuple، بایت، زمان. بدون نام و محتوا، ولی مستقل از sensor و با retention طولانی.
- برای alert ‏exfiltration اول Zeek را می‌خواهم تا بفهمم کدام جفت و کدام کانال. هم‌زمان می‌پرسم PCAP آن ساعت هنوز هست یا نه، چون اگر کم‌کم پاک می‌شود، باید همین حالا export شود. بعد flow برای تأیید حجم.

آنچه ارزیاب واقعاً می‌سنجد : این‌که هر منبع را با نقطه‌ی کورش بشناسی، و retention را جزو تصمیم بدانی.
پاسخ ضعیف : «PCAP، چون همه‌چیز را دارد». ‏PCAP آن ساعت ممکن است پاک شده باشد، و روی TLS 1.3 محتوا را هم نمی‌دهد. ساعت‌ها روی PCAP رمزشده هدر می‌رود.
سؤال بعدی محتمل : «اگر هیچ‌کدام نبود؟» پاسخ کوتاه : ‏log ‏firewall، DNS، proxy و host، و یک جمله‌ی صریح در گزارش که حجم از شبکه قابل تعیین نیست.

### پرسش 2 : ‏uid و community_id

پاسخ نمونه :
- ‏`uid` یک اتصال را در همه‌ی log‌های همان Zeek به هم وصل می‌کند : ‏conn، dns، ssl، http، files، ssh. با یک جست‌وجو همه‌ی داستان آن اتصال را دارم.
- ‏uid فقط داخل همان sensor معنی دارد. Suricata یا sensor دیگر آن را ندارد.
- ‏`community_id` یک hash استاندارد از 5-tuple است. همان اتصال در Zeek، Suricata و هر ابزار دیگری که آن را حساب کند، یک مقدار دارد. در SO ‏Correlate روی همین کار می‌کند.

آنچه ارزیاب می‌سنجد : این‌که pivot را بلد باشی و بدانی کدام کلید از مرز ابزار رد می‌شود.
پاسخ ضعیف : «uid شناسه‌ی یکتای اتصال است» و تمام. درست است، ولی محدودیتش را نمی‌گوید و community_id را نمی‌شناسد.
سؤال بعدی محتمل : «community_id را با flow می‌شود join کرد؟» پاسخ کوتاه : اگر collector آن را حساب کند بله، چون فقط 5-tuple لازم دارد. وگرنه با 5-tuple و زمان join کن.

### پرسش 3 : ثابت کردن exfiltration با داده‌ی شبکه

پاسخ نمونه :
- ‏evidence را با hash ثبت می‌کنم و روی کپی read-only کار می‌کنم.
- جمع بایت هر جفت داخلی به بیرونی با Zeek، **و** جمع `resp_bytes` اتصال‌های ورودی. جهت داده با جهت اتصال یکی نیست.
- ‏SNI و DNS هر جفت مشکوک. ریتم و اندازه : ‏beacon یا batch.
- ‏DNS را جدا : تعداد نام یکتا، طول و entropy برچسب، و این‌که client واقعی کیست، نه resolver.
- ‏Zeek را با flow تطبیق می‌دهم : ‏tuple‌های گم‌شده، gap در Zeek.
- عدد را با واحد و منبع می‌نویسم، و چیزهایی که شبکه نمی‌گوید را جدا.

آنچه ارزیاب می‌سنجد : روش، نه ابزار. ترتیب، دو منبع، و صداقت درباره‌ی محدودیت.
پاسخ ضعیف : «در SIEM دنبال اتصال‌های بزرگ می‌گردم». ‏upload تکه‌تکه، DNS و SSH ورودی همه از این رد می‌شوند.
سؤال بعدی محتمل : «"نرفته" را چطور ثابت می‌کنی؟» پاسخ کوتاه : نمی‌شود کامل ثابت کرد. می‌گویی در منبع‌های X با پوشش Y شاهدی نیست، و پوشش را دقیق می‌نویسی.

### پرسش 4 : ‏beacon با jitter

پاسخ نمونه :
- ‏beacon اتصال تکراری implant به سرور فرمان است، با sleep ثابت و معمولاً اندازه‌ی ثابت.
- ‏jitter فاصله را پخش می‌کند، ولی **متقارن** حول یک میانگین. پس میانه و MAD هنوز تیزند، و skew نزدیک صفر است.
- اندازه‌ی داده با jitter عوض نمی‌شود. اندازه‌ی ثابت قوی‌ترین نشانه است.
- پوشش زمانی : روز و شب، ساعت‌ها. RITA همین‌ها را در چهار زیرامتیاز وزن می‌دهد.
- بعد prevalence : اگر 300 host همین الگو را با همین مقصد دارند، احتمالاً agent یا update است.

آنچه ارزیاب می‌سنجد : این‌که آمار پشت ابزار را بفهمی و از «فاصله‌ی دقیقاً برابر» فراتر بروی.
پاسخ ضعیف : «اتصال‌هایی با فاصله‌ی دقیقاً برابر را پیدا می‌کنم». با 30 درصد jitter هیچ دو فاصله‌ای برابر نیست.
سؤال بعدی محتمل : «اگر sleep یک ساعت باشد؟» پاسخ کوتاه : در یک روز فقط 24 اتصال داری؛ پنجره را چند روزه کن و به اندازه و prevalence بیشتر تکیه کن.

### پرسش 5 : «بالاترین امتیاز beacon همان C2 است»

پاسخ نمونه :
- نه. امتیاز نظم را می‌سنجد، نه بدخواهی.
- منظم‌ترین چیزهای شبکه معمولاً مشروع‌اند : ‏NTP، agent ‏EDR و SIEM، update، backup. در lab همین فصل، session ‏agent ‏Wazuh هم منظم است.
- یک batch ‏upload هم می‌تواند امتیاز کامل بگیرد. در سناریو، ‏upload با score ‏1.000 بالاتر از C2 واقعی با 0.985 نشست؛ span آن 40 دقیقه بود.
- بعد از امتیاز : ‏span، prevalence، اندازه، SNI، سن دامنه، و این‌که این host اصلاً باید با آن حرف بزند.
- و اگر RITA اصلاً چیزی نشان نداد، اول `internal_subnets`.

آنچه ارزیاب واقعاً می‌سنجد : این‌که خروجی ابزار را حکم نکنی. جواب واضح «بله» است و غلط.
پاسخ ضعیف : «بله، امتیاز بالای 90 یعنی C2». این analyst روز اول backup سرور را block می‌کند و روز دوم کسی alert‌هایش را جدی نمی‌گیرد.
سؤال بعدی محتمل : «C2 ای که امتیاز پایین می‌گیرد چه شکلی است؟» پاسخ کوتاه : ‏sleep خیلی طولانی، jitter بزرگ، اندازه‌ی متغیر با padding، یا C2 روی سرویس مشروع با prevalence بالا.

### پرسش 6 : ‏DNS tunneling و حجم

پاسخ نمونه :
- نشانه‌ها : تعداد زیاد نام **یکتا** زیر یک base domain از یک client، برچسب بلند با entropy بالا (hex یا base32)، ‏TXT یا NULL یا CNAME زیاد، TTL صفر یا خیلی کوتاه، و حجم query نسبت به رفتار عادی آن host.
- ‏client واقعی را از leg داخلی پیدا می‌کنم، نه از resolver.
- حجم : طول بخش داده‌ی نام را در تعداد query ضرب می‌کنم، با توجه به encoding. hex نصف، base32 پنج‌هشتم. در سناریو : ‏615 × 30 = 18,450 بایت، حداکثر.
- تفاوت با DGA : ‏DGA دامنه‌های تازه می‌سازد و NXDOMAIN می‌گیرد؛ tunnel زیر یک دامنه می‌ماند و جواب می‌گیرد.

آنچه ارزیاب می‌سنجد : شناخت شکل، و این‌که بتوانی به «چقدر؟» جواب عددی و صادقانه بدهی.
پاسخ ضعیف : «query‌های طولانی را alert می‌کنم». ‏DKIM، CDN و سرویس‌های reputation هم نام طولانی دارند، و tunnel با برچسب کوتاه و query زیاد از این رد می‌شود.
سؤال بعدی محتمل : «اگر tunnel از DoH برود؟» پاسخ کوتاه : در Zeek فقط TLS به یک resolver عمومی است؛ باید DoH را در سیاست block کنی و اتصال به resolver‌های DoH شناخته‌شده را hunt کنی.

### پرسش 7 : «همه‌چیز TLS 1.3 است، پس network forensics بی‌فایده است»

پاسخ نمونه :
- ‏TLS محتوا را می‌پوشاند، نه رفتار را.
- هنوز می‌بینم : کی، به کجا، چه SNI، چه حجمی به هر طرف، با چه ریتمی، و با چه کتابخانه‌ای (JA4).
- همین‌ها برای جواب سؤال اول مدیر کافی است : «داده رفت؟ چقدر؟ کجا؟ کی؟».
- چیزی که نمی‌دانم : کدام فایل. آن را host یا لاگ سمت مقصد می‌گوید.
- در سناریو، بدون باز کردن هیچ بایت رمزشده‌ای، حجم، مقصد، زمان و کانال‌ها ثابت شد.
- ‏ECH (Encrypted Client Hello) حتی SNI را هم می‌پوشاند. آن وقت DNS و IP و رفتار می‌ماند.

آنچه ارزیاب واقعاً می‌سنجد : این‌که metadata را بفهمی. جواب واضح «بله، بدون رمزگشایی کاری نمی‌شود کرد» غلط است.
پاسخ ضعیف : «باید TLS inspection داشته باشیم». شاید، ولی روی سرورها کمتر ممکن است، و بدون آن هم بیشتر جواب‌ها را داری.
سؤال بعدی محتمل : «TLS inspection روی سرورها را پیشنهاد می‌کنی؟» پاسخ کوتاه : برای خروجی سرورها از proxy صریح با allowlist، بله؛ inspection کامل با ریسک حریم خصوصی و شکستن pinning، با تصمیم مکتوب.

### پرسش 8 : ‏flow به‌عنوان evidence

پاسخ نمونه :
- منشأ : کدام دستگاه، کدام interface، با چه تنظیمی (نسخه، active و inactive timeout، sampling).
- ساعت : ساعت router از کجا sync می‌شود، و اختلافش با sensor.
- جمع‌آوری : کدام collector، با چه نسخه‌ای، با چه محدودیت مبدأ، روی کدام host. نه روی host مظنون.
- ‏export : دستور دقیق، نسخه‌ی nfdump، و SHA256 فایل‌ها، ثبت در evidence log.
- محدودیت‌ها را خودم می‌نویسم : یک‌طرفه، بایت IP، UDP بدون احراز هویت و قابل جعل در LAN، ندیدن east-west و hardware offload.
- و تطبیق با یک منبع مستقل : Zeek یا log ‏firewall.

آنچه ارزیاب می‌سنجد : این‌که evidence را با زنجیره‌ی نگهداری و محدودیتش بشناسی، نه فقط با خروجی.
پاسخ ضعیف : «یک export از nfdump می‌گیرم و ضمیمه می‌کنم». بدون تنظیم، ساعت و hash، هر وکیل یا ممیزی آن را زیر سؤال می‌برد.
سؤال بعدی محتمل : «جعل IPFIX را چطور سخت می‌کنی؟» پاسخ کوتاه : ‏VLAN یا مسیر مدیریتی جدا برای export، ACL روی switch، و تطبیق مرتب با یک منبع دوم.

### پرسش 9 : ‏block فوری؟

پاسخ نمونه :
- معمولاً بله، ولی نه کورکورانه و نه به‌تنهایی.
- قبل از block، در چند دقیقه : ‏snapshot با RAM از host اگر مجازی است، export ‏PCAP و Zeek آن بازه، و فهرست همه‌ی IP‌ها و دامنه‌های مهاجم. اگر فقط یکی را block کنی، مهاجم به دومی می‌رود و تو فقط به او خبر داده‌ای.
- ‏block را با log بگذار تا تلاش‌های بعدی را ببینی.
- تصمیم با incident lead است. اگر داده‌ی بسیار حساس هم‌اکنون در حال رفتن است، توقف خروج بر حفظ evidence مقدم است، و این را می‌نویسی.
- ‏sinkhole ‏DNS برای دامنه‌ها، و hunt روی بقیه‌ی host‌ها برای همان IOC‌ها.

آنچه ارزیاب واقعاً می‌سنجد : این‌که containment را یک تصمیم با هزینه ببینی. جواب واضح «بله، فوراً» ناقص است.
پاسخ ضعیف : «IP را روی firewall block می‌کنم». در سناریو دو IP، سه دامنه و یک کانال DNS از راه DC01 بود. block یک IP، C2 را زنده و هشیار می‌گذاشت.
سؤال بعدی محتمل : «اگر مهاجم از سرویس ابری مشروع استفاده کند؟» پاسخ کوتاه : ‏block کل سرویس معمولاً ممکن نیست؛ host را ایزوله کن، یا خروجی آن host را به سرویس محدود کن.

### پرسش 10 : طراحی telemetry برای 500 نفر و دو site

پاسخ نمونه :
- ‏flow از هر دو edge : ‏IPFIX از MikroTik و FNF از Cisco، ورودی و خروجی، active timeout یک دقیقه، به collector مرکزی. retention حداقل 90 روز، و بیشتر اگر قانون یا بیمه می‌خواهد. ارزان است.
- ‏Zeek روی SPAN یا TAP هر edge و در site اصلی روی segment سرورها، تا east-west را هم ببیند. retention ‏30 تا 90 روز.
- ‏PCAP فقط روی segment‌های حساس، با retention کوتاه و مشخص. اندازه‌ی دیسک را از نرخ واقعی حساب می‌کنم، نه از حدس.
- ‏DNS logging روی resolver داخلی، و بستن DNS مستقیم به بیرون، تا همه‌ی DNS از یک جا رد شود.
- خروجی سرورها از proxy با allowlist.
- ساعت : همه از یک منبع NTP. و alert روی سکوت هر منبع : sensor، collector و agent.

آنچه ارزیاب می‌سنجد : این‌که هزینه و پوشش را با هم ببینی، retention را از نیاز حادثه بسازی، و نقطه‌های کور را بشناسی.
پاسخ ضعیف : «full PCAP همه‌جا، برای یک سال». هزینه‌اش غیرعملی است، و TLS بیشترش را بی‌مصرف می‌کند.
سؤال بعدی محتمل : «اگر بودجه فقط برای یکی باشد؟» پاسخ کوتاه : ‏flow از edge و DNS logging. ارزان‌ترین پوشش برای «چقدر و به کجا».

### پرسش 11 : ‏exfiltration به سرویس ابری مشروع

پاسخ نمونه :
- ‏SNI و IP کمکی نمی‌کنند. همه‌ی سازمان همان را می‌زنند.
- سطح host و رفتار : کدام host‌ها اصلاً باید با این سرویس حرف بزنند؟ یک DB server یا file server معمولاً نه.
- ‏baseline حجم هر host به آن سرویس، و انحراف از آن. ساعت غیرعادی.
- ‏JA4 : کلاینت رسمی سرویس در برابر curl، rclone یا Python.
- سمت cloud : ‏log ‏tenant سازمان. اگر داده به tenant دیگری رفته، فقط CASB، proxy با inspection یا log سمت سرویس آن را نشان می‌دهد. ‏tenant restriction روی proxy جلوی این را می‌گیرد.
- ‏ATT&CK : ‏T1567.002.

آنچه ارزیاب می‌سنجد : این‌که بدانی شبکه کجا تمام می‌شود و چه کنترل‌هایی جای خالی را پر می‌کنند.
پاسخ ضعیف : «دامنه را block می‌کنیم». کسب‌وکار پایین می‌آید و مهاجم به سرویس بعدی می‌رود.
سؤال بعدی محتمل : «rclone را در شبکه چطور می‌شناسی؟» پاسخ کوتاه : ‏JA4 یا User-Agent اگر دیده شود، الگوی چند اتصال موازی هم‌اندازه، و روی host نام process.

### پرسش 12 : منبعی که در lab ناقص بود

پاسخ نمونه، از همین فصل :
- در سناریو Zeek ‏11 ‏upload داشت. flow ‏12 داشت.
- ‏`nethunt flows` یک tuple نشان داد که در Zeek نبود. در conn.log یک gap شش‌دقیقه‌ای پیدا کردم؛ حتی DNS عادی WS01 و WS02 در آن نبود.
- ادمین SO ‏restart ‏Zeek را از 03:40:12 تا 03:43:55 تأیید کرد.
- نتیجه را با منبعش نوشتم : حجم از flow، و کانال و SNI از Zeek برای 11 ‏upload دیگر.
- مورد دوم : ‏RITA با config پیش‌فرض ترافیک به attacker segment را حذف کرد، چون 10.10.99.0/24 داخل 10.0.0.0/8 است.

آنچه ارزیاب می‌سنجد : تجربه‌ی واقعی با محدودیت منبع‌ها، و عادت به تطبیق.
پاسخ ضعیف : «ابزارهای ما همیشه درست کار کرده‌اند». یعنی هیچ‌وقت دو منبع را کنار هم نگذاشته.
سؤال بعدی محتمل : «این gap را در monitoring چطور زودتر می‌فهمیدی؟» پاسخ کوتاه : ‏alert روی سکوت هر log ‏Zeek و روی restart سرویس، مثل silence check ‏L1-02 برای agent‌ها.

### پرسش 13 : عدد حجم برای مدیر و حقوقی

پاسخ نمونه :
- یک جمله‌ی ساده اول : «حدود 61 MB به دو IP خارجی در شب 4 به 5 فوریه، محتوا رمز شده و نامعلوم».
- بعد جدول : هر کانال، با منبع (flow یا Zeek)، با واحد (بایت IP یا payload)، با کمینه و بیشینه.
- چیزهایی که **نمی‌دانیم** جدا : کدام فایل، کدام داده‌ی شخصی. «محتوا نامعلوم» با «داده‌ی شخصی رفت» یکی نیست، و این تمایز برای اطلاع‌رسانی قانونی مهم است.
- فرضیه‌ها جدا از واقعیت‌ها. «با dump دیتابیس سازگار است» یک فرضیه است.
- عدد را گرد نکنم به سمتی که خوشایند است. اگر بعداً تغییر کند، نسخه‌ی گزارش و دلیل تغییر را ثبت می‌کنم.

آنچه ارزیاب می‌سنجد : این‌که بدانی گزارش فنی به تصمیم حقوقی و مالی تبدیل می‌شود، و دقت و صداقت را جزو کار بدانی.
پاسخ ضعیف : «63,109,240 بایت داده‌ی مشتری خارج شد». واحد اشتباه (بایت IP نه داده)، دقت کاذب، و ادعایی درباره‌ی محتوا که شبکه نمی‌تواند ثابت کند.
سؤال بعدی محتمل : «مدیر می‌پرسد "داده‌ی مشتری بود؟"؛ چه می‌گویی؟» پاسخ کوتاه : «از شبکه نمی‌دانیم. بررسی host و دیتابیس، که از ساعت 10 شروع می‌شود، جواب این را می‌دهد. تا آن موقع، فرض بدبینانه برای برنامه‌ریزی اطلاع‌رسانی منطقی است».


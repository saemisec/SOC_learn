# BASE-05 : Traffic analysis for security

> جست‌وجوی وب در نوشتن این فصل انجام شد (دسامبر 2026). فهرست منابع و چیزهایی که چک شد در انتهای بخش 10 است.
> نسخه‌ها در این فصل : Wireshark و tshark نسخهٔ 4.6.x (نسخهٔ 5.0.0 در 2 دسامبر 2026 منتشر شد و تفاوت‌هایش همان‌جا گفته شده)، Zeek 8.0.x (همان که در Security Onion 2.4.210 هست)، Suricata 8.0.x، Security Onion 2.4، مشخصات JA4 از مخزن FoxIO، Windows 11 24H2 روی WS02، Windows Server 2022 روی DC01، Windows PowerShell 5.1، Sysmon با config ‏sysmon-modular از BASE-01، Wazuh 4.14.x، Python 3.9 به بالا، MITRE ATT&CK v20.
> همهٔ نمونه‌لاگ‌ها، خروجی‌های tshark و Zeek، process tree و تکه‌های PCAP در متن **ساختگی** هستند، نه گرفته‌شده از lab زنده. با هم سازگارند : یک روز، 2026-12-15، زمان‌ها به UTC و کنارش وقت تهران (UTC+03:30، بدون DST).
> یک محدودیت صادقانه : در محیطی که این فصل نوشته شد اجرای script ممکن نبود. هیچ‌کدام از فایل‌های کد اجرا نشده‌اند. همه با دقت دستی بازبینی شده‌اند و در هدر هر فایل روش تست آمده. قبل از اعتماد، اول روی lab خودتان اجرا کنید.
> همهٔ کدها، rule‌ها و config‌ها در پوشهٔ `BASE-05/` هستند و متن فصل فقط به آن‌ها ارجاع می‌دهد.

## 1. هدف فصل

‏EDR به شما می‌گوید روی host چه اجرا شد.
شبکه به شما می‌گوید آن چیز با چه کسی حرف زد، کی، چقدر و چند بار.
این فصل یاد می‌دهد یک PCAP را مثل analyst بخوانید، نه مثل مهندس شبکه : DNS، HTTP و TLS را از زاویهٔ «این ترافیک مال کیست و چرا اینجاست» نگاه کنید، بدون رمزگشایی از TLS اطلاعات بیرون بکشید و یک beacon را از روی ریتم اتصال‌ها پیدا کنید.
در کار واقعی SOC این همان لحظه‌ای است که Tier 1 یک alert از Suricata را تا PCAP دنبال می‌کند، Tier 2 بعد از یک infection می‌پرسد «کدام hostهای دیگر با همین مقصد حرف زده‌اند»، و Tier 3 روی چند روز metadata شبکه hunt می‌کند تا beaconی را پیدا کند که هیچ signatureای برایش نیست.
در پایان فصل، از یک PCAP دوساعته پیدا می‌کنید کدام host هر حدود یک دقیقه با یک دامنهٔ مشکوک تماس می‌گیرد، و چرا host دیگری که «منظم‌تر» است بی‌گناه است.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

سه‌شنبه 15 دسامبر، ساعت 11:10 UTC (14:40 تهران).
هیچ alert مهمی نیامده.
یک PCAP دوساعته از sensor ‏Security Onion دارید و این خلاصه را از آن گرفته‌اید :

```text
rank score src             dst                    name                              n median_s    cv jitter%
   1  0.97 10.10.10.30     203.0.113.80:443       telemetry.backup-vendor.example  24    300.0  0.00     0.0
   2  0.94 10.10.10.22     10.10.99.5:443         cdn-metrics-sync.test           115     60.1  0.12    18.3
   3  0.41 10.10.10.21     203.0.113.10:443       www.bing.com                     19    241.7  1.08    95.0
```

ردیف 1 تقریباً کامل است : دقیقاً هر 300 ثانیه، بدون هیچ لرزشی.
ردیف 2 کمی نامنظم‌تر است : هر حدود 60 ثانیه، با حدود 18 درصد بالا و پایین.
‏junior ردیف 1 را escalate می‌کند، چون «منظم‌ترین» است.
‏senior ردیف 2 را برمی‌دارد.
دلیلش را در این فصل می‌بینید : یک agent پشتیبان‌گیری با DNS عادی، certificate معتبر و سابقهٔ چندماهه، در برابر یک PowerShell روی WS02 که از یک دامنهٔ `.test` اول یک script با HTTP ساده گرفته و بعد با یک certificate خودامضا هر دقیقه زنگ می‌زند.
ریتم فقط شما را به نامزدها می‌رساند.
حکم را context می‌دهد.

### 2.2 سه شکل دادهٔ شبکه و هر کدام به چه سؤالی جواب می‌دهد

```mermaid
flowchart LR
    P["full PCAP<br/>هر بایت هر packet"] -->|"Zeek / Suricata"| M["metadata<br/>conn.log, dns.log, ssl.log, eve.json"]
    P -->|"خلاصه در router"| F["flow<br/>NetFlow / IPFIX / Traffic Flow در MikroTik"]
    M -->|"شمارش"| F
```

| شکل داده | چه چیزی دارد | چه چیزی ندارد | نگه‌داری معمول |
|---|---|---|---|
| ‏full PCAP | محتوا، فایل‌های منتقل‌شده، handshake کامل | هیچ چیز کم ندارد، فقط جا | چند ساعت تا چند روز |
| ‏metadata (Zeek، Suricata) | هر اتصال، نام‌های DNS، SNI، certificate، User-Agent | محتوای رمزشده و جزئیات packet | هفته‌ها تا ماه‌ها |
| ‏flow | ‏5-tuple، تعداد بایت و packet، زمان | نام دامنه، SNI، محتوا | ماه‌ها |

قاعدهٔ عملی :
‏beacon را معمولاً در metadata پیدا می‌کنید، چون به چند روز داده نیاز دارید.
بعد برای همان چند دقیقهٔ مشکوک سراغ PCAP می‌روید تا ثابتش کنید.
‏PCAP کامل یک هفته‌ای در اکثر سازمان‌ها وجود ندارد.
قبل از اینکه به مشتری قول «تحلیل ترافیک» بدهید، بپرسید چه چیزی و برای چند روز ذخیره می‌شود.

### 2.3 ‏Wireshark و tshark از نگاه analyst

‏Wireshark ابزار GUI است و tshark همان موتور در خط فرمان.
هر display filter که در Wireshark می‌نویسید در tshark با `-Y` کار می‌کند.
‏tshark برای analyst مهم‌تر است، به سه دلیل : روی سرور بدون GUI اجرا می‌شود، خروجی‌اش قابل `sort | uniq -c` است، و هر کارش در گزارش قابل تکرار است.

دو نوع filter داریم و قاطی کردنشان رایج‌ترین اشتباه مبتدی است :

| | ‏capture filter | ‏display filter |
|---|---|---|
| زبان | ‏BPF (همان tcpdump) | زبان filter خود Wireshark |
| کی اعمال می‌شود | موقع گرفتن packet؛ آنچه حذف شود هرگز ذخیره نمی‌شود | بعد از گرفتن؛ فقط نمایش را فیلتر می‌کند |
| مثال | ‏`host 10.10.10.22 and not port 1514` | ‏`ip.addr == 10.10.10.22 && !(tcp.port == 1514)` |
| در tshark | ‏`-f` | ‏`-Y` (و `-R` فقط همراه `-2` برای two-pass) |

‏capture filter را محافظه‌کارانه بنویسید.
چیزی که موقع capture حذف شد، در تحقیق برنمی‌گردد.

نحو display filter، چیزهایی که هر روز لازم دارید :

| الگو | مثال | توضیح |
|---|---|---|
| وجود فیلد | ‏`tls.handshake.extensions_server_name` | هر packet که این فیلد را دارد |
| مقایسه | ‏`tcp.dstport == 443`، `frame.len > 1000` | ‏`==`، `!=`، `>`، `<`، `>=`، `<=` |
| زیرشبکه | ‏`ip.addr == 10.10.99.0/24` | ‏CIDR مستقیم کار می‌کند |
| مجموعه | ‏`tcp.dstport in {80, 443, 8080}` | به‌جای چند `||` |
| رشته | ‏`http.host contains "sync"` | حساس به حروف بزرگ و کوچک |
| ‏regex | ‏`dns.qry.name matches "^[a-z0-9]{25,}\\."` | ‏PCRE2. طبق man page، `matches` به‌طور پیش‌فرض case-insensitive است؛ برای حساس کردن `(?-i)` |
| بدون حساسیت به حروف | ‏`lower(http.host) contains "sync"` | ‏`contains` حساس است؛ تابع `lower()` آن را بی‌حساس می‌کند |
| ‏stream | ‏`tcp.stream == 42` | همهٔ packet‌های یک اتصال TCP |
| زمان | ‏`frame.time_epoch >= 1797325200` | ‏epoch مستقل از timezone است؛ امن‌ترین شکل |

یک تلهٔ کلاسیک که به نسخه بستگی دارد :
فیلد `ip.addr` در هر packet دو مقدار دارد : مبدأ و مقصد.
در Wireshark قبل از 3.6، عبارت `ip.addr != 10.10.10.50` یعنی «**حداقل یکی** از دو آدرس 10.10.10.50 نیست».
هر packet بین WS01 و Wazuh manager این شرط را داشت و هیچ چیز حذف نمی‌شد.
از Wireshark 3.6 به بعد، طبق User's Guide، معنی `!=` به «همه نابرابر» تغییر کرد؛ یعنی همان `!(ip.addr == 10.10.10.50)`.
برای معنی قدیمی («هر کدام نابرابر») عملگر جدای `any_ne` با شکل کوتاه `!==` هست (User's Guide، بخش Building Display Filter Expressions).
شکل `~=` هم در چند پاسخ قدیمی دیده می‌شود ولی deprecated شده؛ از آن استفاده نکنید.
چرا هنوز مهم است : کتاب‌ها، cheat sheet‌ها و ابزارهای قدیمی‌تر رفتار قدیم را فرض می‌کنند.
عادت امن : همیشه `!(field == value)` بنویسید. در همهٔ نسخه‌ها یک معنی دارد.

سه تنظیم که قبل از هر تحقیق عوض می‌کنید :

- ‏**name resolution خاموش** : در tshark همیشه `-n`. در Wireshark از View > Name Resolution. وگرنه ابزار برای هر IP یک DNS lookup واقعی به بیرون می‌فرستد. روی PCAP مشتری یعنی نشت اطلاعات و خبر دادن به مهاجم که دارید نگاهش می‌کنید.
- ‏**زمان به UTC** : در Wireshark از View > Time Display Format > UTC Date and Time of Day. در tshark با `-t ud`. گزارش حادثه با timezone قاطی، گزارش غلط است.
- ‏**profile جدا برای امنیت** : ستون‌های SNI، `http.host` و `dns.qry.name` را یک بار در یک profile بسازید (Configuration Profiles).

‏Wireshark 5.0 (2 دسامبر 2026) گزینهٔ `--process-info` را در dumpcap و tshark اضافه کرده که نشان می‌دهد هر packet مال کدام process روی **ماشین capture** بوده.
این فقط وقتی کار می‌کند که روی خود host مشکوک capture بگیرید، نه روی sensor.
برای تحلیل PCAP از sensor فرقی نمی‌کند.
من این گزینه را تست نکرده‌ام.

### 2.4 ‏DNS از نگاه امنیتی

تقریباً هر beacon با یک DNS query شروع می‌شود.
‏DNS ارزان‌ترین و پرارزش‌ترین داده‌ای است که در شبکه دارید.

فیلدهایی که در Wireshark و tshark لازم دارید :

| فیلد | معنی | چه چیزی مشکوک است |
|---|---|---|
| ‏`dns.qry.name` | نام پرسیده‌شده | دامنهٔ تازه، نادر در کل سازمان، TLD غیرمعمول، subdomain طولانی و تصادفی |
| ‏`dns.qry.type` | نوع (1 = A، 28 = AAAA، 16 = TXT، 5 = CNAME، 65 = HTTPS) | حجم بالای TXT یا NULL از یک host |
| ‏`dns.flags.response` | ‏0 query، 1 جواب | – |
| ‏`dns.flags.rcode` | ‏0 NoError، 3 NXDomain | رگبار NXDomain از یک host (الگوی DGA) |
| ‏`dns.a` | آدرس IPv4 در جواب | آدرس داخلی برای دامنهٔ اینترنتی، یا IP مستقیم یک VPS |
| ‏`dns.resp.ttl` | ‏TTL رکورد | ‏TTL خیلی کوتاه (مثلاً زیر 60) روی دامنهٔ ناشناخته؛ fast flux |

سه چیز که junior‌ها در DNS نمی‌بینند :

- ‏**محل sensor** : در یک دامنهٔ AD، همهٔ clientها از DC01 می‌پرسند و DC01 از اینترنت. اگر sensor فقط لینک اینترنت را ببیند، مبدأ همهٔ DNS‌ها DC01 است و نمی‌فهمید کدام client پرسیده. ‏sensor باید ترافیک بین clientها و DC01 را هم ببیند، یا log سرور DNS (Analytical log در DNS Server) یا Sysmon 22 روی clientها را داشته باشید.
- ‏**cache** : ‏client بعد از گرفتن جواب، تا پایان TTL دوباره نمی‌پرسد. پس ریتم DNS ریتم TTL است، نه ریتم beacon. یک beacon یک‌دقیقه‌ای با TTL ‏300 ثانیه در DNS حدود هر پنج دقیقه یک query می‌سازد (بخش 2.9).
- ‏**DNS که از DNS نمی‌رود** : مرورگرها و بدافزار می‌توانند از DNS over HTTPS (DoH) روی 443 استفاده کنند. آن query در PCAP یک اتصال TLS به `dns.google` یا `cloudflare-dns.com` است، نه packet روی پورت 53. اگر policy سازمان DoH را نبسته، نبودن DNS به معنی نبودن lookup نیست.

‏DNS tunneling (ATT&CK T1071.004 و T1572) و DGA را فصل L2-05 عمیق کار می‌کند.
اینجا فقط علامتش را بشناسید : نام‌های خیلی طولانی، entropy بالا، تعداد خیلی زیاد subdomain یکتا زیر یک دامنه، و query‌های TXT پشت سر هم.

### 2.5 ‏HTTP از نگاه امنیتی

‏HTTP ساده امروز نادر است، و همین نادر بودن مفیدش می‌کند.
وقتی هست، همه چیز را می‌بینید.

| فیلد tshark | چرا مهم است |
|---|---|
| ‏`http.request.method` | ‏POST پشت سر هم به یک URI ثابت، یا PUT به جایی که نباید |
| ‏`http.host` | نام سرور. اگر IP خام است، یعنی کسی DNS را دور زده |
| ‏`http.request.uri` | مسیر و query string. مسیرهای ثابت تکراری علامت ابزار است |
| ‏`http.user_agent` | چه نرم‌افزاری درخواست داده |
| ‏`http.server` | نرم‌افزار سرور در جواب، مثل `BaseHTTP/0.6 Python/3.13.9` |
| ‏`http.content_type` | نوع اعلام‌شده. با بایت‌های اول فایل مقایسه کنید |
| ‏`http.response.code` | ‏200، 404، 302 |

‏User-Agent یکی از ارزان‌ترین سیگنال‌هاست.
‏Invoke-WebRequest در Windows PowerShell 5.1 به‌طور پیش‌فرض چیزی شبیه این می‌فرستد :

```text
Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.4202
```

- ‏`Windows NT; Windows NT 10.0` : این تکرار عجیب امضای PowerShell است. مرورگر این را نمی‌نویسد.
- ‏`WindowsPowerShell/5.1.<build>` : عدد build به نسخهٔ Windows بستگی دارد. روی lab خودتان عدد دقیق را ببینید.
- ‏PowerShell 7 به‌جای آن `PowerShell/7.x` می‌نویسد.
- مهاجم می‌تواند با `-UserAgent` هر چیزی بگذارد. پس نبودن این رشته چیزی را رد نمی‌کند؛ بودنش ارزان و مفید است.

یک جزئیات دیگر : سرور `http.server` در Python با پیش‌فرض `HTTP/1.0` و سرآیند `Server: BaseHTTP/0.6 Python/3.x` جواب می‌دهد.
یک «CDN» که با Python http.server جواب می‌دهد، CDN نیست.

‏Content-Type دروغ می‌گوید، بایت‌ها نه.
فایلی که با `text/plain` آمده و دو بایت اولش `MZ` است، یک PE است.
‏Wireshark با File > Export Objects > HTTP و tshark با `--export-objects http,<dir>` فایل‌ها را بیرون می‌کشد.
بعد hash بگیرید و با `file` نوعش را ببینید، بدون اجرا.

### 2.6 ‏TLS handshake : چه چیزی بدون رمزگشایی دیده می‌شود

‏TLS محتوا را رمز می‌کند، ولی handshake را نه، دست‌کم نه همه‌اش را.

```mermaid
sequenceDiagram
    participant C as client (WS02)
    participant S as server (10.10.99.5)
    Note over C,S: TLS 1.2
    C->>S: ClientHello (SNI, ciphers, extensions) - clear text
    S->>C: ServerHello + Certificate + ServerKeyExchange + ServerHelloDone - clear text
    C->>S: ClientKeyExchange + ChangeCipherSpec + Finished (encrypted)
    S->>C: ChangeCipherSpec + Finished (encrypted)
    C->>S: Application Data (encrypted)
    Note over C,S: TLS 1.3
    C->>S: ClientHello (SNI, key_share, supported_versions) - clear text
    S->>C: ServerHello - clear text, then EncryptedExtensions + Certificate + Finished - ENCRYPTED
    C->>S: Finished (encrypted), then Application Data
```

آنچه در هر نسخه بدون کلید می‌بینید :

| چیز | TLS 1.2 | TLS 1.3 | با ECH |
|---|---|---|---|
| ‏SNI (نام سرور) | بله | بله | فقط SNI بیرونی (سرور جلویی)، نام واقعی رمزشده |
| ‏ALPN، cipher‌ها، extension‌ها (پایهٔ JA3/JA4) | بله | بله | ‏ClientHello بیرونی بله، درونی نه |
| نسخه و cipher انتخاب‌شده (ServerHello) | بله | بله | بله |
| ‏certificate سرور | **بله** | **نه، رمزشده** | نه |
| اندازه و زمان record‌ها | بله | بله | بله |

نوع record در بایت اول هر record TLS :
‏`20` ChangeCipherSpec، `21` Alert، `22` Handshake، `23` Application Data.
در فیلتر : `tls.record.content_type == 22`.

نوع پیام handshake (`tls.handshake.type`) :
‏`1` ClientHello، `2` ServerHello، `11` Certificate، `12` ServerKeyExchange، `14` ServerHelloDone، `16` ClientKeyExchange، `4` NewSessionTicket.

تلهٔ نسخه :
‏ClientHello در TLS 1.3 در record layer نسخهٔ `0x0301` و در بدنه نسخهٔ `0x0303` می‌نویسد.
نسخهٔ واقعی در extension ‏`supported_versions` است (`tls.handshake.extensions.supported_version`).
اگر فقط `tls.record.version` را بشمارید، فکر می‌کنید نیمی از شبکه TLS 1.0 حرف می‌زند.
نسخهٔ نهایی را از ServerHello بخوانید : در TLS 1.3 فیلد `supported_version` در ServerHello مقدار `0x0304` دارد.

‏ECH (Encrypted Client Hello) در مارس 2026 با RFC 9849 استاندارد شد.
با ECH، ‏ClientHello واقعی داخل یک ClientHello بیرونی رمز می‌شود و SNI که می‌بینید نام سرور جلویی است (مثلاً یک CDN)، نه سایت واقعی.
مرورگرهای اصلی و Cloudflare از آن پشتیبانی می‌کنند.
نتیجه برای SOC : SNI در ترافیک مرورگرها کم‌کم کمتر قابل اعتماد می‌شود.
ولی بیشتر ابزارهای مهاجم و اسکریپت‌ها هنوز ECH ندارند، پس SNI برای همان ترافیکی که دنبالش هستید هنوز کار می‌کند.
میزان دقیق رواج ECH در شبکهٔ شما را باید خودتان اندازه بگیرید.

### 2.7 ‏Certificate : چه چیزی بخوانید

در TLS 1.2 و قدیمی‌تر، certificate سرور در PCAP هست.
در TLS 1.3 نیست؛ برای آن به یکی از این‌ها نیاز دارید : اتصال فعال به همان سرور از یک ماشین تحلیل ایزوله، سابقهٔ Certificate Transparency، یا TLS inspection روی proxy.

چیزهایی که در certificate نگاه می‌کنید :

| فیلد | نمونهٔ عادی | نمونهٔ مشکوک |
|---|---|---|
| ‏Subject و Issuer | ‏Issuer یک CA عمومی مثل DigiCert یا Let's Encrypt | ‏Subject و Issuer یکی : خودامضا |
| ‏SAN | چند نام مرتبط با سایت | فقط یک نام، یا نام بی‌ربط به SNI |
| ‏Validity | با سیاست CA جور است | از دیروز شروع شده؛ یا ده‌ساله |
| ‏Subject DN | ‏O، C، CN درست | مقدارهای پیش‌فرض ابزار مثل `O=Internet Widgits Pty Ltd` (پیش‌فرض OpenSSL) یا یک فرم ثابت که در گزارش‌های threat intel آمده |

خودامضا به‌تنهایی جرم نیست.
پرینتر، iLO، فایروال، UPS و ده‌ها appliance داخلی certificate خودامضا دارند.
خودامضا **به سمت یک مقصد بیرونی** و **از یک process غیرمرورگر** چیز دیگری است.

نکتهٔ مربوط به Validity :
طبق ballot ‏SC-081v3 در CA/Browser Forum (تصویب آوریل 2025)، حداکثر عمر certificate عمومی از 15 مارس 2026 به 200 روز، از 15 مارس 2027 به 100 روز و از 15 مارس 2029 به 47 روز می‌رسد.
پس «certificate کوتاه‌عمر» دیگر علامت چیزی نیست.
برعکس : certificate عمومی با validity بیش از 200 روز که بعد از مارس 2026 صادر شده، خودش عجیب است؛ یا عمومی نیست، یا CA آن قاعده را رعایت نکرده.

### 2.8 ‏JA3، JA3S، JA4 : اثر انگشت client بدون رمزگشایی

هر کتابخانهٔ TLS (Schannel ویندوز، OpenSSL، Go، BoringSSL در Chrome) یک ClientHello با ترتیب و مجموعهٔ خاص خودش از cipher‌ها و extension‌ها می‌سازد.
این مجموعه مثل اثر انگشت آن کتابخانه با آن تنظیمات است.

‏**JA3** (Salesforce، 2017) :
رشتهٔ `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats` با مقدارهای دهدهی که با `-` به هم وصل شده‌اند، بعد MD5.
مقدارهای GREASE حذف می‌شوند.
‏**JA3S** همان برای ServerHello است : `SSLVersion,Cipher,Extensions`.

مشکل JA3 در 2026 :
‏Chrome از نسخهٔ 110 (اوایل 2023) ترتیب extension‌ها را در هر اتصال به‌هم می‌ریزد.
‏JA3 به ترتیب حساس است، پس هر اتصال Chrome یک JA3 تازه دارد.
در PCAP این فصل هم مرورگرهای WS01 و WS02 همین رفتار را دارند و ده‌ها JA3 متفاوت می‌سازند.

‏**JA4** (FoxIO، 2023) این را درست کرد.
شکلش `a_b_c` است :

```text
t13d1514h2_<12 hex>_<12 hex>
│││ │ │ └─ ALPN : اولین و آخرین کاراکتر اولین مقدار ALPN (h2) ؛ "00" اگر ALPN نیست
│││ │ └─── تعداد extension‌ها (دو رقم، بدون GREASE، با SNI و ALPN)
│││ └───── تعداد cipher‌ها (دو رقم، بدون GREASE)
││└─────── d : SNI هست (domain) ؛ i : SNI نیست (IP)
│└──────── نسخهٔ TLS : بالاترین مقدار supported_versions؛ اگر نبود، نسخهٔ ClientHello
└───────── t : TLS روی TCP ؛ q : QUIC ؛ d : DTLS
b = اولین 12 کاراکتر SHA-256 فهرست cipher‌ها، مرتب‌شده
c = اولین 12 کاراکتر SHA-256 فهرست extension‌ها، مرتب‌شده، بدون SNI و ALPN، به‌علاوهٔ signature algorithm‌ها به همان ترتیب اصلی
```

چون b و c مرتب‌شده‌اند، به‌هم‌ریختن ترتیب در Chrome JA4 را عوض نمی‌کند.
بخش `a` خواناست و بدون ابزار هم چیزی می‌گوید :
‏`t12d190800` یعنی TLS 1.2، با SNI، ‏19 cipher، ‏8 extension، بدون ALPN.
یک client مدرن بدون ALPN که فقط TLS 1.2 می‌خواهد، معمولاً یک برنامه یا script است، نه مرورگر.

‏Wireshark فیلدهای `tls.handshake.ja3`، `tls.handshake.ja3_full`، `tls.handshake.ja3s`، `tls.handshake.ja3s_full` (از 3.6) و `tls.handshake.ja4` و `tls.handshake.ja4_r` (از 4.2) را دارد.
‏`ja4_r` شکل خام است : فهرست واقعی cipher‌ها و extension‌ها به‌جای hash.
وقتی دو JA4 نزدیک به هم دارید، `ja4_r` نشان می‌دهد دقیقاً کجا فرق دارند.

‏License :
خود JA4 (client TLS) با BSD 3-Clause منتشر شده، مثل JA3.
بقیهٔ خانواده (JA4S، JA4H، JA4X، JA4SSH، JA4T و …) با FoxIO License 1.1 هستند که فروش و monetize کردن را منع می‌کند.
برای کار داخلی SOC و تحقیق مشکلی نیست؛ اگر قرار است آن را در محصولی بفروشید، license را بخوانید.
‏Security Onion از 2.4.170 به بعد JA4+ را دارد و برای فعال کردنش باید license ‏FoxIO را بپذیرید.

یک fingerprint چه چیزی **نیست** :

- ‏fingerprint بدافزار نیست. JA4 مربوط به PowerShell 5.1 روی TLS 1.2 مال **همهٔ** ماشین‌های Windows 11 است که PowerShell را این‌طور اجرا می‌کنند.
- ‏unique نیست. بسیاری از برنامه‌ها روی Schannel یا OpenSSL یک JA4 مشترک دارند.
- قابل جعل است. ابزارهایی مثل uTLS ‏ClientHello یک مرورگر را تقلید می‌کنند.

کاربرد درستش pivot است :
«این JA4 روی کدام hostها دیده شده؟ از کی؟ به کدام مقصدها؟»
یک JA4 که فقط روی یک host و فقط به یک مقصد دیده شده، ارزش نگاه دارد.

### 2.9 ‏Beacon : ریتم یک implant

یک implant ‏C2 (مثل beacon در Cobalt Strike، Sliver، Mythic) معمولاً اتصال دائم نگه نمی‌دارد.
هر چند ثانیه یا چند دقیقه یک بار به سرور زنگ می‌زند : «دستوری داری؟».
فاصلهٔ پایه را **sleep** می‌گویند.
بیشتر frameworkها یک **jitter** درصدی هم دارند تا فاصله‌ها دقیقاً برابر نباشند.
‏sleep ‏60 با jitter ‏20 درصد یعنی فاصله‌ها بین 48 و 72 ثانیه، تقریباً یکنواخت پخش.

علامت‌های beacon در داده :

| علامت | اندازه‌گیری | چرا |
|---|---|---|
| فاصلهٔ منظم | میانه و ضریب تغییرات (CV = انحراف معیار ÷ میانگین) فاصله‌ها | ‏sleep ثابت |
| ‏jitter متقارن | ‏Bowley skew نزدیک صفر | ‏jitter یکنواخت دو طرف میانه |
| اندازهٔ ثابت | پراکندگی بایت‌های جواب (MAD ÷ میانه) | «دستوری نیست» همیشه همان اندازه است |
| پوشش زمانی | از اول تا آخر بازه، شب و روز | انسان شب می‌خوابد، implant نه |
| یک host، یک مقصد | مقصد در بقیهٔ سازمان نادر است | سرور مهاجم مال همه نیست |

یک مثال عددی از سناریوی این فصل (ساختگی) :
‏114 فاصله بین اتصال‌های WS02 به 10.10.99.5:443، میانه 60.1 ثانیه، CV برابر 0.12.
اگر jitter یکنواخت ±20 درصد باشد، انحراف معیار نظری 60 × 0.2 ÷ √3 ≈ 6.9 ثانیه است و CV حدود 0.115.
عدد اندازه‌گیری‌شده با نظریه جور است.
این یعنی «یک برنامه با sleep ‏60 و jitter ‏20»، نه یک انسان.

دام‌های تحلیل ریتم :

- ‏**benign beacon** : agent پشتیبان‌گیری، آنتی‌ویروس، NTP، Windows Update، agent ‏Wazuh، Teams، OneDrive. بیشترشان منظم‌تر از بدافزارند. ریتم نامزد می‌دهد، حکم نه.
- ‏**اتصال طولانی** : اگر implant یک اتصال TCP را باز نگه دارد (WebSocket، HTTP/2 keep-alive)، فقط یک SYN می‌بینید. تحلیل «شروع اتصال» آن را نمی‌بیند. باید ریتم packet‌ها داخل اتصال یا «اتصال‌های خیلی طولانی» را جدا نگاه کنید. agent ‏Wazuh روی 1514/tcp دقیقاً همین شکل است.
- ‏**ریتم DNS ریتم TTL است** : با cache، فاصلهٔ query‌های DNS حدود TTL به‌اضافهٔ فاصله تا beacon بعدی است. در سناریو : TTL ‏300، پس DNS حدود هر 300 تا 372 ثانیه.
- ‏**sleep طولانی** : beacon با sleep ‏4 ساعته در PCAP دوساعته یک یا دو اتصال است. برای آن metadata چندروزه لازم است.
- ‏**پنجرهٔ کوتاه** : کمتر از حدود ده فاصله آمار نیست، حکایت است.

‏RITA (از Active Countermeasures) همین منطق را روی Zeek log اجرا می‌کند و در فصل L2-05 کارش می‌کنیم.
نسخهٔ 5 آن از ClickHouse استفاده می‌کند.
در این فصل یک نسخهٔ کوچک و خوانا از همین ایده را خودمان می‌سازیم تا بفهمید عدد از کجا می‌آید.

### 2.10 ‏Zeek در یک نگاه

‏Zeek از PCAP یا ترافیک زنده، برای هر پروتکل یک log ساختاریافته می‌سازد.
‏Security Onion همین log‌ها را index می‌کند؛ پس در SOC بیشتر از PCAP با آن‌ها کار می‌کنید.
همهٔ log‌های یک اتصال با فیلد `uid` به هم وصل می‌شوند.

```mermaid
flowchart LR
    C["conn.log<br/>uid CxYz..."] --- D["dns.log"]
    C --- H["http.log"]
    C --- S["ssl.log<br/>server_name, version"]
    S --- X["x509.log<br/>subject, issuer, validity"]
    H --- F["files.log<br/>mime, sha256"]
```

| log | فیلدهای مهم برای analyst |
|---|---|
| ‏conn.log | ‏`ts`، `uid`، `id.orig_h`، `id.resp_h`، `id.resp_p`، `proto`، `service`، `duration`، `orig_bytes`، `resp_bytes`، `conn_state`، `history` |
| ‏dns.log | ‏`query`، `qtype_name`، `rcode_name`، `answers`، `TTLs`، `rejected` |
| ‏http.log | ‏`method`، `host`، `uri`، `user_agent`، `status_code`، `resp_mime_types` |
| ‏ssl.log | ‏`version`، `cipher`، `server_name`، `established`، `ssl_history`، `cert_chain_fps`، `subject`، `issuer` |
| ‏x509.log | جزئیات certificate (subject، issuer، validity، SAN) |
| ‏files.log | فایل‌های دیده‌شده روی HTTP، SMB و …، با MIME و hash |

‏`conn_state` در یک نگاه :
‏`SF` شروع و پایان عادی؛ `S0` فقط SYN، جوابی نیامد؛ `REJ` رد شد (RST)؛ `S1` برقرار شده ولی هنوز تمام نشده؛ `RSTO` مبدأ با RST قطع کرد؛ `OTH` شروع اتصال دیده نشده (وسط کار capture شروع شده).

‏`history` حرف به حرف می‌گوید چه شد.
حرف بزرگ یعنی از سمت مبدأ، کوچک یعنی از سمت مقصد.
‏`S` SYN، `h` SYN-ACK، `A` ACK، `D` داده، `F` FIN، `r` RST.
‏`ShADadFf` یک اتصال کامل و عادی است.
یک ردیف طولانی `S` با `conn_state` برابر `S0` یعنی scan یا یک beacon که سرورش خاموش است.

‏JA3 و JA4 در Zeek پایه نیستند؛ از package می‌آیند (`zeek/foxio/ja4` برای JA4، که JA4 را به ssl.log و JA4T و JA4L را به conn.log اضافه می‌کند).
فیلدهای `subject` و `issuer` در ssl.log فقط وقتی پر می‌شوند که certificate دیده شود، یعنی TLS 1.2 و قدیمی‌تر.

### 2.11 ‏Technique‌های این فصل (ATT&CK v20)

| Technique | ID | کجای این فصل |
|---|---|---|
| Application Layer Protocol: Web Protocols | T1071.001 | ‏beacon روی HTTPS و stager روی HTTP |
| Application Layer Protocol: DNS | T1071.004 | ‏C2 داخل DNS؛ فقط علامت‌شناسی |
| Encrypted Channel: Asymmetric Cryptography | T1573.002 | ‏C2 روی TLS |
| Ingress Tool Transfer | T1105 | دانلود `kb-check.ps1` |
| Command and Scripting Interpreter: PowerShell | T1059.001 | ‏process سمت host |
| Protocol Tunneling | T1572 | ‏DNS tunneling؛ فقط معرفی |
| Exfiltration Over C2 Channel | T1041 | جواب‌های بزرگ‌تر از معمول روی همان کانال |

‏ATT&CK تکنیک جدایی برای «beaconing» ندارد.
‏beacon رفتار کانال C2 است؛ آن را زیر T1071 و T1573 می‌نویسید و ریتمش را در بخش detection توضیح می‌دهید.

## 3. SOC in Action

### 3.1 ‏Topology این فصل

‏lab پایه در فصل L1-03 ساخته می‌شود.
اینجا فقط این ماشین‌ها را لازم داریم :

```mermaid
flowchart LR
    subgraph ATK["attacker segment 10.10.99.0/24 (isolated)"]
        K["attacker (Kali)<br/>10.10.99.5<br/>BASE-05-lab-listener.py<br/>80/tcp, 443/tcp TLS 1.2"]
    end
    R["MikroTik<br/>LAN 10.10.10.1"]
    subgraph LAN["corp.internal 10.10.10.0/24"]
        DC["DC01<br/>10.10.10.10<br/>DNS, zone cdn-metrics-sync.test"]
        W2["WS02<br/>10.10.10.22<br/>user s.rahimi<br/>BASE-05-Start-LabBeacon.ps1"]
        W1["WS01<br/>10.10.10.21<br/>normal browsing"]
        L["SRV-LNX01<br/>10.10.10.30<br/>analysis host: tshark, Zeek, Python"]
        WZ["Wazuh manager<br/>10.10.10.50"]
        SO["Security Onion sensor<br/>10.10.10.60<br/>sniffing via SPAN"]
    end
    W2 -->|"DNS 53/udp"| DC
    W2 -->|"HTTP 80 / HTTPS 443"| R --> K
    W2 & W1 & DC -->|"Sysmon via agent 1514/tcp"| WZ
    R -. "SPAN copy of LAN port" .-> SO
    SO -->|"PCAP export (scp)"| L
```

- ‏WS02 قربانی این فصل است، نه WS01. کاربر آن `s.rahimi` است، همان کاربری که در نمونه‌دادهٔ BASE-04 روی WS02 بود.
- ‏SRV-LNX01 مثل BASE-04 ماشین تحلیل است. ‏tshark و Zeek را آنجا نصب می‌کنیم. PCAP را روی DC یا workstation تحلیل نکنید.
- ‏sensor باید ترافیک WS02 به DC01 را هم ببیند (بخش 2.4). اگر SPAN شما فقط پورت uplink روتر را کپی می‌کند، DNS‌ها را فقط از سمت DC01 می‌بینید. در L1-03 پورت SPAN را روی کل VLAN ‏LAN تنظیم کردیم؛ اگر نکرده‌اید، Option B در 3.3 را بروید.
- ‏agent ID‌ها مثل BASE-04 : DC01 = 001، WS01 = 002، SRV-LNX01 = 003، WS02 = 004.
- فایل‌های این فصل :

| فایل | کجا اجرا می‌شود | کار |
|---|---|---|
| ‏`BASE-05-Setup-BeaconDns.ps1` | ‏DC01، PowerShell elevated | ساخت و حذف zone آزمایشی `cdn-metrics-sync.test` |
| ‏`BASE-05-lab-listener.py` | ‏attacker، 10.10.99.5 | سرور HTTP و HTTPS ساده برای beacon آزمایشی |
| ‏`BASE-05-Start-LabBeacon.ps1` | ‏WS02، Windows PowerShell 5.1 | ‏beacon بی‌خطر با sleep و jitter |
| ‏`BASE-05-make-sample-pcap.py` | هر جا با Python | ساخت PCAP ساختگی سناریو، بدون lab |
| ‏`BASE-05-tshark-triage.sh` | ‏SRV-LNX01 | همهٔ نماهای tshark این فصل در یک اجرا |
| ‏`BASE-05-beacon-detect.py` | ‏SRV-LNX01 | رتبه‌بندی نامزدهای beacon از PCAP، Zeek یا tshark |
| ‏`BASE-05-daily-beacon-hunt.sh` | ‏SRV-LNX01 | ‏hunt روزانهٔ beacon و اتصال‌های طولانی روی Zeek log (افزوده 3) |
| ‏`BASE-05-suricata.rules` | ‏sensor یا `suricata -r` | ‏rule‌های شبکه |
| ‏`BASE-05-sigma-rules.yml` | تبدیل با sigma-cli | ‏rule‌های host و log |
| ‏`BASE-05-wazuh-rules.xml` | ‏Wazuh manager | ‏Sysmon 3 و 22 برای همان beacon |

### 3.2 آماده‌سازی

روی SRV-LNX01 (Ubuntu 24.04، shell معمولی) :

```bash
sudo apt update && sudo apt install -y tshark python3
# سؤال "Should non-superusers be able to capture packets?" : No. اینجا فقط فایل می‌خوانیم.
tshark --version | head -1
mkdir -p ~/cases/C032 && chmod 700 ~/cases/C032
```

- خروجی خط اول نسخه را نشان می‌دهد. نسخهٔ Ubuntu 24.04 از Wireshark ممکن است قدیمی‌تر از 4.6 باشد. برای `tls.handshake.ja4` حداقل 4.2 لازم است. اگر قدیمی‌تر است، از PPA رسمی Wireshark یا Wireshark روی laptop تحلیل خودتان استفاده کنید.
- این را چک کنید : `tshark -G fields | grep -c 'tls.handshake.ja4'` باید حداقل 1 بدهد.
- ‏case folder با `chmod 700` : PCAP مشتری داده‌ٔ حساس است. نام‌های داخلی، کاربرها، و در پروتکل‌های clear text حتی رمز عبور. این قاعده را از همین lab تمرین کنید.

‏Zeek (اختیاری برای 3.10، لازم برای افزوده‌ها) : از بستهٔ رسمی Zeek برای Ubuntu که صفحهٔ `zeek.org/get-zeek` معرفی می‌کند نصب کنید.
بسته‌های رسمی binary را زیر `/opt/zeek/bin` می‌گذارند؛ اگر نسخهٔ شما جای دیگری نصب شد، مسیرها را عوض کنید.
نسخهٔ LTS در زمان نوشتن 8.0.x بود و گزارش‌هایی از انتشار 9.0 ‏LTS در سپتامبر 2026 هست که من از صفحهٔ رسمی تأیید نکردم.

قبل از شبیه‌سازی : از WS02، DC01 و ماشین attacker **snapshot** بگیرید.

### 3.3 مرحله 1 : شبیه‌سازی و capture

**1. ‏zone آزمایشی روی DC01** (PowerShell elevated، Domain Admin) :

```powershell
.\BASE-05-Setup-BeaconDns.ps1 -Install
.\BASE-05-Setup-BeaconDns.ps1 -Status
```

- ‏zone ‏`cdn-metrics-sync.test` با رکورد A برابر 10.10.99.5 و TTL ‏300 ثانیه ساخته می‌شود.
- چرا `.test` : در RFC 6761 برای تست رزرو شده و هرگز در اینترنت وجود ندارد.
- تأیید : خروجی `-Status` یک رکورد A با `TimeToLive` برابر `00:05:00` نشان می‌دهد و `Resolve-DnsName` آدرس 10.10.99.5 را برمی‌گرداند.

**2. ‏listener روی 10.10.99.5** (Kali، root) :

```bash
sudo python3 BASE-05-lab-listener.py --bind 10.10.99.5 --domain cdn-metrics-sync.test --big-every 60 --log /root/base05-access.log
```

- ‏`--big-every 60` : هر شصتمین check-in یک جواب حدود 48 کیلوبایتی می‌گیرد. شبیه یک «tasking» واقعی که اندازه را عوض می‌کند.
- ‏TLS فقط 1.2 است تا certificate در PCAP دیده شود.
- تأیید از خود Kali : `curl -sk https://10.10.99.5/api/v2/metrics --resolve cdn-metrics-sync.test:443:10.10.99.5` باید `{"status": "ok", "sleep": 60}` بدهد.

**3. ‏capture را قبل از beacon شروع کنید.**

‏Option A، روی sensor ‏Security Onion (10.10.10.60) :

```bash
# روی sensor، با SSH، به‌عنوان کاربر admin
sudo timeout 3900 tcpdump -i bond0 -s 0 -w /tmp/c032-lan.pcap 'host 10.10.10.22 or host 10.10.10.21 or host 10.10.10.30'
```

- ‏`-i bond0` : در Security Onion 2.4 رابط sniffing یک bond به همین نام است. اگر در نصب شما فرق دارد، با `ip -br link` پیدا کنید. (این نام را از مستندات چک کنید؛ در فهرست موارد نامطمئن هست.)
- ‏`-s 0` : کل packet، نه فقط header.
- ‏`timeout 3900` : حدود 65 دقیقه، بعد خودش تمام می‌شود.
- ‏capture filter عمداً گشاد است : سه host کامل، نه فقط ترافیک 443. چیزی که اینجا حذف شود برنمی‌گردد.
- ‏Security Onion خودش هم full PCAP نگه می‌دارد. در 2.4 با Stenographer؛ از رابط وب SOC می‌توانید برای یک event، PCAP همان اتصال را بگیرید. برای این تمرین capture جداگانه ساده‌تر است، چون یک بازهٔ کامل می‌خواهیم.

‏Option B، روی خود WS02 با pktmon (داخلی Windows 10 و 11، PowerShell elevated) :

```powershell
pktmon start --capture --pkt-size 0 --file-name C:\IR\C032\ws02.etl
# ... بعد از پایان شبیه‌سازی
pktmon stop
pktmon etl2pcap C:\IR\C032\ws02.etl --out C:\IR\C032\ws02.pcapng
```

- ‏`--pkt-size 0` : کل packet. پیش‌فرض فقط 128 بایت اول است و handshake TLS را نصفه می‌گیرد.
- عیب این روش : روی ماشین مشکوک ابزار اجرا می‌کنید. در حادثهٔ واقعی این trade-off را در گزارش بنویسید.

‏Option C، بدون lab :

```bash
python3 BASE-05-make-sample-pcap.py -o ~/cases/C032/BASE-05-sample-beacon.pcap
```

‏PCAP ساختگی همان داستان را با WS01، WS02، SRV-LNX01 و DC01 دارد.
بقیهٔ این بخش با همین فایل نوشته شده.

**4. ‏beacon روی WS02** (کاربر `s.rahimi`، بدون elevation، Windows PowerShell 5.1) :

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Lab\BASE-05-Start-LabBeacon.ps1 -Stager -DurationMinutes 60
```

- ‏`-Stager` : اول یک فایل متنی را با HTTP ساده می‌گیرد و در `%TEMP%\kb-check.ps1` ذخیره می‌کند. اجرا نمی‌کند.
- بعد هر 48 تا 72 ثانیه یک GET روی HTTPS.
- تأیید : در خروجی خط‌هایی مثل `[09:04:31Z] #1 200 26 bytes` و در access log روی Kali همان درخواست‌ها با User-Agent پیش‌فرض PowerShell.

**5. ‏PCAP را به SRV-LNX01 بیاورید و hash بگیرید.**

```bash
scp admin@10.10.10.60:/tmp/c032-lan.pcap ~/cases/C032/
sha256sum ~/cases/C032/c032-lan.pcap | tee ~/cases/C032/c032-lan.pcap.sha256
```

‏hash قبل از هر تحلیل.
اگر بعداً کسی بپرسد این همان فایل است، جواب دارید.

### 3.4 مرحله 2 : نگاه اول به PCAP

```bash
cd ~/cases/C032
P=BASE-05-sample-beacon.pcap
capinfos -a -e -u -c -s $P
tshark -n -r $P -q -z io,phs
tshark -n -r $P -q -z conv,ip | head -25
```

- ‏`capinfos` : ‏`-a` اولین packet، `-e` آخرین، `-u` مدت، `-c` تعداد، `-s` اندازهٔ فایل.
- ‏`-z io,phs` : protocol hierarchy. چند درصد TLS، DNS، HTTP.
- ‏`-z conv,ip` : گفت‌وگوها بین هر دو IP، با بایت و مدت. در Wireshark : Statistics > Conversations.

نمونهٔ خروجی (ساختگی؛ عددهای فایل شما کمی فرق دارند) :

```text
First packet time:   2026-12-15 09:00:00.412093
Last packet time:    2026-12-15 10:59:59.731806
Capture duration:    7199.319713 seconds
Number of packets:   24 k
File size:           38 MB
```

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |
10.10.10.21          <-> 203.0.113.12            2843 3,871 kB     1630 214 kB       4473 4,085 kB       41.0932      7129.7724
10.10.10.22          <-> 10.10.99.5               1048 1,231 kB    1009 102 kB       2057 1,333 kB      252.1830      6947.6104
10.10.10.30          <-> 10.10.10.50               720 54 kB        728 81 kB        1448 135 kB         3.0177      7196.0114
10.10.10.22          <-> 10.10.10.10                47 4,982 bytes    47 3,197 bytes    94 8,179 bytes     252.1790      6588.4410
```

چه می‌خوانید :

- ‏`10.10.10.22 <-> 10.10.99.5` : یک host از LAN با segment ایزولهٔ attacker حرف زده. در این lab این خودش کافی است. در دنیای واقعی، مقصد یک IP اینترنتی است و این خط هیچ چیز خاصی نشان نمی‌دهد. حجمش کم است و مدتش تقریباً کل capture.
- ‏`10.10.10.30 <-> 10.10.10.50` : agent ‏Wazuh روی SRV-LNX01. همان الگو : کم‌حجم، کل بازه. این benign است و الگوی یکسان دو خط اول همین درس است : مدت طولانی و حجم کم، به‌تنهایی چیزی ثابت نمی‌کند.
- ‏`10.10.10.22 <-> 10.10.10.10` : ‏DNS از WS02 به DC01.

### 3.5 مرحله 3 : DNS

همهٔ query‌ها، به ترتیب تعداد :

```bash
tshark -n -r $P -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn
```

```text
     24 telemetry.backup-vendor.example
     22 outlook.office.com
     21 www.bing.com
     20 cdn-metrics-sync.test
     18 teams.microsoft.com
     ...
```

‏stacking (شمارش و مرتب کردن) ساده‌ترین روش hunting است.
اینجا عدد کمک نمی‌کند : دامنهٔ مشکوک وسط جدول است.
پس به‌جای عدد، به نام نگاه کنید : یک TLD ‏`.test` و یک نام که شبیه CDN است ولی مال هیچ CDN شناخته‌شده‌ای نیست.

چه کسی آن را پرسیده و چه جوابی گرفته :

```bash
tshark -n -r $P -t ud -Y 'dns.qry.name == "cdn-metrics-sync.test"' \
       -T fields -e frame.time -e ip.src -e ip.dst -e dns.flags.response -e dns.a -e dns.resp.ttl | head -6
```

```text
2026-12-15 09:04:12.183402	10.10.10.22	10.10.10.10	0
2026-12-15 09:04:12.185911	10.10.10.10	10.10.10.22	1	10.10.99.5	300
2026-12-15 09:09:35.611204	10.10.10.22	10.10.10.10	0
2026-12-15 09:09:35.613370	10.10.10.10	10.10.10.22	1	10.10.99.5	300
2026-12-15 09:14:41.020533	10.10.10.22	10.10.10.10	0
2026-12-15 09:14:41.023102	10.10.10.10	10.10.10.22	1	10.10.99.5	300
```

فیلد به فیلد :

- ‏`-t ud` : زمان UTC با تاریخ. `frame.time` در خروجی `-T fields` به فرمت `-t` احترام نمی‌گذارد و همیشه زمان محلی ماشین تحلیل را می‌نویسد؛ چون SRV-LNX01 روی UTC است، اینجا یکی است. روی ماشینی که UTC نیست، `frame.time_epoch` یا `frame.time_utc` بگیرید.
- ‏`ip.src` در query : فقط 10.10.10.22. هیچ host دیگری این نام را نپرسیده. یک دامنه که فقط یک host می‌شناسد، مهم است.
- ‏`dns.a` : ‏10.10.99.5. یک «CDN» که به یک آدرس داخلی جواب می‌دهد.
- ‏`dns.resp.ttl` : ‏300.
- فاصلهٔ query‌ها : حدود 5 دقیقه و چند ثانیه، نه یک دقیقه. این همان اثر cache است (بخش 2.9). اگر beacon را فقط از روی DNS اندازه بگیرید، sleep را پنج برابر اشتباه گزارش می‌کنید.

### 3.6 مرحله 4 : HTTP، follow stream و export objects

درخواست‌های HTTP :

```bash
tshark -n -r $P -Y "http.request" -T fields -E separator=/t \
       -e frame.time_epoch -e tcp.stream -e ip.src -e ip.dst -e http.request.method -e http.host -e http.request.uri -e http.user_agent
```

```text
1797325452.187013	37	10.10.10.22	10.10.99.5	GET	cdn-metrics-sync.test	/update/kb-check.ps1	Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.4202
```

- در کل دو ساعت فقط یک درخواست HTTP ساده. بقیه HTTPS است.
- ‏`tcp.stream` برابر 37 : شمارهٔ اتصال در این فایل. با آن کل گفت‌وگو را می‌خوانیم.
- ‏User-Agent : PowerShell 5.1 (بخش 2.5).
- ‏URI : یک فایل `.ps1` از مسیری که شبیه update است.

‏follow stream (در Wireshark : راست‌کلیک > Follow > TCP Stream) :

```bash
tshark -n -r $P -q -z follow,tcp,ascii,37
```

```text
===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 37
Node 0: 10.10.10.22:50214
Node 1: 10.10.99.5:80
146
GET /update/kb-check.ps1 HTTP/1.1
User-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.4202
Host: cdn-metrics-sync.test
Connection: Keep-Alive


	383
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.13.9
Date: Tue, 15 Dec 2026 09:04:12 GMT
Content-Type: text/plain
Content-Length: 233

# LAB-SIMULATION - BASE-05 stager placeholder. This text is not executed by anything in the PCAP.
...
===================================================================
```

- ‏`Node 0` و `Node 1` : دو طرف. خط‌های بدون tab از Node 0 هستند و خط‌های با tab در اول از Node 1.
- عددهای 146 و 383 : تعداد بایت هر تکه.
- ‏`HTTP/1.0` و `Server: BaseHTTP/0.6 Python/3.13.9` : سرور Python http.server است. «cdn» با Python.
- ‏`Connection: Keep-Alive` در درخواست ولی HTTP/1.0 در جواب : سرور اتصال را می‌بندد. در conn.log ‏Zeek این را به شکل FIN اول از سمت سرور می‌بینید.
- ‏`ascii` را می‌توانید با `hex` یا `raw` عوض کنید. برای داده‌ٔ binary از `hex` استفاده کنید تا ترمینال خراب نشود.

‏export objects :

```bash
mkdir -p ~/cases/C032/objects-http
tshark -n -r $P -q --export-objects http,$HOME/cases/C032/objects-http
ls -l ~/cases/C032/objects-http
sha256sum ~/cases/C032/objects-http/* | tee ~/cases/C032/objects-http.sha256
file ~/cases/C032/objects-http/*
```

- ‏tshark فایل‌ها را با نامی از URI ذخیره می‌کند (اینجا `kb-check.ps1`). اگر نام تکراری باشد، عدد اضافه می‌کند.
- ‏`file` نوع واقعی را از بایت‌ها می‌گوید، نه از Content-Type.
- فهرست پروتکل‌هایی که tshark می‌تواند export کند به نسخه بستگی دارد (dicom، http، imf، smb، tftp و در نسخه‌های جدیدتر چند تای دیگر). در نسخهٔ خودتان با `tshark --export-objects help` یا پیام خطای یک نوع نامعتبر ببینید. (رفتار دقیق این help را چک نکرده‌ام.)

‏**قاعدهٔ ایمنی** : فایل export‌شده از PCAP واقعی ممکن است بدافزار زنده باشد.
روی ماشین تحلیل باز یا اجرا نکنید.
فقط hash، `file` و `strings`.
فایل را برای تحلیل بیشتر فقط به محیط ایزولهٔ تحلیل بدافزار ببرید که در L2-07 ساخته می‌شود (REMnux و FLARE-VM، شبکهٔ جدا، snapshot).
در این فصل فایل یک متن سه‌خطی آزمایشی است.

### 3.7 مرحله 5 : ‏TLS metadata بدون رمزگشایی

‏ClientHello‌ها، با SNI و fingerprint :

```bash
tshark -n -r $P -Y "tls.handshake.type == 1" -T fields -E separator=/t \
       -e ip.src -e tls.handshake.extensions_server_name -e tls.handshake.ja4 | sort | uniq -c | sort -rn | head
```

```text
    115 10.10.10.22	cdn-metrics-sync.test	t12d190800_[hash-b]_[hash-c]
     24 10.10.10.30	telemetry.backup-vendor.example	t13d3111h1_[hash-b]_[hash-c]
     21 10.10.10.21	outlook.office.com	t13d1514h2_[hash-b]_[hash-c]
     19 10.10.10.21	www.bing.com	t13d1514h2_[hash-b]_[hash-c]
     ...
```

درباره‌ٔ `[hash-b]` و `[hash-c]` : این دو بخش SHA-256 کوتاه‌شده‌اند و من در محیط نوشتن نتوانستم آن‌ها را حساب کنم.
یک مقدار ساختگی جای آن‌ها ننوشتم، چون شبیه مقدار واقعی به نظر می‌آید و گمراه می‌کند.
عدد واقعی را tshark روی فایل شما می‌دهد.
بخش `a` دقیق است، چون از ساختار ClientHello که generator می‌سازد مستقیم درمی‌آید.

خواندن جدول :

- ‏`t12d190800` روی WS02 : TLS 1.2، ‏SNI دارد، 19 cipher، 8 extension، **بدون ALPN**. یک client که HTTP/2 پیشنهاد نمی‌دهد و TLS 1.3 نمی‌خواهد. شبیه PowerShell 5.1 با `Tls12` اجباری (Schannel از طریق .NET Framework).
- ‏`t13d1514h2` روی WS01 : TLS 1.3، ‏ALPN اول `h2`. شکل یک مرورگر مدرن.
- ‏`t13d3111h1` روی SRV-LNX01 : TLS 1.3، ‏31 cipher (فهرست بلند OpenSSL)، ‏ALPN ‏`http/1.1`. یک agent روی Linux با libcurl یا OpenSSL.

حالا JA3 را برای همان مرورگر بشمارید :

```bash
tshark -n -r $P -Y "tls.handshake.type == 1 && ip.src == 10.10.10.21" -T fields -e tls.handshake.ja3 | sort -u | wc -l
tshark -n -r $P -Y "tls.handshake.type == 1 && ip.src == 10.10.10.21" -T fields -e tls.handshake.ja4 | sort -u | wc -l
```

- در PCAP ساختگی، اولی تقریباً به تعداد اتصال‌های WS01 است (هر اتصال یک JA3)، دومی 1.
- این همان اثر به‌هم‌ریختن ترتیب extension در Chrome است. یک JA3 blocklist برای مرورگرها بی‌معناست؛ JA4 پایدار می‌ماند.

‏ServerHello و certificate :

```bash
tshark -n -r $P -Y "tls.handshake.type == 2 && ip.src == 10.10.99.5" -T fields \
       -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite | sort | uniq -c
tshark -n -r $P -Y "tls.handshake.type == 11" -T fields -e ip.src -e x509sat.uTF8String -e x509af.utcTime -e x509ce.dNSName | sort | uniq -c
```

```text
    115 0x0303		0xc030
    115 10.10.99.5	cdn-metrics-sync.test,cdn-metrics-sync.test	261214081502Z,271214081502Z	cdn-metrics-sync.test
```

- ‏`tls.handshake.version` برابر `0x0303` و `supported_version` خالی : یعنی واقعاً TLS 1.2. در TLS 1.3 دومی `0x0304` می‌شد.
- ‏`0xc030` : ‏`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`. ‏cipher قوی؛ چیزی دربارهٔ خوب یا بد بودن نمی‌گوید.
- فقط 10.10.99.5 در این فایل certificate فرستاده. همهٔ سرورهای دیگر TLS 1.3 حرف زده‌اند و certificate آن‌ها رمزشده بوده.
- ‏`x509sat.uTF8String` دو بار همان نام : یک بار در Issuer، یک بار در Subject. یعنی **خودامضا**.
- ‏validity از `2026-12-14 08:15:02` تا یک سال بعد. ‏certificate یک روز قبل از شروع beacon ساخته شده.
- ‏SAN همان یک نام.
- اسم این فیلدهای x509 را از مرجع display filter چک نکرده‌ام. اگر ستونی خالی ماند : `tshark -G fields | grep -E 'x509(sat|af|ce)\.'`.

در Wireshark : روی packet ‏Certificate، شاخهٔ `Handshake Protocol: Certificate > Certificates > Certificate > signedCertificate` را باز کنید.
برای ذخیرهٔ certificate : راست‌کلیک روی `Certificate` > Export Packet Bytes، با پسوند `.der`، بعد روی SRV-LNX01 : `openssl x509 -inform der -in cert.der -noout -text`.
(روی certificate ساختگی generator، openssl ساختار را می‌خواند ولی امضا تصادفی است. ‏openssl در `-text` امضا را verify نمی‌کند، پس خطا نباید بدهد.)

### 3.8 مرحله 6 : پیدا کردن beacon از روی فاصلهٔ اتصال‌ها

اول دستی، تا بفهمید عدد از کجا می‌آید.
زمان هر SYN از WS02 به 10.10.99.5:443 :

```bash
tshark -n -r $P -Y "ip.src == 10.10.10.22 && ip.dst == 10.10.99.5 && tcp.dstport == 443 && tcp.flags.syn == 1 && tcp.flags.ack == 0" \
       -T fields -e frame.time_epoch > ws02-syn.txt
wc -l ws02-syn.txt
awk 'NR>1 {printf "%.1f\n", $1-p} {p=$1}' ws02-syn.txt | head -8
awk 'NR>1 {d=$1-p; print int(d/5)*5} {p=$1}' ws02-syn.txt | sort -n | uniq -c
```

```text
115 ws02-syn.txt
54.2
66.9
49.7
71.3
58.8
62.0
52.4
69.1
     10 45
     23 50
     25 55
     24 60
     22 65
     10 70
```

- ‏`tcp.flags.syn == 1 && tcp.flags.ack == 0` : فقط اولین packet هر اتصال جدید. بدون `ack == 0` ‏SYN-ACK سرور هم شمرده می‌شود.
- خط awk اول : فاصلهٔ هر SYN از قبلی.
- خط awk دوم : histogram با سطل‌های 5 ثانیه‌ای. همهٔ فاصله‌ها بین 45 و 75؛ تقریباً یکنواخت در 50 تا 70. این شکل یک sleep ‏60 با jitter حدود 20 درصد است.
- یک انسان این شکل را نمی‌سازد. انسان دسته‌ای کار می‌کند، بعد ده دقیقه هیچ.

حالا برای همهٔ جفت‌ها با script :

```bash
python3 BASE-05-beacon-detect.py --pcap $P --min-conns 10
python3 BASE-05-beacon-detect.py --pcap $P --min-conns 10 --show 2
```

```text
# input: BASE-05-sample-beacon.pcap   capture span: 2.00 h   connections: 590   groups >= 10: 11
# frames: 24117  ipv6 skipped: 0  non-IPv4: 0  DNS unparsed: 0
rank score src             dst                    name                                n median_s    cv jitter%  skew size_disp  first -> last (UTC)
   1  0.97 10.10.10.30     203.0.113.80:443       telemetry.backup-vendor.example    24    300.0  0.00     0.0  0.00      0.88  2026-12-15T09:02:00Z -> 2026-12-15T10:57:00Z
   2  0.94 10.10.10.22     10.10.99.5:443         cdn-metrics-sync.test             115     60.1  0.12    18.3  0.02      0.99  2026-12-15T09:04:31Z -> 2026-12-15T10:59:24Z
   3  0.41 10.10.10.21     203.0.113.10:443       www.bing.com                       19    241.7  1.08    95.0  0.31      0.12  2026-12-15T09:03:17Z -> 2026-12-15T10:52:40Z
   ...

# intervals for rank 2: 10.10.10.22 -> 10.10.99.5:443 (cdn-metrics-sync.test), 114 intervals, min 48.1s max 71.9s
     45.0-50.0   s   10 ################
     50.0-55.0   s   23 #####################################
     55.0-60.0   s   25 ########################################
     60.0-65.0   s   24 ######################################
     65.0-70.0   s   22 ###################################
     70.0-75.0   s   10 ################
```

ستون به ستون :

- ‏`n` : تعداد اتصال. 115 در دو ساعت.
- ‏`median_s` : ‏sleep تخمینی. ‏60.1.
- ‏`cv` : ‏0.12. نزدیک عدد نظری 0.115 برای jitter یکنواخت 20 درصد (بخش 2.9).
- ‏`jitter%` : نصف فاصلهٔ صدک 5 تا 95، به درصد میانه. حدود 18، یعنی jitter واقعی حدود 20.
- ‏`skew` : نزدیک صفر. ‏jitter متقارن.
- ‏`size_disp` : ‏0.99. تقریباً همهٔ جواب‌ها یک اندازه‌اند. آن یک جواب 48 کیلوبایتی در MAD گم می‌شود، و این خوب است : یک outlier امتیاز را خراب نمی‌کند. ولی خودش را جدا پیدا کنید (بخش 4).
- ‏rank 1 با امتیاز بالاتر benign است. ‏script ریتم را رتبه می‌دهد؛ تصمیم با شماست.
- ‏agent ‏Wazuh در جدول نیست، با اینکه هر 10 ثانیه packet می‌فرستد. چون یک اتصال طولانی است و فقط SYN شمرده می‌شود. این محدودیت را در گزارش بنویسید.

همان تحلیل با نام به‌جای IP (برای وقتی که C2 پشت CDN است و IP عوض می‌شود) :

```bash
python3 BASE-05-beacon-detect.py --pcap $P --group name --min-conns 10
```

و ریتم DNS :

```bash
python3 BASE-05-beacon-detect.py --pcap $P --dns --min-conns 8
```

انتظار : `cdn-metrics-sync.test` از 10.10.10.22 با میانه‌ای حدود 330 ثانیه، و `telemetry.backup-vendor.example` از 10.10.10.30 با دقیقاً 300 ثانیه (این agent ‏cache ندارد و هر بار می‌پرسد).
اگر فقط این نما را داشتید، sleep ‏WS02 را اشتباه گزارش می‌کردید.

در Wireshark همین را با چشم ببینید :
Statistics > I/O Graphs، فیلتر `ip.src == 10.10.10.22 && tcp.flags.syn == 1 && tcp.flags.ack == 0`، interval یک ثانیه.
یک شانهٔ منظم از تیرک‌های تک می‌بینید.

### 3.9 مرحله 7 : از شبکه به host

‏PCAP می‌گوید «10.10.10.22».
گزارش باید بگوید «کدام process، با کدام کاربر».
این‌جا Sysmon از BASE-01 به کار می‌آید.

‏rule‌های `BASE-05-wazuh-rules.xml` را روی manager نصب کنید (دستور در هدر فایل).
بدون آن‌ها، Sysmon 3 و 22 در Wazuh معمولاً rule پایه با level پایین دارند و به index ‏alert نمی‌رسند (همان مشکل BASE-01 برای Sysmon 1).
بعد در Wazuh dashboard > Discover، روی `wazuh-alerts-*` :

```text
data.win.system.eventID:22 and data.win.eventdata.queryName:"cdn-metrics-sync.test"
```

```text
data.win.system.eventID:3 and data.win.eventdata.destinationIp:"10.10.99.5" and agent.name:"WS02"
```

نمونهٔ Sysmon 22 روی WS02 (ساختگی) :

```text
Event ID 22 (DnsQuery)            Computer: WS02.corp.internal
UtcTime:      2026-12-15 09:04:12.179
ProcessGuid:  {6a3f1d2e-6f1c-6760-b201-000000000c00}
ProcessId:    6184
QueryName:    cdn-metrics-sync.test
QueryStatus:  0
QueryResults: ::ffff:10.10.99.5;
Image:        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User:         CORP\s.rahimi
```

- ‏`UtcTime` ‏09:04:12.179، چهار میلی‌ثانیه قبل از packet روی sensor. ‏Sysmon لحظهٔ صدا زدن API را ثبت می‌کند. اختلاف چند صد میلی‌ثانیه‌ای عادی است؛ اختلاف چند ثانیه‌ای یعنی ساعت یکی از دو ماشین drift دارد (NTP را در L1-02 چک کنید).
- ‏`QueryResults: ::ffff:10.10.99.5;` : ‏Sysmon آدرس IPv4 را به شکل IPv4-mapped IPv6 می‌نویسد. عجیب نیست.
- ‏`Image` و `User` : جواب سؤال اصلی. ‏powershell.exe با کاربر s.rahimi.
- ‏`ProcessGuid` : کلید pivot به Sysmon 1 همان process.
- ‏Sysmon 22 فقط وقتی هست که process واقعاً lookup کند. اینکه lookup‌هایی که از cache جواب می‌گیرند هم 22 می‌سازند یا نه را مطمئن نیستم؛ در lab تعداد 22 ها را با تعداد query‌های PCAP مقایسه کنید.

نمونهٔ Sysmon 3 :

```text
Event ID 3 (NetworkConnect)       Computer: WS02.corp.internal
UtcTime:          2026-12-15 09:04:31.398
ProcessGuid:      {6a3f1d2e-6f1c-6760-b201-000000000c00}
ProcessId:        6184
Image:            C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
User:             CORP\s.rahimi
Protocol:         tcp
Initiated:        true
SourceIp:         10.10.10.22
SourcePort:       50219
DestinationIp:    10.10.99.5
DestinationPort:  443
```

- همان ProcessGuid و ProcessId : همان process که DNS را پرسید.
- ‏`SourcePort` برابر 50219 : همین پورت را در PCAP پیدا کنید (`tcp.srcport == 50219`). این اتصال host و شبکه را به هم قفل می‌کند.
- این که sysmon-modular اتصال‌های powershell.exe را log می‌کند یا نه به نسخهٔ config بستگی دارد. اگر 3 ندارید، config را چک کنید.

و Sysmon 1 همان process (برای تکمیل زنجیره) :

```text
Event ID 1    UtcTime: 2026-12-15 09:04:09.871   ProcessId: 6184
Image:        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine:  powershell.exe  -NoProfile -ExecutionPolicy Bypass -File C:\Lab\BASE-05-Start-LabBeacon.ps1 -Stager -DurationMinutes 60
ParentImage:  C:\Windows\explorer.exe
User:         CORP\s.rahimi
```

در lab، parent ‏explorer.exe است چون خودتان اجرا کردید.
در حادثهٔ واقعی parent همان چیزی است که دنبالش هستید : WINWORD.EXE، یک mshta.exe، یک scheduled task.
فصل L1-07 همین process tree را کار می‌کند.

### 3.10 مرحله 8 : همان PCAP با Zeek

‏Zeek را روی PCAP اجرا کنید، در یک پوشهٔ خالی، چون log‌ها را در پوشهٔ جاری می‌نویسد :

```bash
mkdir -p ~/cases/C032/zeek && cd ~/cases/C032/zeek
/opt/zeek/bin/zeek -C -r ../BASE-05-sample-beacon.pcap
ls
```

- ‏`-r` : خواندن از فایل.
- ‏`-C` : checksum‌ها را نادیده بگیر. ‏PCAP گرفته‌شده روی خود host با checksum offload checksum غلط دارد و Zeek بدون `-C` آن packet‌ها را کنار می‌گذارد. روی PCAP ساختگی لازم نیست ولی ضرر ندارد.
- انتظار : `conn.log`، `dns.log`، `http.log`، `ssl.log`، `x509.log`، `files.log` و شاید `weird.log`.
- برای خروجی JSON : `zeek -C -r <pcap> LogAscii::use_json=T`.

‏conn.log برای WS02 به مقصد 10.10.99.5 :

```bash
/opt/zeek/bin/zeek-cut -u ts uid id.orig_h id.orig_p id.resp_h id.resp_p service duration orig_bytes resp_bytes conn_state history < conn.log \
  | awk '$5=="10.10.99.5"' | head -3
```

```text
2026-12-15T09:04:12+0000	CbXv1H2kQe9sT0aYf3	10.10.10.22	50214	10.10.99.5	80	http	0.003870	146	383	SF	ShADadfF
2026-12-15T09:04:31+0000	C4kq2X3n9VxqWb1Ae7	10.10.10.22	50219	10.10.99.5	443	ssl	0.009415	498	1571	SF	ShADadFf
2026-12-15T09:05:25+0000	CmP0e8YtW2r6Lk1Vb4	10.10.10.22	50223	10.10.99.5	443	ssl	0.009388	501	1573	SF	ShADadFf
```

- ‏`zeek-cut -u` : زمان را به UTC و ISO تبدیل می‌کند. (فرمت دقیق خروجی `-u` را چک نکرده‌ام؛ اگر فرق داشت، `-d` زمان محلی می‌دهد.)
- ‏`service` : ‏Zeek پروتکل را از محتوا تشخیص داده، نه از پورت.
- ‏`orig_bytes` و `resp_bytes` : بایت payload، بدون header. حدود 500 و 1570 در هر اتصال. ثابت.
- ‏`history` اتصال 80 : `ShADadfF`، اول `f` کوچک یعنی سرور اول FIN فرستاد (HTTP/1.0). اتصال‌های 443 : `ShADadFf`، client اول بست.
- ‏`uid` : کلید رفتن به ssl.log.

‏ssl.log :

```bash
/opt/zeek/bin/zeek-cut -u ts uid id.orig_h id.resp_h version cipher server_name established subject issuer < ssl.log \
  | grep cdn-metrics-sync | head -2
```

```text
2026-12-15T09:04:31+0000	C4kq2X3n9VxqWb1Ae7	10.10.10.22	10.10.99.5	TLSv12	TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384	cdn-metrics-sync.test	T	CN=cdn-metrics-sync.test	CN=cdn-metrics-sync.test
2026-12-15T09:05:25+0000	CmP0e8YtW2r6Lk1Vb4	10.10.10.22	10.10.99.5	TLSv12	TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384	cdn-metrics-sync.test	T	CN=cdn-metrics-sync.test	CN=cdn-metrics-sync.test
```

- ‏`subject` برابر `issuer` : خودامضا، بدون باز کردن هیچ packet.
- ‏`established` برابر `T` : handshake کامل شد.
- برای ردیف‌های TLS 1.3 در همین فایل، `subject` و `issuer` خالی (`-`) هستند.

همان تحلیل beacon روی Zeek :

```bash
python3 ~/BASE-05/BASE-05-beacon-detect.py --zeek-conn conn.log --zeek-ssl ssl.log --min-conns 10
```

جواب باید با 3.8 یکی باشد.
اگر نیست، یکی از دو ابزار اشتباه می‌کند و باید بفهمید کدام.

در Security Onion 2.4 همین log‌ها در رابط SOC (Hunt و Dashboards) هستند.
یک query نمونه برای Hunt :

```text
event.dataset:ssl AND ssl.server_name:"cdn-metrics-sync.test"
```

نام دقیق dataset و فیلدها در index ‏Security Onion را در نسخهٔ خودتان با باز کردن یک event ‏ssl ببینید؛ این شکل را تأیید نکرده‌ام.

### 3.11 ‏Suricata روی PCAP، به‌صورت آفلاین

```bash
mkdir -p /tmp/s5 && suricata -r ~/cases/C032/BASE-05-sample-beacon.pcap -S ~/BASE-05/BASE-05-suricata.rules -l /tmp/s5 -k none
jq -r 'select(.event_type=="alert") | [.timestamp, .src_ip, .dest_ip, .alert.signature_id, .alert.signature] | @tsv' /tmp/s5/eve.json | sort -k4 | uniq -c -f3 | head
```

- ‏`-S` : فقط همین فایل rule (rule‌های دیگر بارگذاری نمی‌شوند).
- ‏`-k none` : checksum چک نشود.
- انتظار روی PCAP ساختگی : 1050001 (DNS)، 1050002 (SNI)، 1050003 و 1050004 و 1050005 (stager)، 1050006 (certificate)، 1050008 (اتصال به segment ‏attacker، یک بار به ازای مبدأ در هر ساعت) و 1050010 (SNI در TLD ‏`.test`، افزوده 5 در بخش 10).
- ‏Suricata را روی SRV-LNX01 نصب نکرده‌ایم. یا نصبش کنید (`sudo apt install suricata`) یا همین را روی sensor اجرا کنید. این آزمون را خودم اجرا نکرده‌ام.

### 3.12 پاک‌سازی

- ‏WS02 : اگر script هنوز اجراست Ctrl+C؛ بعد `Remove-Item $env:TEMP\kb-check.ps1` و `Clear-DnsClientCache`.
- ‏Kali : ‏listener را با Ctrl+C ببندید؛ `rm base05-lab-cert.pem base05-lab-key.pem`.
- ‏DC01 : `.\BASE-05-Setup-BeaconDns.ps1 -Remove`.
- ‏sensor : `sudo rm /tmp/c032-lan.pcap` بعد از کپی و hash.
- ‏Wazuh : ‏rule ‏100500 و 100511 را نگه دارید تا تمرین بعدی؛ بعد حذف کنید. ‏100510 و 100520 عمومی‌اند و می‌مانند.
- یا ساده‌تر : snapshot‌ها را برگردانید.

## 4. سناریوی عملی : چه کسی هر دقیقه زنگ می‌زند؟

### 4.1 صورت مسئله

‏ticket ‏C032، سه‌شنبه 2026-12-15، ساعت 11:10 UTC (14:40 تهران).
سرپرست Tier 2 این را به شما می‌دهد :

> «یک PCAP دوساعته از sensor داریم، 09:00 تا 11:00 UTC.
> هیچ alert مهمی نیامده.
> طبق گزارش یک شریک تجاری، یک کارزار فعال از دامنه‌هایی با نام شبیه CDN و metrics استفاده می‌کند و implant آن هر یکی دو دقیقه check-in می‌کند.
> نام دامنه‌ها را نداریم.
> پیدا کن آیا در شبکهٔ ما hostی با یک دامنهٔ مشکوک در فاصله‌های منظم حرف می‌زند یا نه.
> اگر هست : کدام host، کدام کاربر، کدام process، از کی، و آیا چیزی جابه‌جا شده.»

ورودی‌ها :

- ‏PCAP : ‏`BASE-05-sample-beacon.pcap`، ساخته‌شده با `BASE-05-make-sample-pcap.py` و seed پیش‌فرض (Option C در 3.3). اگر خودتان در lab ‏capture گرفته‌اید، همان فایل را بردارید؛ عددها فرق می‌کنند، منطق نه.
- ‏Wazuh با Sysmon روی WS01، WS02 و DC01 (BASE-01) و rule‌های `BASE-05-wazuh-rules.xml`.
- فهرست دارایی (فرض این سناریو) : روی SRV-LNX01 از چند ماه پیش agent پشتیبان‌گیری یک vendor نصب است که به `telemetry.backup-vendor.example` گزارش می‌دهد. این فرض در lab واقعی شما وجود ندارد و فقط در PCAP ساختگی هست.

### 4.2 الزامات

- ‏host مبدأ، دامنه، IP مقصد و پورت.
- ‏sleep و jitter تخمینی، با عدد و روش اندازه‌گیری.
- اولین و آخرین اتصال دیده‌شده، به UTC و تهران.
- ‏process و کاربر روی host، از روی Sysmon.
- حکم برای سه نامزد اول جدول beacon، با دلیل.
- هر ناهنجاری در اندازهٔ جواب‌ها، با جهت آن (به سمت host یا از host).
- فهرست IOC و یک timeline کوتاه.
- سه پیشنهاد : containment، detection، و دیدپذیری.

قیدها :

- ‏name resolution خاموش. هیچ lookup از ماشین تحلیل به دامنهٔ مشکوک.
- هیچ فایل export‌شده‌ای اجرا یا باز نمی‌شود؛ فقط hash، `file` و `strings`.
- ‏PCAP و همهٔ خروجی‌ها داخل `~/cases/C032` با دسترسی 700. **این داده حساس است.**

### 4.3 راه‌حل

> اگر می‌خواهید خودتان حل کنید، اینجا توقف کنید و فقط با بخش 3 کار کنید.

**قدم 1 : hash و triage یک‌جا** (SRV-LNX01، bash) :

```bash
cd ~/cases/C032
P=BASE-05-sample-beacon.pcap
sha256sum $P | tee $P.sha256
bash ~/BASE-05/BASE-05-tshark-triage.sh $P ~/cases/C032/pcap-triage
ls ~/cases/C032/pcap-triage
```

- خروجی باید فایل‌های `00-capinfos.txt` تا `15-expert.txt` و پوشهٔ `objects-http/` باشد (فهرست کامل در هدر script).
- اول `15-expert.txt` را نگاه کنید. اگر خطای malformed زیاد دارد، PCAP یا generator مشکل دارد و همهٔ عددهای بعدی مشکوک‌اند.

**قدم 2 : دامنه‌هایی که فقط یک host می‌شناسد** :

```bash
cut -f2,3 pcap-triage/04-dns-queries.tsv | sort -u | cut -f2 | sort | uniq -c | awk '$1==1 {print $2}'
```

- ستون 2 و 3 فایل `04-dns-queries.tsv` یعنی client و نام.
- ‏`sort -u` جفت‌های یکتا می‌سازد؛ بعد برای هر نام تعداد client را می‌شمارد.
- ‏`$1==1` : نام‌هایی که فقط یک client پرسیده.

نمونهٔ خروجی (ساختگی) :

```text
cdn-metrics-sync.test
telemetry.backup-vendor.example
```

دو نام، دو نامزد.
در یک شبکهٔ واقعی این فهرست صدها خط دارد و «نادر در کل سازمان» را باید روی چند هفته dns.log بسنجید، نه روی دو ساعت.

**قدم 3 : ریتم** :

```bash
python3 ~/BASE-05/BASE-05-beacon-detect.py --pcap $P --min-conns 10
python3 ~/BASE-05/BASE-05-beacon-detect.py --tshark pcap-triage/14-syn.tsv --min-conns 10
```

- اولی همان جدول بخش 3.8 را می‌دهد، با نام و `size_disp`.
- دومی از فایل SYN‌های tshark می‌خواند. نام و اندازه ندارد (`size_disp` برابر `-`) ولی `n`، `median_s` و `cv` باید با اولی یکی باشند. اگر نیستند، یکی از دو parser اشتباه می‌کند. این دو مسیر مستقل، چک متقابل شماست.

**قدم 4 : حکم برای سه نامزد اول** :

| شاهد | rank 1 : ‏10.10.10.30 به 203.0.113.80 | rank 2 : ‏10.10.10.22 به 10.10.99.5 | rank 3 : ‏10.10.10.21 به 203.0.113.10 |
|---|---|---|---|
| ریتم | ‏300.0 ثانیه، CV ‏0.00 | ‏60.1 ثانیه، CV ‏0.12، jitter حدود 18 درصد | ‏CV ‏1.08 |
| دامنه | نام vendor، در فهرست دارایی | ‏TLD ‏`.test`، شبیه CDN ولی مال هیچ CDN نیست | ‏`www.bing.com` |
| چند host آن را می‌شناسند | یک host، ولی همان hostی که agent رویش نصب است | فقط WS02 | هر دو workstation |
| ‏TLS | ‏TLS 1.3، ‏certificate دیده نمی‌شود، ALPN ‏`http/1.1` | ‏TLS 1.2، **خودامضا**، ساخته‌شده یک روز قبل | ‏TLS 1.3، ‏JA4 مرورگر |
| ‏HTTP ساده قبلش | ندارد | ‏`.ps1` با User-Agent ‏PowerShell | ندارد |
| ‏process روی host | ‏SRV-LNX01 ‏Sysmon ندارد؛ با `ss -tp` یا auditd از BASE-02 تأیید می‌شود | ‏powershell.exe، کاربر s.rahimi (Sysmon 1، 3، 22) | مرورگر |
| حکم | ‏benign true positive : رفتار beacon واقعی است، نرم‌افزار مجاز است | ‏**true positive** (در lab : شبیه‌سازی) | ‏false positive برای «beacon» : ریتم نامنظم انسانی |

جملهٔ کلیدی گزارش برای rank 1 :
«ریتم beacon دارد، ولی مقصد، نرم‌افزار و سابقه شناخته‌شده است؛ مالک سیستم آن را تأیید کرد.»
بدون تأیید مالک، این ردیف «احتمالاً benign» است، نه «benign».

**قدم 5 : آیا چیزی جابه‌جا شده؟**
بایت‌های جواب سرور را برای هر اتصال جمع بزنید و بزرگ‌ها را جدا کنید :

```bash
tshark -n -r $P -Y "ip.src == 10.10.99.5 && tcp.srcport == 443" -T fields -e tcp.stream -e tcp.len \
  | awk '{b[$1]+=$2} END {for (s in b) if (b[s] > 10000) print s, b[s]}'
```

- ‏`tcp.len` : طول payload هر segment، بدون header.
- ‏awk آن را به ازای `tcp.stream` جمع می‌زند و stream‌های بالای 10 کیلوبایت را چاپ می‌کند.
- همین را برای جهت مخالف (`ip.src == 10.10.10.22 && tcp.dstport == 443`) هم اجرا کنید. جواب بزرگ از سرور یعنی **tasking یا دانلود** (به سمت host)؛ درخواست بزرگ از host یعنی **احتمال exfiltration**.

نمونهٔ خروجی (ساختگی) :

```text
412 50634
```

زمان همان stream :

```bash
tshark -n -r $P -Y "tcp.stream == 412 && tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e frame.time_epoch -e tcp.srcport
```

```text
1797329512.338417	61877
```

- ‏`1797329512` یعنی `2026-12-15 10:11:52 UTC` (13:41:52 تهران). تبدیل : `date -u -d @1797329512`.
- یک جواب حدود 50 کیلوبایتی، وسط صدها جواب حدود 1.5 کیلوبایتی (با certificate و handshake).
- جهت : از سرور به WS02. یعنی WS02 چیزی دریافت کرده، نه فرستاده. این با T1105 (Ingress Tool Transfer) روی کانال C2 جور است، نه با T1041.
- بعد از آن، ریتم همان 60 ثانیه ادامه دارد. یعنی implant از کار نیفتاده.
- قدم بعدی روی host : هر Sysmon 1، 11 یا 3 روی WS02 بین 10:11:52 و 10:13:00. در lab چیزی پیدا نمی‌کنید، چون listener فقط padding تصادفی می‌فرستد. در حادثهٔ واقعی این همان دقیقه‌ای است که باید ببینید چه process یا فایلی ساخته شد.
- شمارهٔ stream و پورت مبدأ در فایل شما فرق دارد. هر دو را از خروجی خودتان بنویسید.

با Zeek همین سریع‌تر است :

```bash
/opt/zeek/bin/zeek-cut -u ts uid id.orig_h id.orig_p id.resp_h orig_bytes resp_bytes < zeek/conn.log \
  | awk '$5=="10.10.99.5" && ($6 > 10000 || $7 > 10000)'
```

**قدم 6 : از شبکه به host** : همان query‌های Wazuh در 3.9.
جواب : ‏`powershell.exe`، PID ‏6184، کاربر `CORP\s.rahimi`، parent ‏`explorer.exe` (در lab).
پورت مبدأ اولین اتصال TLS در Sysmon 3 (50219) با PCAP یکی است.

**قدم 7 : timeline** :

| UTC | تهران | منبع | رویداد |
|---|---|---|---|
| 09:04:09.871 | 12:34:09 | ‏Sysmon 1، WS02 | ‏powershell.exe با PID 6184، کاربر s.rahimi |
| 09:04:12.179 | 12:34:12 | ‏Sysmon 22، WS02 | ‏lookup ‏`cdn-metrics-sync.test` |
| 09:04:12.183 | 12:34:12 | ‏PCAP | ‏query به DC01، جواب 10.10.99.5 با TTL ‏300 |
| 09:04:12.187 | 12:34:12 | ‏PCAP، stream 37 | ‏`GET /update/kb-check.ps1` روی HTTP، User-Agent ‏PowerShell 5.1 |
| 09:04:31.398 | 12:34:31 | ‏Sysmon 3، WS02 | اتصال به 10.10.99.5:443 از پورت 50219 |
| 09:04:31 | 12:34:31 | ‏PCAP، Zeek ssl.log | اولین TLS 1.2 با SNI همان دامنه و certificate خودامضا |
| 10:11:52 | 13:41:52 | ‏PCAP | جواب حدود 50 کیلوبایتی به WS02 |
| 10:59:24 | 14:29:24 | ‏PCAP | آخرین اتصال در PCAP؛ capture در 10:59:59 تمام شد، پس beacon احتمالاً هنوز فعال است |

**قدم 8 : IOC‌ها** :

| نوع | مقدار | اعتبار |
|---|---|---|
| دامنه | ‏`cdn-metrics-sync.test` | بالا |
| ‏IP | ‏10.10.99.5، پورت 80 و 443 | بالا در این case؛ IP مهاجم واقعی زود عوض می‌شود |
| ‏URI | ‏`/update/kb-check.ps1` | متوسط |
| ‏certificate | ‏`CN=cdn-metrics-sync.test`، خودامضا، notBefore ‏2026-12-14 08:15:02Z | بالا؛ hash ‏certificate را از `x509.log` یا Wireshark بنویسید |
| ‏JA4 | بخش a برابر `t12d190800`؛ b و c از خروجی خودتان | پایین به‌تنهایی؛ مال همهٔ PowerShell 5.1‌هاست |
| فایل | ‏`kb-check.ps1`، SHA-256 از `objects-http.sha256` | بالا برای همین case |
| ‏User-Agent | ‏`WindowsPowerShell/5.1.26100.4202` | پایین؛ admin‌ها هم دارند |

**قدم 9 : پیشنهادها** :

- ‏**containment، هماهنگ و در یک لحظه** : ‏isolate کردن WS02، بستن 10.10.99.5 روی MikroTik، و sinkhole دامنه روی DC01. قبل از آن scope : در Wazuh و dns.log ‏Security Onion برای 30 روز گذشته بگردید چه hostهای دیگری این دامنه یا IP را دیده‌اند (بخش 6.6).
- نمونهٔ rule روی MikroTik (RouterOS 7، terminal) : `/ip firewall filter add chain=forward src-address=10.10.10.0/24 dst-address=10.10.99.5 action=drop comment="C032 block C2" place-before=0`. تأیید : `/ip firewall filter print stats where comment~"C032"` و بالا رفتن شمارندهٔ packet.
- ‏**detection** : rule ‏100520 (تکرار اتصال PowerShell) و Suricata 1050004 و 1050005 را به‌عنوان hunting نگه دارید؛ یک job روزانهٔ `BASE-05-beacon-detect.py` روی conn.log روز قبل (افزوده 3 در بخش 10).
- ‏**دیدپذیری** : ‏sensor باید ترافیک client به DC01 را ببیند؛ DNS Analytical log روی DC01 یا Sysmon 22 روی همهٔ clientها؛ و PCAP سازمان دست‌کم چند روز نگه داشته شود.

حکم نهایی : ‏**true positive**. یک PowerShell روی WS02 با کاربر s.rahimi، یک script را با HTTP ساده گرفته و از 09:04:31 UTC هر حدود 60 ثانیه با jitter حدود 20 درصد روی TLS 1.2 به `cdn-metrics-sync.test` (10.10.99.5) check-in می‌کند. در 10:11:52 یک payload حدود 50 کیلوبایتی دریافت کرده. ‏ATT&CK : T1059.001، T1105، T1071.001، T1573.002.

### 4.4 تأیید

- ‏ground truth : پایین علامت `SCENARIO GROUND TRUTH` در `BASE-05-make-sample-pcap.py` نوشته شده : host ‏WS02، ‏sleep ‏60، jitter ‏±20 درصد، جواب بزرگ در check-in شمارهٔ 68، certificate با notBefore ‏`261214081502Z`. جواب خودتان را با آن مقایسه کنید.
- عددهای این فصل (115 اتصال، میانه 60.1، CV ‏0.12، stream 412 و زمان 10:11:52) **هنگام نوشتن ساخته شده‌اند**، نه با اجرای script. خروجی واقعی روی seed پیش‌فرض کمی فرق دارد. اگر فرق زیاد است (مثلاً rank 2 اصلاً بالای جدول نیست)، یکی از دو script باگ دارد.
- سلامت PCAP : در Wireshark فیلتر `_ws.malformed || _ws.expert.severity == error` باید صفر packet بدهد.
- چک متقابل : خروجی `--pcap`، `--tshark` و `--zeek-conn` روی همان فایل باید برای WS02 تعداد و میانهٔ یکسان بدهند.
- ‏DNS : با `--dns` میانهٔ WS02 حدود 300 تا 370 ثانیه، نه 60. اگر 60 دیدید، generator کش DNS را درست شبیه‌سازی نکرده.
- ‏Suricata (اختیاری) : 3.11 را اجرا کنید؛ 1050001 تا 1050006، 1050008 و 1050010 باید آتش کنند و 1050007 کامنت است.
- خود-ارزیابی : اگر بدون نگاه به این بخش، rank 1 را benign و rank 2 را true positive اعلام کردید و جواب بزرگ را «به سمت host» تشخیص دادید، سناریو را حل کرده‌اید.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**name resolution روشن** : روی PCAP مشتری هر IP یک PTR lookup واقعی می‌شود. هم داده نشت می‌کند، هم سرور DNS مهاجم می‌فهمد کسی دارد نگاهش می‌کند. در tshark همیشه `-n`.
- ‏**lookup دامنهٔ مشکوک از ماشین تحلیل** : `nslookup` یا باز کردن دامنه در مرورگر، query را به name server خود مهاجم می‌رساند. اطلاعات را از PCAP، passive DNS یا threat intel بگیرید، نه از lookup زنده.
- ‏**آپلود فایل مشتری به سرویس عمومی** : فایل export‌شده را به sandbox عمومی نفرستید. فقط hash را جست‌وجو کنید. فایل ممکن است دادهٔ مشتری داشته باشد، و مهاجم آپلود نمونه‌اش را دنبال می‌کند.
- ‏**capture filter تنگ** : ‏`port 443` یعنی DNS، HTTP ساده و stager را از دست داده‌اید. محدود کردن را با display filter انجام دهید.
- ‏**snaplen کوتاه** : ‏pktmon بدون `--pkt-size 0` فقط 128 بایت اول را نگه می‌دارد. ‏ClientHello و certificate نصفه می‌شوند و SNI و JA4 خالی می‌آیند.
- ‏**checksum قرمز را حمله دیدن** : ‏capture روی خود host با checksum offload، روی packet‌های خروجی checksum غلط نشان می‌دهد. این خطای capture است. در Zeek از `-C` و در Suricata از `-k none` استفاده کنید.
- ‏**timezone قاطی** : زمان Wireshark به‌طور پیش‌فرض زمان محلی ماشین تحلیل است، Sysmon ‏`UtcTime` است و Wazuh dashboard زمان مرورگر را نشان می‌دهد. یک timeline با سه timezone یعنی ترتیب غلط. همه را UTC کنید و تهران را فقط در ستون جدا بنویسید.
- ‏**شمردن `tls.record.version`** : ‏TLS 1.3 در record layer ‏`0x0301` یا `0x0303` می‌نویسد. نسخهٔ واقعی از `supported_versions` در ServerHello می‌آید (2.6).
- ‏**خودامضا یعنی بدافزار** : نیمی از appliance‌های داخلی خودامضا هستند. شرط مهم : خودامضا، مقصد بیرونی، process غیرمرورگر، دامنهٔ نادر. همه با هم.
- ‏**blocklist بر اساس JA3 برای مرورگر** : با به‌هم‌ریختن ترتیب extension در Chrome بی‌فایده است. برای JA4 هم : هیچ‌وقت به‌تنهایی block نکنید (2.8).
- ‏**ریتم DNS را sleep گزارش کردن** : ‏cache و TTL ریتم DNS را می‌سازند، نه implant (3.5).
- ‏**sensor فقط روی uplink** : همهٔ DNS‌ها از DC01 می‌آیند و نمی‌دانید کدام client پرسیده (2.4).
- ‏**«beacon پیدا نشد» بدون گفتن محدودیت** : تحلیل شروع اتصال، اتصال‌های طولانی را نمی‌بیند؛ sleep چندساعته در PCAP دوساعته دیده نمی‌شود. در گزارش بنویسید چه چیزی را **نمی‌توانستید** ببینید.
- ‏**باز کردن PCAP بزرگ در Wireshark** : یک PCAP چندگیگابایتی Wireshark را از کار می‌اندازد. اول با tshark و `-Y` یا با `editcap` تکه کنید. ‏`editcap -c 100000 big.pcap part.pcap` فایل را به تکه‌های صدهزار packetی می‌شکند؛ برای برش زمانی `editcap -A` و `-B` هست (فرمت دقیق زمانشان را در `editcap --help` نسخهٔ خودتان ببینید).
- ‏**نگه‌داری PCAP در sensor** : ‏Security Onion PCAP را چرخشی پاک می‌کند. اگر PCAP یک اتصال را برای پرونده لازم دارید، همان روز export کنید و hash بگیرید. فردا ممکن است نباشد.
- ‏**PCAP در Security Onion 2.4** : در نسخه‌های آخر 2.4، Stenographer کنار گذاشته می‌شود و Suricata PCAP جایش را می‌گیرد. مسیر و رابط دریافت PCAP را در نسخهٔ خودتان چک کنید.

## 6. نکته‌های senior در برابر junior

### 6.1 منظم‌ترین، مشکوک‌ترین نیست

- ‏**موقعیت** : یک جدول beacon دارید. ردیف اول CV برابر 0.00 دارد، دقیقاً هر 300 ثانیه.
- ‏**junior** : همان ردیف اول را escalate می‌کند. «از این منظم‌تر نمی‌شود.»
- ‏**senior** : می‌داند نرم‌افزار مجاز (backup، آنتی‌ویروس، NTP، agent ‏SIEM) معمولاً منظم‌تر از بدافزار است، چون jitter ندارد. ردیف‌ها را با context مرتب می‌کند : مقصد در سازمان نادر است؟ دامنه چند روزه است؟ certificate چیست؟ process چیست؟ ‏jitter حدود 10 تا 30 درصد با sleep کوتاه برایش جالب‌تر از metronome است.
- ‏**درس** : ریتم نامزد می‌سازد، context حکم می‌دهد.

### 6.2 ریتم DNS ریتم implant نیست

- ‏**موقعیت** : فقط dns.log یا log فایروال دارید. یک host هر حدود پنج دقیقه یک دامنهٔ عجیب را می‌پرسد.
- ‏**junior** : گزارش می‌کند «beacon با sleep پنج دقیقه» و rule را با آستانهٔ پنج دقیقه می‌نویسد.
- ‏**senior** : ‏TTL رکورد را نگاه می‌کند. اگر TTL ‏300 است، فاصلهٔ query‌ها فقط می‌گوید beacon **حداقل** هر 300 ثانیه کار می‌کند. ‏sleep واقعی را از شروع اتصال‌ها (SYN، conn.log) یا Sysmon 3 می‌گیرد.
- ‏**درس** : از DNS فقط «کی شروع شد و به کجا» را بخوانید؛ ریتم را از اتصال‌ها.

### 6.3 «DC01 دامنهٔ C2 را می‌پرسد»

- ‏**موقعیت** : فایروال یا sensor روی uplink نشان می‌دهد DC01 هر چند دقیقه یک دامنهٔ مشکوک را resolve می‌کند.
- ‏**junior** : ‏DC01 را compromised اعلام می‌کند و پیشنهاد قطع DC را می‌دهد.
- ‏**senior** : یادش هست DC01 ‏recursive resolver کل دامنه است. ‏query مال یک client است. سراغ DNS Analytical log روی DC01، Sysmon 22 روی clientها یا sensor بین clientها و DC می‌رود تا client واقعی را پیدا کند.
- ‏**درس** : قبل از متهم کردن یک سرور، بپرسید آیا آن سرور فقط واسطه است.

### 6.4 ‏JA4 اثر انگشت کتابخانه است، نه بدافزار

- ‏**موقعیت** : ‏JA4 کانال C2 را پیدا کرده‌اید و می‌خواهید آن را در همهٔ sensor‌ها block یا alert کنید.
- ‏**junior** : یک rule روی همان JA4 به‌تنهایی می‌نویسد. فردا صدها alert از script‌های admin و ابزار مدیریتی می‌آید، چون PowerShell 5.1 روی همهٔ ماشین‌ها همان JA4 را دارد.
- ‏**senior** : اول می‌پرسد «این JA4 کجاهای دیگر دیده شده؟». اگر روی همهٔ fleet هست، آن را فقط با شرط مقصد (دامنه یا IP نادر، certificate خودامضا) ترکیب می‌کند. ‏JA4 را ابزار pivot می‌بیند.
- ‏**درس** : ‏fingerprint به‌تنهایی یعنی «چه نرم‌افزاری»، نه «چه نیتی».

### 6.5 ‏beaconی که شروع اتصال ندارد

- ‏**موقعیت** : ابزار تحلیل ریتم روی 24 ساعت conn.log هیچ نامزد جدی‌ای نمی‌دهد.
- ‏**junior** : می‌نویسد «هیچ beaconی وجود ندارد».
- ‏**senior** : می‌داند تحلیل فاصله فقط شروع اتصال‌ها را می‌بیند. اتصال‌هایی با `duration` بیش از یک ساعت را جدا فهرست می‌کند (همان کاری که agent ‏Wazuh روی 1514 می‌کند و implant‌های WebSocket هم می‌کنند)، و ‏sleep‌های طولانی را با داده‌ٔ چندروزه می‌سنجد. در گزارش می‌نویسد چه بازه و چه نوع beaconی را پوشش داده.
- ‏**درس** : «پیدا نشد» بدون «چه چیزی را نمی‌توانستم ببینم» جملهٔ کاملی نیست.

### 6.6 ‏block فوری، scope گم‌شده

- ‏**موقعیت** : ساعت 11:15 یک beacon تأییدشده روی WS02 دارید.
- ‏**junior** : همان لحظه IP را روی MikroTik می‌بندد و ticket را می‌بندد.
- ‏**senior** : اول چند دقیقه scope می‌گیرد : کدام hostهای دیگر در 30 روز گذشته این دامنه، IP، certificate یا JA4+مقصد را دیده‌اند؟ ‏PCAP کانال را export می‌کند. بعد isolate، block و sinkhole را **هم‌زمان** انجام می‌دهد. مهاجمی که می‌بیند یک کانال قطع شد، روی hostهای دیگر به دامنهٔ پشتیبان می‌رود یا ابزارش را عوض می‌کند. استثنا : اگر داده در حال خروج است یا علامت ransomware هست، اول قطع می‌کند و scope را بعد می‌گیرد.
- ‏**درس** : ‏containment یک حرکت هماهنگ است، نه یک واکنش.

### 6.7 «فقط یک nslookup زدم»

- ‏**موقعیت** : در ticket یک دامنهٔ ناشناخته است. analyst می‌خواهد بداند هنوز resolve می‌شود یا نه.
- ‏**junior** : از laptop کاری یا ماشین تحلیل `nslookup` می‌زند و دامنه را در مرورگر باز می‌کند.
- ‏**senior** : می‌داند name server آن دامنه مال مهاجم است و هر query را log می‌کند؛ query از IP سازمان یعنی «پیدایت کردیم». از passive DNS، threat intel یا یک ماشین تحلیل با اینترنت جدا و بی‌نام استفاده می‌کند، و این کار را در case log می‌نویسد.
- ‏**درس** : در تحقیق، شما هم ترافیک می‌سازید؛ ترافیکتان را مثل ترافیک مهاجم کنترل کنید.

## 7. خلاصهٔ دستورها و query‌ها

همهٔ دستورهای tshark، Zeek و Suricata روی SRV-LNX01 در bash اجرا می‌شوند، با `P=BASE-05-sample-beacon.pcap` در `~/cases/C032`، مگر اینکه جای دیگری گفته شده باشد.

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ‏`capinfos` | ‏Wireshark CLI | مدت، اولین و آخرین packet، تعداد | ‏`capinfos -a -e -u -c -s $P` |
| ‏`-z io,phs` | ‏tshark | سهم هر پروتکل | ‏`tshark -n -r $P -q -z io,phs` |
| ‏`-z conv,ip` | ‏tshark | چه کسی با چه کسی، چقدر | ‏`tshark -n -r $P -q -z conv,ip` |
| ‏stacking ‏DNS | ‏tshark | نام‌ها به ترتیب تعداد | ‏`tshark -n -r $P -Y "dns.flags.response == 0" -T fields -e dns.qry.name \| sort \| uniq -c \| sort -rn` |
| جواب DNS با TTL | ‏tshark | ‏IP و TTL یک نام | ‏`tshark -n -r $P -Y 'dns.qry.name == "cdn-metrics-sync.test" && dns.flags.response == 1' -T fields -e ip.dst -e dns.a -e dns.resp.ttl` |
| درخواست‌های HTTP | ‏tshark | ‏host، URI، User-Agent | ‏`tshark -n -r $P -Y "http.request" -T fields -e ip.src -e http.host -e http.request.uri -e http.user_agent` |
| ‏User-Agent ‏PowerShell | ‏display filter | ‏HTTP از PowerShell 5.1 | ‏`http.user_agent contains "WindowsPowerShell"` |
| ‏follow stream | ‏tshark | کل گفت‌وگوی یک اتصال | ‏`tshark -n -r $P -q -z follow,tcp,ascii,37` |
| ‏export objects | ‏tshark | فایل‌های HTTP | ‏`tshark -n -r $P -q --export-objects http,$HOME/cases/C032/objects-http` |
| ‏ClientHello با SNI و JA4 | ‏tshark | ‏metadata ‏TLS | ‏`tshark -n -r $P -Y "tls.handshake.type == 1" -T fields -e ip.src -e tls.handshake.extensions_server_name -e tls.handshake.ja4` |
| نسخهٔ واقعی TLS | ‏tshark | ‏ServerHello | ‏`tshark -n -r $P -Y "tls.handshake.type == 2" -T fields -e ip.src -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite` |
| ‏certificate | ‏tshark | ‏subject، validity، SAN در TLS 1.2 | ‏`tshark -n -r $P -Y "tls.handshake.type == 11" -T fields -e ip.src -e x509sat.uTF8String -e x509af.utcTime -e x509ce.dNSName` |
| ‏SYN‌های یک جفت | ‏tshark + awk | فاصلهٔ اتصال‌ها | ‏`tshark -n -r $P -Y "ip.src == 10.10.10.22 && ip.dst == 10.10.99.5 && tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e frame.time_epoch` |
| بایت جواب به ازای stream | ‏tshark + awk | جواب بزرگ (tasking) | ‏`tshark -n -r $P -Y "ip.src == 10.10.99.5" -T fields -e tcp.stream -e tcp.len \| awk '{b[$1]+=$2} END {for (s in b) print s, b[s]}'` |
| ‏triage کامل | ‏`BASE-05-tshark-triage.sh` | همهٔ نماها در یک اجرا | ‏`bash BASE-05-tshark-triage.sh $P ~/cases/C032/pcap-triage` |
| ‏beacon از PCAP | ‏`BASE-05-beacon-detect.py` | رتبه‌بندی ریتم | ‏`python3 BASE-05-beacon-detect.py --pcap $P --min-conns 10 --show 2` |
| ‏beacon از Zeek | ‏`BASE-05-beacon-detect.py` | همان، روی conn.log | ‏`python3 BASE-05-beacon-detect.py --zeek-conn conn.log --zeek-ssl ssl.log --min-conns 10` |
| ‏hunt روزانه | ‏`BASE-05-daily-beacon-hunt.sh` | ‏beacon و اتصال‌های طولانی یک روز | ‏`./BASE-05-daily-beacon-hunt.sh ~/cases/C032/zeek ~/hunts/beacon 10` |
| ‏Zeek روی PCAP | ‏Zeek | ساخت log | ‏`/opt/zeek/bin/zeek -C -r ../$P` |
| ‏conn.log | ‏zeek-cut | اتصال‌ها با بایت و state | ‏`zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes conn_state history < conn.log` |
| اتصال طولانی | ‏zeek-cut + awk | نقطهٔ کور تحلیل ریتم | ‏`zeek-cut id.orig_h id.resp_h id.resp_p duration < conn.log \| awk '$4 > 3600'` |
| ‏ssl.log | ‏zeek-cut | ‏SNI و خودامضا | ‏`zeek-cut -u ts id.orig_h server_name version subject issuer < ssl.log \| awk -F'\t' '$5 == $6 && $5 != "-"'` |
| ‏Suricata آفلاین | ‏Suricata | تست rule روی PCAP | ‏`suricata -r $P -S BASE-05-suricata.rules -l /tmp/s5 -k none` |
| ‏Sysmon 22 | ‏Wazuh Discover | کدام process دامنه را پرسید | ‏`data.win.system.eventID:22 and data.win.eventdata.queryName:"cdn-metrics-sync.test"` |
| ‏Sysmon 3 | ‏Wazuh Discover | کدام process وصل شد | ‏`data.win.system.eventID:3 and data.win.eventdata.destinationIp:"10.10.99.5"` |
| ‏Hunt در SO | ‏Security Onion | ‏ssl از روی SNI | ‏`event.dataset:ssl AND ssl.server_name:"cdn-metrics-sync.test"` |
| ‏capture روی Windows | ‏pktmon (WS02، elevated) | ‏capture بدون نصب ابزار | ‏`pktmon start --capture --pkt-size 0 --file-name C:\IR\C032\ws02.etl` |
| ‏block روی MikroTik | ‏RouterOS terminal | ‏containment | ‏`/ip firewall filter add chain=forward src-address=10.10.10.0/24 dst-address=10.10.99.5 action=drop comment="C032 block C2" place-before=0` |

تأیید عمومی : هر دستور tshark که خروجی خالی داد، اول فیلد را با `tshark -G fields | grep <field>` چک کنید. خالی بودن خروجی می‌تواند یعنی «نیست» یا «نام فیلد غلط است».

## 8. سؤال‌های آزمون

جواب‌ها در «کلید جواب آزمون» در انتهای فصل هستند.

**سؤال 1 (چندگزینه‌ای)** : در tshark، کدام گزینه capture filter با زبان BPF می‌گیرد؟
الف) `-Y` ب) `-f` ج) `-R` د) `-z`

**سؤال 2 (چندگزینه‌ای)** : در Wireshark 4.6، فیلتر `ip.addr != 10.10.10.50` چه packet‌هایی را نشان می‌دهد؟
الف) همهٔ packet‌ها، چون یکی از دو آدرس همیشه نابرابر است
ب) ‏packet‌هایی که نه مبدأشان 10.10.10.50 است نه مقصدشان
ج) فقط packet‌هایی که مبدأشان 10.10.10.50 نیست
د) خطای نحوی می‌دهد

**سؤال 3 (چندگزینه‌ای)** : در یک اتصال TLS 1.3 بدون ECH و بدون کلید، کدام یک را **نمی‌بینید**؟
الف) ‏SNI ب) ‏ALPN ج) ‏certificate سرور د) ‏cipher انتخاب‌شده

**سؤال 4 (چندگزینه‌ای)** : بخش a در JA4 برابر `t13i0310h2` است. کدام درست است؟
الف) ‏TLS 1.3 روی QUIC، با SNI
ب) ‏TLS 1.3 روی TCP، بدون SNI (اتصال به IP)، 3 cipher، 10 extension، ALPN ‏h2
ج) ‏TLS 1.0، ‏13 cipher
د) ‏TLS 1.3، ‏SNI دارد، ALPN ندارد

**سؤال 5 (چندگزینه‌ای)** : در Zeek conn.log ‏`conn_state` برابر `S0` و `history` برابر `S` یعنی :
الف) اتصال کامل و عادی
ب) ‏SYN فرستاده شد و هیچ جوابی نیامد
ج) سرور با RST رد کرد
د) ‏capture وسط اتصال شروع شد

**سؤال 6 (چندگزینه‌ای)** : چرا یک blocklist بر اساس JA3 برای ترافیک Chrome کار نمی‌کند؟
الف) ‏Chrome از TLS استفاده نمی‌کند
ب) ‏Chrome ترتیب extension‌ها را در هر اتصال به‌هم می‌ریزد و JA3 به ترتیب حساس است
ج) ‏JA3 فقط برای ServerHello است
د) ‏Chrome همیشه ECH دارد

**سؤال 7 (کوتاه)** : دو دلیل بیاورید که روی PCAP مشتری tshark را همیشه با `-n` اجرا می‌کنید.

**سؤال 8 (کوتاه، مصاحبه‌ای)** : در PCAP این فصل، query‌های DNS برای `cdn-metrics-sync.test` حدود هر پنج دقیقه است ولی اتصال‌های TLS هر حدود یک دقیقه. چرا؟ اگر فقط DNS داشتید، چه اشتباهی در گزارش می‌کردید؟

**سؤال 9 (کوتاه)** : یک implant با sleep ‏120 ثانیه و jitter یکنواخت ±30 درصد کار می‌کند. ‏CV نظری فاصله‌ها حدوداً چقدر است؟ محاسبه را بنویسید.

**سؤال 10 (کوتاه)** : در Zeek با کدام فیلد از یک ردیف conn.log به ردیف ssl.log همان اتصال می‌روید؟ جزئیات کامل certificate در کدام log است؟

**سؤال 11 (نوشتن query)** : یک دستور tshark بنویسید که همهٔ ClientHello‌هایی را که SNI آن‌ها به `.test` ختم می‌شود، با IP مبدأ و SNI، فهرست کند.

**سؤال 12 (نوشتن query)** : یک display filter بنویسید که همهٔ اتصال‌های جدید TCP از WS02 به هر مقصدی **بیرون** از 10.10.10.0/24 را نشان دهد.

**سؤال 13 (نوشتن rule)** : یک rule ‏Suricata بنویسید که هر SNI ختم‌شده به `.test` از `$HOME_NET` را alert کند. از sid ‏1050010 استفاده کنید.

**سؤال 14 (نوشتن query)** : با zeek-cut و awk اتصال‌های TCP طولانی‌تر از یک ساعت را از conn.log بیرون بکشید. چرا این query مکمل تحلیل ریتم است؟

**سؤال 15 (خواندن log)** : این ردیف‌ها در conn.log هستند (ساختگی). چه می‌بینید و قدم بعدی چیست؟

```text
2026-12-15T09:20:01+0000	CaA1	10.10.10.21	51022	198.51.100.77	8443	-	3.004	0	0	S0	S
2026-12-15T09:22:01+0000	CaA2	10.10.10.21	51040	198.51.100.77	8443	-	3.002	0	0	S0	S
2026-12-15T09:24:02+0000	CaA3	10.10.10.21	51057	198.51.100.77	8443	-	3.003	0	0	S0	S
```

**سؤال 16 (خواندن log)** : این ردیف ssl.log (ساختگی) را بخوانید. چه چیزهایی جلب توجه می‌کند و چه چیزی را **نمی‌توانید** از آن نتیجه بگیرید؟

```text
2026-12-15T10:02:14+0000	CzQ9	10.10.10.22	198.51.100.90	TLSv12	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256	-	T	CN=localhost,O=Internet Widgits Pty Ltd,ST=Some-State,C=AU	CN=localhost,O=Internet Widgits Pty Ltd,ST=Some-State,C=AU
```

ستون‌ها : `ts uid id.orig_h id.resp_h version cipher server_name established subject issuer`.

**سؤال 17 (خواندن log)** : این تکه از follow stream (ساختگی) را بخوانید. چه چیزی غلط است؟

```text
GET /images/logo.png HTTP/1.1
Host: 198.51.100.41
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)

	HTTP/1.1 200 OK
	Content-Type: image/png
	Content-Length: 73802

	MZ..............@...............
```

**سؤال 18 (سناریو، مصاحبه‌ای)** : تیم شبکه از log فایروال می‌گوید «DC01 هر پنج دقیقه `update-telemetry-cdn.example` را resolve می‌کند؛ دامنه دو روز پیش ثبت شده». مدیر می‌خواهد DC01 را از شبکه جدا کند. شما چه می‌کنید؟

**سؤال 19 (سناریو)** : rule ‏100520 در Wazuh برای WS01 آتش کرده : پانزده اتصال PowerShell به 203.0.113.140 در 30 دقیقه. قدم‌به‌قدم بگویید چطور به حکم می‌رسید، و دو حکم ممکن متفاوت را با شاهدی که هر کدام را ثابت می‌کند بنویسید.

**سؤال 20 (مصاحبه‌ای)** : ابزار beacon شما یک host را با CV برابر 0.00 و فاصلهٔ دقیق 300 ثانیه بالای جدول گذاشته. آن را escalate می‌کنید؟ جواب کامل بدهید.

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل هستند.

1. ‏**[L1]** یک alert ‏Suricata برای یک host داخلی دارید. چطور از alert به PCAP همان اتصال می‌رسید و اول در آن چه چیزی را نگاه می‌کنید؟
2. ‏**[L1]** فرق capture filter و display filter چیست؟ کی کدام را استفاده می‌کنید؟
3. ‏**[L1]** وقتی ترافیک رمزشده است، بدون رمزگشایی چه چیزهایی از یک اتصال HTTPS می‌فهمید؟
4. ‏**[L2]** ‏walk me through : چطور در یک شبکه beacon پیدا می‌کنید؟ (جواب «فاصلهٔ منظم را پیدا می‌کنم» ناقص است.)
5. ‏**[L2]** ‏JA3 و JA4 چه هستند؟ در SOC چه کاری با آن‌ها می‌کنید و چه کاری نمی‌کنید؟
6. ‏**[L2]** ‏Zeek و Suricata هر دو روی sensor هستند. هر کدام به چه درد analyst می‌خورد؟ چرا هر دو؟
7. ‏**[L2]** یک فایل از یک PCAP بیرون کشیده‌اید. قدم‌به‌قدم چه کار می‌کنید؟ چه کاری را نمی‌کنید؟
8. ‏**[L2]** ‏TLS 1.3 و ECH برای تحلیل شبکه چه چیزی را عوض کرده‌اند؟ SOC چطور خودش را تطبیق می‌دهد؟
9. ‏**[L2]** اولین چیزی که در یک PCAP جدید چک می‌کنید چیست؟ (جواب «Wireshark را باز می‌کنم» کافی نیست.)
10. ‏**[L3]** برای مشتری‌ای که فقط NetFlow از روتر و log فایروال دارد، یک برنامهٔ دیدپذیری شبکه طراحی کنید. چه چیزی، کجا، با چه بودجه‌ای و چه trade-offی؟
11. ‏**[L3]** یک detection برای beacon طراحی کنید که در SIEM اجرا شود و false positive آن قابل مدیریت باشد.
12. ‏**[L3]** یک beacon تأییدشده پیدا کرده‌اید. ‏containment را چطور و به چه ترتیبی انجام می‌دهید؟ (جواب «IP را block می‌کنم» ناقص است.)
13. ‏**[L2، تجربه]** از lab خودتان بگویید یک بار تحلیل شبکه چه چیزی را نشان داد که log host نشان نمی‌داد، یا برعکس.

## 10. افزوده‌ها

این بخش ایده‌هایی است که هنگام نوشتن فصل به ذهن رسید و همه پیاده شده‌اند.

### 10.1 تفاوت نسخه‌ها با baseline

این فصل baseline کامل را بررسی نکرد (prompt فقط «Web search: required» بود)، ولی این تفاوت‌ها حین جست‌وجو پیدا شد و روی فصل اثر دارد :

- ‏**Security Onion 2.4** : طبق blog رسمی Security Onion، نسخهٔ 2.4 در 1 اکتبر 2026 به End Of Life رسیده و توصیه به Security Onion 3 است. ‏baseline این handbook هنوز 2.4 است و عوضش نکردم. اثر در این فصل : مسیرها، نام رابط sniffing، رابط Hunt و دریافت PCAP ممکن است در 3 فرق کند. من Security Onion 3 را بررسی نکردم.
- ‏**Wireshark** : نسخهٔ 5.0.0 در 2 دسامبر 2026 منتشر شد (`--process-info`، fingerprint‌های TCP از nDPI، فایل‌های Zstandard). همهٔ دستورهای فصل با 4.6 نوشته شده‌اند و باید در 5.0 هم کار کنند؛ این را تست نکردم.
- ‏**Zeek** : صفحهٔ دانلود Zeek نسخهٔ 8.0.9 را LTS فعلی (ژوئیه 2026) و 8.2.1 را feature release نشان می‌داد. یک پست توسعه، انتشار 9.0 را برای 31 اوت 2026 برنامه‌ریزی کرده بود؛ انتشار نهایی 9.0 را تأیید نکردم.
- ‏**Wazuh** : آخرین release note که دیدم 4.14.11 (25 نوامبر 2026) است. فصل با 4.14.x سازگار است. اثری روی rule‌ها ندیدم.

### 10.2 افزوده‌ها

- ‏**افزوده 1، اصلاح عملگر «هر کدام نابرابر»** : در 2.3 به‌جای حدس اولیه، عملگر `any_ne` با شکل کوتاه `!==` از User's Guide آمد و گفته شد `~=` منسوخ است.
- ‏**افزوده 2، زمان‌بندی دقیق SC-081v3** : در 2.7 تاریخ‌های 200، 100 و 47 روز از صفحهٔ CA/Browser Forum آمد، به‌اضافهٔ استنتاج معکوس : ‏certificate عمومی جدید با validity بیش از 200 روز خودش عجیب است.
- ‏**افزوده 3، hunt روزانهٔ beacon** : `BASE-05-daily-beacon-hunt.sh` لاگ‌های rotate‌شدهٔ conn و ssl یک روز را (gz یا ساده، TSV یا JSON) سرهم می‌کند، `BASE-05-beacon-detect.py` را با `--csv` اجرا می‌کند، و جداگانه اتصال‌های TCP بیش از یک ساعت را فهرست می‌کند تا نقطهٔ کور بخش 6.5 در همان گزارش دیده شود. نمونهٔ cron در هدر فایل هست. اجرا : `./BASE-05-daily-beacon-hunt.sh ~/cases/C032/zeek ~/hunts/beacon 10`. تأیید : فایل `beacon-zeek.txt` باید همان جدول 3.10 و زیرش اتصال‌های 1514 به Wazuh را نشان دهد.
- ‏**افزوده 4، پشتیبانی از ts به شکل ISO 8601** : `BASE-05-beacon-detect.py` حالا `ts` لاگ Zeek را هم به‌صورت epoch و هم به‌صورت ISO 8601 (مثل `2026-12-15T09:04:31.402Z`) می‌خواند و ردیف خراب را رد می‌کند به‌جای اینکه کل اجرا را بشکند. دلیل : بعضی استقرارها، احتمالاً از جمله Security Onion، ‏Zeek JSON را با زمان ISO می‌نویسند. این را برای Security Onion تأیید نکرده‌ام.
- ‏**افزوده 5، rule ‏Suricata برای TLD ‏`.test`** : ‏sid ‏1050010 در `BASE-05-suricata.rules`. ‏SNI ختم‌شده به `.test` را alert می‌کند. در محیط واقعی همین ایده را با TLD‌هایی که سازمان هرگز استفاده نمی‌کند گسترش دهید، بعد از نگاه به آمار DNS خودتان.
- ‏**افزوده 6، profile امنیتی Wireshark** : در Wireshark، Edit > Configuration Profiles > New با نام `SOC`. بعد این ستون‌ها را با راست‌کلیک روی فیلد > Apply as Column اضافه کنید : `tls.handshake.extensions_server_name`، `tls.handshake.ja4`، `http.host`، `http.user_agent`، `dns.qry.name`، `tcp.stream`. ‏View > Time Display Format > UTC Date and Time of Day، و در View > Name Resolution همه را خاموش کنید. ‏profile در پوشهٔ تنظیمات کاربر ذخیره می‌شود و با کپی آن پوشه به ماشین دیگر منتقل می‌شود.
- ‏**افزوده 7، چک متقابل سه‌مسیره** : در 4.3 و 4.4 همان سؤال با سه ورودی مستقل (`--pcap`، `--tshark` از خروجی triage، `--zeek-conn`) جواب داده می‌شود. اگر یکی فرق کرد، باگ ابزار را قبل از گزارش پیدا کرده‌اید.
- ‏**افزوده 8، جهت حجم** : در 4.3 قدم 5 برای هر stream بایت دو جهت جدا جمع زده می‌شود تا «دریافت tasking» (T1105) از «خروج داده» (T1041) جدا شود.
- ‏**افزوده 9، برای فردا بخوانید** : این منابع انگلیسی را بخوانید :
  - ‏Wireshark User's Guide : فصل `Building Display Filter Expressions` و man page ‏`wireshark-filter`.
  - ‏README مخزن `FoxIO-LLC/ja4` و `License FAQ.md`.
  - ‏RFC 9849 (ECH)، بخش‌های مقدمه و Security Considerations.
  - ‏Zeek documentation : `Logs > conn.log` و `ssl.log`.
  - ‏Suricata 8.0 user guide : `SSL/TLS Keywords` و `JA3/JA4 Keywords`.
  - ‏MITRE ATT&CK : ‏T1071.001 و T1573.002، بخش Detection.
  - مستندات RITA از Active Countermeasures، بخش beacon scoring (پایهٔ فصل L2-05).

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏wireshark.org، User's Guide بخش 6.4 و man page ‏wireshark-filter؛ Wireshark Q&A ‏(ask.wireshark.org) | تغییر معنی `!=` در 3.6؛ ‏`any_ne` و `!==`؛ منسوخ بودن `~=` (Q&A، فقط تأیید رفتار) |
| ‏wireshark.org، release notes و news ‏5.0.0؛ Help Net Security و Network World | انتشار 5.0.0 در 2 دسامبر 2026، `--process-info`، nDPI و Zstandard (دو منبع آخر فقط برای تأیید) |
| ‏rfc-editor.org و datatracker.ietf.org، RFC 9849 | ‏ECH، ‏Proposed Standard، مارس 2026؛ ساختار ClientHelloOuter و Inner |
| ‏cabforum.org، Ballot SC081v3؛ وبلاگ SSL.com و Sectigo | زمان‌بندی 200، 100 و 47 روز (vendorها فقط برای تأیید تاریخ‌ها) |
| ‏github.com/FoxIO-LLC/ja4، README و License FAQ | ‏JA4 با BSD 3-Clause؛ بقیهٔ JA4+ با FoxIO License 1.1 |
| ‏blog.securityonion.net و docs.securityonion.net، release notes ‏2.4 | ‏JA4 از 2.4.170 با پذیرش license؛ ‏Suricata 8.0.2 در 2.4.190 و 8.0.3 در 2.4.201؛ جایگزینی Stenographer با Suricata PCAP؛ ‏EOL نسخهٔ 2.4 در 1 اکتبر 2026 |
| ‏zeek.org/get-zeek و پست‌های توسعهٔ Zeek | ‏8.0.9 ‏LTS و 8.2.1 feature؛ برنامهٔ 9.0 |
| ‏documentation.wazuh.com، release notes ‏4.14.x | آخرین نسخهٔ دیده‌شده 4.14.11 |
| ‏docs.suricata.io، 8.0.x : SSL/TLS Keywords و JA3/JA4 Keywords | ‏`tls.cert_subject` و `ja4.hash` به‌صورت sticky buffer؛ ‏`requires` برای JA4 |
| ‏Fastly blog و blink-dev (Chromium) | ‏permutation ترتیب extension در Chrome و اثرش روی JA3 |

جست‌وجوی جلسهٔ قبلی نوشتن همین فصل (بخش‌های 1 تا 3) هم منابعی داشت که فهرستشان به این جلسه نرسید. ادعاهای آن بخش‌ها که اینجا دوباره چک نشده‌اند در فهرست زیر آمده‌اند.

### 10.4 جزئیات نامطمئن، برای چک در lab

- همهٔ عددهای نمونه‌خروجی (تعداد اتصال، میانه، CV، stream ‏412، زمان 10:11:52، بایت‌ها) ساختگی‌اند. هیچ script در این فصل اجرا نشده.
- بخش b و c ‏JA4 حساب نشده‌اند؛ بخش a از ساختار generator استخراج شده.
- نام فیلدهای x509 در tshark (`x509sat.uTF8String`، `x509af.utcTime`، `x509ce.dNSName`).
- اینکه `frame.time` در `-T fields` از `-t ud` پیروی نمی‌کند.
- رفتار `tshark --export-objects help` و فهرست پروتکل‌های export در 4.6 و 5.0.
- فرمت خروجی `zeek-cut -u`.
- مسیر Zeek log در Security Onion 2.4 (`/nsm/zeek/logs/<date>/`) و اینکه `ts` در JSON آن ISO است یا epoch.
- نام رابط sniffing ‏`bond0` در Security Onion 2.4.
- نام dataset و فیلدها در Hunt ‏Security Onion (`event.dataset:ssl`، `ssl.server_name`).
- نام group‌های Wazuh ‏`sysmon_event3` و `sysmon_event_22` در 4.14.
- اینکه sysmon-modular اتصال‌های powershell.exe را log می‌کند.
- اینکه Sysmon 22 برای lookup‌هایی که از cache جواب می‌گیرند هم ثبت می‌شود.
- اینکه Sysmon 3 برای اتصالی که جواب نگرفته (S0) ثبت می‌شود یا نه (مربوط به سؤال 15).
- عدد build در User-Agent ‏PowerShell (`5.1.26100.4202`).
- فرمت زمان `editcap -A` و `-B`.
- اینکه rule‌های BASE-05 به‌جز 1050007 روی Suricata 7 بدون تغییر کار می‌کنند (مستندات 7.0.17 هم بخش JA3/JA4 دارد).
- ‏`place-before=0` در `/ip firewall filter add` روی RouterOS 7.
- نسخهٔ دقیق Chrome که permutation را شروع کرد (منابع بین 106 و 110 اختلاف دارند).
- انتشار نهایی Zeek 9.0.
- ‏ATT&CK v20 به‌عنوان نسخهٔ فعلی در این جلسه دوباره چک نشد؛ ‏ID‌های T1071.001، T1071.004، T1573.002، T1105، T1059.001، T1572 و T1041 پایدارند ولی نام‌ها را در سایت چک کنید.
- ‏`--process-info` در Wireshark 5.0 تست نشده.
- میزان رواج ECH در شبکهٔ شما.

## کلید جواب آزمون

**جواب 1** : ب) `-f`.
‏`-Y` display filter است. ‏`-R` هم display filter است ولی فقط با `-2` (two-pass). ‏`-z` آمار است.

**جواب 2** : ب).
از Wireshark 3.6، ‏`!=` یعنی «همه نابرابر»، یعنی همان `!(ip.addr == 10.10.10.50)`.
گزینهٔ الف رفتار قبل از 3.6 بود. برای آن معنی حالا `any_ne` یا `!==` هست.
عادت امن هنوز `!(field == value)` است.

**جواب 3** : ج) ‏certificate سرور.
در TLS 1.3 ‏certificate بعد از ServerHello و رمزشده می‌آید.
‏SNI و ALPN در ClientHello و cipher در ServerHello، clear text هستند.

**جواب 4** : ب).
‏`t` روی TCP، `13` نسخه، `i` یعنی SNI نیست، `03` cipher، `10` extension، `h2` اولین ALPN.
‏`i` معمولاً یعنی اتصال مستقیم به IP. برای مرورگر نادر است و ارزش نگاه دارد.

**جواب 5** : ب).
فقط SYN رفت و چیزی برنگشت. یا مقصد خاموش است، یا فایروال بی‌صدا drop می‌کند، یا scan است.

**جواب 6** : ب).
‏JA3 فهرست extension‌ها را به همان ترتیب hash می‌کند. ‏JA4 آن‌ها را قبل از hash مرتب می‌کند و پایدار می‌ماند.

**جواب 7** :
- هر IP یک DNS lookup واقعی می‌سازد؛ یعنی نشت اطلاعات مشتری به resolver‌های بیرونی.
- ‏PTR lookup برای IP مهاجم به name server خود مهاجم می‌رسد و به او خبر می‌دهد که تحت نظر است.
- (دلیل سوم، عملی) بدون lookup، tshark روی PCAP بزرگ خیلی سریع‌تر است.

**جواب 8** :
‏client جواب DNS را تا پایان TTL ‏(300 ثانیه) cache می‌کند و دوباره نمی‌پرسد.
پس query جدید فقط وقتی هست که cache منقضی شده و beacon بعدی رسیده : حدود 300 تا 372 ثانیه.
با فقط DNS، ‏sleep را پنج دقیقه گزارش می‌کردید، پنج برابر اشتباه، و آستانهٔ detection را هم غلط می‌گذاشتید.
این همان نکتهٔ 6.2 است.

**جواب 9** :
‏jitter یکنواخت ±30 درصد یعنی فاصله‌ها یکنواخت بین 84 و 156 ثانیه.
انحراف معیار توزیع یکنواخت با عرض w برابر w ÷ √12 است : 72 ÷ 3.464 ≈ 20.8 ثانیه.
‏CV ≈ 20.8 ÷ 120 ≈ 0.17. (شکل کوتاه : 0.3 ÷ √3.)

**جواب 10** :
فیلد `uid`.
جزئیات certificate در `x509.log` است (ssl.log فقط subject و issuer و fingerprint زنجیره را دارد، آن هم فقط وقتی certificate دیده شده).

**جواب 11** :

```bash
tshark -n -r $P -Y 'tls.handshake.type == 1 && tls.handshake.extensions_server_name matches "\\.test$"' \
       -T fields -e ip.src -e tls.handshake.extensions_server_name | sort | uniq -c
```

- ‏`matches` با PCRE2 است و پیش‌فرض case-insensitive.
- ‏`\\.` در رشتهٔ filter یعنی نقطهٔ واقعی در regex.
- ‏`contains ".test"` کافی نیست؛ ‏`my.test-site.com` را هم می‌گیرد.

**جواب 12** :

```text
ip.src == 10.10.10.22 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && !(ip.dst == 10.10.10.0/24)
```

‏`ack == 0` فقط شروع اتصال را نگه می‌دارد. ‏`!( ... )` امن‌ترین شکل نفی است.

**جواب 13** :

```text
alert tls $HOME_NET any -> any any (msg:"BASE-05 TLS SNI in reserved .test TLD"; flow:established,to_server; tls.sni; content:".test"; nocase; endswith; classtype:policy-violation; sid:1050010; rev:1;)
```

- ‏`tls.sni` یک sticky buffer است؛ `content` بعد از آن روی SNI اعمال می‌شود.
- ‏`endswith` یعنی فقط پایان نام. بدون آن، `x.test.example.com` هم alert می‌داد.
- همین rule به‌عنوان افزوده 5 در `BASE-05-suricata.rules` هست.

**جواب 14** :

```bash
/opt/zeek/bin/zeek-cut id.orig_h id.resp_h id.resp_p proto duration < conn.log | awk '$4 == "tcp" && $5 > 3600' | sort -k5,5nr
```

تحلیل ریتم فقط شروع اتصال‌ها را می‌بیند. ‏implantی که یک اتصال را باز نگه می‌دارد (WebSocket، HTTP/2) در جدول beacon با n=1 گم می‌شود و فقط در این فهرست پیدا می‌شود.
هشدار : ‏Zeek ‏conn.log را برای اتصال‌های خیلی طولانی هم وقتی بسته شدند می‌نویسد، پس اتصالی که هنوز باز است ممکن است هنوز در log نباشد.

**جواب 15** :
- ‏WS01 هر 120 ثانیه به 198.51.100.77:8443 یک SYN می‌فرستد و هیچ جوابی نمی‌گیرد (`S0`، `history` برابر `S`).
- ‏`duration` حدود 3 ثانیه : retransmission‌های SYN تا timeout.
- ‏`service` خالی : چون handshake کامل نشد، Zeek پروتکل را تشخیص نداد.
- این شکل یک beacon منظم است که سرورش خاموش است یا جایی drop می‌شود.
- قدم بعدی : log فایروال و MikroTik برای همین مقصد (drop شده؟)، dns.log برای نامی که به این IP resolve شده، Sysmon 3 روی WS01 برای process (اگر Sysmon اتصال ناموفق را ثبت کند؛ در lab چک کنید)، و اینکه host دیگری همین مقصد را دارد یا نه.
- ‏beacon ناموفق هم beacon است. implant روی host زنده است.

**جواب 16** :
- ‏`server_name` خالی : اتصال مستقیم به IP، بدون نام.
- ‏subject برابر issuer : خودامضا.
- ‏`O=Internet Widgits Pty Ltd,ST=Some-State,C=AU` : پیش‌فرض‌های OpenSSL؛ کسی certificate را بی‌حوصله ساخته.
- مقصد بیرونی، از WS02.
- آنچه **نمی‌توانید** نتیجه بگیرید : که بدافزار است، کدام process است، و چه چیزی منتقل شد. می‌تواند یک سرور تست developer باشد.
- قدم بعدی : Sysmon 3 روی WS02 حدود 10:02:14، ریتم اتصال‌ها به همین IP، JA4، و نادر بودن مقصد در سازمان.

**جواب 17** :
- ‏`Content-Type: image/png` ولی بدنه با `MZ` شروع می‌شود : یک فایل PE که خودش را تصویر جا زده.
- ‏`Host` یک IP خام است؛ DNS دور زده شده.
- ‏User-Agent شبیه مرورگر است ولی نسخهٔ مرورگر ندارد؛ مرورگر واقعی خیلی بلندتر می‌نویسد. احتمالاً یک ابزار UA جعل کرده.
- ‏ATT&CK : ‏T1105.
- قدم بعدی : export، hash، `file`، بدون اجرا؛ hash در threat intel؛ Sysmon 3 و 11 روی host برای process و مسیر ذخیره؛ همین IP روی hostهای دیگر.

**جواب 18** :
- ‏DC01 ‏recursive resolver دامنه است. ‏query احتمالاً مال یک client است (6.3).
- ‏DC را جدا نمی‌کنم؛ کل دامنه از کار می‌افتد، و احتمالاً DC بی‌گناه است.
- ‏client واقعی را پیدا می‌کنم : DNS Analytical log روی DC01، Sysmon 22 روی clientها در Wazuh (`data.win.eventdata.queryName:"update-telemetry-cdn.example"`)، یا sensor بین clientها و DC.
- ریتم پنج‌دقیقه‌ای احتمالاً TTL است؛ ‏sleep را از اتصال‌های client می‌گیرم.
- اگر واقعاً process روی خود DC01 (مثلاً Sysmon 22 با Image غیر از `dns.exe`) این نام را پرسیده بود، حکم عوض می‌شود.

**جواب 19** :
- قدم 1 : event‌های 100520 و 100510 را باز می‌کنم : Image، User، ProcessGuid.
- قدم 2 : با ProcessGuid به Sysmon 1 : ‏CommandLine و ParentImage. ‏script امضاشده از مسیر IT با scheduled task، یا `powershell -enc` با parent ‏WINWORD.EXE؟
- قدم 3 : مقصد : Sysmon 22 همان process برای نام؛ نادر بودن نام و IP در کل fleet؛ ‏SNI، certificate و JA4 در Security Onion.
- قدم 4 : ریتم با `BASE-05-beacon-detect.py` روی conn.log همان روز.
- حکم A، ‏benign true positive : یک script نظارتی IT با حساب سرویس، از scheduled task، به دامنهٔ vendor شناخته‌شده با certificate عمومی، روی چند host. شاهد : CommandLine و مالک سیستم. اقدام : tuning با exception محدود به همان script و مقصد، با تاریخ انقضا.
- حکم B، ‏true positive : ‏PowerShell در context کاربر، parent غیرعادی، دامنهٔ تازه و نادر، certificate خودامضا، jitter. اقدام : scope و containment هماهنگ (6.6).

**جواب 20** :
خیر، نه خودکار.
- ‏CV صفر یعنی بدون jitter؛ این ویژگی نرم‌افزار مجاز (backup، agent، NTP) است بیشتر از بدافزار.
- قبل از escalate : مقصد چیست و چند host آن را دارند؟ دامنه چند روزه است؟ certificate؟ کدام process؟ از کی؟ مالک سیستم چه می‌گوید؟
- اگر همه شناخته‌شده‌اند، «benign true positive» با توضیح، و یک exception مستند.
- اگر هر کدام عجیب بود، escalate. بعضی implant‌ها هم jitter صفر دارند.
- ‏senior همیشه دنبال ردیف‌های با jitter متوسط و مقصد نادر هم می‌گردد، نه فقط ردیف اول (6.1).

## کلید جواب مصاحبه

### پرسش 1 : از alert ‏Suricata به PCAP

**جواب نمونه** :
- در Security Onion از alert، ‏PCAP همان اتصال را می‌گیرم (5-tuple و بازهٔ زمانی). اگر رابط این را ندارد، با tcpdump یا tshark روی PCAP ذخیره‌شده با همان IP‌ها و پورت‌ها و چند دقیقه قبل و بعد برش می‌زنم.
- ‏hash می‌گیرم و در case folder می‌گذارم.
- اول : آیا packet‌ای که rule را آتش کرد واقعاً همان چیزی است که rule ادعا می‌کند؟ ‏follow stream و نگاه به payload.
- بعد : جهت، حجم، آیا اتصال کامل شد، و قبل و بعدش با همان مقصد چه بود (DNS، HTTP، TLS).

**آنچه مصاحبه‌گر می‌سنجد** : اینکه به rule اعتماد کور ندارید و می‌دانید شاهد اصلی packet است.

**جواب ضعیف** : «alert را می‌خوانم و اگر severity بالا بود escalate می‌کنم.» هیچ تأییدی ندارد و false positive را escalate می‌کند.

**سؤال پیگیری** : «اگر PCAP آن ساعت دیگر نبود؟»
جواب کوتاه : از metadata (Zeek conn، dns، ssl و eve.json) کار می‌کنم، در گزارش می‌نویسم PCAP نبود، و retention را به‌عنوان یک gap گزارش می‌کنم.

### پرسش 2 : capture filter و display filter

**جواب نمونه** :
- ‏capture filter با BPF موقع گرفتن اعمال می‌شود؛ هرچه حذف شود، هرگز ذخیره نمی‌شود.
- ‏display filter با زبان Wireshark بعد از گرفتن؛ فقط نمایش را محدود می‌کند.
- ‏capture filter را فقط برای کنترل حجم و محافظه‌کارانه، مثلاً `host 10.10.10.22`. تحلیل را با display filter.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید capture filter یک تصمیم برگشت‌ناپذیر دربارهٔ شواهد است.

**جواب ضعیف** : «یکی برای tcpdump است یکی برای Wireshark.» تفاوت زمانی و اثرش روی شواهد را نمی‌گوید.

**سؤال پیگیری** : «یک تلهٔ display filter بگو.»
جواب کوتاه : ‏`ip.addr != x` که قبل از 3.6 همه چیز را نشان می‌داد؛ من همیشه `!(ip.addr == x)` می‌نویسم.

### پرسش 3 : بدون رمزگشایی از HTTPS چه می‌فهمید

**جواب نمونه** :
- ‏DNS قبل از اتصال : نام و IP.
- ‏ClientHello : ‏SNI، ‏ALPN، نسخه‌های پیشنهادی، cipher‌ها و extension‌ها، پس JA3 و JA4.
- ‏ServerHello : نسخه و cipher انتخابی، JA3S.
- در TLS 1.2 : ‏certificate کامل.
- همیشه : زمان، مدت، حجم هر جهت، ریتم اتصال‌ها.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه «رمزشده» را با «کور» یکی نمی‌دانید.

**جواب ضعیف** : «بدون TLS inspection چیزی نمی‌بینیم.» بیشتر beacon‌ها دقیقاً از همین metadata پیدا می‌شوند.

**سؤال پیگیری** : «TLS 1.3 چه چیزی را از این فهرست حذف کرد؟»
جواب کوتاه : ‏certificate سرور. با ECH، ‏SNI واقعی هم می‌رود.

### پرسش 4 : پیدا کردن beacon

**جواب نمونه** :
- داده : metadata چندروزه (Zeek conn و ssl، یا flow)، نه دو ساعت PCAP.
- گروه‌بندی : مبدأ و مقصد، و جداگانه مبدأ و نام (برای CDN و IP‌های عوض‌شونده).
- اندازه‌گیری : فاصلهٔ شروع اتصال‌ها، میانه، CV، تقارن jitter، ثبات اندازه، پوشش زمانی.
- ‏context : نادر بودن مقصد در fleet، سن دامنه، certificate، JA4، process روی host.
- ‏allowlist مستند برای backup، EDR، NTP و agent‌ها.
- محدودیت‌ها : اتصال‌های طولانی، sleep خیلی طولانی، jitter خیلی زیاد.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید ریتم فقط نامزد می‌سازد و حکم با context است.

**جواب ضعیف** : «فاصلهٔ منظم را پیدا می‌کنم.» اولین نتیجه‌اش agent پشتیبان‌گیری است.

**سؤال پیگیری** : «implant با jitter ‏50 درصد چه؟»
جواب کوتاه : ‏CV بالا می‌رود ولی توزیع هنوز متقارن و محدود است، و پوشش 24 ساعته و ثبات اندازه باقی می‌ماند. از این ویژگی‌ها و نادر بودن مقصد کمک می‌گیرم.

### پرسش 5 : ‏JA3 و JA4

**جواب نمونه** :
- ‏fingerprint ‏ClientHello، یعنی کتابخانهٔ TLS و تنظیماتش.
- ‏JA3 به ترتیب extension حساس است و با Chrome بی‌ثبات شده. ‏JA4 مرتب می‌کند و بخش a آن خواناست.
- کاربرد : pivot و hunting (این JA4 کجاها دیده شده؟) و ترکیب با شرط مقصد.
- نه : block یا alert به‌تنهایی، و نه «این hash یعنی Cobalt Strike».
- ‏license : ‏JA4 ‏BSD است؛ بقیهٔ JA4+ با FoxIO License که monetize را منع می‌کند.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه محدودیت fingerprint را می‌دانید.

**جواب ضعیف** : «JA3 بدافزارها را در blocklist می‌گذاریم.» هم false positive روی ابزار مجاز با همان کتابخانه، هم دور زدن آسان.

**سؤال پیگیری** : «دو JA4 نزدیک به هم دارید. چطور فرقشان را می‌بینید؟»
جواب کوتاه : با `ja4_r` که فهرست خام cipher‌ها و extension‌ها را به‌جای hash نشان می‌دهد.

### پرسش 6 : ‏Zeek و Suricata

**جواب نمونه** :
- ‏Suricata : موتور signature؛ می‌گوید «این packet با این rule جور است». به‌اضافهٔ eve.json با metadata.
- ‏Zeek : ثبت ساختاریافتهٔ هر اتصال و پروتکل، بدون قضاوت. پایهٔ hunting و تحلیل بعد از حادثه.
- ‏Suricata چیزی را می‌گیرد که از قبل می‌شناسیم؛ Zeek داده می‌دهد تا چیزی را که نمی‌شناسیم پیدا کنیم (مثل beacon بدون signature).

**آنچه مصاحبه‌گر می‌سنجد** : فرق detection مبتنی بر signature با telemetry برای hunting.

**جواب ضعیف** : «هر دو IDS هستند.» Zeek را به‌عنوان منبع داده نمی‌بیند.

**سؤال پیگیری** : «اگر فقط جای یکی را داشتید؟»
جواب کوتاه : برای SOC کوچک بدون hunter، Suricata با eve.json کامل؛ برای تیمی که hunt می‌کند، Zeek. و دلیل را در trade-off حجم و نیروی انسانی می‌گویم.

### پرسش 7 : فایل export‌شده از PCAP

**جواب نمونه** :
- ‏export با Wireshark یا `tshark --export-objects`، داخل case folder.
- ‏SHA-256 و ثبت در case log.
- ‏`file` برای نوع واقعی، مقایسه با Content-Type. ‏`strings` با احتیاط.
- جست‌وجوی **hash** در threat intel، نه آپلود فایل.
- انتقال به محیط ایزولهٔ تحلیل بدافزار (L2-07) برای کار بیشتر.
- نمی‌کنم : باز کردن یا اجرا روی ماشین تحلیل، آپلود به sandbox عمومی بدون اجازهٔ مشتری.

**آنچه مصاحبه‌گر می‌سنجد** : ایمنی و حفظ محرمانگی داده مشتری.

**جواب ضعیف** : «روی VirusTotal آپلود می‌کنم.» دادهٔ مشتری را عمومی می‌کند و ممکن است به مهاجم خبر دهد.

**سؤال پیگیری** : «hash در هیچ منبعی نیست. یعنی سالم است؟»
جواب کوتاه : نه. یعنی ناشناخته است. نمونه‌های هدفمند معمولاً در هیچ منبعی نیستند.

### پرسش 8 : ‏TLS 1.3 و ECH

**جواب نمونه** :
- ‏TLS 1.3 ‏certificate را رمز کرد؛ برای certificate به x509 قبلی، CT یا اتصال فعال از ماشین ایزوله نیاز است.
- ‏ECH (RFC 9849، مارس 2026) ‏SNI واقعی را پشت یک SNI بیرونی (CDN) پنهان می‌کند.
- تطبیق : DNS (به‌خصوص اگر resolver داخلی اجباری است و DoH بیرونی بسته است)، Sysmon 22 و 3 روی host، JA4 و ریتم، و TLS inspection روی proxy در جایی که قانون و policy اجازه می‌دهد.
- ابزار مهاجم هنوز کمتر ECH دارد؛ ولی این مزیت موقتی است.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه وابستگی به یک منبع داده را می‌بینید و جایگزین دارید.

**جواب ضعیف** : «با TLS inspection همه را باز می‌کنیم.» هزینه، حریم خصوصی، pinning و ریسک خود proxy را نادیده می‌گیرد.

**سؤال پیگیری** : «DoH چطور این تصویر را بدتر می‌کند؟»
جواب کوتاه : ‏DNS هم از دید sensor می‌رود. با policy (بستن DoH بیرونی، resolver داخلی اجباری) و Sysmon 22 جبران می‌کنم.

### پرسش 9 : اولین کار روی یک PCAP جدید

**جواب نمونه** :
- ‏hash و ثبت منبع (کی، کجا، با چه filter‌ای گرفته شده).
- ‏`capinfos` : بازهٔ زمانی، تعداد، snaplen، نوع link. ‏snaplen کوتاه یعنی handshake نصفه.
- محل capture : این PCAP چه چیزی را **می‌تواند** ببیند؟ (uplink یا داخل LAN، قبل یا بعد از NAT.)
- ‏`-z io,phs` و `-z conv,ip` برای تصویر کلی.
- ‏name resolution خاموش، زمان UTC.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه قبل از تحلیل، کیفیت و حدود شواهد را می‌سنجید.

**جواب ضعیف** : «Wireshark را باز می‌کنم و فیلتر می‌زنم.» محدودیت‌های capture را نمی‌پرسد و بعداً نتیجهٔ غلط می‌گیرد.

**سؤال پیگیری** : «چرا محل capture مهم است؟»
جواب کوتاه : روی uplink همهٔ DNS‌ها از DC و همهٔ اتصال‌ها بعد از NAT از IP روتر هستند؛ نمی‌دانید کدام client بود.

### پرسش 10 : دیدپذیری برای مشتری با NetFlow و فایروال

**جواب نمونه** :
- وضعیت فعلی : flow ریتم و حجم می‌دهد، نام نمی‌دهد. فایروال allow و deny.
- قدم 1، ارزان و پراثر : log ‏DNS روی DC‌ها (Analytical log) یا Sysmon 22 روی clientها به SIEM. نام هر lookup و client آن.
- قدم 2 : یک sensor با Zeek و Suricata (مثلاً Security Onion) روی SPAN بین LAN و core، نه فقط uplink.
- قدم 3 : ‏PCAP کامل با retention کوتاه (چند روز) فقط برای اثبات.
- ‏trade-off : هزینهٔ storage، مجوز SPAN و TAP، حریم خصوصی، نیرو برای خواندن داده.
- قبل از قول : retention را با مشتری توافق و مستند می‌کنم.

**آنچه مصاحبه‌گر می‌سنجد** : اولویت‌بندی با بودجه و دانستن ارزش هر منبع.

**جواب ضعیف** : «full PCAP برای همه چیز با یک سال نگه‌داری.» گران، غیرواقعی، و نیروی خواندنش وجود ندارد.

**سؤال پیگیری** : «اگر فقط یک چیز را می‌توانستید اضافه کنید؟»
جواب کوتاه : ‏log ‏DNS همراه با client، چون تقریباً هر C2 از آن رد می‌شود و ارزان است.

### پرسش 11 : ‏detection برای beacon در SIEM

**جواب نمونه** :
- ‏SIEM معمولاً شمارش می‌کند، نه تحلیل فاصله. پس دو لایه :
- لایهٔ 1، در SIEM : شمارش اتصال یک host به یک مقصد در بازه (مثل rule ‏100520)، محدود به process‌های پرخطر (PowerShell، rundll32، mshta) یا مقصد نادر.
- لایهٔ 2، job روزانه : تحلیل فاصله روی Zeek (RITA یا `BASE-05-daily-beacon-hunt.sh`)، خروجی به‌عنوان hunting lead.
- ‏allowlist مستند با مالک و تاریخ انقضا.
- معیار موفقیت : تعداد lead در روز که یک نفر واقعاً می‌خواند.

**آنچه مصاحبه‌گر می‌سنجد** : ‏detection engineering واقع‌بینانه و مدیریت noise.

**جواب ضعیف** : «alert روی هر اتصال منظم.» در روز اول صدها alert از agent‌ها.

**سؤال پیگیری** : «allowlist را چطور از سوءاستفاده حفظ می‌کنید؟»
جواب کوتاه : ‏allowlist روی ترکیب process، مقصد و certificate یا JA4، نه فقط مقصد یا فقط process؛ با بازبینی دوره‌ای.

### پرسش 12 : ‏containment یک beacon تأییدشده

**جواب نمونه** :
- ‏scope اول، سریع : hostهای دیگر با همان دامنه، IP، certificate، JA4 و مقصد در 30 روز.
- حفظ شواهد : ‏PCAP کانال، triage حافظه و دیسک host (فصل‌های DFIR).
- اقدام هماهنگ در یک لحظه : ‏isolate ‏host‌ها، block مقصد روی فایروال و MikroTik، ‏sinkhole روی DNS داخلی، reset اعتبارنامهٔ کاربر.
- پایش بعد از اقدام : تلاش برای مقصد پشتیبان، الگوی جدید.
- استثنا : خروج دادهٔ فعال یا ransomware یعنی اول قطع.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه containment را عملیات هماهنگ می‌بینید، نه واکنش (6.6).

**جواب ضعیف** : «IP را block می‌کنم.» مهاجم به دامنهٔ پشتیبان می‌رود و scope گم می‌شود.

**سؤال پیگیری** : «چرا sinkhole و نه فقط block؟»
جواب کوتاه : ‏sinkhole روی DNS داخلی نشان می‌دهد کدام hostهای دیگر هنوز این نام را می‌پرسند؛ یعنی containment و detection با هم.

### پرسش 13 : تجربه از lab

**جواب نمونه (از تمرین این فصل)** :
- در lab یک beacon آزمایشی از WS02 ساختم و PCAP آن را با tshark، Zeek و یک script تحلیل فاصله خواندم.
- ‏DNS هر پنج دقیقه بود ولی اتصال‌ها هر یک دقیقه؛ اگر فقط DNS داشتم، sleep را اشتباه گزارش می‌کردم.
- شبکه به من «کدام host» را داد. فقط Sysmon 22 و 3 گفت «کدام process و کدام کاربر». پورت مبدأ در Sysmon 3 را با PCAP تطبیق دادم.
- و agent ‏Wazuh که اتصال طولانی دارد، در جدول beacon اصلاً نبود؛ محدودیت روش را از همان‌جا فهمیدم.

**آنچه مصاحبه‌گر می‌سنجد** : کار عملی واقعی، و توانایی گفتن محدودیت.

**جواب ضعیف** : «با Wireshark کار کرده‌ام.» هیچ مسئله، روش یا درسی ندارد.

**سؤال پیگیری** : «چطور مطمئن شدی script تو درست حساب می‌کند؟»
جواب کوتاه : همان PCAP را از سه مسیر (PCAP مستقیم، خروجی tshark، Zeek conn.log) دادم و با ground truth generator مقایسه کردم.

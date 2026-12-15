# L1-06 : Threat intelligence برای triage

> جست‌وجوی وب در نوشتن این فصل انجام شد (11 دسامبر 2026)، همراه با بررسی baseline. فهرست منابع در بخش 10.3 است و تفاوت نسخه‌ها در بخش 10.1.
> نسخه‌ها در این فصل : MITRE ATT&CK v20.1 (ماتریس Enterprise)، TLP 2.0 از FIRST، Wazuh 4.14.11، Security Onion 2.4.211، Sysmon 15.21 با schema 4.91، Windows 11 24H2 روی WS01 و WS02، Windows Server 2022 روی DC01، Ubuntu Server 24.04 روی SRV-LNX01، Python 3.10 به بالا با `requests`، OPNsense 26.x روی FW01.
> نسخه‌ی API‌ها : VirusTotal API v3، AbuseIPDB API v2، GreyNoise Community API v3، Shodan InternetDB، API‌های community ‏abuse.ch نسخه‌ی v1 (MalwareBazaar، ThreatFox، URLhaus)، Onionoo از Tor Project، RDAP.
> همه‌ی نمونه‌ها ساختگی‌اند : alert‌ها، event‌های Sysmon، خط‌های filterlog، خروجی API‌ها و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده یا سرویس واقعی گرفته نشده‌اند. جواب واقعی سرویس‌ها روز اجرای تو فرق خواهد کرد.
> ‏IP‌ها و دامنه‌های «اینترنتی» سناریو از محدوده‌های مستندسازی‌اند : ‏192.0.2.0/24، 198.51.100.0/24 و 203.0.113.0/24 (RFC 5737)، ‏ASN ‏64500 (RFC 5398) و دامنه‌های `.example` (RFC 2606). این‌ها جای IP و دامنه‌ی واقعی نشسته‌اند تا هیچ سازمان واقعی متهم نشود.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست.
> زمان‌ها به UTC. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ‌ها : ‏SOC in Action سه‌شنبه 15 دسامبر 2026. سناریو (ticket ‏T-1060) چهارشنبه 16 دسامبر 2026.
> پیش‌نیاز : L1-03 (lab)، L1-01 (verdict، ticket و checklist)، L1-02 (rule ‏Wazuh، shadowing و decoder ‏FW01)، L1-04 (IOC‌های ticket ‏T-1040)، L1-05 (pivot در Security Onion)، BASE-04 (Python و API). این فصل نصب lab را توضیح نمی‌دهد.
> فایل‌های همراه در پوشه‌ی `L1-06/` :
> `L1-06-enrich.py`، `L1-06-feed-to-cdb.py`، `L1-06-lab-feed.csv`، `L1-06-allowlist.txt`، `L1-06-wazuh-rules.xml`، `L1-06-wazuh-ossec-lists.xml`، `L1-06-attack-id-audit.py`، `L1-06-ti-triage-checklist.md`.

## 1. هدف فصل

هر SOC روزی چند صد بار یک سؤال ساده می‌پرسد : «این IP، این hash یا این دامنه بد است؟»
جواب سریع آن معمولاً از یک سایت reputation می‌آید، و همان‌قدر که سریع است، گمراه‌کننده هم هست.
این فصل یاد می‌دهد یک alert را با lookup روی hash، IP و دامنه enrich کنی، بفهمی هر منبع جوابش را از کجا آورده و چقدر به آن اعتماد کنی، و چه چیزی را اصلاً نباید lookup کنی.
یاد می‌گیری یک feed را با تاریخ انقضا و allowlist وارد Wazuh کنی، یک hit را با داده‌ی خودت ثابت یا رد کنی، و alert را با نسخه‌ی فعلی ATT&CK درست map کنی.
در SOC واقعی این کار هر روز Tier 1 است، و در مصاحبه تقریباً همیشه می‌پرسند : «یک IP در threat feed به firewall خورده؛ مهم است یا نه؟»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : hit ای که چیزی را ثابت نمی‌کند

صبح، این alert در Wazuh می‌آید :

```text
Rule 101600 (level 10)  L1-06: LAN host 10.10.10.22 tried high-confidence feed IP 198.51.100.23:443 (blocked by FW01)
```

یک junior سه نتیجه‌ی سریع می‌گیرد.
اول : «IP در feed ‏C2 است، پس WS02 آلوده است.»
دوم : «VirusTotal هم 2 engine را قرمز نشان می‌دهد، پس تأیید شد.»
سوم : «IP را روی firewall بلاک کن و ticket را escalate کن.»
هر سه می‌تواند غلط باشد.

‏feed فقط می‌گوید یک نفر، جایی، زمانی این IP را به چیزی بد ربط داده.
نمی‌گوید امروز هنوز بد است، نمی‌گوید فقط مال مهاجم است، و نمی‌گوید WS02 چرا به آن وصل شد.
‏2 از 94 engine در VirusTotal بیشتر از آن‌که حکم باشد، سروصداست.
و بلاک یک IP مشترک CDN ممکن است به‌روزرسانی certificate همه‌ی Windows‌ها را بشکند.

یک hit در feed یک ادعاست، درست مثل alert ‏IDS در L1-05.
‏threat intelligence برای triage یعنی بدانی این ادعا از کجا آمده، چقدر تازه است، و با داده‌ی خودت چطور ثابت یا ردش کنی.

### 2.2 ‏IOC چیست و چه انواعی دارد

‏IOC (Indicator of Compromise) یک مشاهده‌ی فنی است که به فعالیت مخرب ربط داده شده : یک hash، یک IP، یک دامنه، یک نام mutex.
‏RFC 9424 (IETF، اوت 2023) همین تعریف را رسمی کرده و چرخه‌ی عمر IOC را توضیح می‌دهد : کشف، ارزیابی، اشتراک، استقرار، detection، و منقضی شدن.
نکته‌ی آخر را جدی بگیر : IOC تاریخ انقضا دارد. بیشتر از آن‌چه فکر می‌کنی.

سه دسته‌ی کلاسیک :

| دسته | یعنی چه | مثال | مثال در این کتاب |
|---|---|---|---|
| ‏atomic | به تنهایی معنی دارد و کوچک‌تر نمی‌شود | ‏IP، دامنه، آدرس email | ‏`185.220.101.47` فرستنده‌ی T-1040 (L1-04) |
| ‏computed | از داده محاسبه می‌شود | ‏hash فایل، JA3 و JA4، imphash | ‏SHA256 ‏`Invoice_2026_0912.html` (L1-04) |
| ‏behavioral | ترکیبی از رفتار و شرط | «LNK داخل ISO که PowerShell با `-enc` اجرا می‌کند» | ‏rule ‏101415 در L1-04 |

انواع رایج و جایی که در lab می‌بینی‌شان :

| نوع IOC | کجا در lab | ‏field نمونه | عمر معمول | خطر false positive |
|---|---|---|---|---|
| ‏hash فایل (MD5، SHA1، SHA256) | ‏Sysmon 1، 7، 15 و 29، FIM در Wazuh، Zeek files.log | ‏`win.eventdata.hashes` | تا وقتی مهاجم یک بایت را عوض کند | کم، اگر hash درست باشد |
| ‏IPv4 و IPv6 | ‏filterlog ‏FW01، MikroTik، Sysmon 3، Zeek conn.log | ‏`dstip`، `win.eventdata.destinationIp`، `destination.ip` | روز تا هفته | زیاد، به‌خاطر CDN، cloud، NAT و Tor |
| دامنه و FQDN | ‏Sysmon 22، Zeek dns.log، SNI در ssl.log، log پروکسی | ‏`win.eventdata.queryName`، `dns.query.name` | هفته تا ماه | متوسط، به‌خاطر hosting مشترک و دامنه‌های قانونیِ هک‌شده |
| ‏URL | ‏log پروکسی، Zeek http.log، body ‏email | ‏`http.uri` | ساعت تا روز | کم، ولی خیلی شکننده |
| آدرس email و Message-ID | ‏message tracking در Exchange | ‏`Sender`، `MessageId` | یک موج phishing | کم |
| ‏JA3، JA4، JA4S | ‏Zeek ssl.log، Suricata | ‏`ssl.ja3`، `ja4` | ماه | زیاد برای JA3 (BASE-05) |
| ‏artifact روی host | ‏registry، نام task، mutex، named pipe | ‏`win.eventdata.targetObject` | ماه | متوسط |
| ‏user-agent | ‏Zeek http.log | ‏`http.useragent` | روز | زیاد (L1-05) |

‏IOC و IOA و TTP را قاطی نکن.
‏IOC : شیئی که دیده شده. «این hash».
‏IOA (Indicator of Attack) : رفتاری که در حال وقوع است. «Word یک PowerShell پنهان ساخت».
‏TTP : روش مهاجم در سطح بالاتر. «ارسال ISO با LNK برای دور زدن MotW».
این اصطلاح‌ها استاندارد سفت‌وسختی ندارند. IOA بیشتر اصطلاح vendor‌هاست. در مصاحبه معنی‌شان را بگو، نه تعریف کتابی.

### 2.3 ‏Pyramid of Pain

‏David Bianco در سال 2013 این هرم را منتشر کرد.
سؤالش ساده بود : اگر این IOC را بلاک یا detect کنم، چقدر برای مهاجم دردسر درست می‌کنم؟

```mermaid
flowchart TB
  T["TTPs : Tough!<br/>روش کار، مثل ISO + LNK + PowerShell"]
  TO["Tools : Challenging<br/>ابزار، مثل loader یا ابزار C2"]
  A["Network/Host Artifacts : Annoying<br/>مسیر URI، UA، نام task، mutex"]
  D["Domain Names : Simple<br/>cdn-invoices.net"]
  I["IP Addresses : Easy<br/>185.220.101.47"]
  H["Hash Values : Trivial<br/>SHA256 ‏attachment"]
  T --- TO --- A --- D --- I --- H
```

| سطح | هزینه برای مهاجم | مثال از این کتاب | detection در کدام لایه |
|---|---|---|---|
| ‏Hash Values | ‏Trivial : یک بایت عوض شود، hash عوض می‌شود | ‏hash ‏`Invoice_2026_0912.html` در L1-04 | ‏EDR، FIM، lookup |
| ‏IP Addresses | ‏Easy : VPS تازه، proxy، Tor | فرستنده‌ی `185.220.101.47` | ‏firewall، Zeek conn |
| ‏Domain Names | ‏Simple : ثبت دامنه چند دلار است، ولی سن و reputation زمان می‌برد | ‏`cdn-invoices.net`، ‏`static-cdn-sync.test` در L1-05 | ‏DNS، SNI، proxy |
| ‏Network/Host Artifacts | ‏Annoying : باید کد یا config را عوض کند | ‏URI ‏`/cdn/v2/register` و UA معیوب Chrome 96 در L1-05 | ‏Suricata، Sysmon |
| ‏Tools | ‏Challenging : باید ابزار تازه بسازد یا بخرد و یاد بگیرد | ‏loader ‏TR-2026-118 در L1-05 | ‏YARA، رفتار ابزار |
| ‏TTPs | ‏Tough : باید روش کارش را عوض کند | ‏HTML smuggling به ISO به LNK به PowerShell | ‏rule رفتاری مثل 101415 |

سه برداشت غلط رایج دارد.
برداشت غلط اول : «hash بی‌ارزش است.» نه. hash برای scope عالی است : «این فایل روی کدام host‌های دیگر هست؟» فقط برای detection آینده ضعیف است.
برداشت غلط دوم : «بالای هرم همیشه بهتر است.» rule رفتاری گران‌تر است و false positive بیشتری دارد. در عمل هر لایه کار خودش را می‌کند.
برداشت غلط سوم : «هرم درباره‌ی کیفیت IOC است.» هرم درباره‌ی هزینه‌ی مهاجم است، نه درباره‌ی این‌که IOC چقدر درست است. یک IP غلط در feed، هیچ دردی برای مهاجم ندارد و فقط برای تو دردسر است.

نتیجه‌ی عملی برای triage :
هر چه پایین‌تر هرم، عمر IOC کوتاه‌تر است و حکم «پاک» از نبودنش بی‌ارزش‌تر.
‏hash پیدا نشد یعنی هیچ. TTP پیدا نشد یعنی واقعاً چیزی در آن لایه ندیدی.

### 2.4 ‏intelligence، feed و data

‏feed ای که هر شب 50 هزار IP می‌فرستد، intelligence نیست. data است.
‏intelligence یعنی داده‌ای که ارزیابی شده، context دارد و به یک تصمیم کمک می‌کند.
سه سطح رایج، که L3-06 مفصل می‌خواند :

| سطح | مخاطب | مثال | عمر |
|---|---|---|---|
| ‏strategic | مدیریت | «گروه‌های ransomware در منطقه‌ی ما سراغ VPN‌های بدون MFA می‌روند» | ماه تا سال |
| ‏operational | ‏SOC lead، hunter | «این campaign با ISO و LNK می‌آید و C2 اش روی CDN است» | هفته تا ماه |
| ‏tactical | ‏Tier 1، SIEM، firewall | ‏IOC، rule ‏Suricata، YARA | ساعت تا هفته |

‏Tier 1 بیشتر با tactical کار می‌کند. ولی بدون operational، نمی‌فهمد یک IOC چرا مهم است.

### 2.5 منابع reputation : هر کدام چه چیزی می‌داند

قبل از lookup بپرس : این منبع جوابش را از کجا آورده؟
جواب این سؤال از خود جواب مهم‌تر است.

| منبع | نوع داده | به چه سؤالی جواب می‌دهد | به چه سؤالی جواب نمی‌دهد | دسترسی رایگان (بخش 10.3) |
|---|---|---|---|---|
| ‏VirusTotal | ‏verdict ‏engine‌های AV و URL scanner، resolution‌های DNS، رابطه‌ها | این hash، IP یا دامنه را کدام engine‌ها بد می‌دانند؟ | چرا؟ کی؟ برای همه یا فقط یک campaign؟ | ‏API عمومی : 4 درخواست در دقیقه، 500 در روز، فقط غیرتجاری |
| ‏AbuseIPDB | گزارش‌های crowd-sourced از abuse | چند نفر این IP را برای brute force، scan یا spam گزارش کرده‌اند؟ | این IP در حمله‌ی هدفمند هم بوده؟ | ‏CHECK روزی 1000 بار در پلن پایه، با API key |
| ‏GreyNoise Community | ‏sensor‌هایی که scan انبوه اینترنت را می‌بینند | این IP دارد کل اینترنت را scan می‌کند؟ سرویس شناخته‌شده است (RIOT)؟ | این IP مرا هدف گرفته؟ | محدود، طبق صفحه‌ی رسمی 50 جست‌وجو در هفته |
| ‏Shodan InternetDB | نتیجه‌ی scan ‏Shodan | روی این IP چه پورت و سرویسی باز است؟ | امروز هم همین است؟ (snapshot است) | بدون key |
| ‏MalwareBazaar | نمونه‌ی بدافزار و metadata | این hash یک نمونه‌ی شناخته‌شده است؟ کدام خانواده؟ | ‏hash ناشناس یعنی پاک؟ (نه) | ‏Auth-Key رایگان، فقط غیرتجاری |
| ‏ThreatFox | ‏IOC‌های C2 و payload که community ثبت کرده | این IP، دامنه یا hash به کدام بدافزار ربط دارد؟ | ‏IOC‌های قدیمی‌تر از 6 ماه (از 2025-05-01 در API نیستند) | ‏Auth-Key رایگان |
| ‏URLhaus | ‏URL‌های پخش بدافزار | از این host بدافزار پخش شده؟ | ‏phishing بدون payload | ‏Auth-Key رایگان |
| ‏Onionoo و فهرست exit ‏Tor | داده‌ی رسمی Tor Project | این IP یک exit relay ‏Tor است؟ | چه کسی پشت آن بوده | آزاد |
| ‏RDAP و WHOIS | ثبت دامنه | دامنه کی ثبت شد؟ registrar کیست؟ | مالک واقعی (اغلب privacy دارد) | آزاد |
| ‏LevelBlue OTX (نام قبلی AlienVault OTX) | ‏pulse‌های community | کسی این IOC را در گزارشی آورده؟ | کیفیت pulse‌ها یکسان نیست | ‏key رایگان |
| ‏MISP warninglists | فهرست زیرساخت شناخته‌شده‌ی سالم | این IP مال public DNS، CDN یا cloud است؟ | سالم بودن واقعی | آزاد، روی GitHub |

‏license را جدی بگیر.
‏API عمومی VirusTotal طبق مستندات رسمی‌اش نباید در محصول یا خدمت تجاری استفاده شود.
‏abuse.ch هم دسترسی رایگان را برای استفاده‌ی غیرتجاری می‌دهد و استفاده‌ی تجاری را از طریق Spamhaus می‌فروشد.
در lab خودت مشکلی نیست. در پروژه‌ی مشتری، با key رایگان شخصی lookup کردن یعنی نقض شرایط استفاده. هزینه‌ی key تجاری را در قیمت پروژه بگذار، یا از منبع با license مناسب استفاده کن.

### 2.6 هر منبع چطور اشتباه می‌کند

هر منبع یک سوگیری ساختاری دارد. اگر بشناسی‌اش، خطایش را پیش‌بینی می‌کنی.

‏AV verdict (VirusTotal) : engine‌ها از هم تأثیر می‌گیرند. یک detection اشتباه گاهی در چند engine دیگر هم پخش می‌شود. 1 یا 2 از 90 روی یک IP یا دامنه‌ی معروف معمولاً سروصداست. برعکس، 0 از 90 روی یک فایل تازه یعنی «هنوز کسی ندیده»، نه «سالم».
‏crowd-sourced (AbuseIPDB) : گزارش‌دهنده‌ها هر چیزی را که به firewall‌شان خورده گزارش می‌کنند. scanner‌های تحقیقاتی و Tor exit‌ها امتیاز بالا می‌گیرند. امتیاز بالا یعنی «پرسروصدا»، نه لزوماً «مهاجم تو».
‏sensor-based (GreyNoise) : فقط رفتار انبوه را می‌بیند. IP مهاجمی که فقط سراغ تو آمده، در GreyNoise هیچ است. «noise: false» یعنی هدفمندتر، نه سالم‌تر.
‏sandbox-derived feed : feed‌هایی که از اجرای نمونه در sandbox ساخته می‌شوند، هر اتصال نمونه را ثبت می‌کنند. شامل تست اینترنت به public DNS، به‌روزرسانی Windows و CDN‌ها. این بزرگ‌ترین منبع false positive در feed‌های IP است. سناریوی بخش 4 دقیقاً همین است.
‏scan data (Shodan) : عکس یک لحظه است. ممکن است ماه‌ها قدیمی باشد.
‏WHOIS و RDAP : تاریخ ثبت درست است، ولی دامنه‌ی قدیمیِ خریداری‌شده یا هک‌شده سن خوبی دارد و هنوز مخرب است.

یک قاعده‌ی کلی : روی IP‌های مشترک، reputation تقریباً هیچ چیزی درباره‌ی یک اتصال خاص نمی‌گوید.
‏CDN، cloud، Tor، VPN تجاری و CGNAT همه یک IP را بین تعداد زیادی کاربر تقسیم می‌کنند.

### 2.7 ‏enrichment : ترتیب درست

‏enrichment یعنی اضافه کردن context به alert تا تصمیم ممکن شود.
اشتباه رایج : مستقیم سراغ VirusTotal رفتن.
ترتیب درست از داخل به بیرون است، چون داده‌ی خودت معتبرترین و بی‌هزینه‌ترین منبع است و هیچ چیزی را به بیرون لو نمی‌دهد.

```mermaid
flowchart LR
  A["alert"] --> B["1. داخلی : این IOC در محیط ما<br/>چند host؟ اولین بار کی؟ کدام process؟"]
  B --> C["2. asset و user<br/>نقش، criticality، ticket قبلی"]
  C --> D["3. خارجی : lookup بدون upload<br/>reputation، سن، زیرساخت"]
  D --> E["4. ارزیابی منبع<br/>چه کسی، از کجا، چقدر تازه"]
  E --> F["5. حکم و ثبت<br/>enrichment block در ticket"]
```

سؤال‌های داخلی، قبل از هر lookup :
‏prevalence : چند host در 7 یا 30 روز با این IOC حرف زده‌اند؟ یک host در کل سازمان خیلی مشکوک‌تر از 400 host است.
‏first seen : اولین بار کی در محیط ما دیده شد؟ قبل یا بعد از تاریخ ورودش به feed؟
‏process : روی host، کدام process اتصال را ساخت؟ (Sysmon 3 و 22)
‏direction و نتیجه : ورودی یا خروجی؟ pass یا block؟ handshake کامل شد؟
‏history : این host یا user ticket باز یا اخیر دارد؟

‏prevalence دو لبه دارد.
یک دامنه که فقط یک host از آن پرسیده، در کنار یک alert دیگر، خیلی مهم است.
ولی 400 host که به یک IP وصل شده‌اند، هم می‌تواند یعنی «سرویس عادی سیستم‌عامل» و هم «worm». process تفاوت را می‌گوید، نه عدد.

### 2.8 ‏OPSEC و حریم داده در lookup

‏lookup بی‌صدا نیست.
هر چیزی که در یک سرویس عمومی جست‌وجو می‌کنی، یک نفر دیگر هم ممکن است ببیند.

قاعده‌ها :
‏upload ممنوع : فایل مشتری را هرگز در VirusTotal یا sandbox عمومی upload نکن. هر فایل upload‌شده برای مشترکان پولی قابل دانلود است. سند مالی یک مشتری با یک upload عمومی می‌شود. این مورد حساس است و در قرارداد هم باید روشن باشد.
‏hash به‌جای فایل : فقط hash را lookup کن. اگر نتیجه نداشت، نمونه را در sandbox ایزوله‌ی خودت detonate کن (L1-04).
‏lookup هم اثر دارد : مستندات VirusTotal صریحاً می‌گوید IOC‌هایی که با API جست‌وجو می‌شوند به dataset ‏VirusTotal اضافه می‌شوند، و می‌گوید مقدار حساس یا PII را جست‌وجو نکن.
مهاجم هم نگاه می‌کند : گروه‌های پیشرفته hash و دامنه‌ی خودشان را در سرویس‌های عمومی پایش می‌کنند. lookup یک دامنه‌ی تازه و هدفمند ممکن است به مهاجم بگوید پیدایش کرده‌ای. برای IOC حساس در حادثه‌ی فعال، اول با incident lead هماهنگ کن.
داخلی را lookup نکن : نام host داخلی، دامنه‌ی AD مثل `corp.internal`، IP خصوصی، نام کاربر و آدرس email کارمند هیچ‌وقت به سرویس بیرونی نمی‌رود. هم بی‌فایده است و هم نشت داده است.
‏URL با token : URL‌هایی که token، session یا آدرس email قربانی در query string دارند، قبل از lookup پاک‌سازی می‌شوند. URL phishing اغلب آدرس email قربانی را دارد.

‏`L1-06-enrich.py` این قاعده‌ها را تا جایی که بشود در کد اجرا می‌کند : IP خصوصی و رزرو، و دامنه‌های داخلی را رد می‌کند و هیچ upload ای ندارد.

### 2.9 ارزیابی منبع : Admiralty code و معیارهای feed

برای هر ادعای intelligence دو چیز را جدا بسنج : خود منبع، و این ادعای مشخص.
روش رایج برای این کار Admiralty code (یا NATO system) است، که در دکترین اطلاعات نظامی ریشه دارد :

| قابلیت اعتماد منبع | معنی | اعتبار اطلاعات | معنی |
|---|---|---|---|
| A | کاملاً قابل اعتماد | 1 | با منبع مستقل دیگر تأیید شده |
| B | معمولاً قابل اعتماد | 2 | احتمالاً درست |
| C | نسبتاً قابل اعتماد | 3 | ممکن است درست باشد |
| D | معمولاً قابل اعتماد نیست | 4 | مشکوک |
| E | غیرقابل اعتماد | 5 | بعید |
| F | قابل قضاوت نیست | 6 | قابل قضاوت نیست |

مثال : «B2» یعنی منبعی که معمولاً درست می‌گوید، ادعایی کرده که احتمالاً درست است.
دو محور مستقل‌اند. یک vendor خوب (B) هم ممکن است یک ادعای ضعیف (4) بدهد.
و یک منبع ناشناس (F) ممکن است چیزی بگوید که داده‌ی خودت تأییدش می‌کند (1).

برای feed‌ها، معیارهای عملی‌تر :

| معیار | سؤال | چرا مهم است |
|---|---|---|
| ‏provenance | این IOC از کجا آمده؟ تحلیل انسانی، sandbox، honeypot، گزارش crowd؟ | ‏sandbox و crowd بیشترین false positive را دارند |
| تازگی | ‏`first_seen` و `last_seen` کی است؟ | ‏IP بعد از چند روز دست‌به‌دست می‌شود |
| انقضا | ‏feed تاریخ انقضا می‌دهد؟ تو برایش گذاشته‌ای؟ | ‏IOC بی‌انقضا تا ابد alert می‌سازد |
| ‏confidence | عدد confidence را خود feed داده؟ تعریفش چیست؟ | ‏80 در یک feed با 80 در feed دیگر یکی نیست |
| ‏context | نام بدافزار، نوع تهدید، reference دارد؟ | ‏IOC بی‌context قابل triage نیست |
| آلودگی | ‏IP خصوصی، public DNS، دامنه‌ی Microsoft در feed هست؟ | نشانه‌ی کیفیت پایین کل feed |
| نرخ false positive در محیط تو | از 100 hit ماه قبل چند تا واقعی بود؟ | تنها معیاری که فقط تو می‌توانی اندازه بگیری |

‏feed خوب یعنی feed ای که در محیط تو کم alert اشتباه می‌دهد، نه feed ای که بیشترین IOC را دارد.

### 2.10 ‏TLP 2.0 : چه چیزی را با چه کسی می‌شود شریک شد

‏TLP (Traffic Light Protocol) قاعده‌ی اشتراک است، نه طبقه‌بندی محرمانگی.
نسخه‌ی فعلی TLP 2.0 از FIRST است و از اوت 2022 معتبر است. نسخه‌ی 1.0 منسوخ شده.
تعریف‌ها، با ترجمه‌ی دقیق متن رسمی FIRST :

| برچسب | تعریف رسمی (ترجمه) | مثال در SOC |
|---|---|---|
| ‏TLP:RED | فقط برای چشم و گوش گیرنده‌های مشخص، بدون هیچ انتشار بیشتر | جزئیات یک حادثه‌ی فعال که در جلسه‌ی ISAC گفته شد |
| ‏TLP:AMBER+STRICT | مثل AMBER، ولی فقط داخل سازمان گیرنده، نه مشتری‌هایش | ‏IOC حادثه‌ی یک بانک که فقط برای تیم داخلی تو فرستاده شده |
| ‏TLP:AMBER | انتشار محدود : گیرنده فقط بر اساس need-to-know، داخل سازمان خودش و مشتری‌هایش | ‏IOC که vendor برای مشتری‌هایش فرستاده |
| ‏TLP:GREEN | انتشار محدود : گیرنده می‌تواند داخل community خودش پخش کند، نه در کانال عمومی | ‏IOC در یک گروه اشتراک بین SOC‌های هم‌صنف |
| ‏TLP:CLEAR | گیرنده می‌تواند به همه‌ی دنیا بگوید، محدودیتی نیست | گزارش عمومی یک vendor |

نکته‌های متن رسمی که در عمل مهم‌اند :
‏AMBER+STRICT جزو چهار رنگ اصلی نیست. یک محدودیت روی AMBER است.
‏TLP:CLEAR جای TLP:WHITE نسخه‌ی قبلی را گرفته. اگر در سندی WHITE دیدی، یعنی سند قدیمی است یا نویسنده به‌روز نیست.
نوشتن : برچسب بدون فاصله و با حروف بزرگ است : `TLP:AMBER`، نه `TLP: Amber`. در متن فارسی هم به همان شکل انگلیسی می‌ماند.
‏email : برچسب درست قبل از اطلاعات می‌آید و بهتر است در subject هم باشد.
سند : برچسب در header و footer هر صفحه.
‏community در GREEN : اگر تعریف نشده، یعنی community امنیت و دفاع سایبری. پخش در کانال عمومی مجاز نیست.
‏client در AMBER : طبق تعریف FIRST، مشتری‌ها یعنی کسانی که از سازمان تو خدمت امنیتی می‌گیرند. برای تو به‌عنوان مشاور مستقل یعنی : IOC با برچسب AMBER را می‌توانی برای مشتری‌ات بفرستی، مگر این‌که +STRICT باشد.

‏TLP به چه سؤالی جواب نمی‌دهد : «می‌توانم با این IOC بلاک کنم؟»
‏TLP درباره‌ی گفتن به آدم‌هاست، نه درباره‌ی استفاده.
یک سؤال مرزی واقعی : IOC با برچسب RED را می‌شود در SIEM مشترک تیم یا روی firewall گذاشت؟ SIEM را همکارانت می‌بینند و rule روی firewall ممکن است در log‌های vendor هم دیده شود.
جواب امن : از منبع بپرس. اگر نمی‌شود پرسید، RED را در ابزار مشترک نگذار. `L1-06-feed-to-cdb.py` به همین دلیل IOC‌های RED را بدون اجازه‌ی صریح وارد list نمی‌کند.

### 2.11 ساختار ATT&CK

‏MITRE ATT&CK یک دانش‌نامه‌ی رفتار مهاجم است، ساخته‌شده از مشاهده‌ی حمله‌های واقعی.
سه matrix دارد : Enterprise، Mobile و ICS. این کتاب با Enterprise کار می‌کند.
نسخه‌ی فعلی در زمان نوشتن : v20.1. نسخه‌ی v20 در 13 اکتبر 2026 منتشر شد.

```mermaid
flowchart TB
  TA["Tactic : هدف مهاجم<br/>TA0011 Command and Control"] --> T["Technique : روش رسیدن به هدف<br/>T1071 Application Layer Protocol"]
  T --> ST["Sub-technique : شکل دقیق‌تر<br/>T1071.001 Web Protocols"]
  ST --> P["Procedure : استفاده‌ی واقعی یک گروه یا ابزار"]
  ST --> DET["Detection Strategy<br/>DET0027"]
  DET --> AN["Analytic : منطق detection برای یک platform<br/>AN0075 تا AN0079"]
  AN --> DC["Data Component : چه telemetry لازم است<br/>مثلاً Network Connection Creation"]
  ST --> M["Mitigation<br/>M1xxx"]
  G["Group، Software، Campaign<br/>Gxxxx، Sxxxx، Cxxxx"] -. "از این technique استفاده کرده" .-> ST
```

اجزا و شکل ID :

| شیء | یعنی چه | شکل ID | مثال |
|---|---|---|---|
| ‏Tactic | چرا؛ هدف کوتاه‌مدت مهاجم | ‏TA + 4 رقم | ‏TA0001 Initial Access |
| ‏Technique | چطور؛ روش رسیدن به آن هدف | ‏T + 4 رقم | ‏T1566 Phishing |
| ‏Sub-technique | شکل مشخص‌تر یک technique | ‏T + 4 رقم + . + 3 رقم | ‏T1566.001 Spearphishing Attachment |
| ‏Procedure | استفاده‌ی واقعی و مستند یک گروه یا ابزار | بدون ID جدا، روی صفحه‌ی technique | «گروه X با ISO و LNK…» |
| ‏Mitigation | کنترلی که technique را سخت می‌کند | ‏M + 4 رقم | ‏M1049 Antivirus/Antimalware |
| ‏Group | گروه مهاجم شناخته‌شده | ‏G + 4 رقم | – |
| ‏Software | ابزار یا بدافزار | ‏S + 4 رقم | – |
| ‏Campaign | یک دوره‌ی مشخص از فعالیت | ‏C + 4 رقم | ‏C0064 (در v20 اضافه شد) |
| ‏Detection Strategy | راهبرد تشخیص یک technique، مستقل از platform | ‏DET + 4 رقم | ‏DET0027 برای T1071.001 |
| ‏Analytic | منطق تشخیص برای یک platform مشخص | ‏AN + 4 رقم | ‏AN0075 |
| ‏Data Component | نوع telemetry لازم | ‏DC + 4 رقم | ‏DC0001 Scheduled Job Creation |
| ‏Data Source (منسوخ) | دسته‌ی بالای data component‌ها | ‏DS + 4 رقم | از v18 منسوخ شده؛ فقط برای سازگاری مانده |

۱۵ tactic ماتریس Enterprise در v20.1 :

| ‏ID | ‏Tactic | سؤال مهاجم |
|---|---|---|
| TA0043 | Reconnaissance | درباره‌ی هدف چه می‌دانم؟ |
| TA0042 | Resource Development | چه زیرساختی لازم دارم؟ (دامنه، VPS، حساب) |
| TA0001 | Initial Access | چطور وارد شوم؟ |
| TA0002 | Execution | چطور کد اجرا کنم؟ |
| TA0003 | Persistence | چطور بمانم؟ |
| TA0004 | Privilege Escalation | چطور دسترسی بیشتر بگیرم؟ |
| TA0005 | Stealth | چطور دیده نشوم و عادی به نظر برسم؟ |
| TA0112 | Defense Impairment | چطور دفاع را بشکنم یا کور کنم؟ |
| TA0006 | Credential Access | چطور credential بدزدم؟ |
| TA0007 | Discovery | این محیط چه شکلی است؟ |
| TA0008 | Lateral Movement | چطور به ماشین بعدی بروم؟ |
| TA0009 | Collection | چه داده‌ای جمع کنم؟ |
| TA0011 | Command and Control | چطور فرمان بدهم؟ |
| TA0010 | Exfiltration | چطور داده را بیرون ببرم؟ |
| TA0040 | Impact | چطور آسیب بزنم؟ |

ترتیب ستون‌ها در سایت را با این جدول مقایسه نکن. ترتیب Stealth و Defense Impairment در ماتریس را در این جلسه چک نکردم (بخش 10.4).

چند نکته‌ی ساختاری که در مصاحبه می‌پرسند :
یک technique می‌تواند زیر چند tactic باشد. مثال کلاسیک T1078 Valid Accounts است. map کردن technique بدون tactic، نیمی از جواب است.
‏procedure ‏ID جدا ندارد. همان رابطه‌ی «Group یا Software از Technique استفاده کرده» است، با توضیح و reference.
‏ATT&CK فهرست کامل همه‌ی حمله‌ها نیست. فقط رفتاری را دارد که در عمل مشاهده و مستند شده.
‏ATT&CK ‏kill chain هم نیست. tactic‌ها ترتیب اجباری ندارند و یک حمله می‌تواند چند بار بین‌شان رفت‌وبرگشت کند.

### 2.12 ‏detection strategy و analytic : تغییر بزرگ v18

تا v17، هر technique یک بخش Detection داشت : یک متن آزاد، به‌علاوه‌ی فهرست data source و data component.
از v18 (اکتبر 2025) این بخش با Detection Strategy و Analytic جایگزین شد. Data Source منسوخ شد. Data Component ماند و بازنویسی شد.
ساختار تازه :

‏Detection Strategy : می‌گوید چه رفتاری را باید دید، مستقل از platform. هر technique یا sub-technique به یک یا چند DET وصل است.
‏Analytic : می‌گوید روی هر platform مشخص (Windows، Linux، macOS، شبکه) آن رفتار چطور دیده می‌شود. هر DET چند AN دارد.
‏Data Component : هر analytic به data component‌ها و منبع log لازم اشاره می‌کند. این حلقه‌ی وصل ATT&CK به telemetry توست.

مثال واقعی از v20.1، صفحه‌ی T1071.001 Web Protocols :
‏DET0027 : «Detection of Web Protocol-Based C2 Over HTTP, HTTPS, or WebSockets».
‏analytic‌های زیرش : AN0075 تا AN0079. مثلاً AN0075 درباره‌ی ترافیک HTTP و HTTPS غیرمنتظره یا پرحجم از process‌های مشکوک مثل PowerShell یا rundll32 است، و AN0076 درباره‌ی curl، wget و کلاینت‌های HTTP روی پورت غیراستاندارد.

چرا برای Tier 1 مهم است :
وقتی alert را به technique ‏map می‌کنی، analytic‌های آن technique یک چک‌لیست رایگان می‌دهند : «برای تأیید این technique، چه telemetry دیگری را نگاه کنم؟»
در بخش 3.3 گام A7 همین را روی T-1040 اجرا می‌کنی.

### 2.13 تغییر نسخه‌ها و تقسیم Defense Evasion در v19

‏ATT&CK سالی دو نسخه‌ی اصلی دارد، معمولاً آوریل و اکتبر، و بین آن‌ها نسخه‌های جزئی (مثل v20.1) که بیشتر اصلاح‌اند.
تاریخچه‌ی اخیر طبق صفحه‌ی Version History سایت :

| نسخه | بازه‌ی اعتبار | تغییر مهم برای SOC |
|---|---|---|
| ‏v17.1 | ‏22 آوریل 2025 تا 27 اکتبر 2025 | – |
| ‏v18.1 | ‏28 اکتبر 2025 تا 27 آوریل 2026 | ‏Detection Strategy و Analytic جای بخش Detection را گرفتند. Data Source منسوخ شد |
| ‏v19.2 | ‏28 آوریل 2026 تا 12 اکتبر 2026 | ‏Defense Evasion حذف شد. Stealth با ID قدیمی TA0005 و Defense Impairment با ID تازه‌ی TA0112. ماتریس Enterprise به 15 tactic رسید |
| ‏v20.1 | از 13 اکتبر 2026، نسخه‌ی فعلی | ‏technique‌های AI مثل T1698 Indirect Prompt Injection، T1699 Direct Prompt Injection، T1700 AI-Enabled Exfiltration؛ T1697 Steal Application Specific Passwords؛ T1685.007 Impair Autonomous Defenses؛ DET و analytic تازه |

تقسیم v19، با تعریف رسمی خود سایت :
‏Stealth (TA0005) : «مهاجم سعی می‌کند کارش را پنهان کند و عادی به نظر برسد.» مثال‌ها : masquerading، obfuscation، HTML smuggling (T1027.006)، timestomp.
‏Defense Impairment (TA0112) : «مهاجم سعی می‌کند سازوکارها، pipeline‌ها و ابزارهای امنیتی را بشکند تا مدافع نتواند ببیند یا به آن‌چه می‌بیند اعتماد کند.» مثال‌ها : T1685 Disable or Modify Tools، پاک کردن log، Mark-of-the-Web Bypass (T1553.005).

مرز را این‌طور به خاطر بسپار : Stealth یعنی «مرا نبین». Defense Impairment یعنی «چشمت را کور می‌کنم».

‏T1685 Disable or Modify Tools در v20.1 این sub-technique‌ها را دارد :

| ‏ID | نام | ‏ID قدیمی که در منابع پیش از v19 می‌بینی |
|---|---|---|
| T1685 | Disable or Modify Tools | ‏T1562.001 (در BASE-02 از STIX چک شد) |
| T1685.001 | Disable or Modify Windows Event Log | ‏T1562.002 (از روی نام، چک نشده) |
| T1685.002 | Disable or Modify Cloud Log | ‏T1562.008 (از روی نام، چک نشده) |
| T1685.003 | Modify or Spoof Tool UI | نامطمئن |
| T1685.004 | Disable or Modify Linux Audit System Log | ‏T1562.012 (در BASE-02 از STIX چک شد) |
| T1685.005 | Clear Windows Event Logs | ‏T1070.001 (از روی نام، چک نشده) |
| T1685.006 | Clear Linux or Mac System Logs | ‏T1070.002 (در BASE-02 از STIX چک شد) |
| T1685.007 | Impair Autonomous Defenses | ‏technique تازه در v20، معادل قدیمی ندارد |

ستون سوم را حدس نزن. `L1-06-attack-id-audit.py` جایگزین رسمی هر ID قدیمی را از رابطه‌ی `revoked-by` در STIX رسمی ATT&CK می‌خواند (بخش 3.5).

دو اصطلاح که باید فرقشان را بدانی :
‏revoked : شیء با یک شیء دیگر جایگزین شده. در STIX یک رابطه‌ی `revoked-by` به جایگزین دارد. یعنی «ID عوض شد، مفهوم ماند».
‏deprecated : شیء کنار گذاشته شده و جایگزین مستقیم ندارد. یعنی «این را دیگر map نکن».

اثر در lab :
‏rule‌های داخلی Wazuh ‏tactic را از پایگاه ATT&CK داخلی خودش در `rule.mitre.tactic` می‌نویسد. نسخه‌ی این پایگاه در Wazuh 4.14.11 را پیدا نکردم. احتمالاً قدیمی‌تر از v19 است و ممکن است هنوز «Defense Evasion» نشان دهد (بخش 10.4).
‏Sigma : مشخصه‌ی رسمی tag‌ها (Tags specification نسخه‌ی 1.1.0) هنوز Defense Evasion را دارد. این‌که SigmaHQ ‏tag تازه‌ای برای Stealth و Defense Impairment پذیرفته را تأیید نکردم. فایل‌های Sigma این کتاب در BASE-01 و BASE-02 ‏`attack.stealth` و `attack.defense-impairment` نوشته‌اند و L1-04 هنوز `attack.defense-evasion`. بخش 3.5 همین ناهمخوانی را پیدا می‌کند.
قاعده‌ی کار : کنار هر map، نسخه را بنویس. «T1553.005 (ATT&CK v20.1)». بدون نسخه، map شش ماه بعد مبهم است.

### 2.14 ‏map کردن درست یک alert

قاعده‌ها :
آن‌چه دیدی را map کن، نه آن‌چه حدس می‌زنی. اگر فقط اتصال به یک IP بد دیدی، T1071.001 ادعای پروتکل است. اگر پروتکل را نمی‌دانی، فقط بنویس «C2 مشکوک، technique نامعلوم».
‏sub-technique فقط وقتی شاهد داری. «Phishing» (T1566) درست‌تر از «Spearphishing Attachment» (T1566.001) است وقتی هنوز نمی‌دانی attachment بود یا لینک.
‏tactic را بنویس. T1078 بدون tactic معلوم نیست persistence است یا initial access.
یک alert می‌تواند چند technique داشته باشد. زنجیره‌ی T-1040 پنج technique دارد.
‏hit در feed خودش technique نیست. «IP در feed» به هیچ technique‌ی ‏map نمی‌شود تا وقتی بدانی چه رفتاری پشتش بوده. rule‌های L1-06 به همین دلیل ‏`<mitre>` ندارند.
‏Resource Development هم مهم است : وقتی enrichment نشان می‌دهد دامنه سه روز قبل از حمله ثبت شده، این شاهد T1583.001 Acquire Infrastructure: Domains است. این technique در log تو اتفاق نیفتاده؛ از intelligence آمده. در ticket جدا بنویسش.

## 3. SOC in Action

سه بخش دارد :
بخش A : IOC‌های ticket ‏T-1040 از L1-04 را enrich می‌کنی، منبع‌ها را درجه‌بندی می‌کنی و حادثه را به ATT&CK v20.1 ‏map می‌کنی.
بخش B : یک feed را با انقضا، allowlist و دو سطح confidence به CDB list در Wazuh تبدیل می‌کنی و rule‌های hit را می‌سازی.
بخش C : همه‌ی ID‌های ATT&CK در rule‌های این کتاب را با STIX رسمی v20.1 چک می‌کنی.

### 3.1 توپولوژی این فصل

```mermaid
flowchart LR
  subgraph LAN["LAN 10.10.10.0/24"]
    WS01["WS01<br/>10.10.10.21"]
    WS02["WS02<br/>10.10.10.22"]
    DC01["DC01<br/>10.10.10.10<br/>DNS"]
    SRV["SRV-LNX01<br/>10.10.10.30<br/>L1-06-enrich.py"]
    WZ["wazuh<br/>10.10.10.50<br/>CDB lists + rules 1016xx"]
  end
  FW["FW01<br/>10.10.10.2<br/>rule L1-06-ENRICH-OUT"]
  NET["API‌های reputation<br/>فقط HTTPS، فقط از SRV-LNX01"]
  WS01 & WS02 & DC01 -- "Sysmon 3 و 22 با agent" --> WZ
  FW -- "filterlog، syslog UDP 514" --> WZ
  SRV -- "TCP 443 به alias TI_APIS" --> FW --> NET
  WS02 -. "اینترنت بسته : default deny" .-> FW
```

| ماشین | نقش در این فصل |
|---|---|
| ‏SRV-LNX01 | ‏host ‏enrichment. تنها ماشین LAN که به API‌های reputation دسترسی دارد |
| ‏FW01 | یک rule خروجی تازه برای SRV-LNX01، و منبع log ‏block و pass برای rule‌های feed |
| ‏wazuh | ‏CDB list‌های feed، rule‌های 101600 تا 101612 |
| ‏WS01، WS02، DC01 | منبع Sysmon 3 و 22. ‏canary ‏DNS از WS01 |
| ‏so01 | ‏Hunt برای DNS و conn، مثل L1-05 |

‏Kali و attacker segment در این فصل استفاده نمی‌شوند.

### 3.2 آماده‌سازی (07:00)

#### snapshot

روی Proxmox host، با root :

```bash
bash L1-03-pve-snapshots.sh shutdown-all
bash L1-03-pve-snapshots.sh snapshot pre_l106_20261215 "before L1-06: FW01 egress rule, CDB lists, rules 1016xx"
bash L1-03-pve-snapshots.sh start-all
```

تأیید : `bash L1-03-pve-snapshots.sh list pre_l106_20261215` باید 9 از 9 ‏VM را نشان دهد.

#### خروجی محدود برای SRV-LNX01 روی FW01

طبق as-built ‏L1-03، LAN فقط در پنجره‌ی build به اینترنت می‌رسد.
‏enrichment به اینترنت نیاز دارد، ولی فقط از یک ماشین، فقط به چند API، فقط روی 443.
این یک change است : `CHG-2026-040`.

در رابط وب OPNsense روی FW01 :

1. ‏Firewall، بعد Aliases، بعد +. نام : `TI_APIS`. نوع : Host(s). توضیح : `L1-06 reputation APIs, CHG-2026-040`.
   محتوا، هر خط یک FQDN :
   `www.virustotal.com`، `api.abuseipdb.com`، `api.greynoise.io`، `internetdb.shodan.io`، `mb-api.abuse.ch`، `threatfox-api.abuse.ch`، `urlhaus-api.abuse.ch`، `onionoo.torproject.org`، `rdap.org`، `rdap.verisign.com`، و موقت برای بخش C : `raw.githubusercontent.com`.
2. ‏Firewall، بعد Rules، بعد LAN، بعد +. Action : Pass. Protocol : TCP. Source : single host ‏`10.10.10.30`. Destination : alias ‏`TI_APIS`. Destination port : HTTPS. Log : روشن. Description : `L1-06-ENRICH-OUT CHG-2026-040`.
3. ‏rule را بالای rule ‏default deny بگذار و Apply کن.

‏alias از نوع Host(s) با FQDN را خود FW01 به IP ‏resolve می‌کند و دوره‌ای تازه می‌کند. API‌هایی که پشت CDN‌اند IP عوض می‌کنند. اگر یک lookup گاهی timeout شد، اول جدول alias را در Firewall، بعد Diagnostics، بعد Aliases نگاه کن. نام دقیق این صفحه و فاصله‌ی پیش‌فرض refresh را در OPNsense 26.x چک نکردم (بخش 10.4).
‏`rdap.org` فقط یک bootstrap است و به سرور RDAP هر registry ‏redirect می‌کند. برای `.com` و `.net` آن سرور `rdap.verisign.com` است. برای TLD‌های دیگر باید host آن registry را هم اضافه کنی.

تأیید روی SRV-LNX01 :

```bash
# باید 200 بدهد: مقصد در alias است
curl -sS -o /dev/null -w '%{http_code}\n' https://internetdb.shodan.io/1.1.1.1
# باید بعد از 5 ثانیه timeout شود: مقصد در alias نیست
curl -sS -m 5 -o /dev/null https://example.com || echo "blocked as expected"
```

در Wazuh، Threat Hunting، همان دقیقه :

```text
data.srcip:10.10.10.30 and rule.groups:firewall
```

باید block به `example.com` را ببینی. pass‌ها را rule داخلی Wazuh معمولاً alert نمی‌کند (level 0)، پس در archives هستند، نه در alerts.

#### API key‌ها : داده‌ی حساس

سه حساب رایگان لازم داری : VirusTotal، AbuseIPDB، و abuse.ch (از portal احراز هویت abuse.ch، که یک Auth-Key برای MalwareBazaar، ThreatFox و URLhaus می‌دهد). GreyNoise Community و InternetDB و Onionoo بدون key کار می‌کنند.
‏key‌ها secret هستند. در ticket، Git، screenshot و shell history نمی‌روند.

روی SRV-LNX01، با کاربر analyst خودت :

```bash
mkdir -p ~/.config/l106 && chmod 700 ~/.config/l106
umask 077
# read -s یعنی key در صفحه و history دیده نمی‌شود
read -rs -p "VT key: " K && printf 'VT_API_KEY=%s\n' "$K" >  ~/.config/l106/keys.env
read -rs -p "AbuseIPDB key: " K && printf 'ABUSEIPDB_API_KEY=%s\n' "$K" >> ~/.config/l106/keys.env
read -rs -p "abuse.ch Auth-Key: " K && printf 'ABUSECH_AUTH_KEY=%s\n' "$K" >> ~/.config/l106/keys.env
unset K; ls -l ~/.config/l106/keys.env
```

تأیید : خروجی `ls` باید `-rw-------` باشد.

#### نصب اسکریپت

```bash
sudo mkdir -p /opt/l106 && sudo cp L1-06-*.py L1-06-lab-feed.csv L1-06-allowlist.txt /opt/l106/
python3 -m venv ~/l106-venv && ~/l106-venv/bin/pip install requests
set -a; . ~/.config/l106/keys.env; set +a
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py --self-test
```

خروجی نمونه (ساختگی) :

```text
[self-test] VT_API_KEY ............ present
[self-test] ABUSEIPDB_API_KEY ..... present
[self-test] ABUSECH_AUTH_KEY ...... present
[self-test] GREYNOISE_API_KEY ..... absent (community endpoint works without a key)
[self-test] internetdb.shodan.io .. HTTP 200
[self-test] onionoo.torproject.org  HTTP 200
[self-test] cache dir ............. /home/analyst/.cache/l106-enrich (mode 700)
```

‏self-test عمداً فقط به دو سرویس بدون key درخواست می‌زند تا سهمیه‌ی روزانه‌ی VirusTotal و AbuseIPDB را مصرف نکند.

### 3.3 بخش A : enrich کردن T-1040 (07:15)

‏ticket ‏T-1040 از L1-04 بسته شده، ولی گزارش آن یک بخش خالی دارد : هیچ‌کس IOC‌ها را بیرون از lab نسنجید.
این کار امروز انجام می‌شود، به‌عنوان addendum همان ticket.
‏IOC‌ها همان‌اند که در `L1-04-iocs.csv` ثبت شده. هیچ‌کدام عوض نمی‌شود.

#### A1. چه چیزی را lookup کنی، چه چیزی را نه

| ‏IOC از L1-04 | ‏lookup بیرونی؟ | دلیل |
|---|---|---|
| ‏`3f1a9c2e…f4a6b8c` (SHA256 ‏`Invoice_2026_0912.html`) | بله، فقط hash | ‏upload فایل ممنوع است. فایل یک attachment است که ممکن است نام یا داده‌ی گیرنده را داشته باشد |
| ‏`185.220.101.47` (IP فرستنده) | بله | ‏IP عمومی، مال مهاجم، داده‌ی مشتری نیست |
| ‏`corp-invoice-portal.com`، `cdn-invoices.net`، `corp-internal-billing.com` | بله | دامنه‌ی مهاجم |
| ‏URL ‏`/inv/INV-2026-0912` | نه | ‏path یک شماره‌ی فاکتور دارد که ممکن است به قربانی ربط داشته باشد. اسکریپت URL را lookup نمی‌کند. ارسال URL برای scan هم یعنی سرویس از طرف تو به سایت مهاجم سر می‌زند |
| ‏`billing@corp-internal-billing.com`، display name، subject | نه | چیزی به جواب اضافه نمی‌کند. دامنه را جدا lookup می‌کنی |
| ‏Message-ID، نام فایل‌ها، `INVOICE.lnk` | نه | فقط برای جست‌وجوی داخلی در Exchange و Sysmon |
| ‏`WS02`، `s.rahimi`، `corp.internal` | هرگز | داده‌ی داخلی است. اسکریپت `corp.internal` و IP‌های خصوصی را رد می‌کند |

قبل از اولین lookup، در ticket بنویس که کدام IOC‌ها بیرون رفتند و چرا. اگر روزی سؤال شد «چرا مهاجم فهمید»، این یادداشت جواب است.
برچسب اشتراک IOC‌های T-1040 : ‏`TLP:AMBER`. یعنی برای مشتری‌ها و تیم‌های داخلی need-to-know، نه گروه‌های عمومی.

#### A2. کالیبره کردن با EICAR

اول یک hash شناخته‌شده را lookup کن تا بدانی خروجی «بد» چه شکلی است.
‏EICAR یک فایل تست استاندارد است، نه بدافزار. hash ‏SHA256 آن :
`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

خروجی نمونه (ساختگی؛ عددها روز اجرای تو فرق دارد) :

```text
L1-06 enrich  2026-12-15T07:16:02Z  ioc=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  type=sha256
[virustotal]     found  malicious=62 suspicious=0 undetected=11 harmless=0  type=Text  name=eicar.com
                 first_submission=<date>  last_analysis=2026-12-14T21:40:11Z  reputation=<n>
[malwarebazaar]  hash_not_found
[threatfox]      no_result
lookups: 3  cache hits: 0  skipped: 0
```

خواندن field‌ها :
‏`malicious=62` : تعداد engine‌هایی که در آخرین تحلیل گفتند مخرب است. مخرج، جمع malicious، suspicious، undetected و harmless است، به‌علاوه‌ی timeout و type-unsupported که اسکریپت جدا نشان نمی‌دهد.
‏`last_analysis` : زمان آخرین تحلیل. عدد malicious مال همین زمان است، نه امروز. اگر یک سال قبل است، verdict امروز را نمی‌دانی.
‏`first_submission` : اولین باری که کسی این فایل را به VirusTotal داد. برای یک نمونه در حادثه‌ی فعال، خیلی مهم است : اگر قبل از حمله بوده، ابزار عمومی است. اگر دیروز بوده، شاید کسی (حتی خود مهاجم) دارد تست می‌کند.
‏`hash_not_found` در MalwareBazaar : طبیعی است. MalwareBazaar مخزن نمونه‌ی بدافزار است و EICAR بدافزار نیست.
‏EICAR این را هم نشان می‌دهد : 62 engine چیزی را «مخرب» می‌دانند که هیچ کاری نمی‌کند. عدد VirusTotal یعنی «engine‌ها این را signature کرده‌اند»، نه «این خطرناک است».

#### A3. ‏hash ‏attachment ‏T-1040

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py 3f1a9c2e7b4d6a8e0c5f2d1b9a7e4c6d8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c
```

خروجی نمونه :

```text
L1-06 enrich  2026-12-15T07:18:40Z  ioc=3f1a9c2e7b4d6a8e0c5f2d1b9a7e4c6d8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c  type=sha256
[virustotal]     not_found (HTTP 404)
[malwarebazaar]  hash_not_found
[threatfox]      no_result
lookups: 3  cache hits: 0  skipped: 0
```

این یکی تقریباً حتماً همین را در lab تو هم نشان می‌دهد، چون hash در L1-04 ساختگی است.
ولی تفسیرش در یک حادثه‌ی واقعی مهم است. «پیدا نشد» سه معنی ممکن دارد :
یک : فایل برای هر گیرنده جدا ساخته شده. HTML smuggling معمولاً این کار را ارزان می‌کند : یک کاراکتر در HTML عوض شود، hash عوض می‌شود.
دو : فایل تازه است و هنوز کسی آن را به این سرویس‌ها نداده.
سه : فایل سالم است.
هیچ‌کدام از این سه را lookup نمی‌تواند از هم جدا کند. تحلیل رفتاری L1-04 (detonation در sandbox) جواب را داد، نه lookup.
درس Pyramid of Pain : hash پایین‌ترین سطح است. نبودنش هیچ چیزی را ثابت نمی‌کند.

اگر می‌خواهی بدانی آیا 5 گیرنده‌ی موج T-1040 یک فایل گرفتند یا فایل‌های متفاوت، hash را از mailbox‌ها یا از Sysmon 15 روی host‌ها مقایسه کن. این scope داخلی است، نه lookup بیرونی.

#### A4. ‏IP فرستنده

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py 185.220.101.47
```

پیش از خواندن خروجی، یک هشدار :
‏`185.220.101.47` یک IP عمومی واقعی است که در نمونه‌های ساختگی L1-04 گذاشته شد. طبق قاعده‌ی پروژه، IP واقعی را در جست‌وجوی وب نگذاشتم و وضعیت واقعی‌اش را نمی‌دانم.
خروجی زیر ساختگی است تا روش را نشان دهد. جواب واقعی ممکن است کاملاً فرق کند. مثلاً بعضی منابع عمومی این محدوده را به exit relay‌های Tor نسبت داده‌اند، که در این جلسه تأیید نکردم.
اگر جواب واقعی تو چیز دیگری است، این خودش درس است : IOC ساختگی lab با یک IP واقعی اینترنت برخورد کرده و داده‌ی بیرونی ربطی به lab تو ندارد.

خروجی نمونه (ساختگی) :

```text
L1-06 enrich  2026-12-15T07:21:13Z  ioc=185.220.101.47  type=ipv4
[abuseipdb]      score=34  reports=12  distinct_users=7  last_reported=2026-12-11T02:14:55+00:00
                 usage_type=Data Center/Web Hosting/Transit  isp=<hosting provider>  country=<cc>  is_tor=False  whitelisted=False
[greynoise]      noise=False  riot=False  classification=unknown  message="IP not observed scanning the internet or contained in RIOT data set."
[internetdb]     ports=[22, 25, 587]  hostnames=['mail.corp-internal-billing.com']  tags=[]  vulns=0
[onionoo]        no relay found for this address
[virustotal]     malicious=3 suspicious=1 undetected=31 harmless=59  as_owner=<hosting provider>  asn=<n>  network=185.220.101.0/24
[threatfox]      no_result
lookups: 6  cache hits: 0  skipped: 0
```

خواندن field به field :
‏`score=34` در AbuseIPDB : ‏abuseConfidenceScore، از 0 تا 100. بر اساس گزارش‌های 30 روز اخیر (پیش‌فرض `maxAgeInDays`، که اسکریپت 90 می‌گذارد؛ حداکثر 365). 34 یعنی چند گزارش هست، نه این‌که «34 درصد مخرب است».
‏`reports=12 distinct_users=7` : 12 گزارش از 7 گزارش‌دهنده‌ی متفاوت. 12 گزارش از یک نفر خیلی ضعیف‌تر از 12 گزارش از 12 نفر است.
‏`usage_type=Data Center/Web Hosting/Transit` : یک VPS یا سرور، نه یک کاربر خانگی. مهاجم‌ها معمولاً از VPS ارسال می‌کنند.
‏`whitelisted` : در مستندات AbuseIPDB صریحاً آمده که مبنای تصمیم قرار نگیرد. اسکریپت فقط نمایشش می‌دهد.
‏`noise=False riot=False` در GreyNoise : این IP در حال scan انبوه دیده نشده و سرویس شناخته‌شده‌ی سالم هم نیست. برای یک سرور ارسال phishing همین انتظار می‌رود. «noise=False» یعنی هدفمندتر، نه سالم‌تر.
‏`ports=[22, 25, 587]` و `hostnames=['mail.corp-internal-billing.com']` در InternetDB : یک سرور mail است و نامش با دامنه‌ی جعلی T-1040 جور است. این مهم‌ترین خط است : زیرساخت به احتمال زیاد اختصاصی مهاجم است، نه مشترک.
‏`no relay found` در Onionoo : این IP در داده‌ی فعلی Tor یک relay نیست. اگر بود، یعنی IP مشترک بین هزاران کاربر Tor است و بلاک کردنش عملاً بی‌ارزش.
‏`malicious=3` در VirusTotal : کم و تنها، بی‌معنی. ولی کنار بقیه یک تأیید ضعیف است.

جمع‌بندی A4 : زیرساخت اختصاصی است. بلاک IP در edge ‏mail ارزش کوتاه‌مدت دارد. ولی طبق Pyramid of Pain، مهاجم در یک ساعت VPS بعدی را می‌گیرد. کنترل پایدارتر، rule رفتاری L1-04 است.

#### A5. دامنه‌ها

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py corp-invoice-portal.com cdn-invoices.net corp-internal-billing.com
```

خروجی نمونه (ساختگی؛ فقط خط‌های مهم) :

```text
L1-06 enrich  2026-12-15T07:24:51Z  ioc=corp-invoice-portal.com  type=domain
[rdap]           registered=2026-12-07T14:22:09Z  registrar=<registrar>  status=['client transfer prohibited']
[virustotal]     malicious=1 suspicious=0 undetected=27 harmless=66  categories={}  last_analysis=2026-12-10T11:02:37Z
[urlhaus]        no_results
[threatfox]      no_result

L1-06 enrich  2026-12-15T07:25:20Z  ioc=cdn-invoices.net  type=domain
[rdap]           registered=2026-11-29T08:51:40Z  registrar=<registrar>
[virustotal]     malicious=4 suspicious=1 undetected=24 harmless=65
[urlhaus]        found  urls=1  first=hxxps://cdn-invoices[.]net/stage2/a.bin  url_status=offline  threat=malware_download
[threatfox]      no_result

L1-06 enrich  2026-12-15T07:25:49Z  ioc=corp-internal-billing.com  type=domain
[rdap]           registered=2026-12-06T19:03:12Z  registrar=<registrar>
[virustotal]     malicious=0 suspicious=0 undetected=28 harmless=66
[urlhaus]        no_results
[threatfox]      no_result
```

خواندن :
‏`registered=2026-12-07` برای `corp-invoice-portal.com` : سه روز قبل از موج 2026-12-10. همان چیزی که L1-04 گفت، حالا با منبع registry. دامنه‌ی تازه در کنار یک email ‏billing، علامت قوی است.
‏`malicious=0` برای `corp-internal-billing.com` : دامنه‌ی چهار روزه هنوز reputation ندارد. این عدد ضعیف‌ترین شاهد ممکن است. دامنه‌ی تازه همیشه «سالم» به نظر می‌رسد.
‏URLhaus برای `cdn-invoices.net` : یک URL با همان path ‏`/stage2/a.bin` که FakeNet در L1-04 دید. دو منبع مستقل (sandbox تو و URLhaus) یک چیز را می‌گویند.
‏`url_status=offline` : مهاجم payload را برداشته. یعنی دیگر نمی‌توانی آن را از اینترنت بگیری، و نباید هم بخواهی.

یک تله‌ی lab :
این سه دامنه برای lab ساخته شده‌اند. در اینترنت واقعی ممکن است اصلاً ثبت نشده باشند (RDAP جواب 404 می‌دهد)، یا مال یک نفر کاملاً بی‌ربط باشند.
اگر RDAP واقعی تاریخ دیگری داد، داده‌ی بیرونی را به حادثه‌ی lab نسبت نده. این همان خطایی است که در کار واقعی هم پیش می‌آید : IOC‌ای که در گزارش اشتباه تایپ شده، و lookup ‏reputation یک دامنه‌ی بی‌گناه را «مخرب» نشان می‌دهد.

#### A6. درجه‌بندی منبع‌ها

هر ادعا را جدا درجه بده :

| ادعا | منبع | درجه | چرا |
|---|---|---|---|
| ‏`corp-invoice-portal.com` در 2026-12-07 ثبت شد | ‏RDAP، registry | ‏A1 | ‏registry منبع اصلی است، و با زمان موج جور است |
| ‏`cdn-invoices.net` payload پخش کرده | ‏URLhaus | ‏B1 | ‏URLhaus معمولاً دقیق است. sandbox خودت (L1-04) همان path را دید، پس تأیید مستقل داری |
| ‏`185.220.101.47` یک سرور mail مرتبط با دامنه‌ی جعلی است | ‏InternetDB | ‏B2 | ‏hostname با دامنه‌ی مهاجم جور است. ولی snapshot است و تاریخش معلوم نیست |
| ‏`185.220.101.47` سابقه‌ی abuse دارد | ‏AbuseIPDB | ‏C3 | ‏crowd-sourced، 7 گزارش‌دهنده، دسته‌ی گزارش را نمی‌دانی |
| ‏`185.220.101.47` مخرب است | ‏VirusTotal، 3 engine | ‏C4 | عدد پایین، دلیل نامعلوم |
| ‏hash ‏attachment ناشناس است | ‏VirusTotal، MalwareBazaar | ادعا نیست | نبودن داده، حکم نمی‌سازد |

ستون «درجه» را در ticket بیاور. Tier 2 از روی آن می‌فهمد به کدام خط تکیه کند.

#### A7. ‏map به ATT&CK v20.1

| ‏Technique | ‏Tactic | شاهد | ‏detection strategy |
|---|---|---|---|
| ‏T1566.001 Spearphishing Attachment | ‏Initial Access (TA0001) | ‏attachment ‏HTML در T-1040 | ‏DET0236 (از خلاصه‌ی صفحه؛ دوباره ببین) |
| ‏T1566.002 Spearphishing Link | ‏Initial Access (TA0001) | لینک «View invoice» به `corp-invoice-portal.com` | – |
| ‏T1027.006 HTML Smuggling | ‏Stealth (TA0005) | ‏HTML یک ISO را با Blob می‌سازد | ‏DET0313 |
| ‏T1553.005 Mark-of-the-Web Bypass | ‏Defense Impairment (TA0112) | ‏LNK داخل ISO بدون MotW | ‏DET0257 |
| ‏T1204.002 Malicious File | ‏Execution (TA0002) | ‏s.rahimi روی `INVOICE.lnk` کلیک کرد | – |
| ‏T1059.001 PowerShell | ‏Execution (TA0002) | ‏`powershell.exe -w hidden -nop -enc` (PID 7312) | – |
| ‏T1071.001 Web Protocols | ‏Command and Control (TA0011) | ‏PowerShell به `cdn-invoices.net:443` (Sysmon 3 و 22) | ‏DET0027 |
| ‏T1105 Ingress Tool Transfer | ‏Command and Control (TA0011) | ‏GET ‏`/stage2/a.bin` فقط در sandbox و URLhaus دیده شد، روی WS02 نه | محتمل، تأییدنشده روی host |
| ‏T1583.001 Acquire Infrastructure: Domains | ‏Resource Development (TA0042) | ‏RDAP : سه دامنه 3 تا 11 روز قبل از موج ثبت شدند | از intelligence، نه از log |

‏DET0027 را به‌عنوان چک‌لیست استفاده کن.
‏AN0075 درباره‌ی ترافیک HTTP و HTTPS غیرمنتظره از process‌هایی مثل PowerShell است. سؤالی که از آن درمی‌آید : «در lab، این telemetry را داریم؟»
‏Sysmon 3 روی WS02 : بله، process و مقصد.
‏Sysmon 22 روی WS02 : بله، نام دامنه.
‏SNI در Zeek ssl.log : بله، اگر mirror این جریان را دیده (L1-03).
محتوای HTTPS : نه. TLS ‏decrypt نمی‌شود. پس ادعای «C2» فقط بر اساس process و مقصد است، نه محتوای فرمان. این را در ticket بنویس.

یک ناهمخوانی که خواهی دید :
در Wazuh، alert‌های L1-04 ‏field ‏`rule.mitre.tactic` دارند که Wazuh از پایگاه ATT&CK داخلی خودش پر می‌کند.
اگر آن پایگاه قدیمی‌تر از v19 باشد، برای T1027.006 و T1553.005 هنوز «Defense Evasion» می‌بینی.
این را اصلاح نکن، فقط بدان. ticket با map خودت و نسخه‌ی v20.1 نوشته می‌شود، نه با field ‏Wazuh.

#### A8. ‏enrichment block در ticket

اسکریپت با `--ticket` یک بلوک آماده‌ی ticket می‌سازد، با IOC‌های defang‌شده :

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py --ticket 185.220.101.47 corp-invoice-portal.com cdn-invoices.net corp-internal-billing.com 3f1a9c2e7b4d6a8e0c5f2d1b9a7e4c6d8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c
```

بلوک نهایی، بعد از اضافه کردن درجه‌ها و map با دست :

```text
T-1040  ADDENDUM  ENRICHMENT  (2026-12-15, analyst on SRV-LNX01)   TLP:AMBER
Looked up externally (lookup only, no upload): 1 hash, 1 IP, 3 domains. Not looked up: URL path, mailbox data, internal names.
Lookup time (UTC): 2026-12-15T07:18Z - 07:26Z. Results are what the sources said at that time.

IOC                                   Result                                              Grade
3f1a9c2e...f4a6b8c (sha256)           not found in VT, MalwareBazaar, ThreatFox           n/a (absence)
185[.]220[.]101[.]47                  hosting VPS, mail ports, hostname mail.corp-internal-billing[.]com,
                                      AbuseIPDB 34 (12 reports / 7 users), not Tor, not mass scanner        B2 / C3
corp-invoice-portal[.]com             registered 2026-12-07 (RDAP), VT 1/94               A1
cdn-invoices[.]net                    registered 2026-11-29, URLhaus: /stage2/a.bin malware_download (offline);
                                      matches our sandbox (L1-04)                          B1
corp-internal-billing[.]com           registered 2026-12-06, VT 0/94 (too new for reputation)            A1

ATT&CK v20.1: T1566.001, T1566.002 (TA0001); T1027.006 (TA0005 Stealth); T1553.005 (TA0112 Defense Impairment);
              T1204.002, T1059.001 (TA0002); T1071.001 (TA0011); T1105 (probable, sandbox only);
              T1583.001 (TA0042, from RDAP, not from logs)
Conclusion: attacker infrastructure is dedicated (not shared). IP block = short-term value only.
            Domain age + behaviour rules (L1-04 101415) are the durable controls.
Not checked: passive DNS history of the three domains (no free source in this lab).
```

### 3.4 بخش B : feed در Wazuh با CDB list (08:10)

#### B1. ‏feed

‏`L1-06-lab-feed.csv` یک feed ساختگی است که شکل feed‌های واقعی را دارد، با همان مشکل‌های واقعی‌شان.
ستون‌ها :

| ستون | معنی | مثال |
|---|---|---|
| ‏`indicator` | خود IOC | ‏`198.51.100.23` |
| ‏`type` | ‏`ipv4` یا `domain` | ‏`ipv4` |
| ‏`threat` | ادعای feed | ‏`loader C2 (sandbox network contact)` |
| ‏`confidence` | عدد خود feed، 0 تا 100 | 80 |
| ‏`first_seen`، `last_seen` | تاریخ از دید feed | ‏`2026-12-14`، `2026-12-15` |
| ‏`expires` | انقضای اعلام‌شده؛ خالی یعنی feed چیزی نگفته | – |
| ‏`source` | نام feed | ‏`OpenC2Feed-community` |
| ‏`tlp` | برچسب اشتراک | ‏`TLP:CLEAR` |
| ‏`reference` | لینک گزارش | ‏`https://feed.example/ioc/88412` |
| ‏`related` | ‏IOC مرتبط که feed گفته | ‏`upd-sync-cdn.example` |

ستون `related` را جدی بگیر. در سناریوی بخش 4 کلید حل همین است.

#### B2. تبدیل به CDB

‏`L1-06-feed-to-cdb.py` این قاعده‌ها را اجرا می‌کند :
‏IP خصوصی، loopback، رزرو و multicast را رد می‌کند. استثنا : `10.10.99.0/24` با `source=LAB-TEST` و سوئیچ `--allow-lab-test`.
‏IOC منقضی را رد می‌کند. اگر feed انقضا نداده، پیش‌فرض : IP ‏30 روز بعد از `last_seen`، دامنه 90 روز.
هر چیزی را که در `L1-06-allowlist.txt` است رد می‌کند. دامنه با زیردامنه‌هایش، IP با CIDR.
‏IOC با `TLP:RED` را بدون `--allow-red` وارد نمی‌کند (بخش 2.10).
تکراری‌ها را یکی می‌کند و بیشترین confidence را نگه می‌دارد.
‏confidence 75 و بالاتر به list ‏`high`، پایین‌تر به list ‏`low`.
‏IPv6 را در این نسخه رد می‌کند، چون کلید CDB با `:` دردسر quoting دارد (بخش 10.4).
محدوده‌های مستندسازی (`192.0.2.0/24`، `198.51.100.0/24`، `203.0.113.0/24`) را عمداً قبول می‌کند، چون feed این lab آن‌ها را جای IP اینترنتی گذاشته. روی feed واقعی سوئیچ `--reject-documentation` را اضافه کن.
هر ردیف با `source=LAB-TEST`، چه IP چه دامنه، بدون `--allow-lab-test` با دلیل `lab_test` رد می‌شود.
‏`--dry-run` تصمیم‌ها را نشان می‌دهد و چیزی نمی‌نویسد. قبل از وصل کردن یک feed تازه، اول همین را بزن.

روی wazuh (10.10.10.50)، با root. فایل‌ها را از SRV-LNX01 کپی کن، یا از پوشه‌ی پروژه :

```bash
mkdir -p /opt/l106 /var/ossec/etc/lists/l106
cp L1-06-feed-to-cdb.py L1-06-lab-feed.csv L1-06-allowlist.txt /opt/l106/
python3 /opt/l106/L1-06-feed-to-cdb.py \
  --feed /opt/l106/L1-06-lab-feed.csv \
  --allowlist /opt/l106/L1-06-allowlist.txt \
  --out-dir /var/ossec/etc/lists/l106 \
  --today 2026-12-15 --allow-lab-test
echo "exit=$?"
```

‏`--today` فقط برای تکرار دقیق این تمرین است. در cron آن را نگذار تا تاریخ واقعی استفاده شود.
‏`L1-06-allowlist.txt` یک خط comment‌شده برای `198.51.100.23` دارد که در سناریوی بخش 4 فعال می‌شود. تا آن‌جا comment بماند، وگرنه خروجی تو با خروجی زیر فرق می‌کند.

خروجی نمونه :

```text
L1-06 feed-to-cdb  today=2026-12-15  feed=/opt/l106/L1-06-lab-feed.csv  rows=15
  kept   high  ipv4    3   192.0.2.150, 198.51.100.23, 10.10.99.5 (LAB-TEST)
  kept   low   ipv4    1   203.0.113.66
  kept   high  domain  3   upd-sync-cdn.example, login-corp-internal.example, l106-canary.test (LAB-TEST)
  kept   low   domain  0
  drop   expired       1   203.0.113.200 (last_seen 2026-06-20, default ttl 30d)
  drop   private       1   10.10.10.10
  drop   allowlist     2   8.8.8.8 (8.8.8.8/32), windowsupdate.com (windowsupdate.com)
  drop   tlp_red       1   192.0.2.77 (use --allow-red only with the source's consent)
  drop   duplicate     1   198.51.100.23 (kept confidence 80)
  drop   invalid       1   line 15: '999.1.2.3' is not a valid ipv4
  drop   ipv6          1   2001:db8::bad
wrote /var/ossec/etc/lists/l106/l106-ip-high (3), l106-ip-low (1), l106-domain-high (3), l106-domain-low (0)
wrote /var/ossec/etc/lists/l106/l106-manifest.csv (15 decisions)
lists changed: yes
exit=0
```

هر خط drop یک درس است :
‏`10.10.10.10` در یک feed عمومی یعنی کسی IP داخلی شبکه‌ی خودش را export کرده. اگر این خط وارد list می‌شد، DC01 هر ثانیه alert می‌ساخت. یک IP خصوصی در feed، نشانه‌ی کیفیت پایین کل آن feed است.
‏`8.8.8.8` و `windowsupdate.com` : ‏sandbox‌ها هر اتصال نمونه را ثبت می‌کنند، از جمله تست DNS و به‌روزرسانی Windows.
‏`203.0.113.200` : ‏`last_seen` شش ماه پیش، بدون انقضا. ‏feed آن را هنوز می‌فرستد. اسکریپت نه.
‏`192.0.2.77` با TLP:RED : مال یک briefing است. در SIEM مشترک نمی‌رود.

#### B3. ‏list‌ها و rule‌ها در Wazuh

فرمت CDB هر خط `key:value` است. فایل `l106-ip-high` :

```text
192.0.2.150:VendorX-partner|C2 team server (analyst verified)|90|2027-01-15
198.51.100.23:OpenC2Feed-community|loader C2 (sandbox network contact)|80|2027-01-14
10.10.99.5:LAB-TEST|lab canary|100|2026-12-31
```

‏Wazuh مقدار بعد از `:` را در alert نشان نمی‌دهد. اسکریپت آن را برای انسان نوشته : وقتی hit آمد، با `grep` روی همین فایل منبع و confidence را می‌بینی.

‏list‌ها را در بلوک `<ruleset>` فایل `/var/ossec/etc/ossec.conf` تعریف کن. خطوط آماده در `L1-06-wazuh-ossec-lists.xml` است. فقط چهار خط `<list>` را داخل `<ruleset>` موجود اضافه کن؛ `<ruleset>` تازه نساز.

```bash
cp L1-06-wazuh-rules.xml /var/ossec/etc/rules/
chown -R wazuh:wazuh /var/ossec/etc/lists/l106 /var/ossec/etc/rules/L1-06-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/L1-06-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
grep -i "l106" /var/ossec/logs/ossec.log | tail -n 5
```

‏CDB list موقع شروع analysisd ساخته و بارگذاری می‌شود. هر تغییر list یعنی restart ‏manager.
تأیید : خروجی `grep` نباید هیچ خط `ERROR` یا `WARNING` درباره‌ی `l106` داشته باشد. اگر «could not load list» دیدی، مسیر در rule، مسیر در `ossec.conf` و فایل روی دیسک باید دقیقاً یکی باشند، و کاربر `wazuh` باید بتواند بخواندشان.

‏rule‌ها، خلاصه :

| ‏rule | ‏level | شرط | چرا این level |
|---|---|---|---|
| 101600 | 10 | ‏FW01 ‏block، مبدأ LAN، مقصد در `ip-high` | یک host داخلی سعی کرده به IOC قوی برسد. block یعنی موفق نشد، نه یعنی مهم نیست |
| 101601 | 12 | ‏FW01 ‏pass، مبدأ LAN، مقصد در `ip-high` | اتصال برقرار شد |
| 101602 | 5 | ‏FW01 ‏block، مقصد در `ip-low` | ‏context، نه triage فوری |
| 101603 | 7 | ‏FW01 ‏pass، مقصد در `ip-low` | ‏context |
| 101604 | 4 | ‏FW01 ‏block ورودی، مبدأ در `ip-high` | سروصدای اینترنت. برای pivot مفید است، برای صف نه |
| 101610 | 10 | ‏Sysmon 3، مقصد در `ip-high` | ‏process را هم داریم |
| 101611 | 10 | ‏Sysmon 22، نام در `domain-high` | ‏DNS از host |
| 101612 | 5 | ‏Sysmon 22، نام در `domain-low` | ‏context |

هیچ‌کدام `<mitre>` ندارند. دلیلش در بخش 2.14 آمد : hit در feed ‏technique نیست.
‏rule‌های FW01 به 87701 (block) و 87700 (بقیه، یعنی pass) آویزان‌اند. درس shadowing در L1-02 همین‌جا هم صدق می‌کند : rule ‏block اگر زیر 87700 بود، هیچ‌وقت ارزیابی نمی‌شد.

#### B4. تست rule ‏FW01 با wazuh-logtest

روی wazuh :

```bash
/var/ossec/bin/wazuh-logtest -v
```

این خط را paste کن. یک block ساختگی از WS01 به IP ‏high است، به همان فرمت filterlog ‏L1-02 :

```text
Dec 15 08:31:02 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,44120,0,DF,6,tcp,52,10.10.10.21,192.0.2.150,52811,443,0,S,2045113871,,64240,,mss;nop;wscale;nop;nop;sackOK
```

خروجی نمونه (خلاصه، ساختگی) :

```text
**Phase 2: Completed decoding.
        name: 'pf'
        action: 'block'
        dstip: '192.0.2.150'
        dstport: '443'
        protocol: 'tcp'
        srcip: '10.10.10.21'
        srcport: '52811'
**Phase 3: Completed filtering (rules).
        id: '101600'
        level: '10'
        description: 'L1-06: LAN host 10.10.10.21 tried high-confidence feed IP 192.0.2.150:443 (blocked by FW01)'
        groups: '['local', 'l106', 'threat_intel', 'firewall', 'feed_hit']'
        firedtimes: '1'
**Alert to be generated.
```

خواندن :
‏`name: 'pf'` : ‏decoder داخلی pfSense و OPNsense. اگر چیز دیگری دیدی، header ‏syslog را با L1-02 مقایسه کن.
‏`id: '101600'` : زنجیره درست است : 87700، بعد 87701 (block)، بعد 101600 (lookup در list).
اگر به‌جای 101600، rule ‏87701 ماند، یا list بارگذاری نشده، یا IP در list نیست. `grep 192.0.2.150 /var/ossec/etc/lists/l106/l106-ip-high` را بزن.

یک تست منفی هم بزن : همان خط را با مقصد `203.0.113.5` بده. باید فقط 87701 بماند و alert ساخته نشود. اگر 101600 آمد، lookup به‌جای IP روی چیز دیگری کار می‌کند.

#### B5. ‏canary ‏DNS از WS01

روی WS01، در PowerShell کاربر عادی :

```powershell
Resolve-DnsName -Name l106-canary.test -ErrorAction SilentlyContinue
Get-Date -Format o
```

جواب DNS ‏NXDOMAIN است (هیچ zone ای برایش نیست). Sysmon 22 query ناموفق را هم ثبت می‌کند، با `QueryStatus` غیرصفر.
در Wazuh، Threat Hunting :

```text
rule.id:101611 and agent.name:WS01
```

‏alert نمونه (ساختگی، فقط field‌های مهم) :

```json
{
  "timestamp": "2026-12-15T08:36:17.402+0000",
  "rule": { "id": "101611", "level": 10,
            "description": "L1-06: DNS query for high-confidence feed domain l106-canary.test by C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe on WS01.corp.internal",
            "groups": ["local", "l106", "threat_intel", "feed_hit", "sysmon"] },
  "agent": { "id": "002", "name": "WS01", "ip": "10.10.10.21" },
  "data": { "win": {
    "system": { "eventID": "22", "computer": "WS01.corp.internal" },
    "eventdata": { "queryName": "l106-canary.test", "queryStatus": "9003",
                   "queryResults": "-", "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                   "processId": "5524", "user": "CORP\\m.ahmadi" } } }
}
```

خواندن :
‏`queryStatus: 9003` : کد خطای DNS ویندوز برای نام ناموجود (DNS_ERROR_RCODE_NAME_ERROR). یعنی جواب نگرفت. برای یک دامنه‌ی C2 واقعی هم مهم است : host سعی کرد، حتی اگر نام resolve نشد.
‏`image` و `user` : همین دو field است که FW01 هیچ‌وقت ندارد. وقتی hit از Sysmon بیاید، نصف triage انجام شده.
‏`queryName` دقیقاً با کلید list ‏match شد. ‏`a.l106-canary.test` ‏match نمی‌شود : ‏`match_key` تطابق کامل است، نه پسوند. این محدودیت در بخش 5 آمده.

اگر alert نیامد، به این ترتیب چک کن : event ‏22 در archives هست؟ (اگر نه، config ‏Sysmon آن را exclude کرده) نام group ‏Sysmon 22 در Wazuh 4.14.11 همان `sysmon_event_22` است؟ (بخش 10.4) نام field در `<list field=…>` درست است؟

#### B6. به‌روزرسانی شبانه

روی wazuh، فایل `/etc/cron.d/l106-feed` :

```text
# L1-06: rebuild feed lists at 05:30 UTC, restart the manager only if a list changed (exit 0)
30 5 * * * root /usr/bin/python3 /opt/l106/L1-06-feed-to-cdb.py --feed /opt/l106/L1-06-lab-feed.csv --allowlist /opt/l106/L1-06-allowlist.txt --out-dir /var/ossec/etc/lists/l106 --allow-lab-test --quiet; rc=$?; [ "$rc" -eq 0 ] && /usr/bin/systemctl restart wazuh-manager; [ "$rc" -le 10 ] || logger -t l106-feed "feed-to-cdb failed rc=$rc"
```

کد خروج اسکریپت : 0 یعنی list عوض شد، 10 یعنی تغییری نبود، 2 یعنی خطا.
‏`--allow-lab-test` در cron عمدی است. بدون آن، اجرای شبانه canary‌های `10.10.99.5` و `l106-canary.test` را حذف می‌کند، list عوض می‌شود و exit به‌جای 10، صفر می‌شود. این سوئیچ فقط در lab است؛ روی feed مشتری آن را نگذار.
‏feed خالی (فقط header یا فایل صفر بایتی) با کد 2 رد می‌شود و list‌ها دست نمی‌خورند. دانلود ناموفق معمولاً همین شکل را دارد، و نباید list‌های دیروز را پاک کند.
در lab، feed یک فایل محلی است. در کار واقعی، یک مرحله‌ی دانلود قبل از این دستور می‌آید، و آن مرحله هم باید شکست را log کند. feed ای که بی‌صدا دانلود نمی‌شود، یعنی list‌های دیروز تا ابد می‌مانند.

### 3.5 بخش C : چک ID‌های ATT&CK در rule‌های این کتاب (08:50)

‏rule‌هایی که در فصل‌های قبل نوشته شد، بعضی قبل از تثبیت نام‌های v19 بوده‌اند.
این بخش آن‌ها را با STIX رسمی ATT&CK v20.1 چک می‌کند، نه با حافظه‌ی کسی.

#### C1. دانلود STIX

روی SRV-LNX01 (از alias موقت `raw.githubusercontent.com`) :

```bash
mkdir -p ~/attack && cd ~/attack
curl -sSLo enterprise-attack-20.1.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
sha256sum enterprise-attack-20.1.json
python3 -c "import json;d=json.load(open('enterprise-attack-20.1.json'));print(d['type'],len(d['objects']))"
```

تأیید : خط آخر باید `bundle` و یک عدد چندهزارتایی چاپ کند. اگر فایل خیلی کوچک است، احتمالاً یک صفحه‌ی خطای 404 دانلود شده. نام دقیق فایل نسخه‌دار را در مخزن `mitre-attack/attack-stix-data` ببین (بخش 10.4). فایل بدون شماره‌ی نسخه، `enterprise-attack.json`، همیشه آخرین نسخه است.
‏hash فایل را در ticket تغییر بنویس. یعنی دقیقاً با کدام نسخه چک کردی.

#### C2. اجرا

اسکریپت را روی workstation خودت، در ریشه‌ی پوشه‌ی پروژه، اجرا کن (فایل STIX را از SRV-LNX01 بیاور) :

```bash
python3 L1-06/L1-06-attack-id-audit.py --stix enterprise-attack-20.1.json BASE-01 BASE-02 BASE-03 BASE-05 L1-02 L1-03 L1-04 L1-05 L1-06
```

اسکریپت در فایل‌های `.xml`، `.yml` و `.rules` دنبال ID‌هایی مثل `T1685.004` و tag‌های tactic در Sigma مثل `attack.defense-evasion` می‌گردد.
برای هر ID می‌گوید : معتبر، revoked (با جایگزین از رابطه‌ی `revoked-by`)، deprecated، یا ناموجود. tactic فعلی را هم از `kill_chain_phases` چاپ می‌کند.
با `--include-md` متن فصل‌ها را هم می‌گردد.

خروجی نمونه (ساختگی، ولی مکان‌ها از فایل‌های واقعی این کتاب) :

```text
L1-06 attack-id-audit  stix=enterprise-attack-20.1.json  (Enterprise ATT&CK v20.1, 23 files scanned)
OK          L1-03/L1-03-wazuh-rules.xml:106      T1685      Disable or Modify Tools              [defense-impairment]
OK          BASE-02/BASE-02-wazuh-rules.xml:204  T1685.004  Disable or Modify Linux Audit ...    [defense-impairment]
OK          BASE-02/BASE-02-wazuh-rules.xml:293  T1070.004  File Deletion                        [stealth]
OLD-TACTIC  L1-04/L1-04-sigma-rules.yml:29       attack.defense-evasion  (no such tactic in this bundle)
            techniques in the same rule: T1553.005 [defense-impairment]  -> suggest: attack.defense-impairment
OLD-TACTIC  L1-04/L1-04-sigma-rules.yml:59       attack.defense-evasion
            techniques in the same rule: T1204.002 [execution], T1553.005 [defense-impairment] -> suggest: attack.defense-impairment
OLD-TACTIC  L1-04/L1-04-sigma-rules.yml:85       attack.defense-evasion
            techniques in the same rule: T1027.006 [stealth], T1204.002 [execution] -> suggest: attack.stealth
summary: ids=41 ok=41 revoked=0 deprecated=0 unknown=0  tactic-tags=19 old=3
```

با `--include-md`، خط‌های اضافه‌ی نمونه :

```text
REVOKED     L1-02/L1-02-siem-log-pipeline.md:451  T1562.002  -> T1685.001 Disable or Modify Windows Event Log [defense-impairment]
REVOKED     L1-02/L1-02-siem-log-pipeline.md:451  T1562.001  -> T1685     Disable or Modify Tools [defense-impairment]
REVOKED     L1-02/L1-02-siem-log-pipeline.md:451  T1070.001  -> T1685.005 Clear Windows Event Logs [defense-impairment]
```

این سه خط پیش‌بینی من از روی نام‌هاست. جایگزین واقعی همان است که اسکریپت از STIX تو چاپ می‌کند.

خواندن :
‏`OK` : ‏ID در v20.1 هست و revoked نیست. tactic داخل کروشه، phase name رسمی STIX است.
‏`OLD-TACTIC` : ‏tag ‏tactic که در این نسخه نیست. پیشنهاد اسکریپت از tactic ‏technique‌های همان rule درمی‌آید. اگر rule چند technique با tactic‌های متفاوت دارد، هر دو tag را بگذار.
‏`REVOKED` : ‏ID قدیمی، با جایگزین رسمی. در rule آن را عوض کن و در commit بنویس «remap to ATT&CK v20.1».
کار اصلاح فایل‌های L1-04 و متن L1-02 با خودت است. این فصل بیرون از `L1-06/` چیزی را عوض نمی‌کند. فهرست کار در بخش 10.2 است.

### 3.6 جمع‌کردن (09:20)

1. ‏`raw.githubusercontent.com` را از alias ‏`TI_APIS` حذف کن. Apply.
2. ‏rule ‏`L1-06-ENRICH-OUT` می‌ماند. enrichment کار روزانه است و سناریوی بخش 4 هم به آن نیاز دارد. در as-built ثبتش کن (بخش 10.2).
3. ‏list‌ها، rule‌ها و cron روی wazuh می‌مانند.
4. ‏snapshot بعد از تغییر :

```bash
bash L1-03-pve-snapshots.sh shutdown-all
bash L1-03-pve-snapshots.sh snapshot post_l106_20261215 "after L1-06: ENRICH-OUT rule, l106 lists, rules 1016xx, cron"
bash L1-03-pve-snapshots.sh start-all
```

5. ‏canary ‏L1-03 را دوباره اجرا کن (`L1-03-Invoke-LabCanary.ps1` و `L1-03-lab-health-check.py`). rule‌های تازه نباید هیچ canary قبلی را shadow کنند. به‌خصوص 101303 (FW01 ‏block روی 65001) باید هنوز PASS باشد، چون 101600 هم زیر 87701 است. 101600 فقط وقتی match می‌شود که مقصد در list باشد، پس نباید تداخل کند. ولی ادعا را با اجرا ثابت کن، نه با استدلال.

## 4. سناریوی عملی : IP ‏feed به firewall خورد. مهم است؟

### 4.1 صورت مسئله

چهارشنبه 16 دسامبر 2026، شیفت صبح.
‏list‌های feed دیروز ساعت 08:10 ساخته شدند و cron امروز 05:30 بدون تغییر اجرا شد (exit 10).

ساعت 07:41 اولین alert می‌آید، و تا 08:04 دو alert دیگر :

```text
2026-12-16T07:41:09Z  rule 101600 level 10  FW01  L1-06: LAN host 10.10.10.22 tried high-confidence feed IP 198.51.100.23:443 (blocked by FW01)
2026-12-16T07:52:33Z  rule 101600 level 10  FW01  L1-06: LAN host 10.10.10.21 tried high-confidence feed IP 198.51.100.23:443 (blocked by FW01)
2026-12-16T08:03:47Z  rule 101600 level 10  FW01  L1-06: LAN host 10.10.10.10 tried high-confidence feed IP 198.51.100.23:443 (blocked by FW01)
```

‏SOC lead در chat :
«feed می‌گوید C2. سه host در 25 دقیقه، یکی‌اش DC01، یکی‌اش WS02 که هفته‌ی پیش در T-1040 آلوده شد. تا 08:30 بگو مهم است یا نه. escalate کنیم؟ IP را روی همه‌ی firewall‌ها بلاک کنیم؟»

‏ticket : ‏`T-1060`، باز شده 07:43، ack تو 07:45.

محیط :
‏WS02 : طبق یادداشت بستن T-1040 (فرض این فصل)، در 2026-12-11 ساعت 10:30 از template دوباره ساخته و به دامنه join شد، و password ‏s.rahimi عوض شد.
‏LAN به اینترنت دسترسی ندارد، جز SRV-LNX01 به `TI_APIS`. همه‌ی اتصال‌های خروجی دیگر روی FW01 با default deny بلاک و log می‌شوند.
‏DNS : همه از DC01، و DC01 از FW01. یعنی نام‌های اینترنتی resolve می‌شوند، اتصال نه.

شاهد داده‌شده ۱، خط‌های خام FW01 برای WS02 (در archives، با همان فرمت L1-02) :

```text
Dec 16 07:41:09 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,22617,0,DF,6,tcp,52,10.10.10.22,198.51.100.23,51544,443,0,S,3311862091,,64240,,mss;nop;wscale;nop;nop;sackOK
Dec 16 07:41:10 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,22618,0,DF,6,tcp,52,10.10.10.22,198.51.100.23,51544,443,0,S,3311862091,,64240,,mss;nop;wscale;nop;nop;sackOK
Dec 16 07:41:12 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,22619,0,DF,6,tcp,52,10.10.10.22,198.51.100.23,51544,443,0,S,3311862091,,64240,,mss;nop;wscale;nop;nop;sackOK
```

شاهد داده‌شده ۲، خط manifest ‏feed :

```text
indicator,type,list,decision,source,threat,confidence,first_seen,last_seen,expires,tlp,reference,related
198.51.100.23,ipv4,high,kept,OpenC2Feed-community,loader C2 (sandbox network contact),80,2026-12-14,2026-12-15,2027-01-14,TLP:CLEAR,https://feed.example/ioc/88412,upd-sync-cdn.example
```

### 4.2 خواسته‌ها

1. حکم با شاهد : True Positive، Benign True Positive یا False Positive.
2. جواب صریح به سؤال SOC lead : مهم است؟ escalate؟ block؟
3. اقدام و درخواست tuning، اگر لازم است.
4. ‏ticket ‏T-1060 با قالب L1-01، تا 08:30.

### 4.3 حل

#### گام 1 : alert خام چه می‌گوید (07:45)

سه خط شاهد ۱ را field به field بخوان :
‏`block,in` روی `vtnet1` : ‏FW01 بسته را روی interface ‏LAN، در جهت ورود به FW01، بلاک کرده. یعنی ترافیک از داخل به بیرون است. «in» این‌جا یعنی «وارد FW01 شد»، نه «ورودی از اینترنت».
‏`02f4bab031b57d1e30553ce08e0ec131` : همان tracker ‏default deny که در L1-02 دیدی. هیچ rule عبوری برای WS02 به اینترنت نیست.
‏`10.10.10.22,198.51.100.23,51544,443` : ‏WS02 از پورت 51544 به 443.
‏`S` و sequence ‏`3311862091` در هر سه خط یکسان : یک اتصال واحد و retransmission ‏SYN، نه سه اتصال. فاصله‌ی retransmit به تنظیم TCP ویندوز بستگی دارد.
نتیجه : WS02 سعی کرد یک اتصال HTTPS باز کند. هیچ بسته‌ای از FW01 بیرون نرفت. هیچ داده‌ای رد و بدل نشد.

‏junior این‌جا می‌گوید «بلاک شد، پس مهم نیست».
غلط است. block خروجی یعنی یک چیزی داخل شبکه می‌خواست بیرون برود. اگر آن چیز C2 باشد، فردا از راه دیگری می‌رود. سؤال این است که چه چیزی، و چرا.

#### گام 2 : ادعای feed دقیقاً چیست (07:48)

شاهد ۲ را بخوان :
‏`threat=loader C2 (sandbox network contact)` : ‏provenance در خود متن است. این IP در sandbox دیده شده که یک نمونه به آن وصل شده. ادعا «این IP سرور C2 است» نیست. ادعا «یک بدافزار در sandbox به این IP وصل شد» است. این دو خیلی فرق دارند.
‏`confidence=80` : عدد خود feed. تعریفش را نمی‌دانی.
‏`first_seen=2026-12-14` : دو روز پیش.
‏`related=upd-sync-cdn.example` : ‏feed این IP را از دامنه‌ی `upd-sync-cdn.example` درآورده. یعنی نمونه دامنه را resolve کرده و به IP رسیده. IOC اصلی دامنه است، IP مشتق است.
درجه‌ی اولیه : منبع C (feed ‏community، بدون سابقه در محیط ما)، ادعا 3 (ممکن است درست باشد). C3.

#### گام 3 : ‏prevalence و سابقه (07:50)

در Wazuh، Threat Hunting، بازه‌ی 7 روز :

```text
rule.id:101600 and data.dstip:198.51.100.23
```

نتیجه : همان 3 alert. ولی list‌ها دیروز 08:10 ساخته شدند. پس Wazuh نمی‌تواند بگوید قبل از دیروز چه بود.
سابقه‌ی بلندتر از NSM می‌آید. Security Onion، Hunt، بازه‌ی 30 روز :

```text
event.dataset:conn AND destination.ip:198.51.100.23 | groupby source.ip
```

خروجی نمونه (ساختگی) :

```text
source.ip       count
10.10.10.22     14
10.10.10.21     11
10.10.10.10      9
```

با کلیک روی هر گروه، رکوردهای Zeek :

```text
ts                        uid                 id.orig_h    id.orig_p  id.resp_h      id.resp_p  conn_state  history
2026-12-05T11:02:44.118Z  C8fK2a1lW0qZr7Jd3e  10.10.10.21  50311      198.51.100.23  443        S0          S
2026-12-05T13:47:20.905Z  CwT9m3bRzQ1yV6k8Hc  10.10.10.10  61822      198.51.100.23  443        S0          S
...
2026-12-16T07:41:09.004Z  Cq7Lw1eNf0Rk2Xa5Bd  10.10.10.22  51544      198.51.100.23  443        S0          S
```

خواندن :
‏`conn_state S0` و `history S` : فقط SYN از سمت WS02، هیچ جوابی. با block روی FW01 جور است.
مهم‌ترین چیز ستون `ts` است : اولین تلاش 2026-12-05، روز ساخت lab. یعنی 5 روز قبل از T-1040، و 9 روز قبل از این‌که feed این IP را ببیند.
یک رفتار که قبل از حادثه و قبل از ادعای feed وجود داشته، به احتمال زیاد رفتار عادی سیستم است. ولی «احتمال زیاد» حکم نیست. باید process را ببینی.

#### گام 4 : کدام process (07:55)

در Wazuh، Sysmon 22 روی هر سه host در یک ثانیه‌ی قبل از هر block :

```text
data.win.system.eventID:22 and data.win.eventdata.queryResults:*198.51.100.23*
```

‏event نمونه روی WS02 (ساختگی، فقط field‌های مهم) :

```text
UtcTime        : 2026-12-16 07:41:08.902
ProcessId      : 1688
QueryName      : ctldl.windowsupdate.com
QueryStatus    : 0
QueryResults   : type:  5 wu-ctl.cdn-edge.example;::ffff:198.51.100.23;
Image          : C:\Windows\System32\svchost.exe
User           : NT AUTHORITY\NETWORK SERVICE
```

خواندن :
‏`UtcTime 07:41:08.902` : ‏0.1 ثانیه قبل از اولین block. ترتیب درست است : اول DNS، بعد اتصال.
‏`QueryName ctldl.windowsupdate.com` : نام Microsoft که Windows برای دانلود فهرست certificate‌های قابل اعتماد و ممنوع (CTL) استفاده می‌کند.
‏`QueryResults` : زنجیره‌ی جواب. `type: 5` یعنی CNAME به `wu-ctl.cdn-edge.example` (نام stand-in یک CDN)، و آخرش A record ‏`198.51.100.23`. نام CNAME واقعی در محیط تو فرق دارد.
‏`Image svchost.exe` و `User NETWORK SERVICE` : یک سرویس سیستم، نه یک کاربر.
همین الگو روی WS01 در 07:52:33 و روی DC01 در 08:03:47 تکرار شده.

‏svchost چند سرویس را میزبانی می‌کند. کدام؟ روی WS02، در PowerShell با دسترسی admin (‏CORP\it.admin) :

```powershell
Get-CimInstance Win32_Service -Filter "ProcessId = 1688" | Select-Object Name, DisplayName, StartName
```

خروجی نمونه :

```text
Name     DisplayName            StartName
----     -----------            ---------
CryptSvc Cryptographic Services NT Authority\NetworkService
```

‏CryptSvc همان سرویسی است که به‌روزرسانی root certificate و CTL را انجام می‌دهد.
‏PID ‏svchost بعد از reboot عوض می‌شود. این دستور را همان روز بزن، نه هفته‌ی بعد. اگر WS02 در این فاصله reboot شده بود، از Sysmon 1 همان PID در زمان boot استفاده کن.

#### گام 5 : ‏pivot به IOC اصلی (08:00)

‏feed گفت IP از دامنه‌ی `upd-sync-cdn.example` آمده. سؤال درست : آیا هیچ host در lab این دامنه را پرسیده؟
‏Wazuh، بازه‌ی 30 روز :

```text
data.win.eventdata.queryName:upd-sync-cdn.example or rule.id:101611
```

‏Security Onion، بازه‌ی 30 روز :

```text
dns.query.name:"upd-sync-cdn.example"
```

نتیجه در هر دو : صفر.
یک query وسیع‌تر هم بزن، چون ممکن است بدافزار یک زیردامنه یا نام دیگری روی همان IP بپرسد :

```text
data.win.system.eventID:22 and data.win.eventdata.queryResults:*198.51.100.23*
```

‏DQL در Wazuh dashboard مثل OQL ‏Security Onion ‏`groupby` ندارد. در Discover ستون `data.win.eventdata.queryName` را اضافه کن، یا روی همین field در فهرست field‌ها کلیک کن تا پنج مقدار پرتکرار را نشان دهد. برای شمارش کامل، یک Visualize جدولی با terms روی همین field بساز.
نتیجه‌ی نمونه : فقط `ctldl.windowsupdate.com`، در 34 event از 3 host.

یعنی در 30 روز، تنها دلیلی که هر host در lab به این IP رسیده، یک نام Microsoft بوده.

#### گام 6 : ‏enrichment بیرونی (08:05)

حالا، و نه قبل‌تر، lookup بیرونی. روی SRV-LNX01 :

```bash
~/l106-venv/bin/python /opt/l106/L1-06-enrich.py 198.51.100.23 upd-sync-cdn.example
```

در lab تو اسکریپت این IP را lookup نمی‌کند و `[skip] documentation range` چاپ می‌کند، چون `198.51.100.23` یک آدرس مستندسازی است که جای IP واقعی CDN نشسته. خروجی زیر نشان می‌دهد یک IP واقعی CDN معمولاً چه جوابی می‌گیرد.

خروجی نمونه (ساختگی) :

```text
L1-06 enrich  2026-12-16T08:05:31Z  ioc=198.51.100.23  type=ipv4
[abuseipdb]      score=0  reports=0  distinct_users=0  last_reported=None
                 usage_type=Content Delivery Network  isp=EXAMPLE-CDN  country=<cc>  is_tor=False  whitelisted=True
[greynoise]      noise=False  riot=True  classification=benign  name=EXAMPLE-CDN
[internetdb]     ports=[80, 443]  hostnames=['a198-51-100-23.deploy.cdn-edge.example']  tags=['cdn']  vulns=0
[onionoo]        no relay found for this address
[virustotal]     malicious=2 suspicious=0 undetected=29 harmless=63  as_owner=EXAMPLE-CDN  asn=64500  network=198.51.100.0/24
[threatfox]      found  1 result: ioc=198.51.100.23:443  threat_type=botnet_cc  malware=unknown loader  confidence=50
                 first_seen=2026-12-14 09:12:40 UTC  reporter=<community user>  tags=['sandbox']

L1-06 enrich  2026-12-16T08:05:58Z  ioc=upd-sync-cdn.example  type=domain
[skip]           reserved or documentation TLD (.example): not looked up
```

خواندن :
‏`riot=True classification=benign name=EXAMPLE-CDN` : ‏GreyNoise این IP را زیرساخت شناخته‌شده‌ی یک CDN می‌داند. ‏RIOT یعنی «این سرویس معمولی است و ترافیک به آن عادی است».
‏`usage_type=Content Delivery Network` در AbuseIPDB، `asn=64500` و `as_owner=EXAMPLE-CDN` در VirusTotal : همان تصویر. یک IP مشترک CDN.
‏`malicious=2` : ‏2 از 94. روی یک IP ‏CDN که هزاران سایت پشتش‌اند، این عدد عملاً صفر است. چند سایت بد پشت هر CDN بزرگی هست.
‏ThreatFox با `tags=['sandbox']` و `confidence=50`، با `first_seen` همان روزی که feed هم دیده : احتمالاً feed ‏community از همین گزارش ساخته شده. یعنی «دو منبع» در واقع یک منبع‌اند. این را circular reporting می‌گویند.
‏`upd-sync-cdn.example` lookup نشد، چون `.example` یک TLD مستندسازی است. در یک حادثه‌ی واقعی، این همان IOC ای است که باید lookup کنی.

درجه‌ی نهایی ادعای feed : منبع C، ادعا 4 (مشکوک). C4.

#### گام 7 : ‏context ‏host‌ها (08:10)

‏WS02 دوباره ساخته شده و از 2026-12-11 هیچ alert از rule‌های 1014xx (L1-04) ندارد :

```text
agent.name:WS02 and rule.level >= 10 and timestamp >= "2026-12-11T10:30:00"
```

نتیجه : فقط 101600 امروز.
‏DC01 و WS01 هم در 7 روز گذشته alert سطح 10 به بالا جز همین ندارند.
سابقه‌ی WS02 در T-1040 احتمال قبلی را بالا می‌برد، و درست بود که اول WS02 را نگاه کردی. ولی شاهد امروز به رفتار CryptSvc اشاره می‌کند که روی DC01 و WS01 هم هست، با سابقه از 2026-12-05.

#### گام 8 : حکم (08:14)

‏**False Positive.**
دلیل در یک خط : ‏rule درست کار کرد (IP در list بود)، ولی IOC ‏feed روی یک IP مشترک CDN است و تنها اتصال‌ها در lab، سرویس CryptSvc ویندوز برای `ctldl.windowsupdate.com` است، از 2026-12-05، قبل از T-1040 و قبل از ورود IP به feed.
طبق تعریف L1-01 : false positive یعنی rule روی چیزی fire شد که مخرب نبود. این‌جا منطق rule درست بود و داده‌ی ورودی‌اش (feed) غلط بود. باز هم false positive است، با علت ریشه‌ای «کیفیت feed».

#### گام 9 : جواب به SOC lead و اقدام (08:16)

جواب کوتاه، همان‌طور که در chat می‌فرستی :

```text
T-1060: not a compromise. False Positive. No escalation, no block.
- 3 hosts = Windows CryptSvc fetching the certificate trust list (ctldl.windowsupdate.com), seen since 2026-12-05.
- The IP is a shared CDN edge (GreyNoise RIOT benign, AbuseIPDB "Content Delivery Network").
- Feed entry came from a sandbox network contact; the real IOC is the domain upd-sync-cdn.example: 0 hits in 30 days (Wazuh + SO).
- Blocking the IP would break CTL updates on every Windows host in a network with internet egress.
Fix: allowlist the IP for 90 days, demote sandbox-contact IPs to the low list, keep the domain in high. Ticket T-1060.
```

اقدام‌ها :
یک : allowlist با انقضا. در `L1-06-allowlist.txt` روی wazuh، خط comment‌شده‌ی `198.51.100.23/32` را فعال کن. هر خط allowlist ticket، دلیل و تاریخ بازبینی دارد.
دو : تنزل IP‌های «sandbox contact». cron را با سوئیچ `--demote 'sandbox network contact'` به‌روز کن. هر IOC ای که `threat` اش با این الگو جور شود، صرف‌نظر از confidence، به list ‏`low` می‌رود.
سه : دامنه در `high` می‌ماند. `upd-sync-cdn.example` هنوز IOC معتبر است. اگر روزی host‌ای آن را بپرسد، 101611 با level 10 خبر می‌دهد.
چهار : بازخورد به feed. چون feed ‏TLP:CLEAR است، می‌توانی گزارش false positive را با شاهد (RIOT، ASN، CNAME Microsoft) برایش بفرستی. hostname و IP داخلی lab را در آن گزارش نگذار.
پنج : بلاک نکن. نه در lab، نه در پیشنهاد برای مشتری.

اجرا روی wazuh :

```bash
sed -i 's|^# *198\.51\.100\.23/32|198.51.100.23/32|' /opt/l106/L1-06-allowlist.txt
grep -n '198.51.100.23' /opt/l106/L1-06-allowlist.txt
python3 /opt/l106/L1-06-feed-to-cdb.py --feed /opt/l106/L1-06-lab-feed.csv \
  --allowlist /opt/l106/L1-06-allowlist.txt --out-dir /var/ossec/etc/lists/l106 \
  --allow-lab-test --demote 'sandbox network contact'
rc=$?; echo "exit=$rc"; [ "$rc" -eq 0 ] && systemctl restart wazuh-manager
```

خروجی نمونه (خلاصه) :

```text
  kept   high  ipv4    2   192.0.2.150, 10.10.99.5 (LAB-TEST)
  drop   allowlist     3   198.51.100.23 (198.51.100.23/32), 8.8.8.8 (8.8.8.8/32), windowsupdate.com (windowsupdate.com)
lists changed: yes
exit=0
```

و خط cron را هم با `--demote 'sandbox network contact'` به‌روز کن.

### 4.4 تأیید

1. ‏logtest با خط اول شاهد ۱ : باید فقط 87701 بماند و alert ساخته نشود.
2. ‏logtest با خط B4 (مقصد `192.0.2.150`) : هنوز 101600. یعنی کل list را خراب نکردی.
3. ‏canary ‏DNS از WS01 (بخش 3.4 گام B5) : هنوز 101611. یعنی دامنه‌ها سالم‌اند.
4. تا پایان شیفت، `rule.id:101600 and data.dstip:198.51.100.23` باید صفر باشد. اگر نبود، manager ‏restart نشده یا cron نسخه‌ی قدیمی allowlist را خوانده.
5. ‏`l106-manifest.csv` را ببین : `198.51.100.23` با `decision=drop_allowlist`.

### 4.5 ‏ticket نهایی

```text
Ticket ID        : T-1060
Title            : Feed IP 198.51.100.23 (high) blocked outbound from WS02, WS01, DC01 - CryptSvc CTL fetch
Severity         : P3 -> P4 (shared CDN IP, OS service, no session established)
Status           : Closed
Analyst / shift  : <you> / day shift
Alert time (UTC) : 2026-12-16T07:41:09Z (first of 3)
Ack time (UTC)   : 2026-12-16T07:45:00Z
Verdict time(UTC): 2026-12-16T08:14:00Z

1. SUMMARY
   WS02, WS01 and DC01 tried HTTPS to 198.51.100.23, listed as "loader C2" by a community feed. All attempts were
   Windows CryptSvc fetching ctldl.windowsupdate.com, which resolves to a shared CDN edge. Blocked by FW01, no session.

2. ALERT
   Rule ID / name / level : 101600 / LAN host tried high-confidence feed IP (blocked) / 10
   Log source             : FW01 filterlog via syslog, pf decoder (87700 -> 87701 -> 101600)
   Why it fired           : dstip 198.51.100.23 in etc/lists/l106/l106-ip-high (feed OpenC2Feed-community, conf 80)

3. CONTEXT
   Host   : WS02 workstation (rebuilt 2026-12-11 after T-1040), WS01 workstation, DC01 domain controller
   User   : NT AUTHORITY\NETWORK SERVICE (CryptSvc), no interactive user involved
   Source / destination : LAN -> internet, TCP 443, default deny on FW01
   Approved change or test in this window : no (lists built under CHG-2026-040 on 2026-12-15)

4. EVIDENCE
   - 07:41:09Z FW01  block 10.10.10.22:51544 -> 198.51.100.23:443, SYN only, 3 retransmits, tracker 02f4bab0... (default deny)
   - 07:41:08.902Z WS02 Sysmon 22  svchost.exe PID 1688 (CryptSvc) ctldl.windowsupdate.com -> CNAME wu-ctl.cdn-edge.example -> 198.51.100.23
   - 07:52:33Z WS01 and 08:03:47Z DC01: same pattern
   - SO Zeek conn, 30 days: 34 connections from .22, .21, .10 to 198.51.100.23:443, all S0, first 2026-12-05T11:02:44Z
   - Wazuh + SO, 30 days: 0 DNS queries for the feed's related domain upd-sync-cdn.example
   - Enrichment 08:05Z: GreyNoise RIOT benign (EXAMPLE-CDN), AbuseIPDB 0 / Content Delivery Network, VT 2/94, AS64500
   - ThreatFox 1 entry, conf 50, tag sandbox, same first_seen as the feed (probably the same origin)
   Queries used :
   - Wazuh : rule.id:101600 and data.dstip:198.51.100.23
   - Wazuh : data.win.system.eventID:22 and data.win.eventdata.queryResults:*198.51.100.23*
   - Wazuh : data.win.eventdata.queryName:upd-sync-cdn.example or rule.id:101611
   - SO    : event.dataset:conn AND destination.ip:198.51.100.23 | groupby source.ip
   - SO    : dns.query.name:"upd-sync-cdn.example"

5. ANALYSIS
   Did the activity really happen : yes, connection attempts happened
   Did it succeed                 : no, blocked by default deny; Zeek S0
   Scope (other hosts / users)    : 3 hosts, all CryptSvc, since 2026-12-05 (before T-1040 and before the feed entry)
   ATT&CK (version)               : none; no adversary behaviour observed (v20.1)

6. VERDICT
   False Positive
   Reason in one line : feed IOC is a shared CDN IP derived from a sandbox network contact; only OS traffic to a Microsoft name.

7. ACTIONS
   Taken (who, when UTC)  : <you>, 08:20Z, allowlist 198.51.100.23/32 (review 2027-03-16), lists rebuilt, manager restarted
   Recommended            : demote "sandbox network contact" IPs to the low list (cron updated 08:24Z); keep upd-sync-cdn.example in high;
                            do NOT block 198.51.100.23 anywhere
   Escalated to / at      : not escalated; SOC lead informed 08:16Z in chat
   Tuning / root-cause request : TUN-2026-012 feed quality review of OpenC2Feed-community (FP rate, provenance field)

8. NOT CHECKED / OPEN QUESTIONS
   - Real CNAME chain of ctldl.windowsupdate.com in this lab (stand-in names in this ticket)
   - Whether Sysmon 3 logs blocked attempts on these hosts (Sysmon 22 + FW01 + Zeek used instead)

9. IOCs
   - 198[.]51[.]100[.]23 : NOT an IOC for this environment (shared CDN). Allowlisted with expiry.
   - upd-sync-cdn[.]example : still a valid IOC from the feed. No hits.
```

### 4.6 چه چیزی باعث می‌شد مهم باشد

همین alert، با این تفاوت‌ها، حکم را عوض می‌کرد :

| اگر این را دیده بودی | چرا مهم می‌شد |
|---|---|
| ‏process ‏`powershell.exe`، `rundll32.exe` یا یک exe در `%APPDATA%` به‌جای CryptSvc | ‏LOLBin یا binary ناشناس که به IP ‏C2 وصل می‌شود، همان AN0075 در DET0027 |
| ‏Sysmon 22 برای `upd-sync-cdn.example` | ‏IOC اصلی feed در محیط تو دیده شده |
| فقط یک host، و اولین بار بعد از یک alert دیگر روی همان host | ‏prevalence پایین و ترتیب زمانی مشکوک |
| ‏`pass` به‌جای `block`، و در Zeek `conn_state SF` با حجم بالا | اتصال برقرار شد و داده رفت |
| ‏GreyNoise بدون RIOT، hostname مشابه دامنه‌ی مهاجم، پورت‌های عجیب در InternetDB | زیرساخت اختصاصی، مثل A4 |
| تلاش‌ها با فاصله‌ی منظم، شب و روز | الگوی beacon (BASE-05) |

### 4.7 خلاصه‌ی روش

1. ‏rule و event خام : جهت، نتیجه، یک یا چند اتصال.
2. ادعای feed را دقیق بخوان : provenance، تاریخ، IOC مرتبط.
3. ‏prevalence و سابقه از داده‌ی خودت، با NSM برای قبل از وجود rule.
4. ‏process روی host.
5. ‏pivot به IOC اصلی، نه مشتق.
6. ‏lookup بیرونی، آخر.
7. حکم، جواب صریح به سؤال، اقدام با انقضا، و tuning.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏VirusTotal اول، داده‌ی خودت بعد. ترتیب برعکس است. داده‌ی داخلی رایگان، معتبر و بی‌نشت است.
- ‏upload فایل مشتری در VirusTotal یا sandbox عمومی. نشت داده است. فقط hash.
- ‏lookup نام داخلی، IP خصوصی یا email کارمند در سرویس عمومی. هم بی‌فایده، هم نشت.
- «VirusTotal ‏0 از 90، پس سالم است.» برای فایل تازه یا دامنه‌ی تازه، 0 یعنی «هنوز کسی ندیده».
- «1 یا 2 از 90، پس مخرب است.» روی IP مشترک یا دامنه‌ی معروف، سروصداست.
- «block شد، پس مهم نیست.» برای ورودی معمولاً درست است. برای خروجی نه.
- ‏feed بدون انقضا. هر IP بعد از چند هفته صاحب دیگری پیدا می‌کند. انقضای پیش‌فرض بگذار، حتی اگر feed نگذاشته.
- ‏allowlist بدون ticket و تاریخ بازبینی. شش ماه بعد کسی نمی‌داند چرا هست. allowlist هم نقطه‌ی کور است.
- ‏allowlist کردن کل range یک CDN. مهاجم هم می‌تواند پشت همان CDN باشد. IP را allowlist کن، دامنه‌ی مخرب را نگه دار، و detection را به process و دامنه ببر.
- شمردن دو منبع که هر دو از یک گزارش آمده‌اند به‌عنوان دو تأیید. circular reporting. ‏first_seen و reporter را مقایسه کن.
- ‏map کردن «IP در feed» به T1071 یا هر technique دیگری. hit در feed رفتار نیست.
- ‏map بدون نسخه. «Defense Evasion» در یک rule جدید یعنی نویسنده v19 را ندیده.
- اعتماد به `rule.mitre.tactic` در Wazuh به‌عنوان نسخه‌ی فعلی ATT&CK. از پایگاه داخلی Wazuh می‌آید.
- ‏CDB ‏`match_key` روی دامنه تطابق کامل است. `a.upd-sync-cdn.example` با کلید `upd-sync-cdn.example` جور نمی‌شود. برای زیردامنه‌ها یا دامنه‌ی کامل هر FQDN را در list بگذار، یا در Security Onion با wildcard ‏hunt کن.
- ‏hash در Sysmon یک field ترکیبی است (`SHA256=…,MD5=…,IMPHASH=…`، بسته به config). CDB ‏lookup روی کل field کار نمی‌کند. lookup ‏hash در Wazuh به decoder یا integration جدا نیاز دارد. در این فصل hash‌ها دستی lookup شدند.
- ‏API key در اسکریپت، ticket یا Git. key جای امن خودش را دارد : فایل با mode 600 یا secret manager.
- استفاده از key رایگان در پروژه‌ی تجاری. شرایط VirusTotal و abuse.ch صریح است.
- ‏IOC با TLP:RED در ابزار مشترک. اول از منبع بپرس.
- ‏TLP:WHITE در سند تازه. TLP 2.0 آن را CLEAR کرده.
- نوشتن «TLP: Amber» با فاصله. شکل رسمی `TLP:AMBER` است.
- ‏IOC ساختگی lab که با اینترنت واقعی برخورد می‌کند. lookup دامنه یا IP ساختگی جواب دنیای واقعی را می‌دهد، نه lab را. در lab از محدوده‌های مستندسازی و `.example` استفاده کن، مثل سناریوی این فصل.

## 6. بینش‌های senior در برابر junior

### 6.1 جهت block

موقعیت : ‏firewall یک IP ‏feed را بلاک کرده و alert آمده.
‏junior : ‏«block شد، پس تهدید دفع شد.» ‏ticket را می‌بندد.
‏senior : اول جهت را نگاه می‌کند. block ورودی از اینترنت تقریباً همیشه سروصدای scan است و برای pivot نگه داشته می‌شود. block خروجی از داخل یعنی یک process داخل شبکه می‌خواست بیرون برود. block جلوی این بار را گرفت، نه جلوی آن process را.
درس : ‏block خروجی یک سؤال است، نه یک جواب.

### 6.2 دامنه را allowlist کردی، IP هنوز hit می‌دهد

موقعیت : ‏`windowsupdate.com` در allowlist است، ولی alert ‏IP ‏feed روی ترافیک Windows Update می‌آید.
‏junior : ‏«allowlist کار نمی‌کند» یا «پس این ترافیک Windows Update نیست، مشکوک است».
‏senior : می‌داند allowlist دامنه فقط روی list دامنه اثر دارد. IP مشترک CDN در feed ‏IP هنوز هست، و IP ‏feed از sandbox درآمده که همان CDN را دیده. علت را در provenance ‏feed پیدا می‌کند و IP‌های «sandbox contact» را به list ‏low می‌برد.
درس : ‏IOC ‏IP روی زیرساخت مشترک، ضعیف‌ترین IOC ممکن است، حتی اگر feed به آن 80 داده باشد.

### 6.3 ‏hash پیدا نشد

موقعیت : ‏attachment یک phishing هدفمند در VirusTotal و MalwareBazaar نیست.
‏junior : ‏«هیچ‌جا نیست، پس احتمالاً سالم است» یا «پس تحلیلش ممکن نیست».
‏senior : می‌داند HTML smuggling و payload‌های هدفمند اغلب برای هر گیرنده hash جدا دارند. نبودن hash را حکم نمی‌داند. سراغ رفتار می‌رود : detonation در sandbox ایزوله (L1-04) و telemetry روی host. برای scope، hash‌ها را بین mailbox‌ها و host‌های خودش مقایسه می‌کند.
درس : پایین هرم، نبودن چیزی را ثابت نمی‌کند.

### 6.4 ‏upload در VirusTotal

موقعیت : یک فایل Excel مشکوک از email مدیر مالی مشتری.
‏junior : فایل را در VirusTotal ‏upload می‌کند تا «سریع ببیند».
‏senior : فقط hash را lookup می‌کند. فایل‌های upload‌شده برای مشترکان پولی قابل دانلودند، و سند مالی مشتری با یک کلیک عمومی می‌شود. اگر hash نتیجه نداشت، نمونه را در sandbox ایزوله‌ی خودش اجرا می‌کند. حتی lookup یک دامنه‌ی تازه و هدفمند را در حادثه‌ی فعال با incident lead هماهنگ می‌کند، چون lookup هم ردپا دارد.
درس : ‏lookup بله، upload هرگز، مگر با اجازه‌ی کتبی صاحب داده.

### 6.5 بلاک IP ‏CDN

موقعیت : ‏feed یک IP را C2 می‌داند و سه host به آن وصل شده‌اند. مدیر می‌گوید «همه‌جا بلاکش کن».
‏junior : بلاک می‌کند. یک ساعت بعد help desk گزارش خطای certificate و به‌روزرسانی می‌گیرد.
‏senior : قبل از بلاک می‌پرسد IP مال کیست. RIOT، usage type و ASN را می‌بیند. اگر مشترک است، به‌جای IP روی دامنه‌ی مخرب و process کنترل می‌گذارد. بلاک IP مشترک containment نیست؛ قطعی سرویس است که شبیه containment به نظر می‌رسد.
درس : قبل از هر بلاک بپرس «چه چیز دیگری پشت این IP است؟»

### 6.6 دو منبع، یک منبع

موقعیت : ‏feed ‏community و ThreatFox هر دو یک IP را C2 می‌دانند.
‏junior : ‏«دو منبع مستقل تأیید کردند.» درجه‌ی اطمینان را بالا می‌برد.
‏senior : ‏first_seen، reporter و tag‌ها را مقایسه می‌کند. هر دو یک روز، هر دو با tag ‏sandbox. نتیجه می‌گیرد feed احتمالاً از ThreatFox ساخته شده. یک منبع است که دو بار دیده شده.
درس : تأیید مستقل یعنی مسیر مشاهده‌ی مستقل، نه دو سایت متفاوت.

### 6.7 ‏rule ‏Sigma با tactic قدیمی

موقعیت : گزارش coverage تیم می‌گوید «Defense Impairment : صفر rule».
‏junior : نتیجه می‌گیرد تیم در این tactic کور است و پروژه‌ی نوشتن rule تعریف می‌کند.
‏senior : اول tag‌ها را با STIX نسخه‌ی فعلی چک می‌کند. rule‌هایی مثل MotW bypass هنوز `attack.defense-evasion` دارند و ابزار coverage آن‌ها را در هیچ tactic فعلی نمی‌شمارد. اول remap، بعد تصمیم.
درس : ‏coverage map بدون نسخه‌ی ATT&CK، عدد غلط با اطمینان بالا است.

### 6.8 رفتاری که از feed قدیمی‌تر است

موقعیت : ‏hit ‏feed روی چند host، یکی‌شان host یک حادثه‌ی قبلی.
‏junior : حادثه‌ی قبلی را دلیل می‌گیرد : «آلودگی برگشته».
‏senior : در NSM ‏first seen این رفتار در محیط را پیدا می‌کند. وقتی اولین تلاش قبل از حادثه و قبل از ورود IOC به feed است، فرضیه‌ی «رفتار عادی سیستم» قوی می‌شود. بعد با process آن را ثابت می‌کند، نه با تاریخ.
درس : همیشه بپرس «این از کی در محیط ما هست؟» و جواب را از داده‌ای بگیر که قبل از rule وجود داشته.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ‏enrich یک یا چند IOC | ‏`L1-06-enrich.py` روی SRV-LNX01 | ‏lookup ‏hash، IP و دامنه در چند منبع | `~/l106-venv/bin/python /opt/l106/L1-06-enrich.py 198.51.100.23` |
| بلوک ticket | ‏`L1-06-enrich.py --ticket` | خروجی defang‌شده برای ticket | `~/l106-venv/bin/python /opt/l106/L1-06-enrich.py --ticket cdn-invoices.net` |
| خواندن IOC از فایل | ‏`L1-06-enrich.py --file` | ‏enrich کردن ستون value یک CSV ‏IOC | `~/l106-venv/bin/python /opt/l106/L1-06-enrich.py --file L1-04-iocs.csv --types sha256,ipv4,domain` |
| ‏feed به CDB | ‏`L1-06-feed-to-cdb.py` روی wazuh | ساخت list با انقضا، allowlist و دو سطح | `python3 /opt/l106/L1-06-feed-to-cdb.py --feed /opt/l106/L1-06-lab-feed.csv --allowlist /opt/l106/L1-06-allowlist.txt --out-dir /var/ossec/etc/lists/l106 --demote 'sandbox network contact'` |
| ‏IOC در list هست؟ | ‏grep روی wazuh | منبع و confidence یک hit | `grep -h '^198.51.100.23:' /var/ossec/etc/lists/l106/l106-ip-*` |
| تصمیم درباره‌ی یک IOC | ‏manifest | چرا IOC وارد شد یا نشد | `grep '198.51.100.23' /var/ossec/etc/lists/l106/l106-manifest.csv` |
| تست rule | ‏`wazuh-logtest -v` روی wazuh | زنجیره‌ی decoder و rule برای یک خط | `/var/ossec/bin/wazuh-logtest -v` و paste خط filterlog |
| ‏hit‌های feed | ‏Wazuh، Threat Hunting | همه‌ی hit‌های امروز | `rule.groups:feed_hit` |
| ‏hit یک IP | ‏Wazuh، Threat Hunting | ‏prevalence | `rule.id:101600 and data.dstip:198.51.100.23` |
| ‏DNS به یک IP | ‏Wazuh، Threat Hunting | کدام نام به این IP رسید | `data.win.system.eventID:22 and data.win.eventdata.queryResults:*198.51.100.23*` |
| ‏DNS برای یک دامنه | ‏Wazuh، Threat Hunting | ‏pivot به IOC اصلی | `data.win.eventdata.queryName:upd-sync-cdn.example` |
| سابقه‌ی اتصال | ‏Security Onion، Hunt | ‏first seen و prevalence قبل از rule | `event.dataset:conn AND destination.ip:198.51.100.23 \| groupby source.ip` |
| ‏DNS در NSM | ‏Security Onion، Hunt | همان pivot از دید شبکه | `dns.query.name:"upd-sync-cdn.example"` |
| ‏service پشت svchost | ‏PowerShell روی host، admin | کدام سرویس در این PID است | `Get-CimInstance Win32_Service -Filter "ProcessId = 1688" \| Select-Object Name, DisplayName, StartName` |
| ‏canary ‏DNS | ‏PowerShell روی WS01 | تست rule 101611 | `Resolve-DnsName -Name l106-canary.test -ErrorAction SilentlyContinue` |
| ‏AbuseIPDB دستی | ‏curl روی SRV-LNX01 | ‏CHECK یک IP | `curl -sG https://api.abuseipdb.com/api/v2/check --data-urlencode "ipAddress=198.51.100.23" -d maxAgeInDays=90 -H "Key: $ABUSEIPDB_API_KEY" -H "Accept: application/json"` |
| ‏VirusTotal دستی | ‏curl روی SRV-LNX01 | ‏lookup ‏hash | `curl -s -H "x-apikey: $VT_API_KEY" https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` |
| ‏MalwareBazaar دستی | ‏curl روی SRV-LNX01 | ‏get_info یک hash | `curl -s -X POST https://mb-api.abuse.ch/api/v1/ -H "Auth-Key: $ABUSECH_AUTH_KEY" -d query=get_info -d hash=3f1a9c2e7b4d6a8e0c5f2d1b9a7e4c6d8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c` |
| ‏ThreatFox دستی | ‏curl روی SRV-LNX01 | جست‌وجوی IOC | `curl -s -X POST https://threatfox-api.abuse.ch/api/v1/ -H "Auth-Key: $ABUSECH_AUTH_KEY" -d '{"query":"search_ioc","search_term":"198.51.100.23","exact_match":false}'` |
| ‏GreyNoise دستی | ‏curl روی SRV-LNX01 | ‏noise و RIOT | `curl -s https://api.greynoise.io/v3/community/198.51.100.23` |
| ‏InternetDB دستی | ‏curl روی SRV-LNX01 | پورت و hostname | `curl -s https://internetdb.shodan.io/198.51.100.23` |
| ‏Tor exit | ‏curl روی SRV-LNX01 | این IP ‏relay ‏Tor است؟ | `curl -s "https://onionoo.torproject.org/details?search=198.51.100.23"` |
| ‏RDAP دامنه | ‏curl روی SRV-LNX01 | تاریخ ثبت | `curl -sL https://rdap.org/domain/cdn-invoices.net \| jq '.events[] \| select(.eventAction=="registration")'` |
| ‏audit ‏ATT&CK | ‏`L1-06-attack-id-audit.py` روی workstation | ‏ID قدیمی و tag ‏tactic قدیمی در rule‌ها | `python3 L1-06/L1-06-attack-id-audit.py --stix enterprise-attack-20.1.json L1-02 L1-03 L1-04` |

## 8. سؤال‌های آزمون

اول همه را حل کن. پاسخ‌نامه آخر فصل است.

1. ‏(چندگزینه‌ای، آسان) در Pyramid of Pain، کدام سطح «Annoying» است؟
   الف) Domain Names
   ب) Network/Host Artifacts
   ج) Tools
   د) IP Addresses

2. ‏(چندگزینه‌ای، آسان) یک vendor برایت IOC‌هایی با برچسب `TLP:AMBER+STRICT` فرستاده. تو مشاور مستقل SOC برای سه مشتری هستی. کدام درست است؟
   الف) می‌توانی برای هر سه مشتری بفرستی، چون AMBER مشتری‌ها را شامل می‌شود.
   ب) فقط داخل سازمان خودت، نه برای مشتری‌ها.
   ج) می‌توانی در یک گروه اشتراک صنفی بگذاری.
   د) فقط برای همان کسی که پیام را گرفت؛ حتی همکارت هم نه.

3. ‏(کوتاه) در جواب GreyNoise Community، `"riot": true` یعنی چه، و چرا برای triage یک hit ‏feed مهم است؟

4. ‏(کوتاه) فرق revoked و deprecated در ATT&CK چیست؟ برای هر کدام بگو با rule‌ای که به آن map شده چه می‌کنی.

5. ‏(چندگزینه‌ای) در ATT&CK v20.1، ‏T1553.005 Mark-of-the-Web Bypass زیر کدام tactic است؟
   الف) Defense Evasion (TA0005)
   ب) Stealth (TA0005)
   ج) Defense Impairment (TA0112)
   د) Initial Access (TA0001)

6. ‏(خواندن log) این خط را بخوان. جهت ترافیک، نتیجه، و این‌که یک اتصال است یا چند اتصال؟

```text
Dec 16 09:12:40 FW01.corp.internal filterlog[51234]: 5,,,02f4bab031b57d1e30553ce08e0ec131,vtnet1,match,block,in,4,0x0,,128,30544,0,DF,6,tcp,52,10.10.10.21,192.0.2.150,53018,8443,0,S,1907734120,,64240,,mss;nop;wscale;nop;nop;sackOK
```

7. ‏(نوشتن rule) یک rule ‏Wazuh با ID ‏101613 و level 5 بنویس که وقتی Sysmon event 3 مقصدی در `etc/lists/l106/l106-ip-low` دارد fire شود. از همان سبک rule‌های 101610 استفاده کن.

8. ‏(نوشتن query) در Security Onion ‏Hunt، query ای بنویس که برای 30 روز گذشته نشان دهد کدام host‌های LAN به `192.0.2.150` اتصال زده‌اند، به تفکیک مبدأ.

9. ‏(خواندن خروجی) این جواب AbuseIPDB را تفسیر کن. چه چیزی مهم است و چه چیزی نه؟

```json
{"data":{"ipAddress":"203.0.113.66","isPublic":true,"ipVersion":4,"isWhitelisted":false,
 "abuseConfidenceScore":100,"countryCode":"<cc>","usageType":"Data Center/Web Hosting/Transit",
 "isp":"<hosting>","domain":"<hosting>.example","hostnames":[],"isTor":false,
 "totalReports":1840,"numDistinctUsers":312,"lastReportedAt":"2026-12-16T06:58:12+00:00"}}
```

10. ‏(کوتاه) چرا «VirusTotal ‏0 از 94» برای `corp-internal-billing.com` در بخش A5 ضعیف‌ترین شاهد ممکن است؟

11. ‏(چندگزینه‌ای) ادعایی از منبعی که «معمولاً قابل اعتماد» است، تأیید مستقل ندارد ولی با بقیه‌ی داده جور است. درجه‌ی Admiralty کدام است؟
    الف) A1
    ب) B2
    ج) C3
    د) F6

12. ‏(کوتاه) از v18 در ATT&CK، چه چیزی جای بخش Detection صفحه‌ی technique را گرفت؟ دو شیء تازه و شکل ID هر کدام را بنویس.

13. ‏(نوشتن query) در Wazuh ‏Threat Hunting، query ای بنویس که هر Sysmon 22 برای `upd-sync-cdn.example` یا هر زیردامنه‌اش را پیدا کند. چرا rule ‏101611 زیردامنه را نمی‌گیرد؟

14. ‏(خواندن log) در Sysmon 22، این `QueryResults` چه می‌گوید؟ `type:  5 wu-ctl.cdn-edge.example;::ffff:198.51.100.23;`

15. ‏(مصاحبه‌ای، از بینش 6.1) ‏SOC lead می‌گوید : «firewall بلاکش کرد، ticket را ببند.» ‏alert از نوع block خروجی به یک IP ‏feed با confidence بالا است. چه جواب می‌دهی؟

16. ‏(مصاحبه‌ای، از بینش 6.6) دو منبع یک IP را C2 می‌دانند. همکارت می‌گوید «دو تأیید مستقل داریم». چه چیزی را چک می‌کنی تا بفهمی واقعاً مستقل‌اند؟

17. ‏(مصاحبه‌ای، از بینش 6.4) مدیر مالی یک مشتری یک Excel مشکوک فرستاده. همکار جوانت می‌خواهد آن را در VirusTotal ‏upload کند. چه می‌گویی و چه می‌کنی؟

18. ‏(کوتاه) چرا `L1-06-feed-to-cdb.py` خط `10.10.10.10` را از feed رد کرد، و وجود این خط درباره‌ی کل feed چه می‌گوید؟

19. ‏(سناریو) بعد از اتصال WAN واقعی یک مشتری، rule ‏101604 (block ورودی از IP ‏high) روزی 400 alert می‌سازد، همه از scanner‌های شناخته‌شده به پورت 3389 و 22 روی IP عمومی firewall. هیچ pass ای نیست. چه می‌کنی؟ سه اقدام، با دلیل.

20. ‏(سناریو) ساعت 10:12، rule ‏101611 روی WS01 : ‏`msedge.exe`، کاربر `CORP\m.ahmadi`، ‏`queryName` ‏`login-corp-internal.example`، ‏`QueryStatus 0`. در manifest : `credential phishing`، confidence 75، ‏`TLP:AMBER+STRICT`، منبع `VendorX-partner`. گام‌های بعدی را به ترتیب بنویس. حکم‌های ممکن چیست؟ با چه کسی می‌توانی IOC را شریک شوی؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در پاسخ‌نامه‌ی مصاحبه، آخر فصل.

1. ‏[L1] ‏IOC چیست، و فرقش با TTP چیست؟ برای هر کدام یک مثال بزن.
2. ‏[L1] قدم به قدم بگو با یک IP مشکوک از یک alert ‏firewall چه می‌کنی.
3. ‏[L1] ‏Pyramid of Pain را توضیح بده. در triage روزانه کار تو را چطور عوض می‌کند؟
4. ‏[L1] ‏TLP چیست؟ ‏TLP:AMBER یعنی چه؟
5. ‏[L2] یک hash در VirusTotal پیدا نشد. این به تو چه می‌گوید؟
6. ‏[L2] قبل از این‌که یک threat feed را وارد SIEM کنی، کیفیتش را چطور می‌سنجی؟
7. ‏[L2] یک IP ‏feed روی 300 host در یک ساعت hit داده. outbreak است؟ اول چه چیزی را چک می‌کنی؟
8. ‏[L2] ساختار ATT&CK را توضیح بده. چه تغییری در نسخه‌های اخیر روی rule‌های تو اثر دارد؟
9. ‏[L2] از تجربه‌ی خودت بگو : یک بار که threat intelligence تو را به false positive رساند.
10. ‏[L2] می‌توانی attachment مشکوک یک مشتری را در VirusTotal ‏upload کنی؟
11. ‏[L3] برای یک مشتری 500 نفره با بودجه‌ی محدود، threat intelligence را چطور به SIEM وصل می‌کنی؟ طراحی‌ات را بگو.
12. ‏[L3] از کجا می‌فهمی یک feed پولی ارزش خریدن دارد؟
13. ‏[L3] ‏rule‌هایت را به ATT&CK ‏map کرده‌ای و می‌خواهی coverage map را به مشتری نشان دهی. تله‌هایش چیست؟

## 10. افزوده‌ها

### 10.1 تفاوت نسخه‌ها با baseline

این فصل «Web search: required, with baseline check» بود. نسخه‌های Instruction و بخش 0 سرفصل با منبع رسمی فعلی مقایسه شد. ‏baseline ‏lab تغییر نکرد.

| مورد | ‏baseline (Instruction یا سرفصل بخش 0) | وضعیت فعلی رسمی (11 دسامبر 2026) | اثر روی این فصل |
|---|---|---|---|
| ‏MITRE ATT&CK | ‏v20، منتشرشده 13 اکتبر 2026 | ‏v20.1، نسخه‌ی فعلی. صفحه‌ی Version History بازه‌ی v20.1 را از 13 اکتبر 2026 نشان می‌دهد و تاریخ جدایی برای v20.1 نمی‌دهد. L1-03 تاریخ 5 نوامبر 2026 را از changelog ثبت کرده بود؛ در این جلسه دوباره تأیید نشد | فصل با v20.1 نوشته شد |
| نام tactic دوم بعد از تقسیم v19 | سرفصل : «نام دقیق را چک کن» | ‏Defense Impairment، ‏TA0112. TA0005 حالا Stealth است. ماتریس Enterprise ‏15 tactic دارد | بخش 2.11 و 2.13 |
| ‏Detection در ATT&CK | در baseline نیست | از v18 : Detection Strategy (DETxxxx)، Analytic (ANxxxx)، Data Component (DCxxxx). Data Source منسوخ | بخش 2.12 و A7 |
| ‏Sigma tags | در baseline نیست | مشخصه‌ی Tags نسخه‌ی 1.1.0 (2023) هنوز defense_evasion را دارد. tag رسمی برای Stealth و Defense Impairment پیدا نکردم | بخش 3.5؛ فایل‌های Sigma این کتاب ناهمخوان‌اند |
| ‏Wazuh | ‏4.x؛ lab ‏4.14.11 | ‏4.14.11 در 25 نوامبر 2026، آخرین 4.x در مستندات. وضعیت GA برای 5.0 را تأیید نکردم؛ آخرین شاهد (اوت 2026) هنوز beta بود | بدون تغییر |
| ‏Security Onion | ‏2.4 (lab ‏2.4.211) | ‏2.4 از 1 اکتبر 2026 ‏EOL. خط فعلی 3.x، آخرین 3.4.0 در 2 نوامبر 2026 | ‏query‌های Hunt از مستندات 2.4. بعد از مهاجرت دوباره چک کن |
| ‏NIST SP 800-61r3 | نهایی، آوریل 2025 | نهایی 3 آوریل 2025 | بدون تغییر، در این فصل استفاده نشد |
| ‏CompTIA CySA+ | ‏V4، ‏CS0-004 از 23 ژوئن 2026 | همان، طبق صفحه‌ی CompTIA. تاریخ بازنشستگی CS0-003 در منابع غیررسمی ناهمخوان است | بدون اثر |
| ‏Cisco CBRCOR | ‏v1.2، صفحه‌ی آزمون هنوز v1.1 | همان : PDF ‏exam topics نسخه‌ی v1.2 (2 جولای 2025)، صفحه‌ی آزمون v1.1 | بدون اثر |
| ‏TLP | در baseline نیست | ‏TLP 2.0 از FIRST، معتبر از اوت 2022 | بخش 2.10 |
| ‏Sysmon | ‏15.21، schema 4.91 (BASE-01) | در این جلسه دوباره چک نشد | ‏field‌های Sysmon 22 و 3 از فصل‌های قبل |

### 10.2 افزوده‌های این فصل

- ‏**افزوده** : ‏`L1-06-attack-id-audit.py`. دلیل : جدول «ID قدیمی به جدید» از حافظه یا وبلاگ غلط درمی‌آید. اسکریپت جایگزین را از رابطه‌ی `revoked-by` در STIX رسمی می‌خواند و tag‌های tactic در Sigma را هم چک می‌کند. اولین اجرایش ناهمخوانی واقعی این کتاب را پیدا کرد (L1-04).
- ‏**افزوده** : کار remap که این فصل انجام نداد، چون بیرون از `L1-06/` چیزی را عوض نمی‌کند :
  - ‏`L1-04/L1-04-sigma-rules.yml` خط 29 و 59 : ‏`attack.defense-evasion` به `attack.defense-impairment` (T1553.005).
  - ‏`L1-04/L1-04-sigma-rules.yml` خط 85 : ‏`attack.defense-evasion` به `attack.stealth` (T1027.006).
  - ‏`L1-02/L1-02-siem-log-pipeline.md` خط 451 تا 453 : ‏T1562.002، T1562.001 و T1070.001 را با خروجی اسکریپت به ID‌های T1685 عوض کن و حدس «T1562 زیر TA0112» را با جواب رسمی جایگزین کن.
  - ‏`L1-04/L1-04-phishing-and-email-analysis.md` خط 202 : می‌گوید «در v20 نام Defense Evasion به Stealth تغییر کرده». تقسیم در v19 بود و فقط تغییر نام نبود؛ بخشی به Defense Impairment رفت.
  - شکل tag ‏Sigma برای tactic‌های تازه را قبل از remap در مخزن SigmaHQ چک کن (بخش 10.4).
- ‏**افزوده** : سوئیچ `--demote` در `L1-06-feed-to-cdb.py`. دلیل : درس اصلی T-1060. confidence عدد feed است؛ provenance را خودت باید وزن کنی.
- ‏**افزوده** : فایل `l106-manifest.csv` کنار list‌ها، با تصمیم هر IOC. دلیل : وقتی hit آمد، باید بدانی چرا IOC در list است، و وقتی hit نیامد، باید بدانی چرا نیست. Wazuh مقدار CDB را در alert نشان نمی‌دهد.
- ‏**افزوده** : قفل TLP:RED در `L1-06-feed-to-cdb.py`. دلیل : بخش 2.10. ابزار مشترک یعنی انتشار.
- ‏**افزوده** : ‏canary دامنه‌ی `l106-canary.test` و IP ‏`10.10.99.5` با منبع LAB-TEST. دلیل : rule ای که هیچ‌وقت fire نمی‌شود، ممکن است خراب باشد. همان روش canary ‏L1-03.
- ‏**افزوده** : گارد داخلی در `L1-06-enrich.py`. IP خصوصی، رزرو و مستندسازی، `corp.internal`، `.local`، `.internal`، `.test` و `.example` به سرویس بیرونی نمی‌روند. دلیل : بخش 2.8.
- ‏**افزوده** : کش 24 ساعته و فاصله‌ی 15 ثانیه بین درخواست‌های VirusTotal در `L1-06-enrich.py`. دلیل : سهمیه‌ی 4 در دقیقه و 500 در روز. در یک حادثه، تکرار lookup یک IOC سهمیه را می‌سوزاند.
- ‏**افزوده** : ‏`L1-06-enrich.py` رشته‌ای مثل `INVOICE.lnk` را دامنه حساب نمی‌کند. دلیل : با `--file L1-04-iocs.csv`، نام فایل‌ها شکل دامنه دارند و بدون این گارد به RDAP و VirusTotal می‌رفتند. پسوندهایی که TLD واقعی‌اند (مثل `.zip` و `.mov`) عمداً در این فهرست نیستند.
- ‏**افزوده** : ورودی defang‌شده (`185[.]220[.]101[.]47`، `hxxps`) در `L1-06-enrich.py` پذیرفته می‌شود، و سوئیچ `--internal-suffix` برای دامنه‌ی AD هر مشتری. دلیل : IOC معمولاً از ticket کپی می‌شود، و دامنه‌ی داخلی مشتری همیشه `corp.internal` نیست.
- ‏**افزوده** : در `L1-06-feed-to-cdb.py` : ‏`--dry-run`، رد feed خالی با کد 2، ‏`--reject-documentation` برای feed واقعی، و حفظ owner و mode فایل‌های list هنگام بازنویسی. دلیل : دانلود ناموفق نباید list‌ها را پاک کند، و list ای که کاربر `wazuh` نتواند بخواند یعنی rule ای که بی‌صدا کار نمی‌کند.
- ‏**افزوده** : ‏`--allow-lab-test` به خط cron بخش B6 اضافه شد. دلیل : بدون آن، اجرای شبانه canary‌ها را حذف می‌کرد و exit صبح 16 دسامبر به‌جای 10، صفر می‌شد.
- ‏**افزوده** : استفاده از Detection Strategy به‌عنوان چک‌لیست triage (گام A7). دلیل : analytic‌های ATT&CK می‌گویند برای تأیید یک technique چه telemetry دیگری لازم است، و gap ‏lab را نشان می‌دهند.
- ‏**افزوده** : ‏`L1-06-ti-triage-checklist.md`، یک صفحه کنار چک‌لیست L1-01 و L1-05.
- ‏**افزوده** : پیشنهاد ردیف تازه برای چک‌لیست سلامت L1-03 : «هفتگی : canary ‏DNS ‏l106 از WS01 و logtest خط B4؛ و exit code آخرین اجرای cron ‏l106-feed در syslog».
- ‏**افزوده** : به‌روزرسانی as-built ‏L1-03 (خودت اعمال کن) :
  - ‏FW01 : alias ‏`TI_APIS` و rule ‏`L1-06-ENRICH-OUT` (SRV-LNX01 به TCP 443)، ‏`CHG-2026-040`.
  - ‏SRV-LNX01 : نقش تازه‌ی host ‏enrichment؛ `/opt/l106`، ‏venv، فایل key با mode 600.
  - ‏wazuh : ‏`/var/ossec/etc/lists/l106/`، چهار `<list>` در `ossec.conf`، `L1-06-wazuh-rules.xml` ‏(101600 تا 101612)، ‏`/etc/cron.d/l106-feed`.
  - ‏allowlist ‏`198.51.100.23/32` با T-1060، بازبینی 2027-03-16.
  - محدودیت تازه : ‏SRV-LNX01 حالا به اینترنت راه دارد. اگر آلوده شود، این راه خروج است. ‏rule فقط به FQDN‌های alias اجازه می‌دهد و log دارد.
- ‏**افزوده** : بلوک پیشنهادی برای `HANDBOOK_STATE.md`، برای کپی دستی :

```text
### L1-06
- Tools added: L1-06-enrich.py on SRV-LNX01 (VT v3, AbuseIPDB v2, GreyNoise community v3, InternetDB, MalwareBazaar,
  ThreatFox, URLhaus, Onionoo, RDAP); Wazuh CDB lists from a feed (L1-06-feed-to-cdb.py on the manager, nightly cron 05:30 UTC).
- Lab changes: FW01 alias TI_APIS + rule L1-06-ENRICH-OUT (10.10.10.30 -> TCP 443 only), CHG-2026-040.
- Versions: ATT&CK v20.1 (Enterprise, 15 tactics, Stealth TA0005 + Defense Impairment TA0112), TLP 2.0, Wazuh 4.14.11,
  SO 2.4.211 (3.4.0 is current upstream), Sysmon 15.21/4.91.
- Files: L1-06-wazuh-rules.xml (101600-101612, range 101600-101699), L1-06-wazuh-ossec-lists.xml, L1-06-enrich.py,
  L1-06-feed-to-cdb.py, L1-06-lab-feed.csv, L1-06-allowlist.txt, L1-06-attack-id-audit.py, L1-06-ti-triage-checklist.md.
- Lists: /var/ossec/etc/lists/l106/{l106-ip-high,l106-ip-low,l106-domain-high,l106-domain-low,l106-manifest.csv}.
- Addresses/names: documentation stand-ins only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, AS64500, *.example);
  canaries 10.10.99.5 and l106-canary.test (source LAB-TEST).
- Evidence to keep: T-1040 addendum 2026-12-15 07:18-07:26Z; T-1060 2026-12-16 (WS02 07:41:09Z src port 51544, WS01 07:52:33Z,
  DC01 08:03:47Z, CryptSvc PID 1688 on WS02, ctldl.windowsupdate.com, first Zeek conn 2026-12-05T11:02:44Z, FP, allowlist
  198.51.100.23/32 review 2027-03-16, TUN-2026-012).
- Remap backlog: L1-04 sigma lines 29/59/85, L1-02 text lines 451-453, L1-04 text line 202.
- Uncertain: see L1-06 section 10.4.
```

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏attack.mitre.org، Updates و Version History | ‏v20.1 نسخه‌ی فعلی از 13 اکتبر 2026؛ v19.2 از 28 آوریل تا 12 اکتبر 2026؛ v18.1 از 28 اکتبر 2025؛ v17.1 از 22 آوریل 2025؛ تغییرهای v20 (T1697، T1698، T1699، T1700، T1685.007، C0064)؛ شمار Enterprise در v20 : ‏15 tactic، 227 technique، 479 sub-technique، 703 DET، 1770 analytic، 106 data component |
| ‏attack.mitre.org، TA0112 و TA0005 | نام و تعریف Defense Impairment و Stealth |
| ‏attack.mitre.org، T1685 | نام، tactic و هفت sub-technique |
| ‏attack.mitre.org، T1071.001 | ‏DET0027 و analytic‌های AN0075 تا AN0079 |
| ‏attack.mitre.org، T1027.006، T1553.005، T1566.001، T1090.003، T1595، T1105، T1204.002، T1059.001 | ‏tactic هر کدام در v20.1؛ DET0313، DET0257؛ DET0236 فقط از خلاصه |
| ‏attack.mitre.org، Updates October 2025 | جایگزینی Detection با Detection Strategy و Analytic در v18 و منسوخ شدن Data Source |
| ‏mitre-attack.github.io، attack-data-model | ‏Data Source تا مشخصه‌ی 4.0.0 برای سازگاری می‌ماند |
| ‏Elastic، Remap detection rules to ATT&CK v19 (vendor، فقط تأیید) | حذف Defense Evasion، ادغام T1562 در T1685 |
| ‏Sophos، وبلاگ DFIR درباره‌ی 15 tactic (vendor، فقط تأیید) | مثال‌های Stealth و Defense Impairment |
| ‏first.org/tlp | ‏TLP 2.0 از اوت 2022؛ تعریف دقیق RED، AMBER، AMBER+STRICT، GREEN، CLEAR؛ قاعده‌ی نوشتن؛ تعریف client و community |
| ‏docs.virustotal.com، Public vs Premium API، file-info، ip-object، domain-info | ‏4 در دقیقه، 500 در روز، منع استفاده‌ی تجاری؛ endpoint‌های v3؛ header ‏`x-apikey`؛ field‌های `last_analysis_stats`، `as_owner`، `network`، `first_submission_date`؛ هشدار اضافه شدن IOC جست‌وجوشده به dataset |
| ‏docs.abuseipdb.com | ‏endpoint ‏CHECK، header‌ها، `maxAgeInDays` پیش‌فرض 30 و حداکثر 365، field‌های جواب، معنی `isWhitelisted`، سهمیه‌ی پلن‌ها، HTTP 429 |
| ‏bazaar.abuse.ch/api، threatfox.abuse.ch/api، urlhaus.abuse.ch/api | ‏Auth-Key؛ `get_info` و `query_status`؛ `search_ioc` و field‌های جواب؛ عدم نمایش IOC قدیمی‌تر از 6 ماه از 2025-05-01 |
| ‏abuse.ch، Terms of Use و صفحه‌ی Spamhaus | استفاده‌ی رایگان غیرتجاری، تجاری از طریق Spamhaus |
| ‏docs.greynoise.io و صفحه‌ی Free Intelligence | ‏endpoint ‏`/v3/community/{ip}`، field‌های noise و riot و classification، محدودیت 50 جست‌وجو در هفته |
| ‏blog.shodan.io، InternetDB | ‏endpoint بدون key و field‌ها |
| ‏metrics.torproject.org/onionoo.html و check.torproject.org/torbulkexitlist | ‏endpoint ‏details، پارامتر search، `exit_addresses`، `flags`؛ فهرست exit معتبر |
| ‏documentation.wazuh.com، Using CDB lists و CDB lists and threat intelligence | فرمت `key:value`، `address_match_key` برای IP، تعریف list در `<ruleset>`، بارگذاری در شروع analysisd و نیاز به restart |
| ‏groups.google.com/g/wazuh (community، فقط تأیید) | نمونه‌ی `<list field="win.eventdata.queryName" lookup="match_key">` و مشکل نام field در lookup ‏Sysmon |
| ‏documentation.wazuh.com، release notes ‏4.14.x | ‏4.14.11 در 25 نوامبر 2026 |
| ‏groups.google.com/g/wazuh، پرسش درباره‌ی Wazuh 5 (community) | ‏5.0 در اوت 2026 هنوز beta |
| ‏blog.securityonion.net و docs.securityonion.net/en/3 | ‏3.0.0 در 31 مارس 2026 تا 3.4.0 در 2 نوامبر 2026؛ EOL ‏2.4 در 1 اکتبر 2026 |
| ‏csrc.nist.gov، SP 800-61r3 | نهایی 3 آوریل 2025 |
| ‏comptia.org، CySA+ V4 | ‏CS0-004 از 23 ژوئن 2026 |
| ‏learningcontent.cisco.com، CBRCOR v1.2 | ‏exam topics نسخه‌ی 1.2، 2 جولای 2025 |
| ‏github.com/SigmaHQ/sigma-specification، Tags_specification.md | نسخه‌ی 1.1.0 و فهرست tactic با defense_evasion |
| ‏github.com/MISP/misp-warninglists | وجود فهرست public DNS و range‌های cloud و CDN |
| ‏rfc-editor.org، RFC 9424 | تعریف IOC و چرخه‌ی عمر آن |
| فایل‌های همین کتاب (L1-02، L1-03، L1-04، BASE-02) | فرمت filterlog، tracker ‏default deny، rule‌های 87700 و 87701، IOC‌های T-1040، ID‌های T1685 چک‌شده در BASE-02 |

‏Pyramid of Pain و Admiralty code از دانسته‌های پایدار نوشته شدند و در این جلسه منبع اصلی‌شان باز نشد. نتایج جست‌وجو با سطح‌ها و صفت‌های هرم جور بود.

### 10.4 جزئیات نامطمئن، برای تأیید در lab

1. ترتیب ستون‌های Stealth و Defense Impairment در ماتریس Enterprise روی سایت.
2. ‏ID‌های قدیمی که به هر sub-technique ‏T1685 ‏revoke شده‌اند، جز سه موردی که BASE-02 از STIX چک کرد. خروجی `L1-06-attack-id-audit.py` مرجع است.
3. ‏DET0236 برای T1566.001 فقط از خلاصه‌ی صفحه آمد، نه متن اصلی.
4. نام فایل نسخه‌دار STIX در مخزن `mitre-attack/attack-stix-data` ‏(`enterprise-attack-20.1.json`)، و phase name‌های STIX برای tactic‌های تازه (`stealth`، `defense-impairment`).
5. شکل tag ‏Sigma برای Stealth و Defense Impairment در SigmaHQ.
6. نسخه‌ی پایگاه ATT&CK داخلی Wazuh 4.14.11 و این‌که `rule.mitre.tactic` برای T1553.005 چه نشان می‌دهد.
7. نام field در `<list field=…>` برای event‌های eventchannel : `win.eventdata.destinationIp` در برابر `data.win.eventdata.destinationIp`. rule‌های این فصل اولی را دارند، مثل field‌های L1-02. اگر logtest جواب نداد، دومی را امتحان کن.
8. نام group‌های Sysmon در Wazuh 4.14.11 : ‏`sysmon_event3` و `sysmon_event_22`.
9. این‌که rule داخلی 87701 روی همه‌ی خط‌های block ‏OPNsense ‏match می‌شود و pass‌ها فقط به 87700 می‌رسند، و `<action>pass</action>` روی field ‏action ‏decoder ‏pf کار می‌کند.
10. این‌که child rule زیر 87701 با وجود `no_log` روی 87701، alert می‌سازد (L1-03 همین فرض را دارد).
11. ‏quoting کلید IPv6 در CDB ‏Wazuh. اسکریپت IPv6 را رد می‌کند.
12. نام صفحه‌ی جدول alias در OPNsense 26.x و فاصله‌ی پیش‌فرض refresh ‏alias از نوع FQDN.
13. سرور RDAP مقصد redirect ‏`rdap.org` برای `.com` و `.net` ‏(`rdap.verisign.com`).
14. ‏endpoint و پارامتر host lookup در URLhaus ‏(`https://urlhaus-api.abuse.ch/v1/host/` با field ‏`host`) و مقدار `query_status` ‏`no_results`. صفحه‌ی رسمی را در این جلسه نتوانستم بخوانم.
15. ‏status ‏HTTP و شکل خطای VirusTotal برای hash ناموجود (404 با `NotFoundError`). مستندات OpenAPI فقط 200 و 400 را نشان داد.
16. مقدار `query_status` در MalwareBazaar برای جواب موفق (`ok`).
17. این‌که GreyNoise Community بدون key جواب می‌دهد و سقف 50 جست‌وجو در هفته برای حالت بدون key هم همان است.
18. وضعیت واقعی `185.220.101.47` در Tor و AbuseIPDB. عمداً جست‌وجو نشد.
19. این‌که CryptSvc ‏CTL را از `ctldl.windowsupdate.com` می‌گیرد، با حساب NETWORK SERVICE اجرا می‌شود، و Sysmon 22 در config ‏L1-03 ‏DNS‌های svchost را exclude نمی‌کند.
20. این‌که Sysmon 3 برای اتصالی که SYN آن جواب نگرفت event می‌سازد یا نه.
21. ‏QueryStatus ‏9003 برای NXDOMAIN در Sysmon 22، و شکل `-` برای `QueryResults` خالی.
22. ‏usage type دقیق «Content Delivery Network» در AbuseIPDB.
23. این‌که wildcard ابتدایی (`*198.51.100.23*`) روی `queryResults` در Wazuh dashboard کار می‌کند و کند نیست.
24. سقف روزانه‌ی CHECK برای حساب رایگان AbuseIPDB : مستندات 1000 را برای پلن Standard می‌گوید، بدون برچسب «رایگان».
25. ‏Retransmission ‏SYN با همان sequence و پورت مبدأ در filterlog، و این‌که هر retransmit یک خط جدا می‌سازد.
26. پارامتر `search` در Onionoo با «ابتدای» آدرس match می‌کند. `L1-06-enrich.py` به همین دلیل فقط relay‌هایی را نگه می‌دارد که `or_addresses` یا `exit_addresses` آن‌ها دقیقاً همان IP است. این‌که `search` آدرس‌های exit را هم می‌گردد، چک نشده.
27. پارامتر `exact_match` در `search_ioc` ‏ThreatFox. اسکریپت آن را `false` می‌فرستد و نتیجه را خودش دقیق فیلتر می‌کند (IP یا `IP:port`).
28. نام و نسخه‌ی شیء `x-mitre-collection` در bundle ‏v20.1. سطر اول خروجی `L1-06-attack-id-audit.py` از همین شیء ساخته می‌شود، پس متن «Enterprise ATT&CK v20.1» در نمونه‌ی بخش C2 حدس است.
29. اجرای اسکریپت‌ها : هر سه اسکریپت Python این فصل در محیط نوشتن اجرا نشدند، حتی بخش‌های offline آن‌ها. خروجی‌های نمونه از روی منطق کد ساخته شده‌اند. اولین اجرا با `L1-06-lab-feed.csv` و `--dry-run` باید دقیقاً همان شمارش‌های بخش B2 را بدهد؛ اگر نداد، اول آن را گزارش کن.

## پاسخ‌نامه‌ی آزمون

### پاسخ 1
ب) Network/Host Artifacts.
ترتیب از پایین : Hash Values (Trivial)، IP Addresses (Easy)، Domain Names (Simple)، Network/Host Artifacts (Annoying)، Tools (Challenging)، TTPs (Tough).
مثال Annoying در این کتاب : path ‏`/cdn/v2/register` و UA معیوب در L1-05. مهاجم برای عوض کردنشان باید کد یا config را تغییر دهد.

### پاسخ 2
ب) فقط داخل سازمان خودت.
تله گزینه‌ی الف است : برای `TLP:AMBER` درست بود، چون تعریف FIRST مشتری‌ها را شامل می‌کند. `+STRICT` دقیقاً همین را حذف می‌کند.
ج تعریف GREEN است. د تعریف RED است.
اگر لازم است به مشتری بگویی، از vendor اجازه بگیر یا نسخه‌ی AMBER بخواه.

### پاسخ 3
‏`riot: true` یعنی IP در مجموعه‌ی RIOT ‏GreyNoise است : زیرساخت شناخته‌شده‌ی یک سرویس رایج و سالم، مثل CDN، public DNS یا SaaS.
برای triage یعنی ترافیک به این IP در حالت عادی انتظار می‌رود، و یک hit ‏feed روی آن احتمالاً از آلودگی feed است (مثل T-1060).
ولی RIOT حکم «سالم» نیست. مهاجم هم می‌تواند از همان cloud یا CDN استفاده کند. پس detection را به process و دامنه ببر، نه این‌که alert را نادیده بگیری.

### پاسخ 4
‏revoked : شیء با شیء دیگری جایگزین شده. در STIX رابطه‌ی `revoked-by` به جایگزین دارد. rule را به ID جایگزین remap کن و tactic را هم از نو بخوان (مثل T1562.001 که به T1685 رفت).
‏deprecated : شیء کنار گذاشته شده و جایگزین مستقیم ندارد. منطق rule را نگه دار، ولی map را به نزدیک‌ترین technique فعلی ببر یا حذفش کن. ID منسوخ را در rule جدید نگذار.
در هر دو حالت نسخه‌ی ATT&CK را در commit بنویس.

### پاسخ 5
ج) Defense Impairment (TA0112).
الف نام پیش از v19 است. ب، Stealth با ID ‏TA0005، جای T1027.006 HTML Smuggling است، نه MotW Bypass.
منطق : MotW bypass یک سازوکار دفاعی (SmartScreen و Protected View) را از کار می‌اندازد. یعنی دفاع را کور می‌کند، نه این‌که فقط پنهان شود.

### پاسخ 6
‏`vtnet1` با `block,in` : بسته از سمت LAN وارد FW01 شده و بلاک شده. یعنی ترافیک خروجی از WS01 (10.10.10.21) به اینترنت.
مقصد `192.0.2.150:8443`، پروتکل TCP، فقط SYN.
‏tracker ‏`02f4bab031b57d1e30553ce08e0ec131` همان default deny است.
از یک خط نمی‌شود گفت چند اتصال است. یک خط یعنی یک SYN. اگر خط‌های دیگری با همان پورت مبدأ 53018 و همان sequence ‏`1907734120` باشد، retransmission همان اتصال است.
نکته‌ی triage : ‏192.0.2.150 در `ip-high` است، با منبع VendorX، «analyst verified»، و confidence 90. پورت 8443 هم برای ابزارهای C2 رایج است. این hit از T-1060 جدی‌تر است. قدم بعد : Sysmon 22 و 3 روی WS01 در همان ثانیه.

### پاسخ 7

```xml
<rule id="101613" level="5">
  <if_group>sysmon_event3</if_group>
  <list field="win.eventdata.destinationIp" lookup="address_match_key">etc/lists/l106/l106-ip-low</list>
  <description>L1-06: $(win.eventdata.image) connected to low-confidence feed IP $(win.eventdata.destinationIp):$(win.eventdata.destinationPort)</description>
  <group>feed_hit,</group>
</rule>
```

نکته‌ها :
‏`lookup="address_match_key"` چون field یک IP است.
‏list باید در `<ruleset>` ‏`ossec.conf` تعریف شده باشد، وگرنه rule بارگذاری نمی‌شود.
‏`<mitre>` ندارد. hit در feed ‏technique نیست.
تست : logtest ‏API با `log_format` ‏eventchannel، مثل L1-02 بخش 3.7.4. اگر جواب نداد، نام field را با `data.` امتحان کن (بخش 10.4 ردیف 7).

### پاسخ 8

```text
event.dataset:conn AND destination.ip:192.0.2.150 | groupby source.ip
```

بازه‌ی 30 روز را از انتخاب‌گر زمان Hunt بگذار، نه در query.
برای دیدن نتیجه‌ی هر اتصال : `| groupby source.ip connection.state`. نام field ‏conn_state در SO را در lab چک کن.
اگر فقط LAN را می‌خواهی، `AND source.ip:10.10.10.0/24` اضافه کن. پشتیبانی CIDR در Hunt را L1-05 نامطمئن گذاشت.

### پاسخ 9
مهم : `abuseConfidenceScore 100`، ‏`totalReports 1840` از `numDistinctUsers 312`، ‏`lastReportedAt` امروز، و `usageType` ‏Data Center. یعنی یک abuser پرسروصدا و فعال، احتمالاً scanner یا brute force انبوه، از یک VPS.
بی‌اهمیت یا گمراه‌کننده : `isWhitelisted false` (مستندات AbuseIPDB می‌گوید مبنای تصمیم نباشد)، و `isTor false` که فقط یک فرضیه را رد می‌کند.
چیزی که این جواب نمی‌گوید : آیا تو را هدف گرفته، و آیا موفق شده.
تصمیم : اگر hit فقط block ورودی است، سروصداست و برای pivot نگهش دار. اگر pass بود یا login موفق از همین IP هست، P2 است.

### پاسخ 10
دامنه چهار روزه است. reputation در VirusTotal از مشاهده و گزارش engine‌ها جمع می‌شود و زمان می‌برد.
دامنه‌های phishing هدفمند معمولاً در روزهای اول هیچ detection ای ندارند.
صفر یعنی «هنوز کسی ندیده»، نه «سالم».
شاهد قوی‌تر : تاریخ ثبت از RDAP، شباهت نام به `corp.internal`، و ارتباطش با موج T-1040.

### پاسخ 11
ب) B2.
‏B : معمولاً قابل اعتماد. 2 : احتمالاً درست، با بقیه جور است ولی تأیید مستقل ندارد.
‏A1 تأیید مستقل می‌خواست. C3 منبع را پایین‌تر از واقع می‌گذارد. F6 یعنی هیچ‌کدام را نمی‌شود قضاوت کرد.

### پاسخ 12
‏Detection Strategy با شکل `DET` به‌علاوه‌ی 4 رقم، مثل DET0027.
‏Analytic با شکل `AN` به‌علاوه‌ی 4 رقم، مثل AN0075.
‏Data Component (`DC` به‌علاوه‌ی 4 رقم) ماند و از طریق analytic‌ها به detection وصل شد.
‏Data Source منسوخ شد و فقط برای سازگاری مانده.

### پاسخ 13

```text
data.win.system.eventID:22 and (data.win.eventdata.queryName:upd-sync-cdn.example or data.win.eventdata.queryName:*.upd-sync-cdn.example)
```

‏rule ‏101611 با `lookup="match_key"` کار می‌کند. یعنی کل `queryName` باید دقیقاً یک کلید list باشد. `cdn1.upd-sync-cdn.example` کلیدی ندارد.
راه‌حل : یا هر FQDN را در list بگذار، یا زیردامنه‌ها را با hunt دوره‌ای پیدا کن، یا در Security Onion با wildcard روی `dns.query.name` ‏hunt کن.
‏wildcard ابتدایی روی field ‏keyword در حجم بالا کند است. برای hunt مشکلی نیست، برای rule ‏real-time مناسب نیست.

### پاسخ 14
‏`type:  5` یعنی رکورد CNAME : ‏`ctldl.windowsupdate.com` نام مستعار `wu-ctl.cdn-edge.example` است.
‏`::ffff:198.51.100.23` یعنی IPv4 ‏`198.51.100.23` به شکل IPv4-mapped IPv6. Sysmon آدرس‌های IPv4 را در این field این‌طور می‌نویسد.
زنجیره : نام Microsoft، بعد نام CDN، بعد یک IP مشترک CDN. همین زنجیره نشان می‌دهد چرا IP ‏feed و نام سالم روی یک آدرس نشسته‌اند.

### پاسخ 15
مدل جواب :
‏«block فقط می‌گوید این بار اتصال برقرار نشد. نمی‌گوید چه چیزی داخل شبکه آن را شروع کرد.»
‏«block خروجی یعنی یک process داخل شبکه می‌خواست بیرون برود. اگر بدافزار است، فردا از پورت یا IP دیگری می‌رود.»
‏«قبل از بستن، 10 دقیقه وقت می‌خواهم : Sysmon 22 و 3 برای process، prevalence در 30 روز، و pivot به دامنه‌ی مرتبط feed.»
‏«اگر process سیستم و الگو قدیمی است، با شاهد می‌بندم. اگر نه، escalate می‌کنم.»
چیزی که تست می‌شود : فرق جهت ورودی و خروجی، و مقاومت در برابر فشار برای بستن بی‌شاهد.

### پاسخ 16
مقایسه‌ی `first_seen` در هر دو منبع. همان روز و ساعت یعنی احتمالاً یکی از دیگری گرفته.
‏reporter، tag و reference را ببین. tag ‏`sandbox` در هر دو، یا لینک یکی به دیگری.
بپرس هر کدام از چه مسیر مشاهده‌ای آمده : sandbox، honeypot، IR واقعی، گزارش crowd.
تأیید مستقل واقعی : مسیر مشاهده‌ی جدا، مثل telemetry خودت یا تحلیل IR یک vendor روی حادثه‌ی دیگر.
اگر مستقل نیستند، یک منبع حساب کن. این را circular reporting می‌گویند.

### پاسخ 17
‏upload نه. فایل‌های upload‌شده در VirusTotal برای مشترکان پولی قابل دانلودند. یک سند مالی مشتری با یک upload عمومی می‌شود، و احتمالاً NDA را نقض می‌کند.
فقط hash را lookup کن.
اگر hash نتیجه نداشت، نمونه را در sandbox ایزوله‌ی خودت با snapshot اجرا کن (L1-04).
اگر واقعاً تحلیل بیرونی لازم است، اجازه‌ی کتبی مشتری را بگیر و سرویس با شرایط مناسب (sandbox خصوصی یا پولی) انتخاب کن.
تصمیم را در ticket بنویس.

### پاسخ 18
‏`10.10.10.10` یک IP خصوصی (RFC 1918) است. در یک feed بین‌سازمانی بی‌معنی است، چون همین آدرس در هزاران شبکه هست.
اگر وارد list می‌شد، هر اتصال به DC01 در lab یک alert ‏C2 می‌ساخت.
درباره‌ی کل feed می‌گوید که اعتبارسنجی ندارد، احتمالاً داده‌ی داخلی یک شبکه یا sandbox را export کرده. درجه‌ی منبع را پایین بیاور و به provider گزارش بده.

### پاسخ 19
یک : ‏101604 را از صف triage بیرون ببر. level را پایین نگه دار که index شود (3)، ولی alert فردی برای Tier 1 نسازد. block ورودی scanner سروصداست.
دو : همبستگی بساز. اگر همین IP بعداً در یک pass ورودی یا login موفق دیده شد، با `if_matched_sid` و `same_srcip` یک alert سطح بالا بده. داده‌ی 101604 برای همین pivot ارزش دارد.
سه : ‏feed را اصلاح کن. scanner‌ها در list ‏high چه می‌کنند؟ با `--demote 'scanner'` آن‌ها را به low ببر.
و یک کار جانبی : ببین چرا 3389 و 22 از اینترنت دیده می‌شوند. اگر port forward یا سرویس باز نیست، این‌ها فقط scan هستند. اگر هست، این ریسک واقعی است، نه feed.

### پاسخ 20
گام‌ها به ترتیب :
1. ‏event خام : `QueryStatus 0` یعنی resolve شد. process ‏`msedge.exe` و کاربر `m.ahmadi`. یعنی مرورگر کاربر.
2. اتصال برقرار شد؟ در lab، FW01 خروجی را بلاک می‌کند. خط FW01 را در همان ثانیه پیدا کن. در شبکه‌ی واقعی، pass و حجم در proxy یا Zeek ‏ssl.log ‏(SNI) و conn.log.
3. از کجا آمد؟ Sysmon 1 برای parent ‏msedge و URL احتمالی؛ message tracking در Exchange برای email‌های شامل این دامنه (روش L1-04). گیرنده‌های دیگر را پیدا کن.
4. ‏credential وارد شد؟ ‏TLS محتوا را پنهان می‌کند. از کاربر بپرس، و log‌های احراز هویت حساب `m.ahmadi` را از همان زمان به بعد ببین (4624 و 4768 از مبدأ غیرعادی). در محیط cloud، ‏sign-in log ‏(L2-08).
5. ‏scope : ‏`rule.id:101611` روی همه‌ی host‌ها، و همین دامنه در SO.
حکم‌های ممکن :
‏True Positive : کاربر به صفحه‌ی phishing رفت. اگر credential وارد شده یا نمی‌دانی، password reset و escalate.
‏Benign True Positive : یک phishing simulation مجاز (آموزش امنیت) با همین دامنه. change یا قرارداد آن را پیدا کن.
‏False Positive برای «کاربر رفت» : ‏prefetch یا پیش‌نمایش لینک بدون باز کردن صفحه. فقط DNS، بدون اتصال کامل.
اشتراک : ‏`TLP:AMBER+STRICT` یعنی فقط داخل سازمان گیرنده. داخل corp.internal، تیم IT و مدیر حادثه بر پایه‌ی need-to-know. نه گروه‌های بیرونی، نه مشتری‌های دیگر تو. برای گزارش بیرونی، از VendorX اجازه بگیر.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : IOC در برابر TTP

مدل جواب :
‏IOC یک مشاهده‌ی فنی مرتبط با فعالیت مخرب است : hash، IP، دامنه، URL.
‏TTP روش مهاجم است : چه می‌کند و چطور.
مثال IOC : ‏SHA256 یک attachment، یا `cdn-invoices.net`.
مثال TTP : ‏HTML smuggling که ISO می‌سازد، LNK داخل ISO که PowerShell پنهان اجرا می‌کند.
‏IOC را مهاجم ارزان عوض می‌کند. TTP را گران.
‏IOC برای scope و جست‌وجوی سریع عالی است. TTP برای detection پایدار.
چیزی که تست می‌شود : این‌که Pyramid of Pain را فقط حفظ نکرده‌ای و می‌دانی هر کدام کجا به کار می‌آید.
جواب ضعیف : «IOC چیز بد است و TTP تکنیک‌های MITRE.» دلیل ضعف : هیچ مثال، هیچ فرق کاربردی، و «چیز بد» یعنی تعریف را نمی‌دانی.
سؤال بعدی محتمل : «پس hash بی‌ارزش است؟»
جواب کوتاه : نه. برای detection آینده ضعیف است، ولی برای scope حادثه‌ی فعلی، یعنی «این فایل کجاهای دیگر هست»، عالی است.

### پاسخ 2 ‏[L1] : یک IP مشکوک از alert ‏firewall

مدل جواب :
اول خود log : جهت، action، پورت، یک یا چند اتصال.
بعد داخلی : کدام host، کدام process (Sysmon 3 و 22 یا EDR)، چند host دیگر در 30 روز، اولین بار کی.
بعد context : نقش host، ticket قبلی، change ثبت‌شده.
بعد بیرونی، فقط lookup : AbuseIPDB، GreyNoise، VirusTotal، ASN و usage type، Tor.
بعد ارزیابی : مشترک یا اختصاصی؟ منبع ادعا چیست؟
آخر : حکم، اقدام، ثبت در ticket با زمان lookup.
چیزی که تست می‌شود : ترتیب. داده‌ی داخلی قبل از سرویس بیرونی، و process قبل از reputation.
جواب ضعیف : «در VirusTotal می‌زنم، اگر قرمز بود بلاک می‌کنم.» دلیل ضعف : نه process، نه جهت، نه زیرساخت مشترک. و بلاک بی‌فکر یک IP ‏CDN قطعی می‌سازد.
سؤال بعدی محتمل : «اگر IP مال Cloudflare یا Azure بود؟»
جواب کوتاه : ‏reputation ‏IP تقریباً هیچ چیزی نمی‌گوید. به SNI، دامنه، process و رفتار اتصال (beacon، حجم) می‌روم.

### پاسخ 3 ‏[L1] : Pyramid of Pain در triage

مدل جواب :
هرم ‏David Bianco، از پایین : hash، IP، دامنه، artifact شبکه و host، ابزار، TTP.
هر چه بالاتر، عوض کردنش برای مهاجم گران‌تر است.
در triage سه اثر دارد :
یک : نبودن IOC پایین هرم چیزی را ثابت نمی‌کند. hash ناشناس یعنی هیچ.
دو : بلاک IP و hash ارزش کوتاه‌مدت دارد. ساعت‌ها، نه ماه‌ها.
سه : وقتی وقت محدود است، تأیید را از رفتار می‌گیرم، نه از reputation.
چیزی که تست می‌شود : تبدیل یک مدل به تصمیم.
جواب ضعیف : شش سطح را از حفظ می‌گوید و تمام. دلیل ضعف : اثر عملی‌اش را نمی‌گوید.
سؤال بعدی محتمل : «پس چرا هنوز feed ‏IP و hash می‌خریم؟»
جواب کوتاه : چون ارزان و سریع‌اند و اولین موج را می‌گیرند، و برای scope لازم‌اند. ولی جای rule رفتاری را نمی‌گیرند.

### پاسخ 4 ‏[L1] : TLP و AMBER

مدل جواب :
‏TLP قاعده‌ی اشتراک اطلاعات است، نسخه‌ی 2.0 از FIRST.
‏RED : فقط گیرنده‌های مشخص. AMBER : داخل سازمان گیرنده و مشتری‌هایش، بر پایه‌ی need-to-know. AMBER+STRICT : فقط داخل سازمان. GREEN : داخل community، نه عمومی. CLEAR : بدون محدودیت.
‏CLEAR جای WHITE را گرفته.
‏TLP درباره‌ی گفتن است، نه درباره‌ی استفاده. برای بلاک کردن یا گذاشتن در ابزار مشترک، اگر شک داری، از منبع بپرس.
چیزی که تست می‌شود : این‌که جواب واضح «AMBER یعنی محدود» ناقص است. دو جزئیات تعیین‌کننده : مشتری‌ها و +STRICT.
جواب ضعیف : «AMBER یعنی فقط داخل شرکت.» دلیل ضعف : این تعریف AMBER+STRICT است. برای یک MSSP یا مشاور، این فرق تعیین می‌کند می‌توانی IOC را به مشتری بدهی یا نه.
سؤال بعدی محتمل : «یک IOC با TLP:RED در یک جلسه شنیدی. در SIEM می‌گذاری؟»
جواب کوتاه : نه بدون اجازه‌ی منبع. SIEM ابزار مشترک است و همکاران و vendor‌ها به آن دسترسی دارند.

### پاسخ 5 ‏[L2] : hash در VirusTotal پیدا نشد

مدل جواب :
تقریباً هیچ چیزی دربارهٔ سالم بودن نمی‌گوید.
سه توضیح ممکن : فایل برای هر هدف جدا ساخته شده، فایل تازه است، یا واقعاً سالم است.
‏lookup نمی‌تواند این سه را از هم جدا کند.
قدم بعد : رفتار. sandbox ایزوله، telemetry روی host (process، شبکه، فایل‌های ساخته‌شده)، و مقایسه‌ی hash بین host‌ها و mailbox‌های خودم برای scope.
و upload نمی‌کنم، مگر با اجازه، چون فایل ممکن است داده‌ی مشتری باشد.
چیزی که تست می‌شود : جواب واضح («پس سالم است») غلط است. این سؤال junior را جدا می‌کند.
جواب ضعیف : «پس احتمالاً false positive است» یا «upload می‌کنم تا scan شود». دلیل ضعف : اولی نبود شاهد را شاهد نبود حمله می‌داند. دومی داده‌ی مشتری را نشت می‌دهد.
سؤال بعدی محتمل : «اگر 3 از 70 بود؟»
جواب کوتاه : ‏engine‌ها و نام detection را می‌بینم. نام‌های generic یا heuristic از engine‌های کم‌اهمیت سروصداست. نام خانواده‌ی مشخص از چند engine معتبر، شاهد است. باز هم با رفتار تأیید می‌کنم.

### پاسخ 6 ‏[L2] : سنجش feed قبل از SIEM

مدل جواب :
‏provenance هر IOC : تحلیل انسانی، sandbox، honeypot یا crowd.
تازگی و انقضا : `first_seen`، `last_seen`، و این‌که feed انقضا می‌دهد یا نه.
‏context : نوع تهدید، خانواده، reference.
آلودگی : IP خصوصی، public DNS، دامنه‌ی Microsoft یا Google در feed.
تست روی داده‌ی خودم : feed را روی 30 روز log گذشته اجرا می‌کنم (retro-hunt) و hit‌ها را دستی بررسی می‌کنم. نرخ false positive در محیط من تنها معیار واقعی است.
بعد با انقضای پیش‌فرض، allowlist و دو سطح confidence وارد می‌کنم.
چیزی که تست می‌شود : تفکر data quality، نه فقط integration.
جواب ضعیف : «feed‌های معروف را اضافه می‌کنم، هر چه بیشتر بهتر.» دلیل ضعف : حجم IOC با کیفیت یکی نیست. feed بزرگ بی‌کیفیت صف را غرق می‌کند و analyst‌ها یاد می‌گیرند hit‌ها را نادیده بگیرند.
سؤال بعدی محتمل : «انقضای پیش‌فرض چقدر؟»
جواب کوتاه : برای IP کوتاه، مثلاً 30 روز بعد از آخرین مشاهده. برای دامنه طولانی‌تر، مثلاً 90 روز. hash عملاً منقضی نمی‌شود ولی ارزشش برای detection کم است. عدد را با داده‌ی FP خودم تنظیم می‌کنم.

### پاسخ 7 ‏[L2] : یک IP روی 300 host

مدل جواب :
اول process، نه تعداد.
اگر 300 host همزمان و با یک process سیستمی (svchost، update agent، مرورگر به یک سایت پرطرفدار) به یک IP می‌روند، احتمالاً IP مشترک است : CDN، cloud، یک سرویس SaaS.
‏GreyNoise RIOT، ASN و usage type را نگاه می‌کنم، و نام DNS ای که به این IP رسیده.
‏first seen در محیط را با NSM پیدا می‌کنم. اگر قبل از تاریخ ورود IP به feed بوده، فرضیه‌ی رفتار عادی قوی می‌شود.
اگر process غیرعادی است (rundll32، exe در AppData)، یا رفتار بعد از یک رویداد دیگر شروع شده، همین الان escalate می‌کنم.
چیزی که تست می‌شود : جواب واضح («300 host یعنی outbreak، همه را isolate کن») غلط یا ناقص است. تعداد به‌تنهایی جهت ندارد.
جواب ضعیف : «IP را بلاک می‌کنم و escalate می‌کنم.» دلیل ضعف : روی IP ‏CDN یعنی قطعی سرویس برای 300 کاربر، بدون این‌که بدانی تهدیدی هست.
سؤال بعدی محتمل : «و اگر process همان svchost است ولی نام DNS عجیب است؟»
جواب کوتاه : آن‌وقت جدی است. svchost می‌تواند میزبان سرویسی باشد که مهاجم ساخته. سرویس پشت PID و DLL آن را پیدا می‌کنم.

### پاسخ 8 ‏[L2] : ساختار ATT&CK و تغییرهای اخیر

مدل جواب :
‏matrix، tactic (چرا)، technique (چطور)، sub-technique (دقیق‌تر)، procedure (استفاده‌ی واقعی).
کنارشان : group، software، campaign، mitigation.
از v18 : Detection Strategy و Analytic جای بخش Detection را گرفتند. Data Source منسوخ شد و Data Component ماند.
از v19 : ‏Defense Evasion حذف شد. Stealth با TA0005 و Defense Impairment با TA0112. T1562 در T1685 ادغام شد. Enterprise حالا 15 tactic دارد.
‏v20 (اکتبر 2026) technique‌های AI مثل prompt injection اضافه کرد. نسخه‌ی فعلی v20.1.
اثر روی rule‌ها : tag‌های tactic قدیمی، ID‌های revoked، و ابزارهایی مثل SIEM که پایگاه ATT&CK داخلی قدیمی دارند. rule‌ها را با STIX رسمی audit می‌کنم و نسخه را کنار هر map می‌نویسم.
چیزی که تست می‌شود : این‌که ATT&CK را زنده می‌بینی، نه یک poster ثابت.
جواب ضعیف : «14 tactic دارد، از Reconnaissance تا Impact.» دلیل ضعف : عدد قدیمی است و نشان می‌دهد از v19 به بعد را دنبال نکرده‌ای.
سؤال بعدی محتمل : «MotW bypass را زیر کدام tactic می‌گذاری؟»
جواب کوتاه : در v20.1، ‏T1553.005 زیر Defense Impairment (TA0112).

### پاسخ 9 ‏[L2] : تجربه‌ی false positive از intelligence

مدل جواب (از lab خودت، به شکل STAR کوتاه) :
موقعیت : در lab، یک feed ‏community را با CDB list وارد Wazuh کردم. فردا صبح سه host، از جمله DC، به یک IP ‏«C2» خوردند.
کار : باید ظرف نیم ساعت می‌گفتم مهم است یا نه.
اقدام : جهت و نتیجه از filterlog، process از Sysmon 22 (CryptSvc برای ctldl.windowsupdate.com)، سابقه از Zeek که 9 روز قبل از ورود IP به feed شروع شده بود، pivot به دامنه‌ی اصلی feed که هیچ hit نداشت، و آخر lookup : RIOT و usage type ‏CDN.
نتیجه : false positive، allowlist با انقضا، و یک تغییر در pipeline : IP‌هایی که provenance شان «sandbox contact» است به list پایین می‌روند. بلاک نکردم، چون روی شبکه‌ی واقعی CTL ‏update همه‌ی Windows‌ها را می‌شکست.
چیزی که تست می‌شود : این‌که lab تو واقعی است، روش داری، و از FP یک بهبود ساخته‌ای.
جواب ضعیف : «یک بار VirusTotal یک فایل را اشتباه قرمز کرد.» دلیل ضعف : داستان بی‌روش، بی‌شاهد و بی‌نتیجه.
سؤال بعدی محتمل : «چرا کل range ‏CDN را allowlist نکردی؟»
جواب کوتاه : مهاجم هم می‌تواند پشت همان CDN باشد. فقط همان IP را با انقضا allowlist کردم و دامنه‌ی مخرب را در list ‏high نگه داشتم.

### پاسخ 10 ‏[L2] : upload ‏attachment مشتری در VirusTotal

مدل جواب :
به‌صورت پیش‌فرض نه.
فایل upload‌شده برای مشترکان پولی VirusTotal قابل دانلود است. attachment مشتری ممکن است سند مالی، قرارداد یا داده‌ی شخصی باشد.
اول hash را lookup می‌کنم.
اگر نتیجه نداشت، در sandbox ایزوله‌ی خودم تحلیل می‌کنم.
اگر تحلیل بیرونی لازم شد، اجازه‌ی کتبی مشتری را می‌گیرم و سرویسی با شرایط محرمانگی مناسب انتخاب می‌کنم.
حتی lookup را هم برای IOC‌های هدفمند در حادثه‌ی فعال با incident lead هماهنگ می‌کنم، چون مهاجم ممکن است سرویس‌های عمومی را پایش کند و مستندات VirusTotal می‌گوید IOC جست‌وجوشده به dataset آن اضافه می‌شود.
چیزی که تست می‌شود : قضاوت درباره‌ی داده‌ی مشتری. این سؤال در مصاحبه‌ی MSSP و مشاوره تقریباً همیشه می‌آید.
جواب ضعیف : «بله، همه این کار را می‌کنند.» دلیل ضعف : یعنی یک روز سند مشتری را منتشر می‌کنی.
سؤال بعدی محتمل : «اگر فایل یک بدافزار عمومی شناخته‌شده باشد چه؟»
جواب کوتاه : آن‌وقت hash آن در VirusTotal هست و upload لازم نیست.

### پاسخ 11 ‏[L3] : طراحی TI برای مشتری 500 نفره با بودجه‌ی محدود

مدل جواب :
از نیاز شروع می‌کنم : کدام log‌ها هست (firewall، DNS، proxy، EDR، email) و کدام تصمیم را TI باید سریع‌تر کند.
لایه‌ی اول، enrichment در زمان triage : یک اسکریپت یا SOAR سبک با چند API با license مناسب برای استفاده‌ی تجاری، با کش و سهمیه.
لایه‌ی دوم، detection با feed : تعداد کمی feed با provenance روشن، بعد از retro-hunt روی 30 روز. لیست‌ها با انقضا، allowlist (warninglist برای DNS عمومی، CDN، cloud، و دامنه‌های خود مشتری)، و دو سطح confidence.
لایه‌ی سوم، IOC‌های حادثه‌های خود مشتری و ISAC صنفش، با TLP رعایت‌شده. این‌ها معمولاً از هر feed عمومی ارزشمندترند.
‏DNS ‏log مهم‌ترین منبع است : دامنه از IP پایدارتر است و DNS از firewall ‏context بیشتری دارد.
مالکیت : هر feed یک مالک، بازبینی ماهانه‌ی نرخ false positive، و حذف feed‌های بی‌ارزش.
در قرارداد صریح می‌نویسم که feed‌ها پوشش کامل نمی‌دهند و detection رفتاری لایه‌ی اصلی است.
چیزی که تست می‌شود : طراحی با محدودیت، licensing، و مالکیت عملیاتی، نه فهرست محصول.
جواب ضعیف : «MISP و OpenCTI نصب می‌کنم و همه‌ی feed‌های رایگان را وصل می‌کنم.» دلیل ضعف : پلتفرم بدون نیاز و بدون کیفیت. 500 نفر یعنی تیم کوچک، و feed بی‌کیفیت صف را غرق می‌کند.
سؤال بعدی محتمل : «MISP کی لازم می‌شود؟»
جواب کوتاه : وقتی اشتراک دوطرفه با community یا چند مشتری داری و IOC‌ها باید با context، TLP و رابطه نگه داشته شوند. برای یک مشتری کوچک، فایل و CDB با manifest معمولاً کافی است (MISP در L3-06).

### پاسخ 12 ‏[L3] : ارزش یک feed پولی

مدل جواب :
‏trial با retro-hunt : feed را روی 30 تا 90 روز log گذشته‌ی خودم اجرا می‌کنم.
سه عدد : hit‌هایی که به true positive رسیدند، false positive‌ها، و IOC‌هایی که feed زودتر از منبع رایگان داشت (lead time).
همپوشانی با feed‌های رایگانی که دارم : اگر 90 درصدش در abuse.ch یا OTX هست، برای 10 درصد پول می‌دهم.
کیفیت context : خانواده، campaign، confidence با تعریف، انقضا، و API برای enrichment.
‏license : استفاده برای مشتری‌ها مجاز است؟
هزینه‌ی عملیاتی : هر false positive وقت analyst است. ارزش feed = آن‌چه پیدا می‌کند منهای وقتی که هدر می‌دهد.
چیزی که تست می‌شود : تصمیم با داده، نه با برند.
جواب ضعیف : «feed vendor معروف را می‌خریم چون بهترین است.» دلیل ضعف : هیچ معیار، هیچ تست روی داده‌ی خود.
سؤال بعدی محتمل : «اگر retro-hunt هیچ hit نداد؟»
جواب کوتاه : یا feed به تهدیدهای محیط تو ربط ندارد، یا telemetry تو آن نوع IOC را نمی‌بیند. اول دومی را چک می‌کنم : مثلاً feed دامنه بدون DNS ‏log بی‌فایده است.

### پاسخ 13 ‏[L3] : تله‌های coverage map ‏ATT&CK

مدل جواب :
یک : ‏map یعنی «یک rule با این tag هست»، نه «این technique را تشخیص می‌دهیم». بدون تست با emulation (L3-03)، سبز بودن خانه ادعاست.
دو : نسخه. tag‌های قدیمی Defense Evasion در ماتریس v19 به بعد هیچ‌جا شمرده نمی‌شوند و یک tactic خالی نشان می‌دهند. اول audit با STIX نسخه‌ی فعلی.
سه : عمق. یک technique مثل T1059 ده‌ها procedure دارد. یک rule روی یک procedure خانه را سبز می‌کند ولی بقیه را نمی‌گیرد.
چهار : telemetry. rule ای که روی host‌های بدون Sysmon اجرا نمی‌شود، برای آن host‌ها پوشش نیست. analytic‌ها و data component‌های ATT&CK کمک می‌کنند gap داده را نشان دهی.
پنج : همه‌ی technique‌ها هم‌وزن نیستند. پوشش را با threat profile مشتری وزن کن، نه با درصد کل ماتریس.
چیزی که تست می‌شود : صداقت در گزارش به مشتری و فهم محدودیت مدل.
جواب ضعیف : «ما 70 درصد ATT&CK را پوشش می‌دهیم.» دلیل ضعف : عدد بی‌معنی، بدون نسخه، بدون تست و بدون وزن.
سؤال بعدی محتمل : «پس چطور پوشش را گزارش کنی؟»
جواب کوتاه : برای technique‌های مهم threat profile مشتری : rule، تست emulation با تاریخ، telemetry لازم و وضعیتش، و نسخه‌ی ATT&CK. با سه رنگ : تست‌شده، فقط rule، بدون پوشش.

# L2-05 : چک‌لیست triage ‏exfiltration با داده‌ی شبکه

> همراه فصل L2-05. برای وقتی که سؤال این است : «داده بیرون رفت؟ چقدر؟ به کجا؟ کی؟»
> هر گام یک خروجی دارد که در ticket یا evidence log ثبت می‌شود.
> طبقه‌بندی : محرمانه. Zeek، flow و PCAP اسم host، کاربر، URL و گاهی محتوا دارند.

## 0. قبل از شروع

- [ ] بازه‌ی زمانی را به UTC بنویس. یک ساعت قبل از اولین نشانه و تا الان.
- [ ] منبع‌ها را فهرست کن و جلوی هر کدام بنویس چه چیزی را **نمی‌تواند** ببیند : Zeek (فقط ترافیکی که از mirror رد شود)، flow روتر (فقط ترافیک routed و خود روتر)، PCAP (کوتاه‌ترین retention).
- [ ] ‏retention هر منبع را چک کن و اگر نزدیک پاک شدن است، اول export و hash کن، بعد تحلیل.
- [ ] ساعت sensor، روتر و collector را با هم مقایسه کن. اختلاف را در evidence log بنویس.
- [ ] ‏gap ها را پیدا کن : restart ‏Zeek، capture loss، collector خاموش. «ندیدیم» با «نبود» فرق دارد.

## 1. حجم و مقصد

- [ ] ‏`nethunt.py exfil` یا Hunt : ‏`event.dataset:conn AND source.ip:<host> AND NOT destination.ip:10.10.10.0/24 | groupby destination.ip destination.port` : مجموع `orig_bytes` به هر مقصد بیرونی.
- [ ] جهت دوم را فراموش نکن : session های **ورودی** که host داخلی در آن‌ها `resp_bytes` زیاد فرستاده (SSH، SMB، webshell).
- [ ] ‏flow همان مقصدها را تأیید کند. bytes ‏flow بایت IP است، `orig_bytes` ‏Zeek بایت payload. اختلاف چند درصدی طبیعی است.
- [ ] هر 5-tuple که در flow هست و در Zeek نیست را جدا لیست کن و علتش را پیدا کن.

## 2. کانال

- [ ] ‏TLS : ‏`ssl.log` → ‏SNI، نسخه، established. ‏SNI را با DNS همان host در همان دقیقه جفت کن.
- [ ] ‏DNS : برای هر base domain تعداد نام یکتا، طول، entropy، نوع query. یک client با صدها نام یکتا زیر یک دامنه = نامزد tunnel.
- [ ] اگر DNS از resolver داخلی رد شده، client واقعی فقط در leg ‏client به resolver دیده می‌شود. leg ‏resolver به بیرون فقط resolver را نشان می‌دهد.
- [ ] ‏HTTP بدون TLS : ‏`http.log` و `files.log` → ‏method، URI، UA، mime، sha256. فقط این را می‌شود carve کرد.

## 3. ریتم

- [ ] ‏beacon : ‏RITA یا `nethunt.py beacon`. امتیاز بالا یعنی «منظم»، نه «بدخواه».
- [ ] ‏span را نگاه کن : 40 دقیقه‌ی منظم یک batch است، 8 ساعت منظم یک implant.
- [ ] ‏chunk های هم‌اندازه با فاصله‌ی ثابت : T1030 و T1029.

## 4. خروجی برای گزارش

- [ ] یک جمله برای هر یافته، با منبع، بازه و سطح اطمینان : «بین 03:12 و 03:53 حدود 61 MB از SRV-LNX01 به 10.10.99.41:443 رفت (flow، اطمینان بالا). محتوا رمز شده بود و نامعلوم است.»
- [ ] چیزی که داده‌ی شبکه **نمی‌تواند** بگوید را صریح بنویس : کدام فایل، کدام process، کدام کاربر.
- [ ] همه‌ی export ها با hash در evidence log ‏(L2-01).
- [ ] ‏IOC ها برای block و hunt : IP، SNI، دامنه، JA4 اگر هست، الگوی نام DNS.

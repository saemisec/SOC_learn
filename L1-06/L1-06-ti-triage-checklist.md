# L1-06 : TI triage checklist

> چک‌لیست یک‌صفحه‌ای برای triage هر alert که از threat intelligence آمده : hit ‏feed، IOC در ticket، یا «این IP بد است؟».
> مکمل `L1-01/L1-01-triage-checklist.md` و `L1-05/L1-05-nsm-triage-checklist.md` است، نه جایگزین آن‌ها.
> روش کامل و مثال در فصل L1-06 بخش 3 و 4 (ticket ‏T-1060).
> زمان‌ها همه به UTC. ‏ATT&CK در این کتاب : v20.1.

## 1. خود alert (5 دقیقه)

- [ ] ‏rule را خواندم : ‏FW01 (101600 تا 101604) یا Sysmon (101610 تا 101612)؟ کدام list : ‏high یا low؟
- [ ] جهت و نتیجه از event خام : خروجی یا ورودی؟ ‏block یا pass؟ ‏`in` در filterlog یعنی «وارد FW01 شد»، نه «از اینترنت».
- [ ] یک اتصال یا چند؟ پورت مبدأ و sequence یکسان یعنی retransmission ‏SYN، نه چند تلاش.
- [ ] ‏block خروجی را «بی‌اهمیت» فرض نکردم. سؤال این است : چه چیزی داخل شبکه می‌خواست بیرون برود؟

## 2. ادعای feed (5 دقیقه)

- [ ] ‏manifest را دیدم : `grep '<ioc>' /var/ossec/etc/lists/l106/l106-manifest.csv`
- [ ] ‏provenance : تحلیل انسانی، sandbox، honeypot یا crowd؟ «sandbox network contact» یعنی «یک نمونه به این وصل شد»، نه «این سرور C2 است».
- [ ] تاریخ : `first_seen` و `last_seen` نسبت به اولین دیده‌شدن در محیط خودمان.
- [ ] ‏IOC مرتبط (`related`) : ‏IOC اصلی کدام است و کدام مشتق؟
- [ ] برچسب TLP را دیدم و می‌دانم با چه کسی می‌شود شریکش شد.
- [ ] درجه‌ی اولیه‌ی Admiralty : منبع (A تا F) و ادعا (1 تا 6).

## 3. داده‌ی خودمان، قبل از هر lookup بیرونی

- [ ] ‏prevalence : چند host در 7 و 30 روز؟ ‏(Wazuh برای بعد از ساخت list، Security Onion ‏conn برای قبل از آن)
- [ ] ‏first seen در محیط ما : قبل یا بعد از ورود IOC به feed؟ قبل یا بعد از حادثه‌ی مرتبط؟
- [ ] ‏process : ‏Sysmon 22 و 3 روی host، در ثانیه‌های قبل از اتصال. ‏image، user، و برای svchost نام سرویس.
- [ ] ‏DNS : کدام نام به این IP رسید؟ ‏(`data.win.eventdata.queryResults:*<ip>*`) نام Microsoft یا CDN یعنی احتمالاً IP مشترک.
- [ ] ‏pivot به IOC اصلی : دامنه‌ی `related` در 30 روز گذشته پرسیده شده؟ (Wazuh و Security Onion)
- [ ] سابقه‌ی host و user : ‏ticket باز، alert سطح 10 به بالا، rebuild اخیر.

## 4. ‏lookup بیرونی (آخر، نه اول)

- [ ] فقط از SRV-LNX01 و با `L1-06-enrich.py`. نه از host مشکوک، نه از مرورگر شخصی.
- [ ] ‏upload ممنوع. فقط hash. فایل مشتری هرگز در VirusTotal یا sandbox عمومی نمی‌رود.
- [ ] هیچ نام داخلی، IP خصوصی، نام کاربر، email کارمند یا URL با token به بیرون نرفت.
- [ ] برای IOC حساس در حادثه‌ی فعال، قبل از lookup با incident lead هماهنگ کردم (مهاجم هم نگاه می‌کند).
- [ ] ‏IP مشترک؟ ‏GreyNoise ‏RIOT، ‏usage type در AbuseIPDB، ‏ASN، relay ‏Tor در Onionoo.
- [ ] ‏zero در VirusTotal را «سالم» نخواندم : دامنه‌ی تازه reputation ندارد، و hash ناشناس چیزی را ثابت نمی‌کند.
- [ ] منبع‌های «مستقل» را چک کردم : ‏`first_seen` و tag یکسان یعنی احتمالاً یک منبع (circular reporting).
- [ ] زمان lookup را نوشتم. جواب سرویس مال همان لحظه است.

## 5. حکم و قدم بعد

- [ ] ‏verdict : ‏TP، BTP یا FP، با یک خط دلیل که به process و داده‌ی خودمان تکیه دارد، نه فقط به reputation.
- [ ] جواب صریح به سؤال اصلی : مهم است؟ ‏escalate؟ ‏block؟
- [ ] ‏block فقط برای زیرساخت اختصاصی مهاجم. هرگز برای IP ‏CDN، cloud مشترک یا Tor، بدون بررسی اثر.
- [ ] ‏allowlist فقط با ticket، مالک و تاریخ بازبینی، و تا حد ممکن باریک (یک IP، نه یک ASN).
- [ ] ‏IOC اصلی را در list ‏high نگه داشتم، حتی وقتی IP مشتق را allowlist کردم.
- [ ] ‏map به ATT&CK با نسخه : «T1071.001 (ATT&CK v20.1)». ‏hit در feed به‌تنهایی technique نیست.
- [ ] ‏IOC‌ها در ticket ‏defang شده‌اند و برچسب TLP ticket روشن است.
- [ ] ‏tuning : درخواست با شاهد (مثل `--demote` یا بازبینی کیفیت feed)، با مالک و تاریخ. ‏canary‌های L1-03 و L1-06 هرگز.
- [ ] بازخورد false positive به منبع، اگر TLP اجازه می‌دهد، بدون نام و IP داخلی.

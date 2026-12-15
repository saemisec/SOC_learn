# L2-11 : برگه‌ی امتیاز T-shoot

> همراه فصل `L2-11-l2-incident-tickets.md`.
> هر ticket 10 امتیاز. جمع 120. عبور از دروازه‌ی L2 : دست‌کم 96 (80 درصد، طبق soc-syllabus.md).
> اول حل کن، بعد با پاسخ‌نامه امتیاز بده. امتیاز را سخت‌گیرانه بده : در مصاحبه کسی نیمه‌درست را درست حساب نمی‌کند.

## 1. قالب تحویل هر ticket

```text
TICKET      : T-21xx
VERDICT     : true positive | false positive | benign true positive
SEVERITY    : P1 | P2 | P3 | P4  (+ reason)
CONFIDENCE  : high | medium | low  (+ what would change it)
TIMELINE    : 5-12 lines, UTC, each line with its evidence item (E-n)
ATTACK      : technique IDs, ATT&CK v20.1
SCOPE       : hosts, accounts, data; what is still unknown
CONTAIN     : first 3 actions, in order, with who approves
ERADICATE   : root cause fix
DETECTION   : the rule or query that should have caught it
LESSON      : one line, junior vs senior
```

## 2. معیار عمومی

| بخش | امتیاز | کامل | نصف | صفر |
|---|---|---|---|---|
| ‏verdict | 2 | ‏verdict درست با استدلال درست | ‏verdict درست با استدلال ناقص یا غلط | ‏verdict غلط |
| ‏timeline و ATT&CK | 2 | ‏UTC، با evidence برای هر خط، ID های درست | یکی از این سه کم است | ‏timeline ندارد |
| ‏scope و containment | 3 | ترتیب درست، تأییدکننده مشخص، evidence قبل از پاک‌سازی | اقدام‌ها درست ولی ترتیب یا evidence ناقص | ‏containment مضر (مثل ایزوله کردن DC یا block کردن proxy) |
| ‏detection | 2 | ‏rule یا query قابل اجرا که دام همین ticket را می‌بندد | فقط توصیف | ندارد |
| درس | 1 | یک خط، دقیق، قابل استفاده در مصاحبه | کلی | ندارد |

## 3. نکته‌ی کلیدی هر ticket

اگر نکته‌ی کلیدی را نگرفتی، حداکثر امتیاز آن ticket 5 است، هر چقدر بقیه کامل باشد.

| ticket | نکته‌ی کلیدی | اشتباه مرگبار |
|---|---|---|
| T-2111 | ‏timestamp ‏Shimcache زمان LastModified فایل است، و اجرا دو منبع مستقل می‌خواهد | ‏P1 و rebuild |
| T-2112 | سه منطقه‌ی زمانی، اختلاف دقیق 3:30، و logon ID به pool ‏VPN می‌رسد | متهم کردن k.amini |
| T-2113 | ‏0x17 برای این حساب تمایز نمی‌سازد. ticket ای که استفاده نشد | استثنای کامل svc-report |
| T-2114 | ‏DC resolver است. منبع در leg داخلی است. base32 از rule ‏hex رد می‌شود | ایزوله کردن DC01 |
| T-2115 | پشت reverse proxy، ‏remote_addr همیشه proxy است | ‏block کردن 10.20.30.5 |
| T-2116 | ‏UpdateInboxRules، تاریخچه به‌جای وضعیت، non-interactive sign-in | بستن پرونده با «سمت ما تمیز است» |
| T-2117 | حساب قانونی از منبع غیرقانونی. استثنا به منبع گره بخورد | افزودن 10.10.10.30 به suppression |
| T-2118 | ‏pivot روی نام و رفتار، نه IP مشترک CDN | ‏block کردن IP های CDN، یا بستن به‌عنوان FP |
| T-2119 | امضای فایل روی دیسک درباره‌ی process در حافظه چیزی نمی‌گوید | ‏reboot قبل از گرفتن حافظه |
| T-2120 | ‏reimage هویت را پاک نمی‌کند. evidence خارج از endpoint، نمونه از PCAP | «evidence نداریم» و بستن پرونده |
| T-2121 | ‏5001 نشانه است. والدش C2 با LocalSystem است. P1 و حفاظت backup | ‏P3، روشن کردن Defender و scan |
| T-2122 | ‏grep ناقص، retention، config دزدیده‌شده، ‏patch ≠ remediation | پذیرفتن «patch شد پس تمیز است» |

## 4. جدول امتیاز خودت

| ticket | ‏verdict (2) | ‏timeline و ATT&CK (2) | ‏scope و containment (3) | ‏detection (2) | درس (1) | نکته‌ی کلیدی گرفته شد؟ | جمع (10) |
|---|---|---|---|---|---|---|---|
| T-2111 | – | – | – | – | – | – | – |
| T-2112 | – | – | – | – | – | – | – |
| T-2113 | – | – | – | – | – | – | – |
| T-2114 | – | – | – | – | – | – | – |
| T-2115 | – | – | – | – | – | – | – |
| T-2116 | – | – | – | – | – | – | – |
| T-2117 | – | – | – | – | – | – | – |
| T-2118 | – | – | – | – | – | – | – |
| T-2119 | – | – | – | – | – | – | – |
| T-2120 | – | – | – | – | – | – | – |
| T-2121 | – | – | – | – | – | – | – |
| T-2122 | – | – | – | – | – | – | – |
| جمع | – | – | – | – | – | – | – |

## 5. بعد از امتیاز

زیر 96 : فصل‌های مرتبط با ticket‌های کم‌امتیاز را دوباره بخوان، دو هفته بعد همان ticket ها را دوباره حل کن.
بالای 96 ولی یک «اشتباه مرگبار» داری : آن ticket را در lab بازسازی کن تا آن دام را با دست خودت ببینی.
بخش مصاحبه : هر پنج سؤال را بلند و با زمان‌سنج جواب بده. ضبط کن و با پاسخ‌نامه مقایسه کن.

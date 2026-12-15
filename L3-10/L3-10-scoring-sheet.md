# L3-10 : برگه‌ی امتیاز ticket‌ها

> همراه فصل `L3-10-l3-hunt-dfir-tickets.md`. هر ticket 10 امتیاز، جمع 120. عبور : 96 (80 درصد).
> اول جواب خودت را کامل بنویس، بعد با این برگه امتیاز بده. پاسخ‌نامه‌ی فصل مرجع نهایی است.

## قاعده‌ها

‏verdict درست با استدلال غلط : 1 از 2.
‏WHAT LIED : باید نام ابزار، گزارش یا وضعیت را بگویی و توضیح بدهی چه چیزی را ثابت نکرد. فقط نام بردن : 1 از 2.
‏timeline و ATT&CK : هر دو لازم است. ID غلط یا timeline بدون شماره‌ی evidence : 0.
‏scope و containment : ترتیب مهم است. اقدام درست با ترتیب خطرناک (مثلاً پاک کردن قبل از جمع‌آوری) : 1 از 2.
‏eradication و detection : یک اصلاح فنی و یک اصلاح فرایندی. فقط یکی : 1 از 2.
درس : یک خط، junior در برابر senior.
اقدامی که evidence را نابود می‌کند یا سرویس حیاتی را بی‌دلیل قطع می‌کند : منفی 2 از جمع همان ticket.

## نکته‌های کلیدی هر ticket

| ticket | ‏verdict (2) | ‏WHAT LIED (2) | ‏scope و containment (2) | ‏eradication و detection (2) |
|---|---|---|---|---|
| T-2301 | ‏FP برای «مهاجم داخل است»، drift | برچسب «new» و baseline آلوده (E5) | ‏P1 و rebuild نه، allowlist بدون انقضا نه، ردیف 8 جدا | ‏baseline تمیز و tainted window، فهرست never-allowlist |
| T-2302 | ‏logging خاموش نیست؛ brute force ناموفق TP | ‏silence check سبز و «صفر alert» | ‏hunt روی full_log در 21 روز، Zeek و `last` | پل 104000 تا 104002، detection check در هر upgrade، canary قرمز جدی |
| T-2303 | ‏hunt نامعتبر؛ 103630 امروز BTP | ‏«0 hits» بدون positive control | جواب «نه، نمی‌دانستیم»، اجرای query درست با کنترل قبل از 14:00 | ‏mapping و CI با check-sigma-fields، case-insensitive |
| T-2304 | ‏TP، ‏P2، هر دو یادداشت رد | ‏EvtxHunter و سکوت Wazuh (agent متوقف) | ‏isolate و جمع‌آوری قبل از reimage، reset ‏hd.ops و LAPS | ‏104010، `only-future-events` |
| T-2305 | ‏TP، ‏P1، dump و خروج ntds | خلاصه‌های «no malware» و «admin پس مشروع» | ‏Tier 0 compromise، WS02 isolate، بستن خروج DC | ‏104020 تا 104022، بازبینی retire ‏103110 |
| T-2306 | ‏TP، ‏P2 | امضا و VT ‏EXE | ‏memory اول، block ‏C2، قاعده‌های handling | ‏104030، ADS ‏103340 |
| T-2307 | ‏TP، ‏P2، WMI subscription | ‏4698 با WS02$، hash sweep، سرکوب 109001/109002 | جمع‌آوری اول، ترتیب binding، consumer، filter، task | ‏104040 تا 104042، حذف سرکوب‌ها، CI برای level 0 |
| T-2308 | ‏TP روی WS02 از 11-12؛ گزارش غلط | ‏«4/4» بدون مخرج | ‏isolate ‏WS02، اصلاحیه برای board همان روز | جدول پوشش، hunt-coverage.vql، retro-hunt در SIEM |
| T-2309 | ادعای دولتی پشتیبانی‌نشده؛ J2 می‌ماند | ‏«HIGH confidence» و circular reporting | ‏BLUF درست، نه به ادعا برای بیمه، مشاور حقوقی | ‏ACH و Admiralty اجباری، pivot ‏≠ indicator |
| T-2310 | ‏103620 ‏BTP؛ قطعی P1 خودساخته | ‏`criticality=normal` از CSV خالی | توقف auto-approve، جمع‌آوری، `-Disable` از کنسول | ‏fail-closed، برگرداندن سه change، 104050 و 104051 |
| T-2311 | ‏TP، ‏P1، ورود دوباره با restore | ‏«backup دیشب» و «AV clean» | ‏Backup-GPO اول، unlink، svc_scan، restore دوباره نه | ‏Test-RestoredDC قبل از وصل، 104060 و 104061 |
| T-2312 | ‏TP، ‏P1، golden ticket با key قدیمی | ‏change بسته‌شده | قرنطینه و memory، چهار چک، Reset2، شاید Reset3 | ‏104070 و 104071، Test-KrbtgtResetState روزانه |

## جمع

| ticket | ‏verdict | ‏WHAT LIED | ‏timeline و ATT&CK | ‏scope و containment | ‏eradication و detection | درس | جمع |
|---|---|---|---|---|---|---|---|
| T-2301 | – | – | – | – | – | – | – |
| T-2302 | – | – | – | – | – | – | – |
| T-2303 | – | – | – | – | – | – | – |
| T-2304 | – | – | – | – | – | – | – |
| T-2305 | – | – | – | – | – | – | – |
| T-2306 | – | – | – | – | – | – | – |
| T-2307 | – | – | – | – | – | – | – |
| T-2308 | – | – | – | – | – | – | – |
| T-2309 | – | – | – | – | – | – | – |
| T-2310 | – | – | – | – | – | – | – |
| T-2311 | – | – | – | – | – | – | – |
| T-2312 | – | – | – | – | – | – | – |
| جمع کل | – | – | – | – | – | – | از 120 |

## مصاحبه

هر مصاحبه را جدا بسنج : پاسخ در کمتر از 2 دقیقه برای هر مرحله، نام بردن از چیزی که مصاحبه‌گر واقعاً می‌سنجد، و جواب کوتاه به سؤال بعدی.
اگر در هر مصاحبه یکی از «پاسخ‌های ضعیف» پاسخ‌نامه را دادی، آن مصاحبه را تکرار کن.

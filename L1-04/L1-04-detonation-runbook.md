# L1-04 : Safe detonation runbook (isolated sandbox)

> همراهِ فصل L1-04. این فایل، قاعده‌های دست‌زدن به نمونه و گام‌های یک detonation امن را جمع می‌کند.
> نمونه‌ها و خروجی‌ها ساختگی‌اند (یادداشت فصل). این runbook در محیط نوشتن اجرا نشده.
> زمان‌ها UTC. نام‌ها و آدرس‌ها از L1-03 و این فصل می‌آیند.

## 1. کِی detonation، کِی نه

- اگر static analysis (بخش 3.5 فصل) به verdict قطعی رسید، detonation لازم نیست. ریسک بی‌دلیل نده.
- ‏detonation فقط وقتی که باید رفتار اجرا را ببینی : مقصد C2، فایل‌های نوشته‌شده، persistence.
- نمونه‌ی زنده‌ی بدافزار فقط در شبکه‌ی تحلیل جدا با snapshot. در L1-04 ما نمونه‌ی ساختگیِ آموزشی را در یک detonation VM تک و ایزوله باز می‌کنیم، نه در lab تولیدی. شبکه‌ی کامل تحلیل بدافزار (REMnux و FLARE-VM) را فصل L2-07 اضافه می‌کند.

## 2. قاعده‌های دست‌زدن به نمونه (همیشه)

- نمونه را فقط در یک پوشه‌ی جدا و فقط با پسوند خنثی نگه دار (مثلاً `sample.bin`)، تا دوبار-کلیک تصادفی نشود.
- هرگز نمونه را روی host تحلیل‌گر، روی هیچ ماشین دامنه، یا روی ابزار SOC اجرا نکن.
- ‏detonation VM قبل از هر اجرا snapshot تمیز دارد و بعد از هر اجرا rollback می‌شود (قاعده‌ی L1-03 بخش 2.9).
- ‏detonation VM به LAN یا اینترنت وصل نیست. خروجی DNS/HTTP را یک network-faker شبیه‌سازی می‌کند (بخش 4).
- انتقال نمونه به VM فقط از راهی که برگشت ندارد : یک دیسک جدا، یا یک share فقط-خواندنی یک‌طرفه. نه drag-and-drop دوطرفه.
- نمونه و IOCها محرمانه‌اند. hash و دامنه را defang‌شده در ticket بگذار، خود فایل را در case vault.

## 3. معماری detonation VM (افزوده‌ی این فصل)

```mermaid
flowchart LR
  subgraph DET["detonation segment : vmbr3 (بدون پورت فیزیکی، بدون IP روی host)"]
    V["detonation VM<br/>Windows 11، snapshot clean_det<br/>بدون route به LAN یا اینترنت"]
    F["faker VM یا همان VM<br/>FakeNet-NG 3.5<br/>gateway/DNS جعلی"]
  end
  V -. "همه‌ی DNS/HTTP/TLS به FakeNet" .-> F
```

- یک bridge جدید `vmbr3`، دقیقاً مثل attacker segment : بدون پورت فیزیکی، بدون IP روی host (L1-03 بخش 2.3).
- ‏detonation VM هیچ gateway واقعی ندارد. ‏FakeNet-NG نقش resolver و server همه‌ی پورت‌ها را بازی می‌کند و درخواست‌ها را log می‌کند.
- اگر RAM کم است، FakeNet-NG را روی همان detonation VM اجرا کن (حالت پیش‌فرضش همین است و کل ترافیک محلی را می‌گیرد).

## 4. گام‌های detonation

1. ‏snapshot تمیز را تأیید کن : `qm snapshot <vmid> clean_det` از قبل گرفته شده.
2. ‏Sysmon روی detonation VM همان config فصل BASE-01 را دارد تا process tree ثبت شود.
3. ‏FakeNet-NG را روشن کن. پیش‌فرض : DNS را به خودش resolve می‌کند، روی پورت‌های رایج listener می‌گذارد، و هر اتصال را در `fakenet_YYYYMMDD.pcap` و لاگ متنی می‌نویسد.
4. نمونه را اجرا کن.
5. 2 تا 5 دقیقه صبر کن. از FakeNet‌ بخوان : چه دامنه‌هایی query شد، چه URLها، چه User-Agent، چه داده‌ای POST شد.
6. از Sysmon روی VM بخوان : Event 1 (process)، 3 (network)، 11 (file write)، 22 (DNS)، 13 (registry persistence).
7. IOCها را استخراج و defang کن. به `L1-04-iocs.csv` اضافه کن.
8. ‏rollback : `bash L1-03-pve-snapshots.sh rollback clean_det` یا `qm rollback <vmid> clean_det`.
9. در ticket بنویس : چه اجرا شد، چه دیده شد، چه IOC جدیدی، و این‌که این یک detonation کنترل‌شده بود.

## 5. چیزی که این runbook عمداً ندارد

- نوشتن بدافزار جدید، ساخت payload کارآمد، یا روش دور زدن یک محصول امنیتی برای حمله‌ی واقعی. این‌ها فراتر از کار مدافع‌اند و در این کتاب نیستند. ما فقط رفتارِ نمونه‌ی آموزشی را مشاهده و detect می‌کنیم.
- اتصال واقعی به زیرساخت مهاجم. هرگز از lab به دامنه یا IP مهاجم وصل نشو؛ همه‌چیز را FakeNet جعل می‌کند.

## 6. چک‌لیست قبل از خاموش کردن

- [ ] ‏rollback انجام شد؟
- [ ] ‏bridge تحلیل هنوز بدون route به LAN است؟ (`qm config <vmid> | grep net`)
- [ ] ‏IOCها در ticket و در iocs.csv هستند؟
- [ ] نمونه از همه‌جز case vault پاک شد؟

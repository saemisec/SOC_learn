# L1-07 : Endpoint alert triage checklist

> این checklist همراه فصل L1-07 است و مکمل `L1-01-triage-checklist.md`، نه جایگزین آن.
> ترتیب : اول مرحله‌های 0 تا 2 چک‌لیست L1-01، بعد این صفحه، بعد مرحله‌های 6 و 7 همان چک‌لیست.
> سقف زمان Tier 1 همان 15 دقیقه است. اگر به verdict نرسیدی، Undetermined و escalate.
> هر خط یک evidence می‌خواهد : event، query یا artifact، با زمان UTC.
> داده‌ی حساس : command line، 4104 و transcript ممکن است password و داده‌ی مشتری داشته باشند. در ticket فقط hash و یک تکه‌ی کوتاه بگذار.

## الف : خود process

- [ ] ‏event خام Sysmon 1 را باز کن، نه فقط عنوان alert.
- [ ] ‏`Image` و `OriginalFileName` با هم می‌خوانند؟ مسیر همان مسیر استاندارد است؟
- [ ] ‏`User` و `IntegrityLevel` : کاربر عادی با Medium، یا admin با High، یا SYSTEM؟
- [ ] ‏`CommandLine` : encoded، hidden، URL، مسیر user-writable؟
- [ ] ‏encoded بود؟ decode کن (`L1-07-decode-ps.py`) و 4104 همان زمان را بخوان.
- [ ] ‏`Hashes` را یادداشت کن. lookup فقط طبق قواعد L1-06.

## ب : parent و ancestor‌ها

- [ ] ‏`ParentImage` و `ParentCommandLine` : آیا این parent معمولاً این child را می‌سازد؟
- [ ] یک سطح بالاتر هم برو (`L1-07-Get-ProcessTree.ps1`). parent یک Office است؟ یک LOLBin؟ ‏`svchost -s Schedule`؟ ‏`WmiPrvSE.exe`؟ ‏`services.exe`؟
- [ ] اگر parent یک Office است : کدام فایل باز بود؟ از کجا آمد (Outlook، مرورگر، archive)؟ ‏MotW داشت؟

## ج : بعد از process

- [ ] ‏child process دارد؟
- [ ] ‏Sysmon 22 و 3 : به کجا وصل شد؟ موفق شد؟ همان را در Security Onion (Zeek ‏http/ssl/dns) ببین.
- [ ] ‏Sysmon 11 : فایل نوشت؟ کجا؟
- [ ] ‏4104 و 4103 : script دوم دانلود و اجرا شد؟ متن کامل را با `L1-07-Get-ScriptBlock.ps1` بساز.
- [ ] ‏Defender ‏1116/1117 با Detection Source ‏AMSI یا ASR ‏1121/1122؟ «blocked» یعنی کدام مرحله block شد، نه کل زنجیره.

## د : persistence (حتی اگر چیزی block شد)

- [ ] ‏Run key : Sysmon 13 روی `...\CurrentVersion\Run`.
- [ ] ‏service : 7045، 4697، Sysmon 13 روی `...\Services\*\ImagePath`.
- [ ] ‏scheduled task : 4698، TaskScheduler 106، Sysmon 11 در `C:\Windows\System32\Tasks\`. یادت باشد task می‌تواند بدون `schtasks.exe` ساخته شود.
- [ ] ‏WMI : Sysmon 19، 20، 21 و WMI-Activity 5861.
- [ ] اگر اجازه‌ی live response داری : `L1-07-Get-PersistenceSnapshot.ps1` و مقایسه با baseline.
- [ ] زمان اجرای بعدی persistence را حساب کن. اگر قبل از پایان triage است، همین الان به Tier 2 خبر بده.

## ه : scope

- [ ] همان hash، command line، دامنه، IP یا نام task روی host‌های دیگر؟
- [ ] اگر از email آمده : message tracking روی EX01 (L1-04). چند نفر گرفتند؟ چند نفر باز کردند؟
- [ ] همین الگو در 7 روز گذشته؟

## و : verdict

- [ ] ‏True Positive : رفتار مخرب تأیید شد (decode، 4104، اتصال، persistence).
- [ ] ‏Benign True Positive : رفتار واقعی است ولی مجاز (ابزار مدیریت، تست ثبت‌شده). مدرک مجوز را بنویس.
- [ ] ‏False Positive : rule روی چیزی fire کرد که ادعایش را نشان نمی‌دهد. دلیل mismatch را بنویس.
- [ ] ‏severity را با ماتریس L1-01 دوباره بسنج. Office ‏→ PowerShell در جدول نمونه‌ی L1-01 ‏P2 است. persistence فعال یا اتصال موفق آن را پایین نمی‌آورد.
- [ ] ‏containment فقط طبق runbook و با تأیید. host را خاموش نکن : حافظه evidence است (L2-03).

## escalate فوری

- ‏Office یا LOLBin که child آن به اینترنت وصل شد و script دوم اجرا کرد.
- ‏persistence تازه که با process مشکوک ساخته شده.
- ‏AMSI tampering، downgrade به PowerShell 2.0، یا 5001/5007 روی Defender.
- همان الگو روی بیش از یک host.
- هر کدام از این‌ها روی DC01 یا یک سرور.

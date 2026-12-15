# L2-03 : Memory forensics

> جست‌وجوی وب در نوشتن این فصل انجام شد (13 دسامبر 2026). فهرست منابع در بخش 10.3 و موارد نامطمئن در بخش 10.4 است.
> نسخه‌ها در این فصل : Volatility 3 نسخه‌ی 2.28.2 (انتشار 17 سپتامبر 2026، نیازمند Python 3.8 به بالا)، Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، Sysmon 15.21 با schema 4.91، Wazuh 4.14.11، Security Onion 2.4.211، Proxmox VE 9.3 با QEMU، Ubuntu Server 24.04 روی SRV-LNX01، WinPmem 4.x، MITRE ATT&CK v20.1.
> همه‌ی نمونه‌ها ساختگی‌اند : خروجی Volatility، آدرس‌های حافظه، offset‌ها، PID‌ها، hash‌ها و خط‌های log برای آموزش ساخته شده‌اند و از یک dump زنده گرفته نشده‌اند. با هم و با فصل‌های L1-03، L2-01 و L2-02 سازگارند.
> ‏hash‌ها کوتاه‌شده‌اند. در خروجی واقعی SHA256 شصت‌وچهار کاراکتر است.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC. ساعت همه‌ی host‌های lab روی UTC است (L1-03 بخش 3.6). وقت تهران UTC+03:30 است، بدون DST.
> تاریخ : دوشنبه 25 ژانویه 2027. حادثه‌ی INC-2027-003، ticket ‏T-2030. یک هفته بعد از INC-2027-002 در L2-02، روی همان host ‏WS01.
> پیش‌نیاز : L1-03 (lab، as-built، snapshot با `--vmstate`)، L2-01 (order of volatility، evidence log، chain of custody، نقش‌ها)، L2-02 (acquisition دیسک از snapshot، ایستگاه تحلیل، مقایسه‌ی memory با disk). این فصل نصب lab را توضیح نمی‌دهد.
> ابزارهای تازه‌ای که این فصل به lab اضافه می‌کند : Volatility 3 ‏2.28.2 و بسته‌ی symbol آن روی SRV-LNX01 (ماشین تحلیل این فصل)، و به‌صورت گزینه‌ی fallback ‏WinPmem 4.x و Magnet DumpIt روی ماشین قربانی برای live acquisition. تحلیل بدافزار static و dynamic در L2-07 می‌آید، نه این‌جا.
> فرض‌های این فصل که خودم گرفتم : سناریو یک beacon ‏C2 است که با process injection از نوع Portable Executable Injection داخل یک process سالم (`notepad.exe`) جا گرفته. simulation با تست‌های منتشرشده‌ی Atomic Red Team انجام می‌شود، نه با بدافزار نوشته‌شده. هیچ shellcode یا کد injection کارآمدی در این فصل نیست؛ فقط رد دفاعی آن. هر جا رفتاری را مطمئن نبودم، همان‌جا و در بخش 10.4 گفته‌ام.
> فایل‌های همراه در پوشه‌ی `L2-03/` :
> `L2-03-acquire-memory.sh`، `L2-03-vol-run.sh`، `L2-03-mem-vs-disk.py`، `L2-03-wazuh-rules.xml`، `L2-03-sigma-rules.yml`، `L2-03-injected-iocs.csv`.

## 1. هدف فصل

تا این‌جا شاهد را از SIEM و از دیسک می‌گرفتی.
حالا یک جای دیگر مانده که هیچ‌کدام از آن دو کامل نشانش نمی‌دهند : حافظه‌ی زنده‌ی ماشین.
کد inject‌شده که روی دیسک فایلی ندارد، کلید رمزی که فقط در RAM است، اتصال C2 که قبل از رسیدن log بسته شده، و دستوری که در process هنوز زنده است ولی هرگز روی دیسک ننشست، همه این‌جا هستند.
در این فصل یاد می‌گیری حافظه را درست بگیری، با Volatility 3 بازش کنی، و از روی آن ثابت کنی کدام process آلوده است، کد از کجا داخلش رفته، و به کجا beacon می‌زند.
در کار واقعی این همان لحظه‌ای است که EDR می‌گوید «in-memory threat» ولی روی دیسک چیزی نیست، یا وقتی یک process سالم مثل `notepad.exe` ناگهان به یک IP ناشناس وصل می‌شود و تو باید بگویی داخلش چه نشسته.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : دیسک تمیز، ماشین آلوده

یک تحلیل‌گر triage collection دیسک یک ماشین مشکوک را می‌گیرد.
‏Prefetch، Amcache، $MFT، همه را parse می‌کند. هیچ فایل اجرایی ناشناسی نیست.
در ticket می‌نویسد : «شاهدی از اجرای بدافزار روی دیسک نیست». ticket بسته می‌شود.

دو روز بعد sensor شبکه یک beacon منظم از همان ماشین به یک IP خارجی می‌بیند.
‏EDR می‌گوید منبعِ ترافیک `notepad.exe` است.
‏notepad روی دیسک همان notepad سالم مایکروسافت است، hash درست، امضا درست.
پس چطور به اینترنت وصل می‌شود؟

چون کد مهاجم هیچ‌وقت روی دیسک ننشست.
یک dropper آن را خواند، در حافظه‌ی `notepad.exe` نوشت، یک thread تازه در آن ساخت، و خودش را پاک کرد.
روی دیسک، `notepad.exe` بی‌گناه است. در حافظه، یک ناحیه‌ی RWX با یک PE کامل داخلش نشسته که روی دیسک معادلی ندارد.

این فصل حول همین شکاف ساخته شده.
دیسک می‌گوید چه فایلی وجود داشت. حافظه می‌گوید همین الان داخل کدام process چه کدی زنده است.
‏artifact اجرای دیسکی (L2-02) به تو می‌گوید `updater.exe` اجرا شد. حافظه به تو می‌گوید `updater.exe` چه کرد و کجا رفت.

### 2.2 حافظه چه چیزی دارد که دیسک ندارد

چهار دسته شاهد که تقریباً فقط در RAM زنده‌اند :

| دسته | مثال | چرا روی دیسک نیست یا ناقص است |
|---|---|---|
| کد و داده‌ی فقط‌حافظه | کد inject‌شده، shellcode، unpack‌شده‌ی یک packer، DLL ‏reflective | روی دیسک فایل ندارد. فقط در فضای آدرس process است |
| حالت زنده‌ی process | لیست process‌های پنهان، thread‌ها، handle‌های باز، token، فضای VAD | دیسک فقط image فایل را دارد، نه نمونه‌ی در حال اجرا |
| اتصال شبکه | ‏socket‌های TCP و UDP، اتصال‌های بسته‌ی اخیر که هنوز در pool هستند | ‏log شبکه ممکن است نرسیده یا چرخیده باشد. حافظه مالک socket یعنی PID را هم دارد |
| راز‌های رمزگشایی‌شده | کلید، password در clear، command line ای که در history دیسک نیست | روی دیسک فقط نسخه‌ی رمزشده یا هیچ‌چیز |

و یک قاعده که از L2-01 بخش 2.10 می‌آید : حافظه فرّارترین شاهد قابل جمع‌آوری است.
با reboot یا shutdown کامل از بین می‌رود. با هر ثانیه که ماشین روشن می‌ماند، بخشی‌اش بازنویسی می‌شود.
برای همین در ترتیب order of volatility، حافظه قبل از دیسک گرفته می‌شود.

### 2.3 ‏acquisition و دام‌هایش

گرفتن حافظه یک کپی ساده نیست. سه دام اصلی دارد که اگر ندانی، یا dump بی‌فایده می‌گیری، یا شاهد را خراب می‌کنی.

دام اول : **page smearing**.
‏RAM یک عکس لحظه‌ای نیست؛ وقتی داری می‌خوانی، سیستم‌عامل همان RAM را عوض می‌کند.
نتیجه این است که page table و داده‌ای که به آن اشاره می‌کند از دو لحظه‌ی متفاوت‌اند و به هم نمی‌خورند.
هرچه ماشین شلوغ‌تر و RAM بزرگ‌تر و روش گرفتن کندتر، smearing بیشتر.
بهترین دفاع : حافظه را atomic بگیر. روی VM یعنی ماشین را pause یا snapshot با state بگیری تا در لحظه‌ی خواندن هیچ چیز تغییر نکند. این مزیت بزرگ lab مجازی ماست.

دام دوم : **رد خودِ ابزار**.
هر ابزار live مثل WinPmem یا DumpIt باید روی ماشین قربانی اجرا شود. یعنی یک process تازه، یک فایل تازه، یک driver بارگذاری‌شده، و رد روی دیسک.
اگر از بیرون (از hypervisor) بگیری، صفرِ رد روی guest می‌گذاری. این دلیل اصلی ترجیح snapshot در lab ماست.

دام سوم : **اندازه و فرمت**.
حافظه‌ی 4 GB یعنی یک فایل حدود 4 GB. باید جا، پهنای باند و فرمتی داشته باشی که ابزار تحلیل بفهمد.
‏WinPmem خروجی raw می‌دهد. QEMU می‌تواند ELF یا Windows crashdump بدهد. Volatility هر سه و فرمت‌های دیگر را می‌خواند، ولی باید layer درست را تشخیص بدهد.

پنج روش گرفتن حافظه که در عمل می‌بینی :

| روش | کجا اجرا می‌شود | فرمت خروجی | atomic؟ | رد روی guest | در lab ما |
|---|---|---|---|---|---|
| ‏snapshot با `--vmstate` (Proxmox/QEMU) | ‏hypervisor | ‏vmstate ‏QEMU | بله | هیچ | روش اصلی گرفتن، همان L1-03 و L2-01 و L2-02 |
| ‏`dump-guest-memory` در QEMU monitor | ‏hypervisor | ‏ELF (پیش‌فرض) یا kdump یا Windows crashdump | بله (با pause) | هیچ | روش اصلی تبدیل به فایل قابل تحلیل این فصل |
| ‏WinPmem | ‏guest، admin | ‏raw | نه | driver + فایل + process | ‏fallback وقتی hypervisor نداری |
| ‏Magnet DumpIt | ‏guest، admin | ‏Microsoft crash dump | نه | فایل + process | ‏fallback، خروجی crashdump برای WinDbg و Volatility |
| ‏hibernation / pagefile / crashdump موجود | از دیسک | ‏hiberfil.sys، pagefile.sys، MEMORY.DMP | نه (گذشته) | – | شاهد جانبی، نه dump تازه |

نکته‌ی مهم درباره‌ی snapshot در برابر dump :
‏snapshot ‏Proxmox با `--vmstate` حالت کامل VM را داخل storage ‏hypervisor نگه می‌دارد، ولی مستقیماً یک فایل حافظه‌ای که Volatility بخورد نیست.
در این فصل حافظه را به یک فایل مستقل تبدیل می‌کنیم و hash خودش را ثبت می‌کنیم. این دقیقاً همان محدودیتی است که L2-01 بخش 3.6 گفته بود : «در L2-03 حافظه را به شکل یک فایل بیرون می‌کشیم و hash خود آن را ثبت می‌کنیم».

### 2.4 Volatility 3 و معماری‌اش

‏Volatility 3 یک framework متن‌باز به زبان Python برای تحلیل حافظه است.
نسخه‌ی این فصل 2.28.2 است. Volatility 2 بازنشسته شده؛ دستورها و حتی نام plugin‌ها عوض شده. هر چیزی در این فصل برای نسخه‌ی 3 است.

چهار تکه که باید از هم جدا بفهمی :

| تکه | کارش | مثال |
|---|---|---|
| ‏image (dump) | فایل حافظه‌ای که گرفته‌ای | `WS01-mem-...elf` |
| ‏layer | ‏Volatility چطور بایت‌های خام را تفسیر کند | ‏`Elf64Layer` برای dump‌های ELF ق(QEMU)، `QemuSuspendLayer` برای vmstate، `WindowsCrashDump64Layer` برای crashdump، لایه‌ی `Intel32e` برای صفحه‌بندی x64 |
| ‏symbol table | نقشه‌ی ساختار‌های کرنل همان build ویندوز | ‏PDB ساختارهای `_EPROCESS`، `_ETHREAD`، `_LIST_ENTRY` برای build 26100 |
| ‏plugin | منطق تحلیل که از symbol‌ها و layer‌ها استفاده می‌کند | ‏`windows.pslist`، `windows.netscan` |

جریان کار : Volatility فایل را می‌گیرد، layer درست را تشخیص می‌دهد (stacking)، نسخه‌ی ویندوز را از ساختارهای کرنل می‌خواند، symbol table مناسب را پیدا یا دانلود می‌کند، بعد plugin را روی آن اجرا می‌کند.

دستور پایه (ماشین تحلیل SRV-LNX01) :

```bash
vol -f /cases/INC-2027-003/evidence/WS01-mem-20270125T092010Z.elf windows.info
```

‏`vol` نقطه‌ی ورود ابزار است (بعد از نصب با pip).
‏`-f` (یا `--single-location`) فایل image را می‌دهد.
‏`windows.info` اولین چیزی است که همیشه می‌زنی : نسخه‌ی ویندوز، build، تعداد CPU، و زمان image را می‌گوید. اگر این کار نکند، هیچ plugin دیگری هم کار نمی‌کند و مشکل از symbol یا layer است.

### 2.5 ‏symbol table : چرا windows.info ممکن است شکست بخورد

‏Volatility 3 برای خواندن ساختارهای کرنل به symbol table همان build دقیق ویندوز نیاز دارد.
برای ویندوز این‌طور کار می‌کند : Volatility از image یک GUID مربوط به فایل kernel (`ntkrnlmp.pdb`) می‌خواند، بعد آن PDB را دانلود می‌کند و به JSON (قالب ISF) تبدیل می‌کند.
طبق مستند رسمی : «اگر symbol table مناسب پیدا نشد، فایل PDB مربوط از Microsoft's Symbol Server دانلود می‌شود»، بعد تبدیل و ذخیره می‌شود.

این‌جا دام lab ما ظاهر می‌شود : **LAN ‏lab اینترنت ندارد** (L1-03).
پس اگر symbol از قبل نباشد، دانلود شکست می‌خورد و `windows.info` خطا می‌دهد.

سه راه‌حل، به ترتیب ترجیح در lab ما :

۱. **پیش‌دانلود symbol pack در پنجره‌ی build**. درست مثل EZ tools در L2-02.
   بسته‌های رسمی symbol (برای ساختارهای عمومی) و از همه مهم‌تر، گذاشتن ماشین تحلیل روی اینترنت فقط در «پنجره‌ی build» تا Volatility یک بار PDB این build را بگیرد و در cache نگه دارد.
   محل پیش‌فرض symbol‌ها : زیر دایرکتوری `volatility3/symbols` (زیرپوشه‌ی `windows`). cache هم در `~/.cache/volatility3` یا `$XDG_CACHE_HOME/volatility3`.

۲. **اجرای یک بار روی ماشینی که اینترنت دارد**، بعد کپی cache به ماشین تحلیل آفلاین.

۳. **دادن مسیر symbol با `-s`** (`--symbol-dirs`) اگر بسته را دستی گذاشته‌ای.

یک نکته‌ی صادقانه : نام فایل symbol pack، آدرس دقیق دانلود، و این‌که Volatility 2.28.2 برای Windows 11 24H2 ‏(build 26100) بدون دردسر PDB را می‌گیرد یا نه، چیزی است که باید در lab خودت یک بار در پنجره‌ی build تست کنی. در بخش 10.4 به‌عنوان مورد نامطمئن آمده.

### 2.6 نقشه‌ی plugin‌های این فصل

هشت plugin که این فصل رویشان تمرکز دارد، و این‌که هرکدام به کدام سؤال جواب می‌دهد :

```mermaid
flowchart TB
  IMG["memory image"] --> INFO["windows.info<br/>کدام ویندوز؟ symbol درست؟"]
  INFO --> PROC["process‌ها"]
  PROC --> PL["windows.pslist<br/>لیست از EPROCESS link‌شده"]
  PROC --> PT["windows.pstree<br/>رابطه‌ی پدر-فرزند"]
  PROC --> PS["windows.psscan<br/>اسکن خام، پنهان و exited را هم می‌بیند"]
  PROC --> CMD["windows.cmdline<br/>command line هر process"]
  IMG --> NET["windows.netscan<br/>socket‌ها و مالکشان"]
  PROC --> MAL["windows.malware.malfind<br/>ناحیه‌ی مشکوک RWX، کد inject‌شده"]
  PROC --> DLL["windows.dlllist<br/>DLL‌های بارگذاری‌شده"]
  PROC --> HND["windows.handles<br/>handle‌های باز : فایل، کلید، process"]
```

جدول «هر plugin چه چیزی را ثابت می‌کند» (شبیه ماتریس L2-02 بخش 2.9، ولی برای حافظه) :

| ‏plugin | سؤال اصلی | نقطه‌ی قوت | چه چیزی را ثابت نمی‌کند |
|---|---|---|---|
| ‏windows.pslist | چه process‌هایی زنده‌اند؟ | سریع، از لیست رسمی کرنل | process پنهان‌شده یا unlink‌شده را از دست می‌دهد |
| ‏windows.pstree | چه کسی چه کسی را ساخت؟ | ناهنجاری پدر-فرزند را نشان می‌دهد | اگر پدر exited باشد، فقط PID می‌ماند |
| ‏windows.psscan | چیزی پنهان شده؟ | با اسکن خام pool، exited و unlinked را هم می‌یابد | false positive روی ساختارهای کهنه‌ی pool ممکن است |
| ‏windows.cmdline | با چه آرگومانی اجرا شد؟ | مسیر و سوئیچ را می‌دهد | برای process‌های hollow‌شده ممکن است گمراه‌کننده باشد |
| ‏windows.netscan | کدام process به کجا وصل است؟ | مالک socket یعنی PID را می‌دهد | ‏offset خام؛ بعضی رکوردها کهنه‌اند. State را دقیق بخوان |
| ‏windows.malware.malfind | کد inject‌شده کجاست؟ | ناحیه‌ی private + executable + مشکوک | هر RWX بدافزار نیست؛ باید confirm کنی |
| ‏windows.dlllist | چه ماژول‌هایی load شده؟ | مسیر DLL، زمان load | injection بدون DLL (PE/shellcode خام) این‌جا دیده نمی‌شود |
| ‏windows.handles | process به چه چیزی دست دارد؟ | فایل، mutex، کلید، handle به process دیگر | حجم زیاد؛ باید فیلتر کنی |

یک تذکر نسخه‌ای مهم : در Volatility 3 ‏2.28.2، نام رسمی plugin ‏malfind ‏`windows.malware.malfind` است.
نام قدیمی `windows.malfind` هنوز به‌عنوان یک alias منسوخ (deprecated) کار می‌کند، ولی روی نسخه‌ی تو یک هشدار deprecation می‌دهد و ممکن است در نسخه‌های بعد حذف شود.
در این فصل نام کامل `windows.malware.malfind` را به کار می‌بریم. اگر روی نسخه‌ی تو alias کار کرد، همان هم درست است.

### 2.7 انواع process injection از دید مدافع

‏process injection یعنی اجرای کد در فضای آدرس یک process دیگر.
مهاجم این را برای دو چیز می‌خواهد : فرار از detection (کد زیر نام یک process سالم اجرا می‌شود) و گاهی privilege escalation.
در ATT&CK ‏v20.1 این تکنیک `T1055` است، با tactic‌های `Stealth (TA0005)` و `Privilege Escalation (TA0004)`. (در v20.1 نام Defense Evasion به Stealth تغییر کرده؛ همان که در L1-04 و L2-02 دیدی.)

تو لازم نیست خودت injection بنویسی. لازم است رد هرکدام را در حافظه بشناسی. این جدول همان نقشه است :

| نوع | ‏ATT&CK | مهاجم چه می‌کند (سطح مفهومی) | رد در حافظه | با کدام plugin دیده می‌شود |
|---|---|---|---|---|
| ‏Dynamic-link Library Injection | T1055.001 | یک DLL روی دیسک را وادار می‌کند در process هدف load شود | ‏DLL ناشناس در لیست ماژول‌ها، مسیر عجیب (مثلاً `%TEMP%`) | ‏dlllist، ldrmodules |
| ‏Portable Executable Injection | T1055.002 | یک PE کامل را مستقیم در حافظه‌ی هدف می‌نویسد و اجرا می‌کند، بدون فایل روی دیسک | ناحیه‌ی private ‏RWX با header ‏`MZ` داخلش | ‏malfind (ستون Notes = `MZ header`) |
| ‏Thread Execution Hijacking | T1055.003 | ‏thread موجود را به کد خودش منحرف می‌کند | ‏thread با شروع در ناحیه‌ی مشکوک | ‏malfind، threads/suspicious_threads |
| ‏Process Hollowing | T1055.012 | یک process سالم را suspended می‌سازد، محتوایش را خالی می‌کند و کد خودش را جا می‌زند | عدم تطابق image دیسک با حافظه، مسیر/PEB دستکاری‌شده | ‏malfind، hollowprocesses، مقایسه با دیسک |
| ‏Process Doppelgänging / Ghosting | T1055.013 / processghosting | با ترفند transaction/حذف، یک image بدون فایل روی دیسک اجرا می‌کند | process بدون فایل backing معتبر | ‏hollowprocesses، processghosting |

در سناریوی این فصل نوع `T1055.002` را شبیه‌سازی می‌کنیم : یک PE کامل در `notepad.exe` نوشته می‌شود. این نوع از دیدگاه آموزشی بهترین است، چون malfind آن را با `MZ header` در ستون Notes مستقیم نشان می‌دهد، در حالی که dlllist چیزی نمی‌بیند (چون DLL نیست). همین تضاد درس اصلی است.

> ‏**ایمنی و اخلاق** : شبیه‌سازی injection فقط داخل lab ایزوله، با تست‌های منتشرشده‌ی Atomic Red Team و یک listener بی‌خطر روی Kali. هیچ نمونه‌ی واقعی بدافزار و هیچ shellcode کارآمدی در این فصل نیست. اگر یک جزئیت به ساختن یک payload واقعی برای حمله می‌رسید، آن را حذف کردم و فقط رد دفاعی‌اش را آوردم. کار امن با نمونه‌ی واقعی بدافزار موضوع L2-07 است، با شبکه‌ی تحلیل جدا و snapshot.

### 2.8 مقایسه‌ی حافظه با دیسک

هیچ‌کدام از این دو به‌تنهایی کل داستان را نمی‌گویند. قدرت در تقاطع آن‌هاست :

| سؤال | از حافظه | از دیسک (L2-02) | اگر با هم نخوانند |
|---|---|---|---|
| این process چیست؟ | ‏pslist/psscan : زنده، PID، زمان ساخت | ‏$MFT، Amcache : فایل روی دیسک | اگر در حافظه هست ولی فایل روی دیسک نیست یا hash فرق دارد، injection یا hollowing |
| چه اجرا شد؟ | ‏process زنده + command line | ‏Prefetch، UserAssist | دیسک «اجرا شده» می‌گوید، حافظه «هنوز زنده است» می‌گوید |
| به کجا وصل است؟ | ‏netscan : socket + PID | ‏Zeek، Wazuh (اگر log رسیده) | ‏netscan اتصالی را نشان می‌دهد که log نگرفته یا بسته شده |
| کد از کجا آمد؟ | ناحیه‌ی RWX، PE در حافظه | فایل dropper روی دیسک، USN | اگر فقط در حافظه است، fileless |

قاعده همان قاعده‌ی L2-02 است : هیچ ادعا را روی یک منبع تنها نبند.
وقتی netscan حافظه می‌گوید `notepad.exe` به `10.10.99.5:443` وصل است، و Zeek ‏Security Onion همان اتصال را در همان دقیقه دارد، و malfind در همان PID یک PE مخفی نشان می‌دهد، اطمینانت بالا می‌رود.
‏mem با disk و با network : سه مکانیزم مستقل، یک نتیجه.

## 3. SOC in Action : از یک alert ‏CreateRemoteThread تا PE مخفی در notepad

این بخش یک پرونده‌ی کامل است. شبیه‌سازی را اجرا می‌کنی، حافظه را می‌گیری، و با هشت plugin ثابت می‌کنی کدام process آلوده است و به کجا beacon می‌زند.
داستان عمداً روی WS01 ساخته شده، همان host ‏INC-2027-002 در L2-02، یک هفته بعد. سناریو مستقل است و برای فهمش لازم نیست L2-02 را حل کرده باشی.

### 3.0 داستان در یک نگاه

| زمان (UTC) | چه شد | چه کسی می‌بیند |
|---|---|---|
| 08:14:02 | ‏`m.ahmadi` روی کنسول WS01 ‏logon می‌کند | ‏Wazuh |
| 09:02:10 | ‏`updater.exe` از `%TEMP%` اجرا می‌شود (PID 5440، پدر explorer.exe) | ‏Wazuh (Sysmon 1)، حافظه |
| 09:02:12 | ‏`updater.exe` یک `notepad.exe` می‌سازد (PID 6132) | حافظه، Wazuh |
| 09:02:14 | ‏`updater.exe` یک remote thread در `notepad.exe` می‌سازد | ‏Wazuh (Sysmon 8)، حافظه |
| 09:02:18 | ‏`notepad.exe` اولین بار به `10.10.99.5:443` وصل می‌شود (beacon) | ‏Wazuh (Sysmon 3)، Zeek، حافظه |
| 09:02:25 | ‏`updater.exe` خودش را می‌بندد و exit می‌کند | حافظه (psscan)، Wazuh |
| 09:02:30 به بعد | ‏beacon هر حدود 30 ثانیه تکرار می‌شود | ‏Zeek، حافظه |
| 09:08 | ‏alert ‏Sysmon 8 در صف triage | ‏s.karimi |
| 09:20:10 | حافظه گرفته می‌شود (snapshot + dump) | ‏b.tehrani |

کد مهاجم (یک PE کامل) هیچ‌وقت روی دیسک WS01 به‌صورت فایل مستقل ننشست؛ فقط در حافظه‌ی `notepad.exe` است.
‏`updater.exe` روی دیسک در `%TEMP%` هست، ولی تا رسیدن تحلیل‌گر ممکن است process آن رفته باشد.
سؤال پرونده : کدام process آلوده است، چه چیزی داخلش است، و به کجا beacon می‌زند؟

### 3.1 توپولوژی

```mermaid
flowchart LR
  subgraph LAN["LAN 10.10.10.0/24"]
    WS01["WS01 10.10.10.21<br/>VM 121، قربانی<br/>agent 002، m.ahmadi"]
    LNX["SRV-LNX01 10.10.10.30<br/>ایستگاه تحلیل : Volatility 3"]
    WZ["Wazuh 10.10.10.50"]
    SO["so01 10.10.10.60<br/>Zeek"]
    MT["MikroTik 10.10.10.1"]
  end
  PVE["Proxmox host<br/>snapshot --vmstate + dump-guest-memory<br/>/mnt/evidence"]
  ATK["attacker 10.10.99.5<br/>listener 443"]
  WS01 --> MT --> ATK
  WS01 -. "agent 002" .-> WZ
  MT -. "mirror" .-> SO
  PVE -- "ELF dump از حافظه" --> LNX
```

‏SRV-LNX01 در این فصل ایستگاه تحلیل است. در L2-02 این نقش WS02 بود؛ این‌جا چون کار Volatility یک کار Python روی لینوکس است و فایل‌های بزرگ درگیرند، SRV-LNX01 مناسب‌تر است.
یک هشدار منابع : SRV-LNX01 در as-built فقط 2 GB RAM و 40 GB دیسک دارد (L1-03 بخش 2.4). یک dump 4 GB و پردازش symbol روی این RAM کند است. اگر می‌توانی، موقتاً RAM این VM را به 4 یا 8 GB ببر و دیسک evidence جدا (`/mnt/evidence` همان L2-02) را mount کن. این تغییر را در as-built ثبت کن.

### 3.2 آماده‌سازی ماشین تحلیل (در پنجره‌ی build)

چون LAN ‏lab اینترنت ندارد، Volatility و symbol‌ها را در «پنجره‌ی build» (همان مفهوم L1-03 و L2-02) آماده کن.

روی SRV-LNX01، با یک کاربر عادی و venv (نه root، نه system python) :

```bash
sudo apt-get install -y python3-venv python3-pip
python3 -m venv ~/vol3-venv
~/vol3-venv/bin/pip install "volatility3[full]==2.28.2"
~/vol3-venv/bin/vol --help | head -n 20
echo 'alias vol="$HOME/vol3-venv/bin/vol"' >> ~/.bashrc && source ~/.bashrc
```

‏`volatility3[full]` همه‌ی extra‌های تحلیل (مثل disassembly با capstone و yara) را می‌آورد. بدون `[full]` ستون Disasm در malfind خالی می‌ماند.
نسخه را به 2.28.2 قفل کردم تا با این فصل بخواند. نسخه‌ی تو ممکن است جدیدتر باشد؛ اگر هست در بخش 10.1 مقایسه کن.

گام symbol، فقط یک بار و فقط در پنجره‌ی build که اینترنت باز است :
یک image کوچک از همان build ویندوز (یا همین پرونده) را یک بار با `windows.info` اجرا کن تا Volatility ‏PDB این build را از Microsoft Symbol Server بگیرد و در `~/.cache/volatility3` نگه دارد.

```bash
vol -f /cases/sample/any-WS01-mem.elf windows.info
ls -la ~/.cache/volatility3/
```

بعد پنجره‌ی build را ببند (اینترنت LAN را قطع کن، همان L1-03). از این به بعد Volatility آفلاین کار می‌کند چون symbol در cache است.
اگر نمی‌خواهی ماشین تحلیل هیچ‌وقت به اینترنت برود، symbol را روی ماشین دیگری بگیر و پوشه‌ی `~/.cache/volatility3` یا `volatility3/symbols/windows` را کپی کن.

> ‏**نکته‌ی نامطمئن** : این‌که Volatility 3 ‏2.28.2 برای Windows 11 24H2 ‏(build 26100) بدون مشکل PDB را می‌گیرد و همه‌ی plugin‌ها درست symbol را resolve می‌کنند، چیزی است که باید در lab خودت تأیید کنی. ساختار کرنل در build‌های جدید ویندوز گاهی تا رسیدن symbol به مخزن Volatility عقب می‌افتد. بخش 10.4.

### 3.3 شبیه‌سازی در lab

همه چیز فقط در lab ایزوله. فقط تست منتشرشده‌ی Atomic Red Team و یک listener بی‌خطر. بدون نمونه‌ی واقعی بدافزار.
پیش از شروع : `L1-03-pve-snapshots.sh` برای snapshot ‏pre روی VM‌های درگیر.

گام 1، روی attacker ‏(Kali، 10.10.99.5) : یک listener ساده‌ی TCP که فقط اتصال را می‌پذیرد، تا beacon جایی برای رفتن داشته باشد.

```bash
# only inside the isolated lab. a passive listener, no payload served.
sudo ncat -k -l -p 443 -o ~/l203-beacon.log
```

‏`-k` یعنی چند اتصال پشت‌سرهم را بپذیر. `-l -p 443` یعنی گوش بده روی 443. `-o` اتصال‌ها را log می‌کند. این listener هیچ کدی نمی‌فرستد؛ فقط نقش «مقصد C2» را بازی می‌کند تا netscan و Zeek یک اتصال واقعی ببینند.

گام 2، روی WS01 از کنسول Proxmox، با حساب `m.ahmadi` : تست injection را از Atomic Red Team اجرا کن.
‏Atomic Red Team برای `T1055` چند تست منتشرشده دارد که با ابزار بی‌خطرِ خودشان یک PE/DLL را در یک process هدف می‌نویسند (تست‌هایی که زیر `T1055` و `T1055.001`/`.002` فهرست‌اند).
مسیر دفاعی این است : این تست‌ها را همان‌طور که منتشر شده‌اند اجرا کن، با ماژول `Invoke-AtomicTest`، تا رد تولید شود. هدف را `notepad.exe` و مقصد شبکه را `10.10.99.5:443` تنظیم کن اگر تست ورودی می‌گیرد.

```powershell
# WS01, PowerShell as m.ahmadi, lab only. Install from the build window beforehand.
Import-Module Invoke-AtomicRedTeam
Invoke-AtomicTest T1055 -ShowDetailsBrief
Invoke-AtomicTest T1055 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1055 -TestNumbers 1
```

> ‏**چه چیزی را عمداً ننوشتم و چرا** : شماره‌ی دقیق تست Atomic که یک PE کامل را در `notepad.exe` می‌نویسد و بعد به یک IP بیرونی وصل می‌شود، و خودِ کد injection، این‌جا نیست. دلیل : نوشتن یک beacon کارآمد از محدوده‌ی دفاعی بیرون است. نسخه‌ی دفاعی همین است که تست منتشرشده را اجرا کنی و رد را بشناسی. اگر تست موجود دقیقاً این رفتار (PE injection + اتصال 443 به Kali) را نساخت، همان رفتار را با یک ابزار تست بی‌خطر خودت در lab بساز و command line‌ها را مطابق جدول 3.0 نگه دار تا خروجی‌های این بخش با هم بخوانند. در بخش 10.4 به‌عنوان مورد وابسته به ابزار آمده.

گام 3 : بگذار beacon چند دقیقه کار کند (چند اتصال به Kali)، تا netscan یک اتصال ESTABLISHED و Zeek چند رکورد ببینند. بعد به گام acquisition برو. `notepad.exe` را نبند و ماشین را reboot نکن؛ آن حافظه همان evidence است.

### 3.4 اولین نگاه به SIEM و NSM

‏`s.karimi` در 09:08 با یک alert ‏Sysmon 8 روبه‌رو می‌شود. اولین query در Wazuh، بازه‌ی 09:00 تا 09:20 :

```text
agent.name:"WS01" AND (data.win.system.eventID:(8 OR 10 OR 3 OR 1) OR rule.groups:"sysmon")
```

نتیجه، خلاصه و ساختگی :

| ‏timestamp | ‏eventID | خلاصه |
|---|---|---|
| 09:02:10 | 1 | ‏`C:\Users\m.ahmadi\AppData\Local\Temp\updater.exe`، User ‏`CORP\m.ahmadi`، Parent `explorer.exe`، PID 5440 |
| 09:02:14 | 8 | ‏CreateRemoteThread، Source `updater.exe` (5440)، Target `notepad.exe` (6132)، StartModule خالی، StartFunction خالی |
| 09:02:18 | 3 | ‏NetworkConnect، Image `C:\Windows\System32\notepad.exe` (6132)، DestinationIp `10.10.99.5`، DestinationPort 443 |
| 09:02:30 | 3 | همان، اتصال دوم |

دو فیلد که این‌جا مهم‌اند :
- ‏Sysmon event 8 با Source `updater.exe` و Target `notepad.exe` یعنی یک process در process دیگری thread ساخت. این خودِ امضای injection است. `StartModule`/`StartFunction` خالی یعنی thread از یک ناحیه‌ی حافظه شروع شده که به هیچ ماژول شناخته‌شده‌ای تعلق ندارد؛ یعنی کد خام، نه یک export معتبر.
- ‏Sysmon event 3 با Image `notepad.exe` و مقصد `10.10.99.5:443` یعنی notepad به شبکه وصل شد. `notepad.exe` هیچ دلیل مشروعی برای اتصال شبکه ندارد. این دو با هم ticket را از «شاید noise» به «injection تأییدشده» می‌برند.

حالا Security Onion، ‏Hunt، بازه‌ی 09:00 تا 09:20 (syntax از L1-05) :

```text
source.ip:10.10.10.21 AND destination.ip:10.10.99.5 AND destination.port:443
```

رکورد Zeek ‏conn.log، ساختگی :

```json
{"ts":"2027-01-25T09:02:18.442Z","uid":"CpQ2m81rT9x4Vd2Lfa","id.orig_h":"10.10.10.21","id.orig_p":52014,"id.resp_h":"10.10.99.5","id.resp_p":443,"proto":"tcp","service":null,"duration":312.08,"orig_bytes":4820,"resp_bytes":260,"conn_state":"S1","history":"ShADda"}
```

فیلد به فیلد :
- ‏`id.orig_h:10.10.10.21` و `id.resp_h:10.10.99.5` و `id.resp_p:443` : از WS01 به attacker روی 443.
- ‏`service:null` : Zeek پروتکل لایه‌ی بالا را تشخیص نداد. برای اتصال 443 که TLS نیست، این خودش عجیب است. یک beacon خام اغلب روی 443 می‌نشیند تا شبیه HTTPS باشد، ولی handshake ‏TLS ندارد.
- ‏`orig_bytes:4820` و `resp_bytes:260` : کم و نامتقارن، الگوی beacon نه یک جلسه‌ی واقعی وب.
- ‏`conn_state:S1` و `history:ShADda` : اتصال برقرار شد و داده رد و بدل شد. در lab خودت ممکن است چند رکورد با فاصله‌ی منظم ببینی؛ همان beacon interval است.

تا این‌جا دو چیز داری : SIEM می‌گوید injection در `notepad.exe` رخ داده و notepad به Kali وصل شده. NSM همان اتصال را تأیید می‌کند.
آنچه نداری : داخل `notepad.exe` دقیقاً چه کدی است، و آیا هنوز زنده است. آن فقط در حافظه است.

‏`b.tehrani` در 09:15 حادثه را اعلام می‌کند : INC-2027-003، ‏P2.
‏WS01 روشن می‌ماند. خاموش کردنش حافظه را از بین می‌برد. در 09:16 روی MikroTik ترافیک 10.10.10.21 به 10.10.99.0/24 ‏drop می‌شود (همان الگوی L2-01 بخش 3.8)، تا beacon بریده شود ولی حافظه دست‌نخورده بماند.

### 3.5 ‏acquisition حافظه، از بیرون

ترتیب order of volatility : اول حافظه. و چون WS01 یک VM است، از بیرون می‌گیریم تا هیچ رد روی guest نگذاریم.

**گام A : snapshot با RAM (برای rollback و به‌عنوان نسخه‌ی پشتیبان حالت).**
روی Proxmox host، ‏root :

```bash
qm snapshot 121 post_L203_20270125 --vmstate 1 --description "INC-2027-003 WS01 RAM+disk before memory dump"
qm listsnapshot 121
```

‏`--vmstate 1` حالت کامل VM از جمله RAM را ذخیره می‌کند. این نسخه‌ی اطمینان است، ولی فایل مستقیماً خوراک Volatility نیست.

**گام B : تبدیل حافظه به یک فایل ELF قابل تحلیل، با QEMU monitor.**
هر VM در Proxmox یک process ‏QEMU است. QEMU monitor دستور `dump-guest-memory` را دارد که حافظه‌ی فیزیکی guest را در یک فایل می‌نویسد.
کجا : ‏Proxmox host، ‏root. از اسکریپت همراه استفاده کن :

```bash
/root/l203/L2-03-acquire-memory.sh 121 /mnt/evidence/INC-2027-003 INC-2027-003
```

اسکریپت چه می‌کند (جزئیات در فایل) : وارد `qm monitor 121` می‌شود، با `stop` ماشین را pause می‌کند (برای گرفتن atomic و جلوگیری از page smearing)، `dump-guest-memory <file>` را اجرا می‌کند (پیش‌فرض فرمت ELF، حافظه‌ی فیزیکی)، با `cont` ماشین را ادامه می‌دهد، بعد فایل را SHA256 می‌گیرد.

چرا ELF و بدون سوئیچ `-p`؟
بدون `-z|-l|-s|-w` خروجی `dump-guest-memory` فرمت ELF است. بدون `-p` حافظه‌ی فیزیکی خام نوشته می‌شود و صفحه‌بندی را خودِ Volatility از روی page table ویندوز انجام می‌دهد؛ این همان چیزی است که برای تحلیل ویندوز می‌خواهیم. سوئیچ `-p` صفحه‌بندی را به guest می‌سپارد که برای crash/gdb خوب است، نه برای ما.

خروجی نمونه :

```text
INC-2027-003: pausing VM 121 (stop) ...
dumping guest memory to /mnt/evidence/INC-2027-003/WS01-mem-20270125T092010Z.elf ...
resuming VM 121 (cont) ...  (paused for 00:00:47)
hashing ...
CASE          : INC-2027-003
ITEM          : ELF physical-memory dump of VM 121 (WS01)
IMAGE FILE    : /mnt/evidence/INC-2027-003/WS01-mem-20270125T092010Z.elf
SIZE (bytes)  : 4294967296
SHA256        : 7af3e1c0d95b2846...
STARTED UTC   : 2027-01-25T09:20:10Z
RESULT        : OK
done. Register the .elf.txt note as evidence (L2-01-New-EvidenceItem.ps1) and keep the file read-only.
```

‏VM حدود 47 ثانیه pause شد. این برای WS01 با 4 GB ‏RAM طبیعی است. در این مدت کاربر یک وقفه‌ی کوتاه می‌بیند، نه بیشتر.

> ‏**نکته‌ی نامطمئن** : این‌که Volatility 3 ‏2.28.2 خروجی `dump-guest-memory` با فرمت ELF را مستقیم و بدون دردسر با `Elf64Layer` می‌خواند، در lab باید تأیید شود. اگر `windows.info` روی فایل ELF خطای layer داد، دو جایگزین داری : (۱) از `QemuSuspendLayer` روی خودِ فایل vmstate ‏snapshot استفاده کنی، یا (۲) با سوئیچ `-w` (فقط برای guest ویندوز x64 با درایور vmcoreinfo) خروجی Windows crashdump بگیری که Volatility با `WindowsCrashDump64Layer` می‌خواند. درایور vmcoreinfo در ویندوز استاندارد نصب نیست، پس مسیر ELF ساده‌تر است. بخش 10.4.

**ثبت evidence.**
فایل `.elf.txt` (یادداشت ارجاع) را به ماشین تحلیل ببر و با `L2-01-New-EvidenceItem.ps1` ثبت کن. خودِ فایل ELF ‏4 GB روی `/mnt/evidence` می‌ماند؛ در evidence log یادداشت ارجاع + SHA256 ثبت می‌شود (همان الگوی L2-01 بخش 3.6 برای قلم‌های بزرگ).

```bash
# SRV-LNX01: copy the dump to the working area, verify hash first, then make it read-only
cp /mnt/evidence/INC-2027-003/WS01-mem-20270125T092010Z.elf /cases/INC-2027-003/evidence/
sha256sum /cases/INC-2027-003/evidence/WS01-mem-20270125T092010Z.elf   # must equal 7af3e1c0d95b2846...
chmod 440 /cases/INC-2027-003/evidence/WS01-mem-20270125T092010Z.elf
```

قاعده‌ی L2-02 این‌جا هم هست : روی کپی کار کن، منبع را read-only نگه دار، hash را قبل از هر تحلیل یک بار تأیید کن.

### 3.6 اجرای همه‌ی plugin‌ها در یک پاس

برای تکرارپذیری، همه‌ی plugin‌ها را با اسکریپت همراه یک‌جا اجرا کن تا خروجی هر کدام در یک فایل CSV جدا با hash بیفتد :

```bash
bash /root/l203/L2-03-vol-run.sh /cases/INC-2027-003/evidence/WS01-mem-20270125T092010Z.elf /cases/INC-2027-003/analysis
```

اسکریپت `windows.info` و هشت plugin این فصل را با renderer ‏CSV اجرا می‌کند، خروجی هرکدام را در `analysis/<plugin>.csv` می‌نویسد و یک manifest با SHA256 می‌سازد. در ادامه هر plugin را جدا و فیلد به فیلد می‌خوانیم.

> نکته درباره‌ی سوئیچ‌ها : Volatility 3 گزینه‌ی سراسری renderer دارد (`-r`، با مقدارهایی مثل `pretty`، `csv`، `json`). نام دقیق مقدارها را با `vol -h` روی نسخه‌ی خودت ببین؛ من `-r csv` و `-r pretty` را به کار بردم و در بخش 10.4 به‌عنوان جزئیت وابسته به نسخه فهرست کردم.

#### windows.info

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.info
```

خروجی نمونه (کوتاه‌شده) :

```text
Variable            Value
Kernel Base         0xf80440a00000
DTB                 0x1ad000
Is64Bit             True
IsPAE               False
primary             0 WindowsIntel32e
NtMajorVersion      10
NtMinorVersion      0
NtBuildNumber       26100
SystemTime          2027-01-25 09:20:08
```

این را همیشه اول بزن. اگر `SystemTime` با زمان acquisition (09:20:10) می‌خواند، و `NtBuildNumber` برابر 26100 (همان Windows 11 24H2 در as-built) است، یعنی symbol درست resolve شده و بقیه‌ی plugin‌ها قابل اعتمادند.
اگر این‌جا خطای symbol دیدی، به بخش 2.5 برگرد؛ هیچ plugin دیگری را باور نکن تا این درست شود.

#### windows.pslist

لیست process‌های زنده از پیمایش لیست دوطرفه‌ی `_EPROCESS` در کرنل.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.pslist
```

خروجی نمونه (کوتاه‌شده، ستون‌ها دقیقاً مثل خروجی ابزار) :

```text
PID   PPID  ImageFileName   Offset(V)     Threads Handles SessionId Wow64 CreateTime            ExitTime  File output
4     0     System          0xc50a8e...   182     -       N/A       False 2027-01-25 08:10:55   -         Disabled
124   4     Registry        0xc50a93...   4       -       N/A       False 2027-01-25 08:10:52   -         Disabled
384   4     smss.exe        0xc50c71...   2       -       N/A       False 2027-01-25 08:10:55   -         Disabled
620   612   csrss.exe       0xc50e02...   12      -       1         False 2027-01-25 08:11:02   -         Disabled
724   612   wininit.exe     0xc50e55...   1       -       0         False 2027-01-25 08:11:02   -         Disabled
820   724   services.exe    0xc50f10...   8       -       0         False 2027-01-25 08:11:03   -         Disabled
840   724   lsass.exe       0xc50f88...   9       -       0         False 2027-01-25 08:11:03   -         Disabled
680   672   winlogon.exe    0xc50fa1...   5       -       1         False 2027-01-25 08:11:02   -         Disabled
1180  820   svchost.exe     0xc5120b...   14      -       0         False 2027-01-25 08:11:04   -         Disabled
4812  4760  explorer.exe    0xc5a7e3...   64      -       1         False 2027-01-25 08:14:05   -         Disabled
6132  5440  notepad.exe     0xc5c1f9...   6       -       1         False 2027-01-25 09:02:12   -         Disabled
```

فیلد به فیلد برای ردیف مشکوک :

| ستون | مقدار برای 6132 | یعنی چه | عادی یا مشکوک |
|---|---|---|---|
| ‏PID | 6132 | شناسه‌ی process | – |
| ‏PPID | 5440 | پدر این process | 5440 در این لیست نیست. پدرِ گم‌شده. مشکوک |
| ‏ImageFileName | notepad.exe | نام کوتاه از EPROCESS | ‏notepad به‌تنهایی عادی است |
| ‏Offset(V) | 0xc5c1f9... | آدرس مجازی ساختار EPROCESS | برای ارجاع به plugin‌های بعد |
| ‏Threads | 6 | تعداد thread | ‏notepad معمولی چند thread دارد؛ عدد به‌تنهایی حکم نمی‌دهد |
| ‏SessionId | 1 | ‏session کاربر تعاملی | با `m.ahmadi` جور است |
| ‏Wow64 | False | ‏process 64 بیتی | عادی برای notepad در 24H2 |
| ‏CreateTime | 09:02:12 | زمان ساخت | دقیقاً لحظه‌ی حادثه. notepad کاربر معمولاً زودتر باز می‌شود |
| ‏ExitTime | - | هنوز زنده | یعنی کد هنوز در حافظه است |

دو یافته‌ی اولیه : پدرِ 5440 در pslist نیست (exited؟ پنهان؟)، و زمان ساخت 09:02:12 دقیقاً با timeline حمله می‌خواند. notepad را نگه‌دار و به psscan برو.

#### windows.psscan

به‌جای پیمایش لیست کرنل، کل حافظه را برای امضای ساختار `_EPROCESS` اسکن می‌کند. پس process‌هایی که از لیست unlink شده‌اند (پنهان‌سازی) یا exit کرده‌اند ولی ساختارشان هنوز در pool است را هم می‌یابد.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.psscan
```

تفاوت نسبت به pslist، خلاصه :

```text
PID   PPID  ImageFileName   Offset(P)     Threads Handles SessionId Wow64 CreateTime            ExitTime
...
4812  4760  explorer.exe    0x1f2a7e3...  64      -       1         False 2027-01-25 08:14:05   -
6132  5440  notepad.exe     0x1f4c1f9...  6       -       1         False 2027-01-25 09:02:12   -
5440  4812  updater.exe     0x1f38b04...  0       -       1         False 2027-01-25 09:02:10   2027-01-25 09:02:25
```

این‌جا کلید پرونده است : `updater.exe` با PID 5440 در psscan هست ولی در pslist نبود، چون `ExitTime` دارد (09:02:25).
پدرش 4812 یعنی `explorer.exe` : کاربر `m.ahmadi` آن را از Explorer اجرا کرده.
پدرِ `notepad.exe` همین 5440 است. پس زنجیره کامل شد : `explorer → updater.exe (از Temp) → notepad.exe (هدف injection) → beacon`.
‏`updater.exe` کارش را کرد (thread را ساخت) و بعد exit کرد تا کمتر دیده شود؛ ولی ساختارش هنوز در حافظه است و psscan آن را گرفت.

درس : اگر فقط pslist را دیده بودی، `updater.exe` را گم می‌کردی و «پدر notepad کجاست؟» بی‌جواب می‌ماند. psscan همیشه در کنار pslist.

#### windows.pstree

همان process‌ها، ولی به شکل درخت پدر-فرزند، تا ناهنجاری رابطه را ببینی.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.pstree
```

خروجی نمونه (کوتاه‌شده؛ تورفتگی = عمق درخت) :

```text
PID   PPID  ImageFileName   Offset(V)   ... Cmd                                   Path
...
4812  4760  explorer.exe    0xc5a7e3... ... C:\Windows\Explorer.EXE               C:\Windows\explorer.exe
* 6132 5440 notepad.exe     0xc5c1f9... ... "C:\Windows\system32\notepad.exe"     C:\Windows\system32\notepad.exe
```

ستون‌های pstree نسبت به pslist سه ستون اضافه دارد : `Audit` (مسیر از session audit)، `Cmd` (command line) و `Path` (مسیر image).
علامت `*` کنار 6132 یعنی pstree نتوانست پدر 5440 را در لیست زنده پیدا کند (چون exited است)، پس آن را به‌عنوان یک گره‌ی «یتیم» با سطح بالا نشان می‌دهد.
این خودش یک پرچم است : یک process زنده با پدری که دیگر وجود ندارد. در کنار یافته‌ی psscan که آن پدر `updater.exe` از `%TEMP%` بود، تصویر کامل می‌شود.

ناهنجاری دوم : `notepad.exe` معمولاً فرزند `explorer.exe` است (وقتی کاربر بازش می‌کند)، نه فرزند یک `updater.exe` از Temp. رابطه‌ی پدر-فرزند غلط، یکی از قوی‌ترین سرنخ‌های injection و hollowing است.

#### windows.cmdline

command line هر process، از خواندن بلوک پارامترهای process در حافظه.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.cmdline
```

خروجی نمونه (کوتاه‌شده) :

```text
PID   Process        Args
4812  explorer.exe   C:\Windows\Explorer.EXE
6132  notepad.exe    "C:\Windows\system32\notepad.exe"
5440  updater.exe    "C:\Users\m.ahmadi\AppData\Local\Temp\updater.exe"
```

سه ستون : PID، Process (نام)، Args (خط فرمان کامل).
‏`updater.exe` از مسیر `%TEMP%` اجرا شده : یک اجرایی که از پوشه‌ی موقت کاربر می‌آید تقریباً همیشه ارزش بررسی دارد.
‏`notepad.exe` بدون هیچ فایل ورودی اجرا شده. یک کاربر که notepad را دستی باز می‌کند هم ممکن است بدون فایل بازش کند، پس این به‌تنهایی حکم نیست؛ ولی وقتی می‌دانی پدرش `updater.exe` از Temp است و به 443 وصل است، این Args خالی با تصویر injection جور است.

> هشدار برای process‌های hollow‌شده : در hollowing، command line در PEB ممکن است دستکاری شده باشد و دروغ بگوید. cmdline را هیچ‌وقت تنها نخوان؛ با مسیر image در pstree و با malfind چک کن.

#### windows.netscan

اسکن ساختارهای شبکه در حافظه : socket‌های TCP/UDP و مهم‌تر از همه، PID مالک هر کدام.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.netscan
```

خروجی نمونه (کوتاه‌شده) :

```text
Offset       Proto LocalAddr    LocalPort ForeignAddr  ForeignPort State       PID   Owner        Created
0x1f5a01...  TCPv4 10.10.10.21  52014     10.10.99.5   443         ESTABLISHED 6132  notepad.exe  2027-01-25 09:02:18
0x1f5b22...  TCPv4 0.0.0.0      135       0.0.0.0      0           LISTENING   1180  svchost.exe  2027-01-25 08:11:05
0x1f5b7a...  TCPv4 10.10.10.21  139       0.0.0.0      0           LISTENING   4     System       2027-01-25 08:11:10
0x1f5c03...  UDPv4 10.10.10.21  5353      *            0           -           2256  svchost.exe  2027-01-25 08:11:12
```

فیلد به فیلد برای ردیف مشکوک :

| ستون | مقدار | یعنی چه | عادی یا مشکوک |
|---|---|---|---|
| ‏Proto | TCPv4 | ‏TCP روی IPv4 | – |
| ‏LocalAddr:LocalPort | 10.10.10.21:52014 | سمت WS01، پورت زودگذر | ‏ephemeral عادی |
| ‏ForeignAddr:ForeignPort | 10.10.99.5:443 | مقصد | ‏attacker segment روی 443. مشکوک |
| ‏State | ESTABLISHED | اتصال برقرار و زنده | یعنی beacon در لحظه‌ی dump فعال بود |
| ‏PID | 6132 | مالک socket | همان notepad آلوده |
| ‏Owner | notepad.exe | نام مالک | ‏notepad هیچ دلیلی برای socket شبکه ندارد. این خودِ یافته است |
| ‏Created | 09:02:18 | زمان ساخت socket | دقیقاً با رکورد Zeek (09:02:18.442Z) می‌خواند |

این ردیف، گره‌ی طلایی پرونده است : netscan حافظه مالک اتصال را به تو می‌دهد، چیزی که Zeek نمی‌تواند.
‏Zeek می‌گوید «WS01 به 10.10.99.5:443 وصل شد». netscan می‌گوید «process شماره‌ی 6132، یعنی notepad.exe، مالک آن اتصال است».
‏Created ‏09:02:18 در حافظه = ts رکورد Zeek = Sysmon event 3. سه منبع مستقل، یک اتصال، همان ثانیه.

> دقت روی State : بعضی ردیف‌های netscan از ساختارهای کهنه‌ی pool می‌آیند و ممکن است CLOSED یا نامعتبر باشند. ردیف ESTABLISHED با PID و زمان معتبر، و تطابق با Zeek، همان چیزی است که اطمینان می‌دهد این یک اتصال واقعی در لحظه‌ی dump بوده، نه یک رکورد مرده.

#### windows.malware.malfind

قلب این فصل. ناحیه‌های حافظه را می‌یابد که هم‌زمان private، executable و مشکوک‌اند؛ یعنی جایی که کد inject‌شده می‌نشیند.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.malware.malfind --pid 6132
```

‏`--pid 6132` تحلیل را به همان process مشکوک محدود می‌کند. بدون آن، malfind کل سیستم را می‌گردد (کندتر، و چند false positive معمول مثل بعضی ناحیه‌های JIT مرورگر).

خروجی نمونه (کوتاه‌شده) :

```text
PID   Process      Start VPN    End VPN      Tag   Protection             CommitCharge PrivateMemory Notes      Hexdump                      Disasm
6132  notepad.exe  0x1f0000000  0x1f007ffff  VadS  PAGE_EXECUTE_READWRITE 128          1             MZ header  4d 5a 90 00 03 00 00 00 ...  dec ebp / pop edx / ...
```

فیلد به فیلد. این جدول را حفظ کن؛ عین همین سؤال مصاحبه است :

| ستون | مقدار | یعنی چه | چرا مهم است |
|---|---|---|---|
| ‏PID / Process | 6132 / notepad.exe | ‏process میزبانِ ناحیه | همان process آلوده |
| ‏Start VPN / End VPN | 0x1f0000000 تا 0x1f007ffff | بازه‌ی virtual page number این ناحیه | ناحیه‌ای خارج از image اصلی notepad |
| ‏Tag | VadS | نوع ورودی VAD | ‏VadS = ناحیه‌ی private حافظه، نه map‌شده از فایل. کد از فایل backing ندارد |
| ‏Protection | PAGE_EXECUTE_READWRITE | هم write هم execute | ‏RWX خودش پرچم بزرگ است. کد سالم معمولاً RX است، نه RWX |
| ‏CommitCharge | 128 | تعداد صفحه‌ی commit‌شده | ناحیه‌ی بزرگ و commit‌شده، نه یک تکه‌ی گذرا |
| ‏PrivateMemory | 1 | ناحیه private است | با Tag ‏VadS می‌خواند؛ از هیچ DLL/EXE روی دیسک نیامده |
| ‏Notes | MZ header | ‏۲ بایت اول ناحیه `4d 5a` بود | یعنی یک PE کامل (`MZ`) در این ناحیه‌ی RWX نشسته : Portable Executable Injection |
| ‏Hexdump | `4d 5a 90 00 ...` | ‏dump خام ابتدای ناحیه | ‏`4d 5a` = حروف `MZ`، امضای DOS header هر فایل PE ویندوزی |
| ‏Disasm | `dec ebp / pop edx / ...` | ‏disassembly ابتدای ناحیه | همان الگوی کلاسیک شروع DOS stub که با MZ شروع می‌شود |

چطور malfind این را پیدا کرد (منطقش، برای این‌که false positive را بشناسی) :
‏malfind دنبال ناحیه‌هایی است که Tag آن‌ها `VadS` و private باشند، یا protection اجراپذیر داشته باشند و `PAGE_EXECUTE_WRITECOPY` نباشند.
بعد اگر protection هم `EXECUTE` و هم `WRITE` داشته باشد (یعنی RWX)، آن را پرچم می‌کند.
ستون Notes را وقتی پر می‌کند که دو بایت اول ناحیه یکی از این‌ها باشد : `MZ` (می‌شود `MZ header`)، یا امضاهای شروع کد (`PE header`، `Function prologue`).
‏`MZ header` در یک ناحیه‌ی RWX و private یعنی یک فایل اجرایی کامل در حافظه نوشته شده که روی دیسک فایل ندارد. این دقیقاً `T1055.002` است.

> ‏**مهم برای جلوگیری از false positive** : هر ناحیه‌ی RWX بدافزار نیست. بعضی runtime‌ها (JIT مثل .NET و مرورگر) ناحیه‌ی RWX مشروع می‌سازند. سه چیز این یافته را از noise جدا می‌کند : (۱) میزبان یک `notepad.exe` است که JIT ندارد، (۲) ناحیه MZ header دارد، (۳) همان PID در netscan به C2 وصل است. یک تای این‌ها به‌تنهایی حکم نیست؛ هر سه با هم تقریباً قطعی است.

می‌توانی خودِ ناحیه را برای تحلیل بیشتر (در L2-07) بیرون بکشی :

```bash
vol -f WS01-mem-20270125T092010Z.elf -o /cases/INC-2027-003/analysis/dump windows.malware.malfind --pid 6132 --dump
```

‏`-o` پوشه‌ی خروجی و `--dump` ناحیه‌های یافته‌شده را به فایل می‌نویسد. این فایل‌ها را مثل هر evidence دیگر hash و ثبت کن، و فقط در شبکه‌ی تحلیل بدافزار (L2-07) بازشان کن، نه روی ماشین عادی.

#### windows.dlllist

ماژول‌های (DLL) بارگذاری‌شده در هر process، با مسیر و زمان load.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.dlllist --pid 6132
```

خروجی نمونه برای notepad (کوتاه‌شده) :

```text
PID   Process      Base          Size     Name          Path                                    LoadTime             File output
6132  notepad.exe  0x7ff6b2a0..  0x41000  notepad.exe   C:\Windows\System32\notepad.exe         2027-01-25 09:02:12  Disabled
6132  notepad.exe  0x7ffb9c10..  0x214000 ntdll.dll     C:\Windows\System32\ntdll.dll           2027-01-25 09:02:12  Disabled
6132  notepad.exe  0x7ffb99a0..  0xd0000  kernel32.dll  C:\Windows\System32\kernel32.dll        2027-01-25 09:02:12  Disabled
6132  notepad.exe  0x7ffb98c0..  0x3a2000 user32.dll    C:\Windows\System32\user32.dll          2027-01-25 09:02:12  Disabled
```

هفت ستون : PID، Process، Base (آدرس بارگذاری)، Size، Name، Path، LoadTime، File output.
همه‌ی DLL‌ها از `C:\Windows\System32` هستند و معتبرند. هیچ DLL ناشناسی از `%TEMP%` نیست.

این یافته‌ی «منفی» خودش یک درس بزرگ است :
اگر این injection از نوع DLL Injection (`T1055.001`) بود، این‌جا یک DLL ناشناس می‌دیدی. اما چون نوعش PE Injection است (`T1055.002`)، کد به‌عنوان یک «ماژول» بارگذاری نشده؛ فقط در یک ناحیه‌ی خام حافظه نوشته شده.
پس dlllist هیچ چیز مشکوکی نشان نمی‌دهد. اگر فقط به dlllist تکیه می‌کردی، می‌گفتی «notepad تمیز است».
‏malfind همان چیزی را گرفت که dlllist نمی‌تواند ببیند. این تفاوت، درست همان تله‌ای است که junior در آن می‌افتد.

برای `updater.exe` (از offset ‏psscan) می‌توانی ببینی از کجا load شده :

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.dlllist --pid 5440
```

که Base ‏image اصلی `updater.exe` را با Path ‏`C:\Users\m.ahmadi\AppData\Local\Temp\updater.exe` نشان می‌دهد؛ تأیید دوباره که dropper از Temp آمده.

#### windows.handles

‏handle‌های باز یک process : فایل، کلید registry، mutex، و handle به process یا thread دیگر.

```bash
vol -f WS01-mem-20270125T092010Z.elf windows.handles --pid 6132
```

خروجی نمونه (فیلترشده روی ردیف‌های جالب) :

```text
PID   Process      Offset        HandleValue Type     GrantedAccess Name
6132  notepad.exe  0xc5c1f9...   0x4         File     0x100020      \Device\Afd\Endpoint
6132  notepad.exe  0xc5c1f9...   0xf8        Mutant   0x1f0001      \Sessions\1\BaseNamedObjects\Global\59a2c7e1-l203
6132  notepad.exe  0xc5c1f9...   0x1c4       File     0x120089      \Device\HarddiskVolume3\Users\m.ahmadi\AppData\Local\Temp\~beacon.tmp
```

هفت ستون : PID، Process، Offset، HandleValue، Type، GrantedAccess، Name. سه ردیفی که مهم‌اند :

| ‏Type / Name | یعنی چه | چرا مشکوک |
|---|---|---|
| ‏File `\Device\Afd\Endpoint` | ‏handle به زیرسیستم socket ویندوز (Afd = Ancillary Function Driver) | ‏notepad سالم socket باز نمی‌کند. این handle یعنی notepad دارد شبکه کار می‌کند؛ با netscan می‌خواند |
| ‏Mutant `Global\59a2c7e1-l203` | یک mutex با نام غیرعادی | ‏implant‌ها اغلب یک mutex می‌سازند تا دوبار اجرا نشوند. نام GUID-مانند در notepad بی‌معنی است |
| ‏File `...\Temp\~beacon.tmp` | فایل باز در Temp کاربر | ‏notepad این فایل را چرا باز کرده؟ احتمالاً config یا staging. ارزش بررسی روی دیسک را دارد |

ستون `GrantedAccess` سطح دسترسی handle است.
‏handles معمولاً خیلی شلوغ است؛ همیشه با `--pid` و فیلتر روی Type (`File`, `Mutant`, `Process`) کار کن، وگرنه در صدها ردیف عادی گم می‌شوی.

این‌جا handles دو چیز را تأیید کرد که از جای دیگر هم داشتیم (socket، از طریق Afd) و یک سرنخ تازه داد (`~beacon.tmp` در Temp، که در گام مقایسه با دیسک دنبالش می‌رویم).

### 3.7 مقایسه‌ی حافظه با دیسک

حالا یافته‌های حافظه را با دیسک WS01 جور می‌کنیم (image دیسک را مثل L2-02 از همان snapshot `post_L203` می‌گیری). اسکریپت همراه این کار را نیمه‌خودکار می‌کند :

```bash
python3 /root/l203/L2-03-mem-vs-disk.py \
  --netscan /cases/INC-2027-003/analysis/netscan.csv \
  --pslist  /cases/INC-2027-003/analysis/pslist.csv \
  --psscan  /cases/INC-2027-003/analysis/psscan.csv \
  --out     /cases/INC-2027-003/analysis/mem-vs-disk-report.md
```

اسکریپت سه چیز را برجسته می‌کند : (۱) process‌هایی که در psscan هستند ولی در pslist نیستند (مثل `updater.exe` : exited یا پنهان)، (۲) اتصال‌های netscan به شبکه‌ی attacker (10.10.99.0/24)، (۳) مالک‌های socket که image سیستمی دارند ولی نباید شبکه کنند (مثل notepad).

جدول مقایسه‌ی دستی، همان چیزی که در گزارش می‌نویسی :

| سؤال | حافظه می‌گوید | دیسک WS01 می‌گوید | نتیجه |
|---|---|---|---|
| `notepad.exe` چه بود؟ | زنده، PID 6132، ناحیه‌ی RWX با MZ | ‏notepad سالم مایکروسافت، hash درست، امضا درست | کد inject شده؛ فایل دیسک بی‌گناه است |
| `updater.exe` از کجا؟ | ‏psscan + dlllist : `%TEMP%\updater.exe`، exited | ‏$MFT و Prefetch (L2-02) : `updater.exe` در Temp، اجرا 09:02:10 | ‏dropper تأیید شد، هم در حافظه هم روی دیسک |
| beacon به کجا؟ | ‏netscan : notepad → 10.10.99.5:443، 09:02:18 | ‏log شبکه‌ی host ممکن است ناقص؛ Zeek : همان اتصال | ‏C2 تأیید؛ مالک = notepad |
| `~beacon.tmp`؟ | ‏handles : باز در Temp | ‏$MFT : فایل در Temp، USN زمان ساخت | ‏artifact جانبی؛ در L2-07 بازش می‌کنی |

قاعده‌ی mem-vs-disk :
دیسک می‌گوید چه چیزی «بود». حافظه می‌گوید همین الان چه چیزی «زنده و در حال اجراست».
وقتی دیسک می‌گوید notepad سالم است ولی حافظه می‌گوید داخلش یک PE با socket به C2 نشسته، تضاد خودش جواب است : fileless injection.
این دقیقاً مثالی است که در بخش 2.1 گفتیم؛ حالا با شاهد ثابتش کردی.

## 4. سناریوی عملی : ثابت کن کدام process آلوده است، چه چیزی داخلش است و به کجا beacon می‌زند

### 4.1 صورت مسئله

تاریخ 2027-01-25، ساعت 09:15. حادثه‌ی INC-2027-003، ticket ‏T-2030، severity ‏P2.
‏EDR نداری؛ فقط Wazuh، Security Onion و یک image حافظه از WS01.
‏alert اولیه : Sysmon event 8 (CreateRemoteThread) روی WS01، به‌دنبالش Sysmon event 3 که `notepad.exe` به `10.10.99.5:443` وصل شده.
مشتری (مالک lab در نقش مشتری) می‌پرسد : «notepad روی دیسک همان notepad سالم مایکروسافت است. پس چطور به اینترنت وصل می‌شود؟ و از کجا آمده؟»

### 4.2 الزامات

- بگو کدام process آلوده است و با چه سطح اطمینانی.
- ثابت کن کد از کجا داخلش رفته و نوع injection چیست (ATT&CK ID).
- مقصد C2 و مالک اتصال را نشان بده.
- هر ادعا را به یک plugin یا منبع مستقل گره بزن.
- بگو کدام detection باید زودتر می‌گرفت.

### 4.3 راه‌حل

گام 1 : سلامت image. `windows.info` می‌گوید build 26100، SystemTime ‏09:20:08. symbol درست است.

گام 2 : process‌ها. `pslist` نشان می‌دهد `notepad.exe` (6132) با پدرِ گم‌شده 5440، ساخته‌شده 09:02:12. `psscan` پدر را پیدا می‌کند : `updater.exe` (5440) از `explorer.exe`، exited در 09:02:25. `pstree` رابطه‌ی غلط `updater → notepad` را تأیید می‌کند.

گام 3 : چه چیزی داخل notepad است. `windows.malware.malfind --pid 6132` یک ناحیه‌ی `VadS`، private، `PAGE_EXECUTE_READWRITE`، با `MZ header` نشان می‌دهد. یعنی یک PE کامل در حافظه : Portable Executable Injection، `T1055.002`.

گام 4 : تأیید که DLL نیست. `windows.dlllist --pid 6132` هیچ DLL ناشناسی ندارد. پس کد به‌شکل ماژول load نشده؛ با malfind می‌خواند، نه با dlllist. این رد را از نوع DLL injection جدا می‌کند.

گام 5 : C2. `windows.netscan` نشان می‌دهد PID 6132 (notepad.exe) به `10.10.99.5:443`، State ‏ESTABLISHED، Created ‏09:02:18. `windows.handles --pid 6132` یک handle به `\Device\Afd\Endpoint` دارد که socket را تأیید می‌کند.

گام 6 : تأیید مستقل. Zeek ‏conn.log همان اتصال را در 09:02:18.442Z دارد. Sysmon event 3 همان را در SIEM دارد. سه منبع، یک اتصال، همان ثانیه.

گام 7 : dropper. `updater.exe` از `%TEMP%` آمده (cmdline و dlllist)، و روی دیسک هم (Prefetch/$MFT، روش L2-02) اجرا در 09:02:10 ثبت است.

### 4.4 متن جواب به مشتری

> ‏process آلوده `notepad.exe` با PID 6132 روی WS01 است. اطمینان : بالا.
> ‏notepad روی دیسک سالم است و همان فایل مایکروسافت است؛ درست می‌بینید. ولی در حافظه، داخل همان process، یک برنامه‌ی اجرایی کامل (یک PE) نوشته شده که روی دیسک هیچ فایلی ندارد. این تکنیک Portable Executable Injection است (در MITRE ATT&CK شناسه‌ی T1055.002).
> کد را یک برنامه به نام `updater.exe` که از پوشه‌ی موقت کاربر `m.ahmadi` اجرا شده بود، ساعت 09:02 داخل notepad نوشت و یک thread تازه در آن ساخت، بعد خودش را بست. ما آن برنامه‌ی بسته‌شده را هنوز در حافظه پیدا کردیم.
> از آن لحظه، notepad هر حدود 30 ثانیه به آدرس 10.10.99.5 روی پورت 443 وصل می‌شود؛ این همان beacon یا C2 است. ما مالک این اتصال را مستقیم در حافظه دیدیم که همان notepad (PID 6132) است، و sensor شبکه هم همان اتصال را در همان ثانیه ثبت کرده.
> در 09:16 جلوی این ترافیک را روی router گرفتیم تا beacon بریده شود، ولی ماشین را روشن نگه داشتیم تا حافظه به‌عنوان شاهد از بین نرود.
> قدم بعدی : پاک‌سازی WS01 (reimage)، بررسی این‌که `updater.exe` چطور به ماشین رسید، و شکار همان الگو روی بقیه‌ی ماشین‌ها.

### 4.5 تأیید

| ادعا | شاهد | اطمینان |
|---|---|---|
| ‏process آلوده = notepad.exe (6132) | ‏malfind: ناحیه‌ی RWX با MZ در همان PID | بالا |
| نوع = PE injection (T1055.002) | ‏malfind Notes = MZ header، VadS، private، RWX؛ dlllist بدون DLL ناشناس | بالا |
| منبع کد = updater.exe از Temp | ‏psscan + cmdline + dlllist؛ و دیسک (L2-02) | بالا |
| C2 = 10.10.99.5:443، مالک notepad | ‏netscan ESTABLISHED + handles Afd؛ تأیید Zeek و Sysmon 3 | بالا |
| هنوز زنده در لحظه‌ی dump | ‏pslist ExitTime خالی، netscan ESTABLISHED | بالا |

## 5. اشتباه‌های رایج و نکته‌های میدانی

- **reboot یا shutdown قبل از گرفتن حافظه.** فرّارترین شاهد را نابود می‌کنی. اول حافظه، بعد هر کار دیگر. روی VM یعنی snapshot/dump از بیرون، نه خاموش کردن.
- **اعتماد به pslist تنها.** process‌های exited و unlinked را گم می‌کنی. همیشه pslist و psscan را با هم بخوان و تفاوتشان را بررسی کن.
- **هر ناحیه‌ی RWX را بدافزار دانستن.** malfind روی کل سیستم چند false positive معمول دارد (JIT مرورگر و .NET). با میزبان، با Notes، و با یک منبع مستقل (netscan یا Sysmon) تأیید کن.
- **فقط dlllist را دیدن و گفتن «تمیز است».** injection از نوع PE یا shellcode خام در dlllist دیده نمی‌شود. malfind لازم است.
- **symbol اشتباه و نتیجه‌ی جعلی.** اگر `windows.info` ساختار را اشتباه بخواند، همه‌ی plugin‌ها عدد می‌دهند ولی غلط. همیشه با windows.info شروع کن و build را با as-built چک کن.
- **page smearing روی ماشین شلوغ.** اگر حافظه را غیر-atomic گرفتی (مثلاً WinPmem روی ماشین پرکار)، بعضی ساختارها خراب‌اند. در lab ما snapshot/dump از بیرون این را حل می‌کند.
- **netscan را قطعی گرفتن.** بعضی ردیف‌ها کهنه‌اند. State و زمان و تطابق با NSM را چک کن.
- **تحلیل حافظه روی ماشین عادی خودت.** ناحیه‌های dump‌شده با malfind می‌توانند کد مخرب باشند. فقط در محیط تحلیل جدا (L2-07) بازشان کن.
- **گم کردن dropper.** process‌ای که کار injection را کرد اغلب exit می‌کند. اگر psscan نزنی، «کد از کجا آمد؟» بی‌جواب می‌ماند.
- **فراموش کردن hash حافظه.** snapshot ‏Proxmox hash ندارد؛ dump باید به فایل تبدیل و hash شود تا شاهد قابل دفاع باشد (محدودیت L2-01 بخش 3.6 که این فصل رفعش کرد).

## 6. بینش‌های senior در برابر junior

### 6.1 «notepad در dlllist تمیز است، پس پاک است»

وضعیت : alert می‌گوید notepad به C2 وصل است. تحلیل‌گر dlllist می‌زند و چیزی نمی‌بیند.
junior : می‌نویسد «ماژول مخربی load نشده، احتمالاً false positive».
senior : می‌داند dlllist فقط ماژول‌های رسمی load‌شده را نشان می‌دهد. PE injection و shellcode خام به‌عنوان ماژول ثبت نمی‌شوند. مستقیم malfind می‌زند و ناحیه‌ی RWX با MZ را پیدا می‌کند.
درس : «در dlllist نیست» یعنی «ماژول نیست»، نه «کد نیست».

### 6.2 pslist خالی، ماشین آلوده

وضعیت : pslist یک لیست تمیز نشان می‌دهد و process مشکوکی نیست.
junior : نتیجه می‌گیرد چیزی اجرا نشده.
senior : psscan می‌زند و یک process exited یا unlinked می‌یابد که pslist نشانش نمی‌داد. همان dropper است.
درس : فقدان در pslist اثبات فقدان نیست. psscan زاویه‌ی دوم است.

### 6.3 snapshot را به‌جای شاهد قابل دفاع فروختن

وضعیت : حافظه با snapshot `--vmstate` گرفته شده و کار تمام فرض می‌شود.
junior : در evidence log می‌نویسد «حافظه گرفته شد : snapshot post_L203».
senior : می‌داند snapshot روی storage ‏hypervisor است، hash ندارد، و root می‌تواند عوضش کند. حافظه را به یک فایل مستقل (ELF dump) تبدیل می‌کند، hash می‌گیرد، و همان را ثبت می‌کند. snapshot فقط نسخه‌ی اطمینان است.
درس : شاهد باید یک فایل با hash باشد، نه یک حالت داخل hypervisor.

### 6.4 RWX همیشه بدافزار نیست

وضعیت : malfind روی کل سیستم ده‌ها ناحیه‌ی RWX نشان می‌دهد.
junior : همه را به‌عنوان injection گزارش می‌کند و alert می‌سازد.
senior : میزبان هر ناحیه را می‌بیند. RWX در `msedge.exe` یا یک process .NET می‌تواند JIT مشروع باشد. RWX در `notepad.exe` با MZ header و socket به C2 نیست.
درس : context میزبان، Notes، و تأیید مستقل، RWX واقعی را از JIT جدا می‌کند.

### 6.5 بریدن beacon قبل از گرفتن حافظه

وضعیت : فشار است که ارتباط C2 قطع شود.
junior : فوراً ماشین را از شبکه می‌کند یا خاموش می‌کند، بعد یادش می‌افتد حافظه را نگرفته.
senior : ترتیب را نگه می‌دارد : اول حافظه را از بیرون می‌گیرد (چند ثانیه pause)، بعد روی router ترافیک را drop می‌کند. ماشین روشن می‌ماند. هم beacon بریده شد، هم حافظه و socket زنده در dump ماند.
درس : containment شبکه و حفظ حافظه با هم ممکن است، اگر ترتیب درست باشد. خاموش کردن آخرین گزینه است.

### 6.6 اعتماد به command line یک process hollow‌شده

وضعیت : cmdline می‌گوید process از یک مسیر سالم اجرا شده.
junior : همان را به‌عنوان حقیقت در گزارش می‌نویسد.
senior : می‌داند در hollowing و در دستکاری PEB، command line می‌تواند جعلی باشد. آن را با مسیر image در pstree، با malfind و با دیسک چک می‌کند.
درس : command line یک ادعای درون‌process است، نه یک حقیقت کرنلی. تأیید متقابل لازم است.

### 6.7 symbol اشتباه، نتیجه‌ی با اطمینانِ غلط

وضعیت : ماشین تحلیل آفلاین است و Volatility symbol این build را ندارد؛ یک symbol نزدیک را برمی‌دارد.
junior : خروجی plugin‌ها را می‌بیند که عدد می‌دهند و باورشان می‌کند.
senior : اول `windows.info` را چک می‌کند. اگر SystemTime یا build عجیب بود، کل تحلیل را متوقف می‌کند تا symbol درست شود.
درس : symbol غلط، خروجیِ با ظاهرِ سالم ولی غلط می‌دهد. windows.info دروازه‌ی اعتماد است.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور / query | ابزار | کاربرد | نمونه‌ی آماده |
|---|---|---|---|
| `qm snapshot <id> <name> --vmstate 1` | Proxmox | ‏snapshot با RAM برای rollback و نسخه‌ی اطمینان | `qm snapshot 121 post_L203_20270125 --vmstate 1` |
| `dump-guest-memory <file>` | QEMU monitor | گرفتن حافظه‌ی فیزیکی به فایل ELF | در `qm monitor 121` : `stop` سپس `dump-guest-memory /mnt/evidence/INC-2027-003/WS01-mem.elf` سپس `cont` |
| `L2-03-acquire-memory.sh` | اسکریپت | ‏pause، dump، hash یک‌جا | `/root/l203/L2-03-acquire-memory.sh 121 /mnt/evidence/INC-2027-003 INC-2027-003` |
| `winpmem_mini_x64.exe <out>` | WinPmem | ‏fallback live acquisition به raw | `winpmem_mini_x64.exe E:\WS01-mem.raw` |
| `vol -f <img> windows.info` | Volatility 3 | نسخه‌ی ویندوز، صحت symbol | `vol -f WS01-mem.elf windows.info` |
| `vol -f <img> windows.pslist` | Volatility 3 | ‏process‌های زنده | `vol -f WS01-mem.elf windows.pslist` |
| `vol -f <img> windows.psscan` | Volatility 3 | ‏process‌های پنهان/exited | `vol -f WS01-mem.elf windows.psscan` |
| `vol -f <img> windows.pstree` | Volatility 3 | رابطه‌ی پدر-فرزند | `vol -f WS01-mem.elf windows.pstree` |
| `vol -f <img> windows.cmdline` | Volatility 3 | خط فرمان هر process | `vol -f WS01-mem.elf windows.cmdline` |
| `vol -f <img> windows.netscan` | Volatility 3 | ‏socket‌ها و مالکشان | `vol -f WS01-mem.elf windows.netscan` |
| `vol -f <img> windows.malware.malfind --pid N` | Volatility 3 | کد inject‌شده (RWX، MZ) | `vol -f WS01-mem.elf windows.malware.malfind --pid 6132` |
| `vol ... windows.malware.malfind --pid N --dump -o DIR` | Volatility 3 | بیرون کشیدن ناحیه‌ی مشکوک | `vol -f WS01-mem.elf -o ./dump windows.malware.malfind --pid 6132 --dump` |
| `vol -f <img> windows.dlllist --pid N` | Volatility 3 | ماژول‌های load‌شده | `vol -f WS01-mem.elf windows.dlllist --pid 6132` |
| `vol -f <img> windows.handles --pid N` | Volatility 3 | ‏handle‌های باز | `vol -f WS01-mem.elf windows.handles --pid 6132` |
| `L2-03-vol-run.sh <img> <outdir>` | اسکریپت | اجرای همه‌ی plugin‌ها در یک پاس با hash | `bash L2-03-vol-run.sh WS01-mem.elf /cases/INC-2027-003/analysis` |
| `L2-03-mem-vs-disk.py` | اسکریپت | مقایسه‌ی netscan/pslist/psscan و برجسته‌سازی ناهنجاری | `python3 L2-03-mem-vs-disk.py --netscan netscan.csv --pslist pslist.csv --psscan psscan.csv --out report.md` |

## 8. سؤال‌های آزمون

۲۰ سؤال. اول خودت حل کن؛ کلید جواب با توضیح در انتهای فصل است.

۱. (چندگزینه‌ای) کدام plugin یک process را که exit کرده ولی ساختارش هنوز در pool است، نشان می‌دهد؟ الف) windows.pslist ب) windows.psscan ج) windows.cmdline د) windows.info

۲. (چندگزینه‌ای) در خروجی malfind، ستون Notes برابر `MZ header` یعنی چه؟ الف) فایل روی دیسک پیدا شد ب) دو بایت اول ناحیه `4d 5a` بود، یعنی یک PE در حافظه ج) ناحیه رمزگذاری شده د) thread معلق است

۳. (کوتاه) چرا در lab ما حافظه را از hypervisor می‌گیریم نه با WinPmem روی خود ماشین؟ دو دلیل بگو.

۴. (کوتاه) در Volatility 3، نام کامل و درست plugin ‏malfind چیست و نام قدیمی چه وضعی دارد؟

۵. (چندگزینه‌ای) کدام ترکیب در malfind قوی‌ترین نشانه‌ی injection است؟ الف) RX + map‌شده از فایل ب) RWX + VadS + private + MZ header ج) فقط RWX د) فقط private

۶. (read-the-log) این ردیف netscan را بخوان و بگو یافته چیست :
`0x1f5a01.. TCPv4 10.10.10.21 52014 10.10.99.5 443 ESTABLISHED 6132 notepad.exe 2027-01-25 09:02:18`

۷. (کوتاه) تفاوت pslist و psscan در مکانیزم را در یک جمله بگو.

۸. (چندگزینه‌ای) `dump-guest-memory` در QEMU بدون هیچ سوئیچ فرمت و بدون `-p`، چه می‌دهد؟ الف) raw ب) Windows crashdump ج) ELF از حافظه‌ی فیزیکی د) kdump فشرده

۹. (write-the-query) query ‏Wazuh بنویس که Sysmon event 8 (CreateRemoteThread) روی WS01 در یک بازه را بیاورد.

۱۰. (کوتاه) چرا `windows.info` اولین دستوری است که همیشه می‌زنی؟

۱۱. (چندگزینه‌ای) injection از نوع T1055.001 (DLL Injection) بیشتر با کدام plugin دیده می‌شود؟ الف) netscan ب) dlllist / ldrmodules ج) cmdline د) handles

۱۲. (کوتاه) page smearing چیست و چطور در lab ما کم می‌شود؟

۱۳. (read-the-log) در pstree یک علامت `*` کنار یک process دیدی. یعنی چه؟

۱۴. (کوتاه) handle به `\Device\Afd\Endpoint` در یک process مثل notepad چه می‌گوید؟

۱۵. (چندگزینه‌ای) کدام ادعا درست است؟ الف) snapshot ‏--vmstate یک فایل hash‌دار قابل دفاع است ب) حافظه فرّارتر از دیسک است، پس اول گرفته می‌شود ج) dlllist همه‌ی کد inject‌شده را نشان می‌دهد د) RWX همیشه بدافزار است

۱۶. (write-the-rule) یک ایده‌ی detection (به زبان خودت، نه XML کامل) برای رد همین حمله در SIEM بگو، با event‌های Sysmon درگیر.

۱۷. (کوتاه) چرا در lab ما symbol ‏Volatility باید در پنجره‌ی build پیش‌دانلود شود؟

۱۸. (سناریو) alert می‌گوید `svchost.exe` به یک IP خارجی روی 8443 وصل است. چه plugin‌هایی و به چه ترتیب می‌زنی و دنبال چه می‌گردی؟

۱۹. (سناریو) حافظه را گرفتی ولی `windows.info` خطای layer می‌دهد. سه چیز را به ترتیب چک می‌کنی چیست؟

۲۰. (کوتاه، از بینش‌ها) یک junior نوشته «process مشکوکی در pslist نیست، ماشین پاک است». چرا این جمله خطرناک است و یک senior چه می‌کند؟

## 9. سؤال‌های مصاحبه

جدا از آزمون. هر سؤال با سطح (L1/L2/L3) برچسب خورده. جواب‌ها در کلید مصاحبه‌ی انتهای فصل.

۱. ‏[L1] تفاوت pslist و psscan را توضیح بده. کی کدام را می‌زنی؟

۲. ‏[L1] چرا در order of volatility حافظه قبل از دیسک گرفته می‌شود؟

۳. ‏[L2] ‏walk me through : یک alert می‌گوید notepad به یک IP ناشناس وصل است. از گرفتن حافظه تا اثبات injection، قدم به قدم چه می‌کنی؟

۴. ‏[L2] malfind چطور کار می‌کند و چرا هر ناحیه‌ی RWX را نباید injection دانست؟

۵. ‏[L2] «در dlllist چیز مشکوکی نیست، پس process پاک است.» این استدلال کجا می‌لنگد؟

۶. ‏[L2] چطور حافظه را از یک VM می‌گیری بدون این‌که رد روی خودِ ماشین بگذاری؟

۷. ‏[L2] symbol table در Volatility 3 چیست و اگر نباشد چه اتفاقی می‌افتد؟

۸. ‏[L3] انواع process injection را نام ببر و بگو هرکدام در حافظه چه ردی دارد.

۹. ‏[L3] یک EDR می‌گوید «in-memory threat» ولی روی دیسک هیچ فایلی نیست. به مشتری که می‌پرسد «پس چیزی نیست، درست؟» چه می‌گویی؟

۱۰. ‏[L3] طراحی کن : برای ۲۰۰ ماشین، استراتژی memory acquisition در حادثه چیست؟ trade-off‌ها را بگو.

۱۱. ‏[L2] netscan در حافظه چه چیزی به تو می‌دهد که Zeek نمی‌تواند؟

۱۲. ‏[L3] (جواب بدیهی اشتباه است) برای بریدن یک C2 فعال، اولین کارت چیست؟

۱۳. ‏[L2] از تجربه‌ی lab خودت : یک بار که حافظه چیزی را نشان داد که دیسک نشان نمی‌داد، تعریف کن.

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با نسخه‌های رسمی فعلی

| جزء | baseline این فصل / دستور | نسخه‌ی رسمی فعلی (چک‌شده 13 دسامبر 2026) | اثر روی فصل |
|---|---|---|---|
| ‏Volatility 3 | 2.28.2 | 2.28.2 (17 سپتامبر 2026، PyPI) آخرین پایدار؛ یک PDF مستند با عنوان 2.28.3 دیده شد که در PyPI/GitHub تأیید نشد | ‏baseline جاری است. اگر 2.28.3 منتشر شده، changelog را ببین |
| نام plugin ‏malfind | `windows.malware.malfind` | همین؛ `windows.malfind` یک alias منسوخ است | فصل نام کامل را به کار می‌برد |
| ‏ATT&CK | v20.1 | ‏v20 جاری (13 اکتبر 2026)، آخرین data release ‏v20.1 | سازگار با handbook و فصل‌های قبل |
| ‏T1055 | tactic‌های Stealth + Privilege Escalation | همین (در v20.1، Defense Evasion = Stealth، TA0005؛ Privilege Escalation = TA0004)؛ ۱۲ sub-technique | سازگار |
| ‏Windows build | 26100 (24H2) | همان as-built | symbol این build باید در lab تأیید شود (10.4) |
| ‏Python | 3.8 به بالا (نیاز Volatility 3) | همین | روی Ubuntu 24.04 مشکلی نیست |

### 10.2 افزوده‌های این فصل

> ‏**افزوده ۱** : اسکریپت `L2-03-vol-run.sh` برای اجرای یک‌پاس همه‌ی plugin‌ها با خروجی CSV و manifest با hash. دلیل : تکرارپذیری و chain of custody روی خروجی تحلیل، نه فقط روی image.

> ‏**افزوده ۲** : اسکریپت `L2-03-acquire-memory.sh` که pause/dump/resume/hash را یک‌جا و با ثبت زمان pause انجام می‌دهد؛ این همان شکافی را پر می‌کند که L2-01 بخش 3.6 گفته بود (تبدیل snapshot به فایل hash‌دار).

> ‏**افزوده ۳** : اسکریپت `L2-03-mem-vs-disk.py` که سه ناهنجاری کلیدی را از خروجی plugin‌ها بیرون می‌کشد : process در psscan ولی نه در pslist، اتصال به شبکه‌ی attacker، و مالک socket سیستمی که نباید شبکه کند.

> ‏**افزوده ۴** : فایل `L2-03-wazuh-rules.xml` و `L2-03-sigma-rules.yml` با rule‌های detection برای CreateRemoteThread (Sysmon 8)، ProcessAccess مشکوک (Sysmon 10)، اجرای از Temp و اتصال شبکه از process سیستمی‌ای که نباید شبکه کند (Sysmon 3 از notepad و مشابه). این detection همان چیزی است که در این پرونده زودتر گرفت و باید tune شود.

> ‏**افزوده ۵** : فایل `L2-03-injected-iocs.csv` با IOC‌های این پرونده (IP ‏C2، نام mutex، نام فایل‌های Temp، نوع injection) برای شکار روی بقیه‌ی host‌ها.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏volatility3.readthedocs.io (latest/stable) | نام کامل plugin‌ها، deprecated بودن `windows.malfind`، نام ستون‌های هر plugin (pslist/pstree/psscan/cmdline/netscan/malfind/dlllist/handles)، منطق malfind (VadS، private، RWX، Notes = MZ/PE/Function prologue)، صفحه‌ی symbol-tables (دانلود PDB از Microsoft Symbol Server، محل symbols و cache) |
| ‏PyPI ‏volatility3 | نسخه‌ی 2.28.2 (17 سپتامبر 2026)، نیاز Python 3.8 به بالا، extra ‏`[full]`، نقطه‌ی ورود `vol`، سوئیچ `-f`/`--single-location` |
| ‏GitHub ‏volatilityfoundation/volatility3 (releases) | ‏2.28.2 آخرین، تغییرهای 2.28.0 (sockscan، process_spoofing) |
| ‏QEMU docs (HMP ‏dump-guest-memory) | ‏syntax `dump-guest-memory [-p] filename begin length` و `[-z|-l|-s|-w] filename`، پیش‌فرض ELF، معنی `-p`، `-w` فقط برای ویندوز x64 با vmcoreinfo |
| ‏Proxmox ‏qm man page | ‏`--vmstate`، `vmstatestorage`، `qm monitor`، `qm suspend --todisk` |
| ‏Velocidex WinPmem (GitHub) | خروجی raw با `winpmem_mini_x64.exe <file>`، نسخه‌های 4.0 RC2 و 4.1 pre-release، go-winpmem |
| ‏Magnet DumpIt page | ‏free tool، خروجی Microsoft crash dump |
| ‏MITRE ATT&CK ‏T1055، T1071.001، T1204.002، updates | ‏T1055 نسخه‌ی 2.0، tactic‌های Stealth (TA0005) و Privilege Escalation (TA0004)، ۱۲ sub-technique؛ ATT&CK ‏v20 جاری (13 اکتبر 2026) |

### 10.4 موارد نامطمئن برای تأیید در lab

۱. این‌که Volatility 3 ‏2.28.2 برای Windows 11 24H2 ‏(build 26100) ‏PDB را از Microsoft Symbol Server بدون مشکل می‌گیرد و همه‌ی plugin‌ها symbol را درست resolve می‌کنند. build‌های جدید گاهی عقب‌اند. اول `windows.info` را تست کن.

۲. این‌که خروجی `dump-guest-memory` با فرمت ELF مستقیم با `Elf64Layer` در Volatility خوانده می‌شود. اگر نه، مسیر `QemuSuspendLayer` روی فایل vmstate یا سوئیچ `-w` (نیازمند درایور vmcoreinfo، که به‌صورت پیش‌فرض در ویندوز نیست).

۳. نام دقیق مقدارهای سوئیچ renderer (`-r`) و نام سوئیچ‌های `-o`/`--output-dir`، `-s`/`--symbol-dirs` و وجود یا نبودِ `--offline` در نسخه‌ی تو. با `vol -h` و `vol <plugin> -h` چک کن.

۴. ستون‌های دقیق هر plugin ممکن است بین نسخه‌های Volatility کمی فرق کند (مثلاً نام دقیق `Offset(V)`/`Offset(P)`، یا ستون `File output`). با یک اجرای واقعی روی نسخه‌ی خودت تطبیق بده.

۵. شماره‌ی دقیق تست Atomic Red Team که PE injection در `notepad.exe` + اتصال 443 را می‌سازد. تست‌های T1055 با زمان تغییر می‌کنند؛ `Invoke-AtomicTest T1055 -ShowDetailsBrief` را ببین و در صورت نبود، رفتار را با ابزار تست بی‌خطر خودت بساز.

۶. رفتار دقیق pstree برای یک process با پدرِ exited (علامت `*` و سطح نمایش) ممکن است بین نسخه‌ها فرق کند.

۷. شناسه‌ی rule‌های پدرِ Wazuh برای Sysmon event‌های 3، 8، 10، 11 و 25. در این فصل از الگوی «event N → rule ‏61602+N» استفاده کردم (event1=61603، event2=61604، event12=61614 که از L1-07/L2-02 می‌آید). پس event3=61605، event8=61610، event10=61612، event11=61613، event25=61627. این‌ها **inferred** هستند؛ فایل `0595-win-sysmon_rules.xml` را روی manager خودت باز کن و با logtest تأیید کن، دقیقاً مثل هشدار L2-02.

۸. این‌که snapshot ‏Proxmox با `--vmstate` روی storage ‏LVM-thin ‏lab چه نام volume ای برای state می‌سازد و دقیقاً کجا می‌نشیند. مستند qm را برای `vmstatestorage` چک کن.

۹. اندازه‌ی واقعی RAM ‏WS01 در لحظه‌ی dump؛ من 4 GB فرض کردم (as-built). اگر عوضش کرده‌ای، اندازه‌ی فایل ELF و زمان pause فرق می‌کند.

## کلید جواب آزمون

۱. ب) windows.psscan. اسکن خام pool، ساختار exited را تا بازیافت‌نشدن می‌یابد. pslist فقط لیست زنده‌ی کرنل را می‌خواند.

۲. ب) دو بایت اول ناحیه `4d 5a` (یعنی `MZ`) بود، پس یک PE کامل در حافظه نوشته شده. نشانه‌ی Portable Executable Injection.

۳. دو دلیل : (۱) هیچ رد روی خود ماشین نمی‌گذاری (نه process، نه driver، نه فایل). (۲) گرفتن atomic است چون ماشین را pause می‌کنی، پس page smearing کم می‌شود. دلیل سوم هم : به ابزار روی host مشکوک تکیه نمی‌کنی.

۴. نام کامل `windows.malware.malfind`. نام قدیمی `windows.malfind` یک alias منسوخ (deprecated) است که هنوز کار می‌کند ولی ممکن است حذف شود و هشدار می‌دهد.

۵. ب) RWX + VadS + private + MZ header. هر کدام به‌تنهایی ضعیف است؛ ترکیب قوی است.

۶. یافته : process با PID 6132 یعنی `notepad.exe` یک اتصال TCP برقرار (ESTABLISHED) به `10.10.99.5:443` در attacker segment دارد، ساخته‌شده 09:02:18. notepad دلیلی برای socket شبکه ندارد؛ این همان C2 beacon است و مالکش به‌صراحت notepad است.

۷. pslist لیست دوطرفه‌ی `_EPROCESS` کرنل را می‌پیماید؛ psscan کل حافظه را برای امضای ساختار `_EPROCESS` اسکن می‌کند و پنهان/exited را هم می‌یابد.

۸. ج) ELF از حافظه‌ی فیزیکی. بدون `-z|-l|-s|-w` فرمت ELF است و بدون `-p` حافظه‌ی فیزیکی خام (صفحه‌بندی را Volatility انجام می‌دهد).

۹. نمونه :
```text
agent.name:"WS01" AND data.win.system.eventID:8 AND data.win.eventdata.sourceImage:*updater.exe AND data.win.eventdata.targetImage:*notepad.exe
```
یا ساده‌تر برای بازه : `agent.name:"WS01" AND data.win.system.eventID:8` با فیلتر زمانی در Discover.

۱۰. چون نسخه و build ویندوز و صحت symbol را تأیید می‌کند. اگر symbol غلط باشد، همه‌ی plugin‌ها عدد می‌دهند ولی غلط. windows.info دروازه‌ی اعتماد است.

۱۱. ب) dlllist / ldrmodules. DLL injection یک ماژول اضافه می‌کند که این‌جا دیده می‌شود (مسیر عجیب مثل Temp).

۱۲. page smearing یعنی چون RAM حین خواندن تغییر می‌کند، page table و داده از دو لحظه‌اند و به هم نمی‌خورند. در lab ما با pause کردن VM قبل از dump (گرفتن atomic) کم می‌شود.

۱۳. علامت `*` یعنی pstree پدر آن process را در لیست زنده پیدا نکرد (پدر exited یا unlinked است)، پس process را به‌عنوان گره‌ی یتیم با سطح بالا نشان می‌دهد. پرچم injection/orphan.

۱۴. `\Device\Afd\Endpoint` یعنی process یک socket شبکه باز دارد (Afd زیرسیستم socket ویندوز است). برای notepad که دلیلی برای شبکه ندارد، این نشانه‌ی فعالیت شبکه‌ای مشکوک است و با netscan می‌خواند.

۱۵. ب) حافظه فرّارتر از دیسک است، پس اول گرفته می‌شود. (الف غلط است چون snapshot روی hypervisor hash ندارد؛ ج غلط چون dlllist کد خام/PE inject را نشان نمی‌دهد؛ د غلط چون RWX می‌تواند JIT مشروع باشد.)

۱۶. ایده : rule روی Sysmon event 8 (CreateRemoteThread) که source و target متفاوت‌اند و StartModule خالی است؛ در کنارش Sysmon event 3 (NetworkConnect) از یک process مثل `notepad.exe`/`calc.exe` که نباید شبکه کند؛ و Sysmon event 1 اجرای از `%TEMP%`. همبستگی این سه، alert با level بالا. (نسخه‌ی XML در `L2-03-wazuh-rules.xml`.)

۱۷. چون LAN ‏lab اینترنت ندارد، و Volatility برای resolve کردن symbol باید PDB را از Microsoft Symbol Server بگیرد. اگر از قبل در cache نباشد، آفلاین شکست می‌خورد. پس در پنجره‌ی build یک بار آنلاین می‌گیری.

۱۸. ترتیب : (۱) `windows.info` برای صحت symbol. (۲) `windows.netscan` برای تأیید اتصال و مالکش (PID). (۳) `windows.pslist`+`windows.psscan` برای دیدن `svchost.exe` و پدرش؛ svchost واقعی فرزند `services.exe` است و از System32 اجرا می‌شود — اگر پدر یا مسیر غلط بود، masquerade. (۴) `windows.cmdline` برای سوئیچ‌های svchost (svchost واقعی همیشه `-k <group>` دارد). (۵) `windows.malware.malfind --pid` برای کد inject‌شده. (۶) `windows.dlllist`/`handles` برای ماژول یا handle مشکوک. دنبال : masquerade (پدر/مسیر/سوئیچ غلط) یا injection داخل svchost سالم.

۱۹. (۱) آیا فایل درست و کامل گرفته شده (اندازه، hash، قطع‌نشدن dump). (۲) آیا layer درست تشخیص داده شده (فرمت ELF در برابر crashdump در برابر vmstate؛ شاید باید layer را دستی بدهی). (۳) آیا symbol این build در cache/مسیر symbol هست (مشکل آفلاین‌بودن یا build جدید). اگر همه درست بود، مسیر جایگزین acquisition (`-w` crashdump یا QemuSuspendLayer).

۲۰. خطرناک است چون pslist process‌های exited و unlinked را نشان نمی‌دهد؛ dropper و بدافزار پنهان‌شده دقیقاً همان‌هایی‌اند که از لیست می‌روند. senior حتماً psscan می‌زند، malfind و netscan را هم چک می‌کند، و «نبود در pslist» را «نبود process» نمی‌خواند.

## کلید جواب مصاحبه

### ۱. ‏[L1] تفاوت pslist و psscan

مدل جواب (خط کوتاه) :
- pslist لیست رسمی کرنل (`_EPROCESS` link‌شده) را می‌پیماید : سریع، تمیز، ولی فقط زنده‌ها.
- psscan کل حافظه را برای امضای `_EPROCESS` اسکن می‌کند : exited و unlinked را هم می‌یابد، ولی false positive از ساختار کهنه ممکن است.
- همیشه هر دو را می‌زنم و تفاوتشان را بررسی می‌کنم.
آنچه سنجیده می‌شود : می‌دانی پنهان‌سازی process چطور از pslist فرار می‌کند؟
جواب ضعیف : «هر دو process‌ها را نشان می‌دهند، فرقی ندارد.» ضعیف چون تفاوت مکانیزم و کاربرد در شکار process پنهان را نمی‌فهمد.
سؤال پیگیری محتمل : «چطور یک process از pslist حذف می‌شود؟» جواب کوتاه : با unlink کردن از لیست دوطرفه (DKOM)، ولی ساختار هنوز در pool هست و psscan می‌یابدش.

### ۲. ‏[L1] چرا حافظه قبل از دیسک

مدل جواب :
- حافظه فرّارترین شاهد قابل جمع‌آوری است (RFC 3227، L2-01).
- با reboot/shutdown کامل از بین می‌رود و با هر ثانیه بازنویسی می‌شود.
- کلید رمز، کد fileless، socket زنده و command line فقط آن‌جاست.
آنچه سنجیده می‌شود : order of volatility را درونی کرده‌ای؟
جواب ضعیف : «چون مهم‌تر است.» مبهم؛ دلیل فرّار بودن را نمی‌گوید.
پیگیری : «روی VM ترتیب عوض می‌شود؟» جواب : از بیرون با snapshot می‌شود حافظه و دیسک را atomic گرفت، پس هزینه‌ی ترتیب کم می‌شود، ولی هنوز اول حافظه را به فایل تبدیل می‌کنی.

### ۳. ‏[L2] walk me through : notepad به IP ناشناس

مدل جواب :
- اول حافظه را از بیرون می‌گیرم (pause + dump-guest-memory به ELF + hash)، ماشین روشن می‌ماند.
- `windows.info` برای صحت symbol.
- `netscan` : تأیید اتصال و مالکش (PID notepad).
- `pslist`+`psscan`+`pstree` : پدرِ notepad و dropper exited.
- `malfind --pid` : ناحیه‌ی RWX/VadS/MZ → PE injection، T1055.002.
- `dlllist` : بدون DLL ناشناس → نوعش DLL injection نیست.
- تأیید مستقل با Zeek و Sysmon event 3.
آنچه سنجیده می‌شود : روش منظم، ترتیب volatility، تأیید متقابل.
جواب ضعیف : «malfind می‌زنم و کد را پیدا می‌کنم.» ضعیف چون نه حافظه را درست می‌گیرد، نه تأیید متقابل دارد، نه dropper را می‌یابد.
پیگیری : «چرا اول netscan نه malfind؟» چون netscan سریع تأیید می‌کند که اتصال واقعی و مالکش کیست، و دامنه را می‌بندد.

### ۴. ‏[L2] malfind چطور کار می‌کند و چرا RWX همیشه injection نیست

مدل جواب :
- malfind ناحیه‌های VAD را می‌گردد : private + VadS، یا executable و نه WRITECOPY.
- اگر protection هم EXECUTE هم WRITE (RWX) باشد پرچم می‌کند؛ Notes را از دو بایت اول (MZ/PE/prologue) پر می‌کند.
- ولی JIT مرورگر و .NET هم RWX مشروع می‌سازند.
- پس با میزبان، Notes و تأیید مستقل (netscan/Sysmon) جدا می‌کنم.
آنچه سنجیده می‌شود : می‌دانی ابزار چه می‌کند و false positive را چطور کنترل می‌کنی؟
جواب ضعیف : «هر RWX را گزارش می‌دهم.» سیل alert و بی‌اعتمادی تیم.
پیگیری : «یک false positive رایج malfind؟» ناحیه‌های RWX در process‌های .NET و مرورگر.

### ۵. ‏[L2] «dlllist تمیز است پس پاک است»

مدل جواب :
- dlllist فقط ماژول‌های رسمی load‌شده را می‌بیند.
- PE injection و shellcode خام به‌عنوان ماژول ثبت نمی‌شوند.
- پس dlllist تمیز می‌تواند کنار یک notepad آلوده باشد.
- malfind لازم است.
آنچه سنجیده می‌شود : فهم تفاوت «ماژول» و «کد در حافظه».
جواب ضعیف : «dlllist همه‌ی کد را نشان می‌دهد.» غلط فنی.
پیگیری : «کدام نوع injection در dlllist دیده می‌شود؟» DLL injection (T1055.001).

### ۶. ‏[L2] گرفتن حافظه بدون رد روی ماشین

مدل جواب :
- روی VM : از hypervisor. `qm snapshot --vmstate` به‌علاوه‌ی `dump-guest-memory` در QEMU monitor.
- ماشین را pause می‌کنم (atomic)، dump می‌گیرم، resume، بعد hash.
- هیچ process/driver/فایل روی guest ساخته نمی‌شود.
آنچه سنجیده می‌شود : می‌دانی ابزار live رد می‌گذارد و جایگزین بیرونی را بلدی؟
جواب ضعیف : «WinPmem را روی ماشین اجرا می‌کنم.» رد می‌گذارد و atomic نیست؛ فقط وقتی hypervisor نداری.
پیگیری : «اگر فیزیکی بود و hypervisor نبود؟» WinPmem یا DumpIt، با ثبت زمان شروع و پذیرش این‌که رد می‌سازد.

### ۷. ‏[L2] symbol table چیست

مدل جواب :
- نقشه‌ی ساختارهای کرنل همان build دقیق ویندوز (از PDB).
- Volatility GUID را از image می‌خواند و PDB را از Microsoft Symbol Server می‌گیرد و به JSON (ISF) تبدیل می‌کند.
- اگر نباشد و آفلاین باشی، windows.info شکست می‌خورد و هیچ plugin کار نمی‌کند.
آنچه سنجیده می‌شود : می‌دانی چرا تحلیل حافظه به build وابسته است؟
جواب ضعیف : «یک فایل تنظیمات.» مبهم.
پیگیری : «در lab آفلاین چه می‌کنی؟» پیش‌دانلود symbol در پنجره‌ی build و کپی cache.

### ۸. ‏[L3] انواع process injection و ردشان

مدل جواب :
- DLL Injection (T1055.001) : DLL ناشناس در لیست ماژول → dlllist/ldrmodules.
- PE Injection (T1055.002) : ناحیه‌ی RWX private با MZ → malfind.
- Thread Execution Hijacking (T1055.003) : thread با شروع در ناحیه‌ی مشکوک → malfind/suspicious_threads.
- Process Hollowing (T1055.012) : عدم تطابق image دیسک با حافظه، PEB دستکاری → hollowprocesses/malfind/مقایسه با دیسک.
- Doppelgänging/Ghosting : image بدون فایل backing → processghosting/hollowprocesses.
آنچه سنجیده می‌شود : نقشه‌ی تکنیک به رد به plugin.
جواب ضعیف : فقط نام بردن بدون رد در حافظه.
پیگیری : «hollowing را از PE injection چطور جدا می‌کنی؟» در hollowing process هدف suspended ساخته و محتوایش عوض می‌شود (مسیر/PEB و عدم تطابق با دیسک)؛ در PE injection یک ناحیه‌ی اضافه به process موجود افزوده می‌شود.

### ۹. ‏[L3] «روی دیسک چیزی نیست، پس چیزی نیست؟»

مدل جواب :
- نه. fileless یعنی کد فقط در حافظه است و روی دیسک فایل ندارد.
- دیسک تمیز می‌تواند کنار یک process آلوده در RAM باشد.
- باید حافظه را گرفت و با malfind/netscan ثابت کرد.
- «نبود روی دیسک» اثبات پاکی نیست.
آنچه سنجیده می‌شود : فهم تهدید fileless و مرز شاهد دیسکی.
جواب ضعیف : «درست است، دیسک پاک یعنی پاک.» خطرناک.
پیگیری : «fileless چطور persist می‌کند؟» اغلب با یک loader کوچک روی دیسک یا در registry/WMI/scheduled task که دوباره inject می‌کند؛ پس persistence را جدا می‌گردم.

### ۱۰. ‏[L3] استراتژی acquisition برای ۲۰۰ ماشین

مدل جواب :
- اول triage گسترده‌ی سبک (telemetry/EDR/Velociraptor) برای یافتن چند ماشین داغ.
- memory dump کامل فقط از ماشین‌های منتخب، نه همه (هزینه‌ی ذخیره و زمان).
- اگر مجازی‌اند، از hypervisor؛ اگر فیزیکی، collector از راه دور.
- اولویت با ماشین‌هایی که netscan/alert نشان injection یا C2 دارند.
trade-off : کامل‌بودن در برابر زمان و فضا؛ همه‌ی ۲۰۰ تا را dump کردن عملی نیست.
آنچه سنجیده می‌شود : مقیاس‌پذیری و اولویت‌بندی.
جواب ضعیف : «از همه dump می‌گیرم.» غیرعملی.
پیگیری : «چطور ماشین داغ را انتخاب می‌کنی؟» با IOC‌ها و الگوی beacon روی NSM و SIEM، و شکار همان ناحیه‌ی RWX با yara روی حافظه.

### ۱۱. ‏[L2] netscan چه چیزی که Zeek ندارد

مدل جواب :
- netscan مالک socket یعنی PID و نام process را می‌دهد.
- Zeek فقط می‌گوید کدام host به کدام host وصل شد، نه کدام process.
- پس netscan اتصال را به یک process مشخص گره می‌زند؛ کلید «کدام برنامه beacon می‌زند».
آنچه سنجیده می‌شود : می‌دانی هر منبع چه زاویه‌ای می‌دهد؟
جواب ضعیف : «هر دو اتصال را نشان می‌دهند.» تفاوت مالک را نمی‌بیند.
پیگیری : «Zeek چه چیزی دارد که netscan ندارد؟» محتوای جلسه، تاریخچه‌ی بلندمدت، و اتصال‌هایی که قبل از dump بسته شده و از حافظه رفته‌اند.

### ۱۲. ‏[L3] اولین کار برای بریدن C2 (جواب بدیهی اشتباه است)

مدل جواب :
- جواب بدیهی : «فوراً ماشین را از شبکه بکن.» ولی این حافظه و socket زنده را در خطر می‌اندازد و ممکن است deadman switch را فعال کند.
- درست : اول حافظه را از بیرون بگیر (چند ثانیه pause)، بعد روی router/firewall ترافیک C2 را drop کن. ماشین روشن می‌ماند.
- این هم beacon را می‌برد، هم شاهد زنده را نگه می‌دارد.
آنچه سنجیده می‌شود : توازن containment و حفظ evidence، و ترتیب.
جواب ضعیف : «کابل را می‌کشم.» evidence فرّار را از دست می‌دهی.
پیگیری : «اگر exfil فعال بود چطور؟» آن‌جا ممکن است drop شبکه را بر گرفتن کامل حافظه مقدم کنی؛ تصمیم risk-based است و در evidence log ثبت می‌شود.

### ۱۳. ‏[L2] تجربه‌ی lab : حافظه چیزی را نشان داد که دیسک نه

مدل جواب (از همین پرونده) :
- در INC-2027-003 دیسک WS01 یک `notepad.exe` کاملاً سالم نشان می‌داد (hash و امضا درست).
- ولی حافظه داخل همان process یک ناحیه‌ی RWX با PE و یک socket زنده به C2 داشت.
- dropper (`updater.exe`) هم فقط در psscan (exited) پیدا شد، نه در لیست زنده.
- درس : fileless injection فقط در حافظه دیده می‌شود.
آنچه سنجیده می‌شود : تجربه‌ی واقعی و توانایی روایت شاهد.
جواب ضعیف : یک داستان کلی بدون شاهد مشخص (plugin، فیلد، زمان).
پیگیری : «چطور ثابت کردی همان لحظه زنده بود، نه رکورد کهنه؟» با State=ESTABLISHED در netscan، ExitTime خالی در pslist، و تطابق زمان با Zeek.

---

> پایان فصل L2-03. فایل‌های همراه : `L2-03-acquire-memory.sh`، `L2-03-vol-run.sh`، `L2-03-mem-vs-disk.py`، `L2-03-wazuh-rules.xml`، `L2-03-sigma-rules.yml`، `L2-03-injected-iocs.csv`.

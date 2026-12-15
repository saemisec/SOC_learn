# L2-06 : Detecting attacks on Active Directory

> فصل L2-06 از مسیر Tier 1 تا Tier 3. پیش‌نیاز : BASE-03 ‏(AD از نگاه مهاجم)، L1-03 ‏(lab)، L2-01 ‏(فرایند IR و evidence). مکمل : L2-10 که گزارش حادثه‌ی همین فصل را نوشته است.
> نمونه‌ها ساختگی هستند : همه‌ی event‌ها، alert‌ها، خروجی ابزارها، رکوردهای Zeek و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم، با as-built ‏L1-03 و با `L2-10/L2-10-INC-2027-006-case-facts.md` سازگارند.
> ‏Web search در این فصل انجام شد (13 دسامبر 2026). منابع و آنچه تأیید کردند در بخش 10.3 است. هر جزئیاتی که تأیید نشد، همان‌جا گفته شده و در بخش 10.4 فهرست شده.
> نسخه‌هایی که فصل بر اساسشان نوشته شده : Windows Server 2022 build 20348 روی DC01، Windows 11 24H2 build 26100 روی WS01 و WS02، ‏Wazuh 4.14.11، ‏Sysmon 15.21 با schema 4.91، ‏Security Onion 2.4.211 ‏(Suricata 7.x و Zeek)، ‏ATT&CK v20.1، ‏impacket از مخزن Kali (نسخه ثابت نشده)، ‏Atomic Red Team از کپی offline (مثل L2-03).
> زمان‌ها همه UTC. تهران UTC+03:30.
> طبقه‌بندی : در lab هیچ. ولی خروجی اسکریپت‌های این فصل (به‌خصوص `L2-06-Get-ADAttackSurface.ps1`) نزد مشتری نقشه‌ی رسیدن به Domain Admin است و محرمانه حساب می‌شود.

فرض‌هایی که خودم گرفتم و در فصل ثابت نگه داشتم :

- سناریوی بخش 4 همان حادثه‌ی INC-2027-006 است که L2-10 قبل از این فصل ثابت کرده. هیچ زمان، حساب، شماره‌ی رکورد یا قلم evidence آن را عوض نکرده‌ام.
- شبیه‌سازی‌های بخش 3 یک روز قبل از حادثه انجام می‌شوند : دوشنبه 2027-02-08. ‏snapshot قبل از آن‌ها `pre_L206lab_20270208` است. در پایان روز همه چیز با `L2-06-Set-L206LabState.ps1 -Reset` برمی‌گردد، و snapshot ‏`pre_L206_20270209` حادثه بعد از آن گرفته می‌شود.
- ‏DC01 بعد از تغییرهای RC4 در 2026 به‌طور پیش‌فرض برای حساب‌های بدون تنظیم صریح AES می‌دهد. برای این‌که حادثه‌ی L2-10 (ticket ‏RC4 برای `svc-sql`) واقعی بماند، حساب `svc-sql` یک تنظیم صریح RC4 می‌گیرد. دلیل و اثرش در بخش 2.5 و 3.2 است.
- ‏Atomic Red Team رسماً در L3-03 نصب می‌شود. این‌جا، مثل L2-03، از یک کپی offline روی WS01 استفاده می‌کنم. ‏impacket روی Kali همان است که BASE-03 به کار برد.
- ‏WS02 در case‌هایی که WS01 موضوع است ایستگاه تحلیل‌گر است (قاعده‌ی L2-10).

> ‏**ایمنی و اخلاق** : همه‌ی شبیه‌سازی‌ها فقط در lab ایزوله‌ی L1-03، از attacker segment ‏10.10.99.0/24 یا با حساب‌های آزمایشی lab. قبل از هر بخش snapshot. هیچ‌کدام از این دستورها را روی شبکه‌ای که مالکش نیستی و مجوز کتبی نداری اجرا نکن. هیچ بدافزاری در این فصل نیست. فقط ابزارهای عمومی تست (impacket، Atomic Red Team) و ابزارهای مدیریتی خود ویندوز. یک جزئیات عمداً حذف شده : شکستن واقعی hash با wordlist. دلیل : مدافع برای تشخیص به آن نیاز ندارد، و BASE-03 هم همین تصمیم را گرفت.

## 1. هدف فصل

در BASE-03 دیدی مهاجم AD را چطور می‌بیند و از کجا تا Domain Admin می‌رود.
این فصل همان مسیر را از طرف SOC می‌بیند : هر حمله‌ی رایج روی AD چه ردی روی DC، روی endpoint و روی شبکه می‌گذارد، کدام event آن را ثابت می‌کند و کدام فقط شک ایجاد می‌کند.
برای هر حمله یک rule می‌نویسی، با یک تست مثبت، و FP‌های شناخته‌شده‌اش را فهرست می‌کنی.
در پایان، حادثه‌ی INC-2027-006 را از اولین ticket ‏Kerberoasting تا اجرای دستور روی DC01 بازسازی می‌کنی و نشان می‌دهی rule‌های این فصل کدام دقیقه‌ها را زودتر می‌گرفتند.
این همان کاری است که در پروژه‌ی مشتری با عنوان «پوشش detection برای AD» یا «بازبینی use case‌های SIEM» از تو می‌خواهند، و در مصاحبه‌ی L2 تقریباً همیشه یک سؤالش می‌آید.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

سه‌شنبه 2027-02-09، ساعت 09:12:45.
‏Wazuh یک alert سطح 12 می‌دهد : rule ‏100300 ‏(BASE-03)، «possible Kerberoasting». ‏`m.ahmadi` از 10.10.99.5 یک service ticket با RC4 برای `svc-sql` گرفته.
‏Tier 1 ‏alert را می‌بیند و با `m.ahmadi` تماس می‌گیرد. 27 دقیقه بعد کاربر جواب می‌دهد : «من نبودم».
در همین فاصله، ساعت 09:41:07، ‏`svc-sql` برای اولین بار در 30 روز یک TGT می‌گیرد. از همان 10.10.99.5.
ساعت 09:43:12، ‏`svc-sql` خودش را عضو گروه `IT-Admins` می‌کند. ‏`IT-Admins` عضو `Domain Admins` است.
rule ‏100304 ‏(افزودن به گروه ممتاز) ساکت می‌ماند، چون فقط RID‌های داخلی مثل 512 را می‌شناسد.
ساعت 09:46:21 اولین service با نام تصادفی روی DC01 ساخته می‌شود.

سه درس در همین چند خط هست، و کل فصل روی همین سه است :

1. ‏detection درست بود، ولی ترتیب پاسخ اشتباه بود. حساب هدف (`svc-sql`) باید قبل از تماس با کاربر امن می‌شد.
2. یک rule که «گروه ممتاز» را با فهرست ثابت تعریف کند، گروه ممتاز واقعی محیط را نمی‌بیند.
3. بیشتر حمله‌های AD با event‌های عادی انجام می‌شوند : یک ticket، یک logon، یک عضویت. ‏detection یعنی فهمیدن این‌که کدام ترکیب عادی نیست.

### 2.2 هر حمله کجا رد می‌گذارد

قبل از rule نوشتن، بدان کدام منبع اصلاً می‌تواند حمله را ببیند.
خیلی از «ما rule داریم» ها در عمل روی منبعی نوشته شده‌اند که آن حمله در آن دیده نمی‌شود.

```mermaid
flowchart LR
  subgraph ATK["مهاجم"]
    K["Kali 10.10.99.5<br/>یا host آلوده"]
  end
  subgraph DC["DC01 : Security، System، Sysmon"]
    KDC["KDC : 4768، 4769، 4771"]
    NTLM["NTLM : 4776"]
    DS["Directory : 4662، 5136، 4728، 4738"]
    SCM["SCM : 7045، 4697"]
  end
  subgraph EP["WS01 / WS02 : Security، Sysmon"]
    LOG["4624، 4625، 4648"]
    PROC["Sysmon 1، 10"]
  end
  subgraph NET["so01 : Zeek، Suricata"]
    Z["kerberos.log، dce_rpc.log، smb_*"]
  end
  K -->|"spray، roast، DCSync"| KDC
  K -->|"pass-the-hash"| NTLM
  K -->|"ACL، GPO، AdminSDHolder"| DS
  K -->|"lateral movement"| SCM
  K -->|"PtH و PtT روی host"| LOG
  K -.->|"کپی mirror"| Z
```

| حمله | ‏DC | ‏endpoint مبدأ | ‏endpoint مقصد | شبکه | ‏event اصلی |
|---|---|---|---|---|---|
| ‏password spraying | بله | فقط اگر host داخلی باشد | بله، برای NTLM | بله | ‏4771، 4776، 4625 |
| ‏Kerberoasting | بله | فقط اگر ابزار روی host اجرا شود | – | بله | ‏4769 |
| ‏AS-REP roasting | بله | همان | – | بله | ‏4768 |
| ‏pass-the-hash | ‏فقط 4776 اگر مقصد DC را صدا بزند | بله، logon type 9 | بله، 4624 NTLM | بله | ‏4624، 4776 |
| ‏pass-the-ticket | ‏4769 از IP دیگر | بله، اگر ابزار روی host باشد | بله، 4624 Kerberos | بله | ‏4769، 4624 |
| ‏DCSync | بله، اگر audit و SACL درست باشد | – | – | ‏بله، drsuapi | ‏4662 |
| ‏golden ticket | ‏غیرمستقیم : 4769 بدون 4768 | – | ‏4624 | محدود | ‏4769، 4624 |
| ‏silver ticket | ‏**هیچ** | – | ‏4624 | محدود | ‏4624 روی مقصد |
| ‏AdminSDHolder | ‏بله، 5136 و 4780 | – | – | – | ‏5136 |
| ‏GPO abuse | ‏بله، 5136 و SYSVOL | – | ‏بله، اجرا روی همه‌ی host‌های OU | ‏SMB به SYSVOL | ‏5136، 4698 |

دو نکته از همین جدول :
‏silver ticket روی DC هیچ ردی ندارد. اگر فقط log ‏DC را جمع کنی، این حمله برایت وجود ندارد.
‏DCSync فقط روی DC و شبکه دیده می‌شود. اگر audit آن روی DC خاموش باشد، فقط Zeek می‌ماند.

### 2.3 ‏Event ID‌ها و حدّشان

جدول کلی event‌های DC را در BASE-03 بخش 2.11 دیدی.
این‌جا یک ستون مهم‌تر اضافه می‌کنم : هر event چه چیزی را **ثابت نمی‌کند**.

| ‏Event | ثابت می‌کند | ثابت نمی‌کند | پیش‌نیاز |
|---|---|---|---|
| 4768 | ‏KDC به این حساب، به این IP، یک TGT داد یا نداد | این‌که چه کسی پشت کیبورد بود | ‏Kerberos Authentication Service |
| 4769 | ‏service ticket برای این SPN با این etype صادر شد | این‌که ticket استفاده شد. ‏4769 روی DC است، استفاده روی سرویس | ‏Kerberos Service Ticket Operations |
| 4771 | ‏pre-auth شکست خورد. ‏0x18 یعنی password غلط | این‌که حساب وجود دارد (برای نام ناموجود 4768 با 0x6 می‌آید، نه 4771) | همان 4768 |
| 4776 | ‏DC یک credential را با NTLM سنجید | آدرس IP مبدأ. فقط نام workstation که کلاینت می‌فرستد | ‏Credential Validation |
| 4624 | ‏logon روی همین host. ‏logon type، بسته‌ی احراز هویت، IP | این‌که password وارد شد یا hash یا ticket. هر سه یک 4624 می‌سازند | ‏Logon |
| 4662 | عملیاتی روی object با حق مشخص. با GUID ‏replication یعنی DCSync | هیچ چیز، اگر SACL آن حق را audit نکند | ‏Directory Service Access و SACL |
| 5136 | یک attribute روی object عوض شد، مقدار تازه، چه کسی | چیزی، اگر SACL آن attribute را audit نکند. محتوای فایل GPO در SYSVOL هم در 5136 نیست | ‏Directory Service Changes و SACL |
| 4728، 4732، 4756 | عضو به گروه اضافه شد | این‌که آن گروه ممتاز است. عضویت تودرتو در event نیست | ‏Security Group Management |
| 4738 | ‏attribute‌های حساب، از جمله UAC، عوض شد | ‏SPN. تغییر SPN در 4738 نمی‌آید؛ در 5136 می‌آید | ‏User Account Management |
| 4780 | ‏SDProp ‏ACL یک حساب محافظت‌شده را با AdminSDHolder یکی کرد | این‌که AdminSDHolder دستکاری شده. ‏4780 بعد از هر تغییر عضویت گروه محافظت‌شده هم عادی است | ‏User Account Management |
| 7045 | ‏service نصب شد، با ImagePath | چه کسی آن را نصب کرد. ‏7045 فیلد subject ندارد | ‏System log (همیشه روشن) |
| 4697 | ‏service نصب شد، با subject و logon ID | – | ‏Security System Extension، پیش‌فرض خاموش |

یک قاعده‌ی کلی که بارها در این فصل برمی‌گردد :
نبودن event یعنی «ندیدیم»، نه «نشد». اول ثابت کن آن event در آن محیط تولید و جمع می‌شود. بعد به نبودنش استناد کن.

### 2.4 ‏Password spraying

مثال : مهاجم یک password رایج (مثلاً `Winter2027!`) را روی 300 حساب امتحان می‌کند. روی هر حساب یک بار.
‏lockout نمی‌خورد، چون هر حساب فقط یک شکست دارد.
‏rule‌های brute force که در BASE-04 و L1-02 ‏(101210) دیدی، «چند شکست روی یک حساب» را می‌شمارند. این الگو از زیرشان رد می‌شود.

شکل spray در log :

| ابعاد | ‏brute force | ‏spray |
|---|---|---|
| حساب‌ها | یک یا چند | زیاد |
| شکست روی هر حساب | زیاد | یک یا دو |
| مبدأ | یک | یک یا چند |
| کلید گروه‌بندی rule | حساب | مبدأ، با «حساب‌های متفاوت» |

بسته به پروتکل، رد فرق دارد :

- ‏Kerberos (ابزارهایی که مستقیم با پورت 88 حرف می‌زنند) : روی DC، ‏4771 با `Failure Code` ‏0x18. ‏4625 روی هیچ host‌ای ساخته نمی‌شود، چون logon ای روی هیچ host‌ای نبوده.
- ‏NTLM روی یک سرور (SMB، OWA، RDP با NLA) : روی سرور هدف 4625، روی DC ‏4776 با `0xC000006A`. در 4776 آدرس IP نیست؛ فقط نام workstation‌ای که کلاینت فرستاده.
- ‏LDAP bind : بسته به نوع bind، ‏4625 روی DC یا 4771.

کد‌های وضعیت مهم :

| ‏event | کد | معنی | برای spray یعنی |
|---|---|---|---|
| 4771 | 0x18 | ‏KDC_ERR_PREAUTH_FAILED، password غلط | امتحان یک password |
| 4768 | 0x6 | ‏KDC_ERR_C_PRINCIPAL_UNKNOWN، حساب وجود ندارد | ‏user enumeration |
| 4768 | 0x12 | حساب غیرفعال، قفل یا منقضی | مهاجم حساب واقعی را پیدا کرده |
| 4776 | 0xC000006A | ‏password غلط | امتحان یک password |
| 4776 | 0xC0000064 | حساب وجود ندارد | ‏enumeration |

یک spray موفق، آخرش یک موفقیت دارد : 4768 با `0x0` یا 4624، از همان مبدأ، برای یکی از همان حساب‌ها.
این موفقیت مهم‌ترین event کل ماجراست. ‏alert ‏spray بدون پیگیری «کدام حساب موفق شد» نصف کار است.

### 2.5 ‏Kerberoasting

مکانیزم را در BASE-03 بخش 2.5 و 3.6 دیدی.
خلاصه : هر کاربر دامنه می‌تواند برای هر SPN یک service ticket بخواهد. بخشی از ticket با کلید حساب سرویس رمز شده. مهاجم ticket را offline می‌شکند.
هیچ logon ای روی سرویس لازم نیست. فقط یک 4769 روی DC.

حدّ detection روی 4769 :

- ‏4769 در هر دامنه هزاران بار در ساعت ساخته می‌شود. ‏detection روی «4769 برای حساب کاربر» بدون فیلتر بی‌فایده است.
- سیگنال کلاسیک `Ticket Encryption Type` ‏0x17 ‏(RC4) است. چون مهاجم RC4 می‌خواهد، چون سریع‌تر شکسته می‌شود.
- مهاجمی که AES ‏(0x12) بخواهد، از این سیگنال رد می‌شود. ticket ‏AES هم قابل‌شکستن است، فقط کندتر.

تغییر مهم 2026 :
مایکروسافت در چارچوب CVE-2026-20833 ‏(KB5073381) پیش‌فرض KDC را عوض کرد. حساب‌هایی که `msDS-SupportedEncryptionTypes` صریح ندارند، دیگر ticket ‏RC4 نمی‌گیرند.
این را از صفحه‌ی KB چک کردم، ولی خود صفحه‌ها در تاریخ enforcement با هم تناقض دارند (آوریل یا ژوئیه‌ی 2026، بخش 10.4).
نتیجه برای SOC، سه حالت دامنه :

| وضعیت دامنه | ‏Kerberoasting با RC4 چه می‌سازد | ‏rule |
|---|---|---|
| ‏RC4 هنوز مجاز (قبل از update یا با استثنا) | ‏4769 موفق با 0x17 | ‏100300، 100302 |
| حساب سرویس RC4 را صریحاً دارد (`msDS-SupportedEncryptionTypes` شامل بیت 0x4) | ‏4769 موفق با 0x17، حتی در DC به‌روز | ‏100300 |
| ‏AES-only برای آن حساب | ‏4769 **ناموفق** با 0xE ‏(KDC_ERR_ETYPE_NOTSUPP) | ‏102610 |

در DC به‌روز، ‏KDC در log ‏System رویدادهای audit ‏KDCSVC 201 تا 209 می‌نویسد وقتی حسابی یا کلاینتی هنوز به RC4 وابسته است (rule ‏102614).
این رویدادها ابزار مهاجرت‌اند، نه detection مستقیم حمله. ولی فهرست حساب‌هایی که هنوز RC4 دارند، همان فهرست هدف‌های خوب Kerberoasting است.

فیلدهای تازه‌ی 4769 :
طبق Microsoft Learn، ‏Server 2016 به بعد بعد از update تجمعی 14 ژانویه 2025 نسخه‌ی تازه‌ی 4769 را می‌نویسد.
راهنمای RC4 مایکروسافت فیلدهای `Advertized Etypes` (etype‌هایی که کلاینت اعلام کرده)، `Session Encryption Type` و `msDS-SupportedEncryptionTypes` حساب را نام می‌برد.
`Advertized Etypes` برای detection طلاست : کلاینت ویندوزی عادی AES و RC4 را با هم اعلام می‌کند؛ ابزاری که فقط RC4 اعلام کند غیرعادی است.
نام دقیق این فیلدها در Wazuh ‏(`win.eventdata.*`) را چک نکرده‌ام. نمونه‌های این فصل فقط فیلدهای کلاسیک را دارند. در lab خودت event کامل را ببین (بخش 10.4).

‏Targeted Kerberoasting :
اگر مهاجم روی یک کاربر `GenericWrite` داشته باشد، یک SPN به آن اضافه می‌کند، ticket می‌گیرد و SPN را برمی‌دارد.
ردش 5136 روی `servicePrincipalName` آن کاربر است، نه 4738. ‏rule ‏102612.

### 2.6 ‏AS-REP roasting

اگر روی یک حساب `Do not require Kerberos preauthentication` ‏(بیت UAC ‏0x400000، `DONT_REQ_PREAUTH`) روشن باشد، هر کسی می‌تواند بدون دانستن password برایش AS-REP بخواهد و بخشی از آن را offline بشکند.
ردش روی DC : 4768 با `Pre-Authentication Type` برابر 0.
در یک دامنه‌ی سالم تقریباً هیچ حسابی این تنظیم را ندارد. پس هر 4768 با PreAuthType ‏0 ارزش نگاه دارد.

‏BASE-03 rule ‏100301 فقط حالت RC4 را می‌گیرد. ‏rule ‏102615 هر etype را می‌گیرد.
نسخه‌ی هدفمندش : مهاجم با `GenericWrite` این بیت را روشن می‌کند. ردش 4738 است، با `'Don't Require Preauth' - Enabled` در فیلد `UserAccountControl` ‏(rule ‏102616).
یک دام : Wazuh مقدار این فیلد را ممکن است به‌شکل کد پیام (`%%2096` و مانند آن) بگیرد، نه متن. نگاشت دقیق کد را از منبع رسمی پیدا نکردم. rule هر دو را امتحان می‌کند و در بخش 10.4 علامت خورده.

### 2.7 ‏Pass-the-hash

مثال : مهاجم روی WS01 ‏admin محلی شده و hash ‏NT حساب `t0.admin` را از حافظه‌ی LSASS خوانده.
بدون دانستن password، با همان hash به WS02 وصل می‌شود.

چرا ممکن است : ‏NTLM با hash کار می‌کند، نه با password. هر کس hash را داشته باشد، برای NTLM همان صاحب password است.

رد روی سه جا :

| کجا | ‏event | شکل |
|---|---|---|
| ‏host مبدأ، اگر ابزار روی ویندوز اجرا شود | ‏4624 | ‏Logon Type 9 ‏(NewCredentials)، `Logon Process` برابر `seclogo`، `Authentication Package` برابر `Negotiate`، و `TargetOutboundUserName` حساب تزریق‌شده |
| ‏host مبدأ، قبل از آن | ‏Sysmon 10 | دسترسی به `lsass.exe` با access mask مشکوک |
| ‏host مقصد | ‏4624 | ‏Logon Type 3، `Authentication Package` برابر NTLM، ‏`Logon Process` برابر `NtLmSsp` |
| ‏DC | ‏4776 | فقط اگر مقصد برای سنجش، DC را صدا بزند (حساب دامنه) |

حدّ این detection، با صداقت :

- ‏4624 روی مقصد با NTLM عادی هم زیاد است. وصل شدن به share با آدرس IP به‌جای نام، Kerberos را دور می‌زند و NTLM می‌سازد.
- ‏logon type 9 با seclogo را `runas /netonly` هم دقیقاً همین‌طور می‌سازد. ‏event راهی برای جدا کردن این دو ندارد. در بخش 3.6 همین را با چشم خودت می‌بینی.
- ‏Splunk یک detection مشابه را به‌خاطر نویز deprecate کرد (بخش 10.3). ‏Elastic هنوز همین منطق را دارد، با هشدار FP.

پس detection خوب ترکیبی است :
‏«حساب Tier 0 با NTLM روی host ‏Tier 1 یا 2» (rule ‏102621). در محیطی که tiering دارد، این نباید هرگز رخ دهد.
‏«دسترسی به LSASS و چند دقیقه بعد logon type 9» روی همان host.

### 2.8 ‏Pass-the-ticket

همان ایده با Kerberos : مهاجم یک TGT یا service ticket را از حافظه‌ی یک host برمی‌دارد و روی host دیگری استفاده می‌کند.
‏ticket به password نیاز ندارد. تا وقتی معتبر است (پیش‌فرض TGT ‏10 ساعت، تمدید تا 7 روز) کار می‌کند.

رد اصلی روی DC :
‏TGT در 4768 از آدرس A صادر شده. همان حساب، بدون 4768 تازه، از آدرس B ‏4769 می‌گیرد.
روی مقصد : 4624 type 3 با Kerberos، از آدرسی که آن کاربر هرگز از آن کار نمی‌کرده.

چرا این را با یک rule ساده‌ی Wazuh نمی‌شود گرفت :
باید 4768 و 4769 را در یک پنجره‌ی چند ساعته به هم وصل کنی. ‏Wazuh correlation پنجره‌ی بلند و join روی دو فیلد ندارد.
این hunt است، نه rule. ‏query و منطقش در بخش 3.7 است.

یک حالت ساده‌تر که rule دارد : ticket برای کلاینتی در segment ای صادر شود که هرگز نباید با DC حرف بزند (rule ‏102611).

### 2.9 ‏DCSync

مکانیزم را در BASE-03 بخش 3.7 دیدی : مهاجم با حق replication، خودش را DC جا می‌زند و hash‌ها را می‌کشد.
‏rule ‏100303 ‏(4662 با GUID ‏replication) آن‌جا نوشته شد.

دو چیز تازه در این فصل :

اول، رد شبکه.
‏DCSync یعنی فراخوانی `DRSGetNCChanges` روی interface ‏DRSUAPI. در Zeek، ‏`dce_rpc.log` ‏endpoint ‏`drsuapi` و operation ‏`DRSGetNCChanges` را نشان می‌دهد.
بین دو DC عادی است. از یک workstation یا از 10.10.99.5 هرگز.
در lab ما یک DC داریم، پس هر `DRSGetNCChanges` از هر آدرسی غیر از 10.10.10.10 مشکوک است (Suricata ‏1130060).

دوم، **DCSync backdoor**.
مهاجمی که یک بار Domain Admin شده، به یک حساب کم‌سروصدا حق replication روی ریشه‌ی دامنه می‌دهد.
بعد از reset همه‌ی password‌های admin، آن حساب هنوز می‌تواند هر وقت خواست DCSync کند.
ردش 5136 روی object ‏`domainDNS` با `nTSecurityDescriptor` تازه که GUID‌های replication را دارد (rule ‏102630).
یک دام : مقدار تازه‌ی `nTSecurityDescriptor` کل SDDL است، با ACE‌های قبلی. هر تغییر ACL ریشه، حتی بی‌ربط، GUID‌های replication موجود را در مقدار دارد. پس 102630 یعنی «ACL ریشه عوض شد»؛ تأیید یعنی مقایسه‌ی مقدار قدیم و جدید (5136 برای حذف مقدار قدیم با `%%14675` و افزودن مقدار جدید با `%%14674`).

### 2.10 ‏Golden ticket و silver ticket

‏golden ticket : مهاجم hash ‏`krbtgt` را دارد (معمولاً از DCSync). خودش یک TGT می‌سازد، برای هر حسابی، با هر گروهی، با هر طول عمری.
‏KDC آن TGT را قبول می‌کند، چون با کلید خودش امضا شده.

‏silver ticket : مهاجم hash یک حساب سرویس یا computer را دارد. خودش service ticket آن سرویس را می‌سازد.
این ticket اصلاً از KDC رد نمی‌شود. مستقیم به سرویس داده می‌شود.

رد هر کدام :

| ‏signal | ‏golden | ‏silver | توضیح |
|---|---|---|---|
| ‏4769 بدون 4768 قبلی برای همان حساب و آدرس | بله | – | مهاجم TGT را نگرفته، ساخته. ولی 4768 ممکن است بیرون از بازه‌ی جستجو باشد |
| ‏4769 روی DC | بله | **نه** | ‏silver روی DC هیچ ردی ندارد |
| ‏4624 روی مقصد بدون 4769 روی DC | – | بله | کار hunt، نه rule |
| ‏4769 با `0x1F` بعد از دو reset ‏krbtgt | بله | – | rule ‏102613 |
| رویدادهای PAC روی KDC ‏(System، 37 و 38) | احتمالاً | – | از منبع vendor، نه مایکروسافت (بخش 10.4) |
| نام حساب یا دامنه‌ی ناجور در 4624 | گاهی | گاهی | ابزارهای قدیمی رد داشتند؛ ابزارهای امروزی کمتر |
| ‏etype ‏RC4 در دامنه‌ی AES | گاهی | گاهی | ابزار با hash ‏NT ‏(RC4) می‌سازد اگر کلید AES را نداشته باشد |

حرف صادقانه :
detection مستقیم golden ticket در log ویندوز ضعیف است. ‏MITRE در DET0144 همین سیگنال‌های ضعیف را کنار هم می‌گذارد. ‏Palo Alto هم می‌گوید «4769 بدون 4768» فقط مهاجم بی‌دقت را می‌گیرد.
detection قوی‌تر، **قدم قبلی** است : DCSync، یا دسترسی به ntds.dit. اگر آن را گرفتی، golden ticket را فرض کن.

پاک‌سازی : دو بار reset ‏`krbtgt`.
چون DC هم کلید فعلی و هم کلید قبلی krbtgt را می‌پذیرد، یک reset کافی نیست.
بین دو reset باید زمان replication به همه‌ی DC‌ها و بیشینه‌ی عمر TGT ‏(پیش‌فرض 10 ساعت) بگذرد، وگرنه کاربران عادی هم ticket نامعتبر پیدا می‌کنند.
در lab تک‌DC، چند ثانیه کافی است. در INC-2027-006 دو reset با فاصله‌ی یک روز انجام شد (14:30 روز 9 و 14:45 روز 10 فوریه).

### 2.11 ‏AdminSDHolder

‏AdminSDHolder یک object در `CN=System` است. ‏ACL آن «الگو»ی حساب‌ها و گروه‌های محافظت‌شده است (Domain Admins، Administrators، Account Operators و بقیه).
‏SDProp به‌طور پیش‌فرض هر 60 دقیقه روی DC دارای نقش PDC اجرا می‌شود و ACL همه‌ی object‌های محافظت‌شده را با ACL ‏AdminSDHolder یکی می‌کند.
(فاصله با مقدار registry ‏`AdminSDProtectFrequency` بین 60 تا 7200 ثانیه قابل تغییر است. منبع : Microsoft Learn، Appendix C.)

سوءاستفاده : مهاجم Domain Admin یک ACE مثل `GenericAll` برای حساب خودش روی AdminSDHolder می‌گذارد.
حداکثر یک ساعت بعد، آن حساب روی همه‌ی گروه‌ها و حساب‌های ممتاز کنترل کامل دارد.
اگر admin‌ها آن ACE را از روی `Domain Admins` پاک کنند، ‏SDProp ساعت بعد دوباره برش می‌گرداند.

ردها :

- ‏5136 روی `CN=AdminSDHolder,CN=System,...` با `nTSecurityDescriptor`. نادر و بسیار مهم (rule ‏102640).
- ‏4780 روی PDC وقتی SDProp ‏ACL یک حساب را عوض می‌کند. بعد از هر تغییر عضویت گروه‌های محافظت‌شده هم عادی است. فقط زمان می‌دهد (rule ‏102642، سطح 3).
- ‏5136 روی `dSHeuristics`. این attribute، بین چیزهای دیگر، تعیین می‌کند کدام گروه‌های operator از SDProp بیرون بمانند (rule ‏102641).

### 2.12 ‏GPO abuse

‏GPO دو بخش دارد : object ‏`groupPolicyContainer` در AD زیر `CN=Policies,CN=System`، و پوشه‌ی فایل‌ها در SYSVOL.
مهاجمی که روی یک GPO حق نوشتن داشته باشد، روی همه‌ی کامپیوترهای OU لینک‌شده کد اجرا می‌کند.
رایج‌ترین شکل : یک immediate scheduled task از نوع Group Policy Preferences.

ردها :

| لایه | ‏event | چه می‌گوید |
|---|---|---|
| ‏AD | ‏5136 روی `groupPolicyContainer`، attribute ‏`gPCMachineExtensionNames` | ‏GPO حالا CSE ‏Scheduled Tasks را دارد (GUID ‏`AADCED64-746C-4633-A97C-D61349046527`) |
| ‏AD | ‏5136 روی `versionNumber` | ‏GPO ویرایش شد |
| ‏AD | ‏5136 روی `gPLink` یک OU | ‏GPO لینک شد |
| ‏SYSVOL | ‏FIM : `...\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml` | خود task، با command |
| ‏endpoint | ‏4698 و Sysmon 1 | ‏task روی host ساخته و اجرا شد |

نگاشت GUID به CSE ‏Scheduled Tasks را از مستندات رسمی (MS-GPPREF) تأیید نکردم. ‏Elastic در rule خودش همین دو GUID را کنار هم برای همین هدف استفاده می‌کند (بخش 10.3).
5136 فقط می‌گوید «GPO عوض شد». ‏FIM روی SYSVOL می‌گوید **چه** چیزی عوض شد. هر دو را با هم بخواه.

### 2.13 ‏Technique‌ها در ATT&CK v20.1

‏ATT&CK فعلی v20.1 است (v20 در 13 اکتبر 2026 منتشر شد؛ بخش 10.3). ‏ID‌ها و tactic‌ها با جدول BASE-03 بخش 2.13 یکی است.
در v19، ‏Defense Evasion به Stealth ‏(TA0005) و Defense Impairment ‏(TA0112) تقسیم شد.

| ‏Technique | ‏ID | ‏rule این فصل |
|---|---|---|
| ‏Password Spraying | T1110.003 | ‏102601، 102603 |
| ‏Account Discovery: Domain Account | T1087.002 | 102605 |
| ‏Kerberoasting | T1558.003 | ‏100300 ‏(BASE-03)، 102610، 102612 |
| ‏AS-REP Roasting | T1558.004 | ‏100301، 102615، 102616 |
| ‏Golden Ticket | T1558.001 | ‏102613، 102619 |
| ‏Silver Ticket | T1558.002 | ‏hunt بخش 3.9 |
| ‏Pass the Hash | T1550.002 | ‏102620، 102621 |
| ‏Pass the Ticket | T1550.003 | ‏hunt بخش 3.7، 102611 |
| ‏LSASS Memory | T1003.001 | ‏102622، 102623 |
| ‏DCSync | T1003.006 | ‏100303، 102630، Suricata ‏1130060 |
| ‏Account Manipulation | T1098 | ‏102640، 102641 |
| ‏Additional Local or Domain Groups | T1098.007 | ‏100304، 102660 |
| ‏Windows File and Directory Permissions Modification | T1222.001 | ‏102630، 102640 |
| ‏Group Policy Modification | T1484.001 | ‏102650 تا 102653 |
| ‏Scheduled Task | T1053.005 | 102651 |
| ‏Valid Accounts: Domain Accounts | T1078.002 | ‏102611، 102664، 102665 |
| ‏Service Execution | T1569.002 | ‏102661 تا 102663، 102666 |
| ‏Windows Service | T1543.003 | ‏102661، 102666 |
| ‏SMB/Windows Admin Shares | T1021.002 | ‏102662، Suricata ‏1130061 |

## 3. SOC in Action

### 3.1 ‏Topology و قاعده‌ی شبیه‌سازی

فقط ماشین‌هایی که این فصل استفاده می‌کند :

```mermaid
flowchart LR
  ATK["Kali<br/>10.10.99.5"] --- MT["MikroTik<br/>10.10.99.1 / 10.10.10.1"]
  MT --- LAN["LAN 10.10.10.0/24"]
  LAN --- DC["DC01 10.10.10.10<br/>agent 001، group domain_controllers"]
  LAN --- W1["WS01 10.10.10.21<br/>agent 002"]
  LAN --- W2["WS02 10.10.10.22<br/>agent 004"]
  LAN --- WZ["wazuh 10.10.10.50"]
  LAN -. "mirror" .-> SO["so01 10.10.10.60<br/>Zeek، Suricata"]
```

قاعده‌ی شبیه‌سازی در این فصل :
هدف تو تولید telemetry است، نه تمرین حمله.
برای هر تکنیک، تست منتشرشده‌ی Atomic Red Team با همان technique ID را از کپی offline روی WS01 اجرا می‌کنی (مثل L2-03)، یا یک کار مدیریتی معادل که همان event را می‌سازد.
شماره‌ی دقیق تست‌ها با زمان عوض می‌شود. قبل از اجرا همیشه :

```powershell
# WS01، PowerShell، کپی offline ‏Atomic Red Team (L2-03)
Import-Module Invoke-AtomicRedTeam
Invoke-AtomicTest T1558.003 -ShowDetailsBrief
Invoke-AtomicTest T1558.003 -TestNumbers <n> -CheckPrereqs
```

پارامترها : ‏`-ShowDetailsBrief` فقط فهرست تست‌ها را نشان می‌دهد و چیزی اجرا نمی‌کند. ‏`-CheckPrereqs` پیش‌نیازها را چک می‌کند. بعد از هر تست، ‏`-Cleanup` را اجرا کن.
تأیید : هر تست یک خط در Sysmon 1 روی WS01 می‌سازد. زمانش را در دفترچه‌ی lab بنویس، تا event‌های DC را به آن وصل کنی.

> ‏**آنچه عمداً نیامده** : خط فرمان ابزارهای استخراج credential، ساختن ticket جعلی و replication از راه دور. دلیل : برای تشخیص لازم نیستند، و تست‌های منتشرشده‌ی Atomic Red Team همین telemetry را با مستندات خودشان می‌سازند. به‌جایش event‌های دقیق هر مرحله و rule آن آمده.

قبل از شروع :

```bash
# Proxmox host، root
/root/L1-03/L1-03-pve-snapshots.sh shutdown-all
/root/L1-03/L1-03-pve-snapshots.sh snapshot pre_L206lab_20270208 "L2-06 before AD attack simulations"
/root/L1-03/L1-03-pve-snapshots.sh start-all
```

تأیید : `L1-03-pve-snapshots.sh list pre_L206lab_20270208` باید 9 از 9 VM را نشان دهد.

### 3.2 آماده کردن telemetry

قبل از هر شبیه‌سازی، مطمئن شو event‌ها تولید و جمع می‌شوند. بدون این گام، هر «alert نیامد» بی‌معنی است.

#### گام 1 : audit و SACL روی DC01

```powershell
# DC01، PowerShell elevated، پوشه‌ی فایل‌های فصل
.\L2-06-Set-L206AuditAdditions.ps1 -VerifyOnly
.\L2-06-Set-L206AuditAdditions.ps1 -AddSacls
```

اسکریپت سه subcategory را روشن می‌کند (4697، 4698، 4688 با command line) و پنج audit ACE می‌گذارد تا 5136 برای SPN، AdminSDHolder، ACL ریشه، ‏gPLink و object‌های GPO ساخته شود.
قبل از نوشتن SACL، ‏GUID ‏attribute‌ها را از schema زنده می‌خواند و اگر با مقدار مورد انتظار نخواند، متوقف می‌شود.
خود نوشتن SACL یک تغییر `nTSecurityDescriptor` است. پس اولین تست مثبت rule‌های 102630 و 102640 همین الان رخ می‌دهد. در ticket به‌عنوان change ثبتش کن.

نمونه‌ی خروجی `-VerifyOnly` بعد از اجرا :

```text
=== Subcategories ===
Security System Extension      Success                4697
Other Object Access Events     Success                4698, 4702
Process Creation               Success                4688
Logon                          Success and Failure    4624, 4625, 4648
User Account Management        Success and Failure    4723-4725, 4738, 4780
Directory Service Changes      Success                5136
Directory Service Access       Success and Failure    4662
Command line in 4688 (ProcessCreationIncludeCmdLine_Enabled) = 1 (want 1)

=== Schema GUIDs (live schema vs expected) ===
servicePrincipalName   f3a64788-5306-11d1-a9c5-0000f80367c1  OK
gPLink                 f30e3bbe-9ff0-11d1-b603-0000f80367c1  OK
user                   bf967aba-0de6-11d0-a285-00aa003049e2  OK
groupPolicyContainer   f30e3bc2-9ff0-11d1-b603-0000f80367c1  OK
```

#### گام 2 : یک مشکل در config ‏agent ‏BASE-03

در `BASE-03-wazuh-agent-dc.xml` شاخه‌ی 4662 داخل `Event/System[...]` نوشته شده و `EventData` را تست می‌کند. ‏EventData فرزند System نیست.
از آن مهم‌تر، موتور XPath ‏Event Log ویندوز فقط زیرمجموعه‌ای از XPath 1.0 را دارد و `contains()` در آن نیست.
پس آن شاخه یا هرگز match نمی‌شود، یا کل query رد می‌شود.
اگر کل query رد می‌شد، ‏canary ‏Security روی DC01 در L1-03 شکست می‌خورد. شکست نخورد، پس حالت اول محتمل‌تر است : ‏DCSync‏ 4662 احتمالاً هیچ‌وقت به Wazuh نرسیده و rule ‏100303 کور بوده.
این را با یک تست ساده روی DC01 ثابت کن :

```powershell
# DC01، PowerShell elevated
$q = "*[System[(EventID=4662)] and EventData[Data[@Name='AccessMask']='0x100']]"
Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 5 | Select-Object TimeCreated, Id, RecordId
```

تأیید : اگر خطای «query is invalid» نیامد، این شکل XPath روی این build معتبر است.
راه‌حل `L2-06-wazuh-agent-dc.xml` است : 4662 فقط وقتی `AccessMask` برابر 0x100 ‏(Control Access) باشد فرستاده می‌شود. ‏DCSync همیشه با Control Access است، و حجم اصلی 4662 (خواندن، 0x10) حذف می‌شود.

```bash
# Wazuh manager 10.10.10.50، root
cp /root/L2-06/L2-06-wazuh-agent-dc.xml /tmp/dc.conf
/var/ossec/bin/verify-agent-conf -f /tmp/dc.conf
cp /var/ossec/etc/shared/domain_controllers/agent.conf /var/ossec/etc/shared/domain_controllers/agent.conf.bak-$(date +%F)
install -m 660 -o wazuh -g wazuh /tmp/dc.conf /var/ossec/etc/shared/domain_controllers/agent.conf
```

تأیید : بعد از چند دقیقه، روی DC01 در `C:\Program Files (x86)\ossec-agent\shared\agent.conf` نسخه‌ی تازه هست، و در Wazuh یک FIM event برای پوشه‌ی Policies در اولین scan می‌آید.

#### گام 3 : Sysmon برای LSASS روی DC01

‏R-07 حادثه‌ی INC-2027-006 می‌گوید ProcessAccess برای `lsass.exe` روی DC01 جمع نمی‌شد.
`L2-06-sysmon-lsass-fragment.xml` را در `sysmonconfig.xml` روی share ادغام کن و manifest را به‌روز کن (L1-03 بخش 3.10). جزئیات ادغام در کامنت فایل است.

```powershell
# DC01، PowerShell elevated، بعد از اعمال config تازه
Sysmon64.exe -c | Select-String -Pattern 'ProcessAccess' -Context 0,3
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[(EventID=10)]]" -MaxEvents 3
```

تأیید : خروجی اول rule ‏ProcessAccess با `lsass.exe` را نشان می‌دهد. اگر دومی خالی است، هنوز چیزی lsass را با access غیر 0x1000 باز نکرده؛ تست مثبت در بخش 3.6 است.

#### گام 4 : rule‌ها و list‌ها روی manager

```bash
# Wazuh manager 10.10.10.50، root، فایل‌های فصل در /root/L2-06
mkdir -p /var/ossec/etc/lists/l206
for f in priv-groups service-accounts service-sources tier0-accounts; do
  cp /root/L2-06/L2-06-list-$f /var/ossec/etc/lists/l206/l206-$f
done
sed -i 's/\r$//' /var/ossec/etc/lists/l206/*
chown -R wazuh:wazuh /var/ossec/etc/lists/l206
# چهار خط <list> را داخل بلوک <ruleset> موجود ossec.conf اضافه کن (روش L1-06 و L2-01)
cp /root/L2-06/L2-06-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L2-06-wazuh-rules.xml && chmod 660 /var/ossec/etc/rules/L2-06-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

پارامترها : ‏`sed` پایان خط ویندوزی را برمی‌دارد؛ CDB با `\r` در کلید match نمی‌شود. ‏`wazuh-analysisd -t` قبل از restart فایل را تست می‌کند.
وابستگی : rule ‏102661 به 101723 ‏(L1-07) وصل است. اگر L1-07 نصب نیست، 101723 را از `<if_sid>` بردار، وگرنه analysisd فایل را بار نمی‌کند.

list‌ها را دستی ننویس. از خود AD بساز :

```powershell
# DC01 یا WS02 با RSAT، PowerShell با هر کاربر دامنه
.\L2-06-Get-ADAttackSurface.ps1 -OutDir C:\Temp\l206-out
```

نمونه‌ی خروجی، کوتاه‌شده :

```text
Privileged groups : 11
Name                        Value
----                        -----
IT-Admins                   nested into Domain Admins
...
Tier 0 accounts   : 3
Administrator               member of Domain Admins (any depth)
svc-sql                     control right (GenericAll) over IT-Admins
t0.admin                    member of Domain Admins (any depth)

Type                 Object        Principal       Detail
----                 ------        ---------       ------
ControlOverPrivGroup IT-Admins     CORP\svc-sql    GenericAll
Kerberoastable       svc-sql       -               enabled=True; etypes=28 (RC4 ALLOWED on the account); ...
ASREPRoastable       svc-legacy    -               enabled=True
```

چه چیزی مهم است : `svc-sql` در Tier 0 آمده، با این‌که عضو هیچ گروه ممتازی نیست. دلیلش ACE ‏GenericAll روی IT-Admins است. همین یک خط، نقطه‌ی کور INC-2027-006 بود.
‏`etypes=28` یعنی 0x1C : همان تنظیمی که گام 5 روی حساب گذاشته.

#### گام 5 : وضعیت lab

```powershell
# DC01، PowerShell elevated
.\L2-06-Set-L206LabState.ps1 -Prepare -IUnderstandThisIsLabOnly
```

این اسکریپت به `svc-sql` تنظیم صریح RC4 می‌دهد، حساب آزمایشی `l206.test` و honeytoken ‏`svc-backup-old` را می‌سازد. دلیل هر کدام در کامنت فایل است.
تأیید : `Get-ADUser svc-sql -Properties msDS-SupportedEncryptionTypes` مقدار 28 می‌دهد.

#### گام 6 : تست مثبت rule‌ها با logtest

```bash
# Wazuh manager، bash
WAZUH_API_USER=wazuh-wui WAZUH_API_PASS='<از vault SOC-LAB>' bash /root/L2-06/L2-06-test-rules.sh /root/L2-06/L2-06-sample-events.jsonl
```

نمونه‌ی خروجی مورد انتظار، کوتاه‌شده :

```text
PASS T01  expect 102601  got 102601  level 10
PASS T04  expect 102611  got 102611  level 10
PASS T05  expect 100300  got 100300  level 12
PASS T19  expect 102660  got 102660  level 14
FAIL T20  expect 102664  got 102100  level 14  INC-2027-006 A7: svc-sql network logon ...
PASS T22  expect 102662  got 102662  level 15
fails: 1
```

‏T05 عمداً 100300 را انتظار دارد، نه 102611 : هر دو فرزند 60103 هستند و فایل BASE-03 زودتر بار می‌شود. یک event فقط یک alert نهایی دارد.
‏FAIL ‏T20 یک مثال ساختگی از shadowing است : اگر `svc-sql` در list ‏`l201-contained-accounts` ‏(L2-01) باشد، ‏102100 زودتر می‌خورد. این باگ نیست، تصمیم است : حساب contained مهم‌تر است. در خروجی واقعی تو، هر FAIL را همین‌طور بخوان.

### 3.3 ‏Password spraying و user enumeration

حمله : یک password روی خیلی از حساب‌ها، و قبلش حدس نام‌ها.
شبیه‌سازی : ‏`Invoke-AtomicTest T1110.003 -ShowDetailsBrief` روی WS01، با list کاربران `BASE-04-spray-users.txt` و حساب‌های BASE-04-Setup-SprayLab.ps1. برای دیدن هر دو پروتکل، یک تست مبتنی بر Kerberos و یک تست مبتنی بر SMB انتخاب کن.
زمان در این فصل : 07:58 ‏enumeration، 08:05 ‏spray با Kerberos، 08:12 ‏spray با NTLM.

‏Telemetry روی DC01، یکی از ده 4771 :

```text
Log Name: Security   Host: DC01   2027-02-08T08:05:11.204Z   Event ID: 4771   Audit Failure
Kerberos pre-authentication failed.
Account Information:   Account Name: user3   Security ID: S-1-0-0
Service Information:   Service Name: krbtgt/CORP.INTERNAL
Network Information:   Client Address: ::ffff:10.10.99.5   Client Port: 50110
Additional Information: Ticket Options: 0x40810010   Failure Code: 0x18   Pre-Authentication Type: 2
```

| فیلد | مقدار | عادی یا مشکوک |
|---|---|---|
| ‏`Failure Code` | 0x18 | ‏password غلط. به‌تنهایی عادی |
| ‏`Client Address` | ‏`::ffff:10.10.99.5` | ‏segment مهاجم. مشکوک |
| ‏`Account Name` | ده نام متفاوت در 5 دقیقه | شکل spray |
| ‏`Pre-Authentication Type` | 2 | ‏encrypted timestamp؛ عادی |

‏Wazuh : ‏102600 برای هر event ‏(سطح 3)، و 102601 بعد از دهمین حساب متفاوت از یک IP ‏(سطح 10).
برای NTLM : ‏102602 و 102603، با گروه‌بندی روی `workstation`. برای enumeration : ‏102604 و 102605.

‏query در Wazuh، ‏Threat Hunting :

```text
agent.name:DC01 and data.win.system.eventID:(4771 or 4776 or 4768) and data.win.eventdata.status:(0x18 or 0xc000006a or 0x6)
```

تأیید TP : بعد از spray، آیا همان مبدأ یک موفقیت دارد؟

```text
data.win.system.eventID:(4768 or 4624) and data.win.eventdata.status:0x0 and data.win.eventdata.ipAddress:*10.10.99.5
```

اگر بله، آن حساب لو رفته و PB-01 ‏(L2-01) شروع می‌شود.

‏FP‌های شناخته‌شده :

| ‏rule | ‏FP | چطور جدا کنی |
|---|---|---|
| 102601 | ‏RDS یا Citrix بعد از تغییر policy password | مبدأ یک سرور شناخته‌شده است و نام‌ها کاربران واقعی همان سرورند |
| 102601 | ‏NAT جلوی چند کلاینت | چند workstation پشت یک IP؛ در Zeek ‏kerberos.log ‏client‌ها را ببین |
| 102603 | ‏gateway ایمیل یا VPN که با NTLM می‌سنجد | ‏workstation ثابت و شناخته‌شده |
| 102605 | اسکریپت قدیمی با list کاربران حذف‌شده | یک مبدأ ثابت، هر روز همان ساعت |

### 3.4 ‏Kerberoasting

حمله : گرفتن service ticket برای حساب‌های SPN‌دار و شکستن offline.
شبیه‌سازی : ‏`Invoke-AtomicTest T1558.003` روی WS01 با یک کاربر عادی. ‏BASE-03 بخش 3.6 نسخه‌ی کامل‌تر را از Kali نشان داد.
زمان : 09:05، ‏RC4 برای `svc-sql`.

‏telemetry ‏RC4 همان است که در BASE-03 بخش 3.6 خط به خط خواندی (4769، `Ticket Encryption Type` ‏0x17). ‏rule ‏100300.

حالا دو حالت تازه :

**حالت AES-only.**
ساعت 09:31 ‏`t0.admin` یک SPN آزمایشی به `it.admin` اضافه می‌کند (کار مدیریتی، نه حمله) :

```powershell
# DC01، PowerShell as CORP\t0.admin
Set-ADUser it.admin -ServicePrincipalNames @{Add='HTTP/l206-test.corp.internal'}
```

این خودش 5136 می‌سازد :

```text
Event ID: 5136   Host: DC01   2027-02-08T09:31:17.402Z
Subject:   Account Name: t0.admin   Logon ID: 0x1C4A2F
Object:    DN: CN=it.admin,OU=AdminAccounts,DC=corp,DC=internal   Class: user
Attribute: LDAP Display Name: servicePrincipalName   Value: HTTP/l206-test.corp.internal
Operation: Type: Value Added
```

‏rule ‏102612 سطح 12. ‏`Value Added` در داده‌ی خام `%%14674` است.
بعد، یک تست roasting که RC4 می‌خواهد، برای `it.admin`. ‏`it.admin` تنظیم صریح ندارد، پس DC به‌روز RC4 نمی‌دهد :

```text
Event ID: 4769   Host: DC01   2027-02-08T09:33:40.215Z   Audit Failure
Account Name: l206.test@CORP.INTERNAL   Service Name: it.admin
Client Address: ::ffff:10.10.99.5   Ticket Encryption Type: 0xFFFFFFFF   Failure Code: 0xE
```

| فیلد | مقدار | یعنی |
|---|---|---|
| ‏`Failure Code` | 0xE | ‏KDC_ERR_ETYPE_NOTSUPP. کلاینت فقط etype‌ای خواسته که حساب ندارد |
| ‏`Ticket Encryption Type` | 0xFFFFFFFF | ‏ticket صادر نشد |
| ‏`Service Name` | it.admin | ‏SPN‌ای که دو دقیقه پیش اضافه شد |

‏rule ‏102610. ترکیب 102612 و دو دقیقه بعد 102610 روی همان حساب، شکل targeted Kerberoasting است.
یک نکته‌ی میدانی : در دامنه‌ی AES-only، Kerberoasting «ناموفق» هنوز یعنی مهاجم داخل است و credential یک کاربر را دارد. ‏alert را به‌خاطر «ticket نگرفت» نبند.

**تأیید TP** برای هر 4769 مشکوک :

1. ‏`serviceName` یک user است یا computer؟ (پایان با `$`)
2. ‏`targetUserName` کار مشروعی با آن سرویس دارد؟
3. مبدأ کجاست؟ ‏workstation همان کاربر یا جای دیگر؟
4. همان مبدأ در همان دقیقه برای SPN‌های دیگر هم ticket گرفته؟ (rule ‏100302)
5. ‏Sysmon 1 روی مبدأ در همان ثانیه چه process‌ای را نشان می‌دهد؟

‏FP‌ها :

| ‏rule | ‏FP | چطور جدا کنی |
|---|---|---|
| 100300 | برنامه یا appliance قدیمی که فقط RC4 دارد | همیشه از یک host و برای یک SPN؛ رویدادهای KDCSVC 20x نامش را می‌دهند |
| 100300 | اسکنر امنیتی مجاز | ‏change ثبت‌شده، مبدأ شناخته‌شده |
| 102610 | کلاینت قدیمی بعد از enforcement | همان؛ مبدأ ثابت، و KDCSVC 20x |
| 102612 | نصب سرویس با حساب دامنه | ‏change ticket؛ ‏SPN با نام سرور واقعی |

### 3.5 ‏AS-REP roasting

حمله : گرفتن AS-REP برای حسابی که pre-authentication ندارد.
شبیه‌سازی : ‏`Invoke-AtomicTest T1558.004` روی WS01. هدف lab : ‏`svc-legacy` ‏(BASE-03).
زمان : 09:40.

```text
Event ID: 4768   Host: DC01   2027-02-08T09:40:55.118Z   Audit Success
Account Name: svc-legacy   Service Name: krbtgt   Client Address: ::ffff:10.10.99.5
Ticket Options: 0x50800000   Result Code: 0x0   Ticket Encryption Type: 0x12   Pre-Authentication Type: 0
```

‏`Pre-Authentication Type: 0` یعنی KDC بدون اثبات هویت TGT داد. همین کافی است.
‏etype اینجا 0x12 ‏(AES) است چون `svc-legacy` تنظیم صریح RC4 ندارد. اگر DC تو هنوز RC4 بدهد، 0x17 می‌بینی و 100301 ‏(BASE-03) می‌خورد. در غیر این صورت 102615.
بعد، نسخه‌ی هدفمند با یک کار مدیریتی :

```powershell
# DC01، PowerShell as CORP\t0.admin
Set-ADAccountControl -Identity l206.test -DoesNotRequirePreAuth $true
```

‏4738 روی DC01 ساعت 09:44:02 با `'Don't Require Preauth' - Enabled` ‏(rule ‏102616).
تأیید TP : چه کسی 4738 را ساخت؟ ‏change ثبت‌شده هست؟ اگر نه، فوراً بیت را خاموش و password حساب را عوض کن؛ ‏AS-REP شاید همین الان گرفته شده.

‏FP : برنامه‌های قدیمی UNIX یا Java که به این تنظیم وابسته‌اند. باید استثنای مکتوب با مالک داشته باشند.

### 3.6 ‏Pass-the-hash و دسترسی به LSASS

حمله : خواندن hash از حافظه‌ی LSASS و استفاده از آن با NTLM.
این بخش سه تکه دارد، و یکی از آن‌ها یک درس مهم است.

**تکه‌ی 1 : دسترسی به LSASS.**
شبیه‌سازی : یک تست T1003.001 در Atomic Red Team که از روش comsvcs.dll ‏MiniDump استفاده می‌کند، روی WS01 با `it.admin`. ‏Defender ممکن است جلویش را بگیرد. آن block ‏(Defender event 1116) خودش یک detection معتبر است. ‏Defender را برای دیدن Sysmon خاموش نکن. ‏Sysmon 10 قبل از block ثبت می‌شود یا نه را مطمئن نیستم (بخش 10.4).
فایل dump اگر ساخته شد، حاوی credential واقعی lab است : بعد از تست با `-Cleanup` پاکش کن و snapshot را برگردان.

```text
Microsoft-Windows-Sysmon/Operational   Event ID: 10   Host: WS01   2027-02-08T10:05:12.412Z
SourceImage:   C:\Windows\System32\rundll32.exe       SourceProcessId: 6120
TargetImage:   C:\Windows\system32\lsass.exe          TargetProcessId: 812
GrantedAccess: 0x1fffff
CallTrace:     ...ntdll.dll+9d4c4|...KERNELBASE.dll+2c13e|...dbgcore.DLL+6d7f|...comsvcs.dll+3b2e1
SourceUser:    CORP\it.admin
```

| فیلد | یعنی | عادی یا مشکوک |
|---|---|---|
| ‏`SourceImage` | ‏rundll32 | ‏rundll32 هیچ دلیل عادی برای باز کردن lsass ندارد |
| ‏`GrantedAccess` | ‏0x1fffff، دسترسی کامل | مشکوک. ‏0x1000 عادی است |
| ‏`CallTrace` | ‏dbgcore و comsvcs | امضای MiniDumpWriteDump از راه comsvcs |

‏rule ‏102622 ‏(سطح 12) و روی DC ‏102623 ‏(سطح 14).

**تکه‌ی 2 : همان event از دو کار متفاوت.**
روی WS01 با `it.admin` این کار مدیریتی کاملاً مشروع را انجام بده :

```cmd
:: WS01، cmd as CORP\it.admin
runas /netonly /user:CORP\t0.admin cmd.exe
:: در پنجره‌ی تازه :
dir \\10.10.10.22\c$
```

روی WS01 :

```text
Event ID: 4624   Host: WS01   2027-02-08T10:15:33.871Z
Subject:      Account Name: it.admin   Logon ID: 0x3E1D2A
Logon Type:   9
New Logon:    Account Name: it.admin   Logon ID: 0x4A77B1
Network Account Name: t0.admin   Network Account Domain: CORP
Process:      C:\Windows\System32\svchost.exe
Logon Process: seclogo   Authentication Package: Negotiate
```

روی WS02 سه ثانیه بعد :

```text
Event ID: 4624   Host: WS02   2027-02-08T10:15:36.104Z
Logon Type: 3   Account Name: t0.admin   Logon ID: 0x2B91C3
Logon Process: NtLmSsp   Authentication Package: NTLM   Package Name (NTLM only): NTLM V2
Workstation Name: WS01   Source Network Address: 10.10.10.21
```

‏rule‌های 102620 و 102621 هر دو می‌خورند.
این دقیقاً شکل pass-the-hash است، ولی یک password واقعی تایپ شد.
‏`Network Account Name` در 4624 نوع 9 فقط هویت تزریق‌شده را نشان می‌دهد؛ این‌که با password بود یا hash، در event نیست.
و چرا NTLM؟ چون `\\10.10.10.22` آدرس IP است. ‏Kerberos به نام و SPN نیاز دارد. با `\\WS02` همان کار Kerberos می‌ساخت.

درس : این دو rule را بدون context بسته نکن و بدون context هم escalate نکن. تأیید با این‌ها است :

1. چند دقیقه قبل روی همان host ‏Sysmon 10 به lsass هست؟
2. ‏process‌ای که logon type 9 را ساخت چه بود؟ (Sysmon 1 در همان ثانیه، و `ProcessName` در 4624)
3. صاحب `SubjectUserName` تأیید می‌کند `runas /netonly` زده؟
4. حساب Tier 0 اصلاً چرا روی WS02 است؟ در محیط tiered جواب درست وجود ندارد.

**تکه‌ی 3 : استفاده از hash از بیرون.**
‏Atomic Red Team برای T1550.002 تست دارد. اگر استفاده از hash از Kali انجام شود، روی WS02 همان 4624 نوع 3 با NTLM می‌آید، با `Source Network Address` برابر 10.10.99.5 و `Workstation Name` که ابزار انتخاب کرده. روی WS01 هیچ چیز نیست.

‏FP‌ها :

| ‏rule | ‏FP | چطور جدا کنی |
|---|---|---|
| 102620 | ‏`runas /netonly` توسط admin | تأیید کاربر، نبودن Sysmon 10 قبلش |
| 102620 | ابزارهای مانیتورینگ و backup با NewCredentials | ‏process ثابت، هر روز |
| 102621 | دسترسی با IP به‌جای نام | ‏`Workstation Name` یک host مدیریتی Tier 0 است |
| 102622 | ‏EDR، AV، backup، Task Manager «Create dump file» | ‏SourceImage امضاشده و ثابت؛ برای Task Manager تأیید admin |

### 3.7 ‏Pass-the-ticket

حمله : برداشتن ticket ‏Kerberos از یک host و استفاده روی host دیگر.
شبیه‌سازی : ‏`Invoke-AtomicTest T1550.003 -ShowDetailsBrief`. تست‌ها ticket را export و در session دیگری import می‌کنند. در lab ما، ساده‌ترین شکل قابل‌مشاهده «ticket روی host بیرون دامنه» است : هر ابزار Kerberos روی Kali که با حساب `l206.test` ticket بگیرد و share ‏SYSVOL روی DC01 را بخواند.
زمان : 10:40.

روی DC01 :

```text
10:40:02.118Z  4768  Account: l206.test   Client Address: ::ffff:10.10.99.5   Result: 0x0  Etype 0x12
10:41:15.640Z  4769  Account: l206.test@CORP.INTERNAL  Service: cifs/DC01.corp.internal  Client: ::ffff:10.10.99.5  0x0
10:41:15.702Z  4624  Type 3  Account: l206.test  Logon Process: Kerberos  Auth: Kerberos  Source: 10.10.99.5
```

این الگو خودش rule ‏102611 را می‌زند (segment نامعتبر). در شبکه‌ای که segment نامعتبر ندارد، منطق hunt این است :
‏ticket ‏Kerberos از آدرسی که هیچ computer account‌ای از آن TGT نگرفته.
یک workstation ویندوزی همیشه برای `<host>$` هم از همان IP ‏4768 دارد. ‏Kali ندارد.

‏Hunt برای حالت «TGT در A، استفاده در B»، در Wazuh :

```text
agent.name:DC01 and data.win.system.eventID:(4768 or 4769) and data.win.eventdata.targetUserName:l206.test*
```

ستون‌های `data.win.eventdata.ipAddress` و `data.win.system.systemTime` را کنار هم بگذار. برای هر حساب، اگر 4769 از آدرسی آمد که در 10 ساعت قبل از آن 4768 نداشت، یعنی ticket جای دیگری ساخته شده. این join را با `BASE-04-wazuh-api.py` یا export ‏CSV انجام بده؛ ‏Wazuh rule نمی‌تواند (بخش 2.8).
‏FP : ‏roaming بین Wi-Fi و LAN، ‏VPN، ‏DHCP با lease کوتاه. همه ticket را روی آدرس جدید استفاده می‌کنند.

### 3.8 ‏DCSync و DCSync backdoor

حمله : replication از DC با حساب غیر DC. نسخه‌ی پایدار : دادن حق replication به یک حساب کم‌سروصدا.
شبیه‌سازی backdoor با یک کار مدیریتی که فقط ACL را عوض می‌کند (هیچ credential‌ای نمی‌خواند) :

```powershell
# DC01، PowerShell as CORP\t0.admin
dsacls "DC=corp,DC=internal" /G "CORP\l206.test:CA;Replicating Directory Changes"
dsacls "DC=corp,DC=internal" /G "CORP\l206.test:CA;Replicating Directory Changes All"
```

پارامترها : ‏`/G` یعنی grant، ‏`CA` یعنی control access روی extended right با نام نمایشی.
تأیید : `L2-06-Get-ADAttackSurface.ps1` حالا یک یافته‌ی `ReplicationRight` برای `l206.test` نشان می‌دهد.

```text
Event ID: 5136   Host: DC01   2027-02-08T12:10:21.033Z
Subject: t0.admin   Object DN: DC=corp,DC=internal   Class: domainDNS
Attribute: nTSecurityDescriptor   Operation: Value Added
Value: O:BAG:BAD:AI(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-...-1160)(OA;;CR;1131f6ad-...;;S-1-5-21-...-1160)(...)
```

‏`OA;;CR;<GUID>;;<SID>` یعنی ACE نوع object-allow، حق control access، روی آن GUID، برای آن SID. ‏`-1160` همان `l206.test` است. ‏rule ‏102630، سطح 14.

استفاده از آن حق : ‏Atomic Red Team برای T1003.006 تست دارد. اگر اجرا کنی، این‌ها را باید ببینی :

| منبع | چه | ‏rule |
|---|---|---|
| ‏DC01 Security | ‏4662، subject ‏`l206.test`، `AccessMask` 0x100، Properties با `1131f6ad...` و `1131f6aa...` | ‏100303 |
| ‏Zeek ‏dce_rpc.log | ‏endpoint ‏`drsuapi`، operation ‏`DRSGetNCChanges`، از آدرس غیر DC | – |
| ‏Suricata | ‏DRSUAPI opnum 3 از غیر 10.10.10.10 | ‏1130060 |

اگر 4662 نیامد ولی Zeek ‏drsuapi را دید : گام 2 بخش 3.2 را دوباره چک کن. این همان کوری است که config قدیمی داشت.
‏FP‌ها : ‏Entra Connect یا هر محصول sync، ‏DC تازه، بعضی محصولات backup و هویت. همه باید در یک list مکتوب باشند و subject ثابت داشته باشند.

### 3.9 ‏Golden ticket و silver ticket

> ‏**آنچه عمداً نیامده** : ساختن ticket جعلی. دلیل : این همان چیزی است که بعد از DCSync به مهاجم کنترل نامحدود می‌دهد و مدافع برای تشخیصش به ساختنش نیاز ندارد. ‏Atomic Red Team برای T1558.001 و T1558.002 تست منتشرشده دارد؛ اگر در L3-03 اجرایشان کردی، این بخش می‌گوید چه ببینی.

**آنچه golden ticket روی DC می‌سازد** (نمونه‌ی ساختگی، 12:18) :

```text
12:18:40.511Z  4769  Account: Administrator@CORP.INTERNAL  Service: cifs/DC01.corp.internal  Client: ::ffff:10.10.99.5  Etype 0x12  0x0
                     (هیچ 4768ای برای Administrator از 10.10.99.5 در 10 ساعت قبل نیست)
12:18:40.590Z  4624  Type 3  Account: Administrator  Auth: Kerberos  Source: 10.10.99.5
```

سیگنال‌ها، از قوی به ضعیف :

1. ‏4769 برای یک حساب Tier 0 از segment نامعتبر (102611).
2. ‏4769 بدون 4768 قبلی از همان آدرس (hunt بخش 3.7).
3. بعد از دو reset ‏krbtgt، ‏4769 با `0x1F` ‏(102613).
4. رویدادهای PAC روی KDC ‏(102619)، اگر ابزار PAC قدیمی بسازد. مطمئن نیستم ابزارهای امروزی این را تولید کنند.

**پاک‌سازی و اثبات** (ساعت 14:00، پایان روز lab) :

```powershell
# DC01، PowerShell elevated
.\L2-06-Set-L206LabState.ps1 -Reset -ResetKrbtgt -IUnderstandThisIsLabOnly
```

دو 4724 برای `krbtgt` ‏(14:00:10 و 14:00:41، rule ‏102618).
هر استفاده‌ی بعدی از ticket جعلی : 4769 با `Failure Code: 0x1F` ‏(14:05:40، rule ‏102613). این بهترین اثبات است که reset اثر کرد.

**silver ticket** : روی DC هیچ چیز. روی مقصد (مثلاً WS02) فقط :

```text
4624  Type 3  Account: Administrator  Logon Process: Kerberos  Auth: Kerberos  Source: 10.10.99.5
```

‏Hunt : برای هر 4624 نوع 3 با Kerberos روی یک host، باید روی DC یک 4769 برای `cifs/<host>` یا `host/<host>` از همان آدرس و همان حساب در چند ساعت قبل باشد. نبودنش یعنی ticket از KDC نیامده.
این join بین دو agent است؛ با export و اسکریپت انجام بده. محدودیت : اگر ticket واقعی قبل از بازه‌ی جستجو گرفته شده، FP می‌سازد. بازه را به عمر ticket (پیش‌فرض 10 ساعت) برسان.

### 3.10 ‏AdminSDHolder

شبیه‌سازی با کار مدیریتی :

```powershell
# DC01، PowerShell as CORP\t0.admin
dsacls "CN=AdminSDHolder,CN=System,DC=corp,DC=internal" /G "CORP\l206.test:GA"
# SDProp را الان اجرا کن، به‌جای صبر تا 60 دقیقه
$r = [ADSI]"LDAP://DC01/RootDSE"; $r.Put('RunProtectAdminGroupsTask', 1); $r.SetInfo()
```

تأیید : بعد از چند ثانیه، `(Get-Acl "AD:\CN=Domain Admins,CN=Users,DC=corp,DC=internal").Access | Where-Object IdentityReference -like '*l206.test'` یک ACE ‏GenericAll نشان می‌دهد.

‏telemetry :

```text
12:30:05.741Z  5136  Object: CN=AdminSDHolder,CN=System,DC=corp,DC=internal  Attribute: nTSecurityDescriptor  Subject: t0.admin   -> 102640 (14)
12:30:19.004Z  4780  Target: t0.admin        (ACL set to AdminSDHolder)                                                   -> 102642 (3)
12:30:19.010Z  4780  Target: Administrator                                                                                -> 102642 (3)
```

‏4780 به‌تنهایی عادی است. ارزشش زمان است : نشان می‌دهد backdoor کی به object‌های محافظت‌شده رسید.
‏rule ‏100304 بعدتر می‌خورد اگر `l206.test` با این حق خودش را عضو Domain Admins کند.
پاک کردن ACE فقط از روی Domain Admins کافی نیست؛ ‏SDProp برش می‌گرداند. منبع، AdminSDHolder است. `-Reset` هر دو را انجام می‌دهد.
‏FP : بسیار نادر. بعضی محصولات delegation و نصب‌های قدیمی Exchange.

### 3.11 ‏GPO abuse

شبیه‌سازی : روی DC01 در GPMC یک GPO با نام `L206-Test-GPO` بساز.
در `Computer Configuration > Preferences > Control Panel Settings > Scheduled Tasks` یک «Immediate Task (At least Windows 7)» با action بی‌خطر اضافه کن :
برنامه `C:\Windows\System32\cmd.exe`، آرگومان `/c whoami > C:\Windows\Temp\l206-gpo.txt`، اجرا با `NT AUTHORITY\SYSTEM`.
آن را به `OU=Workstations` لینک کن. روی WS01 : `gpupdate /force`.

‏telemetry در سه لایه :

```text
13:02:44.208Z  DC01   5136  groupPolicyContainer {7A1C4E2B-...}  gPCMachineExtensionNames  += [{AADCED64-...}{CAB54552-...}]   -> 102651 (12)
13:02:44.9xxZ  DC01   FIM   C:\Windows\SYSVOL\domain\Policies\{7A1C4E2B-...}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml added -> 102653 (12)
13:03:10.950Z  DC01   5136  OU=Workstations  gPLink  [LDAP://cn={7A1C4E2B-...},cn=policies,...;0]                     -> 102652 (10)
13:05:xx       WS01   4698  task created by the Group Policy service; Sysmon 1 cmd.exe /c whoami ...
```

زمان دقیق FIM و 4698 را ننوشتم چون به realtime و چرخه‌ی gpupdate بستگی دارد.
تأیید TP : ‏`ScheduledTasks.xml` را از SYSVOL بخوان (فقط خواندن). تگ‌های `Command` و `Arguments` همان چیزی است که روی همه‌ی host‌های OU اجرا می‌شود.
هشدار حساس : فایل‌های GPP ممکن است `cpassword` قدیمی داشته باشند. برای همین `report_changes` در FIM خاموش است؛ محتوا را به SIEM نفرست.
‏FP : ‏admin‌ها task نگهداری را با GPO پخش می‌کنند. با change ticket و نام GPO تطبیق بده. سطح را برای لینک روی `OU=Domain Controllers` یا ریشه‌ی دامنه بالا ببر.

### 3.12 خلاصه‌ی FP‌ها و حدّ هر detection

| ‏detection | چه چیزی را می‌گیرد | چه چیزی را نمی‌گیرد | ‏FP اصلی |
|---|---|---|---|
| ‏spray ‏(102601، 102603) | ‏spray سریع از یک مبدأ | ‏spray آهسته (یک حساب در هر 10 دقیقه)، ‏spray از چند مبدأ | ‏RDS، NAT |
| ‏Kerberoasting ‏(100300، 102610) | ‏RC4 یا اصرار بر RC4 | ‏roasting با AES از روی کلاینت عادی | برنامه‌های قدیمی |
| ‏AS-REP ‏(102615) | هر TGT بدون pre-auth | – | استثناهای قدیمی |
| ‏PtH ‏(102620، 102621) | ‏Tier 0 با NTLM، logon type 9 | ‏PtH با حساب غیر Tier 0 به host عادی | ‏runas /netonly، دسترسی با IP |
| ‏PtT | ‏ticket از segment نامعتبر | ‏ticket روی host داخلی دیگر، بدون hunt | ‏roaming، VPN |
| ‏DCSync ‏(100303، 1130060) | ‏replication از غیر DC | اگر audit یا mirror کور باشد | ‏Entra Connect |
| ‏golden ‏(102613، 102619) | استفاده بعد از reset | استفاده‌ی محتاط قبل از reset | ‏replication lag بعد از reset |
| ‏silver | فقط با hunt | با rule هیچ | ‏ticket قبل از بازه |
| ‏AdminSDHolder ‏(102640) | هر تغییر ACL | – | نادر |
| ‏GPO ‏(102650 تا 102653) | ‏task، لینک، فایل | تغییر GPO بدون Scheduled Tasks، مثلاً logon script ‏(تا حدی با FIM) | کار عادی admin |

### 3.13 برگرداندن lab

```powershell
# DC01، PowerShell elevated (اگر در 3.9 انجام نشده)
.\L2-06-Set-L206LabState.ps1 -Reset -IUnderstandThisIsLabOnly
.\L2-06-Get-ADAttackSurface.ps1 -OutDir C:\Temp\l206-after
```

تأیید : در `l206-attack-surface.csv` هیچ ردیف `ReplicationRight` یا `AdminSDHolderACE` برای `l206.test` نیست، و `Get-GPO -Name L206-Test-GPO` خطا می‌دهد.
روی WS01 فایل `C:\Windows\Temp\l206-gpo.txt` و هر فایل dump را پاک کن. اگر شک داری چیزی جا مانده، rollback به `pre_L206lab_20270208`.
‏SPN و تنظیم RC4 روی `svc-sql` عمداً برای سناریوی بخش 4 می‌ماند؛ `-Reset` مقدار قبلی را برمی‌گرداند، پس قبل از بخش 4 دوباره `-Prepare` بزن.

## 4. سناریوی عملی : Kerberoasting و بعد lateral movement، بازسازی کامل

### 4.1 صورت مسئله

حادثه‌ی INC-2027-006 ‏(ticket ‏T-2060)، سه‌شنبه 2027-02-09.
همه‌ی داده‌ها از `L2-10/L2-10-INC-2027-006-case-facts.md` است. هیچ‌کدام را عوض نکرده‌ام.
تو `b.tehrani` هستی، ‏Tier 2 و incident lead. ساعت 09:52 حادثه را اعلام کرده‌ای.
‏evidence ‏E-001 تا E-011 در `C:\Cases\INC-2027-006\evidence` روی WS02 ثبت شده. کپی کاری در `work`.

### 4.2 خواسته‌ها

1. زنجیره‌ی کامل حمله را از اولین ترافیک تا آخرین دستور با زمان UTC، منبع، evidence و ATT&CK ID بساز.
2. هر حلقه را به event خام برسان (شماره‌ی رکورد).
3. شکاف‌ها را نام ببر و بگو چرا شکاف‌اند.
4. بگو چه چیزی نشد، و از کجا می‌دانی.
5. بگو rule‌های L2-06 کدام حلقه‌ها را و در چه زمانی می‌گرفتند.

### 4.3 حل

#### گام 1 : از alert به دو حساب

‏alert ‏100300 ساعت 09:12:45.102 (زمان manager) برای event ‏09:12:44.318 روی DC01، رکورد 418834.
دو حساب : `m.ahmadi` ‏(درخواست‌کننده، لو رفته) و `svc-sql` ‏(هدف، در خطر).
اولین سؤال senior : ‏«`svc-sql` بعد از 09:12:44 استفاده شده؟»

```text
agent.name:DC01 and data.win.system.eventID:(4768 or 4624 or 4776) and data.win.eventdata.targetUserName:svc-sql
```

جواب : بله. ‏4768 ساعت 09:41:07، و 4624 نوع 3 ساعت 09:41:09 با logon ID ‏`0x2f41a7`، از 10.10.99.5.
اولین استفاده از `svc-sql` از هر آدرسی در 30 روز داده‌ی SIEM.
فاصله‌ی 28 دقیقه و 23 ثانیه بین ticket و اولین استفاده : هیچ telemetry ای از مهاجم. ارزیابی : شکستن offline ‏(T1110.002)، با اطمینان «محتمل». ‏event مستقیمی برای شکستن وجود ندارد و نمی‌تواند وجود داشته باشد.

#### گام 2 : از logon ID به کارها

```text
agent.name:DC01 and data.win.eventdata.subjectLogonId:0x2f41a7
```

نتیجه : 4728 ساعت 09:43:12.640، رکورد 419102. ‏`svc-sql` خودش را به `IT-Admins` اضافه کرده. و یک 5136 در همان ثانیه.
‏IT-Admins عضو Domain Admins است. این را event نمی‌گوید؛ ‏E-006 ‏(وضعیت AD قبل از تغییر) می‌گوید.
عضویت تازه فقط در ticket تازه اثر می‌کند. پس انتظار یک TGT تازه را داری : 4768 ساعت 09:44:02.
بعد logon تازه : 4624 ساعت 09:46:18 با logon ID ‏`0x30c5e2`، و 4672 برای همان logon ID. یعنی این بار با privilege ‏admin.

#### گام 3 : از logon ممتاز به اجرا روی DC

```powershell
# WS02، PowerShell as CORP\it.admin، روی کپی کاری
.\L2-06-Get-ADAttackChain.ps1 -CaseDir C:\Cases\INC-2027-006 -Start '2027-02-09T09:00:00Z' -End '2027-02-09T10:20:00Z' -SourceIp 10.10.99.5
```

پارامترها : ‏`-CaseDir` پوشه‌ی case؛ اسکریپت فقط از `work` می‌خواند. ‏`-SourceIp` فقط event‌های آن مبدأ را در گام roast و استفاده نگه می‌دارد.
این دسترسی یک ردیف `ACCESSED` در evidence log می‌خواهد (L2-01).

نمونه‌ی خروجی، کوتاه‌شده :

```text
Roasted service accounts: svc-sql
svc-sql: first use 09:41:07Z, 1703 s after the roast (cracking window)

Negative checks in 2027-02-09T09:00:00.0000000Z .. 2027-02-09T10:20:00.0000000Z:
DCSync (4662 with replication GUIDs)     0
New accounts (4720)                      0
Scheduled tasks (4698)                   0
A zero means "not seen in this file", not "did not happen": check that the audit for that event was on.

time_utc                 actor          event
--------                 -----          -----
2027-02-09T09:12:44.318Z m.ahmadi@...   4769 service ticket for svc-sql, etype 0x17, status 0x0, client ::ffff:10.10.99.5:51002. Record 418834
2027-02-09T09:41:07.xxxZ svc-sql        4768 TGT for svc-sql from ::ffff:10.10.99.5, status 0x0. Record ...
2027-02-09T09:41:09.512Z svc-sql        4624 type 3 for svc-sql from 10.10.99.5, auth Kerberos, logon ID 0x2f41a7. Record ...
2027-02-09T09:43:12.640Z svc-sql        4728 member CN=svc-sql (LAB),OU=Lab,DC=corp,DC=internal added to IT-Admins. Record 419102
2027-02-09T09:46:18.336Z svc-sql        4672 special privileges for logon ID 0x30c5e2. Record ...
2027-02-09T09:46:21.207Z SYSTEM         7045 service XkTqLmZw, start demand start, account LocalSystem, image %COMSPEC% /Q /c echo ... Record 20417
...
2027-02-09T09:58:41.xxxZ SYSTEM         7045 service CfNsYgKp ... Record 20430
```

1703 ثانیه همان 28 دقیقه و 23 ثانیه است (09:12:44 تا 09:41:07).
شش 7045 با شش نام تصادفی هشت‌حرفی، هر کدام یک دستور (رکوردهای 20417، 20419، 20422، 20424، 20427، 20430).
‏ImagePath با `%COMSPEC% /Q /c echo` شروع می‌شود و خروجی را به `\\127.0.0.1\C$\` می‌نویسد : اجرای دستور از راه دور با Service Control Manager روی SMB.
‏Sysmon 1 برای هر کدام : `cmd.exe` با parent ‏`services.exe` و user ‏`NT AUTHORITY\SYSTEM`. دستورها : `whoami /groups`، `net group "Domain Admins" /domain`، `nltest /dclist:corp.internal`، `net user /domain`، `dir C:\Windows\NTDS`، `vssadmin list shadows`.
ابزار مهاجم شناسایی نشده. الگو با ابزارهای عمومی اجرای از راه دور روی SCM می‌خواند. در گزارش رفتار را بنویس، نه نام ابزار.

#### گام 4 : شاهد مستقل از شبکه

| منبع | چه دید | چه چیزی را تأیید می‌کند |
|---|---|---|
| ‏MikroTik ‏ATK-SEG ‏(E-007) | ‏10.10.99.5:51000 به 10.10.10.10:389 ساعت 09:12:38 | ‏recon ‏LDAP، 2 ثانیه قبل از اولین TGT |
| ‏Zeek conn.log ‏(E-009) | ‏uid ‏`CkT9pq2mVx8Lr4bN1`، ‏10.10.99.5:51120 به 445، از 09:46:18.211 به مدت 1092.3 ثانیه، تا 10:04:30 | ‏session ‏SMB همان logon ‏0x30c5e2، و زمان قطع |
| ‏Zeek dce_rpc.log | فقط endpoint ‏`svcctl`. هیچ `drsuapi` | ‏SCM استفاده شد، DCSync از شبکه دیده نشد |
| ‏MikroTik | ‏SYN ساعت 10:08:14 با prefix ‏INC-2027-006، drop | ‏containment کار کرد |

#### گام 5 : آنچه نشد، و چرا مطمئنیم

| پرسش | کجا | آیا آن منبع می‌توانست ببیند؟ | نتیجه |
|---|---|---|---|
| ‏DCSync | ‏4662، rule ‏100303، و Zeek | ‏Zeek : بله. ‏4662 : با config قدیمی **احتمالاً نه** (بخش 3.2 گام 2) | ‏Zeek ‏drsuapi نداشت. پس «دیده نشد»، با تکیه بر شبکه |
| کپی ntds.dit یا shadow copy | ‏Sysmon 1 و 4688 | بله | فقط `vssadmin list shadows`، بدون create |
| حساب تازه، reset ‏password | ‏4720، 4724 | بله | هیچ |
| ‏task یا service باقی‌مانده | ‏4698، live response ‏E-002 | بله | هیچ. هر شش service را ابزار پاک کرد |
| تغییر GPO | ‏5136 روی groupPolicyContainer | فقط اگر SACL آن را audit کند. قبل از L2-06 مطمئن نیستیم | هیچ دیده نشد. اطمینان کمتر از بقیه |
| دسترسی به LSASS روی DC01 | ‏Sysmon 10 | **نه**، جمع نمی‌شد (R-07) | نامعلوم |

نکته‌ی مهم این جدول ستون سوم است. ‏L2-10 در فهرست «آنچه پیدا نشد» DCSync را با تکیه بر 4662 و Zeek رد کرد. بعد از کشف گام 2 بخش 3.2، تکیه‌ی اصلی Zeek است. این را باید در case-facts و گزارش L2-10 به‌عنوان اصلاح نسخه‌ی 1.1 اضافه کنی (افزوده‌ی 10.2).

#### گام 6 : rule‌های L2-06 روی همین زنجیره

| حلقه | زمان event | ‏rule قدیمی | ‏rule ‏L2-06 | اثر |
|---|---|---|---|---|
| ‏A1 ‏LDAP از segment مهاجم | 09:12:38 | – | ‏Suricata ‏1130062 | ‏alert ‏6 ثانیه زودتر از 100300 |
| ‏A2 ‏TGT برای m.ahmadi | 09:12:40 | – | 102611 | 4 ثانیه زودتر از 100300 |
| ‏A3 ‏ticket ‏RC4 | 09:12:44 | 100300 | (100300) | بدون تغییر |
| ‏A6/A7 اولین استفاده از svc-sql | 09:41:07 و 09:41:09 | – | ‏102611 و 102664 | **28 دقیقه زودتر** از اولین سیگنال بعدی |
| ‏A8 ‏svc-sql به IT-Admins | 09:43:12 | ‏100304 ساکت | ‏102660 ‏(14) | ‏P1 در 09:43 به‌جای 09:58 |
| ‏A10 ‏4672 برای svc-sql | 09:46:18 | – | 102665 | – |
| ‏A11 تا A17 ‏service روی DC | 09:46:21 به بعد | ‏101723 ‏(12) | ‏102662 ‏(15)، 102663، 102666 | بالاترین سطح، صریحاً «DC» |
| ‏SMB به DC | 09:46:18 | – | ‏Suricata ‏1130061 | شاهد مستقل |

نتیجه : با این rule‌ها، ‏P1 ساعت 09:43:12 اعلام می‌شد، نه 09:58:00. مهاجم 18 دقیقه و 12 ثانیه دسترسی سطح Domain Admin داشت (09:46:18 تا 10:04:30). با alert ‏09:41 و PB-02، حساب `svc-sql` قبل از 09:43 غیرفعال می‌شد و آن 18 دقیقه وجود نداشت.
این ادعای آخر یک ارزیابی است، نه واقعیت : فرض می‌کند پاسخ دو دقیقه‌ای ممکن بود. در گزارش با «محتمل» بنویس.

#### گام 7 : timeline نهایی

‏CSV خروجی اسکریپت را با `L2-10-INC-2027-006-timeline.csv` مقایسه کن :

```powershell
# WS02، PowerShell
$a = Import-Csv C:\Cases\INC-2027-006\work\L2-06-chain-timeline.csv
$b = Import-Csv C:\Cases\INC-2027-006\work\L2-10-INC-2027-006-timeline.csv | Where-Object lane -eq 'attacker'
Compare-Object ($a.time_utc | ForEach-Object { $_.Substring(0,19) }) ($b.time_utc | ForEach-Object { $_.Substring(0,19) })
```

پارامترها : ‏`Substring(0,19)` میلی‌ثانیه و `Z` را برمی‌دارد تا دو قالب مقایسه‌پذیر شوند.
انتظار : تفاوت‌ها فقط ردیف‌های شبکه (A1، A18، A19) و ردیف `gap` هستند که از log ‏DC نمی‌آیند. هر تفاوت دیگر یعنی یکی از دو فایل اشتباه دارد.

### 4.4 ‏Verification

- هر ردیف timeline یک evidence و یک رکورد دارد. ‏`L2-10-report-lint.py` را روی CSV اجرا کن.
- زمان‌های کلیدی با case-facts یکی است : 09:12:44.318، ‏09:43:12.640، ‏09:46:21.207.
- ‏logon ID‌ها زنجیره را بسته‌اند : ‏`0x2f41a7` از 4624 به 4728، و `0x30c5e2` از 4624 به 4672.
- تست مثبت : `L2-06-test-rules.sh` با ‏T04، T05، T19 تا T24 همان rule‌های جدول گام 6 را می‌دهد.
- ‏playbook ‏PB-02 ‏(`L2-06-playbook-kerberoasting.md`) همان ترتیب درست را مکتوب می‌کند : اول حساب هدف، بعد کاربر.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏rule روی منبعی که حمله در آن نیست. ‏silver ticket روی DC رد ندارد. ‏DCSync روی endpoint رد ندارد.
- اعتماد به XPath ‏agent بدون تست. یک query که «به‌نظر درست است» ممکن است بی‌صدا event را بیندازد (بخش 3.2).
- فراموش کردن SACL. ‏Directory Service Changes روشن است ولی 5136 برای attribute مورد نظر نمی‌آید.
- ‏Kerberoasting را فقط با 0x17 تعریف کردن، در دامنه‌ای که AES-only شده. ‏rule ساکت می‌ماند و تیم فکر می‌کند حمله‌ای نیست.
- ‏`::ffff:` را فراموش کردن. در 4768 و 4769 آدرس IPv4 با این پیشوند می‌آید؛ query با `10.10.99.5` خالی برمی‌گردد.
- ‏`targetUserName` در 4728 نام گروه است، نه کاربر. ‏memberName کاربر است.
- فهرست ثابت «گروه‌های ممتاز». گروه‌های تودرتو و ACL‌ها را نمی‌بیند. ‏list را از AD بساز و دوره‌ای به‌روز کن.
- بستن alert ‏Kerberoasting چون «ticket رد شد» (0xE). مهاجم هنوز credential یک کاربر را دارد.
- یک reset ‏krbtgt. ‏golden ticket هنوز کار می‌کند.
- دو reset ‏krbtgt پشت سر هم در دامنه‌ی چند DC. کاربران عادی ticket نامعتبر می‌گیرند و helpdesk غرق می‌شود.
- حذف ACE فقط از Domain Admins در backdoor ‏AdminSDHolder. ساعت بعد برمی‌گردد.
- فرستادن محتوای فایل‌های SYSVOL به SIEM با `report_changes`. ‏cpassword قدیمی یا آرگومان اسکریپت در SIEM می‌ماند.
- تفسیر 4780 به‌عنوان حمله. بعد از هر تغییر عضویت گروه محافظت‌شده عادی است.

## 6. بینش‌های senior در برابر junior

### 6.1 اول حساب هدف، بعد کاربر

موقعیت : ‏alert ‏Kerberoasting برای `svc-sql`، درخواست‌کننده `m.ahmadi`.
‏junior : با `m.ahmadi` تماس می‌گیرد و منتظر جواب می‌ماند تا verdict بدهد.
‏senior : همان دقیقه می‌پرسد «`svc-sql` بعد از ticket استفاده شده؟» و password آن را عوض می‌کند، یا اگر orphan است غیرفعالش می‌کند. بعد تماس می‌گیرد. چون ساعت شکستن offline از لحظه‌ی صدور ticket شروع شده و ربطی به جواب کاربر ندارد.
درس : در Kerberoasting، هدف در خطر است و درخواست‌کننده لو رفته؛ هدف را اول ببند.

### 6.2 «0xE یعنی حمله شکست خورد»

موقعیت : دامنه‌ی AES-only، ‏alert ‏102610.
‏junior : ‏ticket صادر نشد، پس خطری نیست. ‏alert بسته می‌شود.
‏senior : می‌داند ابزار مهاجم با credential یک کاربر واقعی اجرا شده. ‏4768 همان کاربر را پیدا می‌کند، مبدأ را، و scope را مثل یک حساب لورفته باز می‌کند. و بعد می‌پرسد مهاجم با AES دوباره امتحان کرد یا نه.
درس : شکست یک ابزار، شکست مهاجم نیست.

### 6.3 ‏rule ‏DCSync که هیچ‌وقت نمی‌توانست بخورد

موقعیت : ‏rule ‏100303 ماه‌ها هیچ alert ای نداده.
‏junior : ‏«DCSync نداشته‌ایم».
‏senior : یک تست مثبت می‌گیرد و می‌بیند 4662 اصلاً به manager نمی‌رسد، چون XPath ‏agent شاخه‌ی 4662 را نادرست نوشته. ‏detection بدون تست مثبت را «وضعیت نامعلوم» حساب می‌کند.
درس : سکوت یک rule فقط بعد از یک تست مثبت معنی دارد.

### 6.4 ‏pass-the-hash یا runas

موقعیت : ‏4624 نوع 9 با seclogo روی WS01، و NTLM برای `t0.admin` روی WS02.
‏junior : یا مستقیم «pass-the-hash، P1»، یا «admin بوده، FP».
‏senior : می‌داند event این دو را از هم جدا نمی‌کند. ‏Sysmon 10 روی WS01 در دقایق قبل، process سازنده‌ی logon، و تأیید صاحب حساب را می‌خواهد. و جدا از جواب، یک یافته‌ی hardening ثبت می‌کند : حساب Tier 0 نباید روی WS02 باشد.
درس : وقتی event دو توضیح دارد، شاهد سوم را پیدا کن؛ و هر دو حالت یک یافته دارند.

### 6.5 گروه ممتازی که در فهرست نبود

موقعیت : ‏4728 برای `IT-Admins`. ‏rule گروه ممتاز ساکت است.
‏junior : ‏alert سطح پایین built-in را نگاه می‌کند و رد می‌شود؛ ‏IT-Admins «یک گروه معمولی» است.
‏senior : عضویت تودرتو و ACL‌ها را می‌بیند (`Get-ADGroup -LDAPFilter` با matching rule in chain، یا BloodHound) و list ‏rule را از AD می‌سازد، نه از حافظه.
درس : «ممتاز» یعنی هر چیزی که به Tier 0 مسیر دارد، نه فقط RID 512.

### 6.6 ‏krbtgt و عجله

موقعیت : بعد از DCSync، مدیر می‌گوید «همین الان krbtgt را دو بار reset کنید».
‏junior : دو reset پشت سر هم در دامنه‌ای با چند DC.
‏senior : اول مهاجم را از شبکه قطع می‌کند، بعد reset اول، صبر تا replication و پایان عمر TGT، بعد reset دوم. و بعد از reset دوم دنبال 4769 با 0x1F می‌گردد تا ثابت کند ticket جعلی‌ای هنوز در کار بود یا نه.
درس : reset ‏krbtgt هم پاک‌سازی است و هم sensor؛ با فاصله‌ی درست هر دو کار را می‌کند.

### 6.7 ‏AdminSDHolder که «برگشت»

موقعیت : ‏admin یک ACE ناشناس را از Domain Admins پاک کرده. یک ساعت بعد دوباره هست.
‏junior : فکر می‌کند مهاجم هنوز فعال است و دوباره اضافه‌اش کرده. یا فکر می‌کند replication خراب است.
‏senior : ‏4780 را در همان ساعت می‌بیند و ACL ‏AdminSDHolder را چک می‌کند. منبع آن‌جاست.
درس : روی object‌های محافظت‌شده، اول الگو را درست کن، بعد نتیجه را.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | هدف | نمونه‌ی آماده |
|---|---|---|---|
| ‏ticket‌های RC4 | ‏Wazuh DQL | ‏Kerberoasting | `agent.name:DC01 and data.win.system.eventID:4769 and data.win.eventdata.ticketEncryptionType:0x17` |
| ‏ticket‌های رد شده‌ی etype | ‏Wazuh DQL | ‏roasting در دامنه‌ی AES | `agent.name:DC01 and data.win.system.eventID:4769 and data.win.eventdata.status:0xe` |
| شکست‌های spray | ‏Wazuh DQL | ‏spray و enumeration | `agent.name:DC01 and data.win.system.eventID:(4771 or 4776 or 4768) and data.win.eventdata.status:(0x18 or 0xc000006a or 0x6)` |
| ‏TGT بدون pre-auth | ‏Wazuh DQL | ‏AS-REP | `agent.name:DC01 and data.win.system.eventID:4768 and data.win.eventdata.preAuthType:0` |
| استفاده از حساب سرویس | ‏Wazuh DQL | ‏PB-02 گام B1 | `data.win.system.eventID:(4768 or 4624 or 4776) and data.win.eventdata.targetUserName:svc-sql` |
| کارهای یک session | ‏Wazuh DQL | زنجیره | `agent.name:DC01 and data.win.eventdata.subjectLogonId:0x2f41a7` |
| ‏logon type 9 | ‏Wazuh DQL | ‏PtH یا runas | `data.win.system.eventID:4624 and data.win.eventdata.logonType:9` |
| ‏alert‌های این فصل | ‏Wazuh DQL | مرور | `rule.groups:l206` |
| ‏4662 با Control Access | ‏PowerShell روی DC01 | تست XPath | `Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4662)] and EventData[Data[@Name='AccessMask']='0x100']]" -MaxEvents 5` |
| ‏SPN‌دارها | ‏PowerShell، RSAT | ‏inventory | `Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties servicePrincipalName,msDS-SupportedEncryptionTypes` |
| گروه‌های تودرتو در DA | ‏PowerShell، RSAT | ‏list ‏priv-groups | `Get-ADGroup -LDAPFilter '(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=corp,DC=internal)'` |
| ‏attack surface | ‏L2-06-Get-ADAttackSurface.ps1 | ‏list‌های CDB و یافته‌ها | `.\L2-06-Get-ADAttackSurface.ps1 -OutDir C:\Temp\l206-out` |
| ‏audit و SACL | ‏L2-06-Set-L206AuditAdditions.ps1 | آماده‌سازی DC | `.\L2-06-Set-L206AuditAdditions.ps1 -AddSacls` |
| وضعیت lab | ‏L2-06-Set-L206LabState.ps1 | قبل و بعد از تمرین | `.\L2-06-Set-L206LabState.ps1 -Reset -IUnderstandThisIsLabOnly` |
| بازسازی زنجیره | ‏L2-06-Get-ADAttackChain.ps1 | ‏timeline از evtx | `.\L2-06-Get-ADAttackChain.ps1 -Start '2027-02-09T09:00:00Z' -End '2027-02-09T10:20:00Z'` |
| تست rule‌ها | ‏L2-06-test-rules.sh | تست مثبت | `bash L2-06-test-rules.sh L2-06-sample-events.jsonl T19` |
| اجرای SDProp | ‏ADSI | تست AdminSDHolder | `$r=[ADSI]"LDAP://DC01/RootDSE"; $r.Put('RunProtectAdminGroupsTask',1); $r.SetInfo()` |
| ‏DCSync در شبکه | ‏Security Onion Hunt | ‏drsuapi از غیر DC | `event.dataset:dce_rpc AND dce_rpc.endpoint:drsuapi AND NOT source.ip:10.10.10.10` |
| فهرست تست‌های Atomic | ‏Invoke-AtomicRedTeam | انتخاب تست | `Invoke-AtomicTest T1558.003 -ShowDetailsBrief` |

نام فیلدهای Hunt در Security Onion ‏(`dce_rpc.endpoint`) را چک نکردم (بخش 10.4).

## 8. سؤال‌های آزمون

اول خودت حل کن. کلید در پایان فصل است.

**سؤال 1 (چندگزینه‌ای)** : ‏password spraying با Kerberos روی DC کدام event را می‌سازد؟
الف) 4625 با 0xC000006A ‏ ب) 4771 با 0x18 ‏ ج) 4768 با 0x6 ‏ د) 4776 با 0xC0000064

**سؤال 2 (چندگزینه‌ای)** : کدام حمله روی DC هیچ event ای نمی‌سازد؟
الف) golden ticket ‏ ب) DCSync ‏ ج) silver ticket ‏ د) AS-REP roasting

**سؤال 3 (کوتاه)** : چرا rule ‏brute force ‏«5 شکست روی یک حساب» spray را نمی‌گیرد؟

**سؤال 4 (کوتاه)** : در دامنه‌ای که بعد از تغییرهای 2026 برای همه‌ی حساب‌ها AES-only است، یک ابزار Kerberoasting که RC4 می‌خواهد چه event ای می‌سازد؟

**سؤال 5 (کوتاه)** : ‏targeted Kerberoasting روی DC چه دو ردی می‌گذارد؟

**سؤال 6 (خواندن log)** :

```text
Event ID: 4768   Account Name: svc-legacy   Client Address: ::ffff:10.10.99.5
Result Code: 0x0   Ticket Encryption Type: 0x12   Pre-Authentication Type: 0
```

چه اتفاقی افتاده؟ چرا rule ‏100301 ‏BASE-03 نمی‌خورد؟

**سؤال 7 (چندگزینه‌ای)** : ‏4624 با Logon Type 9 و Logon Process ‏seclogo را کدام می‌سازد؟
الف) فقط pass-the-hash ‏ ب) فقط runas /netonly ‏ ج) هر دو ‏ د) هیچ‌کدام، این logon ‏RDP است

**سؤال 8 (کوتاه)** : چرا `dir \\10.10.10.22\c$` حتی با credential درست، NTLM می‌سازد؟

**سؤال 9 (نوشتن query)** : یک DQL ‏Wazuh بنویس که همه‌ی ticket‌های Kerberos صادرشده برای آدرس‌های 10.10.99.0/24 روی DC01 را پیدا کند.

**سؤال 10 (نوشتن rule)** : یک rule ‏Wazuh بنویس که 5136 روی `CN=AdminSDHolder` با attribute ‏`nTSecurityDescriptor` را با سطح 14 بگیرد.

**سؤال 11 (کوتاه)** : چرا یک reset ‏krbtgt برای از کار انداختن golden ticket کافی نیست؟

**سؤال 12 (خواندن log)** :

```text
Event ID: 5136   Object DN: DC=corp,DC=internal   Class: domainDNS
Attribute: nTSecurityDescriptor   Operation: Value Added
Value: ...(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-...-1160)...
```

این چه معنایی دارد و برای تأیید چه کار می‌کنی؟

**سؤال 13 (کوتاه)** : چرا 4780 به‌تنهایی نشانه‌ی سوءاستفاده از AdminSDHolder نیست؟

**سؤال 14 (کوتاه)** : در GPO abuse، چرا 5136 به‌تنهایی کافی نیست و FIM روی SYSVOL لازم است؟

**سؤال 15 (چندگزینه‌ای)** : کدام فیلد در 4776 نیست؟
الف) TargetUserName ‏ ب) Workstation ‏ ج) Status ‏ د) IpAddress

**سؤال 16 (interview، از بخش 6)** : ‏alert ‏Kerberoasting داری. کاربر درخواست‌کننده تلفن را جواب نمی‌دهد. چه می‌کنی؟

**سؤال 17 (interview، از بخش 6)** : ‏rule ‏DCSync شش ماه است alert نداده. به مدیرت چه می‌گویی؟

**سؤال 18 (interview، از بخش 6)** : ‏4728 برای گروهی به نام `IT-Admins` آمده و rule گروه ممتاز نخورده. خطر را چطور می‌سنجی؟

**سؤال 19 (سناریو)** : ساعت 14:00. ‏Wazuh : ‏102620 روی WS01 برای `it.admin` با `TargetOutboundUserName` برابر `t0.admin`، و 3 ثانیه بعد 102621 روی WS02. ده دقیقه قبل‌تر 102622 روی WS01 با SourceImage ‏`rundll32.exe`. قدم به قدم چه می‌کنی؟

**سؤال 20 (سناریو)** : بعد از DCSync تأییدشده، ‏krbtgt دو بار reset شده. دو ساعت بعد ‏102613 ‏(4769 با 0x1F) از 10.10.10.21 برای `Administrator` می‌آید. یعنی چه، و قدم بعدی چیست؟

## 9. سؤال‌های مصاحبه

1. ‏[L1] ‏Kerberoasting را در دو دقیقه توضیح بده، از نگاه SOC.
2. ‏[L1] اگر فقط یک منبع log از DC داشته باشی، کدام event‌ها را اول جمع می‌کنی؟
3. ‏[L2] ‏password spraying را در log چطور از brute force جدا می‌کنی؟
4. ‏[L2] چرا pass-the-hash سخت تشخیص داده می‌شود؟ (جواب واضح ناقص است)
5. ‏[L2] ‏walk me through : یک alert ‏DCSync. اولین کارت چیست؟
6. ‏[L2] دامنه‌ی ما AES-only شده. پس Kerberoasting دیگر مشکل ما نیست، درست؟ (جواب واضح غلط است)
7. ‏[L2] ‏golden ticket را چطور تشخیص می‌دهی؟
8. ‏[L2] ‏AdminSDHolder چیست و چرا مهاجم آن را دوست دارد؟
9. ‏[L3] برای یک مشتری 300 نفره، چه detection‌هایی روی AD در هفته‌ی اول می‌گذاری و چرا؟
10. ‏[L3] ‏rule ‏detection بدون تست مثبت چه ارزشی دارد؟ چطور تست می‌کنی؟
11. ‏[L3] بعد از compromise کامل دامنه، ترتیب پاک‌سازی چیست؟
12. ‏[L2] از lab خودت یک detection روی AD بگو که اول کار نکرد و چرا.
13. ‏[L3] ‏trade-off : ‏4662 کامل را جمع کنی یا فیلتر شده؟

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با نسخه‌های رسمی فعلی

این فصل «with baseline check» نبود. فقط نسخه‌هایی را که روی فصل اثر داشتند چک کردم.

| جزء | ‏baseline پروژه | نسخه‌ی رسمی فعلی (13 دسامبر 2026) | اثر روی این فصل |
|---|---|---|---|
| ‏Wazuh | 4.14.11 | ‏4.14.11، 25 نوامبر 2026. ‏5.0 در release notes نبود | هیچ |
| ‏ATT&CK | v20.1 | ‏v20.1 ‏(v20 در 13 اکتبر 2026) | هیچ |
| ‏Security Onion | 2.4.211 | ‏3.4.0 ‏(2 نوامبر 2026). ‏2.4 از 1 اکتبر 2026 EOL | ‏Suricata و Zeek همان رفتار را دارند. در SO 3 ‏PCAP با Suricata است، نه Stenographer. ‏lab را عوض نکردم |
| ‏Sysmon | ‏15.21، schema 4.91 | احتمالاً 15.22 ‏(سپتامبر 2026). از صفحه‌ی خود مایکروسافت تأیید نشد. ‏Sysmon به‌صورت optional feature در Windows 11 هم آمده | ‏fragment با 4.91 نوشته شده. اگر Sysmon داخلی ویندوز را فعال کنی، با نسخه‌ی standalone هم‌زمان پشتیبانی نمی‌شود |
| ‏Kerberos RC4 | ‏BASE-03 : پیش‌فرض AES-only بعد از آوریل 2026 | ‏KB5073381 : enforcement آوریل یا ژوئیه‌ی 2026 (صفحه‌ها متناقض‌اند) | به همین دلیل `svc-sql` در این فصل تنظیم صریح RC4 می‌گیرد |
| ‏4769 | ‏فیلدهای کلاسیک | نسخه‌ی تازه بعد از update ‏14 ژانویه 2025 | نمونه‌ها کلاسیک‌اند؛ فیلدهای تازه را در lab ببین |

### 10.2 افزوده‌های این فصل

- **افزوده** : اصلاح XPath ‏agent ‏DC در `L2-06-wazuh-agent-dc.xml`. دلیل : شاخه‌ی 4662 در config ‏BASE-03 نمی‌توانست match شود. این فصل آن را جایگزین می‌کند.
- **افزوده** : `L2-06-Set-L206AuditAdditions.ps1` با SACL‌های هدفمند و چک GUID از schema زنده. دلیل : بدون SACL، بیشتر rule‌های 5136 بی‌صدا کورند.
- **افزوده** : `L2-06-Get-ADAttackSurface.ps1` که list‌های CDB را از AD می‌سازد، از جمله کنترل یک‌مرحله‌ای با ACL. دلیل : همان نقطه‌ی کور INC-2027-006.
- **افزوده** : `L2-06-sample-events.jsonl` و `L2-06-test-rules.sh`. دلیل : هر rule یک تست مثبت قابل تکرار دارد (بخش 6.3).
- **افزوده** : `L2-06-suricata.rules` برای DRSUAPI، ‏SVCCTL و segment مهاجم. دلیل : شاهد مستقل از log ‏DC.
- **افزوده** : `L2-06-sigma-rules.yml`. دلیل : منطق قابل حمل به SIEM دیگر، مثل BASE-03.
- **افزوده** : `L2-06-playbook-kerberoasting.md` ‏(PB-02). دلیل : توصیه‌ی R-06 حادثه.
- **افزوده** : `L2-06-Get-ADAttackChain.ps1`. دلیل : بازسازی زنجیره از evtx با منطق pivot روی logon ID، قابل استفاده در هر case مشابه.
- **افزوده** : `L2-06-Set-L206LabState.ps1`. دلیل : هر تغییر شبیه‌سازی یک راه برگشت قطعی دارد.
- **افزوده** : rule‌های 102613، 102614، 102618، 102619 و 102666. دلیل : ‏golden ticket بعد از reset، ‏RC4 audit، ‏reset ‏krbtgt و 4697 که subject دارد.
- **افزوده** : پیشنهاد اصلاح برای L2-10 (خودت اعمال کن) : در جدول «آنچه پیدا نشد» ‏case-facts، ردیف DCSync را با «4662 احتمالاً جمع نمی‌شد؛ تکیه بر Zeek ‏dce_rpc» به‌روز کن و نسخه‌ی گزارش را 1.1 کن.
- **افزوده** : بلوک پیشنهادی برای `HANDBOOK_STATE.md` :

```text
### L2-06
- Tools: Atomic Red Team used from an offline copy on WS01 (formal install L3-03); impacket on Kali (BASE-03).
- Lab changes: L2-06-wazuh-agent-dc.xml replaces BASE-03-wazuh-agent-dc.xml in group domain_controllers;
  audit additions + SACLs on DC01; Sysmon lsass fragment; CDB lists /var/ossec/etc/lists/l206/*;
  svc-sql gets msDS-SupportedEncryptionTypes 0x1C; l206.test (temporary) and honeytoken svc-backup-old in OU=Lab.
- Versions: Server 2022 20348, Win11 24H2 26100, Wazuh 4.14.11, Sysmon 15.21/4.91, SO 2.4.211, ATT&CK v20.1.
- Rules: Wazuh 102600-102666, Suricata 1130060-1130062, Sigma L2-06-sigma-rules.yml.
- Lab day 2027-02-08 (snapshot pre_L206lab_20270208); scenario = INC-2027-006 unchanged.
- Uncertain: see L2-06 section 10.4.
```

### 10.3 منابع چک‌شده

تاریخ بررسی : 13 دسامبر 2026.

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏support.microsoft.com، ‏KB5073381 ‏(CVE-2026-20833) | تغییر پیش‌فرض RC4، رویدادهای KDCSVC ‏201 تا 209، کلید `RC4DefaultDisablementPhase`. تاریخ enforcement در نسخه‌های صفحه متناقض است |
| ‏learn.microsoft.com، event 4769 | نسخه‌ی تازه‌ی event بعد از update ‏14 ژانویه 2025 روی Server 2016 به بعد |
| ‏learn.microsoft.com، Detect and remediate RC4 in Kerberos | فیلدهای `Advertized Etypes`، `Session Encryption Type` و `msDS-SupportedEncryptionTypes` در 4769 |
| ‏learn.microsoft.com، Appendix C ‏Protected Accounts and Groups، و event 4780 | ‏SDProp هر 60 دقیقه روی PDC، ‏`AdminSDProtectFrequency` بین 60 و 7200 ثانیه، معنی 4780 |
| ‏learn.microsoft.com، DS-Replication-Get-Changes-In-Filtered-Set | ‏GUID ‏`89e95b76-444d-4c62-991a-0facbeda640c` |
| ‏documentation.wazuh.com، release notes ‏4.14.x | ‏4.14.11 در 25 نوامبر 2026 آخرین نسخه است |
| ‏attack.mitre.org، updates و DET0144 | ‏v20 در اکتبر 2026، v20.1 فعلی؛ سیگنال‌های golden ticket |
| ‏blog.securityonion.net | ‏SO 3.0 در مارس 2026، EOL ‏2.4 در 1 اکتبر 2026، 3.4.0 در نوامبر 2026 |
| ‏learn.microsoft.com، Sysmon | ‏Sysmon به‌عنوان optional feature در Windows 11؛ نسخه‌ی 15.22 از منبع دست‌دوم |
| ‏Elastic، rule‌های «Kerberos Pre-authentication Disabled» و «Scheduled Task Execution at Scale via GPO» و «Potential Pass-the-Hash» (منبع vendor، فقط برای تأیید رفتار) | ‏4738 با Don't Require Preauth، دو GUID ‏CSE در 5136، منطق logon type 9 و seclogo |
| ‏Splunk Research، detection ‏PtH حذف‌شده (vendor) | نویز 4624 برای PtH |
| ‏Netwrix (blog) | ‏logon type 9، seclogo و Negotiate برای PtH |
| ‏Varonis (blog) و Palo Alto Networks (blog) | رویدادهای 37 و 38 ‏KDC برای PAC، و محدودیت «4769 بدون 4768» |
| ‏mirror مخزن Atomic Red Team برای T1558.003 | وجود چند تست برای Kerberoasting؛ شماره‌ها با زمان عوض می‌شوند |
| فایل‌های پروژه : L1-03، BASE-03، L2-01، L2-10، L1-07، L2-05 | نام‌ها، آدرس‌ها، rule‌های پایه، داده‌های INC-2027-006، قالب PB-01، بازه‌ی SID ‏Suricata |

چیزی که جستجو نکردم : کد exploit، نمونه‌ی بدافزار، یا دستورالعمل ابزارهای استخراج credential و ساخت ticket.

### 10.4 موارد نامطمئن برای تأیید در lab

1. رفتار config ‏agent قدیمی ‏BASE-03 : آیا کل query رد می‌شد یا فقط شاخه‌ی 4662 match نمی‌شد.
2. این‌که شکل `EventData[Data[@Name='AccessMask']='0x100']` در XPath ‏agent ‏Wazuh پذیرفته می‌شود.
3. ادغام دو `<localfile>` با یک location ‏(Security و System) در ossec.conf و agent.conf : جایگزینی یا تکرار event.
4. شماره‌ی rule‌های پایه : 61100 برای System، ‏61612 برای Sysmon 10، و نبودن فرزند داخلی برای 4697، 4771، 4776، 4672، 4738 و 5136 که rule‌های این فصل را shadow کند.
5. نام فیلدهای Wazuh برای فیلدهای تازه‌ی 4769، و برای `targetOutboundUserName`، `serviceFileName` ‏(4697) و `userAccountControl` ‏(4738).
6. کد پیام 4738 برای «Don't Require Preauth - Enabled» ‏(`%%2096` حدس است).
7. نگاشت GUID ‏`AADCED64-...` به CSE ‏Scheduled Tasks از منبع رسمی MS-GPPREF.
8. ‏GUID ‏schema ‏`groupPolicyContainer` و `gPLink` (اسکریپت از schema زنده چک می‌کند).
9. شماره‌ی رویدادهای PAC ‏(37 و 38) و نام provider ‏KDC در System log.
10. تاریخ دقیق enforcement تغییرهای RC4 ‏(آوریل یا ژوئیه‌ی 2026).
11. این‌که با `msDS-SupportedEncryptionTypes` برابر 0x1C، ‏DC به‌روز برای درخواست فقط-RC4 ticket ‏RC4 می‌دهد.
12. ‏etype ‏AS-REP برای `svc-legacy` در DC تو (0x12 یا 0x17 یا رد شدن).
13. این‌که Sysmon 10 قبل از block ‏Defender ثبت می‌شود.
14. ‏access mask دقیق روش comsvcs ‏(نمونه 0x1fffff است).
15. قالب کلید IPv6 با کوتیشن در CDB list ‏Wazuh، و پشتیبانی `not_address_match_key` از آن.
16. رفتار Suricata با `dcerpc.opnum` وقتی stub ‏sealed است.
17. نام فیلدهای Hunt در Security Onion برای dce_rpc.
18. زمان‌های FIM و 4698 در بخش 3.11 که عمداً ننوشتم.
19. همه‌ی شماره‌ی رکوردهای جدید بخش 3 و SID ‏`-1160` برای `l206.test` نمونه‌اند.

## پاسخ‌نامه‌ی آزمون

**جواب 1** : ب. ‏4771 با 0x18 یعنی pre-auth با password غلط. ‏4625 مال logon روی host است، 0x6 نام ناموجود، 4776 مال NTLM.

**جواب 2** : ج. ‏silver ticket مستقیم به سرویس داده می‌شود و از KDC رد نمی‌شود.

**جواب 3** : چون spray روی هر حساب یک یا دو شکست دارد. کلید گروه‌بندی باید مبدأ باشد، با شمارش حساب‌های متفاوت (`different_field`).

**جواب 4** : ‏4769 ناموفق با Failure Code ‏0xE ‏(KDC_ERR_ETYPE_NOTSUPP) و etype ‏0xFFFFFFFF. ‏rule ‏102610.

**جواب 5** : ‏5136 روی `servicePrincipalName` یک user با `Value Added` ‏(102612)، و بعد 4769 برای همان حساب. معمولاً یک 5136 با `Value Deleted` هم بعدش.

**جواب 6** : ‏AS-REP roasting روی `svc-legacy` از segment مهاجم. ‏PreAuthType ‏0 یعنی KDC بدون اثبات هویت TGT داد. ‏100301 فقط etype ‏0x17 را می‌گیرد؛ این AES است. ‏102615 می‌گیرد.

**جواب 7** : ج. ‏event راهی برای جدا کردن ندارد. شاهد سوم لازم است (بخش 3.6).

**جواب 8** : ‏Kerberos به نام سرویس و SPN نیاز دارد. با آدرس IP، کلاینت SPN نمی‌سازد و به NTLM برمی‌گردد.

**جواب 9** :

```text
agent.name:DC01 and data.win.system.eventID:(4768 or 4769) and data.win.eventdata.status:0x0 and data.win.eventdata.ipAddress:*10.10.99.*
```

پیشوند `::ffff:` دلیل `*` اول است. ‏wildcard اول عبارت در DQL کند است؛ در Discover با `::ffff:10.10.99.*` دقیق‌تر است.

**جواب 10** :

```xml
<rule id="102640" level="14">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^5136$</field>
  <field name="win.eventdata.objectDN" type="pcre2">(?i)^CN=AdminSDHolder,CN=System,</field>
  <field name="win.eventdata.attributeLDAPDisplayName" type="pcre2">(?i)^nTSecurityDescriptor$</field>
  <description>AdminSDHolder ACL changed by $(win.eventdata.subjectUserName)</description>
</rule>
```

**جواب 11** : ‏DC کلید فعلی و قبلی krbtgt را می‌پذیرد. بعد از یک reset، کلید قدیمی «قبلی» می‌شود و ticket جعلی هنوز معتبر است.

**جواب 12** : حق replication ‏(Get-Changes-All) به SID ‏`-1160` روی ریشه‌ی دامنه داده شده؛ ‏DCSync backdoor احتمالی. تأیید : مقدار قدیم و جدید را مقایسه کن (ACE تازه است یا قبلاً بود؟)، ‏subject و change ticket را چک کن، `Get-ADAttackSurface` را برای `ReplicationRight` اجرا کن، و دنبال 4662 و drsuapi از آن حساب بگرد.

**جواب 13** : ‏4780 بعد از هر تغییر عضویت گروه‌های محافظت‌شده هم عادی است. فقط زمان اعمال الگو را نشان می‌دهد، نه دستکاری الگو.

**جواب 14** : ‏5136 می‌گوید GPO عوض شد، نه این‌که در فایل‌ها چه نوشته شد. ‏command اجرایی در `ScheduledTasks.xml` در SYSVOL است.

**جواب 15** : د. ‏4776 آدرس IP ندارد؛ فقط Workstation که کلاینت می‌فرستد.

**جواب 16** : منتظر نمی‌مانم. اول `svc-sql` را چک می‌کنم (استفاده بعد از ticket؟) و password آن را عوض یا حساب را غیرفعال می‌کنم، با خبر به مالک سرویس. بعد تلاش برای رسیدن به کاربر از کانال دیگر ادامه دارد. ساعت شکستن offline منتظر جواب کاربر نمی‌ماند (6.1).

**جواب 17** : می‌گویم «وضعیت نامعلوم است، نه سالم». تا یک تست مثبت ندیده‌ایم، سکوت چیزی ثابت نمی‌کند. یک تست برنامه‌ریزی می‌کنم و مسیر event را از DC تا manager چک می‌کنم (6.3).

**جواب 18** : عضویت تودرتو و ACL گروه را می‌خوانم : `Get-ADGroup -LDAPFilter` با matching rule in chain، یا BloodHound. اگر به Domain Admins می‌رسد، با این گروه مثل Domain Admins رفتار می‌کنم (P1) و list ‏rule را از AD به‌روز می‌کنم (6.5).

**جواب 19** :
1. ‏102622 روی WS01 یعنی احتمالاً hash‌ها خوانده شده. ‏P1، چون حساب Tier 0 درگیر است.
2. ‏snapshot با RAM از WS01 (evidence)، بعد isolate.
3. ‏Sysmon 1 در ثانیه‌ی 102620 : چه process‌ای logon type 9 را ساخت؟ تماس تلفنی با صاحب `it.admin`.
4. روی WS02 : کارهای logon ID ‏`0x2b91c3` ‏(Sysmon 1، 7045، 5140).
5. ‏password `t0.admin` و `it.admin` را عوض کن و session‌ها را ببند. ‏Tier 0 روی WS01 بوده، پس hash‌اش در حافظه بوده.
6. جستجو برای استفاده‌ی `t0.admin` از هر جای دیگر بعد از 13:50.
7. یافته‌ی hardening : ‏Tier 0 نباید روی workstation logon کند.

**جواب 20** : یک ticket که با کلید قدیمی krbtgt ساخته یا گرفته شده هنوز از 10.10.10.21 ‏(WS01) استفاده می‌شود. یا ticket جعلی است، یا یک TGT واقعی قدیمی که بعد از reset باطل شده. قدم بعدی : 4768 برای Administrator از WS01 در 10 ساعت قبل از reset هست؟ اگر نه، golden ticket روی WS01 محتمل است. ‏WS01 را isolate کن، ‏triage و حافظه بگیر، و scope را روی WS01 باز کن. این یعنی مهاجم هنوز روی یک host داخلی است.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : Kerberoasting

جواب نمونه :
- هر کاربر دامنه می‌تواند برای هر SPN ticket بگیرد.
- بخشی از ticket با کلید حساب سرویس رمز است و offline شکسته می‌شود.
- روی DC فقط یک 4769 است. سیگنال : etype ‏RC4، یا رد شدن با 0xE در دامنه‌ی AES.
- پاسخ : اول حساب هدف را امن کن.
آنچه واقعاً می‌سنجد : این‌که فرق «درخواست‌کننده» و «هدف» را می‌فهمی.
جواب ضعیف : ‏«مهاجم password را می‌دزدد». نه مکانیزم دارد، نه event.
پرسش بعدی : چرا RC4؟ ‏جواب : سریع‌تر شکسته می‌شود؛ AES هم شکسته می‌شود، فقط کندتر.

### پاسخ 2 ‏[L1] : اولین event‌های DC

جواب نمونه :
- ‏4768، 4769، 4771، 4776 برای احراز هویت.
- ‏4624 و 4672 برای logon ممتاز.
- ‏4728، 4732، 4756 و 4738 برای حساب و گروه.
- ‏5136 و 4662، با SACL درست.
- ‏7045 از System.
آنچه می‌سنجد : اولویت، و این‌که می‌دانی بعضی‌ها پیش‌نیاز audit دارند.
جواب ضعیف : ‏«همه چیز». هم حجم را نمی‌فهمد، هم پیش‌نیازها را.
پرسش بعدی : کدام پیش‌فرض خاموش است؟ ‏جواب : ‏4697، 4662 بدون Directory Service Access، 5136 بدون Directory Service Changes.

### پاسخ 3 ‏[L2] : spray در برابر brute force

جواب نمونه :
- ‏brute force : یک حساب، شکست زیاد.
- ‏spray : حساب‌های زیاد، یک شکست روی هر کدام.
- ‏rule روی مبدأ، با شمارش حساب‌های متفاوت.
- مهم‌تر از alert : کدام حساب از همان مبدأ موفق شد.
آنچه می‌سنجد : منطق گروه‌بندی rule.
جواب ضعیف : ‏«تعداد زیاد 4625». ‏spray با Kerberos اصلاً 4625 نمی‌سازد.
پرسش بعدی : ‏spray آهسته چطور؟ ‏جواب : پنجره‌ی طولانی، روی داده‌ی تجمیعی روزانه، به‌عنوان hunt.

### پاسخ 4 ‏[L2] : چرا PtH سخت است

جواب نمونه :
- روی مقصد فقط یک 4624 ‏NTLM عادی است.
- روی مبدأ، logon type 9 با seclogo، که runas /netonly هم می‌سازد.
- پس detection ترکیبی : ‏Sysmon 10 به lsass، ‏Tier 0 با NTLM، ‏NTLM جایی که Kerberos انتظار می‌رود.
آنچه می‌سنجد : این‌که یک event را با یک حمله یکی نمی‌گیری.
جواب ضعیف : ‏«4624 با NTLM را alert می‌کنیم». نویز محض.
پرسش بعدی : پیشگیری؟ ‏جواب : ‏tiering، ‏Credential Guard، ‏LAPS، محدود کردن NTLM.

### پاسخ 5 ‏[L2] : alert ‏DCSync

جواب نمونه :
- ‏subject کیست؟ ‏DC، sync account مستند، یا حساب دیگر؟
- اگر غیرمستند : فرض کن krbtgt و همه‌ی hash‌ها رفته. ‏P1.
- مبدأ در Zeek ‏dce_rpc؛ ‏isolate مبدأ.
- چطور حق replication گرفت؟ ‏5136 روی ریشه یا عضویت.
- ‏recovery : دو reset ‏krbtgt با فاصله، reset ‏Tier 0.
آنچه می‌سنجد : این‌که اثر DCSync را می‌فهمی.
جواب ضعیف : ‏«password حساب را عوض می‌کنیم». ‏hash‌ها همین الان بیرون‌اند.
پرسش بعدی : چرا دو reset با فاصله؟ ‏جواب : کلید قبلی معتبر است؛ فاصله برای replication و عمر TGT.

### پاسخ 6 ‏[L2] : ‏AES-only یعنی پایان Kerberoasting؟

جواب نمونه :
- نه. ‏ticket ‏AES هم قابل‌شکستن است، فقط کندتر.
- ‏rule ‏0x17 ساکت می‌شود؛ باید 0xE و رفتار را دید.
- حساب‌هایی که RC4 را صریح دارند همچنان RC4 می‌گیرند.
- درمان واقعی : ‏gMSA یا password طولانی تصادفی.
آنچه می‌سنجد : این‌که کنترل پیشگیری را با درمان ریشه یکی نمی‌گیری.
جواب ضعیف : ‏«بله، RC4 خاموش است». هم detection را کور می‌کند، هم ریسک را.
پرسش بعدی : حساب‌های RC4 را چطور پیدا می‌کنی؟ ‏جواب : ‏KDCSVC ‏201 تا 209 و `msDS-SupportedEncryptionTypes`.

### پاسخ 7 ‏[L2] : تشخیص golden ticket

جواب نمونه :
- مستقیم ضعیف است : ‏4769 بدون 4768، ‏etype غیرعادی، رویدادهای PAC.
- قوی : گرفتن قدم قبلی، DCSync یا ntds.dit.
- بعد از دو reset، ‏4769 با 0x1F.
آنچه می‌سنجد : صداقت درباره‌ی حدّ detection.
جواب ضعیف : یک event ‏ID به‌عنوان «event ‏golden ticket». چنین چیزی نیست.
پرسش بعدی : ‏silver؟ ‏جواب : روی DC هیچ؛ hunt روی مقصد.

### پاسخ 8 ‏[L2] : AdminSDHolder

جواب نمونه :
- الگوی ACL گروه‌های محافظت‌شده؛ ‏SDProp هر 60 دقیقه اعمالش می‌کند.
- یک ACE روی آن، کنترل همه‌ی گروه‌های ممتاز است و بعد از پاک‌سازی دستی برمی‌گردد.
- ‏detection : ‏5136 روی AdminSDHolder؛ ‏4780 برای زمان.
آنچه می‌سنجد : ‏persistence در AD، فراتر از عضویت.
جواب ضعیف : ‏«یک گروه admin». نه.
پرسش بعدی : ‏adminCount=1 روی حسابی که دیگر admin نیست؟ ‏جواب : ‏inheritance خاموش مانده؛ باید دستی درست شود.

### پاسخ 9 ‏[L3] : هفته‌ی اول نزد مشتری

جواب نمونه :
- اول audit و SACL روی DC، و تست مسیر event.
- ‏Kerberoasting، ‏AS-REP، ‏DCSync، تغییر گروه‌های ممتاز با list ساخته‌شده از AD، ‏service روی DC، ‏Tier 0 در جای اشتباه.
- ‏honeytoken.
- تست مثبت برای هر کدام.
آنچه می‌سنجد : اولویت بر اساس اثر و هزینه‌ی نویز.
جواب ضعیف : نصب همه‌ی rule‌های یک repo عمومی. نویز و بی‌اعتمادی.
پرسش بعدی : کدام را آخر می‌گذاری؟ ‏جواب : ‏PtT و silver، چون hunt هستند و baseline می‌خواهند.

### پاسخ 10 ‏[L3] : تست مثبت

جواب نمونه :
- ‏rule بدون تست مثبت، فرض است.
- ‏logtest با event نمونه برای منطق.
- ‏Atomic Red Team در lab برای کل مسیر event.
- تکرار بعد از هر upgrade.
آنچه می‌سنجد : فرهنگ detection engineering.
جواب ضعیف : ‏«rule را از vendor گرفته‌ایم». ‏vendor مسیر log تو را نمی‌شناسد.
پرسش بعدی : ‏logtest چه چیزی را نمی‌سنجد؟ ‏جواب : رسیدن event از agent؛ ‏XPath، ‏audit و SACL.

### پاسخ 11 ‏[L3] : ترتیب پاک‌سازی

جواب نمونه :
- ‏evidence، بعد قطع دسترسی مهاجم.
- پیدا کردن همه‌ی persistence : ‏ACL ریشه، AdminSDHolder، ‏GPO، حساب، service.
- ‏reset ‏Tier 0 و krbtgt دو بار با فاصله.
- اگر DC آلوده بوده : ساختن DC تازه (R-01 در INC-2027-006).
آنچه می‌سنجد : این‌که password reset را درمان کامل نمی‌دانی.
جواب ضعیف : ‏«همه‌ی password‌ها را عوض می‌کنیم». ‏backdoor‌های ACL می‌مانند.
پرسش بعدی : چرا persistence قبل از reset؟ ‏جواب : وگرنه مهاجم با backdoor دوباره hash‌ها را می‌گیرد.

### پاسخ 12 ‏[L2] : تجربه از lab

جواب نمونه :
- ‏rule ‏DCSync ‏BASE-03 در lab من alert نمی‌داد.
- با تست دیدم 4662 به manager نمی‌رسد؛ ‏XPath ‏agent شاخه‌ی 4662 را درست نمی‌نوشت و `contains()` در XPath ‏Event Log نیست.
- اصلاح با فیلتر روی AccessMask ‏0x100، و تست دوباره.
آنچه می‌سنجد : این‌که واقعاً کار کرده‌ای.
جواب ضعیف : داستان کلی بدون جزئیات قابل‌چک.
پرسش بعدی : حجم چقدر کم شد؟ ‏جواب : عدد واقعی lab خودت را بگو؛ اگر نسنجیده‌ای، همین را بگو.

### پاسخ 13 ‏[L3] : ‏4662 کامل یا فیلتر

جواب نمونه :
- کامل : هر دسترسی به object، حجم بسیار بالا، ولی hunt کامل.
- فیلترشده روی Control Access : ‏DCSync و extended right‌ها را نگه می‌دارد.
- در agent فیلتر کن، ولی یک تست مثبت ‏DCSync بعد از هر تغییر.
- یا فیلتر در agent و شاهد مستقل در شبکه.
آنچه می‌سنجد : ‏trade-off هزینه و پوشش.
جواب ضعیف : ‏«همه را جمع می‌کنیم» بدون عدد، یا «خاموش است چون پر سروصداست».
پرسش بعدی : اگر SIEM ‏license محدود دارد؟ ‏جواب : فیلتر در منبع و نگه داشتن log کامل روی DC با اندازه‌ی کافی برای DFIR.

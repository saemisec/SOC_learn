# BASE-04 : Scripting for analysts

> نسخه‌ها در این فصل : Python 3.10 به بالا (تست با 3.13)، کتابخانهٔ `evtx` نسخهٔ 0.17.0 و `python-evtx` نسخهٔ 0.8.1، `requests` 2.32، Windows PowerShell 5.1 و PowerShell 7.6 LTS / 7.7 (تست با 7.7.1)، Wazuh 4.14.11، jq 1.7، Windows 11 24H2 روی WS01 و WS02، Windows Server 2022 روی DC01، MITRE ATT&CK v20.1.
> هر جا رفتار به نسخه وابسته است، همان‌جا گفته شده.
> نمونه‌داده‌های این فصل ساختگی ولی سازگار هستند: یک روز کامل، 2026-12-12، همهٔ زمان‌ها به UTC و کنارش به وقت تهران (UTC+03:30، بدون DST).
> همهٔ کدها در پوشهٔ `BASE-04/` هستند و متن فصل فقط به آن‌ها ارجاع می‌دهد.

## 1. هدف فصل

‏SIEM همه چیز را نشان می‌دهد، ولی فقط همان چیزی را که برایش rule دارد.
بقیه را باید خودتان از دل داده بیرون بکشید.
این فصل یاد می‌دهد با Python، PowerShell و Bash سه کار را سریع و قابل تکرار انجام دهید : جمع‌آوری داده، parse کردن آن، و خلاصه کردنش به یک جواب.
در کار واقعی SOC این همان لحظه‌ای است که Tier 1 یک export از SIEM را مرتب می‌کند، Tier 2 از یک host مشکوک triage می‌گیرد و هزاران event را به چند خط تبدیل می‌کند، و Tier 3 یک hunt یا یک detection جدید را اول با script ثابت می‌کند و بعد به rule تبدیلش می‌کند.
در پایان فصل یک password spray را پیدا می‌کنید که SIEM هیچ alert مهمی برایش نداد، فقط با خلاصه کردن failed logon‌های یک روز.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

صبح 13 دسامبر است.
داشبورد Wazuh برای دیروز این را نشان می‌دهد :

```text
rule 60122  Logon Failure - Unknown user or bad password   116
rule 60104  Windows audit failure event                      76
rule 60204  Multiple Windows Logon Failures                   5   (همه بین 19:21 و 19:22 UTC، روی WS01)
```

شیفت شب 60204 را دیده.
یک brute force روی حساب محلی `administrator` بوده، هیچ موفقیتی نداشته، ticket بسته شده.
همه چیز آرام به نظر می‌رسد.

حالا همان 116 خط را با یک script ده‌خطی بر اساس «source IP» گروه می‌کنید :

```text
source          fails users no-such-user  verdict hint
10.10.99.5         62    23            4  PASSWORD SPRAY (23 users, median 1 try/user) + BRUTE FORCE on administrator
                                          | SUCCESS from this IP: n.jafari@WS01 type 3 19:58:40Z (23:28)
```

همان IP بعد از brute force، بیست دقیقه آرام و حساب‌به‌حساب امتحان کرده.
هر حساب فقط یک بار.
هیچ‌وقت به آستانهٔ 60204 (هشت شکست در 240 ثانیه) نرسیده.
و آخرش `n.jafari` با موفقیت از همان IP وارد WS01 شده.
‏alert پر سروصدا طعمه بود.
اتفاق اصلی را فقط کسی می‌بیند که داده را خودش خلاصه کند.
این فصل دربارهٔ همین مهارت است.

### 2.2 چرا analyst باید script بنویسد

سه دلیل عملی :

- تکرارپذیری : کاری که با کلیک در UI می‌کنید فردا قابل تکرار نیست. یک script هست، با همان نتیجه.
- مقیاس : UI برای ده event خوب است، نه برای صد هزار event یا ده host.
- مستند بودن : script خودش گزارش روش است. در گزارش حادثه می‌نویسید دقیقاً چه کردید و هر کس دیگری می‌تواند تکرارش کند.

و سه جا که نباید script نوشت :

- وقتی SIEM همان را با یک query می‌دهد. اول query.
- وقتی ابزار استاندارد وجود دارد (Velociraptor، Hayabusa، Chainsaw). script خودتان را با ابزار جاافتاده رقابت ندهید؛ برای چسباندن آن‌ها به هم بنویسید.
- وقتی نمی‌دانید script دقیقاً چه چیزی را عوض می‌کند. یک analyst روی سیستم مشتری فقط می‌خواند، هیچ‌وقت چیزی را «درست» نمی‌کند.

قاعدهٔ این فصل : هر script فقط می‌خواند، خروجی را جای مشخصی می‌نویسد و چیزی را روی سیستم هدف تغییر نمی‌دهد.

### 2.3 قالب‌های داده‌ای که هر روز می‌بینید

| قالب | کجا می‌بینید | نکتهٔ مهم برای parse |
|---|---|---|
| CSV | ‏export از SIEM، Excel، Export-Csv | جداکننده و encoding را چک کنید. فیلدی که ویرگول دارد باید داخل `"` باشد. |
| JSON | خروجی API، config | یک سند کامل است. برای فایل چند گیگابایتی مناسب نیست. |
| JSON Lines (NDJSON) | ‏`alerts.json` در Wazuh، خروجی `journalctl -o json` | هر خط یک JSON مستقل است. خط‌به‌خط بخوانید، کل فایل را در حافظه نبرید. |
| EVTX | ‏`C:\Windows\System32\winevt\Logs\*.evtx` | ‏binary است. با کتابخانه بخوانید، نه با grep. |
| متن آزاد (syslog) | ‏`/var/log/auth.log`، لاگ MikroTik | ساختار ثابت ندارد. regex لازم است. |

‏EVTX از نزدیک :
فایل یک header دارد و بعد chunk‌های 64 کیلوبایتی.
هر chunk چند record دارد.
هر record یک event است که به شکل BinXML ذخیره شده و وقتی می‌خوانیدش به XML تبدیل می‌شود.
این XML همان چیزی است که در Event Viewer در تب Details > XML View می‌بینید.
هر فیلد آن یک اسم ثابت دارد، مثل `TargetUserName` یا `IpAddress`.
متن قشنگی که در تب General می‌بینید (Message) ترجمه‌شده و وابسته به زبان سیستم است.
پس همیشه روی اسم فیلد XML کار کنید، نه روی Message.

### 2.4 ‏event‌های logon که این فصل با آن‌ها کار می‌کند

| Event ID | کجا ثبت می‌شود | یعنی چه |
|---|---|---|
| 4624 | ماشینی که کاربر به آن وارد شده | ‏logon موفق |
| 4625 | ماشینی که کاربر سعی کرده به آن وارد شود | ‏logon ناموفق |
| 4771 | ‏DC | ‏Kerberos pre-authentication ناموفق (معمولاً رمز غلط) |
| 4776 | ‏DC (یا ماشین محلی برای حساب محلی) | ‏NTLM credential validation، موفق یا ناموفق |

نکتهٔ کلیدی :
یک logon ناموفق دامنه‌ای معمولاً دو رد می‌گذارد.
یک 4625 روی ماشین مقصد، و یک 4771 یا 4776 روی DC.
اگر هر دو را بشمارید، هر شکست را دو بار شمرده‌اید.
اگر فقط DC را نگاه کنید، 4625 را نمی‌بینید.
در 4625 روی DC فقط logon به خود DC ثبت می‌شود، نه logon به WS01.

‏Logon Type در 4624 و 4625 (از مستند Microsoft برای 4625) :

| Logon Type | اسم | مثال واقعی |
|---|---|---|
| 2 | Interactive | تایپ رمز پشت صفحهٔ WS01 |
| 3 | Network | ‏SMB، دسترسی به share، اسکنرها، NLA در RDP |
| 4 | Batch | ‏scheduled task |
| 5 | Service | سرویس با حساب مشخص |
| 7 | Unlock | باز کردن قفل صفحه |
| 8 | NetworkCleartext | ‏IIS Basic auth، رمز به‌صورت متن به LSA رسیده |
| 9 | NewCredentials | ‏`runas /netonly` |
| 10 | RemoteInteractive | ‏RDP |
| 11 | CachedInteractive | ‏logon با credential کش‌شده وقتی DC در دسترس نیست |

یک تلهٔ رایج :
وقتی RDP با NLA است، رمز غلط معمولاً به‌صورت 4625 با Logon Type 3 ثبت می‌شود، نه 10.
چون احراز هویت در مرحلهٔ NLA و روی شبکه شکست خورده و session گرافیکی هنوز ساخته نشده.
‏Type 10 را فقط در logon موفق RDP می‌بینید.
این رفتار را در lab خودتان با یک رمز غلط RDP چک کنید، چون به تنظیم NLA بستگی دارد.

‏Status و SubStatus در 4625 :

| کد | معنی | برداشت analyst |
|---|---|---|
| ‏`0xc000006d` | ‏Status عمومی : نام کاربری یا رمز غلط | جزئیات در SubStatus است |
| ‏`0xc000006a` | رمز غلط برای حسابی که وجود دارد | مهاجم نام درست را می‌داند |
| ‏`0xc0000064` | حساب وجود ندارد | حدس زدن نام کاربری؛ چند تا پشت هم یعنی enumeration |
| ‏`0xc0000072` | حساب disabled است | حساب کارمند رفته؛ چه کسی هنوز از آن استفاده می‌کند؟ |
| ‏`0xc0000234` | حساب lock شده | ‏lockout policy کار کرده، یا کسی دارد DoS می‌کند |
| ‏`0xc000006f` | بیرون از ساعت مجاز | – |
| ‏`0xc0000070` | از workstation غیرمجاز | – |
| ‏`0xc0000071` | رمز منقضی شده | معمولاً کاربر واقعی |
| ‏`0xc0000193` | حساب منقضی شده | – |
| ‏`0xc000015b` | این Logon Type برای کاربر مجاز نیست | مثلاً کاربر عادی با RDP روی سرور |

در 4771 فیلد Status کد Kerberos است، نه NTSTATUS : `0x18` یعنی رمز غلط، `0x12` یعنی حساب disabled یا expired یا locked، `0x17` یعنی رمز منقضی.

یک جزئیات کوچک که script را خراب می‌کند :
‏Windows این کدها را در XML با حروف کوچک می‌نویسد (`0xc000006d`)، ولی مستندها و بیشتر مقاله‌ها با حروف بزرگ (`0xC000006D`).
اگر مقایسه را case-sensitive انجام دهید، هیچ چیز match نمی‌شود.
همهٔ scriptهای این فصل hex را به یک شکل استاندارد تبدیل می‌کنند.

### 2.5 ‏regex برای analyst

‏regex زبانی برای توصیف الگوی متن است.
برای analyst یعنی تبدیل یک خط syslog به فیلد.
این خط از `/var/log/auth.log` روی SRV-LNX01 است :

```text
2026-12-12T19:05:06.377420+00:00 srv-lnx01 sshd[3313]: Failed password for root from 10.10.99.5 port 40118 ssh2
```

‏regex با named group :

```text
(?P<ts>\S+)\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)
```

هر تکه چه می‌کند :

- ‏`(?P<user>...)` : یک named group. در Python با `m.group("user")` برمی‌گردد. در PowerShell همان `(?<user>...)` است و از `$Matches.user` می‌خوانید.
- ‏`\S+` : یک یا چند کاراکتر غیر فاصله. امن‌تر از `.*` است.
- ‏`(?:-session)?` : گروه بدون capture، اختیاری. ‏OpenSSH 9.8 به بعد پیام‌های احراز هویت را از پروسهٔ `sshd-session` می‌نویسد. ‏Ubuntu 24.04 نسخهٔ 9.6p1 دارد و هنوز `sshd` می‌نویسد. ‏regex شما باید هر دو را بپذیرد، وگرنه بعد از upgrade بی‌صدا هیچ چیز match نمی‌کند.
- ‏`(?P<invalid>invalid user )?` : کاربری که وجود ندارد. sshd آن را با همین عبارت علامت می‌زند.
- ‏`(?P<user>\S*)` : ستاره، نه بعلاوه. مهاجم‌ها گاهی نام کاربری خالی می‌فرستند و خط `Failed password for invalid user  from` با دو فاصله ثبت می‌شود.

پنج قاعده که در عمل جواب می‌دهد :

- ‏regex را یک بار compile کنید و روی میلیون‌ها خط استفاده کنید.
- ‏`.*` حریص است و تا آخر خط می‌رود. هر جا می‌توانید `\S+` یا `[^,]+` بنویسید.
- ‏IPv4 را با `\d{1,3}(\.\d{1,3}){3}` بگیرید ولی بعد با کتابخانه (`ipaddress` در Python) اعتبارسنجی کنید. `999.1.1.1` هم با آن regex match می‌شود.
- ‏regex را روی نمونهٔ واقعی تست کنید، شامل خط‌های عجیب : نام خالی، IPv6، نام با فاصله.
- مراقب الگوهای تودرتو مثل `(a+)+` باشید. روی ورودی بد، زمان اجرا انفجاری می‌شود (ReDoS). لاگی که مهاجم در آن نوشته، ورودی بد است.

### 2.6 ‏REST API برای enrichment و برای Wazuh

یک REST API یعنی درخواست HTTP به یک URL، و جواب معمولاً JSON.
برای analyst چهار چیز مهم است : احراز هویت، صفحه‌بندی، محدودیت نرخ و TLS.

الگوهای رایج احراز هویت :

| الگو | مثال | نکته |
|---|---|---|
| ‏API key در header | ‏AbuseIPDB : `Key: <key>`، VirusTotal : `x-apikey: <key>` | ‏key را در URL نگذارید؛ در لاگ proxy ثبت می‌شود |
| ‏Basic auth و بعد token | ‏Wazuh server API : ‏POST با Basic، گرفتن JWT، بعد `Authorization: Bearer <token>` | ‏token منقضی می‌شود، script باید دوباره login کند |
| ‏Basic auth مستقیم | ‏Wazuh indexer (OpenSearch) | برای هر درخواست، پس حتماً روی HTTPS |

‏Wazuh دو API جدا دارد و قاطی کردنشان رایج‌ترین اشتباه است :

```mermaid
flowchart LR
    A["analyst script<br/>Python / PowerShell"] -->|"POST /security/user/authenticate<br/>Basic -> JWT"| S["Wazuh server API<br/>10.10.10.50:55000"]
    A -->|"POST /wazuh-alerts-4.x-*/_search<br/>Basic auth"| I["Wazuh indexer API<br/>10.10.10.50:9200"]
    S --> M["agents، groups، syscollector<br/>rules، logtest"]
    I --> AL["alertها<br/>(همان چیزی که داشبورد نشان می‌دهد)"]
```

- ‏**server API (پورت 55000)** : اطلاعات manager و agent‌ها. فهرست agent‌ها، وضعیتشان، inventory (پروسه‌ها و پورت‌های هر agent از syscollector). ‏alert برنمی‌گرداند.
- ‏**indexer API (پورت 9200)** : خود alert‌ها در index‌های `wazuh-alerts-4.x-*`. همان OpenSearch REST API است.

جریان احراز هویت server API در Wazuh 4.14.11 (از OpenAPI spec همان نسخه) :

- ‏`POST /security/user/authenticate` با HTTP Basic. جواب : `{"data": {"token": "..."}}`. با `?raw=true` فقط خود token برمی‌گردد.
- ‏`GET` روی همان مسیر هنوز کار می‌کند ولی در spec به‌عنوان deprecated علامت خورده. از POST استفاده کنید.
- ‏token بعد از `auth_token_exp_timeout` ثانیه منقضی می‌شود که پیش‌فرضش 900 است.
- ‏`DELETE /security/user/authenticate` یعنی logout و همهٔ token‌های آن کاربر را باطل می‌کند.
- پیش‌فرض `max_request_per_minute` برابر 300 است. اگر رد شوید، HTTP 429 می‌گیرید.
- بعد از تعداد زیادی login ناموفق (`max_login_attempts`، پیش‌فرض 50) IP شما برای `block_time` (پیش‌فرض 300 ثانیه) بلاک می‌شود.

صفحه‌بندی :
جواب‌های Wazuh در `data.affected_items` هستند و کل تعداد در `data.total_affected_items`.
با `offset` و `limit` صفحه‌به‌صفحه جلو بروید.
پیش‌فرض `limit` برابر 500 است و spec می‌گوید تا 100000 مجاز است ولی بیشتر از 500 توصیه نمی‌شود.

در Wazuh 5.0 (که موقع نوشتن این فصل هنوز release candidate است) API تغییر می‌کند.
قبل از upgrade، endpoint‌ها را دوباره با spec نسخهٔ جدید چک کنید.

### 2.7 ‏PowerShell برای جمع‌آوری داده

سه cmdlet ستون این فصل هستند :

- ‏**Get-WinEvent** : خواندن event log. با `-FilterHashtable` یا `-FilterXPath` فیلتر سمت سرویس event log انجام می‌شود، نه بعد از خواندن همه چیز.
- ‏**Get-Process** : پروسه‌های در حال اجرا. سریع است ولی command line و parent را مستقیم نمی‌دهد.
- ‏**Get-CimInstance Win32_Process** : همان پروسه‌ها با `CommandLine`، `ParentProcessId`، `CreationDate` و `ExecutablePath`. برای triage این را می‌خواهید.

‏`Get-WmiObject` در PowerShell 7 وجود ندارد.
همیشه `Get-CimInstance` بنویسید که در هر دو نسخه کار می‌کند.

فیلتر درست در Get-WinEvent :

```powershell
# بد : همهٔ Security log را می‌خواند، بعد در PowerShell فیلتر می‌کند. روی DC شلوغ دقیقه‌ها طول می‌کشد.
Get-WinEvent -LogName Security | Where-Object { $_.Id -eq 4625 }

# خوب : فیلتر به سرویس event log می‌رود.
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) }
```

کلیدهای FilterHashtable در مستند PowerShell 7.6 :
‏`LogName`، `ProviderName`، `Path`، `Keywords`، `ID`، `Level`، `StartTime`، `EndTime`، `UserID`، `Data`، `<named-data>` و `SuppressHashFilter`.
‏wildcard فقط در مقدار `LogName` و `ProviderName` کار می‌کند.
مستند نسخهٔ 5.1 فقط ده کلید اول را فهرست کرده؛ `<named-data>` و `SuppressHashFilter` فقط در مستند 7 آمده‌اند.
هر دو مستند می‌گویند کلیدی که شناخته نشود به‌عنوان اسم یک فیلد EventData تفسیر می‌شود.
من رفتار `<named-data>` را روی 5.1 تست نکرده‌ام.
برای فیلتر روی یک فیلد EventData که در هر دو نسخه قطعاً کار کند، از XPath استفاده کنید :

```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4625)] and EventData[Data[@Name='TargetUserName']='n.jafari']]"
```

تفاوت‌های Windows PowerShell 5.1 و PowerShell 7 که در کار analyst مهم است :

| موضوع | ‏Windows PowerShell 5.1 | ‏PowerShell 7.x |
|---|---|---|
| کجا هست | روی هر Windows 10/11 و Server 2016 به بعد، از قبل نصب | باید نصب شود؛ 7.6 نسخهٔ LTS است (پشتیبانی تا نوامبر 2028) |
| ‏encoding پیش‌فرض `Export-Csv` | ‏ASCII (حروف فارسی خراب می‌شود) | ‏utf8NoBOM |
| ‏encoding پیش‌فرض `Out-File` و `>` | ‏UTF-16LE | ‏utf8NoBOM |
| ‏`Export-Csv -NoTypeInformation` | لازم است، وگرنه خط اول `#TYPE` می‌گیرد | پیش‌فرض است |
| ‏cert خودامضا در Invoke-RestMethod | باید callback در `ServicePointManager` بنویسید | ‏`-SkipCertificateCheck` |
| ‏`ConvertFrom-Json` | تاریخ‌ها رشته می‌مانند | رشته‌های ISO 8601 به `DateTime` تبدیل می‌شوند (روی 7.7.1 دیدم) |
| ‏`Get-WmiObject` | هست | نیست؛ `Get-CimInstance` |
| ‏`??`، `?:`، `ForEach-Object -Parallel` | نیست | هست |

قاعدهٔ این فصل :
‏scriptهای جمع‌آوری که روی ماشین مشتری اجرا می‌شوند با 5.1 سازگار نوشته شده‌اند، چون روی host مشتری نمی‌توانید PowerShell 7 نصب کنید.
‏encoding را همیشه صریح بنویسید : `-Encoding UTF8`.

نسخه‌ها : PowerShell 7.7.0 در 10 نوامبر 2026 منتشر شد و 7.4 و 7.5 همان روز از پشتیبانی خارج شدند.
برای ماشین analyst نسخهٔ LTS یعنی 7.6 را پیشنهاد می‌کنم.

### 2.8 ‏Bash pipeline

فلسفهٔ pipeline : هر ابزار یک کار کوچک می‌کند و خروجی‌اش ورودی بعدی است.
برای خلاصه کردن لاگ، این شش ابزار نود درصد کار را می‌کنند :

| ابزار | کار | مثال کوچک |
|---|---|---|
| grep | فیلتر خط | ‏`grep -E 'Failed password' /var/log/auth.log` |
| awk | برش و محاسبه روی ستون | ‏`awk '{print $(NF-3)}'` (چهارمین فیلد از آخر) |
| cut | برش ساده | ‏`cut -f1,2` روی TSV |
| ‏sort، uniq -c | شمارش | ‏`sort \| uniq -c \| sort -rn` |
| jq | ‏JSON | ‏`jq -r '.rule.id'` |
| zcat | خواندن فایل‌های چرخیده‌شدهٔ gz | ‏`zcat auth.log.2.gz` |

الگوی طلایی شمارش :

```bash
... | sort | uniq -c | sort -rn | head
```

‏`uniq` فقط خط‌های تکراری کنار هم را یکی می‌کند.
بدون `sort` قبلش، نتیجهٔ غلط می‌گیرید و هیچ خطایی هم نمی‌بینید.

### 2.9 داده‌های حساس، credential و زنجیرهٔ نگهداری

این بخش در کار با مشتری از خود کد مهم‌تر است.

- ‏**credential هرگز در کد نیست.** نه در script، نه در command line (در history شل و در فهرست پروسه‌ها دیده می‌شود)، نه در ticket. از متغیر محیطی یا `Get-Credential` یا یک secret manager استفاده کنید. همهٔ scriptهای این فصل فقط از متغیر محیطی می‌خوانند.
- ‏**کمترین دسترسی.** برای Wazuh API یک کاربر با نقش `readonly` بسازید، نه `wazuh`. برای indexer یک کاربر read-only، نه `admin`.
- ‏**TLS را خاموش نکنید.** ‏`-k` در curl و `verify=False` در Python فقط در lab. راه درست : root CA آزمایشگاه (`root-ca.pem` از `wazuh-certificates.tar`) را trust کنید.
- ‏**لاگ مشتری داده حساس است.** نام کاربری، IP داخلی و command line (که گاهی رمز دارد) را فقط در پوشهٔ case نگه دارید. قبل از فرستادن گزارش به بیرون از تیم، نام‌ها را pseudonymize کنید.
- ‏**IP داخلی را به سرویس بیرونی نفرستید.** ‏enrichment فقط برای IP عمومی است. ‏VirusTotal صریحاً می‌گوید هر indicator که query کنید به dataset آن اضافه می‌شود.
- ‏**روی کپی کار کنید.** ‏EVTX اصلی را دست نزنید. کپی بگیرید، SHA-256 را ثبت کنید و فقط روی کپی parse کنید.

جاهایی از این فصل که با داده حساس سر و کار دارند با این علامت مشخص شده‌اند : **⚠ داده حساس**.

### 2.10 ‏Technique‌های این فصل

همه با ATT&CK v20.1.

| Technique | ID | چه چیزی در این فصل |
|---|---|---|
| Brute Force: Password Guessing | T1110.001 | چهل تلاش روی `administrator` محلی WS01 |
| Brute Force: Password Spraying | T1110.003 | یک رمز روی 23 حساب، آهسته |
| Valid Accounts: Domain Accounts | T1078.002 | ‏logon موفق `n.jafari` بعد از spray |
| Remote Services: SMB/Windows Admin Shares | T1021.002 | کانال تلاش‌ها و logon موفق (پورت 445) |

نکته : Wazuh در rule 60122 (همان 4625) technique را T1531 (Account Access Removal) گذاشته.
این mapping برای یک logon ناموفق گمراه‌کننده است.
در گزارش خودتان mapping را از رفتار بسازید، نه از برچسب rule.

## 3. SOC in Action

### 3.1 ‏Topology این فصل

```mermaid
flowchart LR
    subgraph ATK["attacker segment 10.10.99.0/24"]
        K["attacker (Kali)<br/>10.10.99.5"]
    end
    R["MikroTik<br/>LAN 10.10.10.1"]
    subgraph LAN["corp.internal 10.10.10.0/24"]
        DC["DC01<br/>10.10.10.10<br/>agent 001"]
        W1["WS01<br/>10.10.10.21<br/>agent 002"]
        W2["WS02<br/>10.10.10.22<br/>agent 004"]
        L["SRV-LNX01<br/>10.10.10.30<br/>agent 003<br/>(analysis host در این فصل)"]
        WZ["Wazuh manager + indexer<br/>10.10.10.50"]
    end
    K -->|"SMB 445"| R --> W1
    W1 -->|"4776 / 4771"| DC
    DC & W1 & W2 & L -->|"agent 1514/tcp"| WZ
    R -->|"syslog"| L
    L -->|"API 55000 / 9200"| WZ
```

- ‏Security Onion در این فصل استفاده نمی‌شود.
- ماشین جدیدی اضافه نمی‌شود. SRV-LNX01 (ساخته‌شده در BASE-02) نقش ماشین analysis را دارد : Python، jq و PowerShell 7 روی آن نصب می‌کنیم. RAM اضافه لازم نیست.
- اگر ترجیح می‌دهید روی laptop خودتان کار کنید، همهٔ scriptهای Python و Bash آنجا هم اجرا می‌شوند. فقط به 10.10.10.50 دسترسی شبکه لازم دارید.
- ‏agent ID‌ها : DC01 = 001، WS01 = 002، SRV-LNX01 = 003 (از BASE-02)، WS02 = 004.
- آدرس LAN روتر MikroTik در این فصل 10.10.10.1 فرض شده؛ attacker segment روی `ether3` و LAN روی `ether2`.

فایل‌های این فصل :

| فایل | زبان | کار |
|---|---|---|
| ‏`BASE-04/BASE-04-evtx2json.py` | Python | ‏EVTX به JSON Lines و شمارش Logon Type |
| ‏`BASE-04/BASE-04-failed-logon-summary.py` | Python | سناریو : خلاصهٔ failed logon به تفکیک user و IP |
| ‏`BASE-04/BASE-04-parse-text-logs.py` | Python | ‏regex روی auth.log و لاگ MikroTik، استخراج IOC |
| ‏`BASE-04/BASE-04-enrich-ip.py` | Python | ‏enrichment با AbuseIPDB، VirusTotal و InternetDB |
| ‏`BASE-04/BASE-04-wazuh-api.py` | Python | ‏Wazuh server API و indexer |
| ‏`BASE-04/BASE-04-make-sample-day.py` | Python | ساخت دوبارهٔ نمونه‌داده‌های فصل |
| ‏`BASE-04/BASE-04-Get-FailedLogonReport.ps1` | PowerShell | ‏Get-WinEvent برای failed logon و export به CSV |
| ‏`BASE-04/BASE-04-Invoke-TriageCollector.ps1` | PowerShell | ‏triage collector یک host |
| ‏`BASE-04/BASE-04-Get-WazuhAgents.ps1` | PowerShell | ‏Wazuh API از PowerShell 5.1 و 7 |
| ‏`BASE-04/BASE-04-Setup-SprayLab.ps1` | PowerShell | ساخت و پاک کردن حساب‌های lab روی DC01 |
| ‏`BASE-04/BASE-04-alerts-summary.sh` | Bash | خلاصهٔ alerts.json با jq |
| ‏`BASE-04/BASE-04-selftest.sh` | Bash | تست آفلاین همهٔ ابزارها روی نمونه‌داده |
| ‏`BASE-04/BASE-04-wazuh-rules.xml` | Wazuh XML | ‏rule‌های spray (افزوده) |
| ‏`BASE-04/BASE-04-requirements.txt` | pip | بسته‌های Python |
| ‏`BASE-04/BASE-04-spray-users.txt` | متن | فهرست حساب‌های شبیه‌سازی spray |
| ‏`BASE-04/BASE-04-sample-*.jsonl/.json/.csv/.log/.txt` | داده | نمونه‌داده‌های یک روز (ساختگی) |

### 3.2 آماده‌سازی

**روی SRV-LNX01 : محیط Python**

```bash
# SRV-LNX01 (10.10.10.30), bash as sysadmin
sudo apt update && sudo apt install -y python3-venv jq git
git clone https://github.com/saemisec/SOC_learn.git ~/SOC_learn
cd ~/SOC_learn/BASE-04
python3 -m venv ~/venv-base04
~/venv-base04/bin/pip install -r BASE-04-requirements.txt
PY=~/venv-base04/bin/python ./BASE-04-selftest.sh
```

- ‏`python3 -m venv` : یک محیط جدا. بسته‌ها را روی Python سیستم نصب نکنید؛ Ubuntu 24.04 اصلاً اجازه نمی‌دهد (PEP 668، خطای `externally-managed-environment`).
- ‏`BASE-04-selftest.sh` : همهٔ ابزارها را روی نمونه‌داده اجرا می‌کند. خروجی درست، یازده خط `PASS` و در آخر `passed=11 failed=0` است. اگر pwsh نصب نباشد یک خط `SKIP` می‌بینید و `passed=10`.

**روی SRV-LNX01 : PowerShell 7 (اختیاری، برای اجرای scriptهای ps1 روی CSV)**

```bash
# SRV-LNX01, bash. Microsoft package repo for Ubuntu 24.04
source /etc/os-release
wget -q https://packages.microsoft.com/config/ubuntu/$VERSION_ID/packages-microsoft-prod.deb
sudo dpkg -i packages-microsoft-prod.deb && sudo apt update && sudo apt install -y powershell
pwsh -NoLogo -Command '$PSVersionTable.PSVersion.ToString()'
```

پکیج `powershell` در این repo نسخهٔ جاری (7.7.x) را نصب می‌کند.

**روی DC01 : حساب‌های lab**

```powershell
# DC01, elevated PowerShell, from the BASE-04 folder
.\BASE-04-Setup-SprayLab.ps1
```

خروجی مورد انتظار :

```text
created: a.rezaei
...
created: n.jafari (WEAK password, lab only)
created: k.mousavi (disabled)
Domain lockout threshold: 0 (0 = never lock), observation window: 00:30:00
```

- ‏script یک OU به اسم `BASE04-Lab` می‌سازد. ‏`m.ahmadi`، `it.admin` و `svc-sql` از BASE-01 و BASE-03 هستند و دست نمی‌خورند.
- ‏`n.jafari` عمداً رمز ضعیف `Winter2026!` دارد. این فقط در lab است.
- خط آخر lockout policy دامنه را نشان می‌دهد. اگر lab شما lockout دارد، spray باید زیر آستانه بماند؛ همین کاری است که مهاجم واقعی می‌کند.

**روی WS01 : باز کردن SMB برای lab**

```powershell
# WS01, elevated PowerShell
Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' | Where-Object Direction -eq Inbound | Select-Object DisplayName, Enabled, Profile
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'
Get-SmbServerConfiguration | Select-Object InvalidAuthenticationDelayTimeInMs
```

- خط اول وضعیت فعلی را نشان می‌دهد. قبل از تغییر، نگاه کنید چه چیزی را عوض می‌کنید.
- خط سوم SMB authentication rate limiter را نشان می‌دهد. روی Windows 11 24H2 و Server 2025 به‌طور پیش‌فرض روشن است و بعد از هر احراز هویت NTLM ناموفق 2000 میلی‌ثانیه صبر می‌کند. این را در timeline مهاجم خواهید دید.
- در مسیر MikroTik باید از 10.10.99.0/24 به 10.10.10.21:445 اجازه باشد و log شود (rule با `action=log` و prefix مثلاً `ATK-SEG`).

### 3.3 مرحله 1 : شبیه‌سازی brute force و password spray

فقط در lab ایزوله.
ابزار : NetExec (`nxc`) که روی Kali هست و ابزار عمومی شناخته‌شده است.

‏**brute force روی حساب محلی administrator**

```bash
# attacker 10.10.99.5, bash (Kali). passwords.txt = 40 wrong passwords, one per line
nxc smb 10.10.10.21 -u administrator -p passwords.txt --local-auth
```

- ‏`--local-auth` : حساب محلی WS01، نه حساب دامنه. پس DC هیچ 4776‌ای نمی‌بیند؛ فقط WS01 لاگ می‌کند.
- ‏rate limiter ویندوز بین هر شکست حدود دو ثانیه فاصله می‌اندازد.

‏**password spray آهسته روی حساب‌های دامنه**

```bash
# attacker 10.10.99.5, bash. One password, every account once, 45-55 s apart
while read -r u; do
  nxc smb 10.10.10.21 -u "$u" -p 'Winter2026!' -d corp.internal
  sleep $((45 + RANDOM % 11))
done < BASE-04-spray-users.txt
```

- فهرست کاربران در `BASE-04/BASE-04-spray-users.txt` است : 17 حساب واقعی، 4 حساب ناموجود (`admin`، `test`، `backup`، `scanner`)، یک حساب disabled و `n.jafari` در آخر.
- ‏`sleep` بین 45 تا 55 ثانیه : یعنی در هر پنجرهٔ 240 ثانیه‌ای حداکثر پنج تلاش. rule 60204 در Wazuh 4.14.11 هشت تلاش در 240 ثانیه می‌خواهد. پس آتش نمی‌کند.
- این‌جا همان چیزی را می‌سازید که در 2.1 دیدید.

‏ATT&CK : T1110.001 برای اولی، T1110.003 برای دومی، T1078.002 برای logon موفق در آخر.

### 3.4 مرحله 2 : گرفتن کپی EVTX و تبدیل آن به JSON

**گرفتن کپی سالم روی WS01** — **⚠ داده حساس**

```powershell
# WS01, elevated PowerShell
New-Item -ItemType Directory -Path C:\IR\C031 -Force | Out-Null
wevtutil epl Security C:\IR\C031\WS01-Security.evtx
Get-FileHash -Algorithm SHA256 C:\IR\C031\WS01-Security.evtx | Format-List
```

- ‏`wevtutil epl` (export-log) یک کپی سازگار از log زنده می‌سازد. کپی مستقیم فایل `C:\Windows\System32\winevt\Logs\Security.evtx` معمولاً با خطای «فایل در حال استفاده» شکست می‌خورد.
- ‏SHA-256 را در یادداشت case بنویسید. هر کسی بعداً می‌تواند ثابت کند فایل تغییر نکرده.
- فایل را با `scp` یا share امن به SRV-LNX01 ببرید، نه با ایمیل یا پیام‌رسان.

**تبدیل به JSON Lines**

```bash
# SRV-LNX01, bash, in ~/SOC_learn/BASE-04, file copied to ~/cases/C031/
~/venv-base04/bin/python BASE-04-evtx2json.py ~/cases/C031/WS01-Security.evtx \
    --event-id 4624 4625 --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z \
    -o ~/cases/C031/ws01-logons.jsonl
```

- ‏`--event-id` : فقط این ID‌ها. بقیه در خروجی نمی‌آیند ولی parser همهٔ record‌ها را می‌خواند.
- ‏`--start` / `--end` : به UTC. زمان EVTX همیشه UTC است (`SystemTime`).
- ‏`-o` : خروجی JSONL. بدون آن روی stdout می‌آید و می‌توانید pipe کنید.
- ‏`--backend` : پیش‌فرض `auto` است یعنی اول `evtx` و اگر نبود `python-evtx`.

خروجی روی stderr :

```text
[info] backend=evtx sha256=<SHA-256 کپی> file=/home/sysadmin/cases/C031/WS01-Security.evtx
[info] records read=... kept=...
```

‏script قبل از parse هش فایل را چاپ می‌کند.
این هش باید با هشی که روی WS01 گرفتید یکی باشد.
اگر نیست، فایل در راه عوض شده یا فایل اشتباهی را دارید.

چرا کتابخانهٔ `evtx` و نه `python-evtx` :

| – | ‏`evtx` (pyevtx-rs) | ‏`python-evtx` |
|---|---|---|
| هسته | ‏Rust | ‏Python خالص |
| آخرین انتشار (PyPI) | ‏0.17.0، 5 دسامبر 2026 | ‏0.8.1، 2 مه 2025 |
| Python | ‏3.10 به بالا | ‏3.9 به بالا |
| سرعت | خیلی سریع | کند، روی فایل چند صد مگابایتی دقیقه‌ها |
| زمان | دقت 100 نانوثانیه، مثل Windows | از float عبور می‌کند؛ در تست من حدود یک میکروثانیه اختلاف داشت |

هر دو را روی نمونهٔ Security واقعی که با سورس `evtx` می‌آید (`Security_short_selected.evtx`) تست کردم.
همهٔ فیلدهای EventData یکی درآمدند، جز زمان که در `python-evtx` یک میکروثانیه کمتر بود.
روی record‌های قدیمی System و classic دو backend در فرمت چند فیلد زمانی و binary فرق داشتند.
درس : در یک case فقط با یک parser کار کنید و نسخه‌اش را در گزارش بنویسید.

یک record از خروجی (4625 از همان نمونهٔ واقعی؛ نمونهٔ کتابخانه است، نه lab ما) :

```json
{"TimeCreated": "2016-06-29T15:24:36.6860000Z", "EventID": 4625, "EventRecordID": 319457832, "Computer": "temporal", "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing", "Level": 0, "Keywords": "0x8010000000000000", "SubjectUserSid": "S-1-5-18", "SubjectUserName": "TEMPORAL$", "SubjectDomainName": "WORKGROUP", "SubjectLogonId": "0x3e7", "TargetUserSid": "S-1-0-0", "TargetUserName": "Administrator", "TargetDomainName": "TEMPORAL", "Status": "0xc000006d", "FailureReason": "%%2313", "SubStatus": "0xc000006a", "LogonType": "10", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate", "WorkstationName": "TEMPORAL", "TransmittedServices": "-", "LmPackageName": "-", "KeyLength": "0", "ProcessId": "0xc38", "ProcessName": "C:\\Windows\\System32\\winlogon.exe", "IpAddress": "23.94.153.202", "IpPort": "60167"}
```

‏`Keywords` برابر `0x8010000000000000` یعنی Audit Failure و `0x8020000000000000` یعنی Audit Success.
‏`FailureReason` برابر `%%2313` یک کد پیام است که Event Viewer آن را به «Unknown user name or bad password» ترجمه می‌کند.
فیلد `LogonType` در این نمونه 10 است چون این سیستم قدیمی و بدون NLA بوده.

**شمارش Logon Type**

```bash
# SRV-LNX01, bash
~/venv-base04/bin/python BASE-04-evtx2json.py --from-jsonl BASE-04-sample-security-2026-12-12.jsonl --count-logon-types
```

خروجی روی نمونه‌دادهٔ فصل :

```text
EventID  LogonType  Name                       Count
4624     3          Network                      100
4624     5          Service                       72
4624     2          Interactive                    2
4624     7          Unlock                         2
4624     10         RemoteInteractive              1
4625     3          Network                       63
4625     4          Batch                         48
4625     2          Interactive                    5
```

خواندن این جدول :

- ‏4624 Type 3 صدتایی : بیشترش machine account‌ها (`WS01$`، `WS02$`) هستند که با DC کار می‌کنند. عادی.
- ‏4624 Type 5 : سرویس‌ها با SYSTEM. نویز. Wazuh هم این‌ها را با rule 60232 (level 0) دور می‌ریزد.
- ‏4625 Type 4 چهل‌وهشت‌تایی : batch یعنی scheduled task. چهل‌وهشت در روز یعنی هر 30 دقیقه یک بار. این مهاجم نیست، یک credential کهنه است. در سناریو بازش می‌کنیم.
- ‏4625 Type 3 شصت‌وسه‌تایی : این جای اصلی ماجراست.
- ‏4624 Type 10 فقط یکی : یک RDP موفق در کل روز. حتماً ببینید چه کسی بوده.

### 3.5 مرحله 3 : PowerShell برای جمع‌آوری

‏**Get-WinEvent مستقیم**

```powershell
# WS01, elevated PowerShell : last 24 h of 4625, newest first, first 5
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 5 |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); User = $d.TargetUserName
                           Ip = $d.IpAddress; Type = $d.LogonType; Sub = $d.SubStatus }
    } | Format-Table -AutoSize
```

- ‏`-MaxEvents 5` : جدیدترین‌ها اول برمی‌گردند (ترتیب پیش‌فرض). برای قدیمی‌ترها `-Oldest`.
- ‏`$_.ToXml()` و `[xml]` : فیلدها را با اسم می‌خوانید. `$_.Properties[5]` هم کار می‌کند ولی شمارهٔ فیلد در نسخه‌های مختلف event جابه‌جا می‌شود.
- ‏`TimeCreated` در PowerShell به وقت محلی است. برای timeline همیشه `.ToUniversalTime()`.

خروجی نمونه (WS01، بعد از مرحلهٔ 1) :

```text
Time                              User      Ip         Type Sub
----                              ----      --         ---- ---
2026-12-12T19:58:21.4160000Z      svc-sql   10.10.99.5 3    0xc000006a
2026-12-12T19:57:31.6520000Z      it.admin  10.10.99.5 3    0xc000006a
2026-12-12T19:56:35.6640000Z      m.ahmadi  10.10.99.5 3    0xc000006a
2026-12-12T19:55:40.2150000Z      o.bagheri 10.10.99.5 3    0xc000006a
2026-12-12T19:54:51.9490000Z      t.salehi  10.10.99.5 3    0xc000006a
```

همین پنج خط کافی است که شک کنید : پنج کاربر مختلف، یک IP، فاصلهٔ حدود 50 ثانیه.

‏**script کامل : BASE-04-Get-FailedLogonReport.ps1** — **⚠ داده حساس**

```powershell
# WS01, elevated PowerShell : failures of 2026-12-12 (UTC day) + successes, export CSV
.\BASE-04-Get-FailedLogonReport.ps1 -Date 2026-12-12 -IncludeSuccess -ExportCsv C:\IR\C031\ws01-logons.csv

# analyst workstation : DC-side view on DC01 (needs Event Log Readers or admin, and Remote Event Log Management firewall rules)
.\BASE-04-Get-FailedLogonReport.ps1 -ComputerName DC01 -Date 2026-12-12 -IncludeDcEvents -ExportCsv C:\IR\C031\dc01.csv

# SRV-LNX01, pwsh : summarize the chapter's sample CSV without Windows
pwsh ./BASE-04-Get-FailedLogonReport.ps1 -FromCsv ./BASE-04-sample-failed-logons-2026-12-12.csv
```

پارامترهای مهم :

- ‏`-Date` : روز UTC. پیش‌فرض دیروز. script آن را به StartTime و EndTime محلی تبدیل می‌کند تا روی هر کامپیوتری همان روز را بگیرد.
- ‏`-IncludeDcEvents` : 4771 و 4776 را هم می‌گیرد. فقط روی DC معنی دارد.
- ‏`-IncludeSuccess` : 4624 (جز Type 5) را هم می‌گیرد تا «موفقیت بعد از شکست» دیده شود.
- ‏`-Path` : به‌جای log زنده، یک کپی EVTX را می‌خواند.
- ‏`-FromCsv` : هیچ چیز جمع نمی‌کند، فقط CSV موجود را خلاصه می‌کند. روی Linux با pwsh هم کار می‌کند.

خروجی `-FromCsv` روی نمونه :

```text
Failed logons: 116   window 2026-12-12T00:00:07.0020000Z -> 2026-12-12T23:30:07.8990000Z (UTC; Tehran = UTC+03:30)
  EventID 4625: 116

[1] per user + source IP

User          Source     Count First    Last     Types Hosts Reason
----          ------     ----- -----    ----     ----- ----- ------
s.rahimi      -             48 00:00:07 23:30:07 4     WS02  bad password x48
administrator 10.10.99.5    40 19:21:05 19:22:36 3     WS01  bad password x40
z.karimi      127.0.0.1      3 05:01:20 05:01:58 2     WS02  bad password x3
m.ahmadi      127.0.0.1      2 04:55:10 04:55:31 2     WS01  bad password x2
...

[2] per source IP

Source      Fails Users NoSuchUser Hint
------      ----- ----- ---------- ----
10.10.99.5     62    23          4 PASSWORD SPRAY?
10.10.10.21     1     1          0 check context
```

‏`IpAddress` برابر `-` یعنی logon محلی (batch یا service) و `127.0.0.1` یعنی logon پشت خود صفحه.

‏**triage collector : BASE-04-Invoke-TriageCollector.ps1** — **⚠ داده حساس**

این script وضعیت زندهٔ یک host را جمع می‌کند، به ترتیب «فرّارترین اول» :

```mermaid
flowchart TD
    A["00 system : OS، build، boot، time zone"] --> B["01 processes : Win32_Process + owner + parent"]
    B --> C["02 hashes : SHA-256 و امضای exeها (اختیاری)"]
    C --> D["03-05 network : TCP، UDP، DNS cache"]
    D --> E["06-07 sessions، local admins"]
    E --> F["08-10 services، scheduled tasks، Run keys"]
    F --> G["20-24 event logs : Security، System، PowerShell 4104، Sysmon"]
    G --> H["manifest.csv : SHA-256 هر فایل"]
    H --> I["zip + .sha256"]
```

```powershell
# WS01, elevated Windows PowerShell 5.1, collector on a USB stick E:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File E:\ir\BASE-04-Invoke-TriageCollector.ps1 -OutputPath E:\ir\out -Hours 24 -HashExecutables

# remote over WinRM from an admin workstation (positional args: OutputPath, Hours)
Invoke-Command -ComputerName WS01 -FilePath .\BASE-04-Invoke-TriageCollector.ps1 -ArgumentList 'C:\IR\out', 24
```

- ‏`-ExecutionPolicy Bypass` فقط برای همین پروسه است. ‏execution policy مرز امنیتی نیست و این کار سیاست سیستم را عوض نمی‌کند.
- ‏`-HashExecutables` : هش و امضای Authenticode هر exe در حال اجرا. کندتر است ولی برای مقایسه با threat intel لازم است.
- ‏`-Hours` : چند ساعت از event log. ‏`-MaxEvents` (پیش‌فرض 5000) جلوی پر شدن دیسک را می‌گیرد.

خروجی کنسول (نمونه از WS01) :

```text
2026-12-12T20:31:05.114Z  BASE-04 triage collector start. Host=WS01 User=CORP\it.admin Admin=True PS=5.1.26100.2161
2026-12-12T20:31:05.402Z  00_system                   1 rows
2026-12-12T20:31:09.877Z  01_processes              142 rows
2026-12-12T20:31:21.630Z  02_process_hashes          71 rows
2026-12-12T20:31:21.911Z  03_tcp                     58 rows
...
2026-12-12T20:31:40.206Z  Collection done in 35 s.
ZIP: E:\ir\out\WS01_20261212T203105Z.zip
SHA256: <هش zip>   (record this in the case notes / chain of custody)
```

تعداد ردیف‌ها و زمان‌ها نمونه است و روی هر سیستم فرق می‌کند.
شمارهٔ build در `PS=5.1.26100.xxxx` به آخرین update ویندوز بستگی دارد.

چند تصمیم طراحی که باید بدانید :

- ‏**parent را با زمان چک می‌کند.** ‏PID در Windows دوباره استفاده می‌شود. اگر parent بعد از child ساخته شده باشد، یعنی آن PID مال پروسهٔ دیگری است. script این را `<exited or PID reused>` می‌نویسد، نه اسم غلط.
- ‏**هر بخش جدا try/catch دارد.** اگر یک cmdlet روی سیستمی نبود، بقیهٔ جمع‌آوری ادامه پیدا می‌کند و خطا در `collector.log` می‌ماند.
- ‏**`Get-LocalGroupMember` باگ شناخته‌شده دارد.** اگر group یک SID یتیم (حساب پاک‌شده) داشته باشد، خطا می‌دهد. script به ADSI fallback می‌کند.
- ‏**ردپای خودش را مستند می‌کند.** اجرای collector یک `powershell.exe` جدید (Sysmon 1 / 4688) و اگر script block logging روشن باشد 4104 می‌سازد. در گزارش بنویسید ساعت چند collector را اجرا کردید تا بعداً با فعالیت مهاجم قاطی نشود.

### 3.6 مرحله 4 : Wazuh API

**ساختن کاربر read-only (یک بار، روی manager)** — **⚠ credential**

```bash
# Wazuh manager 10.10.10.50, bash. Admin password comes from wazuh-install-files.tar (wazuh-passwords.txt)
read -rsp 'wazuh admin API password: ' WPASS; echo
TOKEN=$(curl -s -k -u "wazuh:$WPASS" -X POST "https://localhost:55000/security/user/authenticate?raw=true"); unset WPASS
read -rsp 'new soc-reader password: ' NPASS; echo
curl -s -k -X POST "https://localhost:55000/security/users" -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" -d "{\"username\":\"soc-reader\",\"password\":\"$NPASS\"}"; unset NPASS
curl -s -k "https://localhost:55000/security/roles?search=readonly&pretty=true" -H "Authorization: Bearer $TOKEN"
curl -s -k "https://localhost:55000/security/users?search=soc-reader&pretty=true" -H "Authorization: Bearer $TOKEN"
# use the two IDs from the outputs above:
curl -s -k -X POST "https://localhost:55000/security/users/<USER_ID>/roles?role_ids=<READONLY_ROLE_ID>" -H "Authorization: Bearer $TOKEN"
```

- ‏`read -rsp` : رمز را بدون نمایش و بدون ثبت در history می‌خواند.
- ‏`-k` : روی خود manager و با localhost قابل قبول است. از ماشین دیگر، CA را trust کنید.
- ‏API رمز ضعیف را رد می‌کند (حروف بزرگ و کوچک، عدد، نماد).
- ‏ID نقش `readonly` را از خروجی می‌خوانیم و حدس نمی‌زنیم.

‏**login و فهرست agent‌ها با curl، قبل از script**

```bash
# SRV-LNX01, bash
export WAZUH_API_USER=soc-reader; read -rsp 'API password: ' WAZUH_API_PASS; export WAZUH_API_PASS; echo
export WAZUH_CA_BUNDLE=~/cases/root-ca.pem     # lab root CA copied from the manager
TOKEN=$(curl -s --cacert "$WAZUH_CA_BUNDLE" -u "$WAZUH_API_USER:$WAZUH_API_PASS" -X POST \
        "https://10.10.10.50:55000/security/user/authenticate?raw=true")
curl -s --cacert "$WAZUH_CA_BUNDLE" -H "Authorization: Bearer $TOKEN" \
     "https://10.10.10.50:55000/agents?select=id,name,ip,status&status=active&pretty=true"
```

اگر `--cacert` با خطای نام میزبان شکست خورد، گواهی API برای `localhost` یا نام manager صادر شده و نه برای IP.
یا با همان نام وصل شوید (با یک خط در `/etc/hosts`)، یا در lab موقتاً `-k` بزنید و بدانید چه چیزی را خاموش کرده‌اید.

جواب :

```json
{
  "data": {
    "affected_items": [
      {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active"},
      {"id": "001", "name": "DC01", "ip": "10.10.10.10", "status": "active"},
      {"id": "002", "name": "WS01", "ip": "10.10.10.21", "status": "active"},
      {"id": "003", "name": "srv-lnx01", "ip": "10.10.10.30", "status": "active"}
    ],
    "total_affected_items": 4,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected agents information was returned",
  "error": 0
}
```

- ‏`affected_items` : خود داده. همیشه یک آرایه است، حتی برای یک آیتم.
- ‏`total_affected_items` : کل تعداد با این فیلتر، نه تعداد این صفحه. برای صفحه‌بندی همین را با `offset` مقایسه کنید.
- ‏`failed_items` : آیتم‌هایی که خطا داشتند. یک جواب HTTP 200 هم می‌تواند خطای جزئی داشته باشد.
- ‏agent 000 خود manager است.
- ‏WS02 در این جواب نیست چون فقط `status=active` خواسته‌ایم.

**همان کار با script : BASE-04-wazuh-api.py**

```bash
# SRV-LNX01, bash (env vars from above)
~/venv-base04/bin/python BASE-04-wazuh-api.py agents --status disconnected,never_connected
~/venv-base04/bin/python BASE-04-wazuh-api.py summary
~/venv-base04/bin/python BASE-04-wazuh-api.py processes 002 --name powershell.exe
~/venv-base04/bin/python BASE-04-wazuh-api.py ports 002
```

‏script چهار کار را برای شما انجام می‌دهد که با curl فراموش می‌شوند :
‏login با POST، login دوباره بعد از 401 (token منقضی)، صفحه‌بندی با `offset/limit=500` و logout در پایان با `DELETE /security/user/authenticate`.

خروجی‌های زیر را روی یک mock server گرفته‌ام که دقیقاً شکل جواب‌های spec نسخهٔ 4.14.11 را برمی‌گرداند، نه روی manager زنده.
روی lab خودتان مقادیر فرق می‌کنند ولی شکل همین است.

```text
$ BASE-04-wazuh-api.py agents --status disconnected,never_connected
id   name  ip           status        os.name                   version         lastKeepAlive
004  WS02  10.10.10.22  disconnected  Microsoft Windows 11 Pro  Wazuh v4.14.11  2026-12-12T18:40:00+00:00
(1 rows)

$ BASE-04-wazuh-api.py processes 002 --name powershell.exe
pid   ppid  name            euser  cmd
6120  5532  powershell.exe         C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
(1 rows)
```

- ‏WS02 از 18:40 UTC قطع است. در یک حادثهٔ واقعی این اولین سؤال است : agent خاموش شده یا کسی آن را خاموش کرده؟ جواب را در System log خود WS02 (سرویس WazuhSvc) پیدا کنید.
- ‏syscollector یک snapshot دوره‌ای است، نه زنده. پیش‌فرض scan هر یک ساعت است. پروسه‌ای که دو دقیقه زنده بوده، احتمالاً این‌جا نیست. برای وضعیت زنده triage collector را اجرا کنید.
- ‏`euser` برای پروسه‌های Windows معمولاً خالی است؛ owner را از collector بگیرید.

‏**alert‌ها از indexer**

```bash
# SRV-LNX01, bash. Read-only indexer user, NOT admin
export WAZUH_INDEXER_USER=soc-idx-ro; read -rsp 'indexer password: ' WAZUH_INDEXER_PASS; export WAZUH_INDEXER_PASS; echo
~/venv-base04/bin/python BASE-04-wazuh-api.py failed-logons --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z
```

این query را script به indexer می‌فرستد :

```json
POST /wazuh-alerts-4.x-*/_search
{
  "size": 0,
  "query": {"bool": {"filter": [
    {"term": {"rule.id": "60122"}},
    {"range": {"timestamp": {"gte": "2026-12-12T00:00:00Z", "lt": "2026-12-13T00:00:00Z"}}}]}},
  "aggs": {"by_ip": {
    "terms": {"field": "data.win.eventdata.ipAddress", "size": 50, "missing": "-"},
    "aggs": {"users": {"terms": {"field": "data.win.eventdata.targetUserName", "size": 50}},
             "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}}}
}
```

- ‏`"size": 0` : خود document‌ها را نمی‌خواهیم، فقط aggregation.
- ‏`terms` روی `data.win.eventdata.*` کار می‌کند چون template رسمی Wazuh همهٔ رشته‌های بی‌نقشه را `keyword` می‌کند (dynamic template به اسم `string_as_keyword`).
- ‏`"missing": "-"` : event‌هایی که اصلاً IP ندارند (batch، service) در یک سطل جدا می‌آیند، نه این‌که گم شوند.

خروجی (روی همان mock با نمونه‌داده) :

```text
4625 alerts (rule 60122): 116
source ip        fails users  first                    last                     top users
10.10.99.5          62    23  2026-12-12T19:21:06.012Z 2026-12-12T19:58:22.016Z administrator(40), a.rezaei(1), admin(1), s.rahimi(1), h.moradi(1)
-                   48     1  2026-12-12T00:00:07.602Z 2026-12-12T23:30:08.499Z s.rahimi(48)
127.0.0.1            5     2  2026-12-12T04:55:11.106Z 2026-12-12T05:01:59.503Z z.karimi(3), m.ahmadi(2)
10.10.10.21          1     1  2026-12-12T08:11:51.546Z 2026-12-12T08:11:51.546Z it.admin(1)
```

دسترسی به پورت 9200 :
در نصب all-in-one ممکن است indexer فقط روی 127.0.0.1 گوش دهد.
روی manager با `ss -ltnp | grep 9200` چک کنید.
اگر فقط localhost بود، از SRV-LNX01 یک تونل SSH بزنید و `WAZUH_INDEXER_URL=https://127.0.0.1:9200` بگذارید :

```bash
# SRV-LNX01, bash : local 9200 -> manager's 127.0.0.1:9200 (needs an SSH account on the manager)
ssh -N -L 9200:127.0.0.1:9200 <your-user>@10.10.10.50
```

**همان کار از PowerShell : BASE-04-Get-WazuhAgents.ps1**

```powershell
# analyst workstation, PowerShell 7, lab CA trusted in the Windows store
$env:WAZUH_API_USER = 'soc-reader'; $env:WAZUH_API_PASS = Read-Host 'API password'
.\BASE-04-Get-WazuhAgents.ps1 -Status disconnected,never_connected | Format-Table -AutoSize

# Windows PowerShell 5.1, self-signed lab cert, credential prompt
.\BASE-04-Get-WazuhAgents.ps1 -InsecureLab | Export-Csv C:\IR\agents.csv -NoTypeInformation -Encoding UTF8
```

- ‏script اشیاء برمی‌گرداند، نه جدول متنی. پس می‌توانید `Where-Object`، `Sort-Object` یا `Export-Csv` بزنید.
- ‏header احراز هویت Basic دستی ساخته می‌شود چون 5.1 با `-Credential` آن را تا وقتی سرور نخواهد نمی‌فرستد.
- ‏`-InsecureLab` در 5.1 یک callback برای کل session می‌گذارد و در 7 از `-SkipCertificateCheck` استفاده می‌کند. هر دو فقط برای lab.
- در PowerShell 7 مقدار `lastKeepAlive` به `DateTime` تبدیل می‌شود و در 5.1 رشته می‌ماند. مقایسهٔ زمان را با این تفاوت در نظر بگیرید.

### 3.7 مرحله 5 : regex روی auth.log و لاگ MikroTik

```bash
# SRV-LNX01, bash
~/venv-base04/bin/python BASE-04-parse-text-logs.py BASE-04-sample-text-logs.log --summary
sudo ~/venv-base04/bin/python BASE-04-parse-text-logs.py /var/log/auth.log --format sshd --summary
zcat /var/log/auth.log.2.gz | ~/venv-base04/bin/python BASE-04-parse-text-logs.py - --format sshd --jsonl > ssh-old.jsonl
```

- ‏`--format` : `auto` (پیش‌فرض) هر دو قالب را امتحان می‌کند. `sshd` یا `mikrotik` سریع‌تر است.
- ‏`-` به‌جای فایل یعنی stdin، برای فایل‌های gz.
- ‏`--jsonl` : یک JSON در هر خط برای ابزار بعدی.

خروجی روی نمونه :

```text
lines=20 parsed=18 unparsed=2
by type: ssh_failed=7, fw_log=7, ssh_invalid_user=3, ssh_accepted=1

SSH failures per user+ip:
     2  root             10.10.99.5      [rfc1918]
     2  deploy           10.10.99.5      [rfc1918]
     1  admin            10.10.99.5      [rfc1918] (invalid user)
     1  oracle           10.10.99.5      [rfc1918] (invalid user)
     1  <empty>          10.10.99.5      [rfc1918]

MikroTik log: src -> dst:port (proto, chain)
     6  10.10.99.5      -> 10.10.10.21:445 (TCP, forward)
     1  10.10.99.5      -> 10.10.10.10:53 (UDP, forward)

note: some lines use BSD syslog time (no year, no time zone). Confirm the source's TZ before building a timeline.
```

خواندن خروجی :

- ‏`unparsed=2` : دو خط با هیچ الگویی match نشدند (خط `pam_unix` و `Connection closed`). همیشه به عدد unparsed نگاه کنید. اگر بعد از upgrade ناگهان بالا رفت، فرمت لاگ عوض شده.
- ‏`<empty>` : یک تلاش با نام کاربری خالی. ابزارهای brute force این کار را می‌کنند.
- مهاجم ساعت 19:05 روی SSH سرور Linux هم شانس امتحان کرده. شانزده دقیقه قبل از حمله به WS01. این یک recon گسترده است، نه یک حملهٔ تک‌هدفه.
- لاگ MikroTik نشان می‌دهد 19:39:58 یک درخواست DNS از 10.10.99.5 به DC01 رفته. مهاجم قبل از spray نام دامنه را resolve کرده.
- خط آخر هشدار مهمی است : لاگ MikroTik در این نمونه زمان BSD دارد، یعنی بدون سال و بدون time zone. قبل از گذاشتن آن در timeline کنار event‌های UTC ویندوز، time zone روتر را چک کنید (`/system clock print`).

یک خط MikroTik و فیلدهایش :

```text
Dec 12 19:21:05 10.10.10.1 firewall,info ATK-SEG forward: in:ether3 out:ether2, connection-state:new src-mac 00:0c:29:5e:41:a7, proto TCP (SYN), 10.10.99.5:41877->10.10.10.21:445, len 60
```

| تکه | معنی |
|---|---|
| ‏`firewall,info` | ‏topic لاگ در RouterOS |
| ‏`ATK-SEG` | ‏`log-prefix` که خودتان روی rule گذاشته‌اید |
| ‏`forward` | ‏chain؛ ترافیک عبوری بین segment‌ها |
| ‏`in:ether3 out:ether2` | از attacker segment به LAN |
| ‏`connection-state:new` | اتصال جدید؛ برای شمارش تلاش‌ها همین مهم است |
| ‏`proto TCP (SYN)` | شروع اتصال TCP |
| ‏`10.10.99.5:41877->10.10.10.21:445` | مبدأ و مقصد؛ پورت 445 یعنی SMB |

قسمت قبل از `firewall,info` به تنظیم remote logging و دریافت‌کنندهٔ syslog بستگی دارد.
برای همین regex این فصل روی آن قسمت anchor نمی‌کند.

**استخراج IOC از متن آزاد**

```bash
# SRV-LNX01, bash : a threat note pasted into a file
~/venv-base04/bin/python BASE-04-parse-text-logs.py BASE-04-sample-iocs.txt --iocs
```

```text
ipv4    10.10.99.5  [rfc1918]
ipv4    198.51.100.23  [documentation]
ipv4    203.0.113.77  [documentation]
domain  cdn-update.xyz
domain  login-corp-internal.top
url     http://203.0.113.77/d/inv.zip
url     https://login-corp-internal.top/owa/auth.php
md5     5d41402abc4b2a76b9719d911017c592
sha256  9f2c1a7d5b3e8f40a1c6e2d9b7f30a5c8e1d4b6a2f9c0e7d3b5a1f8c6e2d4b90
```

- ‏defang‌ها (`hxxps`، `[.]`) قبل از match به حالت عادی برگشته‌اند.
- ‏`10.0.26100.1` (یک شمارهٔ build) و `report.pdf` به‌عنوان IOC نیامده‌اند. این تست منفی به اندازهٔ تست مثبت مهم است.
- ‏tag `documentation` : این IP‌ها از بازه‌های مخصوص مستندات هستند. یک تلهٔ واقعی : در Python 3.13 که من تست کردم، `ipaddress.ip_address('198.51.100.23').is_private` مقدار `True` برمی‌گرداند. اگر فقط با `is_private` تصمیم بگیرید، این‌ها را «داخلی» حساب می‌کنید. script بازه‌های RFC1918 و documentation را جدا چک می‌کند.

### 3.8 مرحله 6 : enrichment با REST API

```bash
# analysis host with Internet access, bash
export ABUSEIPDB_API_KEY='<your key>'     # better: read -rsp ... ; export
~/venv-base04/bin/python BASE-04-enrich-ip.py 8.8.8.8 --providers internetdb abuseipdb
~/venv-base04/bin/python BASE-04-failed-logon-summary.py day.jsonl --json-out summary.json
~/venv-base04/bin/python BASE-04-enrich-ip.py --from-summary summary.json --providers abuseipdb --jsonl > enrich.jsonl
~/venv-base04/bin/python BASE-04-enrich-ip.py 10.10.99.5
```

‏endpoint‌ها (از مستند هر سرویس، دسامبر 2026) :

| سرویس | درخواست | احراز هویت | محدودیت رایگان |
|---|---|---|---|
| AbuseIPDB | ‏`GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90` | ‏header `Key` و `Accept: application/json` | ‏1000 check در روز (پلن Standard) |
| VirusTotal | ‏`GET https://www.virustotal.com/api/v3/ip_addresses/<ip>` | header `x-apikey` | ‏4 در دقیقه، 500 در روز؛ استفادهٔ تجاری ممنوع |
| Shodan InternetDB | ‏`GET https://internetdb.shodan.io/<ip>` | ندارد | در مستندی که دیدم عدد مشخصی نبود |

رفتار script :

- ‏IP غیرعمومی هرگز فرستاده نمی‌شود. خط آخر بالا جواب می‌دهد `skipped: not a public IP: nothing sent`.
- ‏key فقط از متغیر محیطی خوانده می‌شود و هیچ‌وقت در خروجی یا پیام خطا چاپ نمی‌شود.
- بین دو درخواست به یک سرویس فاصلهٔ حداقل می‌گذارد (VirusTotal پانزده ثانیه).
- روی HTTP 429 به `Retry-After` احترام می‌گذارد؛ اگر بیشتر از دو دقیقه بود، آن IP را رها می‌کند و ادامه می‌دهد.
- نتیجه را 24 ساعت cache می‌کند. اجرای دوبارهٔ گزارش quota نمی‌سوزاند.
- ‏timeout دارد : یک API کند کل گزارش را معطل نمی‌کند.

خروجی (روی mock server که شکل جواب مستند شده را برمی‌گرداند؛ از این محیط به سرویس‌های واقعی دسترسی نداشتم) :

```text
== 8.8.8.8
  internetdb  {"known": true, "ports": [53, 443], "tags": [], "hostnames": ["dns.google"], "vulns": []}
  abuseipdb   {"abuseConfidenceScore": 0, "totalReports": 12, "lastReportedAt": "2026-12-01T10:00:00+00:00", "countryCode": "US", "isp": "Google LLC", "domain": "google.com", "usageType": "Content Delivery Network", "isTor": false, "isWhitelisted": true}

== 10.10.99.5
  skipped     "not a public IP: nothing sent (internal context comes from your own logs)"
```

خواندن نتیجهٔ AbuseIPDB :

- ‏`abuseConfidenceScore` : صفر تا صد. خود مستند AbuseIPDB می‌گوید برای تصمیم از همین استفاده کنید.
- ‏`totalReports` بالا با score صفر : یعنی گزارش‌ها قدیمی یا کم‌اعتبارند، یا IP روی whitelist است.
- ‏`isWhitelisted` : مستند صریحاً می‌گوید مبنای تصمیم نباشد.
- ‏`usageType` : ‏Data Center/Hosting برای یک logon کاربر عادی مشکوک است؛ ISP خانگی برای یک VPN کاری عادی است.

در spray این فصل مهاجم داخل شبکه است (10.10.99.5).
‏enrichment هیچ چیزی دربارهٔ IP داخلی به شما نمی‌گوید.
‏context داخلی را از لاگ خودتان می‌گیرید : DHCP، ARP روی MikroTik، inventory.

### 3.9 مرحله 7 : Bash pipeline روی alerts.json و auth.log

**script : BASE-04-alerts-summary.sh**

```bash
# Wazuh manager 10.10.10.50, root shell
./BASE-04-alerts-summary.sh                                        # today's alerts.json
./BASE-04-alerts-summary.sh /var/ossec/logs/alerts/2026/Dec/ossec-alerts-12.json.gz 2026-12-12
# SRV-LNX01, on the sample
./BASE-04-alerts-summary.sh BASE-04-sample-wazuh-alerts-2026-12-12.json 2026-12-12
```

‏Wazuh alert‌های هر روز را در `/var/ossec/logs/alerts/<YYYY>/<Mon>/ossec-alerts-<DD>.json.gz` بایگانی می‌کند.
‏script فایل gz را خودش با zcat می‌خواند.

بخش‌های مهم خروجی روی نمونه :

```text
== [3] distinct users per source (spray shows many users, few tries each)
    23 users     62 failures  10.10.99.5
     2 users      5 failures  127.0.0.1
     1 users      1 failures  10.10.10.21
     1 users     48 failures  -

== [4] failures per hour (UTC). Tehran = UTC+03:30
...
18:00Z     2 ##
19:00Z    64 ############################################################
20:00Z     2 ##
...

== [6] successful logons from sources that also failed (excluding local/-, machine accounts)
  2026-12-12T04:55:50.151+0000  m.ahmadi from 10.10.10.21 on DC01 (logon type 3)
  2026-12-12T08:12:04.630+0000  it.admin from 10.10.10.21 on WS02 (logon type 3)
  2026-12-12T08:12:05.636+0000  it.admin from 10.10.10.21 on WS02 (logon type 10)
  2026-12-12T19:58:40.833+0000  n.jafari from 10.10.99.5 on WS01 (logon type 3)
  2026-12-12T19:59:02.833+0000  n.jafari from 10.10.99.5 on WS01 (logon type 3)
```

- بخش 4 یک histogram متنی است. ‏«دو در هر ساعت» یعنی همان scheduled task کهنه؛ ‏خط پایه را نشان می‌دهد. ‏19:00 جهش است.
- بخش 6 سه ردیف قانونی دارد (کاربر بعد از اشتباه تایپی وارد شده) و دو ردیف حادثه. script تصمیم نمی‌گیرد؛ فهرست کوتاه می‌کند. تصمیم با شماست.

‏**pipeline‌های کوتاه که باید از حفظ باشید**

```bash
# SRV-LNX01, bash : top source IPs of SSH password failures today (Ubuntu 24.04, rsyslog auth.log)
sudo grep 'Failed password' /var/log/auth.log | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head

# same from the journal (works also when rsyslog is not installed). unit is ssh.service on Ubuntu 24.04
sudo journalctl -u ssh --since '2026-12-12 00:00' --until '2026-12-13 00:00' -o json |
  jq -r 'select(.MESSAGE | test("^Failed password")) | .MESSAGE' | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn

# Wazuh manager, root : 4625 per user + IP from today's alerts
jq -r 'select(.rule.id=="60122") | [.data.win.eventdata.targetUserName, (.data.win.eventdata.ipAddress // "-")] | @tsv' \
  /var/ossec/logs/alerts/alerts.json | sort | uniq -c | sort -rn | head -20

# Wazuh manager, root : which agents sent nothing in the last hour (silence is a signal)
jq -r '.agent.name' /var/ossec/logs/alerts/alerts.json | sort -u > /tmp/seen.txt
```

- ‏`grep -oE` : فقط تکهٔ match‌شده را چاپ می‌کند، نه کل خط.
- ‏`jq -r` : خروجی خام بدون کوتیشن. ‏`@tsv` : جداکنندهٔ tab برای `cut` و `awk`.
- ‏`// "-"` در jq : اگر فیلد نبود، مقدار جایگزین. بدون آن خط‌هایی که IP ندارند `null` می‌شوند.
- ‏`journalctl -o json` : هر entry یک JSON در یک خط. همان NDJSON.

### 3.10 پاک‌سازی

```powershell
# DC01, elevated PowerShell
.\BASE-04-Setup-SprayLab.ps1 -Cleanup

# WS01, elevated PowerShell : close what section 3.2 opened
Disable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'
```

```bash
# SRV-LNX01, bash : case files of this exercise
rm -f ~/cases/C031/*.jsonl ~/.base04-enrich-cache.json
unset WAZUH_API_PASS WAZUH_INDEXER_PASS ABUSEIPDB_API_KEY VT_API_KEY
```

- در کار واقعی فایل‌های case پاک نمی‌شوند؛ طبق سیاست نگهداری مشتری بایگانی می‌شوند. این‌جا فقط lab است.
- ‏rule MikroTik با prefix `ATK-SEG` را اگر فقط برای این فصل ساخته‌اید حذف کنید.
- کاربر `soc-reader` را نگه دارید. فصل‌های بعد از آن استفاده می‌کنند.

## 4. سناریوی عملی : خلاصهٔ failed logon یک روز

### 4.1 صورت مسئله

صبح 13 دسامبر 2026 است.
سرپرست SOC می‌گوید : «برای 12 دسامبر یک خلاصه می‌خواهم. failed logon‌ها به تفکیک کاربر و IP مبدأ. می‌خواهم بدانم چیزی هست که باید نگرانش باشیم یا نه. تا ظهر.»
‏Wazuh برای آن روز 116 بار rule 60122 و پنج بار 60204 داده.
‏60204 دیشب بررسی و بسته شده : brute force روی `administrator` محلی WS01، بدون موفقیت.

### 4.2 خواسته‌ها

- یک جدول failed logon به تفکیک «کاربر + IP مبدأ» با تعداد، اولین و آخرین زمان (UTC و تهران)، Logon Type، host و دلیل شکست.
- یک جدول به تفکیک IP مبدأ با تعداد کاربر متمایز و تعداد حساب‌های ناموجود.
- برای هر الگو یک برچسب : اشتباه تایپی، credential کهنه، brute force، password spray.
- هر logon موفقی که بعد از شکست‌ها از همان IP آمده.
- ‏verdict برای هر الگو (true positive، false positive یا benign true positive) و قدم بعدی.
- گزارشی که بشود بیرون از تیم فرستاد بدون این‌که نام واقعی کاربران در آن باشد.

### 4.3 داده

دو راه دارید :

- ‏**نمونه‌دادهٔ فصل** (پیشنهاد برای بار اول) : سه فایل از یک روز، با یک داستان :
  - ‏`BASE-04/BASE-04-sample-security-2026-12-12.jsonl` : 371 event (4624، 4625، 4771، 4776) از DC01، WS01 و WS02 با schema خروجی `BASE-04-evtx2json.py`.
  - ‏`BASE-04/BASE-04-sample-wazuh-alerts-2026-12-12.json` : همان روز به شکل `alerts.json` در Wazuh.
  - ‏`BASE-04/BASE-04-sample-failed-logons-2026-12-12.csv` : فقط 4625‌ها، به شکل خروجی `BASE-04-Get-FailedLogonReport.ps1`.
  - همه را `BASE-04/BASE-04-make-sample-day.py` می‌سازد (seed ثابت، پس همه همین داده را دارند). این داده ساختگی است ولی با چیدمان فیلدهای واقعی Windows و Wazuh 4.x ساخته شده.
- ‏**lab خودتان** : بعد از مرحلهٔ 1، روی WS01 و WS02 `BASE-04-Get-FailedLogonReport.ps1 -IncludeSuccess -ExportCsv` و روی DC01 با `-IncludeDcEvents`، یا export از Wazuh. زمان‌ها و شماره‌ها فرق می‌کند ولی الگوها همین‌ها هستند.

**⚠ داده حساس** : روی داده مشتری، همهٔ فایل‌ها در پوشهٔ case می‌مانند.

### 4.4 راه‌حل

**قدم 1 : خلاصهٔ خام**

```bash
# SRV-LNX01, bash, in ~/SOC_learn/BASE-04
~/venv-base04/bin/python BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl \
    --day 2026-12-12 --csv-out ~/cases/C031/pairs.csv --json-out ~/cases/C031/summary.json
```

پارامترها :

- ‏`--day` : روز UTC. event‌های بیرون از آن روز کنار می‌روند.
- ‏`--dc-events` : 4771 و 4776 را هم بشمار. پیش‌فرض خاموش است تا هر شکست دو بار شمرده نشود.
- ‏`--spray-users 10` و `--brute-count 20` : آستانه‌ها. با baseline محیط خودتان تنظیمشان کنید.
- ‏`--success-window 120` : تا چند دقیقه بعد از آخرین شکست دنبال 4624 بگردد.
- ‏`--tz-offset +03:30` : زمان محلی کنار UTC.
- ‏`--pseudonymize` : نام‌ها با HMAC جایگزین می‌شوند. کلید از متغیر `BASE04_PSEUDO_KEY`.

خروجی :

```text
Failed-logon summary  2026-12-12  window 00:00:07Z (03:30) -> 23:30:07Z (03:00)   local = UTC+03:30
events read: 4624=177, 4625=116, 4771=53, 4776=25
failures counted: 116 (event IDs [4625]), user+IP pairs: 27, source IPs: 3

[1] per user + source IP (top 25)
user            source            n  first               last                type  hosts      pattern                       reason
s.rahimi        local            48  00:00:07Z (03:30)   23:30:07Z (03:00)   4     WS02       periodic ~30m (machine-like)  bad password x48
administrator   10.10.99.5       40  19:21:05Z (22:51)   19:22:36Z (22:52)   3     WS01       burst 26/min                  bad password x40
z.karimi        local             3  05:01:20Z (08:31)   05:01:58Z (08:31)   2     WS02       3 in 1m                       bad password x3  (then logged on: typo?)
m.ahmadi        local             2  04:55:10Z (08:25)   04:55:31Z (08:25)   2     WS01       2 in 0m                       bad password x2  (then logged on: typo?)
a.rezaei        10.10.99.5        1  19:40:12Z (23:10)   19:40:12Z (23:10)   3     WS01       single                        bad password x1
admin           10.10.99.5        1  19:41:05Z (23:11)   19:41:05Z (23:11)   3     WS01       single                        user does not exist x1
...
it.admin        10.10.10.21       1  08:11:50Z (11:41)   08:11:50Z (11:41)   3     WS02       single                        bad password x1  <-- SUCCESS AFTER FAILURES
...
k.mousavi       10.10.99.5        1  19:47:11Z (23:17)   19:47:11Z (23:17)   3     WS01       single                        account disabled x1
...

[2] per source IP
source          fails users no-such-user  first               last                verdict hint
10.10.99.5         62    23            4  19:21:05Z (22:51)   19:58:21Z (23:28)   PASSWORD SPRAY (23 users, median 1 try/user) + BRUTE FORCE on administrator | SUCCESS from this IP: n.jafari@WS01 type 3 19:58:40Z (23:28), n.jafari@WS01 type 3 19:59:02Z (23:29)
local              53     3            0  00:00:07Z (03:30)   23:30:07Z (03:00)   no network source (interactive/batch logon); look at the host and the user
10.10.10.21         1     1            0  08:11:50Z (11:41)   08:11:50Z (11:41)   low volume; check context | SUCCESS from this IP: it.admin@WS02 type 3 08:12:04Z (11:42), it.admin@WS02 type 10 08:12:05Z (11:42)
```

ستون‌ها :

- ‏`source` : ‏`IpAddress` از 4625. `local` یعنی `-`، `127.0.0.1` یا `::1`.
- ‏`pattern` : ‏`periodic` وقتی فاصله‌ها تقریباً ثابت است (ضریب تغییرات زیر 10 درصد)؛ ‏`burst` وقتی ده یا بیشتر در دقیقه.
- ‏`reason` : ‏SubStatus ترجمه‌شده.
- ‏`median 1 try/user` : میانه، نه میانگین. چهل تلاش روی `administrator` میانگین را بالا می‌برد و spray را پنهان می‌کند؛ میانه نه.

**قدم 2 : جدا کردن الگوها**

پنج الگو در داده هست.
هر کدام را جدا بررسی کنید.

**الگو A : `s.rahimi`، 48 بار، هر 30 دقیقه، Logon Type 4، IP خالی**

‏Type 4 یعنی batch، یعنی scheduled task.
فاصلهٔ کاملاً ثابت یعنی ماشین، نه انسان.
‏IP خالی است چون logon محلی روی WS02 است.
نمای DC را ببینید :

```bash
~/venv-base04/bin/python BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl --dc-events | grep -E 's\.rahimi|^source|^10\.10\.10\.22'
```

```text
s.rahimi        local            48  00:00:07Z (03:30)   23:30:07Z (03:00)   4     WS02       periodic ~30m (machine-like)  bad password x48
s.rahimi        10.10.10.22      48  00:00:07Z (03:30)   23:30:07Z (03:00)   -     DC01       periodic ~30m (machine-like)  Kerberos: bad password (4771) x48
source          fails users no-such-user  first               last                verdict hint
10.10.10.22        51     2            0  00:00:07Z (03:30)   23:30:07Z (03:00)   PERIODIC failures for s.rahimi (stale credential?)
```

ردیف دوم 51 شکست از 10.10.10.22 دارد، یعنی 48 تا از `s.rahimi` و سه تا از `z.karimi` (همان اشتباه تایپی صبح، این بار از دید DC).

‏4771 روی DC همان شکست‌ها را با IP واقعی WS02 (10.10.10.22) نشان می‌دهد.
روی WS02 task را پیدا کنید :

```powershell
# WS02, elevated PowerShell
Get-ScheduledTask | Where-Object { $_.Principal.UserId -match 's\.rahimi' } |
    Select-Object TaskPath, TaskName, State, @{ n = 'RunAs'; e = { $_.Principal.UserId } }, @{ n = 'Exec'; e = { $_.Actions.Execute } }
```

‏verdict : benign true positive. شکست‌ها واقعی هستند ولی مخرب نیستند.
علت ریشه‌ای : کاربر رمزش را عوض کرده و task هنوز رمز قدیم را دارد.
خطرش : اگر lockout policy روشن شود، این task هر روز حساب کاربر را قفل می‌کند.
خطر دوم : 48 شکست روزانه نویزی می‌سازد که حملهٔ واقعی روی همین حساب را پنهان می‌کند.
اقدام : task را با رمز جدید یا بهتر با gMSA تنظیم کنید و یک exception با تاریخ انقضا در detection بگذارید، نه یک whitelist دائمی.

**الگو B : `m.ahmadi` و `z.karimi`، دو و سه شکست Type 2، بعد موفق**

‏Type 2 پشت صفحه، `127.0.0.1`، چند ثانیه بعد 4624 همان کاربر.
ساعت 08:25 و 08:31 به وقت تهران، اول روز کاری.
‏verdict : false positive از نظر حمله؛ اشتباه تایپی.
اقدام : هیچ. این دقیقاً همان baseline است که باید بشناسید.

**الگو C : `it.admin`، یک شکست Type 3 از 10.10.10.21 روی WS02، بعد Type 3 و Type 10 موفق**

یک RDP از WS01 به WS02 با یک رمز غلط اول.
شکست با Type 3 ثبت شده چون NLA قبل از session گرافیکی احراز هویت می‌کند.
‏Authentication Package برابر NTLM است.
در دامنه با Kerberos، NTLM برای RDP یعنی اتصال با IP خام (`mstsc /v:10.10.10.22`) به‌جای نام.
‏verdict : benign؛ ولی یک یافتهٔ hygiene : admin‌ها با IP وصل می‌شوند و NTLM می‌سازند، که پیدا کردن pass-the-hash واقعی را سخت‌تر می‌کند (BASE-03).

**الگو D : `administrator` روی WS01، چهل بار در یک و نیم دقیقه از 10.10.99.5**

‏burst، یک حساب، حساب محلی (`TargetDomainName` برابر `WS01`).
‏rule 60204 پنج بار آتش کرده.
فاصلهٔ بین تلاش‌ها حدود 2.3 ثانیه است، که با rate limiter پیش‌فرض SMB روی Windows 11 24H2 (2000 میلی‌ثانیه بعد از هر شکست NTLM) جور است.
هیچ 4624 برای `administrator` از این IP نیست.
‏verdict : true positive (تلاش حمله) بدون موفقیت.
تا این‌جا همان نتیجه‌ای است که شیفت شب گرفت.

**الگو E : 22 حساب مختلف، هر کدام یک بار، از 10.10.99.5، 19:40 تا 19:58 UTC**

این الگو در جدول «کاربر + IP» دیده نمی‌شود.
هر ردیفش `single` است، `n=1`.
در جدول «IP» فریاد می‌زند : 23 کاربر متمایز، میانه یک تلاش.
جزئیات :

- چهار حساب ناموجود (`admin`، `test`، `backup`، `scanner`، با `0xc0000064`) : مهاجم فهرست نام را حدس زده یا از جایی برداشته.
- یک حساب disabled (`k.mousavi`، Status `0xc000006e` و SubStatus `0xc0000072`) : مهاجم فهرست قدیمی کاربران را دارد. از کجا؟ ارزش پرسیدن دارد.
- فاصلهٔ حدود 50 ثانیه : عمداً زیر آستانهٔ 60204 (هشت در 240 ثانیه).
- ساعت 23:10 تا 23:28 به وقت تهران : بیرون از ساعت کاری.
- و مهم‌ترین خط : `SUCCESS from this IP: n.jafari@WS01 type 3 19:58:40Z`.

‏`n.jafari` در جدول شکست‌ها اصلاً نیست.
چون مهاجم یک رمز را برای هر حساب یک بار امتحان کرده و برای `n.jafari` درست بوده.
هیچ شکستی برای این کاربر ثبت نشده.
اگر فقط به‌دنبال «کاربری که شکست خورده و بعد موفق شده» بگردید، این را از دست می‌دهید.
باید «IP‌ای که شکست خورده و بعد با هر کاربری موفق شده» را بگردید.

**قدم 3 : تأیید true positive**

خود 4624 را باز کنید :

```bash
grep '"EventID": 4624' BASE-04-sample-security-2026-12-12.jsonl | grep n.jafari | jq '{TimeCreated, Computer, TargetUserName, TargetDomainName, LogonType, AuthenticationPackageName, LmPackageName, WorkstationName, IpAddress, IpPort, TargetLogonId}'
```

```json
{
  "TimeCreated": "2026-12-12T19:58:40.2330000Z",
  "Computer": "WS01.corp.internal",
  "TargetUserName": "n.jafari",
  "TargetDomainName": "CORP",
  "LogonType": "3",
  "AuthenticationPackageName": "NTLM",
  "LmPackageName": "NTLM V2",
  "WorkstationName": "-",
  "IpAddress": "10.10.99.5",
  "IpPort": "45189",
  "TargetLogonId": "0x3d088eb"
}
```

- ‏`IpAddress` از attacker segment. هیچ کاربر قانونی از 10.10.99.0/24 وارد نمی‌شود.
- ‏`LogonType 3` با `NTLM` : دسترسی شبکه‌ای، احتمالاً SMB.
- ‏`WorkstationName` خالی : ابزارهای حمله اغلب نام workstation خالی یا تصادفی می‌فرستند. در lab خودتان ببینید nxc چه می‌نویسد.
- ‏`TargetLogonId` : کلید پیوند. هر کاری که در این session شده (دسترسی به share با 5140، پروسه با 4688) همین Logon ID را دارد. روی WS01 :

```powershell
# WS01, elevated PowerShell : everything tied to the attacker's logon session
Get-WinEvent -LogName Security -FilterXPath "*[EventData[Data[@Name='SubjectLogonId']='0x3d088eb' or Data[@Name='TargetLogonId']='0x3d088eb']]" |
    Select-Object TimeCreated, Id, @{ n = 'Msg'; e = { $_.Message.Split("`n")[0] } }
```

- لاگ MikroTik همان دو اتصال 445 را در 19:58:40 و 19:59:02 نشان می‌دهد. دو منبع مستقل، یک داستان.
- در DC01، 4776 موفق برای `n.jafari` در 19:58:40.218 ثبت شده؛ 15 میلی‌ثانیه قبل از 4624 روی WS01. DC اعتبار را تأیید کرده، بعد WS01 session ساخته.

آیا `n.jafari` جای دیگری هم وارد شده؟ در Wazuh :

```text
data.win.system.eventID:4624 and data.win.eventdata.targetUserName:"n.jafari" and not data.win.eventdata.ipAddress:"10.10.10.21"
```

‏(DQL، در Wazuh dashboard > Discover، index pattern `wazuh-alerts-*`، بازهٔ 12 و 13 دسامبر.)

‏verdict الگوی E : **true positive**. ‏password spray موفق (T1110.003) و استفاده از حساب معتبر دامنه (T1078.002) از attacker segment.
این یک حادثه است، نه یک alert.

**قدم 4 : پیشنهاد containment (تصمیمش با incident lead است)**

- حساب `n.jafari` : reset رمز و disable موقت. ‏session‌های باز را ببندید :

```powershell
# WS01, elevated PowerShell
Get-SmbSession | Where-Object ClientUserName -like '*n.jafari*' | Select-Object SessionId, ClientComputerName, ClientUserName, NumOpens
Close-SmbSession -ClientUserName 'CORP\n.jafari' -Force
```

- ‏IP مهاجم را در MikroTik ببندید، با comment برای ردگیری :

```text
# MikroTik router, terminal (RouterOS v7)
/ip firewall filter add chain=forward src-address=10.10.99.5 action=drop place-before=0 comment="IR-20261212 spray source"
```

- همهٔ 17 حساب واقعی که در فهرست spray بودند : رمزشان به احتمال زیاد امن ماند، ولی چک کنید که هیچ 4624 دیگری از 10.10.99.5 نیست.
- چرا قبل از containment کامل نکنید؟ اگر حساب را disable کنید و نفهمید مهاجم در آن session چه کرده (persistence، حساب جدید)، فقط یک در را بسته‌اید. اول scope با Logon ID، بعد containment هماهنگ.

**قدم 5 : گزارش قابل ارسال**

```bash
read -rsp 'pseudonym key for case C031: ' BASE04_PSEUDO_KEY; export BASE04_PSEUDO_KEY; echo
~/venv-base04/bin/python BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl --pseudonymize --csv-out ~/cases/C031/pairs-external.csv
```

```text
u_3674b8d7ad    local            48  ...  periodic ~30m (machine-like)  bad password x48
u_3b01881a50    10.10.99.5       40  ...  burst 26/min                  bad password x40
```

- ‏HMAC با یک کلید مخصوص case : یک نام همیشه به یک برچسب تبدیل می‌شود، پس الگوها خوانا می‌مانند.
- بدون کلید نمی‌شود برعکسش کرد. کلید را در vault تیم نگه دارید.
- ‏hash ساده (SHA-256 بدون کلید) کافی نیست : با فهرست نام‌های رایج دامنه برعکس می‌شود.
- عددی که می‌بینید به کلید بستگی دارد؛ با کلید دیگر فرق می‌کند.

### 4.5 ‏Verification

- ‏`BASE-04-selftest.sh` روی نمونه‌داده باید `passed=11 failed=0` بدهد (یا `passed=10` بدون pwsh).
- همان خلاصه از سه ورودی مختلف باید یک عدد بدهد : 116 شکست 4625. روی alerts.json خط `duplicates dropped: 5` را می‌بینید؛ این پنج alert از 60204 هستند که همان 4625 را دوباره حمل می‌کنند. ‏script با `host + EventID + EventRecordID` آن‌ها را حذف می‌کند.
- ‏`BASE-04-alerts-summary.sh` روی alerts.json باید `23 users 62 failures 10.10.99.5` بدهد.
- ‏`BASE-04-Get-FailedLogonReport.ps1 -FromCsv` باید `PASSWORD SPRAY?` را برای 10.10.99.5 بدهد.
- در lab خودتان، بعد از نصب `BASE-04/BASE-04-wazuh-rules.xml` و تکرار spray، انتظار دارم rule 100400 در دهمین حساب متمایز (در زمان‌بندی نمونه، حدود 19:47 UTC) و rule 100401 در لحظهٔ logon موفق آتش کند. این را روی manager زنده تست نکرده‌ام؛ با `jq -c 'select(.rule.id | startswith("1004"))' /var/ossec/logs/alerts/alerts.json` تأیید کنید.

جمع‌بندی برای سرپرست (یک پاراگراف که ظهر می‌فرستید) :

```text
12 Dec 2026 (UTC): 116 failed logons.
- 48: stale credential in a scheduled task on WS02 (s.rahimi). Benign. Fix the task.
- 5: user typos at morning logon. Normal.
- 1: admin RDP by IP (NTLM). Benign, hygiene finding.
- 40: brute force on local administrator of WS01 from 10.10.99.5, 22:51 Tehran. No success. Alerted (60204).
- 22: SLOW PASSWORD SPRAY from 10.10.99.5, 23:10-23:28 Tehran, 23 accounts, no SIEM alert.
  SUCCESS: n.jafari logged on to WS01 over SMB at 23:28:40 Tehran. TRUE POSITIVE -> incident opened.
```

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**روی Message کار نکنید.** متن Message به زبان سیستم ترجمه می‌شود. روی یک DC با زبان دیگر، regex شما هیچ چیز پیدا نمی‌کند. فیلدهای XML ثابت‌اند.
- ‏**hex را نرمال کنید.** ‏`0xC000006A` در مقاله، `0xc000006a` در XML، `0x00000000000003E7` در یک parser و `0x3e7` در دیگری. قبل از مقایسه همه را یک شکل کنید.
- ‏**زمان را قاطی نکنید.** ‏EVTX به UTC است، `TimeCreated` در PowerShell به وقت محلی، syslog قدیمی بدون time zone، و alert در Wazuh با `+0000`. همه را قبل از timeline به UTC ببرید و وقت تهران را فقط برای نمایش کنارش بگذارید.
- ‏**DC همهٔ 4625‌ها را ندارد.** 4625 روی ماشین مقصد ثبت می‌شود. روی DC برای همان شکست 4771 یا 4776 می‌بینید. فقط DC را نگاه کنید، logon محلی و حساب‌های محلی را از دست می‌دهید.
- ‏**هر شکست را دو بار نشمارید.** ‏4625 روی WS01 و 4776 روی DC یک رویدادند. alert روی «جمع همه» آستانه را نصف می‌کند.
- ‏**`uniq` بدون `sort` دروغ می‌گوید.** فقط خط‌های تکراری کنار هم را یکی می‌کند. هیچ خطایی هم نمی‌دهد.
- ‏**`Export-Csv` در 5.1 ASCII است.** نام‌های غیرلاتین و هر کاراکتر خاص `?` می‌شود. همیشه `-Encoding UTF8`.
- ‏**API ‏key در command line نه.** ‏`curl -H "x-apikey: abc..."` در history شل و در `ps` دیده می‌شود. از متغیر محیطی یا فایل با دسترسی 600 بخوانید.
- ‏**`-k` و `verify=False` به عادت تبدیل نشود.** در lab مشکلی نیست، در شبکهٔ مشتری یعنی هر کسی در مسیر می‌تواند token شما را بدزدد.
- ‏**syscollector زنده نیست.** ‏inventory در Wazuh یک snapshot دوره‌ای است. «پروسه در syscollector نیست» یعنی «در آخرین scan نبوده»، نه «اجرا نشده».
- ‏**parse شکست‌خورده بی‌صداست.** وقتی regex match نکند، خط فقط حذف می‌شود. همیشه تعداد `unparsed` را گزارش کنید.
- ‏**نمونه‌داده با lab فرق دارد.** اعداد این فصل از دادهٔ ساختگی است. در lab خودتان شماره‌ها، PIDها و میلی‌ثانیه‌ها فرق می‌کنند؛ الگوها نباید فرق کنند. اگر الگو فرق کرد، دنبال دلیلش بگردید.

## 6. نکته‌های senior در برابر junior

### 6.1 ‏alert پر سروصدا تمام ماجرا نیست

- ‏**موقعیت** : یک alert برای brute force (60204) آمده، بدون موفقیت. بسته شده.
- ‏**junior** : ticket را با «brute force ناموفق، اقدامی لازم نیست» می‌بندد و سراغ alert بعدی می‌رود.
- ‏**senior** : بعد از بستن، همان IP را برای کل روز نگاه می‌کند : قبل و بعد از alert چه کرده؟ آیا با کاربر دیگری موفق شده؟ مهاجمی که یک در را بسته می‌بیند، در بعدی را آرام‌تر امتحان می‌کند.
- ‏**درس** : ‏alert را به‌عنوان نقطهٔ شروع جست‌وجو روی آن IP ببینید، نه پایان کار.

### 6.2 ‏spray در نمای «کاربر» پنهان است

- ‏**موقعیت** : گزارش روزانه بر اساس کاربر گروه‌بندی شده. هیچ کاربری بیشتر از سه شکست ندارد.
- ‏**junior** : نتیجه می‌گیرد «هیچ brute force‌ای نبوده».
- ‏**senior** : همان داده را بر اساس IP مبدأ هم گروه می‌کند و تعداد کاربر متمایز به ازای هر IP را می‌شمارد. spray یعنی «کاربر زیاد، تلاش کم برای هر کدام»؛ ‏فقط در نمای IP دیده می‌شود.
- ‏**درس** : هر خلاصهٔ احراز هویت را حداقل از دو محور ببینید : کاربر و مبدأ.

### 6.3 موفقیت بدون شکست قبلی

- ‏**موقعیت** : rule «موفقیت بعد از شکست» برای همان کاربر نوشته شده. در spray موفق هیچ alertی نیامد.
- ‏**junior** : فکر می‌کند حمله موفق نبوده چون rule آتش نکرده.
- ‏**senior** : می‌داند در spray، حسابی که رمزش درست بوده هیچ شکستی ندارد. correlation را روی IP مبدأ می‌سازد، نه روی کاربر : «هر logon موفق از IP‌ای که برای کاربران دیگر شکست خورده».
- ‏**درس** : کلید correlation را از رفتار حمله انتخاب کنید، نه از چیزی که راحت‌تر join می‌شود.

### 6.4 شکست‌های منظم ماشینی

- ‏**موقعیت** : یک کاربر هر 30 دقیقه، کل شبانه‌روز، یک شکست دارد. 48 در روز.
- ‏**junior** : یا آن را brute force کند می‌خواند و حساب را قفل می‌کند (و یک کاربر بی‌گناه را از کار می‌اندازد)، یا کاربر را برای همیشه در whitelist می‌گذارد.
- ‏**senior** : فاصلهٔ ثابت را نشانهٔ ماشین می‌بیند و Logon Type را نگاه می‌کند (4 یعنی task، 5 یعنی service، 3 از یک IP ثابت یعنی drive map یا اپ). منبع را پیدا و درست می‌کند، و exception را با تاریخ انقضا می‌گذارد.
- ‏**درس** : ‏periodicity یک feature است. فاصلهٔ ثابت تقریباً همیشه ماشین است؛ و whitelist دائمی، کور شدن دائمی است.

### 6.5 ‏script که بی‌صدا چیزی را حذف می‌کند

- ‏**موقعیت** : یک parser با regex روی auth.log سال‌ها کار کرده. بعد از upgrade سیستم‌عامل، تعداد شکست‌های SSH در گزارش صفر شد.
- ‏**junior** : خوشحال می‌شود که حمله‌ها تمام شده.
- ‏**senior** : صفر ناگهانی را مشکوک‌ترین عدد می‌داند. تعداد خط‌های `unparsed` را چک می‌کند و می‌بیند فرمت عوض شده (مثلاً OpenSSH 9.8 که پیام‌ها را از `sshd-session` می‌نویسد). به همین دلیل script‌هایش همیشه «parse نشده» را هم گزارش می‌کنند.
- ‏**درس** : نبودن داده یک یافته است. هر parser باید بگوید چه چیزی را نتوانست بخواند.

### 6.6 ‏enrichment روی IP داخلی

- ‏**موقعیت** : در یک گزارش حادثه، junior همهٔ IP‌ها را در VirusTotal جست‌وجو کرده، شامل IP‌های داخلی و نام میزبان‌های مشتری.
- ‏**junior** : فکر می‌کند «فقط جست‌وجو بوده، چیزی آپلود نشده».
- ‏**senior** : می‌داند VirusTotal صریحاً می‌گوید هر indicator که query شود به dataset آن اضافه می‌شود، و API عمومی آن برای کار تجاری مجاز نیست. فقط IP عمومی را enrich می‌کند، از سرویسی که قرارداد اجازه می‌دهد، و context داخلی را از لاگ‌های خود مشتری می‌گیرد.
- ‏**درس** : ‏enrichment یعنی فرستادن داده به بیرون. قبل از فرستادن بپرسید این داده مال کیست.

### 6.7 ‏containment قبل از scope

- ‏**موقعیت** : spray موفق پیدا شده. حساب `n.jafari` به خطر افتاده.
- ‏**junior** : فوراً حساب را disable می‌کند و ticket را می‌بندد.
- ‏**senior** : قبل از containment، با `TargetLogonId` و Logon ID در WS01 و با جست‌وجوی 4624 آن حساب روی بقیهٔ hostها scope را مشخص می‌کند، بعد containment را یک‌جا و هماهنگ اجرا می‌کند (حساب، IP، session‌ها). اگر مهاجم در آن 20 دقیقه یک حساب دیگر ساخته باشد، disable کردن `n.jafari` او را بیرون نمی‌کند، فقط خبردارش می‌کند.
- ‏**درس** : اول بفهمید مهاجم کجاها رفته، بعد همهٔ درها را با هم ببندید.

## 7. خلاصهٔ دستورها و query‌ها

| دستور یا query | ابزار و محل اجرا | کاربرد | مثال آماده |
|---|---|---|---|
| wevtutil epl | ‏cmd یا PowerShell روی WS01 (admin) | کپی سالم از log زنده | ‏`wevtutil epl Security C:\IR\C031\WS01-Security.evtx` |
| Get-FileHash | ‏PowerShell | هش برای زنجیرهٔ نگهداری | ‏`Get-FileHash -Algorithm SHA256 C:\IR\C031\WS01-Security.evtx` |
| evtx2json | ‏Python روی SRV-LNX01 | ‏EVTX به JSONL | ‏`python BASE-04-evtx2json.py WS01-Security.evtx --event-id 4624 4625 -o ws01.jsonl` |
| evtx2json count | ‏Python روی SRV-LNX01 | شمارش Logon Type | ‏`python BASE-04-evtx2json.py WS01-Security.evtx --count-logon-types` |
| failed-logon-summary | ‏Python روی SRV-LNX01 | خلاصهٔ کاربر و IP | ‏`python BASE-04-failed-logon-summary.py day.jsonl --day 2026-12-12 --json-out summary.json` |
| failed-logon-summary DC | ‏Python روی SRV-LNX01 | نمای 4771/4776 | ‏`python BASE-04-failed-logon-summary.py day.jsonl --dc-events` |
| Get-WinEvent FilterHashtable | ‏PowerShell روی host | فیلتر سمت سرویس | ‏`Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddHours(-24)}` |
| Get-WinEvent XPath | ‏PowerShell روی host | فیلتر روی فیلد EventData | ‏`Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4624)] and EventData[Data[@Name='TargetUserName']='n.jafari']]"` |
| Get-FailedLogonReport | ‏PowerShell روی WS01 یا DC01 | جمع‌آوری و خلاصه | ‏`.\BASE-04-Get-FailedLogonReport.ps1 -Date 2026-12-12 -IncludeSuccess -ExportCsv C:\IR\C031\ws01.csv` |
| Invoke-TriageCollector | ‏PowerShell 5.1 روی host (admin) | ‏triage زنده | ‏`powershell -NoProfile -ExecutionPolicy Bypass -File E:\ir\BASE-04-Invoke-TriageCollector.ps1 -OutputPath E:\ir\out -HashExecutables` |
| Get-CimInstance Win32_Process | ‏PowerShell | پروسه با command line و parent | ‏`Get-CimInstance Win32_Process \| Select-Object ProcessId,ParentProcessId,Name,CommandLine` |
| Wazuh login | ‏curl روی SRV-LNX01 | گرفتن JWT | ‏`curl -s --cacert root-ca.pem -u "$WAZUH_API_USER:$WAZUH_API_PASS" -X POST "https://10.10.10.50:55000/security/user/authenticate?raw=true"` |
| Wazuh agents | ‏curl یا Python | فهرست agent‌ها | ‏`python BASE-04-wazuh-api.py agents --status disconnected,never_connected` |
| Wazuh syscollector | ‏Python | پروسه‌های یک agent | ‏`python BASE-04-wazuh-api.py processes 002 --name powershell.exe` |
| Wazuh indexer agg | ‏Python | ‏4625 به تفکیک IP و کاربر | ‏`python BASE-04-wazuh-api.py failed-logons --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z` |
| Wazuh agents (PS) | ‏PowerShell 5.1 یا 7 | همان از PowerShell | ‏`.\BASE-04-Get-WazuhAgents.ps1 -Status disconnected \| Format-Table` |
| parse-text-logs | ‏Python روی SRV-LNX01 | ‏regex روی sshd و MikroTik | ‏`python BASE-04-parse-text-logs.py /var/log/auth.log --format sshd --summary` |
| parse-text-logs IOC | ‏Python | استخراج IOC با refang | ‏`python BASE-04-parse-text-logs.py note.txt --iocs` |
| enrich-ip | ‏Python با اینترنت | ‏AbuseIPDB، VT، InternetDB | ‏`python BASE-04-enrich-ip.py --from-summary summary.json --providers abuseipdb` |
| alerts-summary | ‏Bash روی manager | خلاصهٔ alerts.json | ‏`./BASE-04-alerts-summary.sh /var/ossec/logs/alerts/2026/Dec/ossec-alerts-12.json.gz 2026-12-12` |
| شمارش با pipeline | ‏Bash | ‏top IP شکست SSH | ‏`grep 'Failed password' /var/log/auth.log \| grep -oE 'from [0-9.]+' \| sort \| uniq -c \| sort -rn` |
| ‏jq روی alerts | ‏Bash روی manager | ‏4625 به تفکیک کاربر و IP | ‏`jq -r 'select(.rule.id=="60122") \| [.data.win.eventdata.targetUserName, .data.win.eventdata.ipAddress] \| @tsv' alerts.json \| sort \| uniq -c` |
| DQL | ‏Wazuh dashboard > Discover | ‏4624 یک کاربر | ‏`data.win.system.eventID:4624 and data.win.eventdata.targetUserName:"n.jafari"` |
| selftest | ‏Bash روی SRV-LNX01 | تست همهٔ ابزارها | ‏`PY=~/venv-base04/bin/python ./BASE-04-selftest.sh` |

## 8. سؤال‌های آزمون

اول همه را حل کنید.
کلید جواب در انتهای فصل است.

**سؤال 1 (چندگزینه‌ای، آسان)** : کاربر دامنه‌ای `CORP\m.ahmadi` پشت صفحهٔ WS01 رمز را اشتباه می‌زند. event 4625 کجا ثبت می‌شود؟
الف) فقط روی DC01
ب) روی WS01
ج) روی Wazuh manager
د) هیچ‌جا، فقط 4771

**سؤال 2 (چندگزینه‌ای، آسان)** : ‏Logon Type 4 در 4625 به چه چیزی اشاره دارد؟
الف) ‏RDP
ب) ‏unlock
ج) ‏batch، مثل scheduled task
د) سرویس

**سؤال 3 (چندگزینه‌ای، آسان)** : ‏SubStatus برابر `0xc0000064` یعنی :
الف) رمز غلط
ب) حساب وجود ندارد
ج) حساب disabled است
د) حساب lock شده

**سؤال 4 (چندگزینه‌ای)** : برای گرفتن alert‌های Wazuh با یک script، به کدام API درخواست می‌دهید؟
الف) ‏`https://10.10.10.50:55000/alerts`
ب) ‏`https://10.10.10.50:55000/security/user/authenticate`
ج) ‏`https://10.10.10.50:9200/wazuh-alerts-4.x-*/_search`
د) ‏`https://10.10.10.50:1514`

**سؤال 5 (چندگزینه‌ای)** : در Wazuh 4.14.11 یک token گرفته‌اید. script شما بعد از 20 دقیقه HTTP 401 می‌گیرد. محتمل‌ترین دلیل؟
الف) ‏rate limit
ب) ‏token منقضی شده (پیش‌فرض 900 ثانیه)
ج) ‏agent قطع شده
د) ‏indexer down است

**سؤال 6 (جواب کوتاه)** : چرا در `grep ... | uniq -c` نتیجهٔ شمارش غلط است و چه چیزی کم است؟

**سؤال 7 (جواب کوتاه)** : چرا در script‌های parse، فیلدهای XML یک event (مثل `TargetUserName`) را می‌خوانید و نه متن Message را؟ دو دلیل.

**سؤال 8 (چندگزینه‌ای)** : در Windows PowerShell 5.1، `Export-Csv` بدون `-Encoding` فایل را با چه encoding‌ای می‌نویسد؟
الف) ‏UTF-8 با BOM
ب) ‏utf8NoBOM
ج) ‏ASCII
د) ‏UTF-16LE

**سؤال 9 (جواب کوتاه)** : برای triage یک host، چرا `Get-CimInstance Win32_Process` را به `Get-Process` ترجیح می‌دهید؟ دو فیلد نام ببرید.

**سؤال 10 (نوشتن query)** : یک دستور PowerShell بنویسید که روی WS01 همهٔ 4625‌های 24 ساعت گذشته برای کاربر `svc-sql` را برگرداند و هم در 5.1 و هم در 7 قطعاً کار کند.

**سؤال 11 (نوشتن query)** : یک دستور jq و pipeline بنویسید که روی Wazuh manager از `/var/ossec/logs/alerts/alerts.json` تعداد alert‌های rule 60122 را به تفکیک `ipAddress` بشمارد و مرتب کند.

**سؤال 12 (نوشتن regex)** : یک regex با named group بنویسید که از این خط `user` و `ip` و `port` را بیرون بکشد و در OpenSSH 9.8 به بعد هم کار کند :

```text
2026-12-12T19:05:15.009771+00:00 srv-lnx01 sshd[3318]: Invalid user oracle from 10.10.99.5 port 40131
```

**سؤال 13 (خواندن لاگ)** : این record از WS01 چه چیزی به شما می‌گوید؟ حداقل سه برداشت.

```json
{"TimeCreated": "2026-12-12T19:47:11.5270000Z", "EventID": 4625, "Computer": "WS01.corp.internal", "TargetUserName": "k.mousavi", "TargetDomainName": "CORP", "Status": "0xc000006e", "SubStatus": "0xc0000072", "LogonType": "3", "LogonProcessName": "NtLmSsp", "AuthenticationPackageName": "NTLM", "WorkstationName": "-", "IpAddress": "10.10.99.5", "IpPort": "46447"}
```

**سؤال 14 (خواندن لاگ)** : این event روی DC01 است. مبدأ واقعی تلاش کدام ماشین است، `Status` یعنی چه و چرا IP به این شکل نوشته شده؟

```json
{"TimeCreated": "2026-12-12T00:00:07.0320000Z", "EventID": 4771, "Computer": "DC01.corp.internal", "TargetUserName": "s.rahimi", "ServiceName": "krbtgt/CORP.INTERNAL", "Status": "0x18", "PreAuthType": "2", "IpAddress": "::ffff:10.10.10.22", "IpPort": "60958"}
```

**سؤال 15 (جواب کوتاه، نسخه)** : بعد از upgrade سرور Linux به نسخه‌ای با OpenSSH 9.8 به بالا، گزارش شکست‌های SSH شما صفر شد. محتمل‌ترین دلیل چیست و چطور در script جلویش را می‌گیرید؟

**سؤال 16 (نوشتن rule)** : یک rule برای Wazuh بنویسید که وقتی از یک `win.eventdata.ipAddress`، ده logon ناموفق برای ده حساب **مختلف** در یک ساعت آمد، با level 10 alert بدهد. بگویید چرا rule داخلی 60204 در سناریوی این فصل آتش نکرد.

**سؤال 17 (چندگزینه‌ای، senior/junior)** : گزارش روزانه به تفکیک کاربر هیچ کاربری با بیش از سه شکست نشان نمی‌دهد. کدام نتیجه درست است؟
الف) ‏brute force و spray هیچ‌کدام نبوده
ب) ‏brute force نبوده، ولی spray را فقط با گروه‌بندی بر اساس IP مبدأ و شمارش کاربر متمایز می‌شود رد کرد
ج) ‏spray همیشه 60204 را آتش می‌کند، پس اگر alert نبوده spray هم نبوده
د) باید آستانه را از سه به یک کم کرد

**سؤال 18 (جواب کوتاه، senior/junior، سبک مصاحبه)** : یک حساب کاربری هر 30 دقیقه، کل شبانه‌روز، یک 4625 با Logon Type 4 دارد. همکارتان می‌خواهد آن را در whitelist دائمی بگذارد. شما چه می‌کنید و چرا؟

**سؤال 19 (سناریو، senior/junior، سبک مصاحبه)** : دیشب ساعت 22:51 به وقت تهران alert 60204 برای 40 شکست `administrator` روی WS01 از 10.10.99.5 آمد و با «بدون موفقیت» بسته شد. صبح سرپرست از شما می‌خواهد ticket را مرور کنید. قدم‌به‌قدم چه می‌کنید، با چه داده و چه ابزاری؟ اگر چیزی پیدا کنید، verdict و اولین اقدام چیست؟

**سؤال 20 (سناریو، senior/junior)** : برای یک مشتری می‌خواهید script‌ای بنویسید که همهٔ IP‌های یک گزارش حادثه را با VirusTotal enrich کند. همکار پیشنهاد می‌دهد از API رایگان استفاده کنید و همهٔ IP‌ها و hostname‌ها را بفرستید. چه مشکلاتی می‌بینید و script را چطور طراحی می‌کنید؟

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل هستند.

1. ‏**[L1]** تعداد 4625 در یک روز ناگهان سه برابر شده. قدم‌به‌قدم بگویید اول چه چیزی را نگاه می‌کنید.
2. ‏**[L1]** فرق 4625 روی workstation با 4771 و 4776 روی DC چیست؟ هر کدام چه چیزی را نشان می‌دهد که دیگری نمی‌دهد؟
3. ‏**[L1]** رایج‌ترین Logon Type‌ها را بگویید. کدام‌ها روی یک DC یا سرور شما را نگران می‌کند؟
4. ‏**[L2]** چطور در لاگ brute force را از password spray جدا می‌کنید؟ (جواب «تعداد شکست هر کاربر را می‌شمارم» ناقص است.)
5. ‏**[L2]** روی یک host ویندوزی بدون EDR باید سریع triage بگیرید. چه چیزی و به چه ترتیبی جمع می‌کنید و چطور ثابت می‌کنید داده دست نخورده؟
6. ‏**[L2]** ‏credential‌ها و API key‌ها را در script‌هایتان چطور مدیریت می‌کنید؟
7. ‏**[L2]** می‌خواهید همهٔ alert‌های Wazuh برای یک IP در هفتهٔ گذشته را با script بگیرید. از کدام API و چطور؟ (جواب «Wazuh API روی 55000» غلط است.)
8. ‏**[L2]** روی host مشتری با PowerShell 5.1 script اجرا می‌کنید یا 7؟ چه تفاوت‌هایی در script شما را مجبور به تغییر می‌کند؟
9. ‏**[L2]** یک parser با regex برای لاگ نوشته‌اید. چطور مطمئن می‌شوید بی‌صدا داده را از دست نمی‌دهد؟
10. ‏**[L3]** یک گزارش روزانهٔ failed logon برای مشتری با 5000 کاربر و 3 DC طراحی کنید. منابع داده، حذف تکرار، آستانه‌ها، خروجی و حریم خصوصی.
11. ‏**[L3]** کی script نمی‌نویسید و از ابزار موجود استفاده می‌کنید؟ مثال بزنید.
12. ‏**[L3]** یک pipeline برای enrichment خودکار IP در SOC طراحی کنید. چه trade-off‌هایی دارد؟
13. ‏**[L2، تجربه]** از lab خودتان موردی بگویید که یک script یا ابزار نتیجهٔ غلط یا گمراه‌کننده داد و چطور فهمیدید.

## 10. افزوده‌ها

این بخش ایده‌هایی است که هنگام نوشتن فصل به ذهن رسید و همه پیاده شده‌اند.

- ‏**افزوده 1، rule‌های spray آهسته** : `BASE-04/BASE-04-wazuh-rules.xml` چهار rule در بازهٔ 100400 تا 100449 دارد. 100400 با `different_field` ده حساب متمایز از یک IP در یک ساعت را می‌گیرد؛ 100401 logon موفق از همان IP را بعد از spray با level 13 علامت می‌زند؛ 100402 و 100403 تلاش برای حساب‌های ناموجود و رگبار آن را می‌گیرند. این همان شکافی است که سناریو پیدا کرد. روی manager زنده تست نشده؛ روش تست در هدر فایل است.
- ‏**افزوده 2، self-test آفلاین** : `BASE-04/BASE-04-selftest.sh` همهٔ ابزارها را روی نمونه‌داده اجرا می‌کند و یازده بررسی PASS/FAIL می‌دهد. قبل از اعتماد به هر خروجی روی دادهٔ واقعی، اول این را اجرا کنید.
- ‏**افزوده 3، یک روز نمونه در سه قالب** : `BASE-04/BASE-04-make-sample-day.py` همان داستان را به سه شکل می‌سازد (JSONL خروجی parser، alerts.json در Wazuh و CSV خروجی PowerShell) تا ببینید هر سه ابزار روی یک داستان یک جواب می‌دهند.
- ‏**افزوده 4، pseudonymize با HMAC** : گزینهٔ `--pseudonymize` در `BASE-04-failed-logon-summary.py` نام‌ها را با یک کلید مخصوص case جایگزین می‌کند. گزارش برای بیرون تیم قابل ارسال می‌شود و الگوها خوانا می‌مانند.
- ‏**افزوده 5، حذف تکرار با EventRecordID** : alert‌های correlation در Wazuh (مثل 60204) همان event را دوباره حمل می‌کنند. ‏summary با `host + EventID + EventRecordID` تکرار را حذف می‌کند و تعدادش را گزارش می‌دهد.
- ‏**افزوده 6، تشخیص periodicity** : ‏summary فاصلهٔ بین شکست‌ها را اندازه می‌گیرد. فاصلهٔ ثابت (ضریب تغییرات زیر 10 درصد) با برچسب `periodic` و نشانهٔ credential کهنه علامت می‌خورد.
- ‏**افزوده 7، manifest و چک PID reuse در collector** : ‏triage collector از هر فایل خروجی SHA-256 می‌گیرد، zip را هش می‌کند، و parent یک پروسه را فقط وقتی نام می‌برد که زودتر از child ساخته شده باشد.
- ‏**افزوده 8، دو backend برای EVTX با مقایسه** : `BASE-04-evtx2json.py` هم `evtx` و هم `python-evtx` را پشتیبانی می‌کند و hex را نرمال می‌کند تا خروجی دو backend روی Security log یکی باشد. تفاوت‌های باقی‌مانده در بخش 3.4 مستند شده.
- ‏**افزوده 9، tag درست برای IP** : `BASE-04-parse-text-logs.py` به‌جای `is_private` بازه‌های RFC1918 و documentation را جدا چک می‌کند، چون Python بازه‌های مستندات را هم private حساب می‌کند.
- ‏**افزوده 10، gate حریم خصوصی در enrichment** : `BASE-04-enrich-ip.py` قبل از هر درخواست، IP غیرعمومی را رد می‌کند، key را فقط از محیط می‌خواند و نتیجه را cache می‌کند.
- ‏**افزوده 11، برای فردا بخوانید** : این منابع انگلیسی را بخوانید :
  - ‏Microsoft Learn : صفحه‌های `4625(F): An account failed to log on` و `4624(S): An account was successfully logged on`، به‌خصوص جدول Logon Type و Status.
  - ‏Microsoft Learn : `Get-WinEvent` (بخش FilterHashtable و FilterXPath) و `about_Character_Encoding`.
  - ‏Wazuh documentation 4.14 : `Wazuh server API > Getting started` و `Wazuh indexer API`.
  - ‏Microsoft Learn : `SMB authentication rate limiter`.
  - ‏MITRE ATT&CK : صفحهٔ T1110.003 (Password Spraying) و بخش Detection آن.
  - ‏README پروژهٔ `pyevtx-rs` (کتابخانهٔ `evtx`) در PyPI.

## کلید جواب آزمون

**جواب 1** : ب) روی WS01.
‏4625 روی ماشینی ثبت می‌شود که کاربر سعی کرده به آن وارد شود.
‏DC01 برای همان شکست 4771 (Kerberos pre-auth) ثبت می‌کند، نه 4625.

**جواب 2** : ج) batch.
‏scheduled task با یک حساب مشخص Logon Type 4 می‌سازد. سرویس 5 است، RDP 10 و unlock 7.

**جواب 3** : ب) حساب وجود ندارد.
چند تا پشت هم از یک مبدأ یعنی حدس زدن نام کاربری.

**جواب 4** : ج) indexer روی 9200.
‏server API روی 55000 داده‌های manager و agent را می‌دهد و endpoint‌ای برای alert ندارد.
‏1514 پورت ارتباط agent است، نه API.

**جواب 5** : ب) ‏token منقضی شده.
پیش‌فرض `auth_token_exp_timeout` برابر 900 ثانیه است. script باید روی 401 یک بار دوباره login کند.
‏rate limit با 429 جواب می‌دهد، نه 401.

**جواب 6** : ‏`uniq` فقط خط‌های تکراری **پشت سر هم** را یکی می‌کند.
بدون `sort` قبلش، یک IP که در جاهای مختلف فایل آمده چند بار با عدد کوچک شمرده می‌شود.
درستش : `... | sort | uniq -c | sort -rn`.

**جواب 7** :
- ‏Message به زبان سیستم‌عامل ترجمه می‌شود؛ روی سیستم با زبان دیگر regex شما match نمی‌کند.
- ‏Message متن قالب‌بندی‌شده است و ساختارش بین نسخه‌ها عوض می‌شود؛ اسم فیلدهای XML ثابت است.
- ‏(امتیاز اضافه) Message را مصرف‌کننده رندر می‌کند و اگر provider روی ماشین تحلیل نصب نباشد، اصلاً ساخته نمی‌شود.

**جواب 8** : ج) ASCII.
هر کاراکتر غیر ASCII خراب می‌شود. همیشه `-Encoding UTF8`.
‏`Out-File` و `>` در 5.1 ‏UTF-16LE می‌نویسند. در PowerShell 7 پیش‌فرض همه utf8NoBOM است.

**جواب 9** : ‏`Get-Process` نه command line می‌دهد نه parent.
‏`Win32_Process` فیلدهای `CommandLine`، `ParentProcessId`، `CreationDate` و `ExecutablePath` را دارد و با `GetOwner` مالک پروسه را.
برای triage، «چه کسی، با چه آرگومانی، از کدام parent» سؤال اصلی است.

**جواب 10** :

```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]] and EventData[Data[@Name='TargetUserName']='svc-sql']]"
```

- ‏`timediff(@SystemTime) <= 86400000` : 24 ساعت به میلی‌ثانیه.
- ‏XPath در هر دو نسخه یکسان کار می‌کند چون فیلتر را سرویس event log اجرا می‌کند، نه PowerShell.
- با FilterHashtable و کلید `TargetUserName` هم می‌شود، ولی کلید `<named-data>` فقط در مستند PowerShell 7 آمده.

**جواب 11** :

```bash
jq -r 'select(.rule.id=="60122") | (.data.win.eventdata.ipAddress // "-")' /var/ossec/logs/alerts/alerts.json | sort | uniq -c | sort -rn
```

- ‏`rule.id` در alert رشته است، پس `"60122"` با کوتیشن.
- ‏`// "-"` : برای 4625‌هایی که IP ندارند (batch، interactive).

**جواب 12** :

```text
(?P<ts>\S+)\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)
```

- ‏`sshd(?:-session)?` : در OpenSSH 9.8 به بعد پیام از `sshd-session` می‌آید.
- ‏`\S*` به‌جای `\S+` : نام کاربری خالی هم ممکن است.
- ‏`[0-9a-fA-F:.]+` : هم IPv4 و هم IPv6.
- در PowerShell همان الگو با `(?<user>...)` نوشته می‌شود.

**جواب 13** :
- حساب `k.mousavi` وجود دارد ولی disabled است (`0xc0000072`). یعنی مهاجم فهرستی از کاربران دارد که شامل حساب‌های قدیمی است. از کجا آورده؟ یک export قدیمی، یک نشت، یا enumeration؟
- ‏Logon Type 3 با NTLM از 10.10.99.5 : تلاش شبکه‌ای (SMB) از attacker segment.
- ساعت 23:17 به وقت تهران، بیرون از ساعت کاری.
- ‏`WorkstationName` خالی : رایج در ابزارهای حمله.
- یک event تنها چیزی ثابت نمی‌کند؛ باید با بقیهٔ شکست‌های همان IP دیده شود. در سناریو این وسط یک spray است.

**جواب 14** :
- مبدأ واقعی WS02 است (10.10.10.22). ‏`::ffff:` پیشوند IPv4-mapped IPv6 است؛ سرویس Kerberos روی socket دوپشته گوش می‌دهد و IPv4 را این‌طور ثبت می‌کند. script باید آن را حذف کند.
- ‏`Status 0x18` کد Kerberos برای pre-authentication ناموفق است، یعنی رمز غلط.
- ‏`PreAuthType 2` یعنی timestamp رمزشده (pre-auth معمولی).
- ساعت 00:00:07 UTC، در کنار 4625 Type 4 روی WS02 در همان ثانیه : همان scheduled task با رمز کهنه.

**جواب 15** : از OpenSSH 9.8 پیام‌های احراز هویت از پروسهٔ `sshd-session` نوشته می‌شوند، نه `sshd`.
‏regex که `sshd\[` را anchor کرده دیگر match نمی‌کند و خط‌ها بی‌صدا دور ریخته می‌شوند.
پیشگیری : الگو `sshd(?:-session)?\[` و مهم‌تر، گزارش تعداد خط‌های `unparsed` و یک alert روی «صفر شدن ناگهانی».

**جواب 16** :

```xml
<rule id="100400" level="10" frequency="10" timeframe="3600">
  <if_matched_group>authentication_failed</if_matched_group>
  <same_field>win.eventdata.ipAddress</same_field>
  <different_field>win.eventdata.targetUserName</different_field>
  <description>possible password spray from $(win.eventdata.ipAddress)</description>
  <mitre><id>T1110.003</id></mitre>
</rule>
```

- ‏`same_field` : همهٔ event‌های شمرده‌شده یک IP دارند.
- ‏`different_field` : هر event یک کاربر جدید. پس brute force روی یک حساب در این rule شمرده نمی‌شود.
- ‏`if_matched_group` به‌جای `if_matched_sid 60122` : اگر یک rule فرزند (مثل 100402) event را بگیرد، هنوز در گروه `authentication_failed` است و شمرده می‌شود.
- چرا 60204 آتش نکرد : 60204 هشت شکست با همان `ipAddress` در 240 ثانیه می‌خواهد. ‏spray با فاصلهٔ حدود 50 ثانیه در هر 240 ثانیه حداکثر پنج تلاش دارد.
- ‏(امتیاز اضافه) در نمونه‌داده rule 100403 (پنج حساب ناموجود در 10 دقیقه) آتش نمی‌کند، چون فقط چهار حساب ناموجود امتحان شده. آستانه‌ها را با این‌جور مرزها تست کنید.

**جواب 17** : ب).
‏spray یعنی کاربر زیاد و تلاش کم برای هر کدام. نمای «کاربر» آن را پنهان می‌کند.
گزینهٔ ج غلط است : spray آهسته عمداً زیر آستانهٔ 60204 می‌ماند.
گزینهٔ د یعنی غرق شدن در اشتباه‌های تایپی.

**جواب 18** :
- فاصلهٔ ثابت و Type 4 یعنی scheduled task، نه انسان و نه مهاجم.
- روی DC، 4771 همان حساب را با IP ماشین مبدأ نشان می‌دهد؛ روی آن ماشین `Get-ScheduledTask` با RunAs همان کاربر را پیدا می‌کنید.
- علت ریشه‌ای (رمز عوض شده، task به‌روز نشده) را درست می‌کنید، یا task را به gMSA می‌برید.
- اگر تا درست شدن exception لازم است، با تاریخ انقضا و محدود به همان host و Logon Type، نه کل حساب.
- چرا whitelist دائمی نه : حساب برای همیشه از detection بیرون می‌رود و حملهٔ واقعی روی همان حساب در نویز گم می‌شود.

**جواب 19** :
1. همان IP (10.10.99.5) را برای کل روز، نه فقط پنجرهٔ alert، جست‌وجو می‌کنم : همهٔ 4625 و 4624 از آن IP، روی همهٔ hostها.
2. ‏failed logon‌ها را بر اساس IP گروه می‌کنم و کاربر متمایز می‌شمارم (`BASE-04-failed-logon-summary.py` یا aggregation روی indexer).
3. هر 4624 موفق از همان IP را، با هر کاربری، پیدا می‌کنم.
4. لاگ MikroTik برای اتصال‌های 10.10.99.5 و DNS را برای تأیید مستقل نگاه می‌کنم.
- یافته : بعد از brute force، از 23:10 تا 23:28 تهران یک spray روی 23 حساب، و logon موفق `n.jafari` روی WS01 ساعت 23:28:40.
- ‏verdict : ‏true positive، حادثه. ticket اصلی بسته شده ولی نتیجه‌اش ناقص بوده.
- اولین اقدام : escalation به incident lead و scope با `TargetLogonId` روی WS01 و 4624 آن حساب روی بقیهٔ hostها، بعد containment هماهنگ (حساب، IP در MikroTik، session‌ها).

**جواب 20** :
- ‏API عمومی VirusTotal برای کار تجاری و workflow کسب‌وکار مجاز نیست. برای مشتری لایسنس premium یا سرویس دیگری با قرارداد مناسب لازم است.
- ‏VirusTotal می‌گوید هر indicator که query شود به dataset آن اضافه می‌شود. hostname مشتری و IP داخلی نباید فرستاده شوند.
- ‏IP‌های RFC1918 هیچ اطلاعاتی برنمی‌گردانند و فقط نشت داده‌اند.
- محدودیت 4 در دقیقه : script باید throttle و cache داشته باشد، وگرنه گزارش ساعت‌ها طول می‌کشد یا وسطش 429 می‌گیرد.
- طراحی : فیلتر IP عمومی با `is_global` و فهرست بازه‌ها، key فقط از متغیر محیطی، فاصلهٔ حداقل بین درخواست‌ها، احترام به `Retry-After`، cache با TTL، timeout، و ثبت اینکه کدام داده به کدام سرویس رفته. همان کاری که `BASE-04-enrich-ip.py` می‌کند.

## کلید جواب مصاحبه

### پرسش 1 : جهش در تعداد 4625

**جواب نمونه** :
- اول می‌پرسم جهش از کجاست : یک host یا همه؟ یک کاربر یا خیلی‌ها؟ یک IP یا خیلی‌ها؟
- ‏failed logon‌ها را از دو محور خلاصه می‌کنم : کاربر و IP مبدأ، با تعداد کاربر متمایز برای هر IP.
- ‏Logon Type و SubStatus را نگاه می‌کنم : Type 4/5 با فاصلهٔ ثابت معمولاً credential کهنه است؛ Type 3 از IP بیرونی با `0xc0000064` یعنی حدس زدن نام.
- مهم‌ترین چک : هر 4624 موفق از IP‌هایی که شکست داشته‌اند.
- آخر : زمان، در برابر ساعت کاری و تغییرات اخیر (عوض شدن رمز، GPO جدید).

**آنچه مصاحبه‌گر می‌سنجد** : روش. آیا از «عدد بزرگ» به «سؤال درست» می‌رسید یا فقط نگران می‌شوید.

**جواب ضعیف** : «حساب‌هایی که شکست زیاد دارند را قفل می‌کنم.» هم ممکن است کاربر بی‌گناه را قفل کند و هم spray را که شکست کمی برای هر حساب دارد نمی‌بیند.

**سؤال پیگیری** : «اگر جهش فقط روی یک کاربر بود چه؟»
جواب کوتاه : ‏Logon Type و فاصله‌ها را نگاه می‌کنم؛ فاصلهٔ ثابت یعنی ماشین (task، service، drive map). ماشین مبدأ را از 4771/4776 روی DC پیدا می‌کنم.

### پرسش 2 : 4625 در برابر 4771 و 4776

**جواب نمونه** :
- ‏4625 روی ماشین مقصد است و Logon Type، Logon Process و IP مبدأ را دارد.
- ‏4771 روی DC برای شکست Kerberos pre-auth است؛ IP کلاینت را دارد ولی Logon Type ندارد.
- ‏4776 روی DC برای اعتبارسنجی NTLM است؛ فقط نام workstation ادعاشده را دارد، نه IP.
- حساب محلی (مثل `administrator` روی WS01) اصلاً به DC نمی‌رسد؛ فقط 4625 روی خود ماشین.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید برای هر سؤال کدام لاگ را از کدام ماشین بخواهید، و چرا جمع زدن آن‌ها double counting است.

**جواب ضعیف** : «همه روی DC هستند.» یعنی logon محلی و دسترسی‌های workstation را از دست می‌دهید.

**سؤال پیگیری** : «4776 IP ندارد. چطور مبدأ را پیدا می‌کنید؟»
جواب کوتاه : با همبستگی زمانی با 4625 روی ماشین مقصد (که IP دارد)، یا با لاگ NTLM/Operational و لاگ شبکه.

### پرسش 3 : Logon Type‌ها

**جواب نمونه** :
- ‏2 interactive، 3 network، 4 batch، 5 service، 7 unlock، 8 network cleartext، 9 new credentials (`runas /netonly`)، 10 RDP، 11 cached interactive.
- روی DC نگران‌کننده : Type 10 از حسابی که admin نیست، یا از ماشینی که jump host نیست؛ Type 8 (رمز به‌صورت متن)؛ Type 9 روی workstation admin (نشانهٔ کار با credential دیگر).
- یک تله : RDP با NLA وقتی شکست می‌خورد Type 3 ثبت می‌شود، نه 10.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه Logon Type را حفظ نکرده‌اید، بلکه می‌دانید هر کدام در کدام context مشکوک است.

**جواب ضعیف** : فهرست اعداد بدون context.

**سؤال پیگیری** : «Type 3 روی DC از یک workstation عادی است؟»
جواب کوتاه : بله، GPO و SYSVOL و Kerberos همین را می‌سازند. Type 3 با NTLM برای یک حساب admin از یک IP غیرعادی است که مشکوک است.

### پرسش 4 : brute force در برابر password spray (جواب واضح ناقص است)

**جواب نمونه** :
- ‏brute force : یک یا چند حساب، تلاش زیاد برای هر کدام. در نمای «کاربر» دیده می‌شود.
- ‏spray : یک یا چند رمز، حساب زیاد، یک یا دو تلاش برای هر کدام، معمولاً آهسته و زیر lockout. در نمای «کاربر» دیده نمی‌شود.
- پس برای هر IP مبدأ تعداد **کاربر متمایز** را می‌شمارم و میانهٔ تلاش به ازای کاربر را.
- نشانه‌های کمکی : `0xc0000064` (حساب‌های ناموجود)، حساب‌های disabled، ساعت غیرکاری.
- و مهم‌تر : logon موفق از همان IP با **هر** کاربری، چون حساب موفق در spray هیچ شکستی ندارد.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید detection باید بر اساس رفتار حمله ساخته شود، نه بر اساس ساده‌ترین شمارش.

**جواب ضعیف** : «تعداد شکست هر کاربر را می‌شمارم و بالای پنج alert می‌دهم.» این دقیقاً همان چیزی است که spray برای فرار از آن طراحی شده.

**سؤال پیگیری** : «اگر spray از ده IP مختلف بیاید چه؟»
جواب کوتاه : محور IP کار نمی‌کند. به تعداد کل حساب‌های متمایز با شکست در یک پنجره (مثلاً ساعت) در کل دامنه نگاه می‌کنم و آن را با baseline مقایسه می‌کنم.

### پرسش 5 : triage زنده بدون EDR

**جواب نمونه** :
- ترتیب «فرّارترین اول» : پروسه‌ها با command line و parent، اتصال‌های شبکه با PID، DNS cache، session‌ها، بعد persistence (سرویس، task، Run key) و آخر event log.
- ‏Win32_Process، نه Get-Process. ‏`Get-NetTCPConnection` با `OwningProcess`.
- همه را با PowerShell 5.1 سازگار و read-only، خروجی روی USB یا share امن.
- از هر فایل SHA-256 می‌گیرم، zip را هش می‌کنم و هش را در یادداشت case ثبت می‌کنم.
- ساعت اجرای collector را ثبت می‌کنم، چون خودش پروسه و 4104 می‌سازد.

**آنچه مصاحبه‌گر می‌سنجد** : ترتیب جمع‌آوری، اینکه سیستم را خراب نمی‌کنید، و زنجیرهٔ نگهداری.

**جواب ضعیف** : «اول آنتی‌ویروس را اجرا می‌کنم.» یا «image کامل دیسک می‌گیرم.» اولی شواهد را عوض می‌کند و دومی وضعیت حافظه و شبکه را از دست می‌دهد.

**سؤال پیگیری** : «چرا parent را فقط با PID پیدا نمی‌کنید؟»
جواب کوتاه : ‏PID دوباره استفاده می‌شود. اگر parent بعد از child ساخته شده، آن PID مال پروسهٔ دیگری است. باید زمان ساخت را مقایسه کرد.

### پرسش 6 : مدیریت credential در script

**جواب نمونه** :
- هیچ رمز یا key در کد، در command line یا در ticket نیست.
- از متغیر محیطی، `Get-Credential` یا secret manager تیم می‌خوانم.
- برای هر ابزار کمترین دسترسی : کاربر `readonly` در Wazuh API، کاربر read-only در indexer.
- ‏TLS روشن با CA درست؛ `-k` فقط در lab.
- در خطاها و لاگ‌ها header و key را چاپ نمی‌کنم.
- ‏token‌های کوتاه‌عمر و logout در پایان.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه script شما خودش یک ریسک امنیتی برای مشتری نمی‌شود.

**جواب ضعیف** : «در یک فایل config کنار script می‌گذارم.» فایل کنار script با همان script کپی و commit می‌شود.

**سؤال پیگیری** : «چرا رمز را با `-p` در command line نمی‌دهید؟»
جواب کوتاه : در history شل و در فهرست پروسه‌ها (مثلاً `ps` یا 4688 با command line) برای دیگران دیده می‌شود.

### پرسش 7 : alert‌های Wazuh برای یک IP (جواب واضح غلط است)

**جواب نمونه** :
- ‏alert‌ها در indexer هستند، نه در server API. درخواست به `https://<indexer>:9200/wazuh-alerts-4.x-*/_search`.
- ‏query با `bool.filter` روی `data.win.eventdata.ipAddress` (برای Windows) یا `data.srcip` (برای Linux) و `range` روی `timestamp`.
- برای حجم زیاد، به‌جای گرفتن همهٔ document‌ها، aggregation (`size: 0` و `terms`) یا صفحه‌بندی با `search_after`.
- کاربر read-only در indexer، نه `admin`.
- راه سوم برای کار روی manager : `alerts.json` و بایگانی‌های `ossec-alerts-DD.json.gz` با jq.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه معماری ابزاری را که با آن کار می‌کنید واقعاً می‌شناسید.

**جواب ضعیف** : «با Wazuh API روی پورت 55000.» آن API مال manager و agent‌هاست و alert برنمی‌گرداند.

**سؤال پیگیری** : «چرا terms aggregation روی `data.win.eventdata.ipAddress` کار می‌کند در حالی که در template تعریف نشده؟»
جواب کوتاه : template رسمی Wazuh یک dynamic template به اسم `string_as_keyword` دارد که هر رشتهٔ جدید را keyword می‌کند.

### پرسش 8 : PowerShell 5.1 یا 7 روی host مشتری

**جواب نمونه** :
- روی host مشتری 5.1، چون از قبل هست و نصب نرم‌افزار جدید یعنی تغییر سیستم.
- روی ماشین analyst، 7.6 LTS.
- تفاوت‌هایی که script را عوض می‌کند : encoding پیش‌فرض (5.1 در Export-Csv ‏ASCII، در Out-File ‏UTF-16LE)، نبودن `-SkipCertificateCheck` و `??` و `-Parallel` در 5.1، نبودن `Get-WmiObject` در 7، تبدیل خودکار تاریخ در `ConvertFrom-Json` در 7.
- پس : encoding را همیشه صریح، فقط `Get-CimInstance`، و syntax سازگار با 5.1.

**آنچه مصاحبه‌گر می‌سنجد** : تجربهٔ واقعی اجرا روی سیستم‌های ناهمگون، نه فقط نوشتن script روی laptop خودتان.

**جواب ضعیف** : «همیشه 7، چون جدیدتر است.» روی host مشتری معمولاً نیست و نصبش اجازه می‌خواهد.

**سؤال پیگیری** : «`ExecutionPolicy Bypass` امنیت را دور می‌زند؟»
جواب کوتاه : ‏execution policy مرز امنیتی نیست؛ ابزاری برای جلوگیری از اجرای تصادفی است. ‏`-ExecutionPolicy Bypass` در command line فقط همان پروسه را تحت تأثیر می‌گذارد.

### پرسش 9 : parser که بی‌صدا داده از دست ندهد

**جواب نمونه** :
- تعداد خط‌های خوانده‌شده، parse‌شده و parse‌نشده را همیشه گزارش می‌کنم.
- روی «صفر شدن ناگهانی» یا جهش در unparsed هشدار می‌گذارم.
- ‏regex را روی نمونه‌های واقعی و نمونه‌های لبه (نام خالی، IPv6، نسخهٔ جدید نرم‌افزار) تست می‌کنم.
- نسخهٔ نرم‌افزار تولیدکنندهٔ لاگ را می‌دانم و changelog را برای تغییر فرمت می‌خوانم (مثل `sshd-session` در OpenSSH 9.8).
- یک self-test با دادهٔ ثابت دارم که بعد از هر تغییر اجرا می‌شود.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید «نبودن نتیجه» با «نبودن حمله» فرق دارد.

**جواب ضعیف** : «regex را خوب تست کرده‌ام.» تست امروز، فرمت فردا را پوشش نمی‌دهد.

**سؤال پیگیری** : «ReDoS چیست و چرا برای لاگ مهم است؟»
جواب کوتاه : الگوهای تودرتو مثل `(a+)+` روی ورودی خاص زمان اجرای انفجاری دارند. لاگ را مهاجم هم می‌نویسد، پس ورودی را کنترل نمی‌کنید.

### پرسش 10 : طراحی گزارش روزانهٔ failed logon برای 5000 کاربر

**جواب نمونه** :
- منابع : 4625 از همهٔ hostها (از SIEM)، 4771 و 4776 از هر سه DC، 4624 برای «موفقیت بعد از شکست».
- حذف تکرار : یک شکست دامنه‌ای = 4625 روی مقصد + 4771/4776 روی DC. یا یکی را مبنا می‌گیرم یا بر اساس زمان و کاربر و مبدأ همبسته می‌کنم. alert‌های correlation را با EventRecordID حذف می‌کنم.
- دو محور : کاربر و IP مبدأ، با کاربر متمایز و میانهٔ تلاش.
- آستانه‌ها از baseline، نه از حدس. هفته‌ای یک بار بازبینی.
- برچسب‌ها : typo، periodic، brute force، spray، success-after-failure.
- خروجی : خلاصهٔ کوتاه برای مدیر، CSV برای analyst، با pseudonymize برای هر چیزی که بیرون تیم می‌رود.
- اجرا : زمان‌بندی‌شده با یک کاربر read-only، و self-test روی دادهٔ ثابت قبل از هر تغییر.

**آنچه مصاحبه‌گر می‌سنجد** : تفکر سیستمی : داده، کیفیت، تکرار، نویز، حریم خصوصی و نگهداری.

**جواب ضعیف** : «یک dashboard با تعداد 4625 به تفکیک کاربر.» نه spray را می‌بیند، نه double counting را حل می‌کند.

**سؤال پیگیری** : «چرا این را rule در SIEM نمی‌کنید؟»
جواب کوتاه : بخشی را می‌کنم (مثل rule‌های 100400 و 100401). ولی گزارش روزانه الگوهای آهسته‌تر از پنجرهٔ rule را می‌بیند و baseline را برای تنظیم rule‌ها می‌سازد.

### پرسش 11 : کی script نمی‌نویسید

**جواب نمونه** :
- وقتی SIEM با یک query همان را می‌دهد.
- وقتی ابزار جاافتاده و نگهداری‌شده هست : Velociraptor برای جمع‌آوری در مقیاس، Hayabusa یا Chainsaw برای EVTX با Sigma، KAPE برای triage.
- وقتی کار یک‌بار مصرف است و UI سریع‌تر است.
- وقتی نمی‌دانم ابزار دقیقاً چه چیزی را روی سیستم عوض می‌کند.
- ‏script را برای چسباندن ابزارها، برای منطق خاص محیط و برای جاهایی می‌نویسم که ابزار آماده پوشش نمی‌دهد.

**آنچه مصاحبه‌گر می‌سنجد** : بلوغ. آیا چرخ را از نو می‌سازید یا وقت مشتری را درست خرج می‌کنید؟

**جواب ضعیف** : «همیشه خودم می‌نویسم چون به ابزارها اعتماد ندارم.» نگهداری، تست و پشتیبانی همهٔ آن کد با شماست.

**سؤال پیگیری** : «Velociraptor در این فصل نیست. کی اضافه می‌شود؟»
جواب کوتاه : در فصل‌های DFIR جلوتر از این handbook. تا آن موقع collector این فصل برای یک host کافی است.

### پرسش 12 : pipeline خودکار enrichment

**جواب نمونه** :
- ورودی فقط IP عمومی؛ بقیه از context داخلی.
- منابع با قرارداد مناسب برای کار تجاری؛ API رایگان VirusTotal برای این مجاز نیست.
- ‏throttle، cache با TTL، timeout، احترام به `Retry-After`.
- نتیجه به‌عنوان context، نه verdict : score پایین یعنی «اطلاعاتی نیست»، نه «امن است». IP‌های cloud و VPN خیلی وقت‌ها score ندارند.
- ثبت اینکه کدام داده به کدام سرویس رفته، برای حسابرسی و حریم خصوصی.
- ‏trade-off : enrichment زیاد هزینه و quota می‌خورد و analyst را تنبل می‌کند؛ کم، triage را کند می‌کند.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه هزینه، حریم خصوصی و اعتبار داده را با هم در نظر می‌گیرید.

**جواب ضعیف** : «همه چیز را به VirusTotal می‌فرستم و اگر malicious صفر بود می‌بندم.» هم نشت داده است، هم اعتماد کاذب.

**سؤال پیگیری** : «یک IP با score صفر در AbuseIPDB یعنی امن؟»
جواب کوتاه : نه. یعنی کسی گزارشش نکرده. یک VPS تازه یا IP خانگی آلوده می‌تواند score صفر داشته باشد.

### پرسش 13 : تجربه از lab (نمونهٔ جواب)

**جواب نمونه** :
- در lab یک خلاصهٔ failed logon را از alerts.json در Wazuh ساختم و تعداد 4625‌ها از تعداد event‌های واقعی بیشتر درآمد.
- بعد دیدم alert‌های correlation مثل 60204 همان event را دوباره حمل می‌کنند و من آن‌ها را هم شمرده بودم.
- با حذف تکرار بر اساس host و EventRecordID عدد درست شد و script حالا تعداد تکراری‌های حذف‌شده را هم چاپ می‌کند.
- مورد دوم : spray آهسته‌ای که خودم شبیه‌سازی کردم در SIEM هیچ alert نداد، چون زیر آستانهٔ 60204 بود. فقط خلاصهٔ بر اساس IP پیدایش کرد و بعد برایش rule نوشتم.
- درس : خروجی هر ابزار را با یک منبع مستقل (EVTX خام، لاگ روتر) مقایسه کنم و هر rule را با حمله‌ای که عمداً زیر آستانه‌اش است تست کنم.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه واقعاً کار کرده‌اید و از خطای خودتان یاد گرفته‌اید.

**جواب ضعیف** : یک داستان کلی بدون عدد و بدون درس مشخص.

**سؤال پیگیری** : «حالا چطور مطمئن می‌شوید rule جدید کار می‌کند؟»
جواب کوتاه : همان spray را در lab دوباره اجرا می‌کنم و alert را در alerts.json با jq چک می‌کنم؛ یک بار هم با فاصله‌ای کمی بیشتر از پنجرهٔ rule تا مرز آن را بشناسم.

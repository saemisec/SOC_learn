# BASE-03 : Active Directory from the attacker's view

> نسخه‌ها در این فصل : Windows Server 2022 و Windows Server 2025 روی DC01، Windows 11 24H2 روی WS01 و WS02، Wazuh 4.14.11، Sysmon 15.21، BloodHound CE 9.x (SharpHound 2.18)، MITRE ATT&CK v20.1.
> هر جا رفتار به نسخه وابسته است، همان‌جا گفته شده. مهم‌ترینشان تغییر RC4 در Kerberos است (CVE-2026-20833) که در بخش 2.3 و 2.11 توضیح داده شده.
> نمونه‌لاگ‌های این فصل با هم سازگارند: یک timeline واحد روی 2026-12-11، همهٔ زمان‌ها به UTC و کنار آن به وقت تهران (UTC+03:30، بدون DST).

## 1. هدف فصل

‏Active Directory مغز تقریباً هر شبکهٔ سازمانی است.
مهاجم هم دقیقاً همین را می‌داند.
هدف نهایی بیشتر حمله‌های داخلی یک چیز است : رسیدن به Domain Admin یا به hash حساب krbtgt.
در این فصل AD را از نگاه مهاجم می‌بینید : Kerberos، NTLM، SPN، delegation، ACL روی object‌ها، GPO و مدل tiering.
بعد یاد می‌گیرید هر قدم حمله چه ردی روی DC و روی client می‌گذارد و با کدام event و query آن را می‌بینید.
این همان کاری است که Tier 1 در triage یک alert مربوط به Kerberos، Tier 2 در investigation یک حساب compromise‌شده، و Tier 3 در threat hunting و نوشتن detection روی AD انجام می‌دهد.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

این دو خط را روی DC01 در Security log می‌بینید.
هر دو برای یک کاربر و یک مقصد هستند، در فاصلهٔ چند ثانیه :

```text
4624  Logon Type 3  Account: CORP\m.ahmadi  Auth Package: Kerberos  Source: 10.10.10.21
4624  Logon Type 3  Account: CORP\m.ahmadi  Auth Package: NTLM      Source: 10.10.99.5
```

خط اول عادی است.
کاربر از workstation خودش (WS01، آدرس 10.10.10.21) با Kerberos وارد شده.
خط دوم مشکوک است.
همان کاربر، همان لحظه، ولی این بار با NTLM و از segment مهاجم (10.10.99.5).
‏NTLM جایی استفاده می‌شود که Kerberos نمی‌تواند : اتصال با IP خام به‌جای نام، یا pass-the-hash.
کل این فصل برای این است که این تفاوت را ببینید : کدام احراز هویت، با چه رمزنگاری، از کجا، و چرا.

### 2.2 ‏Active Directory از نگاه مدافع

‏AD یک دیتابیس است که روی domain controller اجرا می‌شود.
هر چیز داخلش یک object است : user، computer، group، GPO، OU.
هر object یک مجموعه attribute و یک security descriptor دارد.
‏security descriptor می‌گوید چه کسی روی این object چه کاری می‌تواند بکند.

چهار راه خواندن و نوشتن این دیتابیس :

- ‏**LDAP** : پرس‌وجو و تغییر object‌ها. ابزارهای recon مثل SharpHound از همین استفاده می‌کنند.
- ‏**Kerberos و NTLM** : احراز هویت. در بخش بعد.
- ‏**SMB و RPC** : دسترسی به share‌ها، SAMR، DRSUAPI (همان چیزی که DCSync از آن سوءاستفاده می‌کند).
- ‏**SYSVOL** : یک share روی هر DC که GPOها و اسکریپت‌های logon در آن هستند.

از نگاه مدافع، سه جا بیشترین telemetry را می‌دهند :

- ‏**Security log روی DC** : احراز هویت و تغییر object‌ها. قلب این فصل.
- ‏**Security log روی client و member server** : سمت دیگر همان logon.
- ‏**Sysmon و PowerShell log** : اجرای ابزار مهاجم روی endpoint.

نکتهٔ مهم :
‏DC همه چیز را می‌بیند، ولی فقط اگر audit policy درست روشن باشد.
‏audit پیش‌فرض یک DC، خیلی از event‌های این فصل را ثبت نمی‌کند.
بخش 2.12 و مرحلهٔ 1 دقیقاً همین را درست می‌کنند.

### 2.3 ‏NTLM در برابر Kerberos

دو پروتکل احراز هویت در AD وجود دارد.
فهمیدن تفاوتشان در لاگ، پایهٔ همهٔ detection‌های این فصل است.

‏**NTLM** پروتکل قدیمی است، مبتنی بر challenge-response :

- client یک hash از رمز کاربر دارد. سرور یک challenge می‌فرستد، client با hash جواب می‌دهد.
- اگر سرور عضو domain باشد، اعتبارسنجی را به DC می‌سپارد (event 4776 روی DC).
- ‏NTLM نام مقصد را لازم ندارد. با IP خام هم کار می‌کند. برای همین مهاجم عاشق آن است.
- ‏pass-the-hash یعنی مهاجم بدون دانستن رمز، فقط با hash، NTLM را کامل می‌کند.

‏**Kerberos** پروتکل جدید و پیش‌فرض در domain است، مبتنی بر ticket :

- client از DC یک TGT می‌گیرد (مرحلهٔ AS)، بعد با TGT برای هر سرویس یک service ticket می‌گیرد (مرحلهٔ TGS).
- سرویس با نام شناخته می‌شود : SPN. برای همین Kerberos به DNS و SPN درست نیاز دارد.
- ساعت‌ها باید همگام باشند. اختلاف بیش از ۵ دقیقه یعنی خطای 0x25 (clock skew).

چطور در لاگ از هم جدایشان کنید :

| نشانه | ‏Kerberos | ‏NTLM |
|---|---|---|
| ‏event روی DC | 4768 (TGT)، 4769 (service ticket) | 4776 (credential validation) |
| فیلد در 4624 | ‏`Authentication Package` برابر `Kerberos` | ‏`Authentication Package` برابر `NTLM` یا `Negotiate` که به NTLM افتاده |
| مقصد | با نام (SPN) | با IP خام هم می‌شود |
| کجا رایج است | ‏member به DC، سرویس domain | ‏legacy، IP خام، workgroup، pass-the-hash |

**وضعیت RC4 و NTLM در 2026** :
مایکروسافت هر دوی RC4 (در Kerberos) و NTLM را در حال حذف است.
این را همین‌جا بدانید، چون روی detection‌های این فصل اثر مستقیم دارد :

- ‏**RC4 در Kerberos (CVE-2026-20833)** : از update ژانویهٔ 2026، DC رویدادهای هشدار RC4 را در System log می‌نویسد (KDCSVC، شناسه‌های 201 تا 209). از update آوریل 2026، پیش‌فرض `DefaultDomainSupportedEncTypes` به AES تنها (0x18) تغییر می‌کند. از ژوئیهٔ 2026، کلید rollback به نام `RC4DefaultDisablementPhase` حذف می‌شود. یعنی در یک domain به‌روز، service ticket با RC4 (0x17) دیگر عادی نیست و همین کار Kerberoasting را سخت‌تر و پر سر و صداتر می‌کند.
- ‏**NTLM** : مایکروسافت یک برنامهٔ فازبندی‌شده برای خاموش کردن NTLM به‌صورت پیش‌فرض اعلام کرده (فاز ۱ ابزار auditing، فاز ۲ حذف وابستگی‌ها در نیمهٔ دوم 2026، فاز ۳ خاموشی پیش‌فرض network NTLM در یک نسخهٔ بزرگ آیندهٔ ویندوز). در Windows 11 24H2 و Server 2025، خود پروتکل NTLMv1 حذف شده و یک channel جدید auditing به نام `Microsoft-Windows-NTLM/Operational` با رویدادهای 4020 تا 4033 اضافه شده (روی Server 2019/2022 با update اکتبر 2026 به بعد).

نتیجهٔ عملی برای SOC :
اگر domain شما هنوز RC4 و NTLM می‌دهد، detection‌های این فصل بر اساس RC4 کار می‌کنند.
اگر domain سخت‌شده و AES-only است، به‌جای «RC4 دیده شد» باید دنبال «درخواست RC4 رد شد» (خطای 0xE در 4769) و رویدادهای KDCSVC 20x بگردید.
هر دو حالت را در بخش detection پوشش می‌دهیم.

### 2.4 ‏Kerberos از نزدیک : AS، TGS و PAC

‏Kerberos سه طرف دارد : client، KDC (که روی DC است) و سرویس مقصد.
‏KDC دو بخش دارد : AS (Authentication Service) و TGS (Ticket Granting Service).

جریان یک logon کامل :

```mermaid
sequenceDiagram
    participant C as Client (WS01)
    participant K as KDC روی DC01
    participant S as سرویس (مثلاً CIFS روی FS01)
    C->>K: AS-REQ : «من m.ahmadi هستم» + timestamp رمز شده با کلید کاربر (pre-auth)
    K-->>C: AS-REP : TGT (رمز شده با کلید krbtgt) + session key    [event 4768]
    C->>K: TGS-REQ : TGT + «برای این SPN ticket می‌خواهم»
    K-->>C: TGS-REP : service ticket برای آن SPN              [event 4769]
    C->>S: AP-REQ : service ticket را به سرویس نشان می‌دهد
    S-->>C: دسترسی داده شد (سرویس خودش DC را صدا نمی‌زند)        [روی سرویس : 4624]
```

نکته‌های کلیدی برای مدافع :

- ‏**pre-authentication** : در AS-REQ، client یک timestamp را با کلید مشتق از رمز کاربر رمز می‌کند. اگر درست باشد، DC اصلاً پاسخ نمی‌دهد مگر رمز درست باشد. اگر یک حساب pre-auth نداشته باشد (`DONT_REQ_PREAUTH`)، هر کسی می‌تواند AS-REP آن را بگیرد و offline بشکند : همان AS-REP roasting.
- ‏**TGT** با کلید `krbtgt` رمز می‌شود. هر کس hash این حساب را داشته باشد، می‌تواند TGT جعلی بسازد : Golden Ticket. برای همین بعد از هر compromise، krbtgt را دو بار reset می‌کنند.
- ‏**service ticket** با hash خود حساب سرویس رمز می‌شود. اگر رمز آن حساب ضعیف باشد، مهاجم ticket را offline می‌شکند : Kerberoasting. اگر hash حساب سرویس را داشته باشد، ticket جعلی می‌سازد : Silver Ticket.
- ‏**PAC** (Privilege Attribute Certificate) : داخل ticket، یک ساختار که SID کاربر و group‌هایش را دارد. سرویس از PAC می‌فهمد کاربر عضو کدام group است. دستکاری PAC پایهٔ چند حملهٔ مهم بوده (مثلاً CVE-2021-42287/42278 و بعدتر sAMAccountName spoofing). DC با `PAC validation` درستی PAC را بررسی می‌کند.

مهم‌ترین درس این بخش :
سرویس مقصد معمولاً DC را دوباره صدا نمی‌زند.
پس «کاربر به سرویس X وصل شد» را روی DC نمی‌بینید.
روی DC فقط می‌بینید «کاربر برای SPN سرویس X یک ticket گرفت» (4769).
همین باعث می‌شود 4769 هم برای فهم دسترسی مهم باشد و هم برای تشخیص Kerberoasting.

### 2.5 ‏SPN

‏SPN (Service Principal Name) نام یکتای یک سرویس در domain است.
شکلش این است : `service-class/host:port/service-name`.

مثال‌ها :

- ‏`MSSQLSvc/sql01.corp.internal:1433` : یک SQL Server.
- ‏`CIFS/fs01.corp.internal` : دسترسی فایل.
- ‏`HTTP/web01.corp.internal` : یک وب‌سرویس با Kerberos.
- ‏`LDAP/dc01.corp.internal` : خود DC.

چرا برای مدافع مهم است :

- هر حساب (user یا computer) که SPN داشته باشد، Kerberoastable است. چون هر کاربر domain می‌تواند برای آن SPN یک service ticket بگیرد.
- حساب‌های computer رمز تصادفی ۱۲۰ کاراکتری دارند و عملاً نشکستنی‌اند. پس Kerberoasting واقعی حساب‌های **user** با SPN را هدف می‌گیرد : همان service account‌های قدیمی با رمز ضعیف.
- پیدا کردن همهٔ user‌های SPN‌دار یک دستور ساده است (بخش 3.6). همین اولین کاری است که مهاجم می‌کند.

### 2.6 ‏Delegation

‏delegation یعنی یک سرویس به نمایندگی از کاربر به سرویس دیگری وصل شود.
مثال کلاسیک : یک وب‌سرور که به نمایندگی از کاربر به دیتابیس وصل می‌شود.
سه نوع دارد و هر سه مسیر حمله‌اند :

- ‏**Unconstrained delegation** : سرویس می‌تواند به نمایندگی از کاربر به **هر** سرویسی وصل شود. خطرناک‌ترین. وقتی کاربری (حتی DC یا Domain Admin) به چنین سروری وصل می‌شود، TGT او در حافظهٔ سرور کش می‌شود و قابل استخراج است. attribute : `TRUSTED_FOR_DELEGATION` روی حساب.
- ‏**Constrained delegation** : سرویس فقط به سرویس‌های مشخصی می‌تواند delegate کند. attribute : `msDS-AllowedToDelegateTo`. سوءاستفاده : اگر مهاجم این سرویس را کنترل کند، با `S4U2self` و `S4U2proxy` می‌تواند خودش را هر کاربری جا بزند.
- ‏**Resource-based constrained delegation (RBCD)** : مجوز روی **سرویس مقصد** تعریف می‌شود، نه مبدأ. attribute : `msDS-AllowedToActOnBehalfOfOtherIdentity`. اگر مهاجم بتواند این attribute را روی یک computer بنویسد (مثلاً با GenericWrite)، می‌تواند روی آن computer به‌عنوان هر کسی احراز هویت کند. مسیر محبوب privesc.

برای مدافع :
این سه را باید بشناسید، ولی detection عمیق RBCD و S4U فراتر از این فصل است.
اینجا فقط یاد می‌گیرید چطور حساب‌های delegation را در recon پیدا کنید و چرا خطرناک‌اند.
‏BloodHound این مسیرها را به‌صورت گرافیکی نشان می‌دهد.

### 2.7 ‏ACL روی object‌های AD

هر object یک DACL دارد : فهرستی از ACE‌ها که می‌گویند کدام principal چه حقی روی این object دارد.
مهاجم عاشق ACL‌های اشتباه است، چون یک مسیر «قانونی» به سمت بالا می‌دهد که هیچ exploit لازم ندارد.

مهم‌ترین حق‌هایی که باید بشناسید :

- ‏**GenericAll** : کنترل کامل. هر کاری. مثلاً reset رمز یک کاربر یا add member به یک group.
- ‏**GenericWrite** : نوشتن attribute‌ها. مثلاً نوشتن SPN روی یک کاربر (targeted Kerberoasting) یا نوشتن RBCD روی یک computer.
- ‏**WriteDacl** : تغییر خود DACL. یعنی مهاجم می‌تواند به خودش GenericAll بدهد.
- ‏**WriteOwner** : تغییر owner. owner می‌تواند DACL را عوض کند.
- ‏**ForceChangePassword** : reset رمز بدون دانستن رمز قبلی.
- ‏**AddMember** : افزودن عضو به یک group (حق محدودتر از GenericAll).
- ‏**DS-Replication-Get-Changes** و **-All** : حق replication. هر کس این دو را داشته باشد، می‌تواند DCSync کند و همهٔ hash‌های domain را بکشد.

سناریوی این فصل دقیقاً از یک ACL اشتباه استفاده می‌کند : حساب `svc-sql` روی group `IT-Admins` حق GenericAll دارد.
این یعنی هر کس svc-sql را در دست بگیرد، می‌تواند خودش را به IT-Admins اضافه کند.

تشخیص در لاگ :
تغییر ACL یک object، event 5136 تولید می‌کند (A directory service object was modified)، البته اگر `Directory Service Changes` روشن باشد.
ولی **استفاده** از یک ACL موجود (مثلاً add member) معمولاً event مربوط به همان عمل را می‌دهد (مثلاً 4728/4756)، نه یک event جدا برای «حق استفاده شد».

### 2.8 ‏GPO

‏Group Policy Object یک object در AD است که محتوایش در SYSVOL ذخیره می‌شود.
‏GPO می‌تواند تنظیمات، اسکریپت logon، scheduled task و گروه‌های محلی را روی کل OU اعمال کند.

چرا مسیر حمله است :

- هر کس بتواند یک GPO را ویرایش کند و آن GPO به یک OI حاوی سرور یا DC لینک باشد، عملاً روی آن ماشین‌ها کد اجرا می‌کند.
- حق خطرناک : `WriteGPLink` روی یک OU، یا نوشتن روی خود GPO.
- ابزار SharpGPOAbuse یا دستی : افزودن یک immediate scheduled task به GPO.

تشخیص در لاگ :

- ‏**5136** روی DC : تغییر object مربوط به GPO در AD.
- تغییر فایل‌های GPO در SYSVOL : با FIM یا auditing فایل روی DC (پر سر و صدا).
- ‏**4688 / Sysmon 1** روی ماشین هدف : اجرای task یا اسکریپت تزریق‌شده.

### 2.9 مدل tiering

مدل tier مایکروسافت دارایی‌ها را سه لایه می‌کند تا credential لایهٔ بالا هیچ‌وقت روی لایهٔ پایین استفاده نشود :

- ‏**Tier 0** : چیزهایی که کل domain را کنترل می‌کنند : DC، حساب‌های Domain/Enterprise Admin، PKI، حساب krbtgt.
- ‏**Tier 1** : سرورها و application‌ها.
- ‏**Tier 2** : workstation‌ها و کاربرها.

قانون طلایی : یک credential از Tier 0 هرگز نباید روی یک ماشین Tier 1 یا Tier 2 تایپ یا کش شود.
چون اگر یک workstation آلوده شود، مهاجم credential لایهٔ بالا را از حافظه برمی‌دارد و یک پله بالا می‌رود.
بیشتر حمله‌های واقعی «از user عادی تا Domain Admin» از نقض همین قانون سوءاستفاده می‌کنند : یک Domain Admin که روی یک workstation معمولی RDP یا logon کرده.

برای مدافع، این مدل مستقیم به detection تبدیل می‌شود :

- ‏logon یک حساب Tier 0 روی یک ماشین غیر Tier 0 : یک detection با ارزش بالا.
- در لاگ : 4624 یا 4672 برای یک عضو Domain Admins روی WS01. همین باید alert بدهد.

### 2.10 مسیرهای رایج privilege escalation

اینها را به‌عنوان نقشه نگه دارید. در بخش‌های بعد هر کدام را با telemetry می‌بینید :

- ‏**Kerberoasting** (T1558.003) : گرفتن service ticket برای یک user با SPN و شکستن offline. telemetry : 4769 با RC4.
- ‏**AS-REP roasting** (T1558.004) : گرفتن AS-REP یک حساب بدون pre-auth و شکستن offline. telemetry : 4768 با PreAuthType 0.
- ‏**DCSync** (T1003.006) : سوءاستفاده از حق replication برای کشیدن همهٔ hash‌ها. telemetry : 4662 با GUID replication.
- ‏**Pass-the-Hash** (T1550.002) : استفاده از NTLM hash بدون رمز. telemetry : 4624 Type 3 با NTLM، 4776.
- ‏**Pass-the-Ticket** (T1550.003) : تزریق یک TGT یا service ticket دزدیده‌شده. telemetry : سخت؛ نشانه‌ها در 4769 و اختلاف host.
- ‏**ACL abuse** (T1098، T1222.001) : سوءاستفاده از GenericAll/GenericWrite/WriteDacl. telemetry : بسته به عمل (4728/4756 برای add member، 5136 برای تغییر ACL).
- ‏**GPO abuse** (T1484.001) : ویرایش GPO برای اجرای کد. telemetry : 5136، و اجرای کد روی هدف.
- ‏**delegation abuse** (unconstrained/constrained/RBCD) : فراتر از این فصل برای detection عمیق، ولی در recon می‌بینید.
- ‏**Golden/Silver Ticket** (T1558.001/.002) : ticket جعلی با hash krbtgt یا سرویس. telemetry : ناهنجاری در 4769، lifetime غیرعادی ticket.

### 2.11 ‏event‌های کلیدی روی DC و client

این جدول را کنار دستتان نگه دارید. همهٔ این‌ها روی **DC** در channel Security هستند، مگر جایی که گفته شده client :

| ‏Event ID | معنی | کجا مفید است |
|---|---|---|
| 4768 | ‏AS-REQ : TGT صادر شد (یا رد شد) | شروع هر logon؛ AS-REP roasting؛ encryption type |
| 4769 | ‏TGS-REQ : service ticket صادر شد (یا رد شد) | ‏Kerberoasting؛ دسترسی به سرویس؛ encryption downgrade |
| 4770 | ‏service ticket تمدید شد (renew) | ‏timeline ticket |
| 4771 | ‏Kerberos pre-authentication شکست خورد | رمز غلط Kerberos؛ password spraying |
| 4776 | ‏DC یک credential را با NTLM اعتبارسنجی کرد | ‏NTLM؛ pass-the-hash؛ brute force NTLM |
| 4624 | ‏logon موفق (روی DC یا client) | ‏Logon Type، Auth Package، مبدأ |
| 4625 | ‏logon ناموفق | ‏brute force؛ رمز غلط |
| 4672 | ‏privilege حساس به logon تخصیص یافت | ‏logon حساب admin؛ Tier 0 روی جای اشتباه |
| 4662 | ‏عملیات روی یک AD object با حق خاص | ‏DCSync (با GUID replication) |
| 5136 | ‏یک AD object تغییر کرد | ‏ACL abuse؛ GPO؛ تغییر attribute حساس |
| 5137، 5141 | ‏object ساخته یا حذف شد | ‏persistence؛ پاک‌سازی |
| 4728، 4732، 4756 | عضو به group سراسری/محلی/universal اضافه شد | افزودن به group ممتاز |
| 4720، 4722، 4738، 4781 | حساب ساخته/فعال/تغییر کرد | ‏persistence؛ تغییر حساب |
| 4741، 4742 | حساب computer ساخته/تغییر کرد | ‏RBCD؛ machine account quota abuse |

روی **client و member server** مهم‌ترین‌ها :

- ‏**4624 / 4625** : سمت دیگر logon، با workstation name و IP مبدأ.
- ‏**4648** : logon با credential صریح (runas، اغلب حرکت جانبی).
- ‏**Sysmon 1 / 4688** : اجرای ابزار مهاجم (Rubeus، mimikatz، SharpHound).
- ‏**Sysmon 10** : دسترسی به lsass (dump کردن credential).
- ‏**PowerShell 4104** : اسکریپت‌های حمله.

### 2.12 ‏audit policy روی DC که مهم است

‏audit پیش‌فرض یک DC خیلی چیزها را نمی‌دهد.
این subcategory‌ها را باید روشن کنید (اسکریپت `BASE-03/BASE-03-Set-DCAuditPolicy.ps1` همین کار را می‌کند) :

| ‏Category | ‏Subcategory | ‏Event IDs | چرا |
|---|---|---|---|
| ‏Account Logon | ‏Kerberos Authentication Service | 4768 | ‏AS-REP roasting، logon، encryption type |
| ‏Account Logon | ‏Kerberos Service Ticket Operations | 4769، 4770 | ‏Kerberoasting، دسترسی سرویس |
| ‏Account Logon | ‏Credential Validation | 4776 | ‏NTLM روی DC |
| ‏DS Access | ‏Directory Service Access | 4662 | ‏DCSync |
| ‏DS Access | ‏Directory Service Changes | 5136، 5137، 5141 | ‏ACL، GPO، تغییر object |
| ‏Account Management | ‏Security Group Management | 4728، 4732، 4756 | افزودن به group ممتاز |
| ‏Account Management | ‏User Account Management | 4720، 4738، 4781 | ساخت/تغییر حساب |
| ‏Account Management | ‏Computer Account Management | 4741، 4742 | ‏RBCD، machine account |
| ‏Logon/Logoff | ‏Logon | 4624، 4625 | ‏logon |
| ‏Logon/Logoff | ‏Special Logon | 4672 | ‏logon ممتاز |
| ‏Policy Change | ‏Audit Policy Change | 4719 | دستکاری خود audit |

دو نکتهٔ حیاتی دربارهٔ 4662 و DCSync :

- ‏**4662 فقط وقتی برای DCSync می‌آید که SACL object ریشهٔ domain، حق‌های replication را audit کند.** به‌طور پیش‌فرض SACL object ریشه این را دارد، پس در یک domain معمولی کافی است `Directory Service Access` را روشن کنید. اگر محیط سخت‌شده این ACE را برداشته باشد، باید دوباره اضافه کنید (سوئیچ `-AddDCSyncSacl` در اسکریپت). این را در lab خودتان یک بار تست کنید، چون به نسخه و سخت‌شدگی وابسته است.
- ‏**4662 روی DC خیلی پر سر و صداست.** راه‌حل ما : agent config (`BASE-03/BASE-03-wazuh-agent-dc.xml`) با یک XPath فقط 4662‌هایی را به Wazuh می‌فرستد که به GUID replication اشاره دارند. این حجم را کم می‌کند ولی DCSync را نگه می‌دارد.

### 2.13 ‏Technique‌های این فصل

همهٔ ID‌ها از STIX رسمی ATT&CK v20.1 چک شده‌اند.
‏Defense Evasion در v19 به Stealth (TA0005) و Defense Impairment (TA0112) تقسیم شد.

| ‏Technique | ‏ID | ‏Tactic در v20.1 |
|---|---|---|
| ‏Kerberoasting | T1558.003 | ‏Credential Access |
| ‏AS-REP Roasting | T1558.004 | ‏Credential Access |
| ‏Steal or Forge Kerberos Tickets | T1558 | ‏Credential Access |
| ‏Golden Ticket | T1558.001 | ‏Credential Access |
| ‏DCSync | T1003.006 | ‏Credential Access |
| ‏OS Credential Dumping : LSASS | T1003.001 | ‏Credential Access |
| ‏Pass the Hash | T1550.002 | ‏Lateral Movement |
| ‏Pass the Ticket | T1550.003 | ‏Lateral Movement |
| ‏Account Manipulation : Additional Local or Domain Groups | T1098.007 | ‏Persistence، Privilege Escalation |
| ‏Valid Accounts : Domain Accounts | T1078.002 | ‏Initial Access، Persistence، Privilege Escalation، Stealth |
| ‏File and Directory Permissions Modification : Windows | T1222.001 | ‏Defense Impairment |
| ‏Domain Policy Modification : Group Policy Modification | T1484.001 | ‏Defense Impairment، Privilege Escalation |
| ‏Account Discovery : Domain Account | T1087.002 | ‏Discovery |
| ‏Permission Groups Discovery : Domain Groups | T1069.002 | ‏Discovery |
| ‏Password Spraying | T1110.003 | ‏Credential Access |
| ‏Modify Authentication Process | T1556 | ‏Credential Access، Persistence، Defense Impairment |

در منابع قدیمی‌تر Defense Evasion را به‌عنوان TA0005 با نام قبلی می‌بینید.
در v20.1 نام‌ها عوض شده‌اند؛ هر جا tag لازم شد، همین نام‌های جدید را به کار برده‌ایم (در فایل Sigma هم).

## 3. SOC in Action

### 3.1 ‏Topology این فصل

‏lab پایه در فصل L1-03 ساخته می‌شود.
اینجا این ماشین‌ها را لازم داریم :

```mermaid
flowchart LR
    subgraph ATT["attacker segment - 10.10.99.0/24 (isolated)"]
        KALI["attacker<br/>10.10.99.5<br/>Kali: impacket, Rubeus, BloodHound.py"]
    end
    subgraph CORP["corp.internal - 10.10.10.0/24"]
        DC["DC01<br/>10.10.10.10<br/>Windows Server 2022/2025, KDC"]
        WS1["WS01<br/>10.10.10.21<br/>Windows 11 24H2"]
        WS2["WS02<br/>10.10.10.22<br/>Windows 11 24H2"]
        WAZUH["Wazuh manager<br/>10.10.10.50<br/>4.14.x"]
        BH["BloodHound CE<br/>روی attacker یا یک VM جدا"]
    end
    KALI -- "LDAP 389, Kerberos 88, SMB 445" --> DC
    WS1 -- "Kerberos/NTLM" --> DC
    DC -- "agent 1514: Security, PowerShell, Sysmon" --> WAZUH
    WS1 -- "agent 1514" --> WAZUH
    KALI -. "SharpHound data" .-> BH
```

مقادیری که این فصل تعیین می‌کند و بعد هم ثابت می‌مانند :

- ‏**DC01** : 10.10.10.10، domain `corp.internal`، نقش KDC. روی Windows Server 2022 (نمونه‌لاگ‌ها) و در نکته‌های نسخه، Server 2025.
- ‏**WS01** : 10.10.10.21، **WS02** : 10.10.10.22. هر دو Windows 11 24H2. (این دو IP را همین فصل تعیین می‌کند؛ قبلاً در README نبودند.)
- ‏**CORP\m.ahmadi** : کاربر عادی، نقطهٔ شروع سناریو. از BASE-01 می‌شناسیدش.
- ‏**CORP\it.admin** : admin، در سناریو عضو واقعی Domain Admins.
- ‏**svc-sql** و **svc-legacy** و group **IT-Admins** : فقط در lab آسیب‌پذیر این فصل ساخته می‌شوند (بخش 4.3).
- ‏domain SID نمونه در لاگ‌ها : `S-1-5-21-1587564213-3092312768-3042459991`. krbtgt برابر RID 502.

مصرف RAM :
‏DC01 با ۲ تا ۴ GB، هر workstation ۲ GB، Wazuh ۴ تا ۶ GB.
‏BloodHound CE با Neo4j و Postgres حدود ۲ تا ۴ GB می‌خواهد؛ روی ماشین attacker یا یک VM جدا بالا بیاورید.
روی سیستم 16 GB تنگ است ولی با خاموش کردن Security Onion این فصل جا می‌شود.

### 3.2 مرحله 1 : روشن کردن audit policy روی DC و رساندن event به Wazuh

هدف : قبل از هر چیز مطمئن شوید DC رویدادهای Kerberos، DS Access و group را ثبت می‌کند و به Wazuh می‌رسند.

اول وضعیت فعلی را ببینید :

```powershell
# DC01, elevated PowerShell
auditpol /get /category:"Account Logon","DS Access","Account Management"
```

اگر `Kerberos Service Ticket Operations` روی `No Auditing` بود، هیچ 4769 نخواهید داشت و Kerberoasting نامرئی است.
‏baseline را اعمال کنید :

```powershell
# DC01, elevated PowerShell (همان پوشهٔ فایل‌های فصل)
.\BASE-03-Set-DCAuditPolicy.ps1 -WhatIf      # اول خشک، فقط نشان می‌دهد چه می‌کند
.\BASE-03-Set-DCAuditPolicy.ps1              # اعمال
.\BASE-03-Set-DCAuditPolicy.ps1 -AddDCSyncSacl   # اگر SACL ریشهٔ domain حق replication را audit نمی‌کند
.\BASE-03-Set-DCAuditPolicy.ps1 -VerifyOnly  # تأیید
```

در production این‌ها را با یک GPO روی Default Domain Controllers Policy بدهید، نه با auditpol محلی.
چون GPO در refresh بعدی تنظیم محلی را بازمی‌نویسد (همان درسی که در BASE-01 دیدیم).

حالا event را به Wazuh برسانید.
‏DC را در یک group جدا بگذارید و این snippet را در agent.conf آن merge کنید :

```bash
# Wazuh manager 10.10.10.50, root shell
mkdir -p /var/ossec/etc/shared/domain_controllers
cp BASE-03-wazuh-agent-dc.xml /var/ossec/etc/shared/domain_controllers/agent.conf
/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/domain_controllers/agent.conf
```

و rule‌های این فصل :

```bash
# Wazuh manager 10.10.10.50, root shell
cp BASE-03-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/BASE-03-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/BASE-03-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

**چرا 4662 را در agent فیلتر کردیم** :
‏`Directory Service Access` روی یک DC شلوغ می‌تواند هزاران 4662 در دقیقه بدهد.
‏XPath داخل agent config فقط 4662‌هایی را می‌فرستد که به GUID حق replication اشاره دارند.
این یعنی DCSync را نگه می‌دارید ولی حجم را می‌برید پایین.
‏XPath را روی build خودتان تست کنید؛ فیلتر روی EventData به Windows Event Log مدرن نیاز دارد که روی هر Server پشتیبانی‌شده هست.

### 3.3 مرحله 2 : دنبال کردن یک logon کامل Kerberos

هدف : یک logon عادی را از AS تا TGS تا 4624 دنبال کنید تا «نرمال» را بشناسید.
بدون شناختن نرمال، نمی‌توانید ناهنجاری را ببینید.

روی WS01 با CORP\m.ahmadi لاگین کنید و یک share را باز کنید :

```powershell
# WS01, PowerShell as CORP\m.ahmadi
klist purge                       # پاک کردن ticket‌های کش‌شده تا جریان را تازه ببینیم
dir \\dc01.corp.internal\sysvol   # یک دسترسی که Kerberos می‌خواهد
klist                             # ticket‌های گرفته‌شده را ببینید
```

حالا روی DC01، سه event پشت سر هم را بخوانید.

**AS-REQ، صدور TGT (event 4768)** :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:02:11.208Z  (12:32:11 به وقت تهران)
Event ID:      4768
Task Category: Kerberos Authentication Service
Keywords:      Audit Success

A Kerberos authentication ticket (TGT) was requested.

Account Information:
    Account Name:         m.ahmadi
    Supplied Realm Name:  CORP.INTERNAL
    User ID:              S-1-5-21-1587564213-3092312768-3042459991-1142

Service Information:
    Service Name:         krbtgt
    Service ID:           S-1-5-21-1587564213-3092312768-3042459991-502

Network Information:
    Client Address:       ::ffff:10.10.10.21
    Client Port:          49522
    Advertized Etypes:    AES256-CTS-HMAC-SHA1-96  AES128-CTS-HMAC-SHA1-96  RC4-HMAC

Additional Information:
    Ticket Options:       0x40810010
    Result Code:          0x0
    Ticket Encryption Type: 0x12
    Pre-Authentication Type: 2
    Session Encryption Type: 0x12
```

فیلدها را بخوانید :

- ‏**Account Name / User ID** : چه کسی TGT خواست. m.ahmadi با RID 1142.
- ‏**Service Name برابر krbtgt** : این همیشه در 4768 krbtgt است، چون TGT با کلید krbtgt رمز می‌شود. اگر Service Name چیز دیگری بود، این 4768 نیست.
- ‏**Client Address** : از WS01 (10.10.10.21). به شکل IPv6-mapped. `::1` یعنی خود DC (کسی روی DC لاگین کرده و بعد ticket گرفته).
- ‏**Pre-Authentication Type برابر 2** : یعنی PA-ENC-TIMESTAMP، احراز هویت عادی با رمز. اگر **0** بود، یعنی حساب pre-auth ندارد : کاندید AS-REP roasting.
- ‏**Ticket Encryption Type برابر 0x12** : AES256. سالم. اگر **0x17** بود، یعنی RC4 : در یک domain به‌روز مشکوک.
- ‏**Advertized Etypes** : این فیلد در نسخهٔ به‌روز 4768 (Server 2016 به بعد با update ژانویهٔ 2025) اضافه شده. نشان می‌دهد client چه الگوریتم‌هایی پیشنهاد داده. اگر client فقط RC4 پیشنهاد دهد، در domain سخت‌شده رد می‌شود.
- ‏**Result Code برابر 0x0** : موفق. 0x6 یعنی کاربر ناشناس، 0x12 یعنی حساب قفل/غیرفعال، 0x25 یعنی clock skew.

**TGS-REQ، صدور service ticket (event 4769)** :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:02:11.244Z  (12:32:11 به وقت تهران)
Event ID:      4769
Task Category: Kerberos Service Ticket Operations
Keywords:      Audit Success

A Kerberos service ticket was requested.

Account Information:
    Account Name:         m.ahmadi@CORP.INTERNAL
    Account Domain:       CORP.INTERNAL
    Logon GUID:           {a1b2c3d4-0001-0002-0003-000000000011}

Service Information:
    Service Name:         DC01$
    Service ID:           S-1-5-21-1587564213-3092312768-3042459991-1001

Network Information:
    Client Address:       ::ffff:10.10.10.21
    Client Port:          49523

Additional Information:
    Ticket Options:       0x40810000
    Ticket Encryption Type: 0x12
    Failure Code:         0x0
    Transited Services:   -
```

فیلدها :

- ‏**Account Name** : همان کاربر، این بار با realm.
- ‏**Service Name** : برای کدام SPN ticket خواست. اینجا `DC01$` چون به sysvol روی DC وصل شدیم. برای یک share روی FS01 این `FS01$` یا `CIFS/fs01` می‌شد.
- ‏**Ticket Encryption Type برابر 0x12** : AES256، سالم. اینجاست که Kerberoasting خودش را لو می‌دهد : اگر این برای یک **user** با SPN و برابر **0x17** باشد، زنگ خطر.
- ‏**Logon GUID** : همان GUID در 4768 و 4624 تکرار می‌شود. با آن می‌توانید سه event را به هم بچسبانید.

**logon روی DC (event 4624)** :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:02:11.301Z  (12:32:11 به وقت تهران)
Event ID:      4624
Keywords:      Audit Success

An account was successfully logged on.

New Logon:
    Account Name:         m.ahmadi
    Account Domain:       CORP
    Logon ID:             0x5F3A91
    Logon GUID:           {a1b2c3d4-0001-0002-0003-000000000011}

Logon Information:
    Logon Type:           3
    Authentication Package: Kerberos
    Workstation Name:     WS01

Network Information:
    Source Network Address: 10.10.10.21
    Source Port:          49523
```

درس این مرحله :
‏**Logon Type 3** یعنی network logon (دسترسی به share، نه نشستن پای ماشین).
‏**Authentication Package برابر Kerberos** : عادی داخل domain.
‏**Logon GUID** همان است که در 4768 و 4769 بود. این رشتهٔ طلایی برای ساختن timeline یک logon است.
همین زنجیره (4768 → 4769 → 4624، همه با یک Logon GUID و یک Client Address) تعریف «نرمال» است.

انواع Logon Type که باید از بر باشید :

| ‏Type | معنی | کجا دیده می‌شود |
|---|---|---|
| 2 | ‏Interactive (نشستن پای ماشین یا RDP console) | ‏logon محلی |
| 3 | ‏Network (share، Kerberos/NTLM به سرویس) | رایج‌ترین روی DC و FS |
| 4 | ‏Batch (scheduled task) | ‏task‌ها |
| 5 | ‏Service | شروع سرویس |
| 7 | ‏Unlock | باز کردن قفل صفحه |
| 8 | ‏NetworkCleartext (رمز متنی، اغلب IIS Basic) | وب legacy |
| 9 | ‏NewCredentials (runas /netonly) | اغلب حرکت جانبی |
| 10 | ‏RemoteInteractive (RDP) | ‏RDP |
| 11 | ‏CachedInteractive (با credential کش‌شده) | ‏laptop آفلاین |

### 3.4 مرحله 3 : NTLM در برابر Kerberos در لاگ

حالا همان دسترسی را با IP خام تکرار کنید تا NTLM را ببینید.
‏Kerberos به نام (SPN) نیاز دارد؛ با IP خام، ویندوز به NTLM می‌افتد :

```powershell
# WS01, PowerShell as CORP\m.ahmadi
dir \\10.10.10.10\sysvol    # با IP، نه نام  ->  NTLM
```

روی DC01، event 4776 را ببینید :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:05:40.882Z  (12:35:40 به وقت تهران)
Event ID:      4776
Keywords:      Audit Success

The computer attempted to validate the credentials for an account.

Authentication Package:   MICROSOFT_AUTHENTICATION_PACKAGE_V1_0
Logon Account:            m.ahmadi
Source Workstation:       WS01
Error Code:               0x0
```

و روی DC01 یک 4624 با Authentication Package برابر NTLM :

```text
Event ID: 4624  Logon Type: 3  Authentication Package: NTLM
Account Name: m.ahmadi   Workstation Name: WS01   Source Network Address: 10.10.10.21
```

درس :
‏4776 فقط برای NTLM می‌آید، نه Kerberos.
پس «چند 4776 موفق برای یک حساب admin» یعنی آن حساب جایی با NTLM احراز هویت شده.
در یک domain که انتظار Kerberos همه‌جا دارید، این سرنخ pass-the-hash است.
‏Error Code در 4776 : 0x0 موفق، 0xC0000064 کاربر ناموجود، 0xC000006A رمز غلط، 0xC0000234 حساب قفل.
یک رگبار 4776 با 0xC000006A یعنی brute force روی NTLM.

**نسخه‌ها** :
در Windows 11 24H2 و Server 2025 یک channel جدید به نام `Microsoft-Windows-NTLM/Operational` اضافه شده با رویدادهای 4020 تا 4033.
این channel می‌گوید کدام client و server هنوز NTLM (و بدتر، NTLMv1) می‌خواهند.
روی Server 2019/2022 با update اکتبر 2026 به بعد در دسترس است.
اگر دارید، آن را هم به Wazuh بدهید تا قبل از خاموش شدن NTLM، وابستگی‌ها را پیدا کنید.
‏auditing پیشرفتهٔ NTLM به‌طور پیش‌فرض روشن است؛ event‌های Warning (4021/4023/4031/4033) یعنی یک downgrade امنیتی مثل NTLMv1 رخ داده.

### 3.5 مرحله 4 : نقشهٔ مسیرهای حمله با BloodHound

‏BloodHound داده‌های AD را جمع می‌کند و مسیرهای رسیدن به Domain Admin را به‌صورت گراف نشان می‌دهد.
همان کاری که مهاجم می‌کند تا کوتاه‌ترین مسیر را پیدا کند؛ شما هم همان گراف را می‌بینید تا مسیرها را ببندید.
اینجا از نسخهٔ آزاد و عمومی **BloodHound Community Edition** استفاده می‌کنیم.

**داده حساس** : خروجی SharpHound یک نقشهٔ کامل از domain شماست.
در lab اشکالی ندارد؛ در پروژهٔ client آن را مثل یک secret نگه دارید و با client شفاف باشید.

بالا آوردن BloodHound CE (روی ماشین attacker یا یک VM لینوکسی جدا، با Docker) :

```bash
# attacker/analysis VM, bash (Docker نصب باشد)
wget https://github.com/SpecterOps/bloodhound-cli/releases/latest/download/bloodhound-cli-linux-amd64.tar.gz
tar -xvzf bloodhound-cli-linux-amd64.tar.gz
./bloodhound-cli install        # image‌ها را می‌کشد و رمز اولیه را چاپ می‌کند
# رمز را از خط "You can log in as admin with this password: ..." بردارید
# بعد http://localhost:8080/ui/login  با کاربر admin
```

جمع‌آوری داده از لینوکس با collector رسمی CE (به‌جای SharpHound ویندوزی) :

```bash
# attacker, bash (bloodhound-ce-python روی Kali)
bloodhound-ce-python -c All -u m.ahmadi -p 'Passw0rd!' \
  -d corp.internal -dc dc01.corp.internal -ns 10.10.10.10 --zip
# خروجی یک فایل zip است که در BloodHound CE ایمپورت می‌کنید (Administration > File Ingest)
```

یا از یک workstation ویندوزی با SharpHound (نسخهٔ CE، 2.18) :

```text
# WS01, PowerShell as CORP\m.ahmadi
.\SharpHound.exe --CollectionMethods All --Domain corp.internal --ZipFileName corp_collect.zip
```

در UI، در قسمت `Pathfinding`، از node کاربر `M.AHMADI@CORP.INTERNAL` به group `DOMAIN ADMINS@CORP.INTERNAL` مسیر بگیرید.
در lab آسیب‌پذیر این فصل، گراف این مسیر را نشان می‌دهد :

```mermaid
flowchart LR
    U["m.ahmadi<br/>(کاربر عادی)"] -->|"می‌تواند Kerberoast کند"| S["svc-sql<br/>(SPN دارد، رمز ضعیف)"]
    S -->|"GenericAll"| G["IT-Admins<br/>(group)"]
    G -->|"MemberOf"| DA["Domain Admins"]
```

درس این مرحله :
‏BloodHound به شما همان نقشه‌ای را می‌دهد که مهاجم می‌بیند.
هر لبهٔ (edge) این گراف یک مسیر است که باید ببندید : رمز svc-sql را قوی کنید، ACL اشتباه را بردارید، nesting خطرناک IT-Admins در Domain Admins را حذف کنید.
‏detection سمت SIEM مکمل است، نه جایگزین : BloodHound مسیر را نشان می‌دهد، SIEM لحظهٔ استفاده از آن را.

### 3.6 مرحله 5 : Kerberoasting و خواندن 4769 با RC4

ابتدا مثل مهاجم، user‌های SPN‌دار را پیدا کنید (کاملاً بی‌صدا، فقط یک LDAP query عادی) :

```powershell
# WS01, PowerShell as CORP\m.ahmadi  (نیازی به admin نیست)
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName |
  Select-Object SamAccountName, ServicePrincipalName
```

خروجی در lab : `svc-sql` با SPN برابر `MSSQLSvc/sql01.corp.internal:1433`.

حالا شبیه‌سازی حمله در lab.
از ابزار عمومی impacket استفاده می‌کنیم (نوشتن ابزار جدید لازم نیست) :

```bash
# attacker 10.10.99.5, bash
# GetUserSPNs همهٔ user‌های SPN‌دار را پیدا و برایشان TGS می‌گیرد
impacket-GetUserSPNs corp.internal/m.ahmadi:'Passw0rd!' \
  -dc-ip 10.10.10.10 -request -outputfile kerberoast.hashes
# شکستن offline با hashcat، mode 13100 برای TGS-REP RC4
hashcat -m 13100 kerberoast.hashes rockyou.txt
```

> در این فصل عمداً نه wordlist واقعی می‌دهیم و نه رمز lab را در خروجی قرار می‌دهیم. این یک تصمیم ایمنی است : شکستن رمز روی یک حساب واقعی بدون مجوز کتبی ممنوع است. در lab خودتان رمز `svc-sql` را که در اسکریپت setup گذاشته‌ایم با یک wordlist کوچک می‌شکنید. بقیهٔ فصل بدون این جزئیات کامل است.

حالا سمت مدافع، روی DC01، event 4769 ناشی از این حمله را بخوانید :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:15:03.771Z  (12:45:03 به وقت تهران)
Event ID:      4769
Task Category: Kerberos Service Ticket Operations
Keywords:      Audit Success

A Kerberos service ticket was requested.

Account Information:
    Account Name:         m.ahmadi@CORP.INTERNAL
    Account Domain:       CORP.INTERNAL

Service Information:
    Service Name:         svc-sql
    Service ID:           S-1-5-21-1587564213-3092312768-3042459991-1144

Network Information:
    Client Address:       ::ffff:10.10.99.5
    Client Port:          51002

Additional Information:
    Ticket Options:       0x40810010
    Ticket Encryption Type: 0x17
    Failure Code:         0x0
```

چرا این مشکوک است، field به field :

- ‏**Service Name برابر svc-sql** : یک **user** است، نه یک computer (نامش به `$` ختم نمی‌شود). پس یک service account با SPN. دقیقاً همان چیزی که Kerberoasting هدف می‌گیرد.
- ‏**Ticket Encryption Type برابر 0x17** : RC4. مهاجم عمداً RC4 خواسته چون offline سریع‌تر می‌شکند. در یک domain به‌روز که AES پیش‌فرض است، RC4 برای یک user SPN تقریباً همیشه بدخیم است.
- ‏**Client Address برابر 10.10.99.5** : از segment مهاجم، نه از یک workstation عادی. سرنخ دوم.
- ‏**Account Name برابر m.ahmadi** : یک کاربر عادی که ناگهان برای یک SPN دیتابیس ticket می‌خواهد، آن هم با RC4. m.ahmadi که DBA نیست.

rule مربوطه در Wazuh، 100300، دقیقاً همین را می‌گیرد :
‏4769 + ticketEncryptionType برابر 0x17 + status برابر 0x0، با حذف حساب‌های computer (پایان با `$`) و krbtgt.
اگر مهاجم همهٔ SPN‌ها را یکجا roast کند، rule 100302 (رگبار : ۸ ticket در ۱۲۰ ثانیه از یک حساب) آتش می‌کند.

تأیید true positive :

- آیا این حساب واقعاً باید به این سرویس وصل شود؟ m.ahmadi به SQL؟ احتمالاً نه.
- آیا RC4 در این domain عادی است؟ اگر AES-only هستید، RC4 خودش یعنی تقلب.
- مبدأ کجاست؟ از 10.10.99.5، یک segment که نباید به‌طور عادی ticket بخواهد.
- زمان و تعداد : آیا رگباری از 4769 برای چند SPN مختلف از همین حساب هست؟

**نسخه و CVE-2026-20833** :
در یک domain که update آوریل 2026 به بعد را دارد و AES-only شده، مهاجمی که RC4 را force کند، به‌جای 0x17 یک **4769 با Failure Code برابر 0xE** (KDC_ERR_ETYPE_NOTSUPP) می‌گیرد، و DC یک رویداد **KDCSVC 206/208** در System log می‌نویسد.
پس در domain سخت‌شده detection را عوض کنید : دنبال رگبار 4769 با 0xE و رویدادهای KDCSVC 20x بگردید، نه دنبال 0x17.
‏rule 100306 ما هم downgrade به DES (0x1/0x3) را می‌گیرد که در هر domain مدرن غیرعادی است.

### 3.7 مرحله 6 : DCSync و خواندن 4662

فرض کنید مهاجم زنجیره را تا Domain Admin رفته (سناریوی بخش ۴).
قدم آخرش معمولاً DCSync است : خودش را جای یک DC جا می‌زند و با پروتکل replication، hash همهٔ حساب‌ها از جمله krbtgt را می‌کشد.

شبیه‌سازی در lab با impacket (ابزار عمومی) :

```bash
# attacker 10.10.99.5, bash  (با credential svc-sql که حالا effective Domain Admin است)
impacket-secretsdump -just-dc-user krbtgt corp.internal/svc-sql:'<cracked>'@10.10.10.10
```

روی DC01، event 4662 را بخوانید :

```text
Log Name:      Security        Host: DC01
Date:          2026-12-11 09:34:17.540Z  (13:04:17 به وقت تهران)
Event ID:      4662
Task Category: Directory Service Access
Keywords:      Audit Success

An operation was performed on an object.

Subject:
    Account Name:   svc-sql
    Account Domain: CORP
    Logon ID:       0x7A1B9C

Object:
    Object Server:  DS
    Object Type:    %{19195a5b-6da0-11d0-afd3-00c04fd930c9}      (domainDNS)
    Object Name:    %{...}  DC=corp,DC=internal
    Properties:     Control Access
                    {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}       DS-Replication-Get-Changes
                    {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}       DS-Replication-Get-Changes-All

    Access Mask:    0x100
```

چرا این DCSync است، field به field :

- ‏**Access Mask برابر 0x100** : Control Access، یعنی استفاده از یک extended right.
- ‏**Properties شامل دو GUID** : `1131f6ad...` و `1131f6aa...` همان حق‌های replication هستند. این دو با هم یعنی «همهٔ تغییرات، شامل رمزها را به من بده». یک DC واقعی هم همین را می‌خواهد؛ تفاوت در این است که **چه کسی** آن را می‌خواهد.
- ‏**Subject / Account Name برابر svc-sql** : یک کاربر (service account)، نه یک DC. اینجاست که تقلب لو می‌رود. replication قانونی بین DC‌ها رخ می‌دهد و Subject یک حساب computer است که به `$` ختم می‌شود (مثل `DC02$`). یک کاربر که DCSync می‌کند یعنی credential access.

rule مربوطه، 100303، همین را می‌گیرد :
‏4662 + Properties حاوی GUID replication + حذف حساب‌های computer (پایان با `$`) و حساب‌های sync مثل `MSOL_`.
سطح 15، چون DCSync عملاً یعنی کل domain compromise شده.

نکتهٔ مهم :
‏DCSync را فقط روی DC می‌بینید، نه روی هیچ endpoint دیگری.
چون مهاجم مستقیم با DC حرف می‌زند.
اگر `Directory Service Access` روی DC خاموش باشد، DCSync کاملاً نامرئی است و هیچ‌وقت نمی‌فهمید krbtgt دزدیده شده.
همین یک دلیل کافی است که این subcategory را روشن کنید.

### 3.8 پاک‌سازی

بعد از تمرین :

```powershell
# DC01, elevated PowerShell
.\BASE-03-Cleanup-VulnLab.ps1          # object‌های آسیب‌پذیر را برمی‌گرداند و krbtgt را دو بار reset می‌کند
Get-ADGroupMember "Domain Admins"      # تأیید : IT-Admins دیگر عضو نیست
```

چرا krbtgt را دو بار reset می‌کنیم :
یک reset، ticket‌های فعلی را باطل نمی‌کند چون DC هم کلید فعلی و هم قبلی را می‌پذیرد.
دو reset پشت سر هم (با فاصله برای replication) هر دو کلید را عوض می‌کند و هر Golden Ticket ساخته‌شده در lab را بی‌اثر می‌کند.
در یک domain چند-DC واقعی، بین دو reset باید ساعت‌ها صبر کنید تا reset اول replicate شود؛ در lab تک-DC چند ثانیه کافی است.

## 4. سناریوی عملی : از user عادی تا Domain Admin

### 4.1 صورت مسئله

یک lab آسیب‌پذیر داریم که عمداً مثل خیلی از domain‌های واقعی تنظیم شده.
کاربر `CORP\m.ahmadi` فقط یک کاربر عادی است، عضو Domain Users، بدون هیچ حق خاص.
می‌خواهیم نشان دهیم چطور همین کاربر می‌تواند به Domain Admin برسد، و **هر قدم چه ردی در لاگ می‌گذارد**.
هدف آموزش مدافع است : تا پایان، باید بتوانید از روی لاگ، کل زنجیره را بازسازی کنید.

### 4.2 خواسته‌ها

- زنجیرهٔ کامل را در lab اجرا کنید (فقط lab ایزوله).
- برای هر قدم : event یا query که آن را نشان می‌دهد.
- در پایان، یک timeline از m.ahmadi تا DCSync بسازید.
- بگویید کدام detection هر قدم را می‌گرفت و کدام قدم بی‌صدا بود.

### 4.3 آماده‌سازی lab

> ‏**هشدار** : اسکریپت زیر domain را عمداً ضعیف می‌کند. فقط روی lab ایزولهٔ خودتان، روی corp.internal و DC01. اجرا در هر جای واقعی بی‌احتیاطی و در خیلی جاها غیرقانونی است. اسکریپت بدون سوئیچ ایمنی فقط نقشه را چاپ می‌کند و چیزی عوض نمی‌کند.

```powershell
# DC01, elevated PowerShell
.\BASE-03-Setup-VulnLab.ps1                                    # dry run، فقط نشان می‌دهد
.\BASE-03-Setup-VulnLab.ps1 -IUnderstandThisWeakensTheDomain   # اعمال
```

چه چیزی می‌سازد :

- ‏**svc-sql** : یک user با SPN برابر `MSSQLSvc/sql01.corp.internal:1433` و رمز ضعیف. Kerberoastable.
- ‏**svc-legacy** : یک user با «Do not require Kerberos preauthentication». AS-REP roastable.
- ‏**IT-Admins** : یک group که عمداً عضو Domain Admins شده (nesting خطرناک).
- ‏**ACL** : حساب svc-sql روی group IT-Admins حق GenericAll دارد.

### 4.4 راه‌حل

**قدم 0 : recon (بی‌صدا یا کم‌صدا)**

به‌عنوان m.ahmadi، user‌های SPN‌دار و حساب‌های بدون pre-auth را پیدا کنید :

```powershell
# WS01, PowerShell as CORP\m.ahmadi
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName | ft SamAccountName,ServicePrincipalName
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth | ft SamAccountName
```

telemetry :
این دو query فقط LDAP read عادی هستند و معمولاً event جدا نمی‌دهند مگر `Directory Service Access` با SACL روی read تنظیم شده باشد (که عملاً هیچ‌کس روشن نمی‌کند، چون نویز آن کشنده است).
‏BloodHound/SharpHound هم عمدتاً LDAP read است.
پس **قدم recon تقریباً بی‌صداست**. این خودش یک درس است : اگر منتظر alert برای recon بمانید، آن را از دست می‌دهید؛ recon را با baseline رفتار (چه کسی به‌طور عادی LDAP سنگین می‌زند) و با honeytoken می‌گیرید، نه با یک event واحد.

**قدم 1 : Kerberoasting حساب svc-sql**

```bash
# attacker 10.10.99.5, bash
impacket-GetUserSPNs corp.internal/m.ahmadi:'Passw0rd!' -dc-ip 10.10.10.10 -request -outputfile roast.hashes
hashcat -m 13100 roast.hashes <wordlist>     # رمز svc-sql شکسته می‌شود
```

telemetry :
روی DC01 یک **4769** با `Service Name: svc-sql` و `Ticket Encryption Type: 0x17` (بخش 3.6).
‏Wazuh rule 100300 آتش می‌کند.
این اولین قدم پر سر و صداست.

**قدم 2 : ACL abuse، افزودن به group IT-Admins**

حالا مهاجم رمز svc-sql را دارد و از حق GenericAll آن روی IT-Admins استفاده می‌کند تا یک حساب تحت کنترلش را به group اضافه کند :

```bash
# attacker, bash (bloodyAD، ابزار عمومی)
bloodyAD -H 10.10.10.10 -d corp.internal -u svc-sql -p '<cracked>' add groupMember IT-Admins svc-sql
```

telemetry :
چون IT-Admins یک Global group است، افزودن عضو event **4728** می‌دهد (و rule پایهٔ Wazuh 60141، و rule ما 100304 چون هدف در نهایت به Domain Admins می‌رسد).
نمونه روی DC01 :

```text
Event ID:      4728     Host: DC01     2026-12-11 09:22:48.115Z  (12:52:48 تهران)
A member was added to a security-enabled global group.

Subject:
    Account Name:   svc-sql
Member:
    Security ID:    S-1-5-21-1587564213-3092312768-3042459991-1144   (svc-sql)
Group:
    Group Name:     IT-Admins
    Group Domain:   CORP
    Security ID:    S-1-5-21-1587564213-3092312768-3042459991-1146
```

درس :
این event نمی‌گوید «svc-sql از حق GenericAll استفاده کرد».
فقط می‌گوید «svc-sql عضوی را به IT-Admins اضافه کرد».
چرایی قانونی بودن یا نبودن این کار را **شما** باید بدانید : آیا svc-sql اصلاً باید بتواند عضو IT-Admins را عوض کند؟ نه. خودِ همین که یک service account عضو یک group را تغییر می‌دهد، ناهنجاری است.

چون IT-Admins عضو Domain Admins است، svc-sql حالا عملاً Domain Admin است.
این nesting را هیچ event‌ای در لحظهٔ حمله نشان نمی‌دهد؛ nesting از قبل بوده.
پس برای گرفتنش به BloodHound (که مسیر را از قبل نشان می‌داد) یا به یک گزارش دوره‌ای عضویت group‌های ممتاز نیاز دارید.

**قدم 3 : استفاده از دسترسی Domain Admin**

حالا svc-sql (یا هر حساب اضافه‌شده) به‌عنوان Domain Admin logon می‌کند.
روی DC01 یک **4672** (Special Logon، privilege حساس) و یک **4624** برای svc-sql می‌بینید :

```text
Event ID: 4672  Host: DC01  Account: svc-sql
Privileges: SeDebugPrivilege SeTcbPrivilege SeBackupPrivilege SeSecurityPrivilege ...
```

درس :
یک **service account** که ناگهان privilege حساس می‌گیرد و از 10.10.99.5 logon می‌کند، به‌شدت ناهنجار است.
یک service account باید فقط از سرور خودش و برای کار خودش logon کند، نه به‌عنوان admin از segment مهاجم.

**قدم 4 : DCSync**

قدم آخر، کشیدن hash همهٔ حساب‌ها از جمله krbtgt :

```bash
# attacker, bash
impacket-secretsdump -just-dc corp.internal/svc-sql:'<cracked>'@10.10.10.10
```

telemetry :
روی DC01 یک **4662** با GUID‌های replication و Subject برابر svc-sql (بخش 3.7).
‏Wazuh rule 100303 با سطح 15 آتش می‌کند.
این بلندترین زنگ کل زنجیره است.

**timeline نهایی** :

```text
09:15:03Z  4769  svc-sql SPN، RC4 0x17، از 10.10.99.5        -> Kerberoasting       (rule 100300)
09:22:48Z  4728  svc-sql عضوی به IT-Admins اضافه کرد          -> ACL abuse           (rule 100304)
09:28:10Z  4672  svc-sql privilege حساس گرفت، از 10.10.99.5   -> استفاده از DA        (4672، بافت)
09:34:17Z  4662  svc-sql حق replication استفاده کرد           -> DCSync              (rule 100303)
```

### 4.5 ‏Verification

- زنجیره را از لاگ بازسازی کنید : آیا می‌توانید فقط با Security log روی DC، از 4769 تا 4662 را به svc-sql ببندید؟
- کدام قدم‌ها alert دادند : 1 (Kerberoasting)، 2 (group add)، 4 (DCSync). کدام بی‌صدا بود : 0 (recon) و خود nesting.
- شکاف‌ها را ببندید : رمز svc-sql را قوی و به gMSA تبدیل کنید، ACL اشتباه را بردارید، IT-Admins را از Domain Admins خارج کنید، و برای recon یک honeytoken بگذارید (افزودهٔ این فصل).
- پاک‌سازی : `BASE-03-Cleanup-VulnLab.ps1` و دو بار reset کردن krbtgt.

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**4769 را به‌تنهایی alert نکنید.** هر logon عادی ده‌ها 4769 می‌دهد. فقط ترکیب «user SPN + RC4 (یا رگبار + مبدأ غیرعادی)» ارزش alert دارد. alert روی خام 4769 یعنی غرق شدن در false positive.
- ‏**RC4 همیشه حمله نیست.** خیلی از appliance‌ها و اپ‌های قدیمی هنوز RC4 می‌خواهند. اول یک baseline از RC4 قانونی بسازید، بعد alert کنید. در domain‌های AES-only برعکس : هر RC4 مشکوک است.
- ‏**4662 بدون روشن بودن DS Access وجود ندارد.** اگر DCSync را «ندیدید»، اول چک کنید `Directory Service Access` روشن است و SACL ریشه حق replication را audit می‌کند. نبودن event به معنی نبودن حمله نیست.
- ‏**Logon Type را اشتباه نخوانید.** Type 3 یعنی network، نه لزوماً حملهٔ remote؛ Type 10 یعنی RDP. یک Domain Admin با Type 10 روی یک workstation، مشکل است؛ همان حساب با Type 3 روی DC، عادی است.
- ‏**NTLM را دست‌کم نگیرید.** در domainی که Kerberos پیش‌فرض است، NTLM برای یک حساب admin (4776) سرنخ pass-the-hash است. ولی NTLM هنوز خیلی جاها قانونی است؛ context لازم است.
- ‏**krbtgt را یک بار reset نکنید.** یک reset، ticket‌های موجود را باطل نمی‌کند. بعد از هر شک به Golden Ticket، دو بار با فاصله reset کنید.
- ‏**recon را با یک event نگیرید.** SharpHound و LDAP enumeration عمدتاً بی‌صدا هستند. برای گرفتنشان honeytoken، baseline رفتار LDAP و detection سمت شبکه لازم است، نه یک Security event واحد.
- ‏**Client Address در 4768/4769 را درست بخوانید.** `::1` یا `127.0.0.1` یعنی درخواست از خود DC (کسی روی DC نشسته)؛ یک IP از segment کاربر عادی است؛ یک IP از segment سرور یا مهاجم ناهنجار است.

## 6. نکته‌های senior در برابر junior

### 6.1 «4769 دیدم، پس Kerberoasting است»

- ‏**موقعیت** : یک alert روی 4769 با RC4 آمده.
- ‏**junior** : فوراً می‌گوید Kerberoasting و حساب را قفل می‌کند.
- ‏**senior** : اول Service Name را نگاه می‌کند. اگر به `$` ختم شود یک computer است و RC4 رویش بی‌معنی برای roasting؛ اگر یک user SPN باشد، بعد مبدأ و تعداد را چک می‌کند. یک 4769 RC4 تنها، برای یک اپ legacy، می‌تواند کاملاً قانونی باشد. senior قبل از containment، یک baseline از RC4 قانونی در این domain دارد.
- ‏**درس** : encryption type شرط لازم است، نه کافی. Service Name و مبدأ و حجم تفاوت true و false positive را می‌سازند.

### 6.2 «DCSync alert نداد، پس DCSync نشده»

- ‏**موقعیت** : بعد از یک حادثه، می‌پرسند آیا krbtgt دزدیده شده.
- ‏**junior** : در SIEM دنبال alert مربوط به 4662 می‌گردد، چیزی نمی‌بیند و می‌گوید DCSync رخ نداده.
- ‏**senior** : اول چک می‌کند آیا `Directory Service Access` اصلاً روی DC روشن بوده و آیا 4662 به SIEM می‌رسیده. در خیلی از محیط‌ها این subcategory خاموش است، پس DCSync هیچ ردی ندارد. senior نبودن telemetry را از نبودن حمله جدا می‌کند و برای اطمینان، krbtgt را به‌هر‌حال دو بار reset می‌کند.
- ‏**درس** : «لاگ نداریم» جواب «آیا حمله شد» نیست. اول پوشش telemetry را ثابت کنید.

### 6.3 ‏containment زودهنگام یک حساب service

- ‏**موقعیت** : می‌بینید svc-sql از 10.10.99.5 به‌عنوان Domain Admin logon کرده.
- ‏**junior** : فوراً svc-sql را disable می‌کند تا حمله را قطع کند.
- ‏**senior** : می‌داند svc-sql یک service account است و disable کردنش ممکن است یک اپ production را بخواباند و به مهاجم هم خبر بدهد که لو رفته. اول scope را می‌گیرد (مهاجم کجاها رفته، چه چیز دیگری دست دارد)، krbtgt و مسیر را آماده می‌کند، بعد هماهنگ‌شده همه را با هم می‌بندد. containment تکه‌تکه به مهاجمی که DA دارد فرصت می‌دهد persistence بسازد.
- ‏**درس** : وقتی مهاجم به DA رسیده، نصفه containment بدتر از صبر است. کامل و هماهنگ ببندید.

### 6.4 «رمز را عوض می‌کنیم، تمام شد»

- ‏**موقعیت** : فهمیدید حساب svc-sql compromise شده.
- ‏**junior** : رمز svc-sql را عوض می‌کند و پرونده را می‌بندد.
- ‏**senior** : می‌پرسد مهاجم با این دسترسی چه چیز دیگری برداشته. اگر DCSync شده، همهٔ hash‌ها از جمله krbtgt رفته‌اند و عوض کردن یک رمز بی‌فایده است؛ باید krbtgt دو بار reset شود و persistence‌های احتمالی (حساب‌های جدید، ACL‌های جدید، GPO) پاک شوند. senior از آخر زنجیره به عقب فکر می‌کند.
- ‏**درس** : بعد از compromise دامنه، واحد بازیابی «یک رمز» نیست؛ «کل مواد کلید domain» است.

### 6.5 «Domain Admin روی workstation، لابد پشتیبانی است»

- ‏**موقعیت** : یک 4624/4672 برای یک عضو Domain Admins روی WS02 می‌بینید.
- ‏**junior** : فرض می‌کند تیم IT برای پشتیبانی logon کرده و رد می‌شود.
- ‏**senior** : این دقیقاً نقض مدل tiering است و بزرگ‌ترین هدیه به مهاجم. حتی اگر قانونی باشد، credential آن DA حالا روی یک ماشین Tier 2 کش شده و قابل سرقت است. senior این را به‌عنوان یک finding گزارش می‌کند، نه یک رویداد عادی، و دنبال منبع واقعی logon می‌گردد.
- ‏**درس** : logon یک حساب Tier 0 روی ماشین غیر Tier 0، چه حمله باشد چه بی‌احتیاطی، همیشه یک مشکل است.

### 6.6 ‏recon را با alert گرفتن

- ‏**موقعیت** : بعد از یک حادثه معلوم می‌شود مهاجم روزها قبل SharpHound زده.
- ‏**junior** : می‌پرسد چرا SIEM برای SharpHound alert نداد.
- ‏**senior** : می‌داند SharpHound عمدتاً LDAP read عادی است و به‌طور پیش‌فرض هیچ Security event واحدی ندارد. برای گرفتنش روی baseline رفتار LDAP، honeytoken و detection سمت شبکه (حجم و الگوی query) حساب می‌کند، نه روی یک event.
- ‏**درس** : بعضی قدم‌ها ذاتاً event-محور نیستند. آن‌ها را با انحراف از baseline و تله می‌گیرید.

### 6.7 ‏Client Address برابر `::1` در 4769

- ‏**موقعیت** : یک 4769 با Client Address برابر `::1` می‌بینید.
- ‏**junior** : فکر می‌کند یک خطای ثبت است و ردش می‌کند.
- ‏**senior** : می‌داند `::1` یعنی درخواست ticket از خود DC صادر شده، یعنی کسی روی DC نشسته و بعد ticket گرفته. روی یک DC که نباید کسی تعاملی رویش کار کند، این خودش ناهنجاری است و کنار یک 4769 مشکوک، معنی بدی دارد.
- ‏**درس** : مبدأ loopback روی DC بی‌معنی نیست؛ یعنی فعالیت روی خود Tier 0.

## 7. خلاصهٔ دستورها و query‌ها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| auditpol /get | ‏PowerShell روی DC01 | دیدن وضعیت audit | `auditpol /get /category:"Account Logon","DS Access"` |
| Set-DCAuditPolicy | ‏PowerShell روی DC01 | اعمال baseline audit فصل | `.\BASE-03-Set-DCAuditPolicy.ps1 -AddDCSyncSacl` |
| klist | ‏PowerShell روی client | دیدن ticket‌های Kerberos کش‌شده | `klist` و `klist purge` |
| Get-ADUser SPN | ‏PowerShell روی client | ‏user‌های SPN‌دار (Kerberoastable) | `Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName` |
| Get-ADUser no-preauth | ‏PowerShell روی client | حساب‌های AS-REP roastable | `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}` |
| GetUserSPNs | ‏impacket روی attacker (lab) | شبیه‌سازی Kerberoasting | `impacket-GetUserSPNs corp.internal/m.ahmadi -dc-ip 10.10.10.10 -request` |
| secretsdump | ‏impacket روی attacker (lab) | شبیه‌سازی DCSync | `impacket-secretsdump -just-dc-user krbtgt corp.internal/it.admin@10.10.10.10` |
| bloodhound-ce-python | ‏Kali روی attacker (lab) | جمع‌آوری داده برای BloodHound CE | `bloodhound-ce-python -c All -u m.ahmadi -p '...' -d corp.internal -dc dc01.corp.internal -ns 10.10.10.10 --zip` |
| bloodyAD add groupMember | ‏Kali روی attacker (lab) | ‏ACL abuse : افزودن عضو | `bloodyAD -H 10.10.10.10 -d corp.internal -u svc-sql -p '...' add groupMember IT-Admins svc-sql` |
| Get-ADGroupMember | ‏PowerShell روی DC01 | عضویت group ممتاز | `Get-ADGroupMember "Domain Admins" -Recursive` |
| Wazuh : 4769 RC4 | ‏SIEM query | کاندید Kerberoasting | `data.win.system.eventID:4769 AND data.win.eventdata.ticketEncryptionType:0x17` |
| Wazuh : 4662 replication | ‏SIEM query | کاندید DCSync | `data.win.system.eventID:4662 AND data.win.eventdata.properties:*1131f6ad*` |
| Wazuh : 4768 no-preauth | ‏SIEM query | کاندید AS-REP roasting | `data.win.system.eventID:4768 AND data.win.eventdata.preAuthType:0` |
| krbtgt reset | ‏PowerShell روی DC01 | باطل کردن Golden Ticket | `.\BASE-03-Cleanup-VulnLab.ps1` (دو بار reset با فاصله) |

## 8. سؤال‌های آزمون

اول همه را حل کنید.
کلید جواب در انتهای فصل است.

**سؤال 1 (چندگزینه‌ای، آسان)** : کدام event روی DC به‌طور اختصاصی برای احراز هویت NTLM (نه Kerberos) ثبت می‌شود؟
الف) 4768
ب) 4769
ج) 4776
د) 4624

**سؤال 2 (چندگزینه‌ای، آسان)** : در event 4768، فیلد `Pre-Authentication Type` برابر 0 چه معنایی دارد؟
الف) احراز هویت با smart card
ب) حساب pre-authentication ندارد (کاندید AS-REP roasting)
ج) رمز منقضی شده
د) ‏clock skew

**سؤال 3 (چندگزینه‌ای، آسان)** : کدام Ticket Encryption Type در 4769 نشانهٔ کلاسیک Kerberoasting است؟
الف) 0x12
ب) 0x11
ج) 0x17
د) 0x18 در معنای AES

**سؤال 4 (چندگزینه‌ای)** : برای اینکه DCSync به‌صورت event 4662 ثبت شود، کدام دو شرط لازم است؟
الف) فقط روشن بودن Logon auditing
ب) روشن بودن `Directory Service Access` و وجود SACL حق replication روی ریشهٔ domain
ج) نصب Sysmon روی DC
د) روشن بودن `Directory Service Changes` به‌تنهایی

**سؤال 5 (چندگزینه‌ای)** : کدام Logon Type در event 4624 به RDP اشاره دارد؟
الف) 2
ب) 3
ج) 8
د) 10

**سؤال 6 (جواب کوتاه)** : تفاوت TGT و service ticket را در یک خط بگویید و بگویید هر کدام با کلید چه حسابی رمز می‌شوند.

**سؤال 7 (جواب کوتاه)** : چرا حساب‌های computer (که نامشان به `$` ختم می‌شود) عملاً Kerberoastable نیستند، حتی اگر SPN داشته باشند؟

**سؤال 8 (جواب کوتاه)** : سه حق ACL روی object‌های AD نام ببرید که هر کدام می‌توانند مستقیم به privilege escalation منجر شوند و برای هر کدام یک جمله بگویید چطور.

**سؤال 9 (جواب کوتاه)** : چرا بعد از یک DCSync موفق، عوض کردن رمز فقط حساب‌های admin کافی نیست؟

**سؤال 10 (جواب کوتاه)** : تفاوت Golden Ticket و Silver Ticket را از نظر کلیدی که جعل می‌شود، در دو خط بگویید.

**سؤال 11 (write-the-query)** : یک query برای SIEM بنویسید که کاندیدهای Kerberoasting را پیدا کند : event 4769، encryption type برابر RC4، و موفق، با حذف حساب‌های computer. فیلدهای Wazuh را استفاده کنید.

**سؤال 12 (write-the-rule)** : منطق یک Wazuh rule برای DCSync را توصیف کنید : روی کدام event، با کدام فیلدها، و چه حساب‌هایی را باید exclude کنید و چرا.

**سؤال 13 (write-the-query)** : یک query بنویسید که افزوده‌شدن عضو به group «Domain Admins» را پیدا کند. کدام event و کدام SID RID را هدف می‌گیرید؟

**سؤال 14 (read-the-log)** : این 4769 را بخوانید. true positive است یا نه؟ سه دلیل بیاورید.

```text
Event ID: 4769   Host: DC01   2026-12-11 09:15:03Z
Account Name: m.ahmadi@CORP.INTERNAL
Service Name: svc-sql
Client Address: ::ffff:10.10.99.5
Ticket Encryption Type: 0x17
Failure Code: 0x0
```

**سؤال 15 (read-the-log)** : این 4662 را بخوانید. چه حمله‌ای است و از کجا می‌فهمید؟

```text
Event ID: 4662   Host: DC01
Subject Account Name: svc-sql
Object Name: DC=corp,DC=internal
Properties: Control Access {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}
Access Mask: 0x100
```

**سؤال 16 (read-the-log)** : این 4624 روی DC01 است. چه چیزی در آن ناهنجار است؟

```text
Event ID: 4624   Host: DC01
Account Name: it.admin   Logon Type: 3   Authentication Package: NTLM
Workstation Name: WS02   Source Network Address: 10.10.99.5
```

**سؤال 17 (جواب کوتاه، نسخه)** : در یک domain که update آوریل 2026 (CVE-2026-20833) را دارد و AES-only شده، یک مهاجم که سعی می‌کند با RC4 روی یک SPN Kerberoast کند چه چیزی در لاگ می‌بینید؟ دو نشانه بگویید.

**سؤال 18 (چندگزینه‌ای، senior/junior)** : یک alert روی 4769 با RC4 دارید. قبل از قفل کردن حساب، اولین چیزی که باید نگاه کنید چیست؟
الف) تعداد کل 4769 در روز
ب) ‏Service Name و اینکه user است یا computer
ج) اندازهٔ Security log
د) نسخهٔ Wazuh

**سؤال 19 (سناریو، interview style)** : ساعت 12:52 به وقت تهران یک alert می‌گوید حساب service به نام `svc-sql` عضوی را به group `IT-Admins` اضافه کرده (event 4728)، و IT-Admins عضو Domain Admins است. چه چیزهایی را و به چه ترتیبی چک می‌کنید؟ true positive است یا نه؟ چه اقدامی پیشنهاد می‌دهید؟

**سؤال 20 (سناریو، interview style)** : یک همکار می‌گوید «ما DCSync alert نداریم، پس مطمئنیم krbtgt ندزدیده شده». چرا این استدلال ممکن است غلط باشد؟ قدم‌به‌قدم بگویید چطور این ادعا را راستی‌آزمایی می‌کنید و اگر مطمئن نشدید چه می‌کنید.

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل هستند.

1. ‏**[L1]** تفاوت Kerberos و NTLM را توضیح دهید. در لاگ DC چطور از هم جدایشان می‌کنید؟
2. ‏**[L1]** مراحل یک logon کامل Kerberos را از AS تا دسترسی به سرویس بگویید. کدام event‌ها روی DC ثبت می‌شوند؟
3. ‏**[L1]** ‏SPN چیست و چرا یک حساب با SPN «Kerberoastable» است؟
4. ‏**[L2]** ‏Kerberoasting را توضیح دهید. در لاگ چه می‌بینید و چطور true positive را از یک اپ legacy که RC4 می‌خواهد جدا می‌کنید؟
5. ‏**[L2]** ‏DCSync چیست؟ چرا فقط روی DC دیده می‌شود و برای دیدنش چه تنظیمی لازم است؟
6. ‏**[L2]** یک 4769 با RC4 می‌بینید. قدم‌به‌قدم بگویید چطور تصمیم می‌گیرید این حمله است یا نه (جواب واضح ممکن است ناقص باشد).
7. ‏**[L2]** مدل tiering چیست و چطور به یک detection واقعی روی لاگ تبدیل می‌شود؟
8. ‏**[L2]** یک Domain Admin را روی یک workstation معمولی (4624 Type 10) می‌بینید. مشکل کجاست؟ (جواب «لابد پشتیبانی است» ناقص است.)
9. ‏**[L2]** ‏AS-REP roasting چیست و چه تفاوتی با Kerberoasting در منبع و در event دارد؟
10. ‏**[L3]** یک مهاجم به Domain Admin رسیده. containment را چطور انجام می‌دهید و چرا نصفه‌کاره خطرناک است؟
11. ‏**[L3]** ‏SharpHound/BloodHound در شبکهٔ شما اجرا شده و SIEM alert نداد. چرا، و چطور این شکاف را پر می‌کنید؟
12. ‏**[L3]** ‏domain شما در حال مهاجرت از RC4 به AES-only است (CVE-2026-20833). این چه تأثیری روی detection‌های Kerberoasting شما دارد و چه چیزی را باید عوض کنید؟
13. ‏**[L2، تجربه]** از lab خودتان یک مورد بگویید که telemetry گمراهتان کرد یا یک قدم حمله را «ندیدید» و بعد فهمیدید چرا.

## 10. افزوده‌ها

این بخش ایده‌هایی است که هنگام نوشتن فصل به ذهن رسید و همه پیاده شده‌اند.

- ‏**افزوده 1، honeytoken account** : rule 100307 در `BASE-03/BASE-03-wazuh-rules.xml` روی یک حساب طعمه (مثلاً `svc-backup-old`) است که هیچ سرویس قانونی از آن استفاده نمی‌کند. هر 4768/4769/4624/4776 برای آن، با سطح بالا alert می‌شود. این همان چیزی است که قدم recon بی‌صدا را می‌گیرد : مهاجم در enumeration این حساب جذاب را پیدا می‌کند و وقتی سراغش می‌رود، لو می‌رود. حساب را بسازید، به آن یک SPN وسوسه‌انگیز بدهید و هرگز از آن استفاده نکنید.
- ‏**افزوده 2، فیلتر 4662 در agent** : در `BASE-03/BASE-03-wazuh-agent-dc.xml` یک XPath فقط 4662‌هایی را به Wazuh می‌فرستد که به GUID حق replication اشاره دارند. این حجم کشندهٔ Directory Service Access را روی یک DC شلوغ مهار می‌کند و DCSync را نگه می‌دارد.
- ‏**افزوده 3، سوئیچ AddDCSyncSacl** : اسکریپت audit policy با `-AddDCSyncSacl` یک audit ACE روی ریشهٔ domain برای دو حق replication می‌گذارد، تا در محیط‌هایی که SACL پیش‌فرض دستکاری شده، DCSync باز هم 4662 بدهد. این ACE فقط audit است و هیچ دسترسی‌ای نمی‌دهد.
- ‏**افزوده 4، rule رگبار Kerberoasting** : rule 100302 وقتی یک حساب در ۱۲۰ ثانیه ۸ یا بیشتر service ticket با RC4 بگیرد آتش می‌کند. یک Kerberoast تک‌هدفه را 100300 می‌گیرد؛ roast کردن همهٔ SPN‌ها یکجا را 100302.
- ‏**افزوده 5، downgrade به DES** : rule 100306 رمزنگاری DES (0x1/0x3) را در 4768/4769 می‌گیرد. DES از Windows 7 به بعد پیش‌فرض خاموش است، پس دیدنش یعنی downgrade عمدی یا ticket جعلی.
- ‏**افزوده 6، پوشش AES-only (CVE-2026-20833)** : در بخش 3.6 و سؤال 17 گفته شده که در domain سخت‌شده به‌جای 0x17، باید دنبال 4769 با Failure 0xE و رویدادهای System-log KDCSVC 201 تا 209 بگردید. این فصل هر دو حالت (RC4-allowed و AES-only) را پوشش می‌دهد تا detection با مهاجرت domain شما نشکند.
- ‏**افزوده 7، پوشش NTLM/Operational** : در بخش 3.4 اشاره شده که Windows 11 24H2 و Server 2025 (و Server 2019/2022 با update اکتبر 2026) یک channel `Microsoft-Windows-NTLM/Operational` با رویدادهای 4020 تا 4033 دارند. آن را به Wazuh بدهید تا قبل از خاموش شدن NTLM، وابستگی‌های NTLM و NTLMv1 را پیدا کنید.
- ‏**افزوده 8، فایل Sigma مکمل Wazuh** : `BASE-03/BASE-03-sigma-rules.yml` همان شش detection (Kerberoasting، AS-REP، DCSync، group ممتاز، NTLM روی DC، DES) را به‌صورت قابل حمل بین SIEMها دارد، با tag‌های ATT&CK v20.1، تا اگر فردا SIEM را عوض کردید، منطق را از دست ندهید.
- ‏**افزوده 9، برای فردا بخوانید** : این منابع انگلیسی را بخوانید :
  - ‏Microsoft : صفحهٔ `event 4768`، `event 4769` و `event 4662` در Learn، بخش‌های فیلدها و Security Monitoring Recommendations.
  - ‏Microsoft : سند `Detecting and remediating RC4 in Kerberos` و `How to manage Kerberos KDC usage of RC4 ... CVE-2026-20833`.
  - ‏Microsoft : بلاگ `Advancing Windows security: disabling NTLM by default` و سند auditing پیشرفتهٔ NTLM.
  - ‏SpecterOps : مستندات BloodHound CE و مفهوم attack path، و لیست edge‌ها (GenericAll، GenericWrite، DCSync).
  - ‏MITRE ATT&CK : صفحه‌های T1558.003، T1558.004، T1003.006 و بخش Detection آن‌ها.
  - ‏impacket : README ابزارهای GetUserSPNs و secretsdump (برای فهمیدن اینکه هر کدام چه ردی می‌گذارند).

## کلید جواب آزمون

**جواب 1** : ج) 4776.
‏4776 فقط برای اعتبارسنجی NTLM روی DC می‌آید.
‏4768 و 4769 مال Kerberos هستند و 4624 هر دو را پوشش می‌دهد (با فیلد Authentication Package).

**جواب 2** : ب) حساب pre-authentication ندارد.
وقتی attribute `DONT_REQ_PREAUTH` روی حساب باشد، AS-REQ بدون timestamp رمزشده پذیرفته می‌شود و PreAuthType برابر 0 ثبت می‌شود.
هر کسی می‌تواند AS-REP آن حساب را بگیرد و offline بشکند : AS-REP roasting.

**جواب 3** : ج) 0x17.
‏0x17 یعنی RC4-HMAC. مهاجم عمداً RC4 می‌خواهد چون offline سریع‌تر می‌شکند.
‏0x12 (AES256) و 0x11 (AES128) سالم‌اند.

**جواب 4** : ب).
‏4662 برای DCSync نیاز دارد که هم `Directory Service Access` روشن باشد و هم SACL ریشهٔ domain حق‌های replication را audit کند.
‏SACL پیش‌فرض این را دارد، ولی در محیط سخت‌شده ممکن است برداشته شده باشد.

**جواب 5** : د) 10.
‏Type 10 یعنی RemoteInteractive (RDP). Type 2 محلی، Type 3 network، Type 8 NetworkCleartext.

**جواب 6** :
‏TGT بلیتی است که client از AS می‌گیرد تا بعداً service ticket بگیرد؛ با کلید حساب **krbtgt** رمز می‌شود.
‏service ticket بلیتی است که client برای یک SPN خاص از TGS می‌گیرد؛ با کلید (hash) **خود حساب سرویس** رمز می‌شود.
برای همین شکستن service ticket (Kerberoasting) رمز حساب سرویس را می‌دهد و جعل TGT (Golden Ticket) به hash krbtgt نیاز دارد.

**جواب 7** :
چون رمز حساب‌های computer را خود ویندوز به‌صورت تصادفی و ۱۲۰ کاراکتری می‌سازد و هر ۳۰ روز عوض می‌کند.
شکستن offline چنین رمزی عملاً ناممکن است.
‏Kerberoasting فقط روی **user** account‌هایی با SPN و رمز انسانی/ضعیف جواب می‌دهد.

**جواب 8** :
هر سه مورد از این‌ها قابل قبول است :
‏**GenericAll** : کنترل کامل object؛ مثلاً reset رمز یک کاربر یا add member به یک group ممتاز.
‏**GenericWrite** : نوشتن attribute؛ مثلاً نوشتن SPN روی یک کاربر (targeted Kerberoasting) یا نوشتن RBCD روی یک computer.
‏**WriteDacl** : تغییر DACL؛ مهاجم به خودش GenericAll می‌دهد.
(‏WriteOwner و ForceChangePassword و DS-Replication rights هم پذیرفته‌اند.)

**جواب 9** :
چون DCSync hash **همهٔ** حساب‌ها از جمله krbtgt را می‌کشد.
با hash krbtgt مهاجم Golden Ticket می‌سازد و بدون هیچ رمزی به‌عنوان هر کسی احراز هویت می‌کند.
پس باید krbtgt دو بار reset شود و همهٔ حساب‌ها (نه فقط admin‌ها) مشکوک تلقی شوند.

**جواب 10** :
‏Golden Ticket یک TGT جعلی است که با hash حساب **krbtgt** ساخته می‌شود و به مهاجم اجازه می‌دهد برای هر سرویسی ticket بگیرد.
‏Silver Ticket یک service ticket جعلی است که با hash **خود حساب سرویس** ساخته می‌شود و فقط به همان سرویس دسترسی می‌دهد (و DC را درگیر نمی‌کند).

**جواب 11** :
نمونه در سبک Wazuh/OpenSearch :

```text
data.win.system.eventID:4769
AND data.win.eventdata.ticketEncryptionType:"0x17"
AND data.win.eventdata.status:"0x0"
AND NOT data.win.eventdata.serviceName:*$
```

منطق : event 4769، RC4، موفق، با حذف حساب‌های computer (پایان با `$`).
برای کم کردن نویز، مبدأ یا رگبار را هم اضافه کنید.

**جواب 12** :
روی event **4662**.
فیلدها : `properties` باید یکی از GUIDهای replication را داشته باشد (`1131f6ad...` یا `1131f6aa...` یا `89e95b76...`) و `accessMask` برابر `0x100` (Control Access).
‏exclude : حساب‌های computer (Subject پایان با `$`) چون replication قانونی بین DC‌ها رخ می‌دهد، و حساب‌های sync مثل `MSOL_`/`AAD_` که قانوناً replicate می‌کنند.
سطح بالا، چون DCSync یعنی credential access کل domain.

**جواب 13** :
event 4728 (عضو به global group اضافه شد) یا 4756 (universal).
هدف : group با RID 512 (Domain Admins). در SID به شکل `S-1-5-21-<domain>-512`.

```text
data.win.system.eventID:(4728 OR 4756)
AND data.win.eventdata.targetSid:/S-1-5-21-.*-512/
```

**جواب 14** :
‏true positive است. سه دلیل :
۱) ‏Service Name برابر `svc-sql` یک **user** با SPN است، نه یک computer؛ هدف کلاسیک Kerberoasting.
۲) ‏Ticket Encryption Type برابر 0x17 (RC4)؛ مهاجم عمداً RC4 برای شکستن offline خواسته.
۳) ‏Client Address برابر 10.10.99.5، از segment مهاجم، نه از workstation عادی کاربر.
علاوه بر این، m.ahmadi یک کاربر عادی است که دلیلی برای گرفتن ticket یک سرویس SQL ندارد.

**جواب 15** :
‏DCSync است.
‏Access Mask برابر 0x100 (Control Access) و Properties شامل دو GUID حق replication (`DS-Replication-Get-Changes` و `-All`).
و مهم‌تر : Subject برابر `svc-sql` یک **user** است، نه یک DC (نامش به `$` ختم نمی‌شود).
‏replication قانونی را حساب‌های computer DC انجام می‌دهند؛ یک user که این حق را استفاده می‌کند یعنی سرقت credential کل domain.

**جواب 16** :
دو ناهنجاری :
۱) یک حساب admin (`it.admin`) با **NTLM** به DC احراز هویت کرده، در حالی که انتظار Kerberos است؛ سرنخ pass-the-hash.
۲) مبدأ برابر 10.10.99.5 است (segment مهاجم) و از WS02 ادعا شده؛ یک حساب admin نباید از آنجا بیاید.
ترکیب NTLM + مبدأ مهاجم + حساب ممتاز، یعنی تقریباً قطعاً pass-the-hash با credential دزدیده‌شده.

**جواب 17** :
دو نشانه :
۱) ‏event 4769 با `Failure Code` برابر `0xE` (KDC_ERR_ETYPE_NOTSUPP)، چون KDC دیگر RC4 نمی‌دهد و درخواست RC4 رد می‌شود.
۲) یک رویداد System-log از provider KDCSVC با شناسه‌های 206 یا 208 (و در فاز audit، 201/202) که می‌گوید client فقط RC4 پیشنهاد داده در حالی که سرویس/DC روی AES-only است.
پس در domain سخت‌شده detection را از «0x17 دیده شد» به «رد شدن RC4 + KDCSVC 20x» تغییر دهید.

**جواب 18** : ب) Service Name و اینکه user است یا computer.
اگر computer باشد (پایان با `$`)، RC4 رویش برای roasting بی‌معنی است و رمزش نشکستنی است.
اگر یک user SPN باشد، تازه ارزش بررسی مبدأ و حجم را دارد.
encryption type شرط لازم است، نه کافی.

**جواب 19** (نمونهٔ راه‌حل) :
ترتیب بررسی :
۱) ‏Subject در 4728 را ببینید : چه کسی عضو را اضافه کرد؟ اینجا svc-sql، یک service account. همین خودش ناهنجار است؛ یک service account نباید عضو IT-Admins را عوض کند.
۲) به عقب برگردید : svc-sql چطور به این دسترسی رسید؟ دنبال یک 4769 با RC4 برای SPN svc-sql بگردید (Kerberoasting، rule 100300).
۳) مبدأ را چک کنید : logon‌های svc-sql از کجا بوده؟ اگر از 10.10.99.5 یا یک workstation غیرعادی، مهر تأیید.
۴) ‏nesting را تأیید کنید : IT-Admins واقعاً عضو Domain Admins است؟ `Get-ADGroupMember "Domain Admins" -Recursive`.
۵) جلو بروید : آیا svc-sql بعدش DCSync کرده (4662)؟
verdict : ‏true positive، privilege escalation از طریق ACL abuse.
اقدام : این یک compromise دامنه در حال وقوع است. containment را **کامل و هماهنگ** انجام دهید : scope کامل، سپس حذف عضو از IT-Admins، برداشتن nesting و ACL اشتباه، reset دو‌بارهٔ krbtgt، و بررسی persistence. containment نصفه (مثلاً فقط disable کردن svc-sql) به مهاجمی که شاید همین‌حالا DA دارد خبر می‌دهد و فرصت persistence می‌دهد.

**جواب 20** (نمونهٔ راه‌حل) :
چرا ممکن است غلط باشد : «نبود alert» می‌تواند یعنی «نبود telemetry»، نه «نبود حمله».
راستی‌آزمایی قدم‌به‌قدم :
۱) روی DC چک کنید `Directory Service Access` روشن است؟ `auditpol /get /subcategory:"Directory Service Access"`.
۲) ‏SACL ریشهٔ domain حق replication را audit می‌کند؟
۳) آیا 4662 اصلاً به SIEM می‌رسد یا در agent/ingest فیلتر شده؟ یک DCSync تستی در lab بزنید و ببینید alert می‌آید.
۴) بازهٔ retention را چک کنید : شاید event بوده ولی از rotation خارج شده.
اگر نتوانستید پوشش را ثابت کنید : فرض را بر بدترین حالت بگذارید. krbtgt را دو بار reset کنید، و شکاف telemetry را به‌عنوان یک finding گزارش کنید تا دفعهٔ بعد DCSync نامرئی نباشد.

## کلید جواب مصاحبه

### پرسش 1 : Kerberos در برابر NTLM

**جواب نمونه** :
- ‏Kerberos پیش‌فرض domain، مبتنی بر ticket، به نام (SPN) و همگامی ساعت نیاز دارد؛ روی DC با 4768 و 4769 دیده می‌شود.
- ‏NTLM قدیمی، challenge-response، با IP خام هم کار می‌کند؛ روی DC با 4776 دیده می‌شود.
- در 4624 فیلد `Authentication Package` می‌گوید کدام بوده.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید در لاگ کجا به کجا نگاه کنید، نه فقط تعریف کتابی.

**جواب ضعیف** : «Kerberos امن‌تر است.» این تفاوت را در لاگ و در رفتار مهاجم نشان نمی‌دهد.

**سؤال پیگیری** : «چرا دیدن NTLM برای یک حساب admin مشکوک است؟»
جواب کوتاه : در domainی که Kerberos پیش‌فرض است، NTLM برای admin اغلب یعنی pass-the-hash یا یک اتصال با IP خام.

### پرسش 2 : جریان logon کامل Kerberos

**جواب نمونه** :
- ‏AS-REQ/AS-REP : client با pre-auth رمز خود را ثابت می‌کند و TGT می‌گیرد (4768).
- ‏TGS-REQ/TGS-REP : با TGT برای یک SPN، service ticket می‌گیرد (4769).
- ‏AP-REQ : service ticket را به سرویس نشان می‌دهد؛ سرویس معمولاً DC را دوباره صدا نمی‌زند.
- روی سرویس یک 4624 ثبت می‌شود.

**آنچه مصاحبه‌گر می‌سنجد** : درک اینکه چرا دسترسی به سرویس روی DC دیده نمی‌شود، فقط صدور ticket.

**جواب ضعیف** : «DC همه چیز را می‌بیند.» غلط؛ DC فقط صدور ticket را می‌بیند، نه استفادهٔ نهایی.

**سؤال پیگیری** : «پس چطور می‌فهمید کاربر واقعاً به سرویس وصل شده؟»
جواب کوتاه : از 4624 روی خود سرویس، یا از لاگ اپلیکیشن؛ 4769 فقط می‌گوید ticket گرفته شده.

### پرسش 3 : SPN و Kerberoastable بودن

**جواب نمونه** :
- ‏SPN نام یکتای یک سرویس است، مثل `MSSQLSvc/sql01:1433`.
- هر حساب با SPN را هر کاربر domain می‌تواند برایش service ticket بگیرد؛ ticket با hash آن حساب رمز است.
- اگر حساب یک user با رمز ضعیف باشد، ticket offline شکستنی است : Kerberoastable.

**آنچه مصاحبه‌گر می‌سنجد** : ربط SPN به سطح حملهٔ Kerberoasting.

**جواب ضعیف** : «SPN فقط یک نام است.» ربط امنیتی را نمی‌بیند.

**سؤال پیگیری** : «چرا computer account‌ها Kerberoastable نیستند؟»
جواب کوتاه : رمزشان ۱۲۰ کاراکتری تصادفی و عملاً نشکستنی است.

### پرسش 4 : Kerberoasting و جدا کردن از RC4 قانونی

**جواب نمونه** :
- حمله : گرفتن 4769 برای یک user SPN با RC4 و شکستن offline.
- در لاگ : 4769، Service Name یک user، Ticket Encryption Type 0x17.
- جدا کردن از legacy : اول baseline از RC4 قانونی بسازید (کدام SPN‌ها واقعاً RC4 می‌خواهند)، بعد روی مبدأ غیرعادی، رگبار، و حسابی که دلیلی برای آن سرویس ندارد تمرکز کنید.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه به‌جای alert کور، context را می‌فهمید.

**جواب ضعیف** : «هر RC4 را قفل می‌کنم.» در domain با legacy، سیل false positive و شاید قطع سرویس.

**سؤال پیگیری** : «اگر domain شما AES-only شده چه؟»
جواب کوتاه : دنبال 4769 با Failure 0xE و رویدادهای KDCSVC 20x بگردید، نه 0x17.

### پرسش 5 : DCSync

**جواب نمونه** :
- ‏DCSync یعنی مهاجم خودش را جای DC جا می‌زند و با پروتکل replication، hash حساب‌ها (از جمله krbtgt) را می‌کشد.
- فقط روی DC دیده می‌شود چون مستقیم با DC حرف می‌زند؛ هیچ endpoint دیگری درگیر نیست.
- برای دیدنش `Directory Service Access` باید روشن باشد و SACL ریشه حق replication را audit کند؛ آنگاه 4662 با GUID‌های replication می‌آید.

**آنچه مصاحبه‌گر می‌سنجد** : درک اینکه چرا ممکن است DCSync کاملاً نامرئی باشد.

**جواب ضعیف** : «با Sysmon می‌گیرم.» Sysmon روی DC پروتکل replication را نشان نمی‌دهد؛ این یک event امنیتی AD است.

**سؤال پیگیری** : «replication قانونی را چطور از DCSync جدا می‌کنید؟»
جواب کوتاه : Subject؛ replication قانونی را حساب‌های computer DC انجام می‌دهند (`$`)، نه یک user.

### پرسش 6 : تصمیم‌گیری روی یک 4769 با RC4

**جواب نمونه** :
- اول Service Name : user است یا computer؟ computer یعنی تقریباً همیشه false positive.
- بعد مبدأ : از workstation عادی یا از segment غیرعادی؟
- بعد حجم و الگو : رگبار چند SPN یا یک درخواست تنها؟
- بعد context حساب : این کاربر دلیلی برای این سرویس دارد؟
- در آخر وضعیت domain : RC4 اینجا قانونی است یا AES-only؟

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید encryption type شرط لازم است نه کافی.

**جواب ضعیف** : «RC4 یعنی Kerberoasting، حساب را قفل می‌کنم.» جواب واضح و ناقص؛ computer account‌ها و legacy را نادیده می‌گیرد.

**سؤال پیگیری** : «اگر Service Name به `$` ختم شود چه؟»
جواب کوتاه : یک computer account است؛ roasting بی‌معنی، به‌احتمال زیاد نویز.

### پرسش 7 : مدل tiering به‌عنوان detection

**جواب نمونه** :
- ‏tiering یعنی credential لایهٔ بالا هرگز روی لایهٔ پایین استفاده نشود : Tier 0 (DC، DA، krbtgt)، Tier 1 (سرور)، Tier 2 (workstation).
- تبدیل به detection : logon یک حساب Tier 0 روی یک ماشین غیر Tier 0 باید alert بدهد؛ در لاگ یعنی 4624/4672 برای عضو Domain Admins روی یک workstation.

**آنچه مصاحبه‌گر می‌سنجد** : توانایی تبدیل یک مفهوم معماری به یک قانون عملی.

**جواب ضعیف** : تعریف صرف tiering بدون گفتن اینکه چطور detection می‌شود.

**سؤال پیگیری** : «چرا حتی یک logon قانونی DA روی workstation بد است؟»
جواب کوتاه : credential آن DA روی آن ماشین کش می‌شود و اگر ماشین آلوده شود دزدیده می‌شود.

### پرسش 8 : Domain Admin روی workstation (جواب واضح ناقص است)

**جواب نمونه** :
- حتی اگر پشتیبانی باشد، نقض tiering است : credential DA حالا روی یک ماشین Tier 2 در دسترس سرقت است (pass-the-hash، pass-the-ticket).
- پس این را به‌عنوان یک finding گزارش می‌کنم، منبع واقعی logon (Type و IP) را بررسی می‌کنم، و اگر RDP (Type 10) بوده، مشکوک‌تر است.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه فرض «لابد قانونی است» را رد می‌کنید و ریسک را می‌بینید.

**جواب ضعیف** : «لابد تیم IT بوده، رد می‌کنم.» دقیقاً همان دامی که junior در آن می‌افتد.

**سؤال پیگیری** : «اگر واقعاً IT بود چه توصیه‌ای می‌کنید؟»
جواب کوتاه : استفاده از یک Privileged Access Workstation یا jump host، نه logon مستقیم DA روی endpoint کاربر.

### پرسش 9 : AS-REP roasting در برابر Kerberoasting

**جواب نمونه** :
- ‏AS-REP roasting : حساب‌های بدون pre-auth؛ مهاجم AS-REP را می‌گیرد و offline می‌شکند؛ event 4768 با PreAuthType 0.
- ‏Kerberoasting : حساب‌های با SPN؛ مهاجم service ticket (TGS) را می‌گیرد و می‌شکند؛ event 4769 با RC4.
- تفاوت منبع : یکی به «نبود pre-auth» وابسته است، دیگری به «داشتن SPN».

**آنچه مصاحبه‌گر می‌سنجد** : جدا کردن دو حمله که اغلب با هم قاطی می‌شوند.

**جواب ضعیف** : «هر دو شکستن رمز Kerberos‌اند.» تفاوت event و پیش‌شرط را نمی‌گوید.

**سؤال پیگیری** : «کدام نیاز به هیچ credentialی ندارد؟»
جواب کوتاه : AS-REP roasting؛ برای حساب بدون pre-auth حتی احراز هویت اولیه لازم نیست.

### پرسش 10 : containment بعد از رسیدن مهاجم به DA

**جواب نمونه** :
- اول scope کامل : مهاجم کجاها رفته، چه حساب‌ها و persistence‌هایی ساخته.
- بعد یک containment هماهنگ : reset دو‌بارهٔ krbtgt، reset حساب‌های درگیر، حذف ACL/nesting/GPO مخرب، بستن مسیرهای BloodHound.
- چرا نصفه خطرناک است : اگر فقط یک تکه را ببندید، مهاجمی که DA دارد می‌فهمد لو رفته و persistence جدید می‌سازد؛ باید همه را با هم ببندید.

**آنچه مصاحبه‌گر می‌سنجد** : بلوغ در incident response، نه واکنش عجولانه.

**جواب ضعیف** : «حساب مهاجم را disable می‌کنم.» به DA یک هشدار می‌دهید و او ده راه دیگر دارد.

**سؤال پیگیری** : «چرا krbtgt را دو بار؟»
جواب کوتاه : یک reset کلید قبلی را هنوز معتبر نگه می‌دارد؛ دو reset هر Golden Ticket را باطل می‌کند.

### پرسش 11 : SharpHound که alert نداد

**جواب نمونه** :
- ‏SharpHound عمدتاً LDAP read عادی است و به‌طور پیش‌فرض یک Security event واحد ندارد.
- پر کردن شکاف : honeytoken (حسابی که فقط در enumeration جذاب است)، baseline رفتار LDAP (چه کسی نرمال است)، و detection سمت شبکه روی حجم و الگوی query.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه می‌دانید بعضی قدم‌ها event-محور نیستند.

**جواب ضعیف** : «SIEM ما ضعیف است.» مشکل SIEM نیست؛ ماهیت recon است.

**سؤال پیگیری** : «honeytoken چطور SharpHound را می‌گیرد؟»
جواب کوتاه : حساب طعمه در گراف جذاب است؛ وقتی مهاجم سراغش می‌رود (4769/4624)، alert می‌دهد.

### پرسش 12 : مهاجرت RC4 به AES-only (CVE-2026-20833)

**جواب نمونه** :
- ‏detection‌های Kerberoasting که روی «0x17 دیده شد» تکیه دارند، در domain AES-only کور می‌شوند، چون RC4 دیگر صادر نمی‌شود.
- باید عوض کنم : دنبال 4769 با Failure 0xE (ETYPE_NOTSUPP) و رویدادهای System-log KDCSVC 201 تا 209 بگردم، و در فاز گذار، هر دو detection را موازی نگه دارم.
- همچنین از رویدادهای KDCSVC برای پیدا کردن سرویس‌هایی که هنوز RC4 می‌خواهند استفاده کنم تا قبل از enforcement آن‌ها را به AES ببرم.

**آنچه مصاحبه‌گر می‌سنجد** : آگاهی از اینکه تغییرات پلتفرم detection را می‌شکنند و باید جلوتر بود.

**جواب ضعیف** : «فرقی نمی‌کند.» نشان می‌دهد تأثیر hardening روی detection را نمی‌فهمد.

**سؤال پیگیری** : «در فاز audit (قبل از enforcement) چه رویدادی راهنماست؟»
جواب کوتاه : ‏KDCSVC 201/202 (Warning) که می‌گویند کدام سرویس هنوز RC4 می‌خواهد.

### پرسش 13 : تجربه از lab (نمونهٔ جواب)

**جواب نمونه** :
- یک بار در lab انتظار داشتم DCSync را ببینم ولی هیچ 4662‌ای نیامد. اول فکر کردم detection خراب است.
- بعد فهمیدم `Directory Service Access` روی DC روشن نبود، پس اصلاً event تولید نمی‌شد.
- بعد از روشن کردنش و تست دوباره، 4662 با GUID‌های replication آمد و rule کار کرد.
- درس : «event نیامد» را با «حمله نشد» یکی نگیرم؛ اول پوشش telemetry را ثابت کنم.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه از یک شکست واقعی یاد گرفته‌اید و فرق telemetry و حمله را می‌دانید.

**جواب ضعیف** : یک داستان مبهم بدون درس مشخص.

**سؤال پیگیری** : «حالا چطور مطمئن می‌شوید این دوباره تکرار نمی‌شود؟»
جواب کوتاه : یک تست دوره‌ای (DCSync کنترل‌شده در lab یا یک canary) که ثابت کند مسیر telemetry تا SIEM سالم است.

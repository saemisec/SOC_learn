# L3-09 : برنامه‌ی recovery و بازسازی اعتماد Active Directory

> فایل همراه فصل L3-09، بخش 3.8، 3.9 و 4. نسخه 1.1، 2027-09-17 (پرشده برای INC-2027-012). نسخه‌ی خالی همین ساختار را برای هر حادثه کپی کن.
> محیط : جنگل تک‌دامنه‌ی corp.internal با یک DC ‏(DC01، 10.10.10.10)، بدون trust، بدون AD CS، بدون Entra Connect و AD FS. بخش 9 می‌گوید در محیط بزرگ‌تر چه چیزی اضافه می‌شود.
> مرجع‌ها : Microsoft Learn، AD Forest Recovery Guide (به‌خصوص صفحه‌ی reset ‏krbtgt)؛ CISA Eviction Strategies Tool ‏(CM0050، CM0033، CM0070)؛ ACSC، Detecting and mitigating Active Directory compromises (به‌روزرسانی 2026)؛ ANSSI، remediation of Active Directory Tier 0. جزئیاتی که از این منابع تأیید نکرده‌ام در بخش 10.4 فصل آمده.
> طبقه‌بندی : محرمانه. این سند فهرست حساب‌های ممتاز و نقطه‌ضعف‌های دامنه را دارد.

## 1. هدف

‏AD را به وضعی برگردان که بتوانی ثابت کنی مهاجم در آن کلیدی، حسابی، حقی یا تنظیمی ندارد.
«سرویس برگشت» هدف نیست. هدف «اعتماد برگشت» است. سرویس بعد از آن برمی‌گردد.

## 2. ورودی‌ها (INC-2027-012)

| ورودی | مقدار | منبع |
|---|---|---|
| قدیمی‌ترین شاهد نفوذ | ‏2027-09-09 13:20:07Z، اجرای `NetScanPro-4.2.msi` روی WS02 | ‏Sysmon 1 در archives، تحلیل WS02 |
| شاهد Tier 0 | ‏ntdsutil IFM روی DC01 در 2027-09-15 02:14:03Z؛ svc_bkpmon در Domain Admins در 02:31:40Z؛ GPO ‏«WU Health Policy» در 2027-09-16 19:22:14Z | ‏Sysmon 1، 4720، 4728، 5137 |
| نتیجه | ‏AD compromised. همه‌ی hash‌های دامنه در دست مهاجم فرض می‌شوند | ‏D-07 |
| ‏restore point | ‏`vzdump-qemu-110-2027_09_01-02_00_05.vma.zst` | ‏D-07، بخش 4 فصل |
| فاصله‌ی restore point تا اولین شاهد | 8 روز و 11 ساعت | – |
| اثر داده | تغییرات AD و share‌های DC01 از 2027-09-01 02:00Z تا حادثه از دست می‌رود | پذیرش CFO و CEO، C-05 |

## 3. اصل‌ها

1. هیچ چیزی که در دامنه‌ی آلوده اجرا شده، در دامنه‌ی تمیز اجرا نمی‌شود، مگر اثبات شود.
2. ‏clean room اول، شبکه بعد. DC بازسازی‌شده تا پایان مرحله‌ی 4 هیچ client ای نمی‌بیند.
3. هر credential ای که در ntds.dit بود، لورفته است، حتی اگر restore point قدیمی‌تر از سرقت باشد. ‏hash یک password تا وقتی عوض نشده، همان hash است.
4. دستگاه مدیریت تمیز : یک VM تازه از ISO، عضو هیچ دامنه‌ای نه، فقط روی vmbr4، برای کار با DC بازسازی‌شده. یا مستقیم کنسول Proxmox.
5. هر قدم : مالک، شرط ورود، شرط خروج، اثبات. قدم بدون اثبات، انجام نشده.

## 4. مرحله‌ها

### مرحله‌ی 0 : آماده‌سازی clean room

| کار | چطور | اثبات |
|---|---|---|
| ‏bridge ‏vmbr4 | طبق header ‏`L3-09-validate-backup.sh` | ‏`ip -br addr show vmbr4` بدون IP؛ `ls /sys/class/net/vmbr4/brif` فقط tap‌ها |
| ‏storage ‏backup فقط‌خواندنی | `mount -o remount,ro /mnt/bkp-store` | `mount | grep bkp-store` شامل `ro` |
| مسیر انتقال فایل به clean room | ‏ISO ساخته‌شده روی Proxmox host، نه شبکه | ‏hash ‏ISO در evidence log |

### مرحله‌ی 1 : restore و اثبات

| کار | چطور | شرط خروج |
|---|---|---|
| ‏restore | `L3-09-validate-backup.sh restore <archive> 910 local-lvm` | ‏boot، ورود از کنسول |
| بررسی | `L3-09-Test-RestoredDC.ps1 -SuspectSince 2027-09-02T00:00:00Z` | ‏0 FAIL؛ هر REVIEW با تصمیم مکتوب |
| مقایسه با baseline | ‏GPO‌ها با Get-GPOReport؛ task‌ها با `L3-01-Get-TaskInventory.ps1`؛ گروه‌ها با `L2-06-Get-ADAttackSurface.ps1` | تفاوت صفر، یا هر تفاوت توضیح‌داده‌شده |

### مرحله‌ی 2 : قفل کردن Tier 0 در clean room

| # | کار | دستور (DC01 بازسازی‌شده، کنسول، CORP\Administrator) | اثبات |
|---|---|---|---|
| 2.1 | ‏reset ‏password ‏Administrator ‏(RID 500) | `Set-ADAccountPassword Administrator -Reset` | ‏pwdLastSet تازه |
| 2.2 | ‏reset ‏DSRM | `ntdsutil "set dsrm password" "reset password on server null" q q` | خروجی موفق ntdsutil |
| 2.3 | ‏krbtgt، reset اول | `L3-09-Invoke-KrbtgtReset.ps1 -Phase Reset1 -Incident INC-2027-012` | ‏KVNO یک واحد بالا رفت |
| 2.4 | حساب‌های لورفته‌ی Tier 0 و کاربران درگیر | `L3-09-Invoke-AccountContainment.ps1 -Mode Disable -ResetPassword` برای t0.admin، it.admin، s.rahimi | ‏4725 و Description با `[IR HOLD ...]` |
| 2.5 | ‏decoy برای حساب مهاجم | `-Mode Decoy -DecoyName svc_bkpmon` | حساب disabled با Description ‏`[IR DECOY ...]` |
| 2.6 | حساب‌های admin تازه، با نام جدا برای هر نفر | ‏`t0.<name>` در OU=AdminAccounts، عضو Domain Admins و Protected Users | ‏C02 دوباره با فهرست تازه |

چرا t0.admin غیرفعال می‌ماند و حساب تازه ساخته می‌شود : حساب مشترک «t0.admin» یعنی هیچ‌کس نمی‌تواند ثابت کند چه کسی چه کرد. حادثه بهترین زمان برای پایان حساب مشترک است.

### مرحله‌ی 3 : همه‌ی credential‌های دیگر

| گروه | کار | نکته |
|---|---|---|
| حساب‌های سرویس | ‏reset، هماهنگ با مالک برنامه؛ فهرست از `L2-06-list-service-accounts` | هر حساب سرویس بدون مالک، یک یافته است |
| کاربران | ‏reset با «User must change password at next logon»؛ password اولیه حضوری و با کارت شناسایی | نه با mail، نه با تلفن ناشناس |
| حساب‌های computer | ‏workstation‌ها rebuild؛ سرورهای restoreشده بعد از وصل : `Test-ComputerSecureChannel -Repair -Credential <admin>` | ‏reset ‏machine account یعنی hash قبلی آن بی‌اثر |
| ‏gMSA | در lab نیست. در مشتری : اگر ntds.dit رفته، KDS root key هم رفته؛ gMSA‌ها بازسازی | بخش 9 |

### مرحله‌ی 4 : krbtgt، reset دوم

شرط ورود : مرحله‌ی 2 و 3 تمام، و حداقل `MinWaitHours` از reset اول، یا تصمیم ثبت‌شده‌ی اضطراری.
در INC-2027-012 : reset اول 2027-09-17 12:40Z، reset دوم 2027-09-18 00:50Z (12 ساعت و 10 دقیقه).
چرا این فاصله در clean room : هیچ client قانونی ای ticket نداشت، پس فاصله برای کاربران لازم نبود. وصل کردن برای 05:00Z شنبه برنامه‌ریزی شده بود و صبر تا آن موقع هزینه‌ای نداشت. قاعده‌ی سخت فقط یکی است : reset دوم **قبل از** وصل شدن اولین ماشین قدیمی.
اثبات : `L3-09-Invoke-KrbtgtReset.ps1 -Phase Status`؛ KVNO دو واحد بالاتر از مقدار backup.

### مرحله‌ی 5 : بازسازی تنظیمات

| موضوع | کار | اثبات |
|---|---|---|
| ‏GPO | هر GPO با baseline مقایسه؛ هر GPO ناشناس حذف | ‏C06 بدون REVIEW باز |
| ‏SYSVOL و NETLOGON | هیچ binary ای | ‏C07 ‏PASS |
| ‏ACL ریشه و AdminSDHolder | بدون principal ناشناس | ‏C04، C05 ‏PASS |
| ‏DNS | ‏zone‌های تمرینی قبلی (`l301lab.test`، `l304lab.test` و غیره) و رکوردهای ناشناس | فهرست zone‌ها با `Get-DnsServerZone` |
| ‏audit و Sysmon | ‏GPO‌های BASE-01، BASE-03 و L1-03 سر جایشان؛ fragment‌های L2-06 و L3-09 ادغام‌شده | ‏canary ‏L1-03 بعد از وصل |
| ‏tiering | ‏GPO «Deny log on locally / through RDS» برای Domain Admins روی OU=Workstations | ‏gpresult روی WS01 |

### مرحله‌ی 6 : وصل کردن مرحله‌ای

| ترتیب | چه چیزی | شرط | پایش 30 دقیقه |
|---|---|---|---|
| 1 | قواعد شبکه : MikroTik و FW01 با allow-list | ‏C2 هنوز فعال؛ فقط مقصدهای لازم | ‏log ‏IR-EGRESS |
| 2 | ‏VM‌های قرنطینه | ‏`link_down=1` روی همه‌ی NIC‌ها، onboot 0، tag | ‏`qm config` هر کدام |
| 3 | ‏DC01 بازسازی‌شده روی vmbr1 | مرحله‌ی 0 تا 5 تمام | ‏canary ‏DC01، agent ‏001 |
| 4 | ‏Wazuh، VR01، HIVE01 | سلامت خود ابزارها (حساب‌ها، کلیدها، نسخه) بررسی شده | ‏L1-03-lab-health-check.py |
| 5 | ‏EX01 بازسازی‌شده | ‏restore در clean room و بررسی؛ secure channel ‏repair | ‏mail flow تست |
| 6 | ‏WS02، WS01 از image تازه | ‏join با حساب admin تازه | ‏canary، Velociraptor hunt برای IOC‌ها |

بعد از هر ترتیب : `rule.id:(102613 OR 103911 OR 103912 OR 103913)` در Wazuh. هر hit یعنی توقف و بررسی قبل از ترتیب بعد.

### مرحله‌ی 7 : جلوگیری از تکرار

| یافته‌ی حادثه | اقدام | مالک | موعد |
|---|---|---|---|
| ‏Domain Admin روی workstation | ‏tiering با GPO، حساب‌های جدا | مدیر IT | 2027-10-15 |
| ‏local admin مشترک | ‏Windows LAPS | مدیر IT | 2027-10-31 |
| ‏alert ‏Tier 0 ساعت 02:31 بسته شد | قاعده‌ی تأیید خارج از باند برای هر تغییر Tier 0 در شب | ‏SOC lead | 2027-10-01 |
| ‏backup داخل DC | ‏Backup$ حذف؛ backup فقط روی storage بیرون از دامنه | مدیر IT | 2027-10-15 |
| ‏hash ‏backup ثبت نمی‌شد | `L3-09-validate-backup.sh record` بعد از هر job | مدیر IT | 2027-10-01 |
| ‏restore آزمایشی هرگز انجام نشده بود | ‏restore فصلی DC01 در clean room | ‏SOC lead | هر سه ماه |

## 5. ‏RACI

| تصمیم یا کار | R | A | C | I |
|---|---|---|---|---|
| انتخاب restore point | ‏technical lead | ‏IC | ‏CFO، مدیر IT | ‏CEO |
| پذیرش از دست رفتن داده | ‏CFO | ‏CEO | ‏IC | همه |
| ‏krbtgt و Tier 0 | مدیر IT با حساب تازه | ‏IC | ‏technical lead | ‏CEO |
| ترتیب وصل کردن | ‏technical lead | ‏IC | مدیر IT | ‏CEO |
| صدور password کاربران | ‏service desk | مدیر IT | ‏HR | کاربران |

## 6. معیار توقف

اگر هر کدام از این‌ها رخ داد، وصل کردن متوقف و به مرحله‌ی قبل برگرد :

- ‏102613 از ماشینی که باید قرنطینه باشد.
- ‏103912 یا 103913 از آدرس داخلی.
- ‏FAIL تازه در `L3-09-Test-RestoredDC.ps1` بعد از وصل.
- اجرای هر hash از IOC‌های حادثه در Velociraptor hunt.

## 7. زمان‌بندی واقعی INC-2027-012

| مرحله | شروع (UTC) | پایان (UTC) |
|---|---|---|
| 0 | 2027-09-17 07:05 | 07:20 |
| 1 | 07:20 | 11:30 |
| 2 | 12:30 | 13:40 |
| 3 | 13:40 | 2027-09-18 07:30 (کاربران حضوری) |
| 4 | 2027-09-18 00:50 | 00:55 |
| 5 | 2027-09-18 01:00 | 04:40 |
| 6 | 2027-09-18 04:45 | 2027-09-18 13:10 |

## 8. چیزی که این برنامه نیست

یک ارزیابی کامل امنیت AD نیست. ‏`L3-09-Test-RestoredDC.ps1` فیلتر اول است.
بعد از پایان حادثه یک ارزیابی با ابزارهایی مثل PingCastle یا Purple Knight، و BloodHound ‏(L2-06) برای مسیرهای حمله‌ی باقی‌مانده، برنامه‌ریزی می‌شود.

## 9. محیط بزرگ‌تر : چه چیزی اضافه می‌شود

| جزء | چرا | کار |
|---|---|---|
| چند DC | ‏USN rollback، replication | ‏forest recovery مایکروسافت : restore یک DC از هر دامنه، metadata cleanup بقیه، seize ‏FSMO، بالا بردن RID pool، و reset ‏krbtgt با اسکریپت نگه‌داری‌شده و صبر برای replication |
| ‏RODC | حساب‌های `krbtgt_<n>` جدا | با اسکریپت‌هایی که RODC را پشتیبانی می‌کنند |
| ‏AD CS | کلید CA در دست مهاجم یعنی صدور certificate برای هر کسی | ارزیابی سرقت کلید CA؛ در بدترین حالت CA تازه و revoke همه |
| ‏Entra Connect یا Cloud Sync | حساب sync و password hash sync | ‏reset حساب sync، بررسی عضویت‌های cloud، revoke ‏session‌ها و refresh token‌ها |
| ‏AD FS | ‏token-signing certificate | ‏rollover دو بار، مثل krbtgt |
| ‏gMSA | ‏KDS root key در ntds.dit | ‏KDS root key تازه و ساخت دوباره‌ی gMSA‌ها |
| ‏trust | کلید trust | ‏reset ‏trust password در هر دو طرف |

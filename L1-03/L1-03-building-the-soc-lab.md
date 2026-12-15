# L1-03 : Building the SOC lab

> نسخه‌ها و مرجع‌های این فصل : Proxmox VE 9.3 به‌عنوان hypervisor (فرض این فصل)، Open vSwitch از مخزن Debian 13 روی همان host، OPNsense 26.7 روی FW01، RouterOS 7.x روی MikroTik CHR (مستندات 7.25 چک شد)، Windows Server 2022 روی DC01، Windows 11 24H2 (build 26100) روی WS01 و WS02، Ubuntu Server 24.04 LTS روی SRV-LNX01 و Wazuh manager، Wazuh 4.14.11 (all-in-one روی 10.10.10.50)، Security Onion 2.4.211 روی 10.10.10.60، Sysmon 15.21 با schema 4.91 و config ‏sysmon-modular (همان BASE-01)، Kali Linux به‌عنوان ماشین attacker، MITRE ATT&CK v20.1.
> وب‌سرچ در این فصل در دسترس بود. تفاوت نسخه‌ها با baseline در ابتدای بخش 10 آمده. مهم‌ترینش : پشتیبانی Security Onion 2.4 در 1 اکتبر 2026 تمام شده و baseline ‏lab با تصمیم صریح حفظ شده.
> نمونه‌ها ساختگی هستند : همه‌ی خروجی‌ها، log‌ها، alert‌ها و خروجی اسکریپت‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با فصل‌های BASE-01 تا L1-02 سازگارند.
> اسکریپت‌ها و config‌های این فصل در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC هستند. وقت تهران UTC+03:30 است، بدون DST.
> تاریخ ساخت در نمونه‌ها : جمعه 4 و شنبه 5 دسامبر 2026. تحویل : یکشنبه 6 دسامبر 2026. یعنی lab قبل از پرونده‌ی T-1027 در L1-01 (دوشنبه 7 دسامبر) آماده بوده.
> پیش‌نیاز : BASE-01 (Sysmon و audit policy)، BASE-02 (agent لینوکس و auditd)، BASE-03 (audit روی DC)، L1-02 (syslog، decoder و rule، پایش سکوت). این تنها فصل کتاب است که نصب را توضیح می‌دهد. همه‌ی فصل‌های بعد فرض می‌کنند lab این فصل وجود دارد.
> فایل‌های همراه در پوشه‌ی `L1-03/` :
> `L1-03-pve-network-interfaces.conf`، `L1-03-pve-span-hook.sh`، `L1-03-pve-snapshots.sh`، `L1-03-mikrotik-lab-base.rsc`، `L1-03-New-LabDomain.ps1`، `L1-03-Join-LabWorkstation.ps1`، `L1-03-New-SysmonGpo.ps1`، `L1-03-Install-SysmonStartup.ps1`، `L1-03-Install-WazuhAgent.ps1`، `L1-03-install-wazuh-agent-linux.sh`، `L1-03-wazuh-groups.sh`، `L1-03-wazuh-rules.xml`، `L1-03-suricata-canary.rules`، `L1-03-Invoke-LabCanary.ps1`، `L1-03-lab-health-check.py`، `L1-03-as-built.md`.

## 1. هدف فصل

‏SOC بدون داده فقط یک dashboard خالی است.
و lab بدون مستند، lab نیست؛ مجموعه‌ای از VM است که هیچ‌کس نمی‌داند دقیقاً چه چیزی را می‌بیند و چه چیزی را نمی‌بیند.
در این فصل lab استاندارد کتاب را از صفر می‌سازی : شبکه‌ی segment‌شده روی hypervisor، دامنه‌ی AD، کلاینت‌های Windows و Linux، Wazuh، sensor ‏Security Onion با port mirroring، Sysmon با GPO، syslog از firewall و MikroTik، و یک segment ایزوله برای attacker.
هر گام با یک دستور اثبات می‌شود، و فصل با یک health checklist تمام می‌شود که با event واقعی ثابت می‌کند هر log source می‌رسد.
در کار واقعی این همان پروژه‌ی «استقرار SIEM» یا «log readiness» برای مشتری است، و سند as-built آخر فصل همان چیزی است که موقع تحویل پروژه امضا می‌شود.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : lab ای که دروغ می‌گوید

فرض کن lab را سریع ساخته‌ای.
‏Atomic Red Team یک تکنیک persistence را روی WS02 اجرا می‌کند و Wazuh هیچ alert ای نمی‌دهد.
نتیجه‌ای که یک junior می‌گیرد : «rule‌های Wazuh این تکنیک را پوشش نمی‌دهند.»
بعد یک rule می‌نویسد، تست می‌کند، باز چیزی نمی‌بیند، و یک روز را روی decoder می‌گذارد.
علت واقعی : WS02 موقع join شدن در container پیش‌فرض `Computers` ماند، نه در OU ‏`Workstations`. ‏GPO ‏Sysmon هرگز روی آن اعمال نشد. Sysmon اصلاً نصب نیست.

این مثال دقیقاً همان چیزی است که در سناریوی بخش 4 پیدا می‌کنیم.
درس آن : هر نتیجه‌ای که از lab می‌گیری، به اندازه‌ی شناختت از telemetry آن lab معتبر است.
‏lab ای که تأیید نشده، با اطمینان کامل دروغ می‌گوید : نبودن alert را به‌جای نبودن داده به تو می‌فروشد.
برای همین این فصل به‌جای «نصب کن و برو»، روی «نصب کن، اثبات کن، مستند کن» ساخته شده.

### 2.2 اصول طراحی lab

پنج اصل که همه‌ی تصمیم‌های این فصل از آن‌ها می‌آید :

| اصل | یعنی چه | در این lab |
|---|---|---|
| ایزوله | هیچ ترافیکی از lab، و به‌خصوص از attacker، به شبکه‌ی خانه یا کار و اینترنت نرسد | ‏attacker روی bridge بدون پورت فیزیکی، MikroTik فقط به LAN اجازه می‌دهد، FW01 به attacker ‏route ندارد |
| واقع‌گرایی | ‏lab شبیه شبکه‌ی یک مشتری کوچک باشد، نه یک شبکه‌ی تخت | دامنه‌ی واقعی، GPO، DNS داخلی، firewall لبه، router داخلی، sensor شبکه |
| مشاهده‌پذیری | هر لایه telemetry بدهد و راه رسیدنش معلوم باشد | ‏agent روی همه‌ی host‌ها، Sysmon، syslog از دو تجهیز، SPAN روی کل LAN |
| تکرارپذیری | بتوانی lab را با همین سند دوباره بسازی و به نقطه‌ی تمیز برگردی | اسکریپت برای هر گام، snapshot با نام ثابت، as-built |
| قابل اثبات | هر ادعا درباره‌ی lab یک تست داشته باشد | ‏canary برای هر source و health checklist |

یک اصل ششم هم هست که در lab شخصی فراموش می‌شود : lab خودش یک دارایی آسیب‌پذیر است.
‏DC ‏lab با password ضعیف، ‏Kali با ابزار حمله، و Wazuh با password پیش‌فرض، اگر به شبکه‌ی خانه راه داشته باشند، یک سطح حمله‌ی واقعی‌اند.

### 2.3 معماری و segmentation

```mermaid
flowchart LR
  subgraph HOME["شبکه‌ی خانه یا کار : vmbr0<br/>مثال 192.168.50.0/24"]
    HR["router خانه<br/>192.168.50.1"]
    PVE["Proxmox host<br/>192.168.50.10<br/>مدیریت و chrony"]
  end
  subgraph LAN["corp.internal : vmbr1 (OVS)<br/>10.10.10.0/24"]
    FW["FW01 OPNsense<br/>WAN : vtnet0<br/>LAN : vtnet1 10.10.10.2"]
    MT["MikroTik CHR<br/>ether2 : 10.10.10.1"]
    DC["DC01<br/>10.10.10.10"]
    W1["WS01<br/>10.10.10.21"]
    W2["WS02<br/>10.10.10.22"]
    L["SRV-LNX01<br/>10.10.10.30"]
    WZ["Wazuh<br/>10.10.10.50"]
    SO["Security Onion<br/>mgmt 10.10.10.60<br/>sniff : بدون IP"]
  end
  subgraph ATK["attacker segment : vmbr2<br/>بدون پورت فیزیکی<br/>10.10.99.0/24"]
    K["attacker Kali<br/>10.10.99.5"]
  end
  HR --- FW
  FW --- MT
  MT ---|"ether3 : 10.10.99.1"| K
  LAN -. "OVS mirror : کپی همه‌ی ترافیک vmbr1" .-> SO
```

سه segment داری، و هر کدام یک مرز اعتماد است :

| ‏segment | ‏bridge روی Proxmox | آدرس | چه کسی | به کجا راه دارد |
|---|---|---|---|---|
| ‏home یا uplink | ‏vmbr0، با پورت فیزیکی | مثال : 192.168.50.0/24 | ‏Proxmox host، WAN ‏FW01 | اینترنت. هیچ VM دیگری روی آن نیست |
| ‏LAN ‏corp.internal | ‏vmbr1، OVS، بدون IP روی host | 10.10.10.0/24 | همه‌ی host‌های دامنه، ابزارهای SOC، LAN ‏FW01 و ether2 ‏MikroTik | اینترنت فقط از FW01 و فقط در «پنجره‌ی build». attacker segment از MikroTik |
| ‏attacker | ‏vmbr2، بدون پورت فیزیکی، بدون IP روی host | 10.10.99.0/24 | ‏Kali | فقط LAN، از MikroTik. نه Wazuh، نه SO، نه بیرون |

چرا آدرس شبکه‌ی خانه «مثال» است؟
آدرس واقعی شبکه‌ی تو را نمی‌دانم و لازم هم نیست در کتاب باشد. هر جا 192.168.50.x دیدی، با شبکه‌ی خودت عوض کن.

چند تصمیم طراحی که باید دلیلش را بدانی :

- ‏gateway پیش‌فرض LAN ‏MikroTik است (10.10.10.1)، نه FW01. این را README و BASE-04 تعیین کرده‌اند. دلیلش : ترافیک attacker segment به LAN باید از یک router داخلی بگذرد تا log ‏`ATK-SEG` ساخته شود، شبیه شبکه‌ای که مهاجم از یک VLAN آلوده به VLAN دیگر می‌رود.
- ‏MikroTik مسیر پیش‌فرضش را به FW01 ‏(10.10.10.2) می‌دهد. یعنی ترافیک اینترنت host‌ها یک «hairpin» دارد : از host به MikroTik، از همان interface به FW01. این در lab قابل قبول است، ولی سه پیامد دارد که در بخش 3.3 می‌بینی.
- ‏FW01 عمداً هیچ route ای به 10.10.99.0/24 ندارد. اگر روزی یک rule اشتباه روی MikroTik بگذاری، FW01 لایه‌ی دوم است : پاسخ را بلد نیست برگرداند.
- ‏Proxmox host روی vmbr1 و vmbr2 هیچ IP ای ندارد. یعنی از داخل lab نمی‌شود به رابط مدیریتی hypervisor رسید. این مهم‌ترین مرز این lab است : کسی که hypervisor را بگیرد، همه چیز را دارد.
- ابزارهای SOC (Wazuh و SO) در همان LAN هستند. در یک شبکه‌ی واقعی باید segment مدیریت جدا داشته باشند. این‌جا با یک rule روی MikroTik فقط attacker را از آن‌ها دور می‌کنیم. این یک ساده‌سازی آگاهانه است و در as-built ثبت می‌شود.

### 2.4 فهرست دارایی‌ها

این جدول مرجع همه‌ی فصل‌هاست.
‏VM ID انتخاب این فصل است. ‏agent ID را BASE-04 تعیین کرده و ترتیب ثبت agent‌ها در بخش 3.8 برای حفظ همین شماره‌هاست.

| نام | نقش | سیستم‌عامل | ‏vCPU / RAM / دیسک | آدرس | ‏VM ID | ‏agent ID |
|---|---|---|---|---|---|---|
| FW01 | ‏firewall لبه، DNS resolver، NTP | OPNsense 26.7 | ‏2 / 2 GB / 32 GB | ‏WAN : 192.168.50.2 (مثال)، LAN : 10.10.10.2 | 100 | – |
| MikroTik | ‏router داخلی، gateway ‏LAN و attacker | RouterOS 7.x CHR | ‏1 / 256 MB / 128 MB | ‏ether2 : 10.10.10.1، ether3 : 10.10.99.1 | 101 | – |
| DC01 | ‏AD DS، DNS، PDC emulator | Windows Server 2022 | ‏2 / 4 GB / 60 GB | 10.10.10.10 | 110 | 001 |
| WS01 | کلاینت، کاربر `m.ahmadi` | Windows 11 24H2 | ‏2 / 4 GB / 64 GB | 10.10.10.21 | 121 | 002 |
| WS02 | کلاینت، کاربر `s.rahimi` | Windows 11 24H2 | ‏2 / 4 GB / 64 GB | 10.10.10.22 | 122 | 004 |
| SRV-LNX01 | سرور لینوکس، ماشین تحلیل | Ubuntu Server 24.04 | ‏2 / 2 GB / 40 GB | 10.10.10.30 | 130 | 003 |
| wazuh | ‏SIEM ‏all-in-one | Ubuntu Server 24.04 | ‏4 / 8 GB / 150 GB | 10.10.10.50 | 150 | – |
| so01 | ‏Security Onion ‏Standalone | Security Onion 2.4.211 (Oracle Linux 9) | ‏4 / 24 GB / 300 GB | ‏mgmt : 10.10.10.60، sniff : بدون IP | 160 | – |
| attacker | ماشین attacker | Kali Linux | ‏2 / 4 GB / 60 GB | 10.10.99.5 | 199 | – |

جمع : حدود 25 vCPU و 53 GB RAM اگر همه روشن باشند.
در عمل لازم نیست همه با هم روشن باشند. هر فصل می‌گوید کدام ماشین‌ها لازم‌اند.
اگر RAM کم داری، SO را با نوع Eval نصب کن. مستندات 2.4 برای Standalone حداقل 24 GB و برای Eval عددی کمتر می‌دهند. عدد دقیق Eval را در جست‌وجو 8 GB دیدم و از حافظه 16 GB به یاد دارم، پس قبل از نصب صفحه‌ی Hardware Requirements خود 2.4 را ببین (بخش 10).
‏Wazuh را از 8 GB پایین‌تر نبر. indexer با RAM کم بی‌صدا کند می‌شود و بعد به flood stage دیسک می‌رسد (L1-02 بخش 2.7).

### 2.5 جریان telemetry

قبل از نصب باید بدانی هر داده از کجا به کجا می‌رود.
این جدول بعداً ستون فقرات health checklist است.

| ‏source | داده | مسیر | مقصد | فصلی که تنظیمش را تعریف کرده |
|---|---|---|---|---|
| ‏DC01، WS01، WS02 | ‏Security، System، Application | ‏Wazuh agent، TCP 1514 | Wazuh | ‏BASE-01، BASE-03 |
| ‏DC01، WS01، WS02 | Sysmon، PowerShell/Operational، TaskScheduler، WMI-Activity | ‏agent با agent.conf گروه `windows` | Wazuh | BASE-01 |
| DC01 | ‏Security با XPath مخصوص DC | ‏agent با agent.conf گروه `domain_controllers` | Wazuh | BASE-03 |
| SRV-LNX01 | ‏journald، auditd، FIM | ‏agent با agent.conf گروه `linux` | Wazuh | BASE-02 |
| MikroTik | ‏firewall، login، heartbeat | ‏syslog ‏UDP 514 | Wazuh | L1-02 |
| FW01 | ‏filterlog | ‏syslog ‏UDP 514 | Wazuh | L1-02 |
| کل LAN | ‏packet | ‏OVS mirror روی vmbr1 | ‏SO: Suricata، Zeek، PCAP | همین فصل |

```mermaid
flowchart LR
  subgraph HOSTS["host‌ها"]
    WIN["DC01، WS01، WS02<br/>Security، Sysmon، PowerShell"]
    LNX["SRV-LNX01<br/>journald، auditd"]
  end
  subgraph NET["تجهیزات شبکه"]
    MT["MikroTik"]
    FW["FW01"]
  end
  WIN -->|"agent 1514/tcp"| WZ["Wazuh 10.10.10.50<br/>alerts، indexer، dashboard"]
  LNX -->|"agent 1514/tcp"| WZ
  MT -->|"syslog 514/udp"| WZ
  FW -->|"syslog 514/udp"| WZ
  VMBR1["vmbr1 : کل ترافیک LAN"] -->|"OVS mirror"| SO["Security Onion 10.10.10.60<br/>Suricata، Zeek، PCAP"]
```

دو کنسول جدا داری : Wazuh dashboard برای host و syslog، و SOC ‏(Security Onion Console) برای شبکه.
در این lab داده‌ی SO به Wazuh نمی‌رود و برعکس. این یک تصمیم است، نه فراموشی : ادغام دو SIEM پیچیدگی‌ای است که در L1 لازم نداری. در L1-05 از هر دو کنار هم استفاده می‌کنی.

### 2.6 Port mirroring روی hypervisor

‏sensor شبکه فقط چیزی را می‌بیند که به interface ‏sniffing‌اش برسد.
در شبکه‌ی فیزیکی این را با SPAN روی switch یا با TAP فیزیکی می‌گیری.
در lab مجازی، switch همان bridge داخل hypervisor است.

| روش | چطور کار می‌کند | مزیت | عیب |
|---|---|---|---|
| ‏SPAN روی switch فیزیکی | ‏switch یک کپی از پورت‌ها یا VLAN را به پورت مقصد می‌فرستد | رایج‌ترین روش در مشتری | زیر بار، switch بسته را drop می‌کند و خبر نمی‌دهد. خطاهای لایه‌ی 1 و 2 را نمی‌بیند |
| ‏TAP فیزیکی | کپی سخت‌افزاری از لینک | بدون drop، بدون config روی switch | هزینه، و فقط یک لینک |
| ‏OVS mirror | ‏Open vSwitch یک mirror با `select-all` می‌سازد و همه را به یک پورت خروجی می‌فرستد | دقیق، هم east-west و هم north-south | پورت خروجی با هر روشن شدن VM دوباره ساخته می‌شود، پس mirror باید دوباره ساخته شود |
| ‏Linux bridge با `bridge-ageing 0` | ‏bridge جدول MAC را نگه نمی‌دارد و مثل hub همه چیز را به همه‌ی پورت‌ها می‌فرستد | ساده، بدون بسته‌ی اضافه | همه‌ی VM‌ها همه‌ی ترافیک را می‌گیرند. گزارش‌های انجمن Proxmox نشان می‌دهد همیشه کار نمی‌کند |
| ‏promiscuous روی port group در ESXi | ‏vSwitch همه‌ی ترافیک port group را به VM با promiscuous می‌دهد | استاندارد VMware | روی vSwitch استاندارد کل port group را باز می‌کند |
| ‏port mirroring در Hyper-V | ‏`Set-VMNetworkAdapter -PortMirroring Source` روی VM‌ها و `Destination` روی sensor | داخلی Hyper-V | فقط روی همان virtual switch. باید برای هر VM تنظیم شود |

انتخاب این فصل : OVS mirror روی Proxmox.
دلیل : تنها روشی در جدول است که روی Proxmox هم ترافیک VM به VM را دقیق کپی می‌کند و بقیه‌ی VM‌ها را hub نمی‌کند. گزارش‌های انجمن Proxmox همین را تأیید می‌کنند، و `tc mirred` روی Linux bridge در گزارش‌ها فقط broadcast را نشان داده (بخش 10، منابع).
مشکل OVS mirror این است که به پورت `tap160i1` اشاره می‌کند، و این پورت هر بار که VM ‏SO روشن می‌شود از نو ساخته می‌شود. راه‌حل : یک hookscript ‏Proxmox که بعد از روشن شدن VM، mirror را دوباره می‌سازد. فایل `L1-03-pve-span-hook.sh` همین است.

مهم‌ترین سؤال طراحی sensor : sensor چه چیزی را باید ببیند؟

- ‏north-south : ترافیک LAN با بیرون. در این lab یعنی ترافیک به attacker segment و به FW01.
- ‏east-west : ترافیک داخل LAN. WS01 به DC01، WS02 به WS01. ‏lateral movement، Kerberos، SMB و DNS داخلی همین‌جاست.

خیلی از sensor‌های واقعی فقط uplink را می‌بینند. یعنی lateral movement کامل از دیدشان بیرون است.
در این lab، mirror روی کل vmbr1 است، پس هر دو را می‌بینی. BASE-05 هم روی همین فرض نوشته شده.
ترافیک داخل attacker segment (مثلاً Kali با خودش) دیده نمی‌شود، چون vmbr2 ‏mirror نمی‌شود. لازم هم نیست.

### 2.7 Sysmon با GPO

‏BASE-01 Sysmon را دستی روی WS01 نصب کرد.
برای ده‌ها host، دستی کار نمی‌کند : یکی جا می‌ماند، config‌ها از هم جدا می‌شوند، و کسی نمی‌داند کدام host کدام نسخه را دارد.

سه روش رایج :

| روش | چطور | مزیت | عیب |
|---|---|---|---|
| ‏GPO ‏startup script | یک اسکریپت از share در boot با حساب SYSTEM اجرا می‌شود | ساده، بدون ابزار اضافه | فقط در boot. host‌ای که هفته‌ها reboot نشود، config جدید را نمی‌گیرد |
| ‏GPO ‏Preferences، Scheduled Task | یک task دوره‌ای با SYSTEM که اسکریپت را اجرا می‌کند | دوره‌ای، بدون نیاز به reboot | با GroupPolicy module در PowerShell ساخته نمی‌شود، فقط با GPMC |
| ابزار مدیریت نرم‌افزار | ‏Intune، ConfigMgr، یا agent ‏Wazuh با command | گزارش وضعیت متمرکز | در lab نداری، یا پیچیدگی اضافه است |

انتخاب این فصل : startup script، چون در lab همیشه می‌توانی reboot کنی.
برای مشتری، یک scheduled task روزانه هم کنارش اضافه کن (بخش 10).

اسکریپت startup باید idempotent باشد : اگر ده بار اجرا شود، نتیجه همان یک بار باشد.
یعنی :

1. اگر Sysmon نصب نیست، نصب کن.
2. اگر نصب است ولی config روی share عوض شده، فقط config را به‌روز کن (`Sysmon64.exe -c`).
3. اگر همه چیز یکی است، هیچ کاری نکن.
4. نتیجه را یک جای قابل‌دیدن بنویس. اسکریپت این فصل در Application log یک event با source ‏`L103SysmonDeploy` می‌نویسد، که agent ‏Wazuh از قبل می‌خواند.

نکته‌ی امنیتی که junior نمی‌بیند : share ای که startup script از آن اجرا می‌شود، با حساب SYSTEM روی همه‌ی host‌ها اجرا می‌شود.
هر کسی که روی آن share حق نوشتن داشته باشد، روی همه‌ی ماشین‌ها کد SYSTEM اجرا می‌کند.
این یک مسیر lateral movement و persistence کلاسیک است. در ATT&CK v20.1 زیر T1484.001 ‏(Group Policy Modification) و در حالت کلی‌تر T1072 قرار می‌گیرد.
پس share را فقط برای Domain Admins قابل نوشتن کن و این را در health checklist چک کن.

### 2.8 زمان و DNS

‏L1-02 بخش 2.8 ساختار زمان را تعریف کرد : DC01 ‏(PDC emulator) منبع زمان همه است. MikroTik و FW01 از DC01 می‌گیرند. ویندوزها از دامنه.
سؤالی که آن‌جا باز ماند : DC01 خودش از کجا بگیرد؟
اگر DC01 از FW01 بگیرد و FW01 از DC01، یک حلقه داری و ساعت هر دو بی‌صدا drift می‌کند.

انتخاب این فصل :

```mermaid
flowchart TB
  NET["NTP اینترنت"] --> PVE["Proxmox host<br/>chrony، 192.168.50.10"]
  PVE -->|"UDP 123 از FW01 با NAT<br/>تنها استثنای همیشگی"| DC["DC01، PDC emulator<br/>w32time، NtpServer"]
  DC --> WIN["WS01، WS02<br/>NT5DS"]
  DC --> MT["MikroTik"]
  DC --> FW["FW01"]
  DC --> LX["SRV-LNX01، wazuh، so01<br/>chrony"]
```

اگر اینترنت قطع باشد، chrony روی Proxmox host با ساعت خودش ادامه می‌دهد. ساعت lab ممکن است از ساعت واقعی جدا شود، ولی همه‌ی ماشین‌ها با هم هم‌ساعت می‌مانند. برای timeline این مهم‌تر است.

‏DNS :

- ‏DC01 ‏DNS اصلی همه‌ی ماشین‌های LAN است. حتی Linux‌ها و Wazuh. دلیلش : DNS query‌های همه از یک جا رد شوند و در Zeek و در DNS log ‏DC دیده شوند.
- ‏forwarder ‏DC01 ‏Unbound روی FW01 است. Unbound فقط از LAN پاسخ می‌دهد.
- ‏Kali هم DNS را از DC01 می‌گیرد، چون در دنیای واقعی مهاجم داخل شبکه هم از DNS داخلی استفاده می‌کند. BASE-05 روی این حساب کرده.
- برای ماشین‌های غیر دامنه (SRV-LNX01، wazuh، so01، FW01، MikroTik) رکورد A دستی روی DC01 ساخته می‌شود.

### 2.9 Snapshot

‏snapshot ابزار اصلی تو برای تکرار شبیه‌سازی است : قبل از حمله snapshot، بعد از تحلیل rollback.
ولی سه تله دارد که یک DC را خراب می‌کند :

- ‏snapshot با backup فرق دارد. snapshot روی همان storage است. اگر دیسک host خراب شود، snapshot هم رفته. برای lab ای که ساعت‌ها رویش کار کرده‌ای، یک backup ‏(vzdump) هم روی دیسک دیگر بگیر.
- ‏DC و USN rollback : اگر یک DC را به snapshot قدیمی برگردانی و DC دیگری در دامنه باشد، replication خراب می‌شود. ‏Windows Server 2012 به بعد با VM-GenerationID این را تشخیص می‌دهد و از آن محافظت می‌کند، به شرط این‌که hypervisor آن را بدهد. ‏Proxmox برای VM‌های جدید یک `vmgenid` می‌سازد. در lab تک‌DC این مسئله کوچک‌تر است، ولی عادت درست را از همین‌جا بساز.
- ‏machine account password : هر کامپیوتر دامنه به‌طور پیش‌فرض هر 30 روز password حساب کامپیوترش را عوض می‌کند. اگر DC01 را به snapshot یک ماه پیش برگردانی ولی WS01 را نه، WS01 با password ای می‌آید که DC01 نمی‌شناسد و trust می‌شکند. قاعده : همه‌ی lab را با هم به یک مجموعه snapshot برگردان.

قاعده‌ی نام‌گذاری این کتاب :

| نام | کی | با RAM؟ |
|---|---|---|
| `base_20261205` | پایان این فصل، همه‌ی VM‌ها خاموش | نه. ‏snapshot خاموش سازگارترین حالت است |
| `pre_<chapter>_<yyyymmdd>` | قبل از هر شبیه‌سازی، مثلاً `pre_L206_20270110` | برای host قربانی اگر memory forensics لازم است |
| `post_<chapter>_<yyyymmdd>` | بعد از حمله، برای نگه داشتن evidence | بله برای host قربانی، چون RAM همان evidence است (L2-03) |

### 2.10 ایمنی lab

قاعده‌های ایمنی این lab، که در همه‌ی فصل‌ها معتبرند :

- هر شبیه‌سازی حمله فقط داخل همین lab ایزوله. هیچ ابزار حمله‌ای از Kali به چیزی بیرون از 10.10.10.0/24 هدف نمی‌گیرد.
- ‏Kali فقط یک interface دارد، روی vmbr2. اگر برای update موقتاً روی vmbr0 بردی، health check را دوباره اجرا کن. سناریوی بخش 4 نشان می‌دهد این چطور فراموش می‌شود.
- اینترنت LAN پیش‌فرض بسته است و فقط در «پنجره‌ی build» باز می‌شود. از وقتی L2-07 نمونه‌ی بدافزار وارد lab می‌شود، این قاعده حیاتی است.
- نمونه‌ی بدافزار این lab را لمس نمی‌کند. L2-07 یک شبکه‌ی تحلیل جدا با REMnux و FLARE-VM اضافه می‌کند.
- password‌ها : هیچ password ای در اسکریپت‌های این فصل hardcode نیست. همه با `Read-Host -AsSecureString` یا متغیر محیطی گرفته می‌شوند. password‌های lab را در یک password manager نگه دار، نه در فایل متنی روی Desktop.
- ‏evaluation license : Windows Server 2022 و Windows 11 Enterprise ‏evaluation محدودیت زمانی دارند. تاریخ انقضا را در as-built بنویس. snapshot ساعت ویندوز را عقب نمی‌برد؛ منقضی شدن در وسط یک تمرین طولانی اتفاق می‌افتد.

### 2.11 سلامت یعنی اثبات، نه حس

«agent سبز است» یعنی agent به manager وصل است.
یعنی نمی‌گوید Sysmon نصب است، یعنی نمی‌گوید Security log پر نشده، یعنی نمی‌گوید rule ای روی event‌ها می‌نشیند.

روش این فصل canary است : روی هر source یک event شناخته‌شده و بی‌خطر بساز که یک marker یکتا دارد، و بعد در Wazuh یا SO دنبال همان marker بگرد.
اگر marker رسید، کل خط لوله‌ی آن source سالم است : تولید، جمع‌آوری، انتقال، decode، rule، index و نمایش. یعنی همه‌ی hop‌های L1-02 بخش 3.2 در یک تست.

| ‏source | ‏canary | ‏rule در Wazuh یا SO |
|---|---|---|
| ‏Sysmon روی هر ویندوز | ‏`cmd.exe` با command line حاوی `L103-CANARY-<host>-<time>` | ‏101300 (این فصل) |
| ‏Security روی هر ویندوز | ‏logon ناموفق شبکه‌ای به خود host با حساب ناموجود `l103.canary` | ‏101301 (این فصل)، فرزند 60122 |
| SRV-LNX01 | ‏SSH به localhost با کاربر ناموجود `l103canary` | ‏101302 (این فصل)، فرزند 5710 |
| FW01 از LAN | اتصال از WS01 به 10.10.10.2 پورت 65001 | ‏101303 (این فصل)، فرزند 87701 |
| FW01 از attacker | اتصال از Kali به 10.10.10.2 پورت 65001 | 101230 (L1-02) |
| MikroTik | اتصال از Kali به 10.10.10.21 پورت 65001، و heartbeat هر 5 دقیقه | ‏101304 (این فصل) و 101260 (L1-02) |
| ‏SO، Suricata | ‏WS01 یک فایل متنی با `uid=0(root)` از Kali می‌گیرد | ‏ET/GPL ‏2100498 |
| ‏SO، east-west | ‏Kerberos ‏WS01 به DC01 | ‏Zeek، بدون rule |

چرا پورت 65001؟ چون هیچ سرویسی در lab روی آن نیست و هیچ ترافیک عادی‌ای به آن نمی‌رود. پس هر hit روی آن یا canary است یا چیزی که باید بررسی شود.

سکوت ابزار امنیتی برای مهاجم هم جذاب است.
مهاجمی که Sysmon را متوقف می‌کند، agent را می‌کشد یا audit policy را خاموش می‌کند، همان خرابی‌ای را می‌سازد که health check باید پیدا کند.
در ATT&CK v20.1 این رفتار زیر tactic ‏Defense Impairment ‏(TA0112) است. تکنیک اصلی T1685 ‏(Disable or Modify Tools) است، که بعد از تقسیم Defense Evasion در v19 جای T1562.001 قدیمی را گرفته. rule‌ها و کتاب‌های قدیمی هنوز T1562.001 می‌نویسند.
شماره‌ی sub-technique‌های T1685 را با اطمینان چک نکردم (بخش 10). در این فصل فقط شماره‌ی تکنیک اصلی را استفاده می‌کنم.
پس health check فقط ابزار نگهداری نیست. یک detection سطح پایین هم هست : سکوت ناگهانی یک source در lab آماده، اول باید به‌عنوان یک alert امنیتی دیده شود.

## 3. SOC in Action

این بخش lab را گام به گام می‌سازد.
هر گام سه جزء دارد : کار، تأیید، و چیزی که باید در as-built ثبت شود.
تا تأیید یک گام سبز نشده، به گام بعد نرو. خطای گام 2 در گام 11 خیلی گران‌تر پیدا می‌شود.

### 3.1 ترتیب ساخت و توپولوژی

```mermaid
flowchart TB
  S1["1. شبکه‌ی Proxmox<br/>vmbr0، vmbr1 OVS، vmbr2"] --> S2["2. FW01"]
  S2 --> S3["3. MikroTik CHR"]
  S3 --> S4["4. DC01 و دامنه"]
  S4 --> S5["5. WS01 و WS02"]
  S4 --> S6["6. SRV-LNX01"]
  S4 --> S7["7. Wazuh"]
  S7 --> S8["8. agent‌ها و group‌ها"]
  S8 --> S9["9. audit policy و Sysmon با GPO"]
  S7 --> S10["10. syslog از MikroTik و FW01"]
  S1 --> S11["11. Security Onion و mirror"]
  S3 --> S12["12. attacker و تست ایزوله"]
  S9 & S10 & S11 & S12 --> S13["13. health check با canary"]
  S13 --> S14["14. snapshot base_20261205"]
```

چرا DC01 قبل از Wazuh؟ چون Wazuh از DC01 ‏DNS و زمان می‌گیرد. اگر Wazuh را اول نصب کنی، certificate‌ها و timestamp‌های اولش با ساعتی ساخته می‌شوند که بعداً عوض می‌شود.
چرا agent‌ها به ترتیب DC01، WS01، SRV-LNX01، WS02؟ تا agent ID‌ها همان 001 تا 004 فصل‌های قبل شوند.

توپولوژی کامل این فصل همان نمودار بخش 2.3 است. همه‌ی ماشین‌ها در این فصل استفاده می‌شوند.

پنجره‌ی build : از گام 2 تا گام 11، rule «BUILD WINDOW» روی FW01 روشن است تا ویندوزها update و Linux‌ها بسته بگیرند. در گام 13 خاموش می‌شود و health check خاموش بودنش را چک می‌کند.

### 3.2 گام 1 : شبکه‌ی Proxmox

همه‌ی دستورهای این گام روی Proxmox host، در shell ‏root (کنسول یا SSH از شبکه‌ی خانه).
فرض این گام : Proxmox VE 9.3 نصب است، interface فیزیکی `eno1` به شبکه‌ی خانه وصل است، و host آدرس 192.168.50.10 دارد. نام interface را با `ip -br link` ببین.

اول Open vSwitch :

```bash
apt update && apt install -y openvswitch-switch
ovs-vsctl --version | head -n 1
```

بعد از `/etc/network/interfaces` نسخه‌ی پشتیبان بگیر و بلوک‌های vmbr1 و vmbr2 را از `L1-03-pve-network-interfaces.conf` اضافه کن.
خلاصه‌اش :

```text
auto vmbr1
iface vmbr1 inet manual
    ovs_type OVSBridge
    mtu 1500
#LAN corp.internal 10.10.10.0/24 - no host IP - mirrored to SO

auto vmbr2
iface vmbr2 inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0
#ATTACKER 10.10.99.0/24 - no physical port - no host IP
```

نکته‌ها :

- هیچ‌کدام `address` ندارند. یعنی host روی این دو شبکه وجود ندارد.
- ‏vmbr2 ‏`bridge-ports none` دارد. یعنی هیچ کارت فیزیکی‌ای به آن وصل نیست. فقط VM‌ها.
- ‏vmbr1 از نوع OVS است، چون mirror در گام 11 روی آن ساخته می‌شود.

اعمال و تأیید :

```bash
cp /etc/network/interfaces /etc/network/interfaces.bak-$(date +%F)
# ویرایش فایل، بعد :
ifreload -a
ip -br addr show | grep -E 'vmbr[0-2]'
ovs-vsctl show
```

خروجی مورد انتظار :

```text
vmbr0            UP             192.168.50.10/24 fe80::be24:11ff:fe0a:1c2e/64
vmbr1            UNKNOWN
vmbr2            UNKNOWN
```

```text
3b9f2c1e-7d44-4f6a-9a51-2c7d0e8b11aa
    Bridge vmbr1
        Port vmbr1
            Interface vmbr1
                type: internal
    ovs_version: "3.5.0"
```

- ‏vmbr0 تنها bridge با IP است.
- ‏vmbr1 و vmbr2 بدون IP. حالت `UNKNOWN` برای bridge بدون پورت فعال طبیعی است.
- نسخه‌ی ovs در خروجی ساختگی است. هر چیزی که مخزن Debian 13 بدهد قبول است.

یک کار دیگر در همین گام : chrony روی Proxmox host به‌عنوان سرور زمان برای DC01 (بخش 2.8).

```bash
echo 'allow 192.168.50.2/32' > /etc/chrony/conf.d/l103-lab.conf
systemctl restart chrony
chronyc tracking | grep -E 'Reference ID|System time|Leap status'
```

‏192.168.50.2 آدرس WAN ‏FW01 است. DC01 از پشت NAT ‏FW01 می‌آید، پس chrony فقط همین آدرس را می‌بیند.
‏`Leap status : Normal` یعنی خود host هم‌ساعت است.
اگر پوشه‌ی `conf.d` در chrony.conf ‏Proxmox ‏include نشده، خط `confdir /etc/chrony/conf.d` را چک کن.

ثبت در as-built : نام interface فیزیکی، نسخه‌ی Proxmox و OVS، hash فایل interfaces (`sha256sum /etc/network/interfaces`).

### 3.3 گام 2 : FW01 ‏(OPNsense)

ساخت VM روی Proxmox host :

```bash
qm create 100 --name FW01 --memory 2048 --cores 2 --cpu host \
  --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr1,firewall=0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:32 \
  --ide2 local:iso/OPNsense-26.7-dvd-amd64.iso,media=cdrom --ostype other --onboot 1
qm start 100
```

- ‏`net0` روی vmbr0 در FreeBSD ‏`vtnet0` می‌شود و `net1` روی vmbr1 ‏`vtnet1`. همان نام‌های L1-02.
- ‏`firewall=0` : firewall داخلی Proxmox روی NIC‌های LAN خاموش است. در گام 11 دلیلش را می‌بینی.
- نام فایل ISO را با آن‌چه دانلود کرده‌ای عوض کن. hash فایل را با صفحه‌ی دانلود OPNsense مقایسه کن.

در کنسول نصب : WAN را `vtnet0` و LAN را `vtnet1` انتخاب کن. بعد از نصب، از منوی کنسول گزینه‌ی «Set interface IP address» :

| ‏interface | آدرس | ‏DHCP server |
|---|---|---|
| LAN | ‏10.10.10.2/24، بدون gateway | خاموش. همه‌ی ماشین‌های lab ‏IP ثابت دارند |
| WAN | ‏192.168.50.2/24، gateway 192.168.50.1 (مثال) | – |

از مرورگر یک ماشین LAN (بعد از گام 4، یا موقتاً از یک VM روی vmbr1) به `https://10.10.10.2` برو.
تنظیم‌ها، به این ترتیب :

1. ‏System، Settings، General : Hostname ‏`FW01`، Domain ‏`corp.internal`، Timezone ‏`Etc/UTC`.
2. ‏Services، Unbound DNS : روی LAN گوش بدهد. ‏Access Lists فقط 10.10.10.0/24.
3. ‏Services، Network Time : سرور 10.10.10.10 (همان L1-02). تا DC01 آماده نشده، این سرور پاسخ نمی‌دهد و ساعت FW01 فعلاً از ساعت خودش است.
4. ‏Firewall، Aliases : یک alias از نوع Network به نام `RFC1918_HOME` با مقدار 192.168.50.0/24 (یا شبکه‌ی خانه‌ی تو)، و یک alias از نوع Host به نام `PVE_NTP` با مقدار 192.168.50.10.
5. ‏Firewall، Rules، LAN : rule پیش‌فرض «Default allow LAN to any» را غیرفعال کن و این‌ها را به همین ترتیب بساز :

| # | ‏action | مبدأ | مقصد | پورت | ‏log | توضیح |
|---|---|---|---|---|---|---|
| 1 | ‏pass | 10.10.10.10 | ‏PVE_NTP | ‏UDP 123 | خاموش | ‏L1-03 DC01 time source. تنها استثنای همیشگی |
| 2 | ‏pass | ‏LAN net | ‏This Firewall | ‏TCP/UDP 53، UDP 123 | خاموش | ‏DNS و NTP خود FW01 |
| 3 | ‏block | ‏LAN net | ‏RFC1918_HOME | ‏any | روشن | ‏L1-03 lab must not reach home network |
| 4 | ‏pass | ‏LAN net | ‏any | ‏any | روشن | ‏L1-03 BUILD WINDOW. بعد از گام 13 غیرفعال |

‏anti-lockout rule را نگه دار : دسترسی به GUI از LAN.
هر چیز دیگر به default deny می‌خورد و log می‌شود. این همان rule با tracker ‏`02f4bab031b57d1e30553ce08e0ec131` در L1-02 است. tracker در نصب تو عدد دیگری است؛ عدد L1-02 ساختگی است.

6. ‏System، Settings، Logging، Remote : دقیقاً جدول L1-02 بخش 3.6. ‏UDP، فقط filter، به 10.10.10.50:514، RFC5424 خاموش. این مقصد تا گام 7 جایی برای رسیدن ندارد، ولی تنظیمش الان ضرری ندارد.

نکته‌ی نسخه : در OPNsense 26.7، rule‌های firewall به صفحه‌ی جدید مبتنی بر MVC و API رفته‌اند (release notes ‏26.7). جای دقیق منوها ممکن است با فهرست بالا فرق کند. منطق همان است.
نکته‌ی دوم : outbound NAT در 26.7 به معماری Source NAT منتقل شده. حالت خودکار پیش‌فرض برای LAN net کافی است. بعد از نصب در بخش NAT ببین که 10.10.10.0/24 در فهرست هست.

تأیید (بعد از گام 4، روی DC01 در PowerShell) :

```powershell
Resolve-DnsName www.debian.org -Server 10.10.10.2 -Type A | Select-Object -First 1 Name, IPAddress
Test-NetConnection 10.10.10.2 -Port 53
```

اولی باید یک آدرس عمومی بدهد. دومی `TcpTestSucceeded : True`.
و از FW01 (Interfaces، Diagnostics، Ping) : ping به 10.10.99.5 باید شکست بخورد، چون FW01 به attacker segment ‏route ندارد. این یک تست منفی است و باید ثبت شود.

ثبت در as-built : نسخه‌ی OPNsense، شماره‌ی rule‌ها و وضعیتشان، export ‏config ‏(System، Configuration، Backups) با hash.
نکته‌ی محرمانگی : فایل config ‏OPNsense hash ‏password‌ها و کلیدها را دارد. در پوشه‌ی پروژه با دسترسی محدود نگه دار.

### 3.4 گام 3 : MikroTik CHR

‏CHR یعنی Cloud Hosted Router، همان RouterOS برای VM.
‏image آن را از صفحه‌ی دانلود MikroTik بگیر (فایل raw) و روی Proxmox وارد کن :

```bash
qm create 101 --name MikroTik --memory 256 --cores 1 \
  --net0 virtio,bridge=vmbr1,firewall=0,link_down=1 \
  --net1 virtio,bridge=vmbr1,firewall=0 \
  --net2 virtio,bridge=vmbr2,firewall=0 \
  --scsihw virtio-scsi-single --ostype l26 --onboot 1
qm importdisk 101 /root/chr-7.x.img local-lvm
qm set 101 --scsi0 local-lvm:vm-101-disk-0 --boot order=scsi0
qm start 101
```

- ‏`net0` به ether1 می‌رسد و عمداً `link_down=1` است. فقط برای این‌که نام‌های ether2 و ether3 با فصل‌های قبل یکی شوند.
- ‏`net1` ← ether2 ← LAN، و `net2` ← ether3 ← attacker. ترتیب نام‌گذاری در RouterOS را با MAC تأیید کن : `/interface ethernet print` در RouterOS و `qm config 101 | grep net` روی Proxmox.
- نام فایل image و نسخه‌ی آن را با فایلی که دانلود کرده‌ای عوض کن.

‏license : ‏CHR بدون license رایگان است ولی سرعت ارسال هر interface را به 1 Mbit/s محدود می‌کند (مستندات licensing ‏CHR در help.mikrotik.com).
برای syslog و scan کافی است. برای انتقال فایل بزرگ از attacker، یا PCAP‌های سنگین BASE-05، کند است.
راه‌حل : trial ‏60 روزه‌ی سطح P1 با حساب MikroTik.com، با `/system license renew`. طبق مستندات، بعد از اعمال trial یا license دوباره renew نزن.
اگر یک MikroTik فیزیکی داری، می‌توانی به‌جای CHR آن را با دو NIC جدا به vmbr1 و vmbr2 وصل کنی. این فصل CHR را فرض می‌کند.

در کنسول CHR (کاربر `admin` بدون password؛ اولین کار password گذاشتن است) فایل `L1-03-mikrotik-lab-base.rsc` را اجرا کن، و بعد از آن فایل L1-02 را :

```text
/import file-name=L1-03-mikrotik-lab-base.rsc
/import file-name=L1-02-mikrotik-logging.rsc
```

فایل L1-03 این کارها را می‌کند :

| بخش | چه | چرا |
|---|---|---|
| ‏interface و IP | ‏ether2 ‏10.10.10.1/24، ether3 ‏10.10.99.1/24، ether1 غیرفعال | آدرس‌دهی استاندارد |
| ‏route | پیش‌فرض به 10.10.10.2 | اینترنت فقط از FW01 |
| ‏service | ‏telnet، ftp، www، api خاموش. ‏winbox فقط از LAN. ‏ssh از LAN و attacker | سطح حمله‌ی router کم شود. ssh از attacker فقط برای تمرین L1-02 |
| ‏forward | ‏attacker فقط به 10.10.10.0/24، به‌جز 10.10.10.50 و 10.10.10.60. هر چیز دیگر drop و log | ایزوله، و حفاظت از ابزار SOC |
| ‏hairpin | ‏ether2 به ether2 مجاز | مسیر اینترنت host‌ها از FW01 |
| ‏input | فقط ICMP، LAN، و ssh از attacker | – |

سه پیامد hairpin که در بخش 2.3 گفتم :

- ‏MikroTik فقط یک جهت جریان را می‌بیند (رفت). برگشت از FW01 مستقیم به host می‌رود. پس conntrack ‏MikroTik آن جریان را ناقص می‌بیند. rule ‏hairpin عمداً شرط `connection-state` ندارد.
- ‏RouterOS به‌طور پیش‌فرض ICMP redirect می‌فرستد. Windows ممکن است redirect را بپذیرد و برای مقصدهای اینترنت مستقیم سراغ FW01 برود. در lab مشکلی نیست، ولی اگر در PCAP ‏ICMP type 5 دیدی، تعجب نکن.
- ‏log ‏`ATK-SEG` ‏L1-02 فقط `in:ether3 out:ether2` را log می‌کند. hairpin را log نمی‌کند. خوب است، وگرنه هر update ویندوز یک سطر می‌شد.

تأیید روی MikroTik :

```text
/ip address print
/ip route print where dst-address=0.0.0.0/0
/ip firewall filter print stats where comment~"L1-0"
/ping 10.10.10.2 count=3
```

خروجی دوم باید یک route فعال با gateway ‏10.10.10.2 نشان بدهد.
در خروجی سوم، rule‌های L1-02 و L1-03 هر دو دیده شوند. rule ‏`ATK-SEG` ‏L1-02 باید اول باشد، چون با `place-before=0` وارد شده و قبل از accept و drop‌های L1-03 قرار می‌گیرد.

ثبت در as-built : نسخه‌ی RouterOS (`/system resource print`)، سطح license (`/system license print`)، و export ‏config :

```text
/export file=mikrotik-asbuilt-20261205
```

‏export در RouterOS 7 بدون `show-sensitive` ‏password‌ها و کلیدها را بیرون نمی‌دهد. با این حال فایل را مثل evidence نگه دار.

### 3.5 گام 4 : DC01 و دامنه‌ی corp.internal

‏VM ‏DC01 را با Windows Server 2022 (Desktop Experience) بساز :

```bash
qm create 110 --name DC01 --memory 4096 --cores 2 --cpu host --machine q35 --bios ovmf \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=1 --tpmstate0 local-lvm:1,version=v2.0 \
  --net0 virtio,bridge=vmbr1,firewall=0 --scsihw virtio-scsi-single --scsi0 local-lvm:60 \
  --ide2 local:iso/WS2022-eval.iso,media=cdrom --ide0 local:iso/virtio-win.iso,media=cdrom \
  --ostype win11 --agent enabled=1 --onboot 1
qm config 110 | grep -E 'vmgenid|net0'
```

- ‏`vmgenid` باید در خروجی باشد. این همان VM-GenerationID بخش 2.9 است. اگر نیست : `qm set 110 --vmgenid 1`.
- درایور virtio برای دیسک و کارت شبکه از ISO ‏virtio-win می‌آید. موقع نصب، «Load driver» را بزن.
- ‏`--agent enabled=1` فقط وقتی کار می‌کند که QEMU guest agent را از همان ISO نصب کنی.
- ‏`--ostype win11` برای Server 2022 هم انتخاب درستی است؛ Proxmox نوع جداگانه برای Server 2022 ندارد. این را از حافظه می‌گویم (بخش 10).

بعد از نصب ویندوز، در PowerShell با دسترسی admin، فایل `L1-03-New-LabDomain.ps1` را در سه فاز اجرا کن :

```powershell
# فاز 1 : IP، نام، نقش. بعد reboot
.\L1-03-New-LabDomain.ps1 -Phase Prepare
# فاز 2 : ساخت forest. password حالت DSRM را می‌پرسد. بعد reboot
.\L1-03-New-LabDomain.ps1 -Phase Promote
# فاز 3 : DNS، OU، گروه، کاربر، زمان. password هر کاربر را می‌پرسد
.\L1-03-New-LabDomain.ps1 -Phase Configure
```

فاز Configure این‌ها را می‌سازد :

| نوع | نام | چرا |
|---|---|---|
| ‏OU | `Workstations` | ‏GPO‌های BASE-01 و Sysmon به آن link می‌شوند |
| ‏OU | `Servers` | برای سرورهای عضو بعدی |
| ‏OU | `CorpUsers`، `AdminAccounts`، `Groups` | جدا کردن کاربر عادی و admin. پایه‌ی tiering در BASE-03 |
| کاربر | `m.ahmadi` | کاربر WS01 (BASE-01) |
| کاربر | `s.rahimi` | کاربر WS02 (BASE-04، BASE-05) |
| کاربر | `it.admin`، عضو `WS-LocalAdmins` | ‏admin ایستگاه‌ها (BASE-01) |
| کاربر | `t0.admin`، عضو Domain Admins | ‏admin دامنه برای کار روزمره‌ی lab. حساب Administrator داخلی فقط برای اضطرار |
| گروه | `WS-LocalAdmins` | در گام 5 به Administrators محلی WS01 و WS02 اضافه می‌شود |
| ‏DNS | ‏forwarder ‏10.10.10.2، zone معکوس 10.10.10.0/24، رکورد A برای fw01، mikrotik، srv-lnx01، wazuh، so01 | بخش 2.8 |
| زمان | ‏`w32tm` با peer ‏192.168.50.10 و `reliable:yes` | بخش 2.8 |

حساب‌های BASE-03 (`svc-sql`، `svc-legacy`) و BASE-04 (کاربرهای spray) را این‌جا نساز. اسکریپت‌های همان فصل‌ها آن‌ها را می‌سازند و پاک می‌کنند. اگر s.rahimi از قبل باشد، اسکریپت BASE-04 فقط «exists» می‌گوید.

تأیید روی DC01 :

```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator
Get-ADOrganizationalUnit -Filter * | Select-Object -ExpandProperty DistinguishedName
dcdiag /test:advertising /test:services /test:fsmocheck /q
w32tm /query /status
Resolve-DnsName wazuh.corp.internal
```

خروجی نمونه :

```text
DNSRoot       NetBIOSName DomainMode           PDCEmulator
-------       ----------- ----------           -----------
corp.internal CORP        Windows2016Domain    DC01.corp.internal
```

```text
Leap Indicator: 0(no warning)
Stratum: 4 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Last Successful Sync Time: 12/4/2026 9:42:17 AM
Source: 192.168.50.10,0x8
Poll Interval: 10 (1024s)
```

- ‏`DomainMode : Windows2016Domain` : بالاترین سطح عملکردی برای Server 2022. Server 2025 سطح جدیدتری دارد که این lab لازمش ندارد.
- ‏`dcdiag /q` فقط خطا را چاپ می‌کند. خروجی خالی یعنی سالم.
- ‏`Source: 192.168.50.10,0x8` یعنی DC01 از Proxmox host می‌گیرد. اگر `Local CMOS Clock` دیدی، rule شماره‌ی 1 روی FW01 یا `allow` در chrony را چک کن.
- ‏`Stratum` به منبع Proxmox host بستگی دارد. عدد بالا ساختگی است.
- زمان‌ها در خروجی `w32tm` به وقت محلی ویندوز است. DC01 روی UTC تنظیم شده (فاز Prepare)، پس 9:42 همان 09:42Z است.

‏audit policy روی DC : اسکریپت `BASE-03/BASE-03-Set-DCAuditPolicy.ps1` را همین حالا روی DC01 اجرا کن. GPO ‏BASE-01 فقط به OU ‏Workstations ‏link است و DC را پوشش نمی‌دهد.

ثبت در as-built : نسخه و build ویندوز (`Get-ComputerInfo -Property OsName, OsBuildNumber`)، تاریخ انقضای evaluation (`slmgr /dlv`)، OU‌ها، حساب‌ها بدون password، تنظیم زمان.

### 3.6 گام 5 : WS01 و WS02

هر دو با Windows 11 24H2 Enterprise ‏evaluation. همان دستور qm گام قبل، با ID ‏121 و 122 و دیسک 64 GB.
‏Windows 11 به TPM 2.0 و Secure Boot نیاز دارد؛ `--tpmstate0` و `--efidisk0` با `pre-enrolled-keys=1` همین را می‌دهند.

روی هر کدام، در PowerShell با دسترسی admin محلی :

```powershell
# WS01
.\L1-03-Join-LabWorkstation.ps1 -Name WS01 -IPAddress 10.10.10.21
# WS02
.\L1-03-Join-LabWorkstation.ps1 -Name WS02 -IPAddress 10.10.10.22
```

اسکریپت IP ثابت با gateway ‏10.10.10.1 و DNS ‏10.10.10.10 می‌گذارد، time zone را UTC می‌کند، اتصال به DC01 را تست می‌کند، و با `Add-Computer -NewName -OUPath "OU=Workstations,DC=corp,DC=internal"` به دامنه وصل می‌شود.
‏`-OUPath` مهم‌ترین پارامتر این گام است. بدون آن، کامپیوتر در container ‏`CN=Computers` می‌رود و هیچ GPO ای که به OU ‏Workstations ‏link است رویش اعمال نمی‌شود. container‌ها GPO ‏link نمی‌پذیرند.

بعد از reboot، با یک حساب دامنه که admin محلی است (مثلاً t0.admin) :

```powershell
.\L1-03-Join-LabWorkstation.ps1 -Name WS01 -PostJoin
```

‏PostJoin گروه `CORP\WS-LocalAdmins` را به Administrators محلی اضافه می‌کند و نتیجه را نشان می‌دهد.

تأیید روی DC01 :

```powershell
Get-ADComputer -Filter 'Name -like "WS0*"' | Select-Object Name, DistinguishedName
```

```text
Name DistinguishedName
---- -----------------
WS01 CN=WS01,OU=Workstations,DC=corp,DC=internal
WS02 CN=WS02,OU=Workstations,DC=corp,DC=internal
```

اگر یکی در `CN=Computers` است، الان جابه‌جا کن : `Get-ADComputer WS02 | Move-ADObject -TargetPath 'OU=Workstations,DC=corp,DC=internal'`، و روی خود ماشین `gpupdate /force` و reboot.
در سناریوی بخش 4 دقیقاً همین خطا را پیدا می‌کنیم، چون کسی این جدول را نگاه نکرده بود.

تأیید روی WS01 :

```powershell
nltest /sc_verify:corp.internal
w32tm /query /source
```

‏`nltest` باید `Trusted DC Connection Status Status = 0 0x0 NERR_Success` بدهد. یعنی secure channel با DC سالم است.
‏`w32tm /query /source` باید `DC01.corp.internal` بدهد.

### 3.7 گام 6 : SRV-LNX01

‏BASE-02 این ماشین را تعریف کرده : Ubuntu Server 24.04، hostname ‏`srv-lnx01`، آدرس 10.10.10.30.
این‌جا فقط شبکه، DNS و زمان را مطابق lab می‌کنیم. auditd و agent در BASE-02 و گام 8.

روی SRV-LNX01، با root :

```bash
cat > /etc/netplan/60-l103-lab.yaml <<'NETPLAN'
network:
  version: 2
  ethernets:
    ens18:
      dhcp4: false
      addresses: [10.10.10.30/24]
      routes:
        - to: default
          via: 10.10.10.1
      nameservers:
        addresses: [10.10.10.10]
        search: [corp.internal]
NETPLAN
chmod 600 /etc/netplan/60-l103-lab.yaml
netplan apply
hostnamectl set-hostname srv-lnx01
timedatectl set-timezone UTC
sed -i 's/^pool /#pool /; s/^server /#server /' /etc/chrony/chrony.conf
echo 'server 10.10.10.10 iburst' > /etc/chrony/sources.d/l103-dc01.sources
systemctl restart chrony
```

- ‏`ens18` نام رایج NIC ‏virtio در Proxmox است. با `ip -br link` چک کن.
- اگر installer یک فایل netplan دیگر با DHCP ساخته (معمولاً `50-cloud-init.yaml`)، آن را بردار، وگرنه دو تنظیم با هم ادغام می‌شوند.
- فایل netplan با دسترسی 600، وگرنه netplan هشدار permission می‌دهد.
- ‏chrony روی Ubuntu 24.04 پیش‌فرض از pool‌های Ubuntu می‌گیرد. خط‌های pool را خاموش کرده‌ایم و DC01 را تنها منبع گذاشته‌ایم. اگر `sourcedir /etc/chrony/sources.d` در chrony.conf نیست، اضافه‌اش کن.

تأیید :

```bash
resolvectl query dc01.corp.internal
chronyc sources | tail -n 2
ip route | head -n 1
```

‏`chronyc sources` باید `^* 10.10.10.10` نشان دهد. علامت `*` یعنی منبع انتخاب‌شده.
‏DC01 به کلاینت‌های غیر دامنه هم NTP می‌دهد، چون PDC emulator با `reliable:yes` سرویس NtpServer را فعال دارد. اگر chrony ‏`^?` نشان داد، روی DC01 ‏`w32tm /query /configuration` و بخش NtpServer را ببین، و پورت UDP 123 در firewall ویندوز DC01.

### 3.8 گام 7 : Wazuh ‏all-in-one

‏VM ‏150 با Ubuntu Server 24.04، hostname ‏`wazuh`، آدرس 10.10.10.50، همان netplan و chrony گام قبل با آدرس خودش.
نام `wazuh` عمداً همان چیزی است که در alert‌های L1-02 در `manager.name` دیدی.

دیسک : quickstart ‏4.14 برای 1 تا 25 agent، 4 vCPU، 8 GiB RAM و 50 GB برای 90 روز می‌دهد.
‏lab ما با archives گاه‌به‌گاه و تمرین‌های سنگین بیشتر می‌خورد. 150 GB انتخاب این فصل است تا به flood stage نرسی.

نصب، روی wazuh با root :

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
less wazuh-install.sh        # قبل از اجرای هر اسکریپت دانلودی، بخوان
bash ./wazuh-install.sh -a
```

- ‏`-a` یعنی all-in-one : indexer، server و dashboard روی همین ماشین.
- در پایان، assistant ‏password کاربر `admin` را یک بار چاپ می‌کند. همه‌ی password‌ها در `wazuh-install-files.tar` هم هست.

```bash
tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | less
```

این فایل را به password manager منتقل کن و فایل tar را از ماشین بیرون ببر یا رمزگذاری کن.
نکته‌ی محرمانگی : این tar همه‌ی password‌های داخلی indexer و API را دارد. هر کس آن را بگیرد، کل SIEM را دارد.

جلوگیری از upgrade ناخواسته، طبق توصیه‌ی مستندات Wazuh :

```bash
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
apt update
```

یک `apt upgrade` بی‌دقت می‌تواند manager را بالا ببرد و agent‌ها و indexer را عقب بگذارد. upgrade ‏Wazuh یک پروژه‌ی برنامه‌ریزی‌شده است، نه بخشی از patch روزانه.

‏firewall خود manager :

```bash
ufw default deny incoming
ufw allow from 10.10.10.0/24 to any port 22 proto tcp comment 'admin ssh from LAN'
ufw allow from 10.10.10.0/24 to any port 1514 proto tcp comment 'agents'
ufw allow from 10.10.10.0/24 to any port 1515 proto tcp comment 'enrollment'
ufw allow from 10.10.10.0/24 to any port 443 proto tcp comment 'dashboard'
ufw allow from 10.10.10.0/24 to any port 55000 proto tcp comment 'API'
ufw allow from 10.10.10.30 to any port 9200 proto tcp comment 'indexer for L1-02 and L1-03 scripts'
ufw allow from 10.10.10.1 to any port 514 proto udp comment 'MikroTik syslog'
ufw allow from 10.10.10.2 to any port 514 proto udp comment 'FW01 syslog'
ufw enable
ufw status numbered
```

‏attacker segment از قبل روی MikroTik از wazuh جدا شده. این firewall لایه‌ی دوم است، اگر روزی rule ‏MikroTik عوض شد.

‏enrollment با password (افزوده، بخش 10) :
در Wazuh 4.x ‏enrollment روی 1515 به‌طور پیش‌فرض بدون password است. یعنی هر ماشینی در LAN، از جمله مهاجم، می‌تواند خودش را agent ثبت کند و event جعلی بفرستد.

```bash
openssl rand -base64 24 > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass
```

و در `/var/ossec/etc/ossec.conf`، داخل بلوک `<auth>` : `<use_password>yes</use_password>`. بعد :

```bash
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

تأیید :

```bash
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
/var/ossec/bin/wazuh-control info | grep -E 'WAZUH_VERSION|WAZUH_TYPE'
ss -tlnp | grep -E ':(443|1514|1515|9200|55000) '
filebeat test output | tail -n 3
```

خروجی نمونه :

```text
active
active
active
active
WAZUH_VERSION="v4.14.11"
WAZUH_TYPE="server"
LISTEN 0 4096   0.0.0.0:443    0.0.0.0:*  users:(("node",pid=1934,fd=19))
LISTEN 0 128    0.0.0.0:1514   0.0.0.0:*  users:(("wazuh-remoted",pid=2214,fd=4))
LISTEN 0 128    0.0.0.0:1515   0.0.0.0:*  users:(("wazuh-authd",pid=2188,fd=3))
LISTEN 0 4096   *:9200         *:*        users:(("java",pid=1102,fd=611))
LISTEN 0 128    0.0.0.0:55000  0.0.0.0:*  users:(("python3",pid=2391,fd=50))
  talk to server... OK
  version: 7.10.2
```

- چهار سرویس active.
- ‏1514 ‏remoted، 1515 ‏authd، 9200 indexer، 55000 API، 443 dashboard.
- ‏`filebeat test output` باید با `OK` تمام شود. اگر نه، alert‌ها روی دیسک manager می‌مانند و dashboard خالی است (L1-02 hop 8).
- عدد 7.10.2 در خط آخر نسخه‌ای است که indexer به filebeat اعلام می‌کند. عدد دقیق را از خروجی خودت بنویس.

بعد، بخش 3.3 فصل L1-02 را کامل اجرا کن : بلوک syslog در ossec.conf، decoder و rule‌های L1-02. همین حالا rule‌های این فصل را هم نصب کن :

```bash
cp /root/L1-03/L1-03-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L1-03-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/L1-03-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

‏rule‌های این فصل در بازه‌ی 101300 تا 101399 هستند، همان قرار L1-02 برای زیربازه‌ی هر فصل.

ثبت در as-built : خروجی `wazuh-control info`، نسخه‌ی indexer و dashboard (`dpkg -l | grep -E 'wazuh-(indexer|dashboard)'`)، محل نگهداری password‌ها (نه خود password)، و hash فایل ossec.conf.

### 3.9 گام 8 : agent‌ها و group‌ها

اول group‌ها، روی wazuh با root :

```bash
bash /root/L1-03/L1-03-wazuh-groups.sh /root
```

آرگومان، پوشه‌ای است که پوشه‌های BASE-01، BASE-02 و BASE-03 در آن کپی شده‌اند.
اسکریپت سه group می‌سازد و agent.conf هر کدام را از فایل‌های فصل‌های قبل پر می‌کند :

| ‏group | ‏agent.conf از | اعضا |
|---|---|---|
| `windows` | `BASE-01/BASE-01-wazuh-agent-windows-channels.xml` | DC01، WS01، WS02 |
| `domain_controllers` | `BASE-03/BASE-03-wazuh-agent-dc.xml` | DC01 |
| `linux` | `BASE-02/BASE-02-wazuh-agent-linux.xml` | SRV-LNX01 |

‏L1-02 گفت فایل BASE-01 در group ‏`windows` است، نه `default`. این‌جا همین را رسمی می‌کنیم.
اسکریپت هر agent.conf را با `verify-agent-conf` چک می‌کند. اگر خطا داد، فایل نصب نمی‌شود و هیچ agent ای config نیمه‌کاره نمی‌گیرد.

بعد agent‌ها، به همین ترتیب تا ID‌ها درست شوند.

روی DC01، WS01 و WS02، در PowerShell با دسترسی admin :

```powershell
# DC01
.\L1-03-Install-WazuhAgent.ps1 -MsiPath C:\Tools\wazuh-agent-4.14.11-1.msi -Groups 'windows,domain_controllers'
# WS01، و بعد از SRV-LNX01 روی WS02
.\L1-03-Install-WazuhAgent.ps1 -MsiPath C:\Tools\wazuh-agent-4.14.11-1.msi -Groups 'windows'
```

اسکریپت password ‏enrollment را می‌پرسد و در عمل این را اجرا می‌کند :

```powershell
msiexec.exe /i C:\Tools\wazuh-agent-4.14.11-1.msi /q /l*v C:\Tools\wazuh-agent-install.log `
  WAZUH_MANAGER="10.10.10.50" WAZUH_AGENT_NAME="WS01" WAZUH_AGENT_GROUP="windows" `
  WAZUH_REGISTRATION_PASSWORD="<asked at run time>"
NET START WazuhSvc
```

- ‏`WAZUH_AGENT_GROUP` : group باید از قبل روی manager باشد. چند group با کاما.
- ‏`WAZUH_AGENT_NAME` : اگر ندهی، نام کامپیوتر می‌شود. صریح بده تا با جدول دارایی یکی باشد.
- ‏`/l*v` : لاگ کامل نصب. وقتی MSI بی‌صدا شکست می‌خورد، تنها سرنخ همین است.
- ‏MSI را از `packages.wazuh.com/4.x/windows/` بگیر. نسخه‌ی agent نباید از manager جدیدتر باشد.
- نکته‌ی محرمانگی : password ‏enrollment در لاگ verbose ‏MSI ممکن است نوشته شود. اسکریپت بعد از نصب آن لاگ را برای این رشته جست‌وجو می‌کند و هشدار می‌دهد. رفتار دقیق MSI ‏Wazuh را در این مورد نمی‌دانم (بخش 10).

روی SRV-LNX01، بعد از DC01 و WS01 :

```bash
set +o history
read -rs WAZUH_REG_PASS && export WAZUH_REG_PASS
bash L1-03-install-wazuh-agent-linux.sh 4.14.11-1
set -o history
```

اسکریپت مخزن رسمی Wazuh را با کلید GPG اضافه می‌کند، بسته را با `WAZUH_MANAGER`، `WAZUH_AGENT_NAME=SRV-LNX01`، `WAZUH_AGENT_GROUP=linux` و password نصب می‌کند، و مخزن را مثل manager غیرفعال می‌کند.
بعد کارهای مخصوص BASE-02 را انجام بده (بالای فایل `BASE-02-wazuh-agent-linux.xml` : `logcollector.remote_commands=1` و اسکریپت proc-triage).

تأیید روی wazuh :

```bash
/var/ossec/bin/agent_control -l
for i in 001 002 003 004; do /var/ossec/bin/agent_groups -s -i $i -q; done
```

```text
Wazuh agent_control. List of available agents:
   ID: 000, Name: wazuh (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: DC01, IP: any, Active
   ID: 002, Name: WS01, IP: any, Active
   ID: 003, Name: SRV-LNX01, IP: any, Active
   ID: 004, Name: WS02, IP: any, Active

windows,domain_controllers
windows
linux
windows
```

- چهار agent با همان ID‌های فصل‌های قبل.
- ‏`IP: any` پیش‌فرض enrollment در 4.x است و یعنی agent از هر IP پذیرفته می‌شود. در lab با IP ثابت قابل قبول است.
- شکل دقیق خروجی `agent_groups -q` را از حافظه نوشته‌ام (بخش 10).

اگر ترتیب را اشتباه رفتی و ID‌ها جابه‌جا شدند : ID حذف‌شده دوباره استفاده نمی‌شود. برای برگشتن به 001 تا 004 باید از snapshot قبل از این گام شروع کنی. پس قبل از گام 8 یک snapshot از wazuh بگیر : `qm snapshot 150 pre_agents_20261205`.

### 3.10 گام 9 : audit policy و Sysmon با GPO

#### Audit policy

‏GPO ‏`BASE01-Audit-Baseline` را دقیقاً مثل BASE-01 بخش 3.3 روی DC01 بساز و به `OU=Workstations` ‏link کن.
آن GPO این‌ها را دارد : command line در 4688، script block logging، Security log ‏512 MB، و advanced audit policy از GPMC.
روی DC01، BASE-03 audit را تنظیم کرده (گام 4).

تأیید روی WS01 :

```powershell
gpresult /scope computer /r | Select-String -Pattern 'BASE01|L1-03'
auditpol /get /subcategory:"Process Creation","Logon"
```

#### Sysmon

روی DC01، با t0.admin، فایل‌ها را آماده کن :

- ‏`Sysmon64.exe` از Sysmon.zip رسمی Sysinternals. signature را مثل BASE-01 چک کن.
- ‏`sysmonconfig.xml` از Releases ‏sysmon-modular، همان فایل BASE-01.
- ‏`L1-03-Install-SysmonStartup.ps1` از همین پوشه.

همه را در `C:\Tools\L1-03\Sysmon\` بگذار و اجرا کن :

```powershell
.\L1-03-New-SysmonGpo.ps1 -SourceDir C:\Tools\L1-03\Sysmon
```

اسکریپت :

1. پوشه‌ی `C:\Deploy\Sysmon` و share مخفی `Deploy$` را می‌سازد. share : Authenticated Users فقط Read. NTFS : Authenticated Users فقط Read and Execute، Domain Admins و SYSTEM ‏Full. وراثت قطع می‌شود تا Users محلی حق نوشتن نداشته باشند.
2. سه فایل را کپی می‌کند و hash ‏SHA256 هر کدام را در `C:\Deploy\Sysmon\manifest.sha256` می‌نویسد.
3. ‏GPO ‏`L1-03-Sysmon-Deploy` را می‌سازد و به `OU=Workstations` و `OU=Domain Controllers` ‏link می‌کند.
4. در همان GPO سیاست «Always wait for the network at computer startup and logon» را روشن می‌کند. بدون آن، startup script ممکن است قبل از آماده شدن شبکه اجرا شود و share را نبیند.
5. ‏ACL واقعی share و پوشه را چاپ می‌کند تا ببینی.

‏startup script را با GroupPolicy module نمی‌شود ثبت کرد. این کار دستی در GPMC است :

1. ‏`gpmc.msc`، GPO ‏`L1-03-Sysmon-Deploy`، Edit.
2. ‏`Computer Configuration > Policies > Windows Settings > Scripts (Startup/Shutdown) > Startup`.
3. تب **Scripts** (نه تب PowerShell Scripts)، Add :
   - ‏Script Name : `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
   - ‏Script Parameters : `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\DC01.corp.internal\Deploy$\Sysmon\L1-03-Install-SysmonStartup.ps1`

چرا تب Scripts و نه PowerShell Scripts؟
تب PowerShell Scripts اسکریپت را با execution policy خود ماشین اجرا می‌کند. یک اسکریپت بدون امضا از UNC با RemoteSigned یا Restricted اجرا نمی‌شود و بی‌صدا شکست می‌خورد.
با powershell.exe و `-ExecutionPolicy Bypass` این وابستگی حذف می‌شود. امنیت این روش از ACL ‏share می‌آید، نه از execution policy، که Microsoft خودش آن را مرز امنیتی نمی‌داند.

‏GPO را روی هر host با reboot اعمال کن. `gpupdate /force` ‏startup script را اجرا نمی‌کند؛ فقط در boot بعدی.

```powershell
# WS01 و WS02
gpupdate /force
Restart-Computer
```

برای DC01 هم یک reboot لازم است.

اسکریپت startup چه می‌کند؟

```mermaid
flowchart TB
  A["boot، حساب SYSTEM"] --> B{"share قابل دسترس و hash‌ها با manifest یکی؟"}
  B -->|نه| F["event 101 : FAIL<br/>هیچ تغییری نده"]
  B -->|بله| C{"Sysmon64 نصب است؟"}
  C -->|نه| I["Sysmon64.exe -accepteula -i config<br/>INSTALLED"]
  C -->|بله| D{"hash config با marker محلی یکی است؟"}
  D -->|نه| U["Sysmon64.exe -c config<br/>CONFIG UPDATED"]
  D -->|بله| N["UNCHANGED"]
  I & U & N --> V{"سرویس Sysmon64 Running؟"}
  V -->|نه| F
  V -->|بله| M["marker محلی، event 100"]
```

- اگر hash یک فایل روی share با manifest نخواند، اسکریپت هیچ کاری نمی‌کند و FAIL می‌نویسد. این کنترل تغییر تصادفی یا نیمه‌کاره را می‌گیرد. کسی که هم فایل و هم manifest را عوض کند از آن رد می‌شود؛ پس جای ACL درست را نمی‌گیرد.
- ‏event‌ها در Application با source ‏`L103SysmonDeploy` و ID ‏100 یا 101 نوشته می‌شوند. ‏eventcreate برای ID فقط 1 تا 1000 را می‌پذیرد.
- اگر Sysmon داخلی ویندوز فعال باشد، اسکریپت متوقف می‌شود، مثل BASE-01.
- اگر Sysmon نصب است ولی نسخه‌ی binary روی share جدیدتر است، اسکریپت فقط هشدار می‌دهد. upgrade نسخه‌ی Sysmon را عمداً خودکار نکرده‌ام : یک uninstall ناموفق یعنی host بدون Sysmon.

تأیید روی WS01 بعد از reboot :

```powershell
Get-Service Sysmon64, SysmonDrv | Format-Table Name, Status, StartType
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='L103SysmonDeploy'} -MaxEvents 2 |
  Format-List TimeCreated, Id, Message
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 3 |
  Select-Object TimeCreated, Id
```

خروجی نمونه :

```text
TimeCreated : 12/5/2026 10:07:12 AM
Id          : 100
Message     : L1-03 Sysmon deploy on WS01: INSTALLED Sysmon 15.21, config sha256 9F2C...41AB
```

- ساعت به وقت محلی ویندوز است، که در این lab UTC است.
- ‏hash کوتاه‌شده است. اسکریپت hash کامل را می‌نویسد. آن را با `manifest.sha256` روی share مقایسه کن.

در Wazuh، Threat Hunting، بازه‌ی 1 ساعت :

```text
rule.groups:sysmon and agent.name:WS01
```

این تأیید را برای WS02 و DC01 هم تکرار کن. در نمونه‌ی این فصل، این تکرار برای WS02 انجام نشد؛ نتیجه‌اش را در بخش 3.14 و 4 می‌بینی.

اگر Sysmon روی host هست ولی این query خالی است، مشکل در agent.conf گروه `windows` است، نه در Sysmon. این همان قدم 2 ‏L1-02 بخش 3.9 است.

### 3.11 گام 10 : syslog از MikroTik و FW01

این گام کامل در L1-02 آمده. این‌جا فقط چک‌لیست تأیید است، روی wazuh با root :

```bash
ss -ulnp | grep ':514 '
tcpdump -ni any -c 4 'udp port 514 and (host 10.10.10.1 or host 10.10.10.2)'
bash /root/L1-02/L1-02-pipeline-check.sh 10.10.10.1
```

‏heartbeat ‏MikroTik باید هر 5 دقیقه بیاید. در Threat Hunting :

```text
rule.id:101260 and data.hb_source:MikroTik
```

‏FW01 تا وقتی چیزی block نشود، log نمی‌فرستد. پس سکوت FW01 در این لحظه طبیعی است. ‏canary گام 13 آن را ثابت می‌کند.

### 3.12 گام 11 : Security Onion 2.4 و mirror

#### تصمیم نسخه

‏Security Onion 2.4 در 1 اکتبر 2026 به End Of Life رسید (وبلاگ Security Onion و صفحه‌ی EOL مستندات). خط فعلی 3.x است.
یعنی 2.4 دیگر به‌روزرسانی امنیتی نمی‌گیرد.
تصمیم این فصل : baseline پروژه 2.4 است و همان می‌ماند. آخرین نسخه‌ی 2.4 که پیدا کردم 2.4.211 است، با یک hotfix در آوریل 2026.
چرا با وجود EOL؟ چون این sensor داخل lab ایزوله است، به اینترنت راه ندارد، و دستور پروژه baseline را ثابت نگه می‌دارد تا خودت تصمیم بگیری.
پیامد : هرگز این نسخه را برای مشتری پیشنهاد نکن. برای مشتری فقط نسخه‌ی پشتیبانی‌شده. در بخش 10 آمده چه چیزی در 3.x فرق می‌کند.

#### VM

```bash
qm create 160 --name so01 --memory 24576 --cores 4 --cpu host \
  --net0 virtio,bridge=vmbr1,firewall=0 \
  --net1 virtio,bridge=vmbr1,firewall=0 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:300 \
  --ide2 local:iso/securityonion-2.4.211.iso,media=cdrom --ostype l26 --onboot 1
```

- ‏`net0` : interface مدیریت، `ens18`، آدرس 10.10.10.60.
- ‏`net1` : interface ‏sniffing، `ens19`، بدون IP. روی Proxmox اسمش `tap160i1` می‌شود. همین را mirror هدف می‌گیرد.
- هر دو `firewall=0`. اگر firewall ‏Proxmox روی NIC روشن باشد، tap داخل یک bridge واسط می‌رود و پورتی که روی OVS می‌بینی دیگر `tap160i1` نیست. hookscript پورت را پیدا نمی‌کند و mirror ساخته نمی‌شود. گزارش‌های انجمن Proxmox هم خاموش کردن firewall روی NIC ‏sniffing را راه‌حل کار نکردن sensor گفته‌اند.
- ‏checksum ‏ISO را قبل از boot طبق `DOWNLOAD_AND_VERIFY_ISO.md` در شاخه‌ی 2.4 مخزن GitHub ‏Security Onion چک کن.

#### نصب

‏setup ‏SO پرسش و پاسخ است. جواب‌های این lab :

| پرسش | جواب | چرا |
|---|---|---|
| نوع نصب | ‏STANDALONE، یا EVAL اگر RAM کم است | ‏manager، search و sensor در یک ماشین |
| ‏hostname | `so01` | یک کلمه، بدون underscore |
| ‏management interface | `ens18` | – |
| آدرس | ‏static، 10.10.10.60/24، gateway ‏10.10.10.1، DNS ‏10.10.10.10، domain ‏corp.internal | – |
| ‏sniffing interface | `ens19` | ‏SO از آن یک bond به نام `bond0` می‌سازد |
| ‏HOME_NET | ‏10.10.10.0/24 | ‏Suricata و Zeek داخلی و بیرونی را با این تشخیص می‌دهند. 10.10.99.0/24 عمداً بیرون است |
| دسترسی به web | ‏IP | ‏certificate با همین انتخاب ساخته می‌شود |
| ‏analyst access | ‏10.10.10.0/24 | ‏firewall میزبان SO فقط به این شبکه اجازه‌ی وب می‌دهد |
| ‏NTP | 10.10.10.10 | بخش 2.8 |

‏setup اینترنت می‌خواهد، مگر نصب airgap را انتخاب کنی. پنجره‌ی build روی FW01 هنوز باز است.
بعد از setup، اگر analyst جدیدی خواستی، در 2.4 از `so-allow` قدیمی استفاده نکن. مستندات firewall ‏2.4 می‌گوید دسترسی از Administration، Configuration، firewall، hostgroups مدیریت می‌شود، یا از خط فرمان :

```bash
sudo so-firewall includehost analyst 10.10.10.21
```

#### mirror

روی Proxmox host :

```bash
grep -A3 '^dir: local' /etc/pve/storage.cfg
pvesm set local --content iso,vztmpl,backup,snippets
cp /root/L1-03/L1-03-pve-span-hook.sh /var/lib/vz/snippets/
chmod 755 /var/lib/vz/snippets/L1-03-pve-span-hook.sh
qm set 160 --hookscript local:snippets/L1-03-pve-span-hook.sh
qm start 160
ovs-vsctl list mirror
```

- ‏`pvesm set ... --content` فهرست محتوای storage را جایگزین می‌کند. اول با خط اول ببین الان چه دارد و همه را در فهرست جدید بنویس.
- ‏hookscript در phase ‏`post-start` ‏mirror را می‌سازد و offload را روی tap خاموش می‌کند، و در `pre-stop` پاکش می‌کند.

خروجی نمونه :

```text
_uuid               : 6f0d0c5e-2a91-4b0e-9a7f-0f3e5b2c7d10
name                : span-lan
output_port         : 8c1a2f44-5b6e-4e0d-b1c3-7a9d2e6f0b55
select_all          : true
statistics          : {tx_bytes=184220, tx_packets=1312}
```

- ‏`select_all : true` : همه‌ی پورت‌های vmbr1، هر دو جهت.
- ‏`statistics` باید بالا برود. اگر صفر می‌ماند، mirror ساخته شده ولی ترافیکی نیست، یا output پورت اشتباه است.
- ‏UUID‌ها ساختگی‌اند. فیلدهای خروجی واقعی بیشترند؛ این‌ها مهم‌ترین‌اند.
- ‏OVS پورت خروجی mirror را از forwarding عادی کنار می‌گذارد. یعنی ens19 ‏SO فقط کپی می‌گیرد و چیزی از آن به شبکه برنمی‌گردد.

تأیید داخل SO، با SSH به 10.10.10.60 :

```bash
sudo so-status
sudo tcpdump -ni bond0 -c 10 'host 10.10.10.21 and host 10.10.10.10 and port 88'
```

‏`so-status` باید همه‌ی container‌ها را `OK` نشان دهد. بعد از اولین boot چند دقیقه طول می‌کشد.
دستور دوم ثابت می‌کند sensor ترافیک east-west را می‌بیند : Kerberos بین WS01 و DC01. برای تولیدش روی WS01 ‏`klist purge` و بعد `dir \\DC01\SYSVOL` بزن.
اگر فقط ترافیک 10.10.10.1 دیده می‌شود و Kerberos نه، mirror فقط بخشی از پورت‌ها را می‌گیرد.

نام `bond0` را از مستندات 2.4 گرفته‌ام و BASE-05 هم با آن نوشته شده، ولی خروجی واقعی را ندیده‌ام. اگر نبود، `ip -br link` در SO را ببین.
نکته‌ی Proxmox 9 : مستندات Proxmox در Security Onion 3 برای Proxmox 9 ممکن است MTU ‏9000 روی NIC فیزیکی ‏sniffing و bridge آن را لازم بداند. آن مورد درباره‌ی NIC فیزیکی است. در این lab ‏sniffing مجازی است و MTU همه 1500. اگر بسته‌های بزرگ را ناقص دیدی، اول همین را شک کن.

ثبت در as-built : نسخه‌ی SO (`cat /etc/soversion`)، نوع نصب، HOME_NET، interface‌ها، و این‌که mirror با hookscript ساخته می‌شود.

### 3.13 گام 12 : attacker و تست ایزوله

‏Kali را با image آماده‌ی QEMU از سایت Kali یا با ISO نصب کن (VM ‏199).
قبل از اتصال به vmbr2، update‌ها را بگیر، چون روی vmbr2 اینترنت نداری :

```bash
# روی Proxmox host : برای update، موقتاً و فقط با یک NIC روی vmbr0
qm set 199 --net0 virtio,bridge=vmbr0,firewall=0
# ... داخل Kali : apt update && apt full-upgrade -y ، بعد خاموش کن
qm set 199 --net0 virtio,bridge=vmbr2,firewall=0
qm config 199 | grep -E '^net'
```

خروجی آخر باید **فقط یک** خط `net0` با `bridge=vmbr2` باشد.
‏Kali روی vmbr0 یعنی ماشین ابزار حمله روی شبکه‌ی خانه‌ی تو. این وضعیت نباید بیشتر از مدت update طول بکشد، و هیچ ابزار حمله‌ای در آن مدت اجرا نشود.

داخل Kali، آدرس ثابت :

```bash
nmcli con add type ethernet ifname eth0 con-name lab ipv4.method manual \
  ipv4.addresses 10.10.99.5/24 ipv4.gateway 10.10.99.1 ipv4.dns 10.10.10.10 ipv6.method disabled
nmcli con up lab
```

تست ایزوله، روی Kali. هر سطر نتیجه‌ی مورد انتظار دارد :

```bash
ping -c 2 10.10.10.10                     # موفق : attacker به LAN می‌رسد
ping -c 2 -W 2 10.10.10.50                # شکست : Wazuh محافظت شده
ping -c 2 -W 2 192.168.50.1               # شکست : شبکه‌ی خانه
ping -c 2 -W 2 1.1.1.1                    # شکست : اینترنت
curl -m 5 -sS http://deb.debian.org/ -o /dev/null   # شکست : DNS از DC01 جواب می‌دهد، اتصال نه
ip -br addr                               # فقط lo و eth0 با 10.10.99.5
```

و روی MikroTik :

```text
/log print where message~"ATK-ESCAPE|ATK-TOOLS"
```

```text
 10:52:31 firewall,info ATK-TOOLS forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto ICMP (type 8, code 0), 10.10.99.5->10.10.10.50, len 84
 10:52:36 firewall,info ATK-ESCAPE forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto ICMP (type 8, code 0), 10.10.99.5->192.168.50.1, len 84
 10:52:41 firewall,info ATK-ESCAPE forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto ICMP (type 8, code 0), 10.10.99.5->1.1.1.1, len 84
```

- ‏`out:ether2` برای 192.168.50.1 و 1.1.1.1 : router می‌خواست بسته را به سمت route پیش‌فرض (FW01 روی ether2) بفرستد، و rule ‏ATK-ESCAPE آن را drop کرد. یعنی rule کار می‌کند.
- ‏`src-mac bc:24:11` : پیشوند MAC پیش‌فرض Proxmox. نمونه‌های BASE-04 و L1-02 پیشوند VMware و VirtualBox داشتند؛ آن‌ها ساختگی بودند. در lab خودت همین `bc:24:11` را می‌بینی.
- ‏ping به 10.10.10.10 در این log نیست، چون drop نشده. ولی rule ‏ATK-SEG ‏L1-02 آن را با prefix خودش log کرده.
- هر کدام از این سطرها، اگر روزی بدون تست دیده شد، یعنی یک ابزار سعی کرده از lab بیرون برود. ارزش بررسی دارد.

یک تست منفی دوم که junior جا می‌اندازد، این بار از سمت hypervisor :

```bash
# روی Proxmox host
for id in $(qm list | awk 'NR>1 {print $1}'); do echo "== $id $(qm config $id | grep -E '^net' | tr '\n' ' ')"; done | grep vmbr0
```

فقط FW01 ‏(100) باید در خروجی باشد.
تست شبکه از داخل Kali نشان می‌دهد router درست است. این تست نشان می‌دهد هیچ VM ای router را دور نزده.

### 3.14 گام 13 : health check با canary

#### بستن پنجره‌ی build

روی FW01، rule شماره‌ی 4 (L1-03 BUILD WINDOW) را غیرفعال کن و Apply بزن.
تأیید روی WS01 :

```powershell
Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue | Select-Object TcpTestSucceeded
```

باید `False` باشد.

#### اجرای canary

زمان شروع را یادداشت کن. در نمونه : `2026-12-05T11:30:00Z`.

روی WS01، WS02 و DC01، در PowerShell با دسترسی admin :

```powershell
.\L1-03-Invoke-LabCanary.ps1
```

خروجی نمونه روی WS01 :

```text
L1-03 canary on WS01 at 2026-12-05T11:31:04Z
[1] Sysmon/4688 marker : cmd.exe /d /c echo L103-CANARY-WS01-20261205T113104Z   (exit 0)
[2] Security 4625      : net use \\127.0.0.1\IPC$ /user:CORP\l103.canary -> exit 2 (expected failure)
[3] FW01 block         : 10.10.10.2:65001 TcpTestSucceeded=False (expected, blocked and logged by FW01)
Local check: Sysmon event 1 with marker FOUND (RecordId 18342).
Local check: 4688 with marker FOUND (RecordId 90207).
Local check: Security 4625 for l103.canary FOUND (RecordId 90211).
Now check Wazuh: rule.groups:l103_canary and agent.name:WS01   since 2026-12-05T11:31:04Z
```

- ‏exit ‏2 از `net use` یعنی شکست. پیام دقیق آن (معمولاً System error 1326، نام کاربری یا password اشتباه) به زبان ویندوز بستگی دارد.
- اسکریپت اول روی خود host چک می‌کند که event نوشته شده. اگر این‌جا نبود، مشکل hop ‏1 است (audit یا Sysmon)، نه Wazuh.
- ‏password در دستور `net use` یک مقدار ثابت بی‌معنی است. حتی در canary، password واقعی را در command line نگذار؛ 4688 و Sysmon 1 آن را ثبت می‌کنند.

روی SRV-LNX01 :

```bash
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 l103canary@127.0.0.1 true; echo "exit=$?"
```

‏exit ‏255 طبیعی است. sshd خط `Invalid user l103canary from 127.0.0.1 port ...` را می‌نویسد، که rule داخلی 5710 آن را می‌گیرد و 101302 آن را canary علامت می‌زند.

روی Kali :

```bash
nc -zv -w 2 10.10.10.21 65001     # MikroTik ATK-SEG -> 101304
nc -zv -w 2 10.10.10.2 65001      # MikroTik + FW01 block از attacker -> 101230
mkdir -p /tmp/l103 && printf 'uid=0(root) gid=0(root) groups=0(root)\n' > /tmp/l103/id.txt
cd /tmp/l103 && timeout 300 python3 -m http.server 8080 --bind 10.10.99.5
```

و روی WS01، در همان 5 دقیقه :

```powershell
curl.exe -s http://10.10.99.5:8080/id.txt
```

این canary برای SO است : پاسخ HTTP رشته‌ی `uid=0(root)` را دارد و Suricata با rule ‏2100498 از ET Open ‏(GPL ATTACK_RESPONSE id check returned root) آن را می‌گیرد. همین رشته را سایت عمومی testmynids.org برای تست IDS برمی‌گرداند؛ این‌جا همان تست بدون اینترنت است.
این فایل متنی بی‌خطر است. هیچ کدی اجرا نمی‌شود.
فایل `L1-03-suricata-canary.rules` یک rule ‏canary مستقل از ET هم دارد، برای وقتی که ruleset پیش‌فرض را عوض کرده‌ای (افزوده، بخش 10).

#### بررسی در Wazuh

روی SRV-LNX01 (که به 9200 دسترسی دارد) :

```bash
export WAZUH_INDEXER_URL=https://10.10.10.50:9200 WAZUH_INDEXER_USER=admin
read -rs WAZUH_INDEXER_PASS && export WAZUH_INDEXER_PASS
python3 L1-03-lab-health-check.py --since 2026-12-05T11:30:00Z --insecure
```

خروجی نمونه، اولین اجرا :

```text
L1-03 lab health check  since 2026-12-05T11:30:00Z  now 2026-12-05T11:41:27Z
check                               state   hits  newest (UTC)          query
DC01 Sysmon canary                  PASS       1  2026-12-05 11:33:40   rule.id:101300 AND agent.name:DC01
DC01 Security canary                PASS       1  2026-12-05 11:33:41   rule.id:101301 AND agent.name:DC01
WS01 Sysmon canary                  PASS       1  2026-12-05 11:31:05   rule.id:101300 AND agent.name:WS01
WS01 Security canary                PASS       1  2026-12-05 11:31:06   rule.id:101301 AND agent.name:WS01
WS02 Sysmon canary                  FAIL       0  -                     rule.id:101300 AND agent.name:WS02
WS02 Security canary                PASS       1  2026-12-05 11:32:12   rule.id:101301 AND agent.name:WS02
SRV-LNX01 SSH canary                PASS       1  2026-12-05 11:34:02   rule.id:101302 AND agent.name:SRV-LNX01
FW01 canary from LAN                PASS       3  2026-12-05 11:33:44   rule.id:101303 AND location:10.10.10.2
FW01 block from attacker            PASS       1  2026-12-05 11:36:15   rule.id:101230 AND location:10.10.10.2
MikroTik canary from attacker       PASS       1  2026-12-05 11:36:12   rule.id:101304 AND location:10.10.10.1
MikroTik heartbeat                  PASS       2  2026-12-05 11:40:00   rule.id:101260 AND data.hb_source:MikroTik
Agents reporting                    PASS       4  -                     DC01, SRV-LNX01, WS01, WS02
Build window closed                 MANUAL     -  -                     FW01 rule 4 disabled? WS01 -> 1.1.1.1:443 must fail
Security Onion                      MANUAL     -  -                     SOC Alerts 2100498 and Hunt port 88 (chapter 3.14)

11 PASS, 1 FAIL, 2 MANUAL. Exit code 1.
```

ستون به ستون :

- ‏`state` : ‏PASS یعنی حداقل یک alert از آن canary بعد از `--since` در indexer هست. FAIL یعنی هیچ.
- ‏`hits` : تعداد. برای FW01 از LAN سه hit است چون `Test-NetConnection` بعد از SYN اول دو بار دوباره تلاش می‌کند، و هر SYN یک سطر filterlog است.
- ‏`newest` : زمان `timestamp` ‏alert، یعنی زمان پردازش در manager (L1-02 بخش 2.8).
- ‏`query` : همان query که می‌توانی در Threat Hunting بزنی. اسکریپت چیزی پنهان نمی‌کند.
- ‏MANUAL : چیزی که اسکریپت از indexer نمی‌تواند ثابت کند.

‏WS02 ‏Sysmon ‏FAIL است، ولی Security ‏PASS.
یعنی agent ‏WS02 کار می‌کند، فقط Sysmon نمی‌رسد. این دقیقاً سناریوی بخش 4 است.
یک قاعده همین‌جا : تا همه‌ی ردیف‌ها PASS نشده‌اند، snapshot ‏base نگیر. snapshot از lab معیوب، معیوب بودن را دائمی می‌کند.

#### بررسی در Security Onion

در مرورگر روی WS01 : `https://10.10.10.60`، ورود با حسابی که در setup ساختی.

1. ‏Alerts : بازه‌ی 1 ساعت. باید `GPL ATTACK_RESPONSE id check returned root` با source ‏10.10.99.5 و destination ‏10.10.10.21 ببینی. جهت «source = سرور» عجیب به نظر می‌رسد، ولی درست است : rule روی پاسخ سرور fire می‌شود.
2. ‏Hunt، query :

```text
destination.ip:10.10.10.10 AND destination.port:88
```

باید رکوردهای Zeek از 10.10.10.21 و 10.10.10.22 به DC01 ببینی. این اثبات east-west است.

3. ‏Hunt، query :

```text
source.ip:10.10.10.21 AND destination.ip:10.10.99.5 AND destination.port:8080
```

باید اتصال همان canary را در چند dataset ببینی (conn و http در Zeek، و alert در Suricata). نام دقیق مقادیر `event.dataset` در 2.4 را با گروه‌بندی روی همین فیلد در Hunt ببین؛ از حافظه نمی‌نویسم.

‏SO در این lab به Wazuh وصل نیست، پس این ردیف دستی است. در as-built با screenshot یا export ثبتش کن.

#### چک‌لیست کامل سلامت

این همان چک‌لیستی است که در as-built امضا می‌شود. هر ردیف دستور اثبات دارد.

| # | لایه | ادعا | اثبات | نتیجه‌ی مورد انتظار |
|---|---|---|---|---|
| 1 | ‏hypervisor | فقط FW01 روی vmbr0 است | حلقه‌ی `qm config` گام 12 | فقط VM ‏100 |
| 2 | ‏hypervisor | ‏vmbr1 و vmbr2 روی host ‏IP ندارند | `ip -br addr show vmbr1; ip -br addr show vmbr2` | بدون آدرس |
| 3 | ‏hypervisor | ‏mirror فعال است و می‌شمارد | `ovs-vsctl list mirror` دو بار با فاصله | ‏`tx_packets` بالا می‌رود |
| 4 | ‏FW01 | ‏build window بسته است | ‏GUI، rule 4، و از WS01 ‏`Test-NetConnection 1.1.1.1 -Port 443` | ‏disabled و False |
| 5 | ‏FW01 | ‏LAN به شبکه‌ی خانه نمی‌رسد | از WS01 : `Test-NetConnection 192.168.50.1 -Port 443` | ‏False و یک سطر block در filterlog |
| 6 | ‏MikroTik | ‏attacker فقط به LAN | تست‌های Kali در گام 12 | مطابق توضیح هر سطر |
| 7 | زمان | همه با DC01 هم‌ساعت‌اند | `w32tm /stripchart /computer:DC01 /samples:3 /dataonly` روی ویندوزها، `chronyc tracking` روی Linux‌ها | ‏offset زیر 1 ثانیه |
| 8 | ‏DNS | همه‌ی نام‌ها resolve می‌شوند | `Resolve-DnsName` برای wazuh، so01، srv-lnx01، fw01، mikrotik | آدرس درست |
| 9 | ‏AD | ‏WS01 و WS02 در OU ‏Workstations | `Get-ADComputer` گام 5 | هر دو در OU |
| 10 | ‏GPO | ‏BASE01-Audit-Baseline و L1-03-Sysmon-Deploy روی کلاینت‌ها اعمال شده | `gpresult /scope computer /r` | هر دو در فهرست Applied |
| 11 | ‏Sysmon | ‏share فقط برای admin قابل نوشتن است | `Get-SmbShareAccess Deploy$` و `icacls C:\Deploy\Sysmon` | بدون Write یا Modify برای Users و Authenticated Users |
| 12 | ‏Wazuh | چهار agent با ID و group درست | `agent_control -l` و `agent_groups -s` | ‏001 تا 004 |
| 13 | ‏Wazuh | ‏enrollment ‏password دارد | `grep use_password /var/ossec/etc/ossec.conf` | ‏yes |
| 14 | ‏Wazuh | ‏canary‌های host و syslog | `L1-03-lab-health-check.py` | همه PASS |
| 15 | ‏Wazuh | ‏silence check ‏L1-02 | `L1-02-source-silence-check.py` | همه OK. ‏FW01 بعد از 30 دقیقه بدون block ممکن است SILENT شود؛ محدودیت شناخته‌شده‌ی آن اسکریپت است |
| 16 | ‏SO | همه‌ی سرویس‌ها سالم | `sudo so-status` | همه OK |
| 17 | ‏SO | ‏canary ‏Suricata | ‏Alerts | ‏2100498 |
| 18 | ‏SO | ‏east-west دیده می‌شود | ‏Hunt برای پورت 88 | رکورد از WS01 و WS02 |
| 19 | ‏snapshot | ‏base برای همه‌ی VM‌ها با یک نام | `L1-03-pve-snapshots.sh list base_20261205` | ‏9 VM |
| 20 | مستند | ‏as-built کامل و نسخه‌دار | فایل `L1-03-as-built.md` پر شده | هیچ خانه‌ی «TODO» |

### 3.15 گام 14 : snapshot

بعد از این‌که همه‌ی ردیف‌ها PASS شد (در نمونه، بعد از رفع مشکل WS02 در بخش 4) :

```bash
# روی Proxmox host
bash /root/L1-03/L1-03-pve-snapshots.sh shutdown-all
bash /root/L1-03/L1-03-pve-snapshots.sh snapshot base_20261205 "L1-03 baseline, health check all PASS"
bash /root/L1-03/L1-03-pve-snapshots.sh list base_20261205
```

- ‏`shutdown-all` با ترتیب درست خاموش می‌کند : اول کلاینت‌ها، attacker و ابزارها، بعد DC01، و آخر MikroTik و FW01. snapshot خاموش بدون RAM سازگارترین حالت است.
- ‏snapshot با یک نام برای همه، تا rollback همیشه یک مجموعه را برگرداند (بخش 2.9).
- ‏`list` باید 9 سطر بدهد. اگر کمتر بود، یک VM جا مانده.

بعد یک backup ‏vzdump روی storage دیگر :

```bash
vzdump 100 101 110 121 122 130 150 160 199 --mode stop --storage backup-usb --compress zstd
```

‏`backup-usb` نام یک storage فرضی است. اسم storage ‏backup خودت را بگذار. snapshot جای backup را نمی‌گیرد.

روشن کردن دوباره با ترتیب برعکس : FW01، MikroTik، DC01، بعد بقیه.

```bash
bash /root/L1-03/L1-03-pve-snapshots.sh start-all
```

قاعده برای فصل‌های بعد : هر فصل که شبیه‌سازی حمله دارد، با `pre_<chapter>_<date>` شروع می‌کند و بعد از کار به `base_20261205` یا آخرین base ‏rollback می‌کند. rollback هم با همین اسکریپت و برای همه‌ی VM‌ها : `L1-03-pve-snapshots.sh rollback base_20261205`.

## 4. سناریوی عملی : تحویل lab مثل یک پروژه‌ی مشتری

### 4.1 صورت مسئله

فرض کن این lab را برای یک مشتری ساخته‌ای : یک شرکت کوچک که «استقرار SIEM و NSM بدون تعهد پایش» خریده، همان ردیف دوم جدول پروژه‌ها در soc-syllabus.md.
قرارداد می‌گوید کار با «جلسه‌ی تحویل و سند as-built» تمام می‌شود.
در lab، مشتری خودت هستی؛ ولی سند را طوری بنویس که یک نفر دیگر بتواند فردا با آن کار کند.

وضعیت :

- شنبه 5 دسامبر 2026، 11:41Z. اولین اجرای health check یک FAIL دارد : `WS02 Sysmon canary`. ‏(بخش 3.14)
- یکشنبه 6 دسامبر 2026، 08:00Z. جلسه‌ی تحویل. مشتری چک‌لیست 20 ردیفی را ردیف به ردیف با تو اجرا می‌کند.

داده‌های داده‌شده :

خروجی `L1-03-Invoke-LabCanary.ps1` روی WS02 در 5 دسامبر، 11:32Z :

```text
L1-03 canary on WS02 at 2026-12-05T11:32:10Z
[1] Sysmon/4688 marker : cmd.exe /d /c echo L103-CANARY-WS02-20261205T113210Z   (exit 0)
[2] Security 4625      : net use \\127.0.0.1\IPC$ /user:CORP\l103.canary -> exit 2 (expected failure)
[3] FW01 block         : 10.10.10.2:65001 TcpTestSucceeded=False (expected, blocked and logged by FW01)
Local check: Sysmon channel Microsoft-Windows-Sysmon/Operational NOT PRESENT.
Local check: no 4688 with the marker in Security (process creation auditing or command line may be off).
Local check: Security 4625 for l103.canary FOUND (RecordId 51877).
Now check Wazuh: rule.groups:l103_canary and agent.name:WS02   since 2026-12-05T11:32:10Z
```

و ردیف 1 چک‌لیست در جلسه‌ی تحویل، 6 دسامبر 08:12Z، روی Proxmox host :

```text
== 100 net0: virtio=BC:24:11:0A:10:00,bridge=vmbr0 net1: virtio=BC:24:11:0A:10:01,bridge=vmbr1,firewall=0
== 199 net0: virtio=BC:24:11:63:99:05,bridge=vmbr2,firewall=0 net1: virtio=BC:24:11:63:99:06,bridge=vmbr0,firewall=0
```

### 4.2 خواسته‌ها

1. علت FAIL ‏WS02 را hop به hop پیدا کن، رفع کن و اثبات کن. فقط «Sysmon را نصب کردم» کافی نیست : بگو چه چیز دیگری همراهش خراب بوده.
2. یافته‌ی ردیف 1 را ارزیابی کن : چه خطری دارد، از کی، و چه باید کرد.
3. سند as-built را کامل کن، با بخش‌های «محدودیت‌های شناخته‌شده» و «شروع telemetry هر source».
4. معیار پذیرش را تعریف کن : مشتری کی می‌تواند امضا کند؟

### 4.3 حل

#### یافته‌ی A : WS02 بدون Sysmon

قدم 1 : FAIL دقیقاً چه می‌گوید؟
‏Security canary ‏WS02 ‏PASS است. یعنی agent ‏004 وصل است، client.keys درست است، شبکه تا manager سالم است و rule‌ها کار می‌کنند.
پس مشکل مخصوص یک channel است. همان منطق L1-02 بخش 3.9 قدم 1.

قدم 2 : روی host، hop ‏1.
خروجی canary می‌گوید channel ‏Sysmon اصلاً وجود ندارد. یعنی Sysmon نصب نیست، نه این‌که agent آن را نمی‌خواند.
و یک خط دوم که نباید نادیده گرفت : 4688 با marker هم نیست.
یعنی مشکل از Sysmon بزرگ‌تر است. audit ‏process creation هم روی WS02 نیست.

قدم 3 : چه چیزی بین Sysmon و 4688 مشترک است؟ هر دو از GPO می‌آیند (L1-03-Sysmon-Deploy و BASE01-Audit-Baseline)، و هر دو به OU ‏Workstations ‏link هستند.

روی WS02 :

```powershell
gpresult /scope computer /r | Select-String -Pattern 'CN=|Applied Group|BASE01|L1-03|Default Domain'
```

```text
    CN=WS02,CN=Computers,DC=corp,DC=internal
    Applied Group Policy Objects
        Default Domain Policy
```

‏WS02 در `CN=Computers` است و فقط Default Domain Policy رویش اعمال شده.

قدم 4 : چرا؟ اسکریپت join همیشه `-OUPath` می‌دهد.
روی DC01 :

```powershell
Get-ADComputer WS02 -Properties whenCreated, Description | Select-Object Name, whenCreated, DistinguishedName
```

```text
Name whenCreated          DistinguishedName
---- -----------          -----------------
WS02 12/4/2026 3:12:47 PM CN=WS02,CN=Computers,DC=corp,DC=internal
```

و لاگ اسکریپت join روی WS02 (`C:\ProgramData\L1-03\join.log`) :

```text
2026-12-04T15:41:03Z WS02 is already a member of corp.internal. Skipping Add-Computer.
```

داستان : روز 4 دسامبر ساعت 15:12Z، WS02 برای تست DNS از GUI ‏(System Properties) دستی join شد، بدون انتخاب OU. نیم ساعت بعد اسکریپت اجرا شد، دید ماشین عضو دامنه است، و join را رد کرد.
اسکریپت کار درستی کرد که دوباره join نکرد. اشتباهش این بود که OU را چک نمی‌کرد.
نسخه‌ی تحویلی `L1-03-Join-LabWorkstation.ps1` حالا در هر دو حالت DN را چاپ می‌کند و اگر کامپیوتر در OU ‏Workstations نیست، با کد خطا تمام می‌شود.

قدم 5 : رفع.

```powershell
# DC01
Get-ADComputer WS02 | Move-ADObject -TargetPath 'OU=Workstations,DC=corp,DC=internal'
# WS02
gpupdate /force
Restart-Computer
```

قدم 6 : اثبات، بعد از reboot ‏WS02 :

```powershell
gpresult /scope computer /r | Select-String -Pattern 'CN=WS02|BASE01|L1-03'
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='L103SysmonDeploy'} -MaxEvents 1 | Format-List TimeCreated, Id, Message
auditpol /get /subcategory:"Process Creation"
.\L1-03-Invoke-LabCanary.ps1
```

```text
    CN=WS02,OU=Workstations,DC=corp,DC=internal
        BASE01-Audit-Baseline
        L1-03-Sysmon-Deploy

TimeCreated : 12/5/2026 12:14:51 PM
Id          : 100
Message     : L1-03 Sysmon deploy on WS02: INSTALLED Sysmon 15.21, config sha256 9F2C...41AB

  Process Creation                        Success

Local check: Sysmon event 1 with marker FOUND (RecordId 211).
Local check: 4688 with marker FOUND (RecordId 51899).
Local check: Security 4625 for l103.canary FOUND (RecordId 51903).
```

و روی SRV-LNX01 :

```bash
python3 L1-03-lab-health-check.py --since 2026-12-05T12:15:00Z --insecure --only WS02
```

```text
check                               state   hits  newest (UTC)          query
WS02 Sysmon canary                  PASS       1  2026-12-05 12:16:33   rule.id:101300 AND agent.name:WS02
WS02 Security canary                PASS       1  2026-12-05 12:16:34   rule.id:101301 AND agent.name:WS02
2 PASS, 0 FAIL, 0 MANUAL. Exit code 0.
```

قدم 7 : اثر جانبی را ثبت کن.
‏WS02 از ساعت 15:12Z روز 4 دسامبر تا 12:14Z روز 5 دسامبر نه Sysmon داشت و نه 4688 با command line.
در lab این مهم نیست، چون هنوز هیچ شبیه‌سازی‌ای اجرا نشده.
در پروژه‌ی مشتری این یعنی «شروع telemetry» برای WS02 ساعت 12:14Z روز 5 دسامبر است، نه زمان نصب agent. اگر حادثه‌ای از قبل از آن بررسی شود، این شکاف باید در گزارش بیاید.
به همین دلیل as-built یک جدول «شروع telemetry هر source» دارد.

یک درس جانبی : canary ‏Security برای WS02 ‏PASS بود.
چرا؟ چون audit پیش‌فرض ویندوز logon ناموفق را ثبت می‌کند، حتی بدون GPO. پس PASS بودن 4625 ثابت نمی‌کرد که GPO audit اعمال شده.
‏canary فقط چیزی را ثابت می‌کند که مستقیماً تست می‌کند. ردیف 10 چک‌لیست (gpresult) دقیقاً برای همین است. اسکریپت canary حالا 4688 با marker را هم روی host چک می‌کند و نبودنش را گزارش می‌دهد.
این‌که پیش‌فرض Windows 11 برای Logon شامل Failure است را از تجربه می‌گویم؛ در lab خودت با `auditpol /get /subcategory:Logon` روی یک ماشین بیرون از دامنه چک کن (بخش 10).

#### یافته‌ی B : NIC دوم attacker روی شبکه‌ی خانه

این یافته از lab ‏SOC مهم‌تر است، چون مرز ایزوله را می‌شکند.

قدم 1 : ادعا را ثابت کن.
خروجی ردیف 1 می‌گوید VM ‏199 یک `net1` روی vmbr0 دارد.
داخل Kali :

```bash
ip -br addr
```

```text
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             10.10.99.5/24
eth1             UP             192.168.50.87/24
```

‏eth1 از DHCP ‏router خانه آدرس گرفته. یعنی Kali هم‌زمان روی شبکه‌ی attacker و شبکه‌ی خانه است.
و MikroTik هیچ log ‏ATK-ESCAPE ای ندارد. طبیعی است : ترافیک eth1 اصلاً از MikroTik رد نمی‌شود.
این همان دامی است که تست داخلی گام 12 نمی‌گیرد، چون آن تست فقط از eth0 رد می‌شود. تست ردیف 1 از سمت hypervisor است و می‌گیرد.

قدم 2 : از کی؟
روی Proxmox host :

```bash
journalctl --since "2026-12-05" | grep -E 'update VM 199'
```

```text
Dec 05 18:05:12 pve pvedaemon[2841]: <root@pam> update VM 199: -net1 virtio,bridge=vmbr0,firewall=0
```

یعنی 5 دسامبر 18:05Z، بعد از snapshot ‏base ‏(12:52Z). کسی برای دانلود Atomic Red Team یک NIC دوم اضافه کرده و برنداشته.
شکل دقیق این خط log را از حافظه نوشته‌ام. اگر در Proxmox تو فرق داشت، از Datacenter، Tasks ببین (بخش 10).

قدم 3 : در این مدت چه شد؟
این یک حادثه‌ی کوچک است، نه فقط یک خطای config. حداقل این‌ها را چک کن :

```bash
# داخل Kali
last -x | head -n 5
grep -h ' install ' /var/log/apt/history.log | tail -n 5
ss -tnp state established
cat ~/.zsh_history ~/.bash_history 2>/dev/null | tail -n 30
```

- ‏apt history : چه چیزی نصب شد. در نمونه فقط بسته‌ی `atomic-red-team` ‏(ساختگی) و وابستگی‌هایش.
- ‏`ss` : آیا الان اتصالی به شبکه‌ی خانه هست؟
- ‏history ‏shell : آیا ابزاری به سمت 192.168.50.0/24 اجرا شده؟ اگر شده، این دیگر فقط lab نیست و شبکه‌ی واقعی تو هدف بوده.
- اگر DHCP ‏router خانه log دارد، lease ‏`192.168.50.87` با MAC ‏`bc:24:11:63:99:06` را ببین.

در نمونه هیچ ترافیکی به سمت شبکه‌ی خانه پیدا نشد. ولی «پیدا نشد» را با شاهد بنویس، نه با حدس.

قدم 4 : رفع.

```bash
# Proxmox host
qm shutdown 199 && qm set 199 --delete net1
qm rollback 199 base_20261205
qm config 199 | grep -E '^net'
```

‏rollback به base تمیز، چون بعد از 18:05Z هیچ‌چیز آن ماشین قابل اعتماد نیست.
تأیید : ردیف 1 دوباره، و تست‌های داخلی Kali گام 12.

قدم 5 : جلوی تکرار.

- ‏Kali اینترنت لازم دارد؟ برای ابزار تازه، روی یک VM جدا با اینترنت دانلود کن، فایل را hash بگیر و با ISO یا دیسک موقت به Kali ببر. این همان روشی است که L3-03 برای Atomic Red Team استفاده می‌کند.
- ردیف 1 را به health check هفتگی اضافه کن، نه فقط تحویل.
- در Proxmox برای Kali یک tag ‏`attacker` بگذار و یادداشت VM را «never attach to vmbr0» کن. این مانع فنی نیست، ولی یادآوری است.

#### سند as-built

فایل `L1-03-as-built.md` نسخه‌ی پرشده‌ی همین lab است. ساختارش :

| بخش | محتوا | چرا مشتری به آن نیاز دارد |
|---|---|---|
| 1. خلاصه و scope | چه چیزی تحویل شد، چه چیزی نشد (پایش 24 ساعته نه) | مرز مسئولیت |
| 2. معماری | نمودار و جدول segment‌ها | فهم مسیر داده و مرزها |
| 3. فهرست دارایی | نام، نقش، OS، نسخه، IP، VM ID، agent ID | پایه‌ی هر تحقیق بعدی |
| 4. نسخه‌ها | ‏Proxmox، OPNsense، RouterOS، Windows build، Wazuh، SO، Sysmon و hash ‏config | ‏upgrade و آسیب‌پذیری |
| 5. منابع log و شروع telemetry | هر source، مسیر، rule ‏canary، زمان شروع واقعی | پاسخ به «از کی این را می‌بینیم؟» |
| 6. تنظیم‌های کلیدی | ‏audit، GPO‌ها، agent group‌ها، syslog، retention، HOME_NET | تکرارپذیری |
| 7. دسترسی‌ها | چه حساب‌هایی، کجا نگهداری می‌شوند. بدون password | تحویل امن credential |
| 8. نتیجه‌ی پذیرش | چک‌لیست 20 ردیفی با تاریخ، نتیجه و شاهد | اثبات |
| 9. یافته‌ها در ساخت | ‏A و B، علت، رفع | شفافیت |
| 10. محدودیت‌های شناخته‌شده | ‏SO 2.4 ‏EOL، CHR ‏1 Mbit/s، ابزار SOC در همان LAN، SO جدا از Wazuh، hairpin | انتظار درست |
| 11. نگهداری | ‏snapshot، backup، health check هفتگی، کی upgrade | ادامه‌ی کار |
| 12. امضا | تحویل‌دهنده، تحویل‌گیرنده، تاریخ، نسخه‌ی سند | پایان رسمی |

نکته‌ی محرمانگی : as-built واقعی مشتری نقشه‌ی شبکه‌ی اوست. با همان سطح محرمانگی evidence نگهداری می‌شود، رمزگذاری‌شده منتقل می‌شود، و password در آن نیست. password‌ها از کانال جدا تحویل می‌شوند.

#### معیار پذیرش

مشتری وقتی امضا می‌کند که :

1. همه‌ی 20 ردیف PASS باشند، یا هر ردیف غیر PASS یک «محدودیت پذیرفته‌شده» با امضای مشتری باشد.
2. هر یافته‌ی ساخت (A و B) علت، رفع و اثبات داشته باشد.
3. ‏snapshot و backup از وضعیت تأییدشده وجود داشته باشد.
4. مشتری خودش، بدون کمک تو، یک canary را اجرا کرده و نتیجه را در dashboard دیده باشد. این مهم‌ترین معیار است : یعنی تحویل‌گیرنده بلد است سلامت را خودش ثابت کند.

### 4.4 تأیید نهایی

یکشنبه 6 دسامبر، 09:05Z، اجرای کامل دوباره :

```text
L1-03 lab health check  since 2026-12-06T08:40:00Z  now 2026-12-06T09:05:12Z
...
12 PASS, 0 FAIL, 2 MANUAL. Exit code 0.
```

‏12 ‏PASS یعنی همه‌ی ردیف‌های خودکار : 10 ‏canary، heartbeat و agent‌ها. دو MANUAL ‏(build window و SO) با شاهد دستی تأیید شدند.
ردیف 1 چک‌لیست (NIC‌های VM‌ها) هم بعد از rollback ‏Kali دوباره اجرا شد و فقط VM ‏100 روی vmbr0 بود.
‏as-built نسخه‌ی 1.0 با تاریخ 2026-12-06 امضا شد.

### 4.5 خلاصه‌ی روش

```mermaid
flowchart TB
  A["health check : FAIL برای یک source"] --> B{"بقیه‌ی source‌های همان host PASS؟"}
  B -->|بله| C["مشکل محلی است : یک channel یا یک config"]
  B -->|نه| D["agent، شبکه یا manager : L1-02 بخش 3.9"]
  C --> E["روی host : event نوشته شده؟"]
  E -->|نه| F["چه چیزی آن را تولید می‌کند؟ GPO، نصب، audit"]
  F --> G["gpresult و DN ‏AD"]
  E -->|بله| H["agent.conf و group"]
  A2["چک‌لیست از سمت hypervisor"] --> I["config VM با طراحی فرق دارد"]
  I --> J["از کی؟ log ‏Proxmox"]
  J --> K["در آن بازه چه شد؟ شاهد، نه حدس"]
  K --> L["rollback و جلوگیری"]
```

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏lab تخت : همه‌ی VM‌ها روی یک bridge با اینترنت. هم attacker به شبکه‌ی خانه می‌رسد، هم هیچ مرزی برای دیدن lateral movement و egress نداری.
- ‏NAT پیش‌فرض hypervisor برای attacker : در VirtualBox و VMware ‏Workstation، حالت NAT پیش‌فرض یعنی دسترسی به اینترنت و اغلب به شبکه‌ی host. ‏attacker باید روی شبکه‌ی «internal» یا «host-only بدون route» باشد.
- ‏IP روی bridge‌های lab در hypervisor : اگر host روی vmbr1 آدرس داشته باشد، رابط مدیریتی hypervisor از داخل lab در دسترس است.
- ‏SPAN فقط روی uplink : sensor فقط north-south را می‌بیند. lateral movement، که مهم‌ترین مرحله‌ی بیشتر حادثه‌هاست، دیده نمی‌شود.
- ‏firewall ‏Proxmox روی NIC ‏sniffing : mirror به پورت اشتباه وصل می‌شود یا اصلاً ساخته نمی‌شود، و sensor فقط broadcast می‌بیند.
- ‏offload روشن روی NIC ‏sniffing : ‏GRO و LRO بسته‌ها را قبل از sensor یکی می‌کنند. Suricata و Zeek بسته‌های بزرگ‌تر از MTU می‌بینند و رفتار عجیب نشان می‌دهند. مستندات Proxmox در Security Onion خاموش کردن offload را می‌گوید.
- ‏join بدون OU : کامپیوتر در `CN=Computers` می‌ماند و GPO‌ها اعمال نمی‌شوند. بدون هیچ خطایی.
- ‏startup script از تب PowerShell Scripts : روی کلاینت با execution policy پیش‌فرض بی‌صدا اجرا نمی‌شود.
- ‏`gpupdate /force` و انتظار نصب Sysmon : startup script فقط در boot اجرا می‌شود.
- ‏share ‏deploy قابل نوشتن برای Users : هر کاربر عادی روی همه‌ی host‌ها کد SYSTEM اجرا می‌کند.
- اجرای `apt upgrade` روی manager ‏Wazuh : manager و indexer از agent‌ها جلو می‌افتند. مخزن را بعد از نصب غیرفعال کن.
- ‏enrollment بی‌password در Wazuh : مهاجم داخل LAN یک agent جعلی ثبت می‌کند و event جعلی می‌فرستد.
- حلقه‌ی NTP : DC01 از FW01 و FW01 از DC01. هر دو آرام drift می‌کنند و هیچ خطایی نمی‌دهند.
- ‏snapshot جداگانه از هر VM در زمان‌های مختلف : rollback یکی، trust کامپیوتر را با DC می‌شکند.
- ‏snapshot قبل از health check : خرابی دائمی می‌شود. هر rollback همان خرابی را برمی‌گرداند.
- اعتماد به «agent ‏Active» : یعنی اتصال، نه داده. ‏WS02 در سناریو Active بود و Sysmon نداشت.
- ‏as-built بعد از تحویل به‌روز نمی‌شود : سند و واقعیت از هم جدا می‌شوند. یافته‌ی B دقیقاً همین بود.
- نکته‌ی میدانی برای مشتری : در پروژه‌ی واقعی، پنجره‌ی build ندارید. هر تغییر روی firewall مشتری change request می‌خواهد. پورت‌های 1514، 1515 و 514 را از قبل در فهرست درخواست‌ها بگذار.
- نکته‌ی میدانی دوم : مشتری معمولاً اجازه‌ی SPAN روی core switch را دیر می‌دهد. برای روز اول برنامه‌ی B داشته باش : sensor روی uplink و یک تاریخ برای گسترش.

## 6. بینش‌های senior در برابر junior

### 6.1 «agent سبز است»

موقعیت : بعد از نصب، dashboard ‏Wazuh چهار agent ‏Active نشان می‌دهد.
‏junior : می‌گوید جمع‌آوری کامل است و سراغ نوشتن rule می‌رود.
‏senior : برای هر source یک canary اجرا می‌کند و تا marker را در index نبیند، source را «سالم» نمی‌نویسد. چون Active فقط اتصال را ثابت می‌کند، نه وجود channel، نه audit policy، نه rule.
درس : سلامت یک log source با event ثابت می‌شود، نه با وضعیت agent.

### 6.2 تست ایزوله از جای درست

موقعیت : باید ثابت کنی attacker به شبکه‌ی خانه راه ندارد.
‏junior : از داخل Kali به 192.168.50.1 ‏ping می‌زند، شکست می‌خورد، و تأیید می‌کند.
‏senior : همین تست را می‌زند، و بعد config همه‌ی VM‌ها را از سمت hypervisor می‌خواند. چون تست داخلی فقط مسیری را که از router رد می‌شود ثابت می‌کند. یک NIC دوم router را کاملاً دور می‌زند و هیچ log ای نمی‌سازد.
درس : ایزوله را از لایه‌ای ثابت کن که دور زدنش ممکن نیست، یعنی hypervisor.

### 6.3 PASS ای که چیز اشتباهی را ثابت می‌کند

موقعیت : ‏canary ‏Security برای WS02 ‏PASS است.
‏junior : نتیجه می‌گیرد audit policy روی WS02 درست است.
‏senior : می‌پرسد این canary دقیقاً چه چیزی را تست کرده. 4625 با audit پیش‌فرض هم ثبت می‌شود. پس PASS آن درباره‌ی GPO ‏audit هیچ چیز نمی‌گوید. gpresult را جدا چک می‌کند.
درس : هر تست را با این سؤال بخوان : «اگر X خراب بود، این تست باز هم PASS می‌شد؟»

### 6.4 sensor ای که فقط بیرون را می‌بیند

موقعیت : ‏SO نصب شده و Suricata برای ترافیک به attacker segment ‏alert می‌دهد.
‏junior : می‌گوید NSM آماده است.
‏senior : یک جریان east-west شناخته‌شده (Kerberos ‏WS01 به DC01) را در sensor جست‌وجو می‌کند. اگر نیست، SPAN فقط uplink را می‌بیند و lateral movement کور است. همین تست را در پروژه‌ی مشتری هم اول انجام می‌دهد، چون SPAN روی uplink رایج‌ترین پیکربندی است.
درس : یک sensor را با ترافیکی تست کن که از مرز رد نمی‌شود.

### 6.5 snapshot ای که دامنه را می‌شکند

موقعیت : بعد از یک تمرین روی WS01، فقط WS01 را به snapshot یک ماه پیش برمی‌گردانی.
‏junior : انتظار دارد همه چیز کار کند. بعد login دامنه روی WS01 با خطای trust شکست می‌خورد و فکر می‌کند حمله چیزی را خراب کرده.
‏senior : می‌داند password حساب کامپیوتر در این مدت عوض شده و DC نسخه‌ی جدید را دارد. یا همه‌ی lab را با هم rollback می‌کند، یا بعد از rollback با `Test-ComputerSecureChannel -Repair` کانال را تعمیر می‌کند و این را در یادداشت تمرین می‌نویسد، چون خودش event‌هایی می‌سازد که با حمله قاطی می‌شوند.
درس : ‏rollback جزئی در دامنه یک تغییر است، نه بازگشت.

### 6.6 شروع telemetry، نه زمان نصب

موقعیت : مشتری شش هفته بعد از تحویل می‌پرسد «آیا این حساب قبلاً روی WS02 استفاده شده؟»
‏junior : از تاریخ نصب agent جست‌وجو می‌کند و می‌گوید «از روز اول چیزی نیست».
‏senior : جدول «شروع telemetry» در as-built را نگاه می‌کند و می‌بیند Sysmon و 4688 ‏WS02 یک روز دیرتر از agent شروع شده‌اند. پاسخ را با همین محدودیت می‌دهد.
درس : «چیزی پیدا نشد» فقط در بازه‌ای معنی دارد که داده وجود داشته.

### 6.7 نسخه‌ی EOL در lab و نزد مشتری

موقعیت : lab روی Security Onion 2.4 ساخته شده و 2.4 ‏EOL است.
‏junior : یا بی‌توجه همان را برای مشتری نصب می‌کند، یا lab را نیمه‌کاره رها می‌کند تا نسخه‌ی جدید را یاد بگیرد.
‏senior : در lab ایزوله با ریسک ثبت‌شده ادامه می‌دهد، و در as-built آن را «محدودیت شناخته‌شده» می‌نویسد. برای مشتری فقط نسخه‌ی پشتیبانی‌شده را پیشنهاد می‌دهد و تفاوت‌ها را جدا یاد می‌گیرد.
درس : ریسک نسخه به محیط بستگی دارد. تصمیم را صریح و مکتوب بگیر.

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کار | مثال آماده |
|---|---|---|---|
| ‏`ip -br addr` | ‏Proxmox host، bash | ‏bridge‌های بدون IP | `ip -br addr show vmbr1` |
| ‏`ovs-vsctl list mirror` | ‏Proxmox host | وضعیت و شمارنده‌ی mirror | `ovs-vsctl list mirror` |
| ‏`qm config` | ‏Proxmox host | ‏NIC‌ها و bridge هر VM | `qm config 199 \| grep -E '^net'` |
| ‏`qm snapshot` و `qm rollback` | ‏Proxmox host | ‏snapshot یک VM | `qm snapshot 122 pre_L206_20270110` |
| ‏`L1-03-pve-snapshots.sh` | ‏Proxmox host | ‏snapshot و rollback همه با یک نام | `bash L1-03-pve-snapshots.sh rollback base_20261205` |
| ‏`/ip firewall filter print stats` | ‏RouterOS | شمارنده‌ی rule‌ها | `/ip firewall filter print stats where comment~"L1-03"` |
| ‏`/log print` | ‏RouterOS | ‏log فرار از ایزوله | `/log print where message~"ATK-ESCAPE"` |
| ‏`Get-ADComputer` | ‏DC01، PowerShell | ‏OU هر کامپیوتر | `Get-ADComputer WS02 \| Select-Object DistinguishedName` |
| ‏`gpresult /r` | کلاینت، PowerShell admin | ‏GPO‌های اعمال‌شده | `gpresult /scope computer /r` |
| ‏`nltest /sc_verify` | کلاینت | سلامت secure channel | `nltest /sc_verify:corp.internal` |
| ‏`w32tm /stripchart` | ویندوز | اختلاف ساعت با DC | `w32tm /stripchart /computer:DC01 /samples:3 /dataonly` |
| ‏`chronyc sources` | ‏Linux | منبع زمان | `chronyc sources` |
| ‏`Get-SmbShareAccess` و `icacls` | ‏DC01 | ‏ACL ‏share ‏deploy | `Get-SmbShareAccess -Name 'Deploy$'` |
| ‏`agent_control -l` | ‏wazuh، root | فهرست agent‌ها | `/var/ossec/bin/agent_control -l` |
| ‏`agent_groups -s` | ‏wazuh، root | ‏group یک agent | `/var/ossec/bin/agent_groups -s -i 004` |
| ‏`verify-agent-conf` | ‏wazuh، root | اعتبار agent.conf | `/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/windows/agent.conf` |
| ‏`wazuh-control info` | ‏wazuh، root | نسخه | `/var/ossec/bin/wazuh-control info` |
| ‏`filebeat test output` | ‏wazuh، root | ‏hop 8 | `filebeat test output` |
| ‏`L1-03-Invoke-LabCanary.ps1` | ویندوز، PowerShell admin | ‏canary ‏Sysmon، Security، FW01 | `.\L1-03-Invoke-LabCanary.ps1` |
| ‏`L1-03-lab-health-check.py` | ‏SRV-LNX01 | بررسی canary‌ها در indexer | `python3 L1-03-lab-health-check.py --since 2026-12-05T11:30:00Z --insecure` |
| ‏DQL ‏canary | ‏Wazuh، Threat Hunting | دیدن canary‌ها | `rule.groups:l103_canary` |
| ‏`so-status` | ‏so01، bash | سلامت سرویس‌های SO | `sudo so-status` |
| ‏`tcpdump` روی bond0 | ‏so01 | اثبات east-west | `sudo tcpdump -ni bond0 -c 10 'port 88 and host 10.10.10.10'` |
| ‏Hunt | ‏SOC | ‏Kerberos در Zeek | `destination.ip:10.10.10.10 AND destination.port:88` |
| ‏`so-firewall includehost` | ‏so01 | دسترسی analyst | `sudo so-firewall includehost analyst 10.10.10.21` |

نمادهای `\|` در جدول بالا فقط برای Markdown است. در shell خود `|` را بنویس.

## 8. سؤال‌های آزمون

پاسخ‌ها در «پاسخ‌نامه‌ی آزمون» بعد از بخش 10 آمده‌اند. اول خودت حل کن.

**سؤال 1 (چندگزینه‌ای، آسان)** : چرا bridge ‏attacker در این lab ‏(vmbr2) هیچ پورت فیزیکی و هیچ IP ای روی host ندارد؟
الف) چون OVS روی bridge با پورت فیزیکی کار نمی‌کند.
ب) تا ترافیک attacker فقط از MikroTik بتواند بیرون برود و host از آن segment در دسترس نباشد.
ج) چون Kali به DHCP نیاز ندارد.
د) تا Security Onion ترافیک آن را ببیند.

**سؤال 2 (چندگزینه‌ای، آسان)** : کدام دستور startup script ‏GPO را روی WS01 اجرا می‌کند؟
الف) `gpupdate /force`
ب) `gpupdate /target:computer`
ج) reboot ماشین
د) `Invoke-GPUpdate -RandomDelayInMinutes 0`

**سؤال 3 (پاسخ کوتاه)** : چرا پارامتر `-OUPath` در `Add-Computer` برای این lab حیاتی است؟ اگر نباشد، کامپیوتر کجا می‌رود و چه اثری دارد؟

**سؤال 4 (پاسخ کوتاه)** : چرا startup script ‏Sysmon را از تب Scripts با `powershell.exe -ExecutionPolicy Bypass` ثبت کردیم؟ کنترل امنیتی واقعی این روش چیست؟

**سؤال 5 (چندگزینه‌ای، متوسط)** : کدام روش در Proxmox، ترافیک VM به VM را دقیق به sensor کپی می‌کند بدون این‌که بقیه‌ی VM‌ها همه‌ی ترافیک را بگیرند؟
الف) Linux bridge با `bridge-ageing 0`
ب) ‏OVS mirror با `select-all=true` و پورت خروجی tap ‏sensor
ج) promiscuous mode داخل VM ‏sensor
د) ‏`tc mirred` روی خود bridge

**سؤال 6 (خواندن log)** : این خط روی MikroTik دیده شده، در حالی که هیچ تستی در جریان نبوده :

```text
 14:03:11 firewall,info ATK-ESCAPE forward: in:ether3 out:ether2, connection-state:new src-mac bc:24:11:63:99:05, proto UDP, 10.10.99.5:51234->8.8.8.8:53, len 62
```

چه اتفاقی افتاده؟ آیا ترافیک به مقصد رسیده؟ قدم بعدی تو چیست؟

**سؤال 7 (خواندن خروجی)** : بعد از راه‌اندازی دوباره‌ی Proxmox host، روی so01 هیچ ترافیکی دیده نمی‌شود. خروجی :

```text
# ovs-vsctl list mirror
(خالی)
# qm config 160 | grep -E 'hookscript|net1'
net1: virtio=BC:24:11:16:00:61,bridge=vmbr1,firewall=1
hookscript: local:snippets/L1-03-pve-span-hook.sh
```

دو دلیل محتمل را نام ببر و رفع هر کدام را بگو.

**سؤال 8 (نوشتن query)** : یک DQL برای Threat Hunting ‏Wazuh بنویس که همه‌ی canary‌های host ‏WS02 را نشان دهد (Sysmon و Security)، بدون این‌که شماره‌ی rule‌ها را حفظ باشی.

**سؤال 9 (نوشتن rule)** : یک rule ‏Wazuh بنویس که canary ‏SSH ‏SRV-LNX01 را با level 3 و group ‏`l103_canary` علامت بزند. parent آن rule داخلی 5710 است و کاربر canary ‏`l103canary`. شماره‌ی 101302 را استفاده کن.

**سؤال 10 (چندگزینه‌ای، متوسط)** : فقط WS01 را به snapshot یک ماه پیش برمی‌گردانی و DC01 را نه. محتمل‌ترین مشکل؟
الف) USN rollback روی DC01
ب) شکست secure channel ‏WS01 چون password حساب کامپیوتر عوض شده
ج) پاک شدن GPO‌ها
د) ‏agent ‏Wazuh ‏ID جدید می‌گیرد

**سؤال 11 (پاسخ کوتاه)** : در طراحی زمان، چرا DC01 نباید از FW01 زمان بگیرد وقتی FW01 از DC01 می‌گیرد؟ این خطا چه علامتی دارد؟

**سؤال 12 (پاسخ کوتاه)** : چرا enrollment ‏Wazuh را با password بستیم؟ یک سناریوی سوءاستفاده بگو.

**سؤال 13 (مصاحبه‌ای، از بینش 6.1)** : مدیر پروژه می‌گوید «dashboard می‌گوید همه‌ی agent‌ها Active هستند، پس جمع‌آوری کامل است. امضا کنیم؟» چه جواب می‌دهی؟

**سؤال 14 (مصاحبه‌ای، از بینش 6.3)** : ‏canary ‏4625 روی یک host ‏PASS شده. همکارت نتیجه می‌گیرد audit policy دامنه روی آن host اعمال شده. درست است؟ چرا؟

**سؤال 15 (مصاحبه‌ای، از بینش 6.4)** : چطور در پنج دقیقه ثابت می‌کنی sensor شبکه‌ات lateral movement را می‌بیند؟

**سؤال 16 (خواندن خروجی)** : ‏Kali در تست داخلی به 192.168.50.1 ‏ping نمی‌زند، ولی `ip -br addr` روی آن این را نشان می‌دهد :

```text
eth0             UP             10.10.99.5/24
eth1             UP             192.168.50.87/24
```

چرا تست ping شکست خورده و این خروجی چه می‌گوید؟ اولین دستوری که روی Proxmox host می‌زنی چیست؟

**سؤال 17 (چندگزینه‌ای، متوسط)** : چرا HOME_NET ‏Security Onion فقط 10.10.10.0/24 است و attacker segment را ندارد؟
الف) چون Suricata فقط یک subnet می‌پذیرد.
ب) تا rule‌هایی که جهت EXTERNAL_NET به HOME_NET دارند، ترافیک attacker را مثل ترافیک بیرونی ببینند.
ج) چون vmbr2 ‏mirror نمی‌شود.
د) چون Zeek ‏IP خصوصی را نادیده می‌گیرد.

**سؤال 18 (پاسخ کوتاه)** : ‏Security Onion 2.4 ‏EOL است. چرا این lab هنوز آن را استفاده می‌کند، و همین تصمیم برای مشتری چرا غلط است؟

**سؤال 19 (سناریو)** : یک هفته بعد از تحویل، health check این را می‌دهد :

```text
FW01 canary from LAN                FAIL       0  -                     rule.id:101303 AND location:10.10.10.2
FW01 block from attacker            PASS       1  2026-12-13 09:14:51   rule.id:101230 AND location:10.10.10.2
```

‏heartbeat ‏MikroTik هم PASS است. محتمل‌ترین علت چیست، چطور ثابتش می‌کنی، و چرا این یافته از نظر امنیتی مهم است؟

**سؤال 20 (سناریو)** : 18 ژانویه 2027. در Wazuh از همه‌ی ویندوزها event ‏Application با source ‏`L103SysmonDeploy` و ID ‏101 آمده : `FAIL: hash of sysmonconfig.xml does not match manifest`. یک نفر صبح config را روی share عوض کرده. Sysmon روی host‌ها هنوز کار می‌کند. قدم به قدم چه می‌کنی؟

## 9. سؤال‌های مصاحبه

پاسخ‌ها در «پاسخ‌نامه‌ی مصاحبه» در انتهای فصل.

1. ‏[L1] قدم به قدم توضیح بده یک lab خانگی SOC را چطور می‌سازی. حداقل اجزا چیست؟
2. ‏[L1] تفاوت SPAN و TAP چیست؟ هر کدام کجا مناسب است؟
3. ‏[L1] در یک دامنه‌ی ویندوزی، روز اول کدام log‌ها را جمع می‌کنی؟
4. ‏[L2] چطور ثابت می‌کنی یک log source از ابتدا تا انتها کار می‌کند؟
5. ‏[L2] مشتری فقط SPAN روی uplink اینترنت به تو داده. چه چیزهایی را نمی‌بینی و چه کار می‌کنی؟
6. ‏[L2] ‏Sysmon را روی 500 endpoint چطور مستقر می‌کنی و config را هم‌گام نگه می‌داری؟
7. ‏[L2] چطور مطمئن می‌شوی VM ‏attacker در lab به شبکه‌ی واقعی راه ندارد؟
8. ‏[L2] اگر SIEM یک ساعت down باشد، چه چیزی از دست می‌رود؟
9. ‏[L2] مشتری کوچک با بودجه‌ی محدود : اول agent روی endpoint یا sensor شبکه؟
10. ‏[L3] معماری زمان را برای یک استقرار SOC طراحی کن. چرا مهم است؟
11. ‏[L3] در سند as-built یک استقرار SIEM چه چیزهایی می‌گذاری و چرا برای مشتری مهم است؟
12. ‏[L3] از یک بار بگو که lab یا ابزارت به تو دروغ گفت. چطور فهمیدی؟
13. ‏[L3] ابزاری که مشتری رویش حساب کرده EOL شده و نمی‌تواند فوراً عوضش کند. چه می‌کنی؟

## 10. افزوده‌ها

### 10.1 مقایسه‌ی baseline با نسخه‌های رسمی فعلی

تاریخ بررسی : 11 دسامبر 2026. ‏baseline ‏lab همان می‌ماند. فقط اثر تفاوت‌ها گفته شده.

| مورد | ‏baseline پروژه (دستور پروژه و soc-syllabus.md بخش 0) | وضعیت رسمی فعلی | اثر روی این فصل |
|---|---|---|---|
| ‏Wazuh | ‏4.x | ‏4.14.11 در 25 نوامبر 2026 آخرین نسخه‌ی 4.x در release notes است. 5.0 طبق منابع غیررسمی در مرحله‌ی RC است و GA آن را پیدا نکردم | بدون تغییر. نصب با assistant ‏4.14. مخزن بعد از نصب غیرفعال شد تا upgrade ناخواسته به 5.0 رخ ندهد. upgrade درجا از 4.x به 5.0 طبق مستندات beta پشتیبانی نمی‌شد |
| ‏Security Onion | ‏2.4 | ‏2.4 در 1 اکتبر 2026 ‏EOL شد. نسخه‌ی فعلی خط 3 است (3.0.0 در 31 مارس 2026 تا 3.4.0 در 2 نوامبر 2026، طبق وبلاگ). 3.x فقط Oracle Linux 9 را پشتیبانی می‌کند و انتقال از 2.4 نیاز به رفتن از Stenographer به Suricata برای PCAP دارد | بزرگ‌ترین تفاوت. lab روی 2.4.211 ماند، با ثبت ریسک در as-built و بخش 3.12. اگر روزی به 3.x رفتی : نصب تازه لازم است، رابط و منوها عوض شده‌اند، PCAP از Suricata می‌آید. فصل‌های L1-05 و L2-05 را با همان نسخه تطبیق بده |
| ‏Sysmon | ‏Sysmon روی Windows، فصل‌های قبل 15.21 با schema 4.91 | یک منبع غیررسمی از 15.22 در سپتامبر 2026 نام می‌برد. صفحه‌ی رسمی را با شماره‌ی نسخه ندیدم. Sysmon داخلی Windows 11 آزمایشی و پیش‌فرض خاموش است | اسکریپت startup هر نسخه‌ای را نصب می‌کند که روی share باشد. نسخه‌ی نصب‌شده را در as-built بنویس |
| ‏MITRE ATT&CK | ‏v20 | ‏v20.0 در 13 اکتبر 2026، و v20.1 در 5 نوامبر 2026 طبق changelog سایت | این فصل با v20.1. تکنیک خاموش کردن ابزار امنیتی T1685 زیر TA0112 است |
| ‏Windows | ‏Windows 11 و Server، فصل‌های قبل 24H2 و 2022 | ‏Windows 11 25H2 و Server 2025 موجودند | بدون تغییر. lab روی 24H2 و Server 2022 می‌ماند تا با نمونه‌های BASE-01 تا L1-02 یکی باشد |
| ‏hypervisor | تعریف نشده («hardware و hypervisor دارم») | ‏Proxmox VE 9.3 در 25 نوامبر 2026، طبق صفحه‌ی Proxmox | فرض این فصل Proxmox است، چون نام interface‌ها در L1-02 (`ens18`، `vtnet`) از virtio می‌آید. برای ESXi و Hyper-V جدول بخش 2.6 |
| ‏OPNsense | فصل L1-02 ‏26.x فرض کرده بود | ‏26.7 در 15 ژوئیه 2026 روی FreeBSD 15.1، با به‌روزرسانی‌های 26.7.x تا نوامبر | منوی rule‌ها به صفحه‌ی MVC رفته. outbound NAT به Source NAT |
| ‏RouterOS | ‏v7 | مستندات تا 7.25 | ‏CHR رایگان 1 Mbit/s در هر interface. trial ‏60 روزه |

### 10.2 افزوده‌های این فصل

- افزوده : canary برای هر source و اسکریپت `L1-03-lab-health-check.py`. دلیل : silence check ‏L1-02 فقط می‌گوید «چیزی رسیده»، canary می‌گوید «همان چیزی که ساختیم رسیده و rule رویش نشسته».
- افزوده : rule‌های canary در `L1-03-wazuh-rules.xml` با level 3 و group ‏`l103_canary`. دلیل : canary باید دیده شود ولی در صف triage مزاحم نباشد. ‏analyst می‌تواند با `not rule.groups:l103_canary` همه را کنار بگذارد.
- افزوده : enrollment ‏Wazuh با password. دلیل : enrollment باز یعنی ثبت agent جعلی و تزریق event جعلی از داخل LAN.
- افزوده : MikroTik attacker را از Wazuh و SO جدا می‌کند. دلیل : ابزار SOC نباید از segment مهاجم در دسترس باشد، حتی وقتی segment مدیریت جدا نداری.
- افزوده : manifest ‏SHA256 برای share ‏Sysmon و event ‏`L103SysmonDeploy` در Application. دلیل : تغییر نیمه‌کاره یا تصادفی روی share نباید بی‌صدا روی همه‌ی host‌ها اجرا شود، و نتیجه‌ی استقرار باید در SIEM دیده شود.
- افزوده : hookscript ‏Proxmox برای ساختن دوباره‌ی mirror. دلیل : mirror ‏OVS به پورتی اشاره می‌کند که با هر روشن شدن VM عوض می‌شود.
- افزوده : تست ایزوله از سمت hypervisor (ردیف 1 چک‌لیست). دلیل : یافته‌ی B سناریو.
- افزوده : اسکریپت join حالا OU را در هر حالت چک می‌کند و اگر کامپیوتر در Workstations نیست، با خطا تمام می‌شود. دلیل : یافته‌ی A.
- افزوده : جدول «شروع telemetry هر source» در as-built. دلیل : «چیزی پیدا نشد» فقط در بازه‌ی دارای داده معنی دارد.
- افزوده : rule ‏Suricata ‏canary مستقل از ET در `L1-03-suricata-canary.rules` با SID ‏1130001. دلیل : اگر ruleset ‏ET را عوض یا 2100498 را خاموش کنی، canary ‏SO نباید بی‌صدا بشکند. روش اضافه کردن rule محلی در SO 2.4 را در فایل توضیح داده‌ام و در موارد نامطمئن هست. بازه‌ی SID این فصل 1130001 تا 1130009 است.
- افزوده : backup ‏vzdump کنار snapshot. دلیل : snapshot روی همان دیسک است.
- افزوده : پیشنهاد برای مشتری : یک scheduled task روزانه با GPP، کنار startup script، تا host‌هایی که reboot نمی‌شوند هم config جدید Sysmon را بگیرند. در lab لازم نیست، پس فقط ثبت شد.
- افزوده : پیشنهاد برای فصل‌های بعد : L1-05 ‏SO را در کنار Wazuh استفاده می‌کند. L3-04 ‏Velociraptor را روی SRV-LNX01 یا یک VM جدید اضافه می‌کند. L2-07 شبکه‌ی جدای تحلیل بدافزار با REMnux و FLARE-VM را اضافه می‌کند. L3-03 ‏Atomic Red Team و Caldera را اضافه می‌کند. L3-06 ‏MISP و L3-07 ‏TheHive. هر کدام باید یک ردیف به چک‌لیست سلامت و یک سطر به as-built اضافه کند.

### 10.3 منابع چک‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| ‏documentation.wazuh.com، release notes ‏4.14.11 و فهرست release notes | آخرین نسخه‌ی 4.14، تاریخ 25 نوامبر 2026 |
| ‏documentation.wazuh.com، Quickstart ‏4.14 | ‏`curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh` و `-a`، فایل `wazuh-install-files.tar` و `wazuh-passwords.txt`، سخت‌افزار 4 vCPU، 8 GiB، 50 GB برای 1 تا 25 agent و 90 روز |
| ‏documentation.wazuh.com، Deployment variables for Windows ‏(4.14) | ‏`WAZUH_MANAGER`، `WAZUH_AGENT_NAME`، `WAZUH_AGENT_GROUP` با کاما، `WAZUH_REGISTRATION_PASSWORD`، نصب با `/q` |
| ‏Wazuh Google Group و پست‌های LinkedIn | فقط برای وضعیت 5.0 (beta و RC). منبع رسمی نیست |
| ‏blog.securityonion.net و docs.securityonion.net صفحه‌ی EOL | ‏EOL ‏2.4 در 1 اکتبر 2026، اعلام 6 ماهه در 1 آوریل 2026، نسخه‌های 3.0.0 تا 3.4.0، Oracle Linux 9 برای 3.x |
| ‏blog.securityonion.net، 2.4.211 و hotfix 7 آوریل 2026 | آخرین نسخه‌ی 2.4 |
| ‏docs.securityonion.net، Hardware ‏2.4 | ‏Standalone: 4 core، 24 GB، 200 GB، 2 NIC. Eval کمتر؛ عدد RAM ‏Eval را مطمئن نیستم |
| ‏docs.securityonion.net، Proxmox ‏(2.4 و 3) | ‏passthrough یا NIC مجازی، خاموش کردن offload با ethtool در post-up، نکته‌ی MTU ‏9000 برای Proxmox 9 در مستندات 3 |
| ‏docs.securityonion.net، Firewall و so-allow ‏2.4 | ‏`so-allow` جایگزین شده با Administration، Configuration، firewall، hostgroups و `so-firewall includehost analyst` |
| ‏forum.proxmox.com (چند thread) | فقط رفتار مشاهده‌شده : OVS mirror با `select-all` کار کرده، `tc mirred` فقط broadcast نشان داده، `bridge-ageing 0` گاهی کار نکرده، firewall ‏Proxmox مانع sniffing بوده |
| ‏help.mikrotik.com و manual.mikrotik.com ‏(7.24 و 7.25)، CHR licensing | ‏Free با 1 Mbit/s در هر interface، trial ‏60 روزه با `/system license renew` |
| ‏proxmox.com، press release و What's new ‏9.3 | ‏Proxmox VE 9.3، 25 نوامبر 2026، پایه‌ی Debian 13 |
| ‏docs.opnsense.org، 26.7 series و forum.opnsense.org | ‏26.7 در 15 ژوئیه 2026، FreeBSD 15.1، rule‌ها روی MVC/API، Source NAT |
| ‏learn.microsoft.com، صفحه‌ی Sysmon، و Sysinternals blog | صفحه‌ی Sysmon و Sysmon داخلی Windows 11. نسخه‌ی 15.22 فقط از منبع غیررسمی |
| ‏attack.mitre.org، Updates و changelog | ‏v20 در 13 اکتبر 2026 و v20.1 در 5 نوامبر 2026 |
| ‏attack.mitre.org، TA0112 و T1685 | ‏T1685 ‏Disable or Modify Tools زیر Defense Impairment. صفحه‌ی T1562 هنوز وجود دارد |

### 10.4 موارد نامطمئن برای تأیید در lab

1. ‏syntax ‏OVS در `/etc/network/interfaces` ‏Proxmox 9.3 (`ovs_type OVSBridge` بدون `ovs_ports`) و این‌که tap‌های VM خودکار به OVS bridge اضافه می‌شوند.
2. این‌که OVS پورت خروجی mirror را از forwarding عادی کنار می‌گذارد و `ovs-vsctl clear bridge vmbr1 mirrors` ردیف mirror را حذف می‌کند.
3. نام tap ‏(`tap160i1`) با `firewall=0`، و نام پورت‌های واسط وقتی firewall روشن است.
4. ترتیب phase‌های hookscript ‏Proxmox (`pre-start`، `post-start`، `pre-stop`، `post-stop`) و این‌که `post-start` بعد از ساخته شدن tap اجرا می‌شود.
5. لازم بودن یا نبودن خاموش کردن offload روی tap، و این‌که `ethtool -K` روی tap همه‌ی گزینه‌ها را می‌پذیرد.
6. ترتیب نام‌گذاری ether1 تا ether3 در CHR بر اساس ترتیب NIC‌های Proxmox.
7. شکل دقیق خط log ‏RouterOS برای rule با `log-prefix` و action ‏drop، و topic آن (`firewall,info`).
8. پیش‌فرض `send-redirects` در RouterOS 7 و رفتار Windows 11 با ICMP redirect.
9. رفتار conntrack ‏RouterOS در hairpin یک‌طرفه، و این‌که rule بدون `connection-state` کافی است.
10. منوهای دقیق OPNsense 26.7 برای rule‌ها، alias، NAT و Remote logging.
11. ‏`--ostype win11` برای Server 2022 در Proxmox و پیش‌فرض بودن `vmgenid` برای VM جدید.
12. ‏`DomainMode` ‏Windows2016Domain به‌عنوان بالاترین سطح برای Server 2022 در `Install-ADDSForest` با `WinThreshold`.
13. این‌که DC01 به‌عنوان PDC با `reliable:yes` به chrony کلاینت لینوکس پاسخ می‌دهد بدون تنظیم اضافه‌ی NtpServer.
14. پیش‌فرض Windows 11 برای audit ‏Logon (Success و Failure) بدون GPO. پاسخ سؤال 14 و یافته‌ی A به آن تکیه دارد.
15. این‌که 4625 برای `net use \\127.0.0.1\IPC$` با حساب ناموجود روی همان host ثبت می‌شود، و این‌که rule داخلی Wazuh برای آن 60122 است.
16. شماره‌ی rule داخلی 5710 برای `Invalid user` در sshd و این‌که `BatchMode=yes` هنوز این خط را تولید می‌کند.
17. ‏parent ‏rule‌های canary ‏Sysmon (61603 و 61618، همان L1-02) و این‌که یک rule داخلی 92xxx روی `cmd.exe` با parent ‏powershell.exe زودتر منطبق نمی‌شود. با `wazuh-logtest -v` یا API ‏logtest تست کن.
18. نام دقیق قابلیت eventcreate برای source جدید (`/SO`) و محدوده‌ی ID 1 تا 1000.
19. این‌که لاگ verbose ‏MSI ‏Wazuh مقدار `WAZUH_REGISTRATION_PASSWORD` را می‌نویسد یا نه.
20. شکل خروجی `agent_control -l` و `agent_groups -s -q` در 4.14.11.
21. نسخه‌ی OpenSearch که `filebeat test output` نشان می‌دهد.
22. نام interface ‏bond0 در SO 2.4، نام فیلدها و مقادیر `event.dataset` در Hunt ‏2.4، و فعال بودن پیش‌فرض SID ‏2100498 در ruleset ‏SO.
23. حداقل RAM نوع Eval در SO 2.4 (8 یا 16 GB).
24. روش اضافه کردن rule محلی Suricata در SO 2.4.70 به بعد (صفحه‌ی Detections) که در فایل rule توضیح داده شده.
25. شکل خط journal ‏Proxmox برای `qm set` (`update VM 199: -net1 ...`).
26. ‏sub-technique‌های T1685 در v20.1 و این‌که T1562.001 دقیقاً به T1685 منتقل شده.
27. این‌که `Get-WindowsOptionalFeature -FeatureName Sysmon` نام درست قابلیت Sysmon داخلی است (از BASE-01 به ارث رسیده).
28. رفتار `Sysmon64.exe -c` وقتی config تغییر نکرده، و این‌که Sysmon هنگام نصب binary را در `C:\Windows` کپی می‌کند.
29. نسخه‌ی 15.22 ‏Sysmon.
30. سرعت ارسال CHR بعد از پایان trial.

## پاسخ‌نامه‌ی آزمون

**پاسخ 1 : ب.**
بدون پورت فیزیکی، تنها راه خروج ترافیک از vmbr2، VM‌هایی هستند که روی آن NIC دارند، یعنی فقط MikroTik.
بدون IP روی host، Kali نمی‌تواند به رابط مدیریتی Proxmox برسد.
الف غلط است، OVS با پورت فیزیکی هم کار می‌کند. د غلط است، vmbr2 اصلاً mirror نمی‌شود.

**پاسخ 2 : ج.**
‏startup script فقط در boot اجرا می‌شود. `gpupdate /force` فقط policy را تازه می‌کند و برای برخی تنظیم‌ها پیشنهاد reboot می‌دهد. `Invoke-GPUpdate` همان gpupdate از راه دور است.

**پاسخ 3 :**
بدون `-OUPath` کامپیوتر در container پیش‌فرض `CN=Computers` ساخته می‌شود.
‏container مثل OU نیست و GPO به آن link نمی‌شود. پس GPO‌های audit و Sysmon که به OU ‏Workstations ‏link هستند رویش اعمال نمی‌شوند.
نتیجه : host بدون Sysmon و بدون command line در 4688، بدون هیچ خطایی. یافته‌ی A همین است.

**پاسخ 4 :**
تب PowerShell Scripts از execution policy خود ماشین پیروی می‌کند و اسکریپت بدون امضا از UNC معمولاً بی‌صدا اجرا نمی‌شود.
با powershell.exe و `-ExecutionPolicy Bypass` اجرا قابل پیش‌بینی می‌شود.
‏execution policy مرز امنیتی نیست. کنترل واقعی ACL ‏share و پوشه است : فقط Domain Admins و SYSTEM بنویسند. manifest ‏hash یک کنترل کمکی برای تغییر تصادفی است.

**پاسخ 5 : ب.**
‏OVS mirror با پورت خروجی مشخص فقط به sensor کپی می‌دهد.
الف bridge را hub می‌کند و طبق گزارش‌ها همیشه کار نمی‌کند. ج بی‌اثر است وقتی bridge بسته را به پورت sensor نمی‌فرستد. د طبق گزارش‌های انجمن روی Linux bridge فقط broadcast را نشان داده.

**پاسخ 6 :**
‏Kali سعی کرده DNS را مستقیم از 8.8.8.8 بپرسد. rule ‏ATK-ESCAPE روی MikroTik آن را drop کرده؛ prefix همین را می‌گوید. پس به مقصد نرسیده.
‏`out:ether2` فقط یعنی router می‌خواست آن را به سمت route پیش‌فرض بفرستد.
قدم بعدی : روی Kali بفهم کدام process این را فرستاد (`ss -unp`، history، ابزارهایی که resolver خودشان را دارند). بعد تست ردیف 1 از سمت hypervisor، تا مطمئن شوی مسیر دیگری برای خروج نیست.
این یک benign true positive محتمل است : ابزاری با resolver ثابت. ولی تا شاهد نداری، «احتمالاً» بنویس.

**پاسخ 7 :**
دلیل 1 : `firewall=1` روی net1. tap ‏SO پشت یک bridge واسط است و hookscript پورت `tap160i1` را روی vmbr1 پیدا نمی‌کند. رفع : `qm set 160 --net1 virtio,bridge=vmbr1,firewall=0`، و restart ‏VM.
دلیل 2 : hookscript اجرا نشده یا شکست خورده، مثلاً چون storage ‏`local` محتوای snippets را ندارد یا فایل قابل اجرا نیست. رفع : `pvesm status`، `ls -l /var/lib/vz/snippets/`، و journal ‏Proxmox هنگام start ‏VM.
بعد از رفع، `ovs-vsctl list mirror` و شمارنده‌ی `tx_packets`.

**پاسخ 8 :**

```text
agent.name:WS02 and rule.groups:l103_canary
```

‏group را rule‌های این فصل اضافه می‌کنند. query با group به شماره‌ی rule وابسته نیست و اگر روزی canary جدیدی اضافه شد، خودکار شامل می‌شود.

**پاسخ 9 :**

```xml
<group name="local,l103,l103_canary,">
  <rule id="101302" level="3">
    <if_sid>5710</if_sid>
    <match>l103canary</match>
    <description>L1-03 canary: SSH invalid user l103canary on $(hostname)</description>
  </rule>
</group>
```

‏parent ‏5710 خودش level بالاتری دارد. فرزند با level 3 جایگزینش می‌شود، چون فرزند منطبق برنده است. پس canary در صف triage با شدت پایین دیده می‌شود، نه به‌عنوان تلاش واقعی برای login.
با `wazuh-logtest -v` روی خط `Invalid user l103canary from 127.0.0.1 port 51522` تست کن.

**پاسخ 10 : ب.**
‏WS01 هر 30 روز password حساب کامپیوترش را عوض می‌کند. snapshot قدیمی password قدیمی را دارد و DC01 آن را نمی‌پذیرد.
الف فقط وقتی پیش می‌آید که خود DC به عقب برگردد و DC دیگری باشد. د نادرست است؛ client.keys با snapshot برمی‌گردد و ID همان است.

**پاسخ 11 :**
حلقه یعنی هیچ‌کدام مرجع واقعی ندارند. هر دو به هم اعتماد می‌کنند و با هم آرام drift می‌کنند.
علامتش : هیچ خطایی نیست. ‏`w32tm /query /status` روی DC01 ‏source را FW01 نشان می‌دهد و stratum بالا می‌رود. اختلاف با زمان واقعی روزبه‌روز بیشتر می‌شود، ولی همه‌ی ماشین‌ها با هم هماهنگ‌اند، پس تا وقتی evidence بیرونی (مثلاً log یک سرویس ابری) را کنار lab نگذاری، دیده نمی‌شود.

**پاسخ 12 :**
‏enrollment بدون password یعنی هر ماشینی که به 1515 برسد agent می‌شود.
سوءاستفاده : مهاجم داخل LAN یک agent به نام شبیه WS01 ثبت می‌کند و event جعلی می‌فرستد، مثلاً logon‌های جعلی برای گمراه کردن تحلیل‌گر، یا سیل event برای پر کردن صف و دیسک. یا agent را با نام host واقعی ثبت می‌کند و تحلیل را خراب می‌کند.
‏password این را کامل حل نمی‌کند، ولی مانع اول است.

**پاسخ 13 :**
نه هنوز.
‏Active یعنی agent به manager وصل است. نمی‌گوید Sysmon نصب است، audit درست است، channel در agent.conf هست یا rule ای رویش می‌نشیند.
پیشنهاد : canary برای هر source، و امضا وقتی همه PASS شدند. در همین فصل WS02 ‏Active بود و Sysmon نداشت.

**پاسخ 14 :**
نه.
‏audit پیش‌فرض ویندوز هم logon ناموفق را ثبت می‌کند. پس 4625 با GPO و بدون GPO ثبت می‌شود و canary آن تفاوت را نمی‌بیند.
برای اثبات GPO باید چیزی را تست کنی که فقط GPO روشنش می‌کند : 4688 با command line، یا `gpresult` و `auditpol`. یافته‌ی A دقیقاً همین بود.

**پاسخ 15 :**
یک جریان east-west شناخته‌شده تولید کن، مثلاً Kerberos از یک workstation به DC (`klist purge` و دسترسی به یک share روی DC)، و در sensor دنبالش بگرد : `tcpdump` روی interface ‏sniffing یا Hunt در SO برای `destination.port:88`.
اگر فقط ترافیک به gateway دیده می‌شود، SPAN فقط uplink است.

**پاسخ 16 :**
‏ping از eth0 رفته، چون route پیش‌فرض Kali از eth0 و MikroTik است، و MikroTik آن را drop کرده. پس تست «درست» شکست خورده.
ولی eth1 یعنی Kali مستقیم روی شبکه‌ی خانه هم هست و هر ابزاری که آن interface را انتخاب کند، بدون عبور از MikroTik به آن‌جا می‌رسد.
اولین دستور روی Proxmox host : `qm config 199 | grep -E '^net'`، و بعد log ‏Proxmox برای این‌که کی اضافه شده.

**پاسخ 17 : ب.**
‏rule‌های ET بیشتر جهت `$EXTERNAL_NET -> $HOME_NET` یا برعکس دارند. اگر attacker segment داخل HOME_NET باشد، ترافیک مهاجم «داخلی» دیده می‌شود و خیلی از rule‌ها fire نمی‌شوند.
ج درست است که vmbr2 ‏mirror نمی‌شود، ولی دلیل تعریف HOME_NET نیست؛ ترافیک attacker به LAN از vmbr1 دیده می‌شود.

**پاسخ 18 :**
در lab : sensor ایزوله است، به اینترنت راه ندارد، و baseline پروژه ثابت است تا فصل‌ها با هم سازگار بمانند. ریسک ثبت شده.
برای مشتری غلط است، چون sensor در شبکه‌ی واقعی ترافیک واقعی و مهاجم واقعی می‌بیند و نرم‌افزار بدون patch امنیتی خودش یک سطح حمله است. همچنین پشتیبانی و مسئولیت قراردادی تو را زیر سؤال می‌برد.

**پاسخ 19 :**
محتمل‌ترین علت : rule ‏BUILD WINDOW روی FW01 دوباره روشن شده. canary از LAN به خود FW01 روی 65001 با rule «LAN net به any» ‏pass شده، پس block و log نشده. ‏canary از attacker هنوز block می‌شود، چون attacker از LAN net نیست.
اثبات : در GUI ‏FW01 وضعیت rule 4، و از WS01 ‏`Test-NetConnection 1.1.1.1 -Port 443`. اگر True است، اینترنت LAN باز است.
اهمیت : lab ای که برای L2-07 نمونه‌ی بدافزار می‌گیرد، نباید اینترنت داشته باشد. این یعنی یک تغییر کنترل‌نشده روی firewall. چه کسی و کی را از System، Configuration، History ‏OPNsense پیدا کن.
یک علت دیگر کم‌احتمال‌تر : rule داخلی 87701 بعد از upgrade شماره یا رفتار عوض کرده. با logtest روی یک خط filterlog رد یا قبولش کن.

**پاسخ 20 :**
1. ‏evidence ‏event‌ها را نگه دار : زمان اولین 101 روی هر host.
2. روی DC01 ‏hash فعلی فایل‌ها را با manifest مقایسه کن : `Get-FileHash C:\Deploy\Sysmon\*`.
3. چه کسی فایل را عوض کرده؟ `Get-Item ... | Select-Object LastWriteTimeUtc` و `Get-Acl` برای owner. اگر file auditing روی آن پوشه نیست، این یک کمبود است که ثبت می‌کنی. بپرس تغییر در change log ثبت شده یا نه.
4. محتوای config جدید را بخوان و با نسخه‌ی قبل diff کن. دنبال exclusion‌های پهن باش، مثلاً exclude کل `C:\Users` یا یک Image مشخص. یک exclusion بد روی همه‌ی host‌ها نقطه‌ی کور می‌سازد، و این همان کاری است که مهاجمی با دسترسی به share می‌کند.
5. اگر تغییر مجاز و درست است : manifest را به‌روز کن، یک host آزمایشی را reboot کن، event ‏100 و canary را ببین، بعد بقیه.
6. اگر مجاز نیست : فایل را از backup برگردان، ACL ‏share را بازبینی کن، و موضوع را به‌عنوان یک حادثه‌ی احتمالی escalate کن.
نکته : اسکریپت درست رفتار کرد. FAIL و «هیچ تغییری نده» بهتر از اجرای بی‌صدای فایلی است که کسی تأییدش نکرده.

## پاسخ‌نامه‌ی مصاحبه

### پاسخ 1 ‏[L1] : ساخت lab خانگی SOC

پاسخ نمونه :
- سه segment : شبکه‌ی سازمان، segment ایزوله‌ی attacker، و uplink فقط برای firewall.
- یک دامنه‌ی AD با یک DC و دو کلاینت، یک سرور Linux.
- ‏SIEM با agent روی همه‌ی host‌ها، Sysmon با GPO، syslog از firewall و router.
- یک sensor شبکه با mirror روی کل LAN.
- تست ایزوله، health check با canary، snapshot.

چیزی که مصاحبه‌گر واقعاً می‌سنجد : این‌که lab را برای تولید telemetry قابل اعتماد می‌سازی یا فقط برای اجرای ابزار حمله.
پاسخ ضعیف : «Kali و یک ویندوز آسیب‌پذیر روی VirtualBox با NAT.» ضعیف است چون ایزوله نیست، SIEM ندارد، و هیچ راهی برای اثبات چیزی نیست.
سؤال بعدی محتمل : «چطور می‌دانی SIEM‌ات واقعاً همه را می‌بیند؟» پاسخ کوتاه : با canary برای هر source و بررسی marker در index.

### پاسخ 2 ‏[L1] : SPAN و TAP

پاسخ نمونه :
- ‏SPAN : switch یک کپی از پورت یا VLAN را به پورت مقصد می‌فرستد. ارزان و رایج. زیر بار drop می‌کند و خطاهای لایه‌ی 1 و 2 را نمی‌دهد.
- ‏TAP : کپی سخت‌افزاری از یک لینک. بدون drop و مستقل از config ‏switch. گران‌تر و فقط یک لینک.
- انتخاب : TAP برای لینک‌های حیاتی مثل لبه‌ی اینترنت. SPAN برای پوشش گسترده‌تر داخلی.

می‌سنجد : این‌که می‌دانی sensor چه چیزی را از دست می‌دهد.
پاسخ ضعیف : «یکی‌اند، هر دو ترافیک را کپی می‌کنند.» محدودیت SPAN زیر بار را جا انداخته.
سؤال بعدی : «از کجا می‌فهمی SPAN بسته drop می‌کند؟» پاسخ کوتاه : شمارنده‌ی drop در sensor و switch، و شکاف‌های TCP در Zeek ‏(missed bytes در conn log).

### پاسخ 3 ‏[L1] : log‌های روز اول در دامنه‌ی ویندوزی

پاسخ نمونه :
- ‏Security همه‌ی DC‌ها : 4624، 4625، 4768، 4769، 4776، 4720 تا 4740، 4728 و 4732 و 4756.
- ‏Security همه‌ی host‌ها با 4688 و command line.
- ‏Sysmon روی همه‌ی host‌ها با config نگهداری‌شده.
- ‏PowerShell 4104.
- ‏System برای 7045 و 104.
- و قبل از همه : audit policy درست، وگرنه هیچ‌کدام وجود ندارند.

می‌سنجد : اولویت‌بندی، و این‌که می‌دانی بدون audit policy هیچ event ای نیست.
پاسخ ضعیف : «همه‌ی log‌ها.» هزینه و نویز را در نظر نمی‌گیرد و اولویت ندارد.
سؤال بعدی : «اگر فقط می‌توانستی یک چیز جمع کنی؟» پاسخ کوتاه : Security ‏DC‌ها، چون هویت در بیشتر حمله‌ها مسیر اصلی است.

### پاسخ 4 ‏[L2] : اثبات end-to-end یک log source

پاسخ نمونه :
- یک event شناخته‌شده با marker یکتا روی source بساز.
- اول روی خود source چک کن که نوشته شده.
- بعد در SIEM دنبال همان marker بگرد، با rule ای که رویش نشسته.
- اگر نرسید، hop به hop از مبدأ جلو برو.
- این را دوره‌ای و خودکار اجرا کن.

می‌سنجد : این‌که «agent سبز» را با «داده‌ی درست» قاطی نمی‌کنی. این یکی از سؤال‌هایی است که جواب بدیهی‌اش غلط است.
پاسخ ضعیف : «وضعیت agent را در dashboard می‌بینم.» اتصال را ثابت می‌کند، نه داده را. channel گم‌شده یا audit خاموش را نمی‌گیرد.
سؤال بعدی : «canary شما ممکن است PASS شود ولی چیز مهمی خراب باشد؟» پاسخ کوتاه : بله. canary فقط چیزی را ثابت می‌کند که مستقیم تست می‌کند. 4625 بدون GPO هم ثبت می‌شود.

### پاسخ 5 ‏[L2] : SPAN فقط روی uplink

پاسخ نمونه :
- نمی‌بینم : همه‌ی ترافیک east-west. lateral movement، SMB و RDP داخلی، Kerberos، DNS داخلی بین کلاینت و DC، انتقال داده به یک staging server داخلی.
- می‌بینم : C2 و exfiltration به بیرون، DNS ‏forwarder به بیرون (نه query خود کلاینت‌ها).
- کار : محدودیت را در as-built و قرارداد بنویس. با endpoint telemetry ‏(Sysmon 3، 4624 نوع 3) جبران کن. برای گسترش SPAN به VLAN سرورها و DC برنامه بده.

می‌سنجد : شناخت نقاط کور و صداقت با مشتری.
پاسخ ضعیف : «کافی است، حمله‌ها از بیرون می‌آیند.» lateral movement را نادیده می‌گیرد.
سؤال بعدی : «اگر فقط یک VLAN دیگر بدهند، کدام؟» پاسخ کوتاه : VLAN ‏DC‌ها و سرورهای حیاتی.

### پاسخ 6 ‏[L2] : Sysmon روی 500 endpoint

پاسخ نمونه :
- ‏config نگهداری‌شده (sysmon-modular یا مشابه) در Git، با بازبینی هر تغییر.
- استقرار : GPO با startup script به‌علاوه‌ی scheduled task روزانه، یا ابزار مدیریت نرم‌افزار موجود.
- اسکریپت idempotent : نصب اگر نیست، `-c` اگر config عوض شده.
- ‏share فقط برای admin قابل نوشتن، با hash.
- گزارش وضعیت : event نتیجه‌ی استقرار به SIEM، و canary یا شمارش host‌های دارای Sysmon در SIEM در برابر inventory.
- ‏rollout مرحله‌ای : اول چند host آزمایشی، سنجش حجم event.

می‌سنجد : فکر کردن در مقیاس : drift، امنیت مسیر استقرار، سنجش.
پاسخ ضعیف : «با GPO نصبش می‌کنم.» نه به‌روزرسانی config را می‌گوید، نه سنجش، نه امنیت share.
سؤال بعدی : «اگر config جدید حجم event را سه برابر کرد؟» پاسخ کوتاه : به همان چند host آزمایشی rollback، exclusion دقیق، و سنجش دوباره قبل از rollout.

### پاسخ 7 ‏[L2] : جلوگیری از فرار VM ‏attacker

پاسخ نمونه :
- ‏segment جدا بدون پورت فیزیکی و بدون IP روی hypervisor.
- تنها خروج از یک router با rule صریح : فقط به LAN ‏lab، drop و log برای بقیه.
- ‏firewall لبه که به segment ‏attacker ‏route ندارد.
- تست از داخل attacker و تست از سمت hypervisor، چون یک NIC دوم router را دور می‌زند.
- پایش log‌های drop به‌عنوان نشانه‌ی تلاش برای فرار.

می‌سنجد : دفاع در عمق و آگاهی از دور زدن کنترل.
پاسخ ضعیف : «روی host-only گذاشتمش.» host-only در بیشتر hypervisor‌ها یعنی دسترسی به host، و گاهی با تنظیم اشتباه به بیرون.
سؤال بعدی : «اگر attacker اینترنت لازم داشت؟» پاسخ کوتاه : دانلود روی VM جدا، انتقال با hash، و برگرداندن attacker به segment ایزوله.

### پاسخ 8 ‏[L2] : SIEM یک ساعت down

پاسخ نمونه :
- ‏agent‌ها صف محلی دارند و event‌ها را بعداً می‌فرستند، تا ظرفیت صف. بعد از آن drop.
- ‏syslog روی UDP همان یک ساعت را کامل از دست می‌دهد. هیچ صفی نیست.
- ‏event‌هایی که بعداً می‌رسند، `timestamp` زمان رسیدن را می‌گیرند، نه زمان وقوع. rule‌های frequency ممکن است اشتباه fire شوند یا نشوند.
- اگر Security log روی host در این مدت پر و بازنویسی شود، آن event‌ها برای همیشه رفته‌اند.

می‌سنجد : شناخت واقعی خط لوله. جواب بدیهی («هیچ، agent‌ها buffer دارند») ناقص است.
پاسخ ضعیف : «هیچ، بعداً می‌رسند.» ‏syslog، محدودیت buffer و اثر زمان را نادیده گرفته.
سؤال بعدی : «چطور شکاف را پیدا می‌کنی؟» پاسخ کوتاه : heartbeat و silence check برای منبع‌های syslog، و مقایسه‌ی زمان event با زمان دریافت برای agent‌ها.

### پاسخ 9 ‏[L2] : agent یا sensor برای مشتری کوچک

پاسخ نمونه :
- معمولاً اول agent روی DC‌ها و سرورهای حیاتی، بعد workstation‌ها. دلیل : بیشتر حمله‌ها هویت و endpoint را درگیر می‌کنند، و agent داده‌ی غنی‌تر با هزینه‌ی کمتر می‌دهد.
- ‏sensor شبکه دوم، اول روی لبه‌ی اینترنت : C2 و exfiltration، و دستگاه‌هایی که agent نمی‌پذیرند.
- استثنا : محیطی با دستگاه‌های بدون agent زیاد (OT، IoT، پزشکی) که sensor را جلو می‌آورد.

می‌سنجد : تصمیم بر پایه‌ی تهدید و هزینه، نه سلیقه.
پاسخ ضعیف : «هر دو را لازم داریم.» درست است ولی به سؤال اولویت جواب نمی‌دهد.
سؤال بعدی : «با TLS همه‌جا، sensor شبکه هنوز ارزش دارد؟» پاسخ کوتاه : بله. metadata، SNI، JA3 و JA4، certificate، الگوی beacon و حجم، همه بدون decrypt (BASE-05).

### پاسخ 10 ‏[L3] : معماری زمان

پاسخ نمونه :
- یک منبع مرجع برای همه : در دامنه PDC emulator، که خودش از یک منبع بیرونی یا یک منبع داخلی قابل اعتماد می‌گیرد.
- تجهیزات شبکه و Linux‌ها از همان منبع، نه هر کدام از pool جدا.
- همه‌ی log‌ها به UTC، یا حداقل با offset.
- پرهیز از حلقه.
- پایش اختلاف ساعت و event تغییر ساعت (4616).
- چرا : timeline حادثه دقت ثانیه لازم دارد، همبستگی rule‌ها به پنجره‌ی زمانی وابسته است، و Kerberos بیشتر از 5 دقیقه اختلاف را رد می‌کند.

می‌سنجد : این‌که زمان را زیرساخت evidence می‌دانی، نه جزئیات IT.
پاسخ ضعیف : «همه NTP دارند.» ساختار، حلقه و time zone را نادیده می‌گیرد.
سؤال بعدی : «مهاجم ساعت یک host را عوض کرد. چطور می‌فهمی؟» پاسخ کوتاه : 4616، اختلاف بین زمان event و timestamp دریافت در SIEM، و ترتیب ناممکن event‌ها در timeline.

### پاسخ 11 ‏[L3] : سند as-built

پاسخ نمونه :
- ‏scope و آن‌چه تحویل نشده.
- معماری، دارایی‌ها، نسخه‌ها و hash ‏config‌ها.
- هر log source با مسیر، زمان شروع واقعی telemetry و تست سلامتش.
- تنظیم‌های کلیدی : audit، retention، rule‌های سفارشی.
- محدودیت‌های شناخته‌شده و ریسک‌های پذیرفته‌شده با امضای مشتری.
- نتیجه‌ی تست پذیرش با شاهد.
- روال نگهداری و کی باید دوباره تست شود.
- بدون password. محرمانه مثل evidence.

می‌سنجد : آیا کارت قابل تحویل و دفاع است، و آیا مسئولیت را روشن می‌کنی.
پاسخ ضعیف : «یک نمودار شبکه و فهرست IP.» نه اثبات دارد، نه محدودیت، نه زمان شروع داده.
سؤال بعدی : «چرا محدودیت‌ها را در سند می‌نویسی؟ مشتری را نمی‌ترساند؟» پاسخ کوتاه : نوشتن آن‌ها انتظار را درست می‌کند و بعد از یک حادثه از تو و مشتری محافظت می‌کند.

### پاسخ 12 ‏[L3] : وقتی lab دروغ گفت

پاسخ نمونه (از کار lab همین فصل، با جزئیات خودت) :
- موقعیت : یک تکنیک روی WS02 اجرا شد و هیچ alert ای نیامد.
- فرض اول : rule کم است.
- کاری که کردم : قبل از نوشتن rule، canary روی همان host. Security رسید، Sysmon نه.
- علت : WS02 در `CN=Computers` بود و GPO ‏Sysmon و audit رویش اعمال نشده بود.
- تغییر روش : حالا قبل از هر نتیجه‌گیری درباره‌ی detection، سلامت telemetry همان host را تأیید می‌کنم، و اسکریپت join من OU را چک می‌کند.

می‌سنجد : تجربه‌ی واقعی، و این‌که «نبودن alert» را با «نبودن داده» قاطی نمی‌کنی.
پاسخ ضعیف : داستان کلی بدون جزئیات، یا داستانی که در آن ابزار مقصر است و درسی گرفته نشده.
سؤال بعدی : «در محیط مشتری چطور همین را زودتر می‌گیری؟» پاسخ کوتاه : مقایسه‌ی inventory دارایی با host‌هایی که هر نوع telemetry را در SIEM دارند، به‌صورت روزانه.

### پاسخ 13 ‏[L3] : ابزار EOL نزد مشتری

پاسخ نمونه :
- ریسک را دقیق کن : آیا آسیب‌پذیری شناخته‌شده‌ی بدون patch هست؟ ابزار در معرض اینترنت است؟ چه داده‌ای دارد؟
- کنترل جبرانی : محدود کردن دسترسی شبکه به ابزار، جدا کردن رابط مدیریتی، پایش خود ابزار، backup.
- برنامه‌ی مهاجرت با تاریخ و مالک.
- ثبت در as-built و قبول ریسک مکتوب با امضای مشتری.
- مرز مسئولیت : اگر مشتری قبول نکند، در قرارداد بنویس که پشتیبانی آن جزء کار تو نیست.

می‌سنجد : تصمیم ریسک‌محور و حرفه‌ای، نه جواب مطلق. جواب بدیهی («فوراً upgrade کن») اغلب در دنیای واقعی ممکن نیست.
پاسخ ضعیف : «همین الان upgrade می‌کنیم.» یا «اشکالی ندارد، کار می‌کند.» اولی محدودیت مشتری را نمی‌بیند، دومی ریسک را.
سؤال بعدی : «کنترل جبرانی برای یک sensor ‏IDS ‏EOL؟» پاسخ کوتاه : interface مدیریت فقط از segment مدیریت، sensor بدون route به اینترنت، rule‌ها از منبع داخلی، و پایش integrity خود sensor.

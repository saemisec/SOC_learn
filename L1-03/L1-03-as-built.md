# As-built : SOC lab ‏corp.internal

> سند تحویل lab ساخته‌شده در فصل L1-03، به شکل تحویل یک پروژه‌ی مشتری.
> نسخه‌ی سند : 1.0. تاریخ : 2026-12-06. وضعیت : امضاشده.
> همه‌ی مقادیر این سند نمونه‌اند و با فصل L1-03 سازگارند. در lab خودت هر مقدار را با خروجی واقعی عوض کن. ستون «اثبات» دستوری است که مقدار را از آن خوانده‌ای.
> طبقه‌بندی : محرمانه. این سند نقشه‌ی شبکه است. هیچ password ای در آن نیست. password‌ها از کانال جدا تحویل می‌شوند.
> زمان‌ها به UTC.

## 1. خلاصه و scope

تحویل شده : یک محیط SIEM و NSM برای دامنه‌ی corp.internal با Wazuh 4.14.11 و Security Onion 2.4.211، جمع‌آوری log از سه host ویندوز، یک host لینوکس، firewall لبه و router داخلی، و یک segment ایزوله برای شبیه‌سازی حمله.
تحویل نشده : پایش 24 ساعته، پاسخ به حادثه، tuning ‏rule‌ها برای محیط تولید، یکپارچه‌سازی SO با Wazuh.
مرجع ساخت : فصل L1-03 و فایل‌های پوشه‌ی `L1-03/`.

## 2. معماری

```mermaid
flowchart LR
  HOME["vmbr0 : شبکه‌ی خانه<br/>192.168.50.0/24 (مثال)"] --- FW["FW01<br/>10.10.10.2"]
  FW --- LAN["vmbr1 OVS : LAN 10.10.10.0/24<br/>DC01، WS01، WS02، SRV-LNX01، wazuh، so01"]
  LAN --- MT["MikroTik<br/>10.10.10.1 / 10.10.99.1"]
  MT --- ATK["vmbr2 : attacker 10.10.99.0/24<br/>Kali 10.10.99.5"]
  LAN -. "OVS mirror span-lan" .-> SO["so01 ens19"]
```

| ‏segment | ‏bridge | آدرس | مرز |
|---|---|---|---|
| ‏home | ‏vmbr0 | ‏192.168.50.0/24 (مثال) | فقط Proxmox host و WAN ‏FW01 |
| ‏LAN | ‏vmbr1 (OVS) | 10.10.10.0/24 | اینترنت فقط از FW01 و فقط در پنجره‌ی build. host روی آن IP ندارد |
| ‏attacker | ‏vmbr2، بدون پورت فیزیکی | 10.10.99.0/24 | فقط به LAN از MikroTik، به‌جز 10.10.10.50 و 10.10.10.60 |

## 3. فهرست دارایی

| نام | نقش | سیستم‌عامل و نسخه | آدرس | ‏VM ID | ‏agent ID | اثبات |
|---|---|---|---|---|---|---|
| FW01 | ‏firewall، DNS resolver | ‏OPNsense 26.7.9 | ‏LAN 10.10.10.2، WAN 192.168.50.2 | 100 | – | ‏Lobby، Dashboard |
| MikroTik | ‏router داخلی | ‏RouterOS 7.20.4 CHR، license free | ‏10.10.10.1، 10.10.99.1 | 101 | – | `/system resource print` |
| DC01 | ‏AD DS، DNS، PDC | ‏Windows Server 2022، build 20348 | 10.10.10.10 | 110 | 001 | `Get-ComputerInfo` |
| WS01 | کلاینت، m.ahmadi | ‏Windows 11 24H2، build 26100 | 10.10.10.21 | 121 | 002 | `Get-ComputerInfo` |
| WS02 | کلاینت، s.rahimi | ‏Windows 11 24H2، build 26100 | 10.10.10.22 | 122 | 004 | `Get-ComputerInfo` |
| SRV-LNX01 | سرور لینوکس، ماشین تحلیل | ‏Ubuntu Server 24.04 LTS | 10.10.10.30 | 130 | 003 | `lsb_release -a` |
| wazuh | ‏SIEM ‏all-in-one | ‏Ubuntu 24.04، Wazuh 4.14.11 | 10.10.10.50 | 150 | 000 | `wazuh-control info` |
| so01 | ‏NSM ‏Standalone | ‏Security Onion 2.4.211 | ‏mgmt 10.10.10.60 | 160 | – | `cat /etc/soversion` |
| attacker | شبیه‌سازی حمله | Kali Linux | 10.10.99.5 | 199 | – | `cat /etc/os-release` |

نسخه‌های RouterOS و OPNsense در جدول نمونه‌اند. نسخه‌ی واقعی خودت را بنویس.

## 4. نسخه‌ها و hash ‏config‌ها

| جزء | نسخه | ‏hash ‏SHA256 (16 کاراکتر اول) | محل |
|---|---|---|---|
| ‏Proxmox VE | 9.3 | ‏interfaces : 3f1c9e0a7b2d4e61 | `/etc/network/interfaces` |
| ‏Open vSwitch | ‏از مخزن Debian 13 | – | `ovs-vsctl --version` |
| ‏Sysmon | ‏15.21، schema 4.91 | ‏sysmonconfig.xml : 9f2c5a1e0d7b41ab | `\\DC01\Deploy$\Sysmon\manifest.sha256` |
| ‏Wazuh ossec.conf | 4.14.11 | 6d0e2a91c4b87f13 | `/var/ossec/etc/ossec.conf` |
| ‏rule‌های سفارشی | ‏L1-02 و L1-03 | ‏L1-03 : a81f3c07e92d5b40 | `/var/ossec/etc/rules/` |
| ‏OPNsense config | 26.7.9 | 0b7e44c1d9a2f368 | ‏export، پوشه‌ی پروژه |
| ‏MikroTik export | 7.x | 5c2a9d17e0f4b8a3 | `mikrotik-asbuilt-20261205.rsc` |

## 5. منابع log و شروع telemetry

| ‏source | داده | مسیر | ‏canary | شروع واقعی telemetry | توضیح |
|---|---|---|---|---|---|
| DC01 | ‏Security، System، Application | ‏agent 001 | 101301 | 2026-12-05 06:10 | – |
| DC01 | Sysmon، PowerShell | ‏agent، group windows | 101300 | 2026-12-05 10:21 | بعد از reboot برای GPO ‏Sysmon |
| WS01 | ‏Security، Sysmon، PowerShell | ‏agent 002 | ‏101300، 101301 | 2026-12-05 10:07 | – |
| WS02 | ‏Security | ‏agent 004 | 101301 | 2026-12-05 06:23 | – |
| WS02 | ‏Sysmon، 4688 با command line | ‏agent 004 | 101300 | 2026-12-05 12:14 | یافته‌ی A : قبل از این زمان WS02 در CN=Computers بود |
| SRV-LNX01 | ‏journald، auditd، FIM | ‏agent 003 | 101302 | 2026-12-05 06:20 | – |
| MikroTik | ‏firewall، login، heartbeat | ‏syslog ‏UDP 514 | ‏101304، 101260 | 2026-12-05 08:05 | – |
| FW01 | ‏filterlog | ‏syslog ‏UDP 514 | ‏101303، 101230 | 2026-12-05 08:12 | – |
| ‏LAN | ‏Suricata، Zeek، PCAP | ‏OVS mirror | ‏2100498، 1130001 | 2026-12-05 09:55 | ‏SO جدا از Wazuh |

## 6. تنظیم‌های کلیدی

| موضوع | مقدار | مرجع |
|---|---|---|
| ‏audit ‏workstation | ‏GPO ‏BASE01-Audit-Baseline روی OU=Workstations | BASE-01 |
| ‏audit ‏DC | `BASE-03-Set-DCAuditPolicy.ps1` | BASE-03 |
| ‏Sysmon | ‏GPO ‏L1-03-Sysmon-Deploy روی OU=Workstations و OU=Domain Controllers، startup script | L1-03 |
| ‏agent group‌ها | ‏windows، domain_controllers، linux | ‏L1-03-wazuh-groups.sh |
| ‏enrollment | ‏password روشن | ‏L1-03 بخش 3.8 |
| ‏syslog | ‏UDP 514، allowed-ips ‏10.10.10.1 و 10.10.10.2 | L1-02 |
| ‏log_alert_level | 3 | L1-02 |
| ‏retention | ‏ISM ‏30 روز داغ، حذف در 90 روز | ‏L1-02-wazuh-ism-retention-policy.json |
| ‏HOME_NET ‏SO | 10.10.10.0/24 | ‏L1-03 بخش 3.12 |
| زمان | ‏Proxmox host ← DC01 (PDC) ← همه | ‏L1-03 بخش 2.8 |
| ‏DNS | ‏DC01 برای همه، forwarder ‏FW01 | ‏L1-03 بخش 2.8 |

## 7. دسترسی‌ها

هیچ password ای در این سند نیست. همه در password manager پروژه، در vault با نام `SOC-LAB`.

| حساب | کجا | کاربرد |
|---|---|---|
| ‏root@pam | Proxmox | مدیریت hypervisor. فقط از شبکه‌ی خانه |
| ‏root و admin | ‏FW01 | ‏GUI و کنسول |
| ‏admin | MikroTik | ‏winbox و ssh از LAN |
| ‏CORP\t0.admin | دامنه | ‏Domain Admin روزمره‌ی lab |
| ‏CORP\Administrator | دامنه | فقط اضطرار |
| ‏CORP\it.admin | ‏WS01، WS02 | ‏admin محلی از گروه WS-LocalAdmins |
| ‏CORP\m.ahmadi، CORP\s.rahimi | ‏WS01، WS02 | کاربر عادی |
| ‏DSRM | DC01 | بازیابی AD |
| ‏admin و حساب‌های داخلی | Wazuh indexer و dashboard | از `wazuh-install-files.tar` به vault منتقل شد. فایل tar حذف شد |
| ‏authd.pass | Wazuh | ‏enrollment ‏agent |
| حساب analyst | ‏SOC ‏so01 | ورود به Security Onion Console |

## 8. نتیجه‌ی پذیرش

اجرای نهایی : 2026-12-06، 08:40 تا 09:05.

| # | ادعا | نتیجه | شاهد |
|---|---|---|---|
| 1 | فقط FW01 روی vmbr0 | ‏PASS (بعد از رفع یافته‌ی B) | خروجی حلقه‌ی `qm config`، 09:01 |
| 2 | ‏vmbr1 و vmbr2 بدون IP روی host | PASS | `ip -br addr` |
| 3 | ‏mirror فعال | PASS | ‏`tx_packets` از 1312 به 48810 |
| 4 | ‏build window بسته | PASS | ‏rule 4 disabled، Test-NetConnection ‏False |
| 5 | ‏LAN به شبکه‌ی خانه نمی‌رسد | PASS | ‏False و block در filterlog |
| 6 | ‏attacker فقط به LAN | PASS | تست‌های Kali و log ‏ATK-ESCAPE |
| 7 | اختلاف ساعت زیر 1 ثانیه | PASS | بیشترین offset ‏0.0041 ثانیه روی WS02 |
| 8 | ‏DNS | PASS | ‏Resolve-DnsName |
| 9 | ‏WS01 و WS02 در OU ‏Workstations | ‏PASS (بعد از رفع یافته‌ی A) | ‏Get-ADComputer |
| 10 | ‏GPO‌ها اعمال شده | PASS | gpresult |
| 11 | ‏ACL ‏share ‏deploy | PASS | ‏Get-SmbShareAccess و icacls |
| 12 | ‏agent‌ها 001 تا 004 | PASS | agent_control |
| 13 | ‏enrollment ‏password | PASS | `use_password yes` |
| 14 | ‏canary‌های Wazuh | PASS | ‏`12 PASS, 0 FAIL, 2 MANUAL` |
| 15 | ‏silence check ‏L1-02 | PASS | همه OK |
| 16 | ‏so-status | PASS | همه OK |
| 17 | ‏canary ‏Suricata | PASS | ‏alert ‏2100498، 08:52 |
| 18 | ‏east-west در SO | PASS | ‏Hunt پورت 88 از WS01 و WS02 |
| 19 | ‏snapshot ‏base_20261205 | PASS | ‏9 از 9 VM |
| 20 | ‏as-built کامل | PASS | همین سند |

## 9. یافته‌ها در ساخت

| # | یافته | علت | رفع | اثبات |
|---|---|---|---|---|
| A | ‏WS02 بدون Sysmon و بدون 4688 با command line | ‏join دستی از GUI در 2026-12-04 15:12 به CN=Computers؛ اسکریپت join عضویت را دید و OU را چک نکرد | ‏Move-ADObject به OU=Workstations، reboot. اسکریپت join حالا OU را چک می‌کند | ‏canary ‏WS02 در 12:16، event ‏L103SysmonDeploy ‏100 در 12:14 |
| B | ‏Kali با NIC دوم روی vmbr0 | ‏`qm set 199 -net1 ...bridge=vmbr0` در 2026-12-05 18:05 برای دانلود ابزار | حذف net1، rollback ‏VM ‏199 به base_20261205. ابزار از این به بعد با VM جدا دانلود می‌شود | ردیف 1 در 09:01. بررسی history، apt log و ss روی Kali : هیچ ترافیکی به 192.168.50.0/24 جز DHCP و apt پیدا نشد |

## 10. محدودیت‌های شناخته‌شده

| # | محدودیت | اثر | تصمیم |
|---|---|---|---|
| 1 | ‏Security Onion 2.4 از 2026-10-01 ‏EOL است | ‏patch امنیتی نمی‌گیرد | پذیرفته در lab ایزوله. برای مشتری فقط نسخه‌ی پشتیبانی‌شده |
| 2 | ‏CHR با license رایگان، 1 Mbit/s در هر interface | انتقال فایل بزرگ از attacker کند است | پذیرفته. trial ‏P1 در صورت نیاز |
| 3 | ابزار SOC در همان LAN، بدون segment مدیریت | مهاجم داخل LAN به رابط‌ها می‌رسد | پذیرفته. attacker segment با rule ‏MikroTik جدا شده |
| 4 | ‏SO به Wazuh وصل نیست | دو کنسول، همبستگی دستی | پذیرفته تا L1-05 |
| 5 | ‏hairpin ‏LAN به FW01 از MikroTik | ‏conntrack یک‌طرفه، ICMP redirect محتمل | پذیرفته |
| 6 | ‏syslog روی UDP بدون احراز هویت | ‏log جعلی از داخل LAN ممکن است | پذیرفته، `allowed-ips` فیلتر است نه احراز هویت |
| 7 | ‏evaluation ‏license ویندوز | ‏Server 2022 تا 2027-06-02 و Windows 11 تا 2027-03-04 (نمونه؛ از `slmgr /dlv` بخوان) | یادآوری در تقویم یک ماه قبل |
| 8 | ‏vmbr2 ‏mirror نمی‌شود | ترافیک داخل attacker segment دیده نمی‌شود | پذیرفته، لازم نیست |

## 11. نگهداری

| کار | کی | چطور |
|---|---|---|
| ‏health check با canary | هفتگی و بعد از هر rollback | ‏L1-03-Invoke-LabCanary.ps1، ssh ‏canary، nc ‏canary، L1-03-lab-health-check.py |
| ردیف 1 (NIC‌های VM) | هفتگی | حلقه‌ی `qm config` |
| ‏silence check ‏L1-02 | هر 15 دقیقه با cron روی SRV-LNX01 | ‏L1-02-source-silence-check.py |
| ‏snapshot ‏pre و post | قبل و بعد از هر شبیه‌سازی | ‏L1-03-pve-snapshots.sh |
| ‏backup ‏vzdump | ماهانه و بعد از هر base جدید | ‏vzdump روی storage دیگر |
| ‏upgrade ‏Wazuh | فقط برنامه‌ریزی‌شده | ‏snapshot، release notes، اول manager و indexer، بعد agent‌ها |
| به‌روزرسانی as-built | بعد از هر تغییر در زیرساخت | نسخه‌ی سند بالا برود |

## 12. امضا

| نقش | نام | تاریخ | نسخه‌ی سند |
|---|---|---|---|
| تحویل‌دهنده | ‏SOC engineer (خودت) | 2026-12-06 | 1.0 |
| تحویل‌گیرنده | مالک lab (خودت، در نقش مشتری) | 2026-12-06 | 1.0 |

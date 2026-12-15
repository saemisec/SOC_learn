# L2-04 : Linux forensics و incident response

> جست‌وجوی وب در نوشتن این فصل انجام شد (13 دسامبر 2026). فهرست منابع در بخش 10.3 و موارد نامطمئن در بخش 10.4 است.
> نسخه‌ها در این فصل : Ubuntu Server 24.04 LTS روی SRV-LNX01 (util-linux 2.39.3، OpenSSH 9.6p1، auditd 3.1.2، systemd 255، apache2 2.4.58 از مخزن noble)، Wazuh 4.14.11، Security Onion 2.4.211، The Sleuth Kit از مخزن Ubuntu، Volatility 3 نسخه‌ی 2.28.2 (همان L2-03)، Proxmox VE 9.3، MITRE ATT&CK v20.1.
> همه‌ی نمونه‌ها ساختگی‌اند : خط‌های log، خروجی دستورها، timestamp‌ها، inode‌ها، hash‌ها و PID‌ها برای آموزش ساخته شده‌اند و از lab زنده گرفته نشده‌اند. با هم و با فصل‌های L1-03، BASE-02، L2-01، L2-02 و L2-03 سازگارند.
> ‏hash‌ها کوتاه‌شده‌اند. در خروجی واقعی SHA256 شصت‌وچهار کاراکتر است.
> اسکریپت‌ها و rule‌ها در محیط نوشتن اجرا نشده‌اند. اولین اجرا در lab خودت تست واقعی آن‌هاست. قبل از هر اجرا متن فایل را بخوان.
> زمان‌ها به UTC. ساعت همه‌ی host‌های lab روی UTC است (L1-03 بخش 3.7). وقت تهران UTC+03:30 است، بدون DST.
> تاریخ : دوشنبه 1 فوریه 2027. حادثه‌ی INC-2027-004، ticket ‏T-2040. یک هفته بعد از INC-2027-003 در L2-03.
> شماره‌ی INC-2027-004 در case study فصل L2-01 شماره‌ی داخلی یک شرکت ساختگی بود و به lab ربطی نداشت. این‌جا INC-2027-004 شماره‌ی lab است.
> پیش‌نیاز : L1-03 ‏(lab، as-built، snapshot)، BASE-02 (auditd، journald، FIM، جاهای persistence، /proc)، L2-01 (order of volatility، evidence log، chain of custody)، L2-02 (image گرفتن از snapshot با `L2-02-pve-image-disk.sh`)، L2-03 (memory از بیرون VM با `L2-03-acquire-memory.sh`). این فصل نصب lab را توضیح نمی‌دهد.
> چیزی که عمداً در این فصل نیست : کد سمت مهاجم. نه webshell، نه payload ‏persistence، نه کتابخانه‌ی preload، نه دستور پاک کردن log. دلیل : این‌ها ابزار حمله‌اند و مدافع برای شناختنشان به ساختنشان نیازی ندارد. به‌جایش evidence ساختگیِ سازگار، و برای تمرین زنده، تست‌های منتشرشده‌ی Atomic Red Team با ID (L3-03 آن را نصب می‌کند).
> فایل‌های همراه در پوشه‌ی `L2-04/` :
> `L2-04-live-response.sh`، `L2-04-mount-evidence.sh`، `L2-04-webshell-hunt.sh`، `L2-04-build-timeline.py`، `L2-04-wazuh-rules.xml`، `L2-04-wazuh-agent-linux-web.xml`، `L2-04-audit.rules`، `L2-04-sigma-rules.yml`، `L2-04-webshell.yar`، `L2-04-sample-evidence.md`.

## 1. هدف فصل

‏SIEM به تو می‌گوید یک چیزی روی یک سرور Linux اشتباه است.
این فصل یاد می‌دهد از آن لحظه به بعد چه کنی : داده‌ی فرّار را قبل از نابودی بگیری، به ابزارهای خود سرور آلوده اعتماد نکنی، و از روی log‌های وب، زمان فایل‌ها، کلیدهای SSH و binary‌های تازه‌عوض‌شده بفهمی مهاجم از کجا آمد و چه چیزی پشت سرش گذاشت.
خروجی کار یک timeline است که هر ردیفش به یک evidence مشخص ارجاع دارد.
در کار واقعی این همان پرونده‌ای است که بیشتر از همه روی میز Tier 2 می‌آید : یک وب‌سرور Linux که از طریق یک اپلیکیشن آسیب‌پذیر گرفته شده، و مشتری می‌پرسد «از کی، چطور، و هنوز داخل است یا نه؟»

## 2. مفاهیم

### 2.1 از یک مثال شروع کنیم : سروری که دروغ می‌گوید

یک analyst روی وب‌سرور مشکوک login می‌کند.
`ps aux` می‌زند. هیچ process عجیبی نیست.
`ls /etc` می‌زند. فایل `ld.so.preload` نیست.
`cat ~/.bash_history` می‌زند. خالی است.
نتیجه : «سرور تمیز است».

همان روز sensor شبکه اتصال منظم همین سرور را به یک IP بیرونی می‌بیند.

چه اتفاقی افتاده بود؟
یک کتابخانه از طریق `/etc/ld.so.preload` داخل همه‌ی برنامه‌های dynamically linked بار می‌شد.
`ps` و `ls` هم dynamically linked هستند.
پس کتابخانه می‌توانست خروجی‌شان را دستکاری کند : یک process را از فهرست بردارد، یک فایل را از listing حذف کند.
‏history هم خالی بود، چون shell مهاجم هرگز عادی تمام نشد.

درس این فصل در یک خط :
روی host آلوده، هر ابزاری که از دیسک همان host اجرا شود، شاهد مشکوک است، نه شاهد بی‌طرف.

### 2.2 ‏live response در برابر dead-box

دو راه داری که از یک سیستم evidence بگیری :

| | ‏live response | ‏dead-box |
|---|---|---|
| یعنی چه | جمع‌آوری از سیستم روشن، با ابزار | تحلیل image دیسک خاموش یا snapshot، روی ماشین دیگر |
| چه چیزی می‌بینی | ‏process، اتصال شبکه، session، فایل باز و پاک‌شده، ماژول kernel، env | همه‌ی فایل‌ها، inode، metadata، فضای unallocated |
| چه چیزی را از دست می‌دهی | دید کامل دیسک؛ و اعتماد، چون kernel و libc مال مهاجم ممکن است باشند | همه‌ی حالت فرّار |
| اثر روی evidence | هر دستور حافظه، atime و log را عوض می‌کند | اگر درست mount شود، صفر |
| در برابر rootkit ‏userland | ضعیف، مگر با binary ‏static | قوی. rootkit روی image خاموش اجرا نمی‌شود |
| در برابر rootkit ‏kernel | ضعیف | قوی برای دیسک. حافظه را باید از بیرون VM گرفت |

انتخاب واقعی «یا این یا آن» نیست.
ترتیب درست، با order of volatility فصل L2-01 :

1. حافظه، از بیرون VM اگر ممکن است (L2-03).
2. ‏snapshot با RAM، به‌عنوان بیمه.
3. ‏live response با ابزار مطمئن.
4. ‏image دیسک از snapshot (L2-02).
5. تحلیل dead-box روی image.

چرا حافظه اول؟ چون خود live response حافظه را عوض می‌کند : process تازه، page cache تازه، و چیزهایی که بیرون رانده می‌شوند.

### 2.3 داده‌ی فرّار روی Linux

| داده | کجاست | با reboot | ابزار مطمئن‌تر |
|---|---|---|---|
| فهرست process | ‏`/proc/<PID>/` | می‌رود | خواندن مستقیم `/proc` با binary ‏static، نه فقط `ps` |
| ‏exe هر process | ‏`/proc/<PID>/exe` | می‌رود | اگر فایل روی دیسک پاک شده، فقط از همین link قابل کپی است |
| ‏command line و env | ‏`/proc/<PID>/cmdline`، `environ` | می‌رود | ‏`environ` می‌تواند رمز و token داشته باشد. حساس |
| کتابخانه‌های بارشده | ‏`/proc/<PID>/maps` | می‌رود | کتابخانه‌ی preload این‌جا دیده می‌شود |
| فایل‌های باز | ‏`/proc/<PID>/fd/` | می‌رود | فایل پاک‌شده‌ای که هنوز باز است فقط از این‌جا برمی‌گردد |
| اتصال شبکه | ‏`/proc/net/tcp`، `tcp6`، `udp` | می‌رود | ‏`ss` و مقایسه با خواندن خام |
| ‏session‌ها | ‏`/var/run/utmp`، logind | می‌رود | ‏`who`، `loginctl` |
| ماژول kernel | ‏`/proc/modules`، `/sys/module` | می‌رود | مقایسه‌ی این دو |
| ‏journal در RAM | ‏`/run/log/journal` اگر journal دائمی نیست | می‌رود | ‏BASE-02 بخش 2.3 |
| ‏`/tmp`، `/dev/shm` | ‏tmpfs در بیشتر توزیع‌ها | می‌رود | روی Ubuntu 24.04 ‏`/tmp` پیش‌فرض روی دیسک است، `/dev/shm` همیشه tmpfs. با `findmnt` چک کن |

### 2.4 ‏bash history و محدودیت‌هایش

‏`~/.bash_history` یکی از اولین فایل‌هایی است که همه باز می‌کنند.
و یکی از گمراه‌کننده‌ترین‌هاست.

| محدودیت | یعنی چه | چه چیزی جایش را می‌گیرد |
|---|---|---|
| فقط در پایان shell نوشته می‌شود | ‏bash فهرست را در حافظه نگه می‌دارد و هنگام exit به فایل اضافه می‌کند | ‏`linux.bash` در Volatility 3 روی dump حافظه (L2-03) |
| ‏shell کشته‌شده چیزی نمی‌نویسد | ‏session‌ای که با SIGKILL یا قطع شبکه‌ی ناگهانی تمام شد، history ندارد | ‏auditd ‏execve |
| زمان ندارد | بدون `HISTTIMEFORMAT` هیچ timestamp ای در فایل نیست | ‏mtime فایل history ≈ زمان آخرین exit |
| ‏ignorespace | در Ubuntu ‏`HISTCONTROL=ignoreboth` در `.bashrc` پیش‌فرض کاربرها هست. دستوری که با فاصله شروع شود ذخیره نمی‌شود | ‏auditd |
| ‏`HISTFILE` قابل خاموش کردن است | ‏`unset HISTFILE` یک builtin است | ‏auditd آن را نمی‌بیند، چون builtin ‏execve نمی‌سازد. فقط TTY audit |
| فقط shell تعاملی | دستورهای webshell، cron یا `ssh host 'cmd'` هیچ history ای نمی‌سازند | ‏auditd، access log وب |
| قابل ویرایش | کاربر صاحب فایل می‌تواند خط حذف کند | ‏ctime و size در برابر mtime، و نسخه‌ی SIEM اگر جمع می‌شد |

نتیجه‌ی عملی :
history خالی یعنی «shell تعاملی عادی تمام نشده یا history خاموش بوده».
یعنی «کاری انجام نشده» نیست.
‏history پر هم ادعای کاربر است، نه شاهد مستقل.

در ATT&CK v20.1، پاک یا خاموش کردن history ‏T1070.003 ‏(Clear Command History) زیر tactic ‏Stealth است. صفحه‌ی ATT&CK را در این مورد چک کردم.

### 2.5 ‏wtmp، btmp، utmp و lastlog

‏BASE-02 گفت `last` خالی یعنی login تعاملی نبوده، نه login نبوده.
این‌جا ساختار خود فایل‌ها را می‌بینیم، چون در dead-box مستقیم با فایل کار می‌کنی.

| فایل | محتوا | ابزار | نکته‌ی forensic |
|---|---|---|---|
| ‏`/var/run/utmp` | ‏session‌های الان باز | ‏`who`، `w` | روی tmpfs است. در image دیسک نیست |
| ‏`/var/log/wtmp` | تاریخچه‌ی login و logout و reboot | ‏`last -F -w -x` | فقط session‌هایی که pty گرفته‌اند. رکورد باینری ثابت‌طول |
| ‏`/var/log/btmp` | ‏login ناموفق | ‏`lastb -F -w` | فقط root می‌خواند. brute force را با IP نشان می‌دهد |
| ‏`/var/log/lastlog` | آخرین login هر UID | ‏`lastlog` | ‏sparse file، اندازه‌ی ظاهری بزرگ. با `cp` معمولی ممکن است بزرگ شود؛ با `cp --sparse=always` یا tar کپی کن |

‏`last -f` یک فایل دیگر را می‌خواند. یعنی روی image ‏mount‌شده :

```bash
# روی ایستگاه تحلیل، image در /mnt/l204/root mount است
last -F -w -x -f /mnt/l204/root/var/log/wtmp
lastb -F -w -f /mnt/l204/root/var/log/btmp
utmpdump /mnt/l204/root/var/log/wtmp | tail -n 20
```

- ‏`-F` زمان کامل login و logout با سال.
- ‏`-w` نام کامل کاربر و دامنه.
- ‏`-x` رکوردهای shutdown و تغییر runlevel.
- ‏`utmpdump` هر رکورد را با فیلد خام نشان می‌دهد : نوع، PID، tty، کاربر، host، IP و زمان. وقتی `last` چیزی را عجیب نشان می‌دهد، `utmpdump` حقیقت را می‌گوید.

وابستگی به نسخه :
‏Ubuntu 24.04 هنوز `last` و `lastb` را از util-linux 2.39.3 دارد (man page نسخه‌ی noble چک شد).
از Ubuntu 24.10 و Debian 13 این دو از util-linux حذف شده‌اند. جایگزین wtmpdb است با پایگاه sqlite در `/var/lib/wtmpdb/wtmp.db`، و lastlog2 به‌جای lastlog.
طبق گزارش‌های باگ Ubuntu، wtmpdb ‏login ناموفق را ذخیره نمی‌کند. یعنی روی آن نسخه‌ها `lastb` جایگزین ندارد و منبع login ناموفق journal و auth.log است.
اگر مشتری Ubuntu 26.04 دارد، اولین سؤال : `ls /var/lib/wtmpdb/`.

دستکاری :
‏wtmp یک فایل باینری بی‌امضاست. root می‌تواند رکورد حذف کند.
نشانه‌ها : ‏ctime فایل بعد از آخرین رکوردش، رکورد logout بدون login، یا فاصله‌ی ناهمخوان با journal.
مقایسه‌ی wtmp با `Accepted` در journal و USER_LOGIN در audit.log همیشه لازم است.

### 2.6 ‏auth log روی Ubuntu 24.04

‏BASE-02 فرمت را کامل گفت. خلاصه‌ی چیزی که در این فصل لازم داری :

```text
2027-02-01T03:41:07.552190+00:00 srv-lnx01 sshd[5120]: Accepted publickey for root from 10.10.99.5 port 51544 ssh2: ED25519 SHA256:pQ7v0dK3mN2xR8sT1uW4yZ6aB9cE5fG2hJ8kL3nM0oP
2027-02-01T03:41:07.561004+00:00 srv-lnx01 sshd[5120]: pam_unix(sshd:session): session opened for user root(uid=0) by root(uid=0)
2027-02-01T03:41:07.598433+00:00 srv-lnx01 systemd-logind[701]: New session 41 of user root.
```

- ‏`Accepted publickey` : روش احراز هویت. `password` یعنی رمز.
- ‏`ED25519 SHA256:...` : fingerprint کلیدی که استفاده شد. این بهترین pivot تو است : همین fingerprint را روی همه‌ی کلیدهای `authorized_keys` حساب می‌کنی و می‌فهمی کدام خط باز شده.
- ‏`port 51544` : پورت مبدأ. با Zeek ‏conn.log روی so01 جفت می‌شود.
- ‏`New session 41` : شماره‌ی session در logind. در audit.log همان `ses=41` است.

محاسبه‌ی fingerprint همه‌ی کلیدها :

```bash
ssh-keygen -l -f /mnt/l204/root/root/.ssh/authorized_keys
```

‏`ssh-keygen -l -f` روی فایل authorized_keys هر خط را جدا fingerprint می‌کند و comment را هم نشان می‌دهد.

### 2.7 ‏cron و systemd به‌عنوان persistence

جاها و دستورهایش را BASE-02 بخش‌های 2.9 تا 2.12 گفت. تکرار نمی‌کنم.
چیزی که در forensic اضافه می‌شود این است که هر persistence دو نوع شاهد دارد :

| ‏persistence | شاهد «ساخته شد» | شاهد «اجرا شد» |
|---|---|---|
| ‏crontab کاربر | ‏`crontab[PID]: (root) REPLACE (root)` در journal، auditd key ‏`base02_cron`، ‏mtime فایل spool | ‏`CRON[PID]: (root) CMD (...)` |
| فایل در `/etc/cron.d` | ‏auditd، FIM، crtime فایل | ‏`CRON[PID]: (root) CMD (...)` |
| ‏systemd service | ‏auditd key ‏`base02_persist`، FIM، symlink در `*.wants` با crtime | ‏`systemd[1]: Started ...` در journal، cgroup در `/proc/PID/cgroup` |
| ‏systemd timer | همان | ‏`systemctl list-timers` ستون LAST |

یک دام رایج :
یک cron ‏قانونی که اسکریپتی را اجرا می‌کند که هر کسی می‌تواند بنویسد.
فایل cron سالم است، صاحبش بسته است، FIM چیزی نمی‌گوید.
ولی اسکریپت مقصد owner ای غیر از root دارد، یا group آن قابل نوشتن است.
این دقیقاً همان مسیر privilege escalation در سناریوی بخش 4 است.
در ATT&CK این سوءاستفاده از cron موجود هم زیر T1053.003 است.

### 2.8 کلیدهای SSH

‏`authorized_keys` بی‌صداترین persistence روی Linux است : هیچ process ای نمی‌سازد، تا login بعدی هیچ log ای نمی‌سازد، و با reset کردن رمز از بین نمی‌رود.

کجاها را باید ببینی :

1. ‏`AuthorizedKeysFile` مؤثر، با `sshd -T`. پیش‌فرض Ubuntu : `.ssh/authorized_keys .ssh/authorized_keys2`.
2. ‏home همه‌ی حساب‌ها از `/etc/passwd`، نه فقط `/root` و `/home/*`. ‏`www-data` در Ubuntu ‏home ‏`/var/www` دارد.
3. ‏`AuthorizedKeysCommand` اگر تنظیم شده. کلید ممکن است اصلاً در فایل نباشد.
4. ‏`/etc/ssh/sshd_config.d/*.conf`، که بر فایل اصلی غلبه می‌کند (BASE-02 بخش 2.11).

برای هر خط این‌ها را ثبت کن : fingerprint، نوع کلید، comment، option‌ها (`command=`، `from=`)، و شماره‌ی خط.
بعد زمان‌های خود فایل : mtime، ctime، crtime.
‏comment آخر خط هیچ ارزش امنیتی ندارد. مهاجم معمولاً اسم یک ماشین قانونی را می‌نویسد.

‏FIM در BASE-02 فقط `/root/.ssh` و `/home/*/.ssh` را می‌پاید.
‏`/var/www/.ssh` بیرون آن است. فایل `L2-04-wazuh-agent-linux-web.xml` این شکاف را می‌بندد.

### 2.9 ‏webshell

‏webshell یک فایل اسکریپت روی وب‌سرور است که از طریق HTTP دستور می‌گیرد و با کاربر وب‌سرور اجرا می‌کند.
در ATT&CK v20.1 ‏T1505.003 ‏(Server Software Component: Web Shell) زیر Persistence است.
راه ورود معمولاً T1190 ‏(Exploit Public-Facing Application) است : upload بدون محدودیت، include فایل، یا آسیب‌پذیری یک plugin.

سه جا که webshell رد می‌گذارد :

| لایه | شاهد | چه چیزی عادی است | چه چیزی مشکوک است |
|---|---|---|---|
| ‏access log وب | درخواست به یک فایل اسکریپت | درخواست به صفحه‌های اپلیکیشن، از IP‌های زیاد | درخواست به `.php` داخل پوشه‌ی upload، از یک IP، با پارامتر، با پاسخ 200 و اندازه‌ی متغیر |
| فایل‌سیستم | فایل اسکریپت تازه | فایل‌هایی با owner بسته یا deploy | فایل با owner ‏`www-data` در web root، crtime بعد از آخرین deploy |
| ‏process | ‏child ‏process وب‌سرور | ‏`apache2` فرزند `apache2` | ‏`sh`، `id`، `uname`، `curl` با parent ‏`apache2` یا `php-fpm` و uid ‏33 |

مهم‌ترین شاهد سومی است.
‏apache تقریباً هیچ‌وقت در کار عادی shell نمی‌سازد.
‏auditd با key ‏`base02_exec` (BASE-02) همه‌ی execve‌ها را دارد. rule ‏102400 این فصل آن‌هایی را که uid ‏33 دارند جدا می‌کند.

### 2.10 ‏rootkit مبتنی بر LD_PRELOAD

‏linker پویا (`ld.so`) قبل از اجرای هر برنامه‌ی dynamically linked، کتابخانه‌های لازم را بار می‌کند.
دو راه هست که یک کتابخانه‌ی اضافه قبل از بقیه بار شود :

- متغیر محیطی `LD_PRELOAD` : فقط برای همان process و فرزندانش.
- فایل `/etc/ld.so.preload` : برای همه‌ی برنامه‌های dynamically linked روی سیستم.

کتابخانه‌ای که زودتر بار شود، می‌تواند تابع‌های libc با همان نام را جایگزین کند.
یک rootkit ‏userland از همین استفاده می‌کند تا مثلاً نتیجه‌ی خواندن یک پوشه را فیلتر کند. نتیجه : `ls` یک فایل را نمی‌بیند، `ps` یک PID را نمی‌بیند، و `cat /etc/ld.so.preload` ممکن است خود فایل را هم نبیند.
در ATT&CK v20.1 این T1574.006 ‏(Dynamic Linker Hijacking) است.

جزئیات پیاده‌سازی hook عمداً این‌جا نیست. برای تشخیص لازمش نداری.
چیزی که لازم داری، ضعف‌های آن است :

1. ‏binary ‏static از `ld.so` رد نمی‌شود. پس preload روی آن اثر ندارد. ‏busybox ‏static از بسته‌ی `busybox-static` ابزار اصلی live response در این فصل است.
2. ‏`/proc` را kernel می‌سازد. تعداد پوشه‌های عددی `/proc` را با خروجی `ps` مقایسه کن. اختلاف یعنی پنهان‌کاری، یا یک process کوتاه‌عمر. دو بار تکرار کن.
3. کتابخانه باید در حافظه‌ی process باشد. ‏`/proc/<PID>/maps` را با ابزار static بخوان و دنبال `.so` ای بگرد که در همه‌ی process‌ها هست ولی مال هیچ بسته‌ای نیست.
4. روی image ‏dead-box، rootkit ‏userland اجرا نمی‌شود. `/etc/ld.so.preload` هر چه هست، همان است.
5. ‏secure-execution mode ‏(setuid) متغیر `LD_PRELOAD` را محدود می‌کند، ولی این برای فایل `/etc/ld.so.preload` تضمین نیست. رفتار دقیق را در man page ‏`ld.so` نسخه‌ی خودت بخوان (بخش 10.4).

‏rootkit ‏kernel (ماژول) فرق دارد : می‌تواند `/proc` را هم دروغ بگوید.
در آن حالت فقط دو منبع می‌ماند : حافظه از بیرون VM (L2-03) و image دیسک.

### 2.11 زمان فایل‌ها روی ext4

‏ext4 چهار زمان دارد :

| زمان | نام در `stat` | کی عوض می‌شود | قابل جعل با `touch`؟ |
|---|---|---|---|
| ‏mtime | Modify | تغییر محتوا | بله |
| ‏atime | Access | خواندن، ولی با `relatime` فقط گاهی | بله |
| ‏ctime | Change | هر تغییر inode : محتوا، مجوز، owner، rename، و خود `touch` | نه با `touch`. فقط با عوض کردن ساعت سیستم یا ویرایش مستقیم inode |
| ‏crtime | Birth | ساخت inode | نه با `touch` |

چند نکته‌ی مهم :

- ‏`relatime` پیش‌فرض mount در Linux است. atime فقط وقتی به‌روز می‌شود که از mtime یا ctime قدیمی‌تر باشد یا بیش از 24 ساعت گذشته باشد. پس atime شاهد ضعیف «خوانده شد» است.
- ‏`stat` از coreutils 8.31 به بعد Birth را با `statx` نشان می‌دهد. Ubuntu 24.04 coreutils جدیدتر دارد. اگر Birth خط تیره بود، یا فایل‌سیستم crtime ندارد یا inode ‏128 بایتی است.
- ‏`debugfs -R 'stat <path>'` روی device ‏crtime را مستقیم از inode می‌خواند.
- ‏timestomp یعنی جعل mtime و atime، معمولاً با `touch -r` به زمان یک فایل سیستمی. در ATT&CK v20.1 ‏T1070.006. نشانه‌اش : ‏mtime قدیمی، ctime و crtime تازه.
- ‏`sed -i`، بیشتر ویرایشگرها و `cp` بعد از حذف، فایل تازه با inode تازه می‌سازند. پس crtime تازه همیشه یعنی «فایل تازه ساخته شد»، نه «فایل تازه ایجاد شد». تفاوت ظریف است و در گزارش باید گفته شود.
- ‏`tar` و `cp -p` موقع کپی mtime را حفظ می‌کنند. وقتی مهاجم یک فایل را از جای دیگر آورده، mtime ممکن است زمان روی ماشین خودش باشد. باز هم crtime و ctime زمان رسیدن به این سرور را می‌گویند.

جدول تصمیم سریع برای یک فایل مشکوک :

| الگو | تفسیر محتمل |
|---|---|
| ‏mtime ≈ ctime ≈ crtime | فایل همان لحظه ساخته و نوشته شده |
| ‏mtime خیلی قبل از crtime | کپی با حفظ mtime، یا timestomp. بقیه‌ی شاهدها را ببین |
| ‏ctime بعد از mtime، crtime قدیمی | محتوا ثابت، ولی مجوز، owner یا نام عوض شده. یا touch |
| ‏crtime بعد از آخرین deploy و owner ‏`www-data` | فایل را وب‌سرور ساخته. در web root یعنی upload |

### 2.12 ‏binary‌های تازه‌عوض‌شده

مهاجم با root می‌تواند یک binary سیستمی را عوض کند.
دو سؤال جدا داری :

1. آیا فایلی در مسیرهای اجرایی تازه ساخته یا عوض شده؟ با ctime و crtime.
2. آیا فایل یک بسته با نسخه‌ی رسمی همان بسته فرق دارد؟ با `dpkg --verify` روی Debian و Ubuntu، `rpm -Va` روی RHEL.

```bash
# روی image mount‌شده، ایستگاه تحلیل، root
dpkg --root=/mnt/l204/root --verify 2>/dev/null | grep -v ' c /'
```

خروجی `dpkg --verify` برای هر فایل مشکل‌دار یک خط دارد. کاراکتر سوم `5` یعنی md5 فرق دارد، و یک `c` قبل از مسیر یعنی conffile است که عوض شدنش طبیعی است.
محدودیت مهم : `dpkg` ‏md5 را از `/var/lib/dpkg/info/*.md5sums` روی همان سیستم می‌خواند. root می‌تواند آن را هم عوض کند.
پس برای binary حیاتی، hash را با فایل داخل `.deb` رسمی همان نسخه مقایسه کن.
اجرای `dpkg --root` روی image ‏mount‌شده با `ro` چیزی نمی‌نویسد، ولی رفتار دقیق آن با `--root` را در lab خودت تست کن (بخش 10.4).

### 2.13 تکنیک‌های این فصل

‏ATT&CK v20.1. شماره‌هایی که BASE-02 از STIX رسمی چک کرده بود این‌جا عیناً آمده. T1685.006 و T1505.003 و T1070.003 را در این فصل هم روی سایت ATT&CK دیدم.

| ‏technique | ‏ID | ‏tactic در v20.1 |
|---|---|---|
| Exploit Public-Facing Application | T1190 | Initial Access |
| Server Software Component: Web Shell | T1505.003 | Persistence |
| Unix Shell | T1059.004 | Execution |
| System Owner/User Discovery | T1033 | Discovery |
| System Information Discovery | T1082 | Discovery |
| Ingress Tool Transfer | T1105 | Command and Control |
| Scheduled Task/Job: Cron | T1053.003 | ‏Execution، Persistence، Privilege Escalation |
| SSH Authorized Keys | T1098.004 | ‏Persistence، Privilege Escalation |
| Remote Services: SSH | T1021.004 | Lateral Movement |
| Systemd Service | T1543.002 | ‏Persistence، Privilege Escalation |
| Dynamic Linker Hijacking | T1574.006 | ‏Stealth، Execution |
| Timestomp | T1070.006 | ‏Stealth (برای .006 مستقیم چک نشد، بخش 10.4) |
| Clear Command History | T1070.003 | Stealth |
| Clear Linux or Mac System Logs | T1685.006 | Defense Impairment |
| Archive via Utility | T1560.001 | Collection |
| /etc/passwd and /etc/shadow | T1003.008 | Credential Access |

## 3. SOC in Action

### 3.1 توپولوژی این فصل

```mermaid
flowchart LR
  K["attacker Kali<br/>10.10.99.5"] -->|"HTTP 80، SSH 22"| MT["MikroTik<br/>log prefix ATK-SEG"]
  MT --> L["SRV-LNX01<br/>10.10.10.30، VM 130، agent 003<br/>apache2 + اپلیکیشن lab"]
  L -->|"agent 1514/tcp"| WZ["wazuh<br/>10.10.10.50"]
  L -. "OVS mirror" .-> SO["so01<br/>10.10.10.60"]
  PVE["Proxmox host<br/>/mnt/evidence/INC-2027-004"] -. "snapshot، dump حافظه، image" .-> L
  W1["WS01<br/>C:\Cases\INC-2027-004"] -->|"Wazuh dashboard، SOC"| WZ
```

ماشین‌های لازم : SRV-LNX01، wazuh، so01، MikroTik، WS01، Proxmox host. ‏Kali فقط اگر تمرین زنده‌ی بخش 3.3 را اجرا می‌کنی.

### 3.2 چیزی که این فصل به lab اضافه می‌کند

| تغییر | کجا | فایل |
|---|---|---|
| ‏apache2 و PHP از مخزن noble، فقط روی 10.10.10.30 | SRV-LNX01 | دستی، بخش 3.3 |
| جمع‌آوری access و error log ‏apache با Wazuh | ‏agent.conf گروه `linux` | `L2-04-wazuh-agent-linux-web.xml` |
| ‏FIM روی web root و `/var/www/.ssh` | همان | همان |
| ‏auditd ‏watch روی web root، `/var/www/.ssh` و `/opt` | SRV-LNX01 | `L2-04-audit.rules` |
| ‏rule‌های 102400 تا 102449 | wazuh | `L2-04-wazuh-rules.xml` |
| ‏ISO ابزار live response با busybox ‏static | Proxmox، ‏`local:iso/l204-irtools.iso` | بخش 3.5 |

‏rule‌ها و config‌های BASE-02 (auditd، FIM، 100200 تا 100241) و L1-03 بدون تغییر می‌مانند. این فصل فقط اضافه می‌کند.

نصب agent.conf روی wazuh، با root :

```bash
cd /var/ossec/etc/shared/linux
cp agent.conf agent.conf.bak-$(date -u +%Y%m%d)
# محتوای L2-04-wazuh-agent-linux-web.xml را بعد از بلوک BASE-02 اضافه کن
/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/linux/agent.conf
cp /root/L2-04/L2-04-wazuh-rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/L2-04-wazuh-rules.xml
chmod 660 /var/ossec/etc/rules/L2-04-wazuh-rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

و روی SRV-LNX01 :

```bash
install -m 0640 /root/L2-04/L2-04-audit.rules /etc/audit/rules.d/55-l204.rules
augenrules --load
auditctl -l | grep -c l204
```

تأیید : عدد آخر باید با تعداد خط‌های `-w` فایل برابر باشد (هفت در نسخه‌ی این فصل). اگر کمتر بود، BASE-02 بخش 5 درباره‌ی watch روی مسیری که parent ندارد را ببین.

### 3.3 داده‌ی این فصل : evidence ساختگی و تمرین زنده

دو راه داری :

1. ‏evidence ساختگی : فایل `L2-04-sample-evidence.md` همه‌ی خط‌های log، خروجی‌ها و زمان‌های این فصل را دارد. بخش‌های 3.4 تا 4 روی همان کار می‌کنند. برای یادگیری روش کافی است.
2. تمرین زنده : برای این‌که telemetry واقعی lab خودت را ببینی، تست‌های منتشرشده‌ی Atomic Red Team را روی SRV-LNX01 اجرا کن. L3-03 نصب Invoke-AtomicRedTeam را توضیح می‌دهد.

تست‌های مرتبط، با شماره‌ی technique. شماره‌ی test داخل هر technique در مخزن عوض می‌شود، پس با `-ShowDetailsBrief` فهرست را ببین و نام test را انتخاب کن :

| ‏technique | چه چیزی را روی lab می‌سازد |
|---|---|
| T1053.003 | ‏crontab و فایل در cron.d |
| T1543.002 | ‏systemd service |
| T1098.004 | کلید در authorized_keys |
| T1574.006 | ورود به `/etc/ld.so.preload` با کتابخانه‌ی نمونه‌ی خود مخزن |
| T1070.006 | ‏timestomp با `touch` |
| T1070.003 | پاک کردن history |

قاعده‌ها :

- فقط روی SRV-LNX01، داخل lab ایزوله.
- قبل از اجرا : `pre_L204_<yyyymmdd>` روی VM ‏130 (L1-03 بخش 2.9).
- بعد از تمرین : `Invoke-AtomicTest <ID> -Cleanup`، و بعد rollback. cleanup ‏Atomic همیشه همه‌چیز را برنمی‌گرداند.
- برای webshell تست آماده‌ی بی‌خطر Linux را در مخزن چک نکردم. telemetry آن را از evidence ساختگی بخوان. این‌جا کد webshell نمی‌نویسم.

‏apache2 روی SRV-LNX01 فقط برای این‌که log و FIM وب واقعی داشته باشی :

```bash
apt install -y apache2 libapache2-mod-php
systemctl status apache2 --no-pager | head -n 3
ss -tlnp | grep ':80 '
```

این یک وب‌سرور سالم است، نه اپلیکیشن آسیب‌پذیر. در evidence ساختگی، اپلیکیشن آسیب‌پذیر یک portal داخلی به نام `portal` در `/var/www/html/portal/` با فرم upload بدون فیلتر نوع فایل است.

### 3.4 ‏alert اول

دوشنبه 1 فوریه 2027، 03:18:40. ‏Wazuh روی agent ‏003 :

```json
{
  "timestamp": "2027-02-01T03:18:40.214+0000",
  "rule": {"id": "102400", "level": 12,
           "description": "L2-04: web server user (uid 33) executed /usr/bin/id (ppid 4472): possible webshell",
           "mitre": {"id": ["T1505.003", "T1059.004"]}},
  "agent": {"id": "003", "name": "SRV-LNX01", "ip": "10.10.10.30"},
  "data": {"audit": {"type": "SYSCALL", "exe": "/usr/bin/id", "command": "id",
           "uid": "33", "auid": "4294967295", "pid": "4473", "ppid": "4472",
           "cwd": "/var/www/html/portal/uploads", "key": "base02_exec",
           "execve": {"a0": "id"}}},
  "location": "/var/log/audit/audit.log"
}
```

خواندن فیلد به فیلد :

- ‏`uid 33` : ‏`www-data` در Ubuntu. کاربر وب‌سرور.
- ‏`auid 4294967295` : یعنی unset. process از systemd آمده، نه از login. طبیعی برای وب‌سرور. همین دلیل است که BASE-02 فیلتر auid نگذاشت.
- ‏`exe /usr/bin/id` : یک ابزار discovery. ‏apache خودش هرگز `id` اجرا نمی‌کند.
- ‏`cwd /var/www/html/portal/uploads` : process در پوشه‌ی upload بوده. این یعنی اسکریپتی که اجرایش کرد داخل همین پوشه است.
- ‏`ppid 4472` : parent مستقیم. بعداً می‌بینی 4472 یک `sh` است و parent آن 4471 یک worker ‏apache2.

‏verdict اولیه‌ی Tier 1 : مشکوک قوی. escalation به Tier 2 در 03:31. ‏`b.tehrani` حادثه را در 03:46 اعلام می‌کند : INC-2027-004، ‏P2.
چرا P2 و نه P1؟ یک سرور، بدون شاهد حرکت به DC در اولین نگاه. اگر root یا حرکت جانبی دیده شود، P1 می‌شود.

اولین query در Wazuh، Discover، روی index ‏`wazuh-alerts-*` :

```text
agent.name:SRV-LNX01 AND data.audit.uid:33 AND rule.groups:base02_exec
```

بازه : 2027-02-01 00:00 تا 04:00.
نتیجه : برای هر درخواست وب یک `sh -c` با uid ‏33، و زیر آن چهار ابزار : ‏`id` در 03:18:40، ‏`uname` در 03:18:52، ‏`cat` در 03:19:31 با `a1=/etc/cron.d/portal-backup`، و `curl` در 03:24:05 با مقصد `http://10.10.99.5:8000/u`. درخواست پنجم در 03:26:12 فقط یک `sh` است که به یک فایل در `/opt` می‌نویسد (بخش 4).
‏`curl` یعنی Ingress Tool Transfer ‏(T1105) و مقصد attacker segment است.

### 3.5 قبل از دست زدن : حافظه و snapshot

ترتیب L2-01. روی Proxmox host، با root، 03:52 :

```bash
/root/l203/L2-03-acquire-memory.sh 130 /mnt/evidence/INC-2027-004 INC-2027-004 --snapshot post_L204_20270201
```

- ‏`130` : VM ‏ID ‏SRV-LNX01.
- ‏`--snapshot` : اول snapshot با RAM به‌عنوان بیمه، بعد dump حافظه به ELF.
- خروجی : `SRV-LNX01-mem-20270201T035316Z.elf` و فایل `.elf.txt` با hash. فایل txt همان چیزی است که E-001 می‌شود.

تحلیل این dump با Volatility 3 روی Linux، symbol ‏ISF مخصوص همان kernel ‏Ubuntu را می‌خواهد. ساختن آن را L2-03 بخش 10 و مستندات Volatility توضیح می‌دهند. در این فصل از dump فقط `linux.bash` و `linux.envars` و `linux.pslist` استفاده می‌شود.

### 3.6 ‏live response با ابزار مطمئن

#### ساخت ISO ابزار

روی ایستگاه تحلیل تمیز، نه روی SRV-LNX01. در lab : Proxmox host، چون Ubuntu تمیز دیگری نداری. فقط بسته را دانلود و استخراج می‌کنیم، نصب نمی‌کنیم :

```bash
mkdir -p /root/l204/iso && cd /root/l204
apt-get download busybox-static
dpkg-deb -x busybox-static_*.deb ./bb
cp ./bb/bin/busybox ./iso/busybox
cp /root/L2-04/L2-04-live-response.sh ./iso/
sha256sum ./iso/* > ./iso/SHA256SUMS
file ./iso/busybox
genisoimage -quiet -r -J -V L204IRTOOLS -o /var/lib/vz/template/iso/l204-irtools.iso ./iso
```

- ‏`apt-get download` فقط فایل `.deb` را می‌گیرد. چیزی روی Proxmox نصب نمی‌شود.
- ‏`file` باید `statically linked` بگوید. اگر نگفت، ISO را نساز.
- روی Proxmox ‏`genisoimage` ممکن است نصب نباشد. `apt install genisoimage` یک بسته‌ی کوچک است. اگر نمی‌خواهی چیزی روی hypervisor نصب کنی، ISO را روی WS01 یا هر ماشین تمیز دیگر بساز.
- ‏ISO فقط‌خواندنی است. مهاجم روی SRV-LNX01 نمی‌تواند ابزار تو را عوض کند.

#### وصل کردن ISO و دیسک خروجی

روی Proxmox host :

```bash
qm set 130 --ide2 local:iso/l204-irtools.iso,media=cdrom
qm set 130 --scsi2 local-lvm:8
```

- ‏`ide2` : اگر VM از نصب یک CD-ROM روی ide2 دارد، فقط media عوض می‌شود. اگر ندارد، ممکن است VM باید restart شود. restart در این لحظه ممنوع است. در آن حالت ISO را به‌شکل دیسک scsi دیگر وصل کن (بخش 10.4).
- ‏`scsi2` : یک دیسک خالی 8 GB. خروجی live response روی آن می‌رود، نه روی دیسک مشکوک.

#### اجرا

ورود از کنسول Proxmox ‏(noVNC) با حساب `analyst`، نه با SSH از شبکه.
دلیل : sshd مشکوک است، و اضافه کردن کلید تازه به authorized_keys همان فایلی را عوض می‌کند که evidence است.
‏password ‏`analyst` بعد از این ورود «سوخته» حساب می‌شود و بعد از eradication عوض می‌شود.
زمان ورود را در یادداشت case بنویس : 03:58:10. این login در wtmp و journal ثبت می‌شود و نباید با مهاجم قاطی شود.

```bash
sudo -i
mkdir -p /media/irtools /mnt/ir-out
mount -o ro /dev/sr0 /media/irtools
lsblk -o NAME,SIZE,TYPE,MOUNTPOINT
mkfs.ext4 -q -L L204OUT /dev/sdb
mount /dev/sdb /mnt/ir-out
/media/irtools/busybox sh /media/irtools/L2-04-live-response.sh -c INC-2027-004 -o /mnt/ir-out -b /media/irtools/busybox
```

- ‏`/dev/sdb` نمونه است. با `lsblk` دیسک 8 GB بدون partition را پیدا کن. اشتباه در این خط یعنی فرمت کردن evidence.
- اسکریپت با busybox ‏sh اجرا می‌شود، نه با bash سیستم. bash سیستم dynamically linked است و preload رویش اثر دارد.
- ‏`-b` مسیر busybox ‏static را می‌دهد. اسکریپت هر جا ممکن است دو خروجی می‌سازد : `bb_*` از busybox و `sys_*` از ابزار سیستم. اختلاف این دو خودش یک یافته است.
- اسکریپت قبل از شروع چک می‌کند خروجی روی همان فایل‌سیستم `/` نباشد.

خلاصه‌ی خروجی ترمینال (ساختگی) :

```text
[L2-04] case INC-2027-004 host srv-lnx01 start 2027-02-01T04:00:02Z
[L2-04] output /mnt/ir-out/INC-2027-004_srv-lnx01_20270201T040002Z (device 8:16, root fs 253:0) OK
[L2-04] 01 system ........ done
[L2-04] 02 network ....... done  (sys_ss 14 tcp sockets, bb_netstat 14 tcp sockets)
[L2-04] 03 processes ..... done  (/proc 187 pids, sys_ps 186 pids, bb_ps 187 pids)
[L2-04] WARN pid count differs: 1 pid(s) in /proc (twice) but not in sys ps -> see 03_processes/hidden_pid_check.txt
[L2-04] WARN mapped libraries owned by no package -> 03_processes/maps_libs_unowned.tsv
[L2-04] 04 sessions ...... done
[L2-04] 05 accounts/ssh .. done  (authorized_keys files: 2)
[L2-04] WARN /etc/ld.so.preload present (1 line(s)) -> 06_persistence/ld.so.preload.bb.txt
[L2-04] WARN host 'cat' and static 'cat' disagree on /etc/ld.so.preload: host tools are being filtered
[L2-04] WARN root cron job runs a file not owned by root or writable by others -> 06_persistence/cron_target_owners.txt
[L2-04] 06 persistence ... done
[L2-04] 07 files ......... done
[L2-04] 08 logs .......... done
[L2-04] 09 packages ...... skipped (use --verify-packages)
[L2-04] archive /mnt/ir-out/INC-2027-004_srv-lnx01_20270201T040002Z.tar.gz
[L2-04] sha256 b81e40c7d2a93f56...
[L2-04] end 2027-02-01T04:06:41Z
```

‏WARN آخر را در بخش 4 کار می‌کنیم. بقیه همان چیزی است که در مثال بخش 2.1 گمراه‌کننده بود :

- ‏`/proc` و busybox ‏187 PID می‌بینند، `ps` سیستم 186. یک process از `ps` پنهان است.
- ‏`/etc/ld.so.preload` وجود دارد.

فایل `hidden_pid_check.txt` :

```text
pid    in_proc  in_sys_ps  in_bb_ps  exe                                   ppid  uid
5302   yes      no         yes       /usr/local/sbin/systemd-journal-sync  1     0
```

و `ld.so.preload.bb.txt` :

```text
/usr/lib/x86_64-linux-gnu/libsysd.so.1
```

‏`cat /etc/ld.so.preload` با cat سیستم در همان لحظه چیزی نشان نداد. busybox ‏static خط را دید.
این ثابت می‌کند کتابخانه‌ی preload خروجی ابزارهای dynamic را فیلتر می‌کند.

`03_processes/5302/maps.bb.txt` (کوتاه‌شده) :

```text
7f3a1c400000-7f3a1c401000 r--p 00000000 fd:00 1049822  /usr/lib/x86_64-linux-gnu/libsysd.so.1
```

و `dpkg -S` روی همین مسیر در `06_persistence/preload_owner.txt` :

```text
dpkg-query: no path found matching pattern /usr/lib/x86_64-linux-gnu/libsysd.so.1
```

یعنی یک `.so` در پوشه‌ی کتابخانه‌های سیستم که مال هیچ بسته‌ای نیست، و در حافظه‌ی همه‌ی process‌های dynamic بار شده.

#### انتقال خروجی

```bash
umount /mnt/ir-out && umount /media/irtools
```

روی Proxmox host :

```bash
qm set 130 --delete scsi2
lvchange -ay pve/vm-130-disk-2
mkdir -p /mnt/l204-out && mount -o ro /dev/pve/vm-130-disk-2 /mnt/l204-out
cp /mnt/l204-out/INC-2027-004_srv-lnx01_20270201T040002Z.tar.gz* /mnt/evidence/INC-2027-004/
sha256sum /mnt/evidence/INC-2027-004/INC-2027-004_srv-lnx01_20270201T040002Z.tar.gz
umount /mnt/l204-out && lvchange -an pve/vm-130-disk-2
```

- ‏`--delete scsi2` دیسک را از VM جدا می‌کند. volume به‌شکل `unused` می‌ماند و پاک نمی‌شود.
- نام `vm-130-disk-2` نمونه است. با `qm config 130 | grep unused` نام واقعی را ببین.
- ‏hash باید با خط `sha256` خروجی اسکریپت یکی باشد. اگر نه، کپی را تکرار کن و اختلاف را ثبت کن.

ثبت در evidence log روی WS01، مثل L2-02 : فایل `.tar.gz.sha256` که اسکریپت کنار آرشیو می‌سازد به `C:\Cases\INC-2027-004\evidence\` کپی و با `L2-01-New-EvidenceItem.ps1` ثبت می‌شود. خود آرشیو روی Proxmox می‌ماند.

### 3.7 پیدا کردن webshell از روی access log و زمان فایل

از Wazuh می‌دانی cwd ‏`/var/www/html/portal/uploads` بود.
حالا access log را از خروجی live response بخوان. روی ایستگاه تحلیل، بعد از باز کردن آرشیو :

```bash
cd /cases/INC-2027-004/work/INC-2027-004_srv-lnx01_20270201T040002Z
grep -E '"(GET|POST) /portal/uploads/[^ ]+\.ph(p[0-9]?|tml|ar)' 08_logs/apache2/access.log*
```

خروجی (ساختگی، کوتاه‌شده) :

```text
10.10.99.5 - - [01/Feb/2027:03:18:40 +0000] "GET /portal/uploads/thumb_2041.php?a=1 HTTP/1.1" 200 54 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:18:52 +0000] "GET /portal/uploads/thumb_2041.php?a=2 HTTP/1.1" 200 131 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:19:31 +0000] "GET /portal/uploads/thumb_2041.php?a=5 HTTP/1.1" 200 88 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:24:05 +0000] "GET /portal/uploads/thumb_2041.php?a=6 HTTP/1.1" 200 0 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
```

فرمت combined ‏apache، فیلد به فیلد :

- ‏`10.10.99.5` : IP مبدأ. attacker segment. در شبکه‌ی واقعی ممکن است IP یک proxy یا load balancer باشد و IP واقعی در `X-Forwarded-For`.
- ‏`- -` : ‏identd و کاربر احراز‌شده‌ی HTTP. خالی.
- ‏`[01/Feb/2027:03:18:40 +0000]` : زمان دریافت درخواست، با منطقه‌ی زمانی. ‏apache زمان شروع درخواست را می‌نویسد، نه پایان.
- ‏`GET /portal/uploads/thumb_2041.php?a=1` : یک فایل PHP در پوشه‌ی upload، با پارامتر. اپلیکیشن سالم هیچ‌وقت چنین درخواستی ندارد.
- ‏`200` : اسکریپت اجرا شد. 404 یعنی فایل نبود، 403 یعنی دسترسی رد شد.
- ‏`54`، `131`، `88`، `0` : اندازه‌ی پاسخ. متغیر بودن آن برای یک URL ثابت یعنی خروجی پویا، مثل خروجی دستور.
- ‏user-agent : مرورگر Firefox. بی‌ارزش؛ هر کسی می‌تواند بنویسد.

حالا درخواست upload. همه‌ی درخواست‌های همین IP، قبل از اولین hit :

```bash
grep -h '^10\.10\.99\.5 ' 08_logs/apache2/access.log* | sort -k4,4 | head -n 8
```

```text
10.10.99.5 - - [01/Feb/2027:03:11:02 +0000] "GET / HTTP/1.1" 200 3138 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:11:09 +0000] "GET /portal/ HTTP/1.1" 200 1822 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:16:47 +0000] "GET /portal/upload.php HTTP/1.1" 200 1034 "http://10.10.10.30/portal/" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:17:58 +0000] "POST /portal/upload.php HTTP/1.1" 200 412 "http://10.10.10.30/portal/upload.php" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
10.10.99.5 - - [01/Feb/2027:03:18:40 +0000] "GET /portal/uploads/thumb_2041.php?a=1 HTTP/1.1" 200 54 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
```

- ‏`POST /portal/upload.php` در 03:17:58 : تنها POST این IP. احتمالاً upload خود webshell.
- محدودیت مهم : access log بدنه‌ی POST را ثبت نمی‌کند. «چه فایلی upload شد» از این خط ثابت نمی‌شود. از crtime فایل ثابت می‌شود.

حالا زمان خود فایل. از `07_files/webroot_stat.tsv` در خروجی live response :

```text
path                                          size  owner     mtime                 ctime                 birth
/var/www/html/portal/uploads/thumb_2041.php   1187  www-data  2027-02-01 03:17:58   2027-02-01 03:17:58   2027-02-01 03:17:58
/var/www/html/portal/upload.php               2210  root      2026-11-03 09:40:12   2026-11-03 09:40:12   2026-11-03 09:40:12
/var/www/html/portal/uploads/q4-report.pdf    88412 www-data  2027-01-20 11:02:31   2027-01-20 11:02:31   2027-01-20 11:02:31
```

- ‏`thumb_2041.php` : owner ‏`www-data`، هر سه زمان 03:17:58. یعنی وب‌سرور آن را در همان ثانیه‌ی POST ساخت.
- ‏`upload.php` : owner root، زمان deploy در نوامبر. اپلیکیشن خودش عوض نشده.
- ‏`q4-report.pdf` : upload قانونی. پوشه‌ی upload پوشه‌ی کاربرهاست؛ هر فایل اسکریپت در آن مشکوک است.

این‌جا سه شاهد مستقل روی یک ثانیه‌اند : POST در access log، crtime فایل، و owner ‏`www-data`.
و شاهد چهارم بیست ثانیه بعد : alert ‏102400 با cwd همان پوشه.
یک junior می‌گفت «فایل PHP در uploads هست». یک senior می‌گوید «در 03:17:58 فایل ساخته شد، با همان POST، و در 03:18:40 اولین دستور را اجرا کرد». این دومی همان چیزی است که در گزارش می‌نشیند.

اسکن کل web root برای webshell‌های دیگر :

```bash
bash /root/L2-04/L2-04-webshell-hunt.sh -r /mnt/l204/root/var/www -l /mnt/l204/root/var/log/apache2 -s 2027-01-25
```

اسکریپت `L2-04-webshell-hunt.sh` فایل‌های اسکریپت را از روی زمان، owner، مسیر و الگوی تابع‌های خطرناک امتیاز می‌دهد و برای هر فایل مشکوک hit‌های access log را می‌شمارد. روی image ‏mount‌شده اجرا می‌شود (بخش 3.9). خروجی نمونه :

```text
score path                                         owner     birth                hits  ips          reasons
9     /var/www/portal/.../uploads/thumb_2041.php   www-data  2027-02-01T03:17:58  5     10.10.99.5   upload_dir,owner_www,new,exec_func,param_input
1     /var/www/html/portal/upload.php              root      2026-11-03T09:40:12  37    5 ips        file_upload_handler
```

‏YARA هم همین کار را از زاویه‌ی محتوا می‌کند :

```bash
yara -r -s /root/L2-04/L2-04-webshell.yar /mnt/l204/root/var/www/html
```

قواعد `L2-04-webshell.yar` دنبال ترکیب ورودی کاربر (`$_GET`، `$_POST`، `$_REQUEST`) با تابع اجرای دستور یا eval می‌گردند، و الگوهای رایج obfuscation. false positive روی ابزارهای مدیریت مثل phpMyAdmin طبیعی است؛ هر hit باید با زمان و access log جفت شود.

### 3.8 کلیدهای SSH و login مهاجم

از `05_accounts/authorized_keys_all.tsv` :

```text
file                          line  type     fingerprint                                            comment              options  mtime                ctime                birth
/root/.ssh/authorized_keys    1     ED25519  SHA256:Yk2fH8sL0aT6qV3wX9zB1cD4eF7gJ2kM5nP8rS0uW3y   t0.admin@WS01        -        2026-12-05T10:44:19  2026-12-05T10:44:19  2026-12-05T10:44:19
/root/.ssh/authorized_keys    2     ED25519  SHA256:pQ7v0dK3mN2xR8sT1uW4yZ6aB9cE5fG2hJ8kL3nM0oP   deploy@build01       -        2027-02-01T03:31:01  2027-02-01T03:31:01  2026-12-05T10:44:19
```

- دو خط در یک فایل. birth فایل از ساخت lab است، ولی mtime و ctime در 03:31:01 عوض شده‌اند. یعنی یک خط در آن لحظه اضافه شد.
- خط 2 comment ‏`deploy@build01` دارد. lab هیچ ماشینی به نام build01 ندارد (as-built L1-03، بخش 3).
- fingerprint خط 2 دقیقاً همانی است که در خط `Accepted publickey` بخش 2.6 دیدی، از 10.10.99.5 در 03:41:07.

پس این کلید هم persistence بود و هم راه ورود دوم.
‏auditd همان لحظه را دارد (rule ‏100209 در BASE-02، key ‏`base02_ssh`) :

```text
type=SYSCALL msg=audit(1801452661.402:91877): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d0c3a1f2b0 a2=441 a3=1b6 items=2 ppid=5288 pid=5291 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="bash" exe="/usr/bin/bash" subj=unconfined key="base02_ssh"
```

- ‏`1801452661` epoch است. یعنی 2027-02-01 03:31:01 UTC. تبدیل : `date -u -d @1801452661`.
- ‏`uid=0` با `auid=4294967295` : کار root، ولی نه از یک login. یعنی root از طریق یک سرویس یا cron اجرا شده، نه از کسی که وارد شده.
- ‏`ppid=5288` : در execve‌های همان دقیقه، 5288 یک `/bin/sh -c /opt/portal/backup.sh` است با parent ‏`cron`. این پل privilege escalation است. بخش 4 کاملش می‌کند.
- ‏`a2=441` : flag‌های open به هگز. 0x441 یعنی O_WRONLY|O_CREAT|O_APPEND. یعنی append، نه بازنویسی کل فایل.

### 3.9 ‏dead-box : image و mount امن

روی Proxmox host، از همان snapshot بخش 3.5 :

```bash
/root/l202/L2-02-pve-image-disk.sh 130 post_L204_20270201 scsi0 /mnt/evidence/INC-2027-004 INC-2027-004
```

خروجی : `SRV-LNX01-scsi0-post_L204_20270201-20270201T042210Z.raw` و فایل `.txt` با سه hash یکسان. E-003 همین note است.

ایستگاه تحلیل :
‏SRV-LNX01 خودش قربانی است، پس نمی‌تواند ایستگاه تحلیل این case باشد.
انتخاب این فصل : بعد از گرفتن image، VM ‏130 به `pre_L204_20270201` برمی‌گردد، و همان VM تمیز ایستگاه تحلیل می‌شود.
این rollback در lab همان «rebuild از نقطه‌ی سالم» است. در محیط مشتری، ایستگاه تحلیل یک ماشین جدا است.
‏snapshot ‏`post_L204_20270201` با rollback پاک نمی‌شود. evidence می‌ماند.

```bash
qm rollback 130 pre_L204_20270201
cp --sparse=always /mnt/evidence/INC-2027-004/SRV-LNX01-scsi0-post_L204_20270201-20270201T042210Z.raw /mnt/evidence/INC-2027-004/work-SRV-LNX01-scsi0.raw
sha256sum /mnt/evidence/INC-2027-004/work-SRV-LNX01-scsi0.raw
qm set 130 --scsi1 /mnt/evidence/INC-2027-004/work-SRV-LNX01-scsi0.raw,ro=1
qm start 130
```

مشکلی که هر کسی بار اول به آن می‌خورد :
‏Ubuntu Server با نصب پیش‌فرض LVM دارد، و نام volume group همیشه `ubuntu-vg` است.
‏image قربانی و ایستگاه تحلیل هر دو `ubuntu-vg` دارند. `vgchange -ay` روی image یا خطای نام تکراری می‌دهد یا device ‏mapper با همان نام root تحلیل می‌سازد.
راه رایج `vgimportclone` است، که metadata ‏LVM روی image را بازنویسی می‌کند. روی evidence ممنوع.

`L2-04-mount-evidence.sh` راه فقط‌خواندنی را می‌رود :
به‌جای فعال کردن VG، offset ‏LV را از metadata می‌خواند و یک device ‏mapper ‏linear فقط‌خواندنی با نام تازه می‌سازد.

روی SRV-LNX01 تمیز (حالا ایستگاه تحلیل)، root :

```bash
bash /root/L2-04/L2-04-mount-evidence.sh mount /dev/sdb /mnt/l204
```

```text
[mount-evidence] /dev/sdb is read-only (blockdev --getro = 1) OK
[mount-evidence] partitions: sdb1 (1M, none) sdb2 (2G, ext4) sdb3 (38G, LVM2_member)
[mount-evidence] sdb2 -> /mnt/l204/p2 (ext4, ro,noload,noexec,nodev,nosuid)
[mount-evidence] sdb3: VG ubuntu-vg (clashes with local VG ubuntu-vg) -> using dm linear, no LVM activation
[mount-evidence] LV ubuntu-lv: 1 segment, start 2048 s, length 41943040 s -> /dev/mapper/l204ev-ubuntu-lv (read-only)
[mount-evidence] /dev/mapper/l204ev-ubuntu-lv -> /mnt/l204/root (ext4, ro,noload,noexec,nodev,nosuid)
```

- ‏`/dev/sdb` نمونه است. با `lsblk` دیسک 40 GB ‏read-only را پیدا کن.
- ‏`noload` : ‏ext4 یک snapshot از سیستم روشن همیشه journal ناتمام دارد. ‏mount با `ro` روی device فقط‌خواندنی بدون `noload` با خطای replay ‏journal شکست می‌خورد. `noload` یعنی journal را اعمال نکن.
- ‏`noexec,nodev,nosuid` : هیچ چیزی از image اجرا نشود. این ایستگاه تحلیل را از محتوای مهاجم محافظت می‌کند.
- اسکریپت فقط LV تک‌segment را پشتیبانی می‌کند (پیش‌فرض Ubuntu). اگر چند segment بود، متوقف می‌شود و می‌گوید.

حالا `/etc/ld.so.preload` روی image، بدون هیچ rootkit فعالی :

```bash
cat /mnt/l204/root/etc/ld.so.preload
stat /mnt/l204/root/etc/ld.so.preload
debugfs -R 'stat /etc/ld.so.preload' /dev/mapper/l204ev-ubuntu-lv 2>/dev/null | grep -E 'ctime|mtime|crtime'
```

```text
/usr/lib/x86_64-linux-gnu/libsysd.so.1
...
 ctime: 0x6b5ffcef:29012c00 -- Mon Feb  1 03:33:03 2027
 mtime: 0x6b5ffcef:29012c00 -- Mon Feb  1 03:33:03 2027
crtime: 0x6b5ffcef:29012c00 -- Mon Feb  1 03:33:03 2027
```

‏`debugfs` بدون `-w` فقط‌خواندنی است. فرمت دقیق خط‌های زمان در نسخه‌ی تو ممکن است کمی فرق کند (بخش 10.4).
عدد hex قبل از دونقطه همان epoch است (0x6b5ffcef = 1801452783). عدد بعد از دونقطه بخش زیرثانیه است، که debugfs با چند بیت اضافه ذخیره می‌کند.
اگر debugfs زمان را به ساعت محلی نشان داد، `TZ=UTC` را جلوی دستور بگذار.

### 3.10 ‏binary‌های تازه‌عوض‌شده

همه‌ی فایل‌های مسیرهای اجرایی و کتابخانه که ctime یا crtime آن‌ها در پنجره‌ی حادثه است :

```bash
cd /mnt/l204/root
find usr/bin usr/sbin usr/local/bin usr/local/sbin usr/lib/x86_64-linux-gnu etc/systemd/system \
  -xdev \( -newerct '2027-02-01 03:00:00' -o -newerBt '2027-02-01 03:00:00' \) \
  -printf '%TY-%Tm-%Td %TH:%TM:%TS\t%CY-%Cm-%Cd %CH:%CM:%CS\t%u\t%s\t%p\n' 2>/dev/null | sort -k3
```

- ‏`-newerct` : ctime جدیدتر از زمان داده‌شده. `-newerBt` : birth. پشتیبانی `B` به سیستم‌عامل و find بستگی دارد. اگر خطا داد، فقط `-newerct` بماند.
- ‏`%T` ‏mtime و `%C` ‏ctime. ستون birth در find نیست؛ برای یافته‌ها `stat` بزن.

خروجی (ساختگی) :

```text
2026-11-14 07:12:40.0000000000	2027-02-01 03:32:11.8820000000	root	18432	usr/local/sbin/systemd-journal-sync
2027-02-01 03:33:03.1720000000	2027-02-01 03:33:03.1720000000	root	16384	usr/lib/x86_64-linux-gnu/libsysd.so.1
2027-02-01 03:32:40.5110000000	2027-02-01 03:32:40.5110000000	root	352	etc/systemd/system/systemd-journal-sync.service
2027-02-01 03:32:41.0020000000	2027-02-01 03:32:41.0020000000	root	46	etc/systemd/system/multi-user.target.wants/systemd-journal-sync.service
```

خط اول را دقیق بخوان :
‏mtime ‏2026-11-14، ولی ctime ‏2027-02-01 03:32:11.
`stat` روی همین فایل Birth را هم 03:32:11 نشان می‌دهد.
فایلی که در فوریه ساخته شده، نمی‌تواند در نوامبر محتوایش عوض شده باشد. این timestomp است (T1070.006).
‏mtime ‏2026-11-14 07:12:40 با mtime ‏`/usr/sbin/sshd` روی همین سیستم یکی است. یعنی `touch -r` با مرجع sshd.

حالا بسته‌ها :

```bash
dpkg --root=/mnt/l204/root --verify 2>/dev/null | grep -v ' c /'
for f in usr/local/sbin/systemd-journal-sync usr/lib/x86_64-linux-gnu/libsysd.so.1; do
  dpkg --root=/mnt/l204/root -S "/$f" 2>&1 | tail -n 1
done
```

```text
dpkg-query: no path found matching pattern /usr/local/sbin/systemd-journal-sync
dpkg-query: no path found matching pattern /usr/lib/x86_64-linux-gnu/libsysd.so.1
```

- ‏`dpkg --verify` بعد از فیلتر conffile‌ها خالی است. یعنی هیچ binary یک بسته عوض نشده، تا جایی که md5sums روی همین دیسک راست می‌گوید.
- دو فایل تازه مال هیچ بسته‌ای نیستند. هر دو اسم شبیه اجزای systemd دارند (T1036.005).

این هم یک یافته‌ی منفی است، و در گزارش می‌نشیند : «binary بسته‌ای جایگزین نشده؛ روش : dpkg --verify روی image، با محدودیت md5sums محلی».

### 3.11 ‏bash history و چیزی که نبود

```bash
ls -la --time-style=full-iso /mnt/l204/root/root/.bash_history
tail -n 5 /mnt/l204/root/root/.bash_history
```

```text
-rw------- 1 root root 2911 2027-01-28 16:04:55.310418772 +0000 /mnt/l204/root/root/.bash_history
systemctl status wazuh-agent
journalctl -u wazuh-agent --since today
exit
```

آخرین تغییر history ‏28 ژانویه است، کار t0.admin در نگهداری عادی.
ولی session ‏41 مهاجم از 03:41:07 تا 03:54:48 باز بود و با root کار کرد.
هیچ خطی از آن در history نیست.

‏auditd همان session را دارد. روی audit.log ‏image :

```bash
ausearch -if /mnt/l204/root/var/log/audit/audit.log -k base02_exec --session 41 -i | grep -E '^type=EXECVE' | cut -c1-160
```

- ‏`-if` فایل ورودی را مشخص می‌کند. بدون آن ausearch فایل‌های ایستگاه تحلیل را می‌خواند.
- ‏`--session 41` : همان `ses` ‏logind.
- ‏`-i` : uid‌ها و زمان را قابل خواندن می‌کند. توجه : نام کاربر را از `/etc/passwd` همان ایستگاه تحلیل ترجمه می‌کند، نه image. برای UID‌های بالای 1000 این می‌تواند اشتباه باشد.

```text
type=EXECVE msg=audit(02/01/2027 03:41:15.220:92310) : argc=1 a0=w
type=EXECVE msg=audit(02/01/2027 03:42:02.731:92355) : argc=2 a0=cat a1=/etc/shadow
type=EXECVE msg=audit(02/01/2027 03:44:30.118:92402) : argc=4 a0=tar a1=czf a2=/tmp/.p.tgz a3=/var/www/html/portal/data
type=EXECVE msg=audit(02/01/2027 03:46:51.904:92460) : argc=1 a0=/usr/lib/openssh/sftp-server
type=EXECVE msg=audit(02/01/2027 03:49:12.377:92511) : argc=3 a0=rm a1=-f a2=/tmp/.p.tgz
```

- ‏`cat /etc/shadow` : T1003.008. ‏hash همه‌ی حساب‌های محلی رفته فرض می‌شود.
- ‏`tar czf /tmp/.p.tgz /var/www/html/portal/data` : داده‌ی portal بسته‌بندی شد (T1560.001).
- ‏`sftp-server` : از OpenSSH 9.0 به بعد `scp` به‌طور پیش‌فرض پروتکل SFTP را استفاده می‌کند. پس `scp` مهاجم روی سرور به‌شکل اجرای `sftp-server` دیده می‌شود. auditd نام فایل منتقل‌شده را نمی‌گوید.
- ‏`rm -f /tmp/.p.tgz` : پاک کردن آرشیو.

پس «داده بیرون رفت؟» را از این‌جا ثابت نمی‌کنی.
از Zeek ثابت می‌کنی : ‏conn.log روی so01 برای همان اتصال SSH ‏(10.10.99.5:51544 → 10.10.10.30:22) در بازه‌ی 03:46 تا 03:49 حجم `resp_bytes` حدود 41 MB دارد، که با اندازه‌ی پوشه‌ی `data` (حدود 40 MB روی image) جور است.
نتیجه در گزارش : «انتقال داده‌ی portal با اطمینان بالا، بر پایه‌ی اجرای tar، اجرای sftp-server و حجم ترافیک. محتوای انتقال مشاهده نشد».

و چرا history خالی ماند؟ در audit.log آخرین رکورد session ‏41 یک `kill` با سیگنال 9 روی PID همان bash است، در 03:54:48. ‏shell با SIGKILL تمام شد و history را ننوشت.
‏Volatility روی dump حافظه‌ی 03:53 هم `linux.bash` را اجرا کن :

```bash
vol -f /mnt/evidence/INC-2027-004/SRV-LNX01-mem-20270201T035316Z.elf linux.bash
```

در زمان dump ‏session هنوز باز بود. پس history آن bash باید در حافظه باشد، حتی اگر روی دیسک نیست. این یکی از دلیل‌های «حافظه اول» است.
خروجی دقیق `linux.bash` به وجود ISF درست و نسخه‌ی bash بستگی دارد (بخش 10.4).

### 3.12 خلاصه‌ی evidence

| ‏item | زمان ثبت | منبع | شرح |
|---|---|---|---|
| E-001 | 03:54:20 | ‏SRV-LNX01، VM 130 | ‏note ‏dump حافظه و snapshot ‏post_L204_20270201 |
| E-002 | 04:12:30 | SRV-LNX01 | ‏note آرشیو live response ‏20270201T040002Z |
| E-003 | 04:31:05 | SRV-LNX01 | ‏note ‏image دیسک scsi0 |
| E-004 | 04:40:10 | wazuh | ‏alert‌ها و event‌های agent ‏003، 03:00 تا 04:40 |
| E-005 | 04:48:55 | so01 | ‏Zeek ‏conn و http و ssh برای 10.10.99.5، 03:00 تا 04:10 |
| E-006 | 04:52:30 | MikroTik | ‏`/log print` برای 10.10.99.5 |

حساسیت : E-002، E-003 و E-004 داده‌ی شخصی کاربرهای portal و hash رمز حساب‌ها را دارند. ‏CONFIDENTIAL-PERSONAL-DATA.
خروجی `environ` در E-002 ممکن است رمز اتصال دیتابیس portal را داشته باشد. هر کسی که آرشیو را باز می‌کند باید این را بداند.

## 4. سناریوی عملی : timeline یک وب‌سرور گرفته‌شده

### 4.1 صورت مسئله

مدیر IT شرکت ساعت 05:30 می‌پرسد :
«مهاجم کی آمد، از کجا، با چه دسترسی‌ای، چه چیزی برد، و الان هنوز داخل است یا نه؟»
تو evidence‌های E-001 تا E-006 را داری.
باید یک timeline بسازی که هر ردیفش یک منبع مشخص دارد، و به این پنج سؤال با سطح اطمینان جواب بدهی.

### 4.2 خواسته‌ها

1. ‏timeline دو ستونه : مسیر مهاجم و مسیر پاسخ، با زمان UTC.
2. هر ردیف : زمان، رویداد، منبع (E-xxx و فایل)، معنی دقیق timestamp، ‏ATT&CK.
3. اولین و آخرین فعالیت مهاجم با دلیل.
4. فهرست «چیزهایی که دنبالشان گشتیم و پیدا نکردیم».
5. تشخیص این‌که کدام detection باید زودتر می‌گرفت.
6. ‏timeline با اسکریپت ساخته شود، نه با کپی دستی، تا قابل تکرار باشد.

### 4.3 راه‌حل

#### گام 1 : همه‌ی منابع در یک CSV

روی ایستگاه تحلیل (SRV-LNX01 بعد از rollback)، با image ‏mount‌شده در `/mnt/l204/root` :

```bash
mkdir -p /cases/INC-2027-004/timeline
fls -r -m / /dev/mapper/l204ev-ubuntu-lv > /cases/INC-2027-004/timeline/fs-body.txt
python3 /root/L2-04/L2-04-build-timeline.py \
  --root /mnt/l204/root \
  --body /cases/INC-2027-004/timeline/fs-body.txt \
  --start 2027-02-01T03:00:00Z --end 2027-02-01T04:10:00Z \
  --host SRV-LNX01 \
  --out /cases/INC-2027-004/timeline/INC-2027-004-timeline.csv
```

- ‏`fls -r -m /` : body file کل فایل‌سیستم با فرمت TSK 3.x : `MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime`، زمان‌ها به epoch. ‏`-m /` پیشوند مسیر است.
- اسکریپت این منابع را می‌خواند : body file، access log ‏apache، auth.log، syslog (برای CRON و crontab)، audit.log، و wtmp (با `utmpdump` اگر نصب است).
- ‏`--start` و `--end` : پنجره. body file کل دیسک میلیون‌ها ردیف دارد؛ پنجره آن را به چند صد ردیف می‌رساند.
- ستون `TimeMeaning` هر ردیف می‌گوید این زمان چه معنایی دارد، مثل ستون همنام در `L2-02-merge-timeline.py`.

خروجی ترمینال :

```text
[timeline] body      fs-body.txt              412 rows in window  (m/a/c/b expanded)
[timeline] apache    var/log/apache2/access.log*   23 rows
[timeline] auth      var/log/auth.log*         19 rows
[timeline] cron      var/log/syslog*           14 rows
[timeline] audit     var/log/audit/audit.log*  611 rows (EXECVE 188, other keyed 423)
[timeline] wtmp      var/log/wtmp              3 rows
[timeline] wrote 1082 rows -> /cases/INC-2027-004/timeline/INC-2027-004-timeline.csv
```

ستون‌های ردیف `atime` در body file را بیشتر وقت‌ها فیلتر کن (`--no-atime`). با relatime پرنویزند و کم‌معنا.

#### گام 2 : از 1082 ردیف به timeline گزارش

روش :
از قوی‌ترین شاهد شروع کن (alert ‏102400 در 03:18:40)، به عقب برو تا اولین فعالیت، و به جلو تا آخرین.
هر جهش را با دو منبع مستقل تأیید کن.

‏timeline نهایی، مسیر مهاجم :

| # | زمان (UTC) | رویداد | منبع | معنی زمان | ‏ATT&CK |
|---|---|---|---|---|---|
| A1 | 03:11:02 | اولین درخواست 10.10.99.5 به `/`. اتصال تازه به 10.10.10.30:80 | ‏E-002 ‏access.log، E-006 ‏ATK-SEG | دریافت درخواست | T1595 احتمالی، نامطمئن |
| A2 | 03:16:47 | ‏GET ‏`/portal/upload.php` | ‏E-002 ‏access.log | دریافت درخواست | – |
| A3 | 03:17:58 | ‏POST ‏upload. ‏`thumb_2041.php` با owner ‏`www-data` ساخته شد | ‏E-002 ‏access.log، E-003 ‏crtime | دریافت درخواست؛ ساخت inode | T1190، T1505.003 |
| A4 | 03:18:40 | ‏webshell اجرا شد : `sh` و بعد `id` با uid ‏33 | ‏E-004 ‏alert 102400، audit EXECVE | ‏execve | T1059.004، T1033 |
| A5 | 03:18:52 | ‏`uname -a` | ‏E-004، audit | ‏execve | T1082 |
| A6 | 03:19:31 | ‏`cat /etc/cron.d/portal-backup` | audit | ‏execve | T1083 |
| A7 | 03:24:05 | ‏`curl` از 10.10.99.5:8000؛ فایل `/var/tmp/.X11-cache/u` با owner ‏`www-data` | ‏audit، E-003 ‏crtime، E-005 Zeek http.log | ‏execve؛ ساخت inode | T1105، T1564.001 |
| A8 | 03:26:12 | ‏`/opt/portal/backup.sh` با uid ‏33 تغییر کرد (append) | ‏audit key ‏l204_opt، E-003 ‏mtime و ctime | ‏write | T1053.003 |
| A9 | 03:30:01 | ‏cron ‏`backup.sh` را با root اجرا کرد. محتوای اضافه‌شده اجرا شد | ‏syslog ‏`CRON[5287]`، audit ‏execve با ppid ‏cron | شروع اجرای job | T1053.003 |
| A10 | 03:31:01 | کلید `deploy@build01` به `/root/.ssh/authorized_keys` اضافه شد | ‏audit key ‏base02_ssh، alert 100209 و 100240، E-003 | ‏open با O_APPEND | T1098.004 |
| A11 | 03:32:11 | ‏`/usr/local/sbin/systemd-journal-sync` ساخته شد. ‏mtime به 2026-11-14 جعل شد | ‏E-003 ‏crtime و ctime، audit ‏execve ‏`touch -r` | ساخت inode | T1036.005، T1070.006 |
| A12 | 03:32:40 | ‏unit ‏`systemd-journal-sync.service` و symlink ‏enable | ‏alert 100206، E-003 | ساخت inode | T1543.002 |
| A13 | 03:32:42 | ‏`Started systemd-journal-sync.service`، PID 5302 | ‏journal در E-002 | شروع service | T1543.002 |
| A14 | 03:32:42 | اولین اتصال PID 5302 به 10.10.99.5:8000؛ بعد هر 300 ثانیه | ‏E-005 Zeek conn.log، E-002 ‏ss | شروع اتصال | T1071.001 |
| A15 | 03:33:03 | ‏`libsysd.so.1` و `/etc/ld.so.preload` ساخته شدند | ‏alert 100213، E-003 ‏crtime | ساخت inode | T1574.006 |
| A16 | 03:41:07 | ‏SSH با کلید A10 به root، از 10.10.99.5:51544، session 41 | ‏auth.log، alert 100222، wtmp، Zeek ssh.log | پذیرش احراز هویت | T1021.004، T1078.003 |
| A17 | 03:42:02 | ‏`cat /etc/shadow` | ‏audit ‏ses=41 | ‏execve | T1003.008 |
| A18 | 03:44:30 | ‏`tar czf /tmp/.p.tgz /var/www/html/portal/data` | ‏audit ‏ses=41 | ‏execve | T1560.001، T1074.001 |
| A19 | 03:46:51 تا 03:49:05 | ‏`sftp-server` و حدود 41 MB از سرور به 10.10.99.5 | ‏audit، E-005 Zeek conn.log | ‏execve؛ بازه‌ی ترافیک | T1048، نزدیک‌ترین نگاشت، بخش 10.4 |
| A20 | 03:49:12 | ‏`rm -f /tmp/.p.tgz` | audit | ‏execve | T1070.004 |
| A21 | 03:54:48 | ‏`kill -9` روی bash خودش. session بسته شد، history نوشته نشد | ‏audit، auth.log ‏`session closed`، wtmp | ‏execve | T1070.003 |
| A22 | 03:57:42 | ‏beacon ‏PID 5302 به 10.10.99.5:8000 با prefix ‏INC-2027-004 ‏drop شد | ‏E-006 MikroTik | ‏drop | – |

مسیر پاسخ :

| زمان (UTC) | اقدام | چه کسی |
|---|---|---|
| 03:18:40 | ‏alert ‏102400، ticket ‏T-2040 | Wazuh |
| 03:22:10 | ‏ack | s.karimi |
| 03:31:00 | ‏verdict ‏true positive، escalation به Tier 2 | s.karimi |
| 03:46:00 | ‏INC-2027-004 اعلام شد، P2 | b.tehrani |
| 03:49:30 | ‏P1، بعد از دیدن alert‌های 100213 و 100222 (root و preload) | b.tehrani |
| 03:52:30 | ‏snapshot ‏post_L204_20270201 با RAM | b.tehrani |
| 03:53:16 | ‏dump حافظه | b.tehrani |
| 03:55:30 | دو rule ‏drop روی MikroTik برای 10.10.99.5، به و از LAN | b.tehrani |
| 03:58:10 | ورود کنسول با `analyst` | b.tehrani |
| 04:00:02 تا 04:06:41 | ‏live response | b.tehrani |
| 04:22:10 | ‏image دیسک از snapshot | b.tehrani |
| 04:40 تا 04:52 | ‏export ‏Wazuh، Zeek، MikroTik | b.tehrani |
| 05:10 | ‏rollback ‏VM ‏130 به pre_L204_20270201 | t0.admin |

#### گام 3 : پاسخ به پنج سؤال

| سؤال | پاسخ | اطمینان | پایه |
|---|---|---|---|
| کی آمد؟ | اولین فعالیت 03:11:02 | بالا برای این IP. اگر IP دیگری قبلاً شناسایی کرده باشد، دیده نشده | ‏access.log ‏30 روز، ATK-SEG |
| از کجا؟ | 10.10.99.5، upload بدون فیلتر در `/portal/upload.php` | بالا | ‏POST و crtime در یک ثانیه |
| چه دسترسی‌ای؟ | ‏`www-data` از 03:18:40، root از 03:30:01 | بالا | ‏audit uid و auid |
| چه برد؟ | محتوای `/var/www/html/portal/data` و hash رمز حساب‌های محلی | متوسط تا بالا برای data، بالا برای خواندن shadow | ‏tar، sftp-server، حجم Zeek؛ محتوای انتقال دیده نشده |
| هنوز داخل است؟ | دسترسی شبکه از 03:55:30 قطع است. persistence‌های شناخته‌شده : کلید، service، preload، و webshell. VM به نقطه‌ی سالم برگشته | بالا برای این host. ‏host‌های دیگر بخش 4.4 | ‏MikroTik drop، rollback |

#### گام 4 : چیزهایی که پیدا نشد

| سؤال | کجا دیدیم | نتیجه |
|---|---|---|
| ‏SSH از SRV-LNX01 به host دیگر | ‏audit ‏execve ‏ssh، Zeek conn.log مبدأ 10.10.10.30 | هیچ |
| استفاده از hash‌های shadow روی host دیگر | ‏Wazuh، همه‌ی agent‌ها، از 03:42 | هیچ تا 05:30. هنوز ممکن است |
| ‏kernel module تازه | ‏audit key ‏base02_module، ‏`/proc/modules` در E-002 | هیچ |
| جایگزینی binary بسته | ‏`dpkg --verify` روی image | هیچ، با محدودیت md5sums محلی |
| ‏webshell دیگر | ‏`L2-04-webshell-hunt.sh` و YARA روی web root | هیچ |
| ‏crontab تازه برای کاربرها | ‏spool روی image، syslog ‏REPLACE | هیچ |
| ‏user تازه یا UID 0 دوم | ‏`/etc/passwd` روی image، audit key ‏base02_identity | هیچ |

#### گام 5 : کدام detection زودتر می‌گرفت

1. ‏FIM روی web root با rule ‏102410 : ‏`thumb_2041.php` در 03:17:58 ساخته شد، 42 ثانیه قبل از alert اول. قبل از این فصل web root زیر FIM نبود.
2. ‏access log ‏apache با rule ‏102412 : همان 03:18:40، ولی مستقل از auditd. اگر auditd روی سرور نبود، این تنها detection بود.
3. ‏audit watch روی `/opt` با rule ‏102420 : تغییر `backup.sh` با uid ‏33 در 03:26:12، چهار دقیقه قبل از root شدن.
4. ‏hunt دوره‌ای «cron ‏root که اسکریپتی با owner غیر root اجرا می‌کند». این یک تنظیم غلط قبل از حادثه بود. `L2-04-live-response.sh` آن را در `06_persistence/cron_target_owners.txt` گزارش می‌کند.

### 4.4 ‏verification

- هر ردیف timeline یک منبع دارد. ردیفی که فقط یک منبع دارد (A1، A2) در گزارش با «یک منبع» علامت می‌خورد.
- ساعت‌ها : chrony روی SRV-LNX01 در E-002 offset زیر 5 میلی‌ثانیه نشان داد. Zeek روی so01 و MikroTik هم با DC01 همگام‌اند (as-built ردیف 7). پس ردیف‌های چندمنبعی را می‌شود در یک ستون زمان چید.
- ‏`L2-01-evidence-verify.py /cases/INC-2027-004` روی ایستگاه تحلیل : 6 قلم OK.
- ‏scope سازمانی : یک hunt روی همه‌ی agent‌ها برای fingerprint کلید A10 و برای 10.10.99.5 بعد از 03:00. ابزار مقیاس سازمانی (Velociraptor) را L3-04 اضافه می‌کند. این‌جا با Wazuh :

```text
data.srcip:10.10.99.5 OR data.dstip:10.10.99.5 OR full_log:"pQ7v0dK3mN2xR8sT1uW4yZ6aB9cE5fG2hJ8kL3nM0oP"
```

نتیجه در lab : فقط SRV-LNX01 و MikroTik.

‏eradication و recovery :

1. ‏rebuild ‏SRV-LNX01 (در lab : rollback). پاک‌سازی دستی persistence روی سیستمی که root از دست رفته کافی نیست.
2. همه‌ی secret‌هایی که مهاجم دید عوض می‌شوند : رمز همه‌ی حساب‌های محلی (shadow)، رمز دیتابیس portal (environ)، کلیدهای SSH مجاز به root، و رمز `analyst` که در ورود کنسول استفاده شد.
3. علت ریشه‌ای : فرم upload پسوند و نوع فایل را چک نمی‌کرد، پوشه‌ی upload داخل web root بود و PHP در آن اجرا می‌شد، و `backup.sh` که root اجرا می‌کرد owner ‏`www-data` داشت.
4. ‏hardening : اجرای PHP در پوشه‌ی upload خاموش شود، upload بیرون web root، ‏backup.sh با owner root و mode 0700، و egress از سرورها به 10.10.99.0/24 بسته.
5. داده‌ی شخصی کاربرهای portal احتمالاً بیرون رفته. این یک تصمیم اطلاع‌رسانی است که با مشاور حقوقی مشتری گرفته می‌شود (L2-01 بخش 2.12).

## 5. اشتباه‌های رایج و نکته‌های میدانی

- ‏**اجرای ابزار از دیسک قربانی** : `ps`، `ls`، `netstat` و `cat` روی سیستم با preload دروغ می‌گویند. از ISO با busybox ‏static، و اختلاف دو منبع را ثبت کن.
- ‏**`unset LD_PRELOAD` کافی نیست** : این فقط متغیر محیطی را پاک می‌کند. `/etc/ld.so.preload` باز هم بار می‌شود.
- ‏**SSH با رمز به سرور آلوده** : اگر sshd یا PAM دستکاری شده باشد، رمز تو هم رفته. کنسول hypervisor بهتر است، و حساب استفاده‌شده بعداً عوض می‌شود.
- ‏**agent forwarding** : ‏`ssh -A` به سرور آلوده یعنی root آن‌جا می‌تواند تا وقتی وصلی با کلیدهای تو به جاهای دیگر برود. برای IR همیشه `-a`.
- ‏**اضافه کردن کلید responder به authorized_keys** : همان فایلی را عوض می‌کنی که evidence است. mtime و ctime آن دیگر زمان مهاجم نیست.
- ‏**نوشتن خروجی روی همان دیسک** : فضای unallocated را بازنویسی می‌کند و فایل پاک‌شده‌ی مهاجم را از بین می‌برد. دیسک جدا یا شبکه.
- ‏**reboot قبل از جمع‌آوری** : `/proc`، `/dev/shm`، session‌ها، اتصال‌ها و فایل‌های پاک‌شده‌ی باز، همه می‌روند.
- ‏**`kill` قبل از کپی exe** : فایل اجرایی پاک‌شده فقط از `/proc/PID/exe` برمی‌گردد. BASE-02 بخش 6.3.
- ‏**mount بدون noload** : روی snapshot یک سیستم روشن، mount ‏ext4 با `ro` روی device قابل نوشتن journal را replay می‌کند و image را عوض می‌کند. روی device فقط‌خواندنی هم بدون `noload` شکست می‌خورد.
- ‏**`vgimportclone` روی evidence** : metadata ‏LVM را بازنویسی می‌کند. اگر لازم شد، فقط روی کپی کاری و با ثبت در custody log.
- ‏**اعتماد به mtime** : `touch -r` آن را در یک ثانیه جعل می‌کند. ctime و crtime را کنارش بگذار.
- ‏**تفسیر atime** : با relatime ‏atime شاهد ضعیف خواندن است. نه «خوانده نشد» از آن درمی‌آید، نه «همان لحظه خوانده شد».
- ‏**history خالی = کاری نشده** : session کشته‌شده، `HISTFILE` خاموش، ignorespace، یا اجرای غیرتعاملی. ‏auditd و حافظه را ببین.
- ‏**`ausearch -i` روی audit.log یک سیستم دیگر** : نام کاربرها را از passwd ایستگاه تحلیل ترجمه می‌کند. uid خام را بخوان و با `/etc/passwd` ‏image تطبیق بده.
- ‏**فقط `/root/.ssh` و `/home/*/.ssh`** : ‏home حساب‌های سرویس مثل `/var/www` جا می‌ماند. home همه را از passwd بخوان.
- ‏**`last` روی Ubuntu 24.10 به بعد** : فرمان در util-linux نیست. wtmpdb ‏login ناموفق ندارد.
- ‏**user-agent به‌عنوان شاهد** : هر چیزی می‌تواند باشد. برای attribution بی‌ارزش است.
- ‏**IP در access log پشت proxy** : IP ‏load balancer است. `X-Forwarded-For` را در LogFormat داشته باش، و بدان که آن هم قابل جعل است مگر proxy آن را بازنویسی کند.
- ‏**بدنه‌ی POST** : access log آن را ندارد. «چه چیزی upload شد» را از فایل‌سیستم ثابت کن.
- ‏**`dpkg --verify` خالی = همه سالم** : root می‌تواند md5sums را هم عوض کند. برای binary حیاتی با `.deb` رسمی مقایسه کن.
- ‏**ردیف timeline بدون معنی زمان** : crtime یک فایل upload‌شده «زمان upload» است، ولی crtime فایلی که با `sed -i` ویرایش شد «زمان ویرایش» است. ستون TimeMeaning را پر کن.

## 6. نکته‌های senior در برابر junior

### 6.1 ‏`ps` تمیز بود

- ‏**موقعیت** : شبکه یک beacon منظم از یک وب‌سرور می‌بیند. analyst روی سرور `ps auxf` و `ss -tnp` می‌زند و هیچ process یا اتصال مشکوکی نمی‌بیند.
- ‏**junior** : نتیجه می‌گیرد sensor ‏false positive داده یا ترافیک مال یک سرویس قانونی است.
- ‏**senior** : قبل از هر نتیجه، تعداد پوشه‌های عددی `/proc` را با busybox ‏static می‌شمارد و با `ps` مقایسه می‌کند. `/etc/ld.so.preload` را هم با busybox می‌خواند. اختلاف یعنی ابزار سیستم قابل اعتماد نیست.
- ‏**درس** : وقتی شبکه و host با هم نمی‌خوانند، اول به ابزار خودت روی host شک کن.

### 6.2 ‏history خالی

- ‏**موقعیت** : ‏audit login ‏root با SSH از یک IP ناشناس دارد. `/root/.bash_history` آخرین بار سه روز پیش عوض شده.
- ‏**junior** : در گزارش می‌نویسد «مهاجم وارد شد ولی دستوری اجرا نکرد».
- ‏**senior** : می‌داند history در پایان shell نوشته می‌شود و session کشته‌شده چیزی نمی‌نویسد. دستورها را از execve در auditd با `ses` همان login درمی‌آورد، و اگر dump حافظه دارد `linux.bash` را اجرا می‌کند.
- ‏**درس** : نبودن history نبودن فعالیت نیست؛ فقط نبودن یک exit عادی است.

### 6.3 ‏mtime قدیمی

- ‏**موقعیت** : یک binary ناشناس در `/usr/local/sbin` پیدا می‌شود. `ls -l` تاریخ نوامبر نشان می‌دهد، دو ماه قبل از حادثه.
- ‏**junior** : آن را از timeline بیرون می‌گذارد یا نتیجه می‌گیرد نفوذ از نوامبر شروع شده، و scope را دو ماه عقب می‌برد.
- ‏**senior** : `stat` می‌زند. ctime و Birth امروز است. mtime را با mtime فایل‌های سیستمی مقایسه می‌کند و می‌بیند دقیقاً برابر `/usr/sbin/sshd` است. timestomp با `touch -r`.
- ‏**درس** : mtime ادعای فایل است؛ ctime و crtime ادعای kernel.

### 6.4 ‏cron سالم، اسکریپت آلوده

- ‏**موقعیت** : یک فایل در `/etc/cron.d` هر 5 دقیقه یک اسکریپت backup را با root اجرا می‌کند. فایل cron از ماه‌ها پیش است و FIM هیچ تغییری روی آن ندیده.
- ‏**junior** : cron را «قانونی و بدون تغییر» علامت می‌زند و می‌گذرد.
- ‏**senior** : مسیر هدف هر job ‏root را باز می‌کند و owner و mode آن را می‌بیند. اسکریپت owner ‏`www-data` دارد و امروز عوض شده. این پل از وب‌سرور به root است.
- ‏**درس** : persistence و privilege escalation همیشه فایل تازه نمی‌سازند؛ گاهی فقط یک فایل قدیمی قابل نوشتن را پیدا می‌کنند.

### 6.5 ‏SSH به سرور آلوده

- ‏**موقعیت** : responder باید روی یک سرور Linux آلوده live response بگیرد. راحت‌ترین راه SSH از لپ‌تاپ خودش با `ssh -A` است، چون می‌خواهد از آن‌جا به سرور دیگر هم برود.
- ‏**junior** : همین کار را می‌کند، یا کلید خودش را به authorized_keys اضافه می‌کند تا رمز نزند.
- ‏**senior** : از کنسول hypervisor یا BMC وارد می‌شود. اگر SSH لازم است، بدون forwarding و با حسابی که بعداً عوض می‌شود. به authorized_keys دست نمی‌زند، چون همان evidence است.
- ‏**درس** : responder روی host آلوده هم قربانی بالقوه است، هم کسی که evidence را عوض می‌کند.

### 6.6 «داده بیرون رفت؟»

- ‏**موقعیت** : ‏audit اجرای `tar` روی پوشه‌ی داده و بعد `sftp-server` را نشان می‌دهد. مدیر می‌پرسد چه فایل‌هایی رفت.
- ‏**junior** : یا می‌گوید «همه‌ی پوشه رفت» یا «ثابت نمی‌شود، پس احتمالاً نرفت».
- ‏**senior** : سه شاهد را کنار هم می‌گذارد : آرشیو ساخته شد، کانال انتقال باز شد، حجم ترافیک در Zeek با اندازه‌ی آرشیو جور است. نتیجه را با سطح اطمینان و با محدودیت می‌نویسد : محتوای انتقال دیده نشد.
- ‏**درس** : استنتاج با سطح اطمینان از «نمی‌دانم» و از «حتماً» هر دو کاربردی‌تر است.

### 6.7 ‏image ‏mount نمی‌شود

- ‏**موقعیت** : ‏image یک سرور Ubuntu روی ایستگاه تحلیل Ubuntu وصل شده. `vgchange -ay` خطای نام تکراری می‌دهد.
- ‏**junior** : `vgimportclone` یا `vgrename` روی image اصلی می‌زند. mount کار می‌کند، hash ‏image عوض می‌شود و در گزارش هم نمی‌آید.
- ‏**senior** : روی evidence هیچ چیزی نمی‌نویسد. یا یک device ‏mapper ‏linear فقط‌خواندنی می‌سازد، یا روی کپی کاری با ثبت custody کار می‌کند، و همیشه `ro,noload` می‌گذارد.
- ‏**درس** : هر ابزاری که «مشکل را حل می‌کند» را بپرس : روی دیسک چه می‌نویسد؟

## 7. خلاصه‌ی دستورها و query‌ها

| دستور یا query | ابزار | کاربرد | مثال آماده |
|---|---|---|---|
| ‏`L2-04-live-response.sh` | ‏busybox sh روی SRV-LNX01، از ISO | ‏live response با ابزار static | `/media/irtools/busybox sh /media/irtools/L2-04-live-response.sh -c INC-2027-004 -o /mnt/ir-out -b /media/irtools/busybox` |
| ‏`L2-03-acquire-memory.sh` | ‏Proxmox host | حافظه از بیرون VM، قبل از live response | `/root/l203/L2-03-acquire-memory.sh 130 /mnt/evidence/INC-2027-004 INC-2027-004 --snapshot post_L204_20270201` |
| ‏`L2-02-pve-image-disk.sh` | ‏Proxmox host | ‏image از snapshot | `/root/l202/L2-02-pve-image-disk.sh 130 post_L204_20270201 scsi0 /mnt/evidence/INC-2027-004 INC-2027-004` |
| ‏`L2-04-mount-evidence.sh` | ایستگاه تحلیل، root | ‏mount فقط‌خواندنی image با LVM | `bash L2-04-mount-evidence.sh mount /dev/sdb /mnt/l204` |
| ‏`last -F -w -x -f` | util-linux 2.39 | خواندن wtmp ‏image | `last -F -w -x -f /mnt/l204/root/var/log/wtmp` |
| ‏`lastb -F -w -f` | util-linux 2.39 | خواندن btmp ‏image | `lastb -F -w -f /mnt/l204/root/var/log/btmp` |
| ‏`utmpdump` | util-linux | رکوردهای خام wtmp | `utmpdump /mnt/l204/root/var/log/wtmp` |
| ‏`ssh-keygen -l -f` | OpenSSH | ‏fingerprint هر خط authorized_keys | `ssh-keygen -l -f /mnt/l204/root/root/.ssh/authorized_keys` |
| ‏`stat` | coreutils | چهار زمان یک فایل | `stat /mnt/l204/root/usr/local/sbin/systemd-journal-sync` |
| ‏`debugfs -R stat` | e2fsprogs | ‏crtime از inode | `debugfs -R 'stat /etc/ld.so.preload' /dev/mapper/l204ev-ubuntu-lv` |
| ‏`find -newerct` | findutils | فایل‌های با ctime تازه | `find /mnt/l204/root/usr/local/sbin -newerct '2027-02-01 03:00:00' -ls` |
| ‏`dpkg --verify` | dpkg | ‏binary بسته‌ای عوض‌شده | `dpkg --root=/mnt/l204/root --verify \| grep -v ' c /'` |
| ‏`dpkg -S` | dpkg | فایل مال کدام بسته | `dpkg --root=/mnt/l204/root -S /usr/lib/x86_64-linux-gnu/libsysd.so.1` |
| ‏`ausearch` | auditd | ‏execve یک session | `ausearch -if /mnt/l204/root/var/log/audit/audit.log -k base02_exec --session 41 -i` |
| ‏`fls -r -m` | Sleuth Kit | ‏body file فایل‌سیستم | `fls -r -m / /dev/mapper/l204ev-ubuntu-lv > fs-body.txt` |
| ‏`mactime` | Sleuth Kit | ‏timeline از body file | `mactime -b fs-body.txt -d -z UTC 2027-02-01..2027-02-02 > fs-timeline.csv` |
| ‏`L2-04-build-timeline.py` | Python 3.8+ | ادغام همه‌ی منابع | `python3 L2-04-build-timeline.py --root /mnt/l204/root --body fs-body.txt --start 2027-02-01T03:00:00Z --end 2027-02-01T04:10:00Z --host SRV-LNX01 --out timeline.csv` |
| ‏`L2-04-webshell-hunt.sh` | Bash | امتیازدهی فایل‌های اسکریپت web root | `bash L2-04-webshell-hunt.sh -r /mnt/l204/root/var/www -l /mnt/l204/root/var/log/apache2 -s 2027-01-25` |
| ‏`yara -r -s` | YARA | اسکن محتوای webshell | `yara -r -s L2-04-webshell.yar /mnt/l204/root/var/www/html` |
| ‏`linux.bash` | Volatility 3 | ‏history از حافظه | `vol -f SRV-LNX01-mem-20270201T035316Z.elf linux.bash` |
| ‏`linux.envars` | Volatility 3 | ‏env هر process، از جمله LD_PRELOAD | `vol -f SRV-LNX01-mem-20270201T035316Z.elf linux.envars --pid 5302` |
| Wazuh query | ‏Discover، wazuh-alerts-* | ‏execve کاربر وب | `agent.name:SRV-LNX01 AND data.audit.uid:33 AND rule.groups:base02_exec` |
| Wazuh query | ‏Discover | ‏alert‌های این فصل | `rule.id:[102400 TO 102449]` |
| ‏RouterOS | MikroTik | قطع هر دو جهت | `/ip firewall filter add chain=forward dst-address=10.10.99.5 action=drop log=yes log-prefix="INC-2027-004" place-before=0 comment="INC-2027-004 egress"` |

## 8. سؤال‌های آزمون

اول خودت حل کن. کلید جواب آخر فصل است.

**سؤال 1 (چندگزینه‌ای)** : کدام زمان ext4 را `touch -r` نمی‌تواند تنظیم کند؟
الف) mtime ب) atime ج) ctime د) هر سه را تنظیم می‌کند

**سؤال 2 (چندگزینه‌ای)** : روی Ubuntu 24.04 دستور `last` کدام فایل را به‌طور پیش‌فرض می‌خواند؟
الف) `/var/run/utmp` ب) `/var/log/wtmp` ج) `/var/log/btmp` د) `/var/lib/wtmpdb/wtmp.db`

**سؤال 3 (پاسخ کوتاه)** : چرا در این فصل live response با `busybox sh` اجرا شد و نه با bash سیستم؟

**سؤال 4 (پاسخ کوتاه)** : ترتیب درست این چهار کار را بنویس : image دیسک، live response، dump حافظه از بیرون VM، snapshot با RAM.

**سؤال 5 (خواندن log)** :

```text
10.10.99.5 - - [01/Feb/2027:03:17:58 +0000] "POST /portal/upload.php HTTP/1.1" 200 412 "http://10.10.10.30/portal/upload.php" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
```

از این خط به‌تنهایی چه چیزی ثابت می‌شود و چه چیزی نه؟

**سؤال 6 (چندگزینه‌ای)** : `unset LD_PRELOAD` در shell پاسخ‌دهنده چه اثری روی یک rootkit که از `/etc/ld.so.preload` بار می‌شود دارد؟
الف) آن را برای shell جاری غیرفعال می‌کند ب) آن را برای همه‌ی سیستم غیرفعال می‌کند ج) اثری ندارد د) فقط برای process‌های setuid اثر دارد

**سؤال 7 (خواندن خروجی)** :

```text
  File: /usr/local/sbin/systemd-journal-sync
Modify: 2026-11-14 07:12:40.000000000 +0000
Change: 2027-02-01 03:32:11.882000000 +0000
 Birth: 2027-02-01 03:32:11.882000000 +0000
```

این فایل کی روی سرور آمد، و mtime چه می‌گوید؟

**سؤال 8 (نوشتن query)** : یک query برای Wazuh Discover بنویس که همه‌ی execve‌های کاربر وب‌سرور روی SRV-LNX01 را در 1 فوریه 2027 نشان دهد.

**سؤال 9 (نوشتن rule)** : یک rule ‏Wazuh بنویس که فایل تازه با پسوند `.php` یا `.phtml` زیر `/var/www/` را با level 12 علامت بزند. parent آن rule ‏FIM «file added» است. شماره را 102410 بگذار.

**سؤال 10 (پاسخ کوتاه)** : چرا `ssh-keygen -l -f authorized_keys` در این پرونده از خواندن comment هر خط مفیدتر بود؟

**سؤال 11 (چندگزینه‌ای)** : از OpenSSH 9.0 به بعد، دانلود یک فایل با `scp` از سرور روی خود سرور معمولاً چطور در auditd دیده می‌شود؟
الف) ‏execve ‏`scp -f` ب) ‏execve ‏`/usr/lib/openssh/sftp-server` ج) هیچ execve ای د) ‏execve ‏`cat`

**سؤال 12 (پاسخ کوتاه)** : چرا mount ‏image ‏ext4 یک سیستم روشن بدون گزینه‌ی `noload` مشکل‌ساز است؟

**سؤال 13 (پاسخ کوتاه)** : ‏`dpkg --verify` روی image خروجی خالی داد. دقیقاً چه چیزی ثابت شده و چه چیزی نه؟

**سؤال 14 (خواندن log)** :

```text
type=SYSCALL msg=audit(1801452661.402:91877): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d0c3a1f2b0 a2=441 a3=1b6 items=2 ppid=5288 pid=5291 auid=4294967295 uid=0 gid=0 euid=0 ... comm="bash" exe="/usr/bin/bash" key="base02_ssh"
```

‏`auid`، `uid` و `a2` را تفسیر کن. این کار را یک آدم login‌کرده انجام داده؟

**سؤال 15 (interview، از بخش 6.2)** : در یک پرونده، audit یک login ‏root با SSH نشان می‌دهد ولی `.bash_history` روت سه روز است عوض نشده. همکارت می‌گوید «پس کاری نکرده». جوابت چیست و کجا را نگاه می‌کنی؟

**سؤال 16 (interview، از بخش 6.4)** : یک cron ‏root در `/etc/cron.d` از ماه‌ها پیش هست و FIM تغییری روی آن ندیده. چرا این برای بستن موضوع کافی نیست؟

**سؤال 17 (interview، از بخش 6.5)** : برای live response روی یک سرور Linux آلوده، چرا `ssh -A` و اضافه کردن کلید خودت به authorized_keys هر دو اشتباه‌اند؟

**سؤال 18 (پاسخ کوتاه)** : چرا ‏FIM در BASE-02 کلید اضافه‌شده به `/var/www/.ssh/authorized_keys` را نمی‌دید؟ چطور درستش کردی؟

**سؤال 19 (سناریو)** : روی یک سرور CentOS Stream مشتری، `last` چیزی برای دیشب نشان نمی‌دهد، `/var/log/secure` از ساعت 01:00 تا 04:00 هیچ خطی ندارد ولی قبل و بعدش طبیعی است، و Wazuh برای همان بازه از این agent فقط alert‌های FIM دارد. سه فرضیه بده، برای هر کدام یک شاهد که تأیید یا ردش کند، و بگو اول کدام را چک می‌کنی.

**سؤال 20 (سناریو)** : ‏Zeek هر 300 ثانیه یک اتصال کوتاه از یک وب‌سرور Ubuntu به یک IP بیرونی روی پورت 8000 نشان می‌دهد. روی سرور `ss -tnp` و `ps auxf` هیچ چیز مربوطی نشان نمی‌دهند. قدم‌هایت را به ترتیب، با دلیل هر قدم، بنویس تا process و persistence آن را پیدا کنی.

## 9. سؤال‌های مصاحبه

پاسخ‌ها در کلید مصاحبه، آخر فصل.

1. ‏(L1) وقتی یک alert از یک سرور Linux می‌گیری که می‌گوید `www-data` یک shell اجرا کرده، اول چه چیزی را چک می‌کنی؟
2. ‏(L2) ‏live response و dead-box را مقایسه کن. در یک وب‌سرور آلوده کدام را اول انجام می‌دهی؟
3. ‏(L2) ‏walk me through : چطور ثابت می‌کنی یک فایل PHP در پوشه‌ی upload، webshell است و کی آمده؟
4. ‏(L2) ‏bash history چه محدودیت‌هایی دارد و چه چیزی جایش را می‌گیرد؟
5. ‏(L2) یک rootkit ‏LD_PRELOAD را بدون اعتماد به ابزارهای سیستم چطور تشخیص می‌دهی؟
6. ‏(L2) چهار timestamp ‏ext4 را بگو و بگو کدام قابل جعل است.
7. ‏(L1) ‏wtmp، btmp و utmp چه فرقی دارند؟
8. ‏(L2) چه جاهایی را برای SSH key ‏persistence نگاه می‌کنی؟ (جواب واضح ناقص است)
9. ‏(L2) مشتری می‌خواهد سرور آلوده فقط پاک‌سازی شود، نه rebuild. چه می‌گویی؟
10. ‏(L3) برای 200 وب‌سرور Linux چه telemetry ای را حداقل لازم می‌دانی تا یک webshell را در دقیقه‌ی اول بگیری؟
11. ‏(L2) ‏«`ps` هیچ process مشکوکی نشان نمی‌دهد، پس سرور تمیز است». این جمله کجا غلط است؟ (جواب واضح غلط است)
12. ‏(L3) یک timeline برای گزارش مدیریتی و یک timeline برای تحلیل چه فرقی دارند؟
13. ‏(L2) از lab خودت یک مورد بگو که ابزار یا منبعی دروغ گفت یا ناقص بود، و چطور فهمیدی.

## 10. افزوده‌ها

### 10.1 بررسی baseline و تغییرهای فصل

- ‏**افزوده** : ‏Wazuh : آخرین نسخه‌ی 4.14 در صفحه‌ی release notes همان 4.14.11 (25 نوامبر 2026) است. با baseline ‏lab یکی است. تغییری لازم نیست.
- ‏**افزوده** : ‏ATT&CK : changelog سایت ATT&CK نسخه‌ی محتوای 20.1 را با تاریخ 5 نوامبر 2026 نشان می‌دهد. v20.0 در 13 اکتبر 2026 آمد. فصل روی v20.1 است، مثل فصل‌های قبل.
- ‏**افزوده** : ‏Ubuntu 24.04 هنوز `last` و `lastb` دارد. از 24.10 حذف شده‌اند. اثر : اگر SRV-LNX01 یا سرور مشتری 24.10 به بعد است، بخش 2.5 را با wtmpdb بخوان.
- ‏**افزوده** : ‏apache2 در noble بر پایه‌ی upstream ‏2.4.58 است، با revision‌های امنیتی تا 2.4.58-1ubuntu8.16 در زمان بررسی.

### 10.2 افزوده‌های اجراشده

- ‏**افزوده** : ‏ISO ابزار با busybox ‏static. دلیل : RFC 3227 (L2-01 بخش 2.10) می‌گوید ابزار را از رسانه‌ی محافظت‌شده اجرا کن. ‏ISO همان رسانه است و پاسخ عملی به rootkit ‏userland.
- ‏**افزوده** : خروجی‌های دوگانه‌ی `bb_*` و `sys_*` در live response. دلیل : اختلاف دو ابزار خودش شاهد است، و بدون آن اسکریپت فقط یک نسخه‌ی دیگر از دروغ سیستم را جمع می‌کرد.
- ‏**افزوده** : بررسی «cron ‏root با اسکریپت هدفی که owner غیر root دارد» در live response (`cron_target_owners.txt`). دلیل : همین تنظیم غلط مسیر root شدن در سناریو بود و FIM روی cron آن را نمی‌دید.
- ‏**افزوده** : ‏FIM روی web root و `/var/www/.ssh` و watch ‏auditd روی `/opt`. دلیل : شکاف‌های پوشش BASE-02 که در این حادثه دیده شد.
- ‏**افزوده** : ‏`L2-04-mount-evidence.sh` با device ‏mapper ‏linear. دلیل : نام تکراری `ubuntu-vg` روی هر ایستگاه تحلیل Ubuntu، و این‌که `vgimportclone` روی evidence می‌نویسد.
- ‏**افزوده** : ‏TTY audit برای root، فقط به‌عنوان گزینه : `session required pam_tty_audit.so disable=* enable=root` در `/etc/pam.d/sshd`، و خواندن با `aureport --tty`. دلیل : تنها منبعی است که builtin‌هایی مثل `unset HISTFILE` را می‌بیند. هزینه : طبق man page، رمزها در بعضی حالت‌ها، مثلاً در session‌های ssh، ممکن است حتی بدون `log_passwd` ثبت شوند. یعنی audit.log داده‌ی حساس می‌شود. در lab فعال کن، برای مشتری فقط با تصمیم مکتوب.
- ‏**افزوده** : قاعده‌ی «حساب responder سوخته است». دلیل : ورود به host آلوده با هر رمزی آن رمز را در معرض keylogger ‏PAM یا sshd دستکاری‌شده می‌گذارد.
- ‏**افزوده** : ‏Sigma و YARA جدا در `L2-04-sigma-rules.yml` و `L2-04-webshell.yar`، برای کسی که SIEM دیگری دارد.
- ‏**افزوده** : فایل `L2-04-sample-evidence.md` با همه‌ی خط‌های ساختگی این فصل، تا L2-11 و L2-10 بتوانند به همین حادثه ارجاع بدهند.

### 10.3 منابع بررسی‌شده

| منبع | چه چیزی را تأیید کرد |
|---|---|
| attack.mitre.org، صفحه‌ی T1685.006 | ‏Clear Linux or Mac System Logs حالا زیر T1685 است؛ ID قدیمی T1070.002 |
| attack.mitre.org، صفحه‌ی T1685.004 | وجود sub-technique ‏Disable or Modify Linux Audit System Log |
| attack.mitre.org، صفحه‌ی T1505.003 و DET0394 | ‏Web Shell زیر Persistence، و استراتژی detection ‏webshell |
| attack.mitre.org، صفحه‌ی T1070.003 | ‏Clear Command History زیر Stealth |
| attack.mitre.org/resources/changelog | ‏ATT&CK content 20.1 در 2026-11-05 |
| cybersecuritynews.com و securityweek.com درباره‌ی v20 | انتشار v20 در اکتبر 2026. منبع دست‌دوم |
| documentation.wazuh.com، release notes 4.14.11 | آخرین نسخه‌ی 4.14 |
| documentation.wazuh.com، FIM threat detection rules (4.14) | ‏rule‌های 550 و 554 به‌عنوان parent ‏FIM |
| مستندات قدیمی‌تر FIM ‏Wazuh و گروه Google ‏Wazuh | ‏554 فایل تازه، 550 تغییر checksum، 553 حذف |
| گروه Google ‏Wazuh، web-accesslog | ‏31100 «Access log messages grouped»، فیلدهای srcip، protocol، url، id. منبع community |
| گروه Google ‏Wazuh، auditd | فیلدهای audit.exe، audit.uid، audit.auid و audit.execve.aN. منبع community |
| manpages.ubuntu.com، last(1) noble | ‏util-linux 2.39.3، wtmp و btmp |
| ‏Launchpad bug 2084854 | حذف last و lastb در 24.10، wtmpdb بدون login ناموفق |
| ‏README.Debian بسته‌ی wtmpdb | ‏wtmpdb با sqlite در /var/lib/wtmpdb |
| packages.ubuntu.com، apache2 در noble | ‏upstream 2.4.58 |
| openssh.com/txt/release-9.0 | ‏scp به‌طور پیش‌فرض SFTP |
| man7.org، ld.so(8) | ‏secure-execution mode و LD_PRELOAD، گزینه‌ی --preload از glibc 2.30 |
| man7.org، pam_tty_audit(8) | ‏enable=root، disable=*، log_passwd، aureport --tty، هشدار ثبت رمز |
| wiki.sleuthkit.org، Body-file و manpages mactime | فرمت body file ‏3.x با crtime در فیلد آخر، fls -m |
| lists.gnu.org، coreutils | ‏Birth در stat از 8.31 با statx |
| volatility3.readthedocs.io، Linux tutorial و ماژول envars و pagecache | ‏linux.bash، linux.envars، linux.pagecache |
| detection.fyi، کپی SigmaHQ ‏Linux Webshell Indicators | ‏ParentImage‌ها و child‌های rule ‏Sigma، وضعیت test |
| Elastic، Timestomping using Touch Command | الگوی `touch -r` و T1070.006. منبع vendor |

### 10.4 جزئیات نامطمئن، برای چک در lab

1. ‏tactic دقیق T1070.006 در v20.1. فرض من Stealth است، چون T1070.003 زیر Stealth است. صفحه‌ی خود T1070.006 را ندیدم.
2. نگاشت انتقال با `scp` به T1048. نگاشت رایج است، ولی از سایت ATT&CK برای این مورد چک نشد.
3. رفتار `/etc/ld.so.preload` در secure-execution mode. man page فقط درباره‌ی متغیر LD_PRELOAD صریح بود.
4. نام فیلدهای Wazuh : `audit.cwd` را در هیچ منبعی ندیدم. rule‌های این فصل از آن استفاده نمی‌کنند، ولی alert نمونه‌ی بخش 3.4 آن را نشان می‌دهد. با `wazuh-logtest` چک کن.
5. فیلد `url` و `id` در decoder ‏web-accesslog از منبع community است. با wazuh-logtest روی یک خط access log تست کن.
6. ترتیب ارزیابی child rule‌ها در Wazuh وقتی چند child یک parent ‏match می‌شوند. برای همین 102400 چند parent دارد. اگر alert با شماره‌ی BASE-02 آمد، ترتیب را بررسی کن.
7. ‏`qm set ... --ide2` روی VM روشن بدون CD-ROM از قبل. ممکن است restart بخواهد.
8. پشتیبانی `-newerBt` در find روی Ubuntu 24.04.
9. فرمت دقیق خط‌های زمان در `debugfs -R stat` روی e2fsprogs نسخه‌ی noble.
10. رفتار `dpkg --root --verify` روی فایل‌سیستم read-only : آیا جایی برای lock می‌نویسد. اگر خطا داد، `--admindir` را به یک کپی از `/var/lib/dpkg` روی ایستگاه تحلیل بده.
11. فیلدهای lvs که `L2-04-mount-evidence.sh` استفاده می‌کند (`seg_pe_ranges`، `pe_start`، `vg_extent_size`) و پشتیبانی `--devices` و `--readonly` در lvm2 نسخه‌ی noble.
12. خروجی `linux.bash` روی dump این فصل به ISF ‏kernel دقیق ‏Ubuntu و نسخه‌ی bash بستگی دارد.
13. حالت پیش‌فرض `HISTCONTROL` در `/root/.bashrc` روی Ubuntu 24.04. در `.bashrc` کاربرهای عادی از `/etc/skel` هست؛ برای root چک نکردم.
14. شماره‌ی test‌های Atomic Red Team داخل هر technique. با `-ShowDetailsBrief` ببین.
15. فرمت تاریخ خروجی `mactime -d` در نسخه‌ی Sleuth Kit مخزن noble.
16. اندازه و مکان کامل ISO و دیسک خروجی در Proxmox (نام `vm-130-disk-2` نمونه است).
17. همه‌ی hash‌ها، inode‌ها، PID‌ها و epoch‌ها ساختگی‌اند. epoch‌های 1801452661 و 1801452783 با 03:31:01 و 03:33:03 در 2027-02-01 حساب شده‌اند، ولی دوباره با `date -u -d @` چک کن.
18. اولویت دو بلوک `<directories>` تودرتو در FIM ‏Wazuh 4.14.11 (`/var/www` با restrict و `/var/www/.ssh` بدون آن). با یک فایل تست ببین authorized_keys زیر `/var/www/.ssh` واقعاً پایش می‌شود.
19. اسکریپت‌ها در این اجرا حتی syntax-check هم نشدند، چون اجرای دستور در محیط نوشتن مجاز نبود. اول `bash -n`، `busybox sh -n` و `python3 -m py_compile` بزن. ‏`L2-04-live-response.sh` باید زیر busybox ‏ash اجرا شود؛ هر خطایی که فقط زیر ash دیده شود را گزارش کن.
20. گزینه‌های busybox ‏static بسته‌ی noble : `netstat -W`، `ps` بدون `-o`، `stat -c %d`، `comm`. اگر applet ای نبود، فایل bb_ متناظر خالی می‌ماند و `commands.tsv` کد خطا را نشان می‌دهد.
21. ‏rule ‏102412 فرض می‌کند decoder ‏web-accesslog فیلد `url` را با query string استخراج می‌کند.

## کلید جواب آزمون

**1** : ج. ‏`touch` با `-r`، `-t` یا `-d` فقط atime و mtime را تنظیم می‌کند. خود این عمل ctime را به «الان» می‌برد. ctime را فقط با عوض کردن ساعت سیستم یا ویرایش مستقیم inode می‌شود جعل کرد، که هر دو رد خودشان را دارند.

**2** : ب. ‏`last` روی noble از util-linux 2.39.3 است و `/var/log/wtmp` را می‌خواند. ‏utmp ‏session‌های الان باز است، btmp مال `lastb`، و wtmpdb مال 24.10 به بعد.

**3** : ‏bash سیستم dynamically linked است و `/etc/ld.so.preload` در آن بار می‌شود. اسکریپتی که با bash سیستم اجرا شود، با shell ای اجرا شده که ممکن است hook شده باشد. busybox ‏static از ld.so رد نمی‌شود.

**4** : ‏snapshot با RAM و dump حافظه از بیرون VM (هر دو قبل از هر کار روی guest، ترتیب این دو در L2-03 : snapshot بیمه، بعد dump)، بعد live response، بعد image دیسک از snapshot. دلیل : live response حافظه را عوض می‌کند؛ image از snapshot به حالت زنده دست نمی‌زند.

**5** : ثابت می‌شود : در 03:17:58 یک POST از 10.10.99.5 به upload.php رسید و پاسخ 200 با 412 بایت گرفت، و referer صفحه‌ی خود upload بود. ثابت نمی‌شود : چه فایلی، با چه نامی، و این‌که upload موفق بود. access log بدنه‌ی POST را ندارد، و 200 فقط یعنی اسکریپت جواب داد. نام و زمان فایل از crtime در فایل‌سیستم ثابت می‌شود.

**6** : ج. `unset LD_PRELOAD` فقط متغیر محیطی را پاک می‌کند. ld.so فایل `/etc/ld.so.preload` را برای هر برنامه‌ی dynamic جداگانه می‌خواند.

**7** : فایل در 2027-02-01 03:32:11 روی سرور ساخته شد (Birth و Change). ‏mtime نوامبر 2026 یا حفظ‌شده از کپی است یا جعل‌شده. چون Birth و Change با هم برابرند و هیچ تغییر بعدی نبوده، و mtime دقیقاً برابر mtime یک فایل سیستمی است، timestomp با `touch -r` محتمل‌ترین تفسیر است. ‏audit execve ‏`touch` در همان ثانیه تأییدش می‌کند.

**8** :

```text
agent.name:SRV-LNX01 AND data.audit.uid:33 AND rule.groups:base02_exec
```

با بازه‌ی زمانی 2027-02-01 00:00 تا 23:59:59 در time picker. اگر rule ‏100200 در production روی level 0 است، این‌ها alert نمی‌شوند؛ آن‌وقت index ‏`wazuh-archives-*` لازم است یا rule ‏102400.

**9** :

```xml
<rule id="102410" level="12">
  <if_sid>554</if_sid>
  <field name="file" type="pcre2">^/var/www/.+\.(php\d?|phtml|phar)$</field>
  <description>L2-04: new script file in web root: $(file)</description>
  <mitre>
    <id>T1505.003</id>
  </mitre>
  <group>l204_webshell,</group>
</rule>
```

پیش‌شرط : مسیر `/var/www` زیر syscheck باشد (`L2-04-wazuh-agent-linux-web.xml`). بدون آن rule هیچ‌وقت ‏match نمی‌شود. یک deploy قانونی هم آن را فعال می‌کند؛ پنجره‌ی deploy را مستند کن یا یک rule ‏child با level پایین برای فایل‌هایی که owner آن‌ها کاربر deploy است بگذار.

**10** : چون comment آزاد است و مهاجم یک نام قانونی‌نما (`deploy@build01`) نوشته بود. fingerprint از خود کلید حساب می‌شود و دقیقاً همان رشته‌ای است که sshd در خط `Accepted publickey` می‌نویسد. پس fingerprint خط مشخص را به login مشخص وصل می‌کند.

**11** : ب. از OpenSSH 9.0 کلاینت scp به‌طور پیش‌فرض پروتکل SFTP را استفاده می‌کند و روی سرور subsystem ‏sftp اجرا می‌شود. با `scp -O` پروتکل قدیمی برمی‌گردد و آن‌وقت execve ‏`scp -f` دیده می‌شود.

**12** : snapshot یک سیستم روشن journal ناتمام دارد. ext4 موقع mount آن را replay می‌کند. اگر device قابل نوشتن باشد، image عوض می‌شود و hash دیگر نمی‌خواند. اگر device فقط‌خواندنی باشد، mount شکست می‌خورد. `noload` می‌گوید journal را اعمال نکن. هزینه‌اش : آخرین تغییرهای هنوز‌ننوشته‌ی journal را نمی‌بینی.

**13** : ثابت شده : هیچ فایل بسته‌ای که md5 دارد، با md5 ثبت‌شده در `/var/lib/dpkg/info/*.md5sums` همان image فرق ندارد. ثابت نشده : این‌که md5sums خودش دستکاری نشده، این‌که فایل تازه‌ای که مال هیچ بسته‌ای نیست وجود ندارد (verify اصلاً آن‌ها را نمی‌بیند)، و فایل‌هایی که md5 ندارند. برای binary حیاتی hash را با `.deb` رسمی مقایسه کن.

**14** : ‏`auid=4294967295` یعنی unset : process از یک login نیامده، از systemd یا cron آمده. `uid=0` یعنی با root اجرا شده. ‏`a2=441` ‏flag‌های openat است : O_WRONLY|O_CREAT|O_APPEND، یعنی چیزی به انتهای فایل اضافه شد. key ‏`base02_ssh` یعنی فایل زیر watch ‏`/root/.ssh/` است. پس نه، آدم login‌کرده نبود؛ یک job ‏root بود (ppid ‏5288 در execve‌ها یک `sh` با parent ‏cron است).

**15** : جواب : نتیجه‌ی همکار غلط است. history فقط در exit عادی shell نوشته می‌شود؛ shell کشته‌شده، `HISTFILE` خاموش، دستورهای با فاصله‌ی اول، و اجرای غیرتعاملی هیچ ردی در آن نمی‌گذارند. جاهایی که نگاه می‌کنم : execve‌های auditd با `ses` همان login، `linux.bash` روی dump حافظه اگر هست، و زمان پایان session در auth.log و wtmp. اگر auditd نبود، می‌گویم «دستورهای session معلوم نیست»، نه «دستوری اجرا نشد».

**16** : چون فایل cron فقط می‌گوید چه چیزی با root اجرا می‌شود؛ خود اسکریپت هدف ممکن است قابل نوشتن برای یک کاربر دیگر باشد. FIM روی cron.d تغییری نمی‌بیند چون cron عوض نشده. باید owner، mode و زمان اسکریپت هدف را ببینی. در این فصل اسکریپت owner ‏`www-data` داشت و webshell آن را عوض کرد.

**17** : ‏`ssh -A` سوکت agent تو را روی سرور در اختیار root آن‌جا می‌گذارد؛ تا وقتی وصلی، با کلید تو به جاهای دیگر می‌شود رفت. اضافه کردن کلید به authorized_keys همان فایلی را عوض می‌کند که evidence ‏persistence است و mtime و ctime آن را بازنویسی می‌کند. بهتر : کنسول hypervisor، یا SSH بدون forwarding با حسابی که بعداً عوض می‌شود.

**18** : چون BASE-02 فقط `/root/.ssh` و `/home/*/.ssh` را در syscheck داشت. ‏home ‏`www-data` در Ubuntu ‏`/var/www` است. ‏`L2-04-wazuh-agent-linux-web.xml` مسیر `/var/www/.ssh` را با realtime و report_changes اضافه کرد، و `L2-04-audit.rules` یک watch روی همان مسیر. rule ‏100240 مسیر را با regex می‌گیرد و تغییری لازم ندارد. راه کلی‌تر : home همه‌ی حساب‌ها را از passwd استخراج کن و پوشش را با آن مقایسه کن.

**19** : فرضیه‌ها :
1. ‏rsyslog یا journald در آن بازه کار نکرده یا restart شده. شاهد : `journalctl --list-boots` و پیام‌های start و stop rsyslog و journald در journal؛ و این‌که آیا فایل‌های دیگر هم شکاف دارند.
2. کسی خط‌های آن بازه را از `/var/log/secure` پاک کرده (T1685.006). شاهد : ctime و crtime فایل secure (ویرایش با `sed -i` inode تازه می‌سازد)، مقایسه با journal که جدا ذخیره می‌شود، و مقایسه با نسخه‌ی Wazuh اگر agent آن فایل یا journald را می‌خوانده.
3. ‏agent یا اتصال به manager قطع بوده و فقط FIM بعداً رسیده. شاهد : `ossec.log` ‏agent، وضعیت agent در manager برای آن بازه، و این‌که alert‌های FIM زمان رویداد دارند یا زمان رسیدن.
اول : مقایسه‌ی journal با secure روی خود سرور و نسخه‌ی SIEM. سریع است، و فرق بین «log نوشته نشد» و «log پاک شد» را مشخص می‌کند. `last` خالی تقریباً هیچ چیزی نمی‌گوید، چون فقط session‌های pty‌دار در wtmp هستند. روی CentOS Stream مسیر auth ‏`/var/log/secure` است و journal ممکن است فقط در `/run` باشد (BASE-02 بخش 2.3).

**20** : 
1. قبل از هر چیز : snapshot و dump حافظه از بیرون VM. اگر rootkit هست، live response چیزی را عوض می‌کند که حافظه‌اش هنوز درست است.
2. ‏ISO ابزار با busybox ‏static. ‏`netstat -tanp` و خواندن مستقیم `/proc/net/tcp` با busybox، دنبال اتصال به آن IP و پورت 8000 (در hex ‏1F40). اتصال هر 300 ثانیه کوتاه است، پس چند بار تکرار کن یا منتظر لحظه‌ی بعدی بمان.
3. شمارش PID‌های `/proc` با busybox در برابر `ps` سیستم. اختلاف PID پنهان را می‌دهد.
4. ‏`/etc/ld.so.preload` با cat ‏busybox. ‏`maps` همان PID با busybox برای کتابخانه‌ی ناشناس.
5. برای PID پیدا‌شده : `exe`، `cmdline`، `cgroup` (مال کدام unit است)، `environ`. کپی `exe`.
6. ‏persistence : unit و symlink آن در `*.wants`، cron، authorized_keys، و مالکیت بسته‌ی هر فایل با `dpkg -S`.
7. بعد image و تحلیل dead-box برای زمان‌ها. kill فقط بعد از همه‌ی این‌ها، و با stop کردن unit، نه با PID.

## کلید جواب مصاحبه

### پرسش 1 : ‏alert ‏shell با www-data

پاسخ نمونه :
- ‏alert را باز می‌کنم و exe، cwd، ppid و زمان را می‌خوانم.
- ‏parent زنجیره را تا worker وب‌سرور دنبال می‌کنم. ‏apache به‌ندرت shell می‌سازد.
- در access log همان ثانیه دنبال درخواستی می‌گردم که این اجرا را ساخته، معمولاً به یک فایل اسکریپت در پوشه‌ی upload یا با پارامتر عجیب.
- فهرست execve‌های uid ‏33 در یک ساعت اطراف را می‌گیرم تا ببینم یک دستور بود یا یک جلسه.
- اگر cwd یا URL به یک فایل اشاره کرد، زمان و owner آن فایل.

آنچه ارزیاب واقعاً می‌سنجد : این‌که alert را یک نقطه‌ی شروع ببینی و آن را به منبع مستقل دوم (access log، فایل) وصل کنی.
پاسخ ضعیف : «IP را block می‌کنم و ticket را escalate می‌کنم». بدون تأیید، بدون scope، و block قبل از فهم.
سؤال بعدی محتمل : «اگر access log پشت load balancer باشد چه؟» پاسخ کوتاه : IP ‏load balancer را می‌بینی؛ `X-Forwarded-For` یا log خود load balancer لازم است.

### پرسش 2 : ‏live response در برابر dead-box

پاسخ نمونه :
- ‏live response حالت فرّار را می‌گیرد : process، اتصال، فایل پاک‌شده‌ی باز. ولی سیستم را عوض می‌کند و روی kernel و libc مشکوک اجرا می‌شود.
- ‏dead-box کامل و قابل تکرار است و rootkit ‏userland رویش اثری ندارد. ولی حالت فرّار را ندارد.
- ترتیب : حافظه اول، بعد live response با ابزار static، بعد image از snapshot، بعد تحلیل dead-box.

آنچه ارزیاب می‌سنجد : این‌که این دو را رقیب نبینی و order of volatility را بلد باشی.
پاسخ ضعیف : «همیشه dead-box، چون live evidence را خراب می‌کند». با خاموش کردن سرور حافظه، اتصال C2 و فایل‌های پاک‌شده‌ی باز می‌روند.
سؤال بعدی محتمل : «روی یک سرور فیزیکی بدون hypervisor حافظه را چطور می‌گیری؟» پاسخ کوتاه : با ابزار acquisition ‏Linux از رسانه‌ی خارجی (مثلاً AVML یا LiME)، با این آگاهی که روی kernel مشکوک اجرا می‌شود و ISF ‏Volatility برای همان kernel لازم است.

### پرسش 3 : اثبات webshell

پاسخ نمونه :
- ‏owner فایل `www-data` و birth بعد از آخرین deploy.
- در access log، درخواست ساخت آن (POST به upload) در همان ثانیه‌ی crtime.
- درخواست‌های بعدی به خود فایل با پارامتر و اندازه‌ی پاسخ متغیر.
- ‏process‌هایی با parent وب‌سرور و cwd همان پوشه در همان ثانیه‌ها.
- محتوا با YARA یا خواندن : ورودی کاربر که به اجرای دستور یا eval می‌رسد.

آنچه ارزیاب می‌سنجد : هم‌زمانی چند شاهد مستقل، نه یک شاهد تنها.
پاسخ ضعیف : «فایل PHP مشکوک در uploads بود». مشکوک بودن یک فایل ثابت نمی‌کند اجرا شده یا کی آمده.
سؤال بعدی محتمل : «اگر مهاجم فایل را پاک کرده باشد؟» پاسخ کوتاه : access log، execve‌های uid وب، و در dead-box inode آزادشده یا خروجی fls با `-d`؛ و اگر هنوز باز است، `/proc`.

### پرسش 4 : محدودیت‌های bash history

پاسخ نمونه :
- فقط در exit عادی نوشته می‌شود.
- بدون HISTTIMEFORMAT زمان ندارد.
- ignorespace و `unset HISTFILE` آن را خاموش می‌کنند.
- اجرای غیرتعاملی (webshell، cron، `ssh host cmd`) در آن نیست.
- کاربر صاحبش می‌تواند ویرایشش کند.
- جایگزین‌ها : auditd ‏execve، `linux.bash` روی حافظه، TTY audit اگر فعال بوده.

آنچه ارزیاب می‌سنجد : این‌که history را ادعا بدانی، نه شاهد.
پاسخ ضعیف : «history را می‌خوانم تا ببینم چه کرده».
سؤال بعدی محتمل : «auditd ‏`unset HISTFILE` را می‌بیند؟» پاسخ کوتاه : نه، builtin است و execve نمی‌سازد. فقط TTY audit.

### پرسش 5 : تشخیص rootkit ‏LD_PRELOAD

پاسخ نمونه :
- ابزار static از رسانه‌ی خارجی، چون ld.so در آن دخالت ندارد.
- خواندن `/etc/ld.so.preload` با همان ابزار.
- شمارش `/proc` در برابر `ps`.
- ‏`maps` process‌ها برای `.so` ای که در همه هست ولی مال هیچ بسته‌ای نیست.
- ‏`environ` برای LD_PRELOAD در process‌های تکی.
- در dead-box، فایل همان است که هست.

آنچه ارزیاب می‌سنجد : این‌که بفهمی rootkit ‏userland کجا اثر دارد و کجا ندارد.
پاسخ ضعیف : «با rkhunter اسکن می‌کنم». خود rkhunter یک برنامه روی سیستم مشکوک است و فقط امضاهای شناخته‌شده را می‌گیرد.
سؤال بعدی محتمل : «اگر rootkit ‏kernel باشد؟» پاسخ کوتاه : `/proc` هم دروغ می‌گوید؛ حافظه از بیرون VM و image دیسک می‌ماند.

### پرسش 6 : زمان‌های ext4

پاسخ نمونه :
- ‏mtime محتوا، atime خواندن، ctime تغییر inode، crtime ساخت.
- ‏touch ‏mtime و atime را تنظیم می‌کند و ctime را به الان می‌برد.
- ‏crtime با touch عوض نمی‌شود.
- با relatime ‏atime شاهد ضعیفی است.

آنچه ارزیاب می‌سنجد : این‌که بدانی timestomp را چطور می‌گیری.
پاسخ ضعیف : «Linux زمان ساخت ندارد». روی ext4 دارد؛ فقط ابزارهای قدیمی نشانش نمی‌دادند.
سؤال بعدی محتمل : «ctime را می‌شود جعل کرد؟» پاسخ کوتاه : با عوض کردن ساعت سیستم قبل از تغییر، یا ویرایش مستقیم inode با دسترسی خام به دیسک. هر دو رد دارند : لاگ تغییر ساعت، و ناسازگاری با journal و log‌ها.

### پرسش 7 : ‏wtmp، btmp، utmp

پاسخ نمونه :
- ‏utmp : الان چه کسی وارد است، روی tmpfs.
- ‏wtmp : تاریخچه‌ی login و logout و reboot، فقط session با pty.
- ‏btmp : تلاش ناموفق.
- ابزارها : `who`، `last`، `lastb`، و `utmpdump` برای رکورد خام.
- روی Ubuntu 24.10 به بعد wtmpdb جایگزین شده و failed login ندارد.

آنچه ارزیاب می‌سنجد : شناخت منبع و محدودیتش.
پاسخ ضعیف : «last همه‌ی login‌ها را نشان می‌دهد».
سؤال بعدی محتمل : «wtmp را می‌شود دستکاری کرد؟» پاسخ کوتاه : بله، با root. با journal و auditd مقایسه کن.

### پرسش 8 : جاهای SSH key (جواب واضح ناقص است)

پاسخ نمونه :
- ‏AuthorizedKeysFile مؤثر با `sshd -T`، شامل authorized_keys2.
- ‏home همه‌ی حساب‌ها از passwd، از جمله حساب‌های سرویس مثل `/var/www`.
- ‏AuthorizedKeysCommand و drop-in‌های `sshd_config.d`.
- ‏option‌های هر خط مثل `command=`.
- ‏`TrustedUserCAKeys` اگر از certificate استفاده می‌شود.

آنچه ارزیاب می‌سنجد : این‌که فراتر از `~/.ssh/authorized_keys` کاربرهای عادی فکر کنی.
پاسخ ضعیف : «`/root/.ssh/authorized_keys` و `/home/*/.ssh/authorized_keys`». حساب‌های سرویس و تنظیمات sshd جا می‌مانند.
سؤال بعدی محتمل : «کلید با comment قانونی را چطور مشکوک می‌کنی؟» پاسخ کوتاه : fingerprint را با login‌ها و با inventory کلیدهای مجاز مقایسه کن؛ comment ارزش ندارد.

### پرسش 9 : پاک‌سازی به‌جای rebuild

پاسخ نمونه :
- وقتی مهاجم root داشته، نمی‌توانم ثابت کنم همه‌ی persistence را پیدا کرده‌ام.
- ‏rebuild از منبع مطمئن، داده از backup قبل از حادثه یا با بررسی، و عوض کردن همه‌ی secret‌ها.
- اگر rebuild فوراً ممکن نیست : پاک‌سازی موقت با پایش شدیدتر و تاریخ مشخص برای rebuild، و ثبت ریسک پذیرفته‌شده با امضای مالک.

آنچه ارزیاب می‌سنجد : توانایی گفتن «نه» با دلیل، و پیشنهاد مسیر واقع‌بینانه.
پاسخ ضعیف : «persistence‌هایی که پیدا کردم را برمی‌دارم».
سؤال بعدی محتمل : «اگر backup قبل از حادثه را نداشته باشند؟» پاسخ کوتاه : کد اپلیکیشن از repo، داده با بررسی، سیستم‌عامل تازه.

### پرسش 10 : ‏telemetry برای 200 وب‌سرور (L3)

پاسخ نمونه :
- ‏process execution با parent : auditd ‏execve یا EDR. rule : child ‏shell و ابزار discovery از وب‌سرور.
- ‏FIM روی web root برای فایل‌های اسکریپت تازه.
- ‏access log مرکزی با IP واقعی (XFF از load balancer).
- ‏egress از وب‌سرورها : اتصال خروجی وب‌سرور به اینترنت معمولاً نباید باشد.
- هزینه : execve کامل روی 200 سرور پرحجم است؛ exclusion دقیق برای process‌های شناخته‌شده و نه فیلتر auid.

آنچه ارزیاب می‌سنجد : طراحی بر پایه‌ی رفتار، نه امضا، و فکر کردن به حجم.
پاسخ ضعیف : «YARA روی web root هر شب». کند است و webshell ‏obfuscate‌شده یا in-memory را نمی‌گیرد.
سؤال بعدی محتمل : «false positive اپلیکیشن‌هایی که واقعاً shell صدا می‌زنند؟» پاسخ کوتاه : baseline هر اپلیکیشن، allowlist با مسیر کامل و پارامتر، نه با نام برنامه.

### پرسش 11 : ‏«ps تمیز است» (جواب واضح غلط است)

پاسخ نمونه :
- ‏ps از `/proc` می‌خواند، ولی خودش dynamically linked است و preload می‌تواند خروجی‌اش را فیلتر کند.
- rootkit ‏kernel حتی `/proc` را هم دستکاری می‌کند.
- ‏process کوتاه‌عمر (beacon هر 5 دقیقه) ممکن است در لحظه‌ی ps نباشد.
- ‏persistence الزاماً process زنده ندارد : cron، key، timer.

آنچه ارزیاب می‌سنجد : شک به ابزار روی سیستم مشکوک.
پاسخ ضعیف : «درست است، چون ps مستقیم از kernel می‌خواند».
سؤال بعدی محتمل : «چطور مطمئن شوی؟» پاسخ کوتاه : busybox ‏static، حافظه از بیرون، image.

### پرسش 12 : دو نوع timeline (L3)

پاسخ نمونه :
- ‏timeline تحلیل : همه‌ی ردیف‌ها، با منبع و معنی زمان، صدها ردیف.
- ‏timeline گزارش : ده تا بیست رویداد کلیدی، با سطح اطمینان، به زبان کسب‌وکار.
- هر ردیف گزارش به ردیف‌های تحلیل و evidence ارجاع دارد.

آنچه ارزیاب می‌سنجد : توانایی خلاصه کردن بدون از دست دادن پشتوانه (L2-10).
پاسخ ضعیف : «خروجی mactime را ضمیمه‌ی گزارش می‌کنم».
سؤال بعدی محتمل : «زمان چند منبع با هم نمی‌خواند؟» پاسخ کوتاه : offset ساعت هر منبع را اندازه بگیر و در گزارش بنویس؛ همه را به UTC ببر.

### پرسش 13 : تجربه از lab

پاسخ نمونه (از lab همین فصل، به زبان خودت بگو) :
- در INC-2027-004، `ps` سیستم 186 PID نشان داد و busybox ‏187.
- `cat /etc/ld.so.preload` با cat سیستم چیزی نشان نداد، با busybox یک خط.
- process پنهان PID 5302 بود، از یک systemd service با نام شبیه اجزای systemd و mtime جعل‌شده.
- روی image، بدون rootkit فعال، همه‌ی این‌ها مستقیم دیده شد و timeline را ساختم.

آنچه ارزیاب می‌سنجد : تجربه‌ی واقعی دست به کار، و این‌که روش را بفهمی، نه فقط دستورها.
پاسخ ضعیف : داستانی کلی بدون عدد، فایل یا تصمیم مشخص.
سؤال بعدی محتمل : «اگر دوباره انجامش بدهی چه چیزی را عوض می‌کنی؟» پاسخ کوتاه : FIM روی web root را از اول داشتم، که 42 ثانیه زودتر alert می‌داد.

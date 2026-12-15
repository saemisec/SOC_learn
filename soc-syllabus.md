# سرفصل مسیر SOC : از Tier 1 تا Tier 3

تاریخ تهیه : ۲۰۲۶-۱۲-۰۵
فرض این سند : «SOC3» یعنی تحلیل‌گر SOC سطح ۳، نه گزارش compliance به نام SOC 3.
منبع سرفصل‌ها : تعریف رایج نقش‌های Tier 1 تا Tier 3، به‌علاوه‌ی محورهای آزمون‌ها و دوره‌های مرجع مثل CBROPS، CBRCOR، CySA+ و مدرک‌های عملی blue team.
این سند blueprint هیچ vendorی نیست. ترتیب و مرز فصل‌ها پیشنهاد من است.
متن با عبارت‌های خودم نوشته شده و اصطلاحات فنی انگلیسی مانده‌اند.
فایل همراه : soc-in-action-prompts-en.md، با پرامپت هر فصل به سبک Cisco in Action.

---

## پاسخ کوتاه

مسیر چهار فاز اصلی دارد : BASE، L1، L2، L3. بعد از آن یک فاز کوتاه PRO برای بسته‌بندی خدمت می‌آید.
شروع واقعی پروژه‌ی مستقل : پایان فاز L2، به‌شرط داشتن lab مستند و چند گزارش نمونه.
دو نوع پروژه‌ی کم‌ریسک زودتر ممکن است، چون بیشتر مهندسی‌اند تا تحلیل. جدول بخش ۶ دقیق می‌گوید هر پروژه چه سطحی می‌خواهد.
برای threat hunting، compromise assessment و incident response حادثه‌ی بزرگ باید L3 را تمام کرده باشی.
پایش ۲۴ ساعته و MDR در هیچ سطحی پروژه‌ی یک‌نفره نیست. تیم و شیفت لازم دارد.

---

## ۰. وضعیت مرجع‌ها

‏Cisco : مدرک‌های CyberOps تغییر نام دادند. سطح associate حالا CCNA Cybersecurity است و سطح professional حالا CCNP Cybersecurity.
‏CCNA Cybersecurity : آزمون 200-201 CBROPS نسخه‌ی v1.2.
‏CCNP Cybersecurity : آزمون core یعنی 350-201 CBRCOR، به‌علاوه‌ی یک concentration.
گزینه‌های concentration : 300-215 CBRFIR برای forensics و incident response، یا 300-220 CBRTHD برای threat hunting.
نسخه‌ی CBRCOR : سند سرفصل v1.2 است، ولی صفحه‌ی آزمون هنوز v1.1 نشان می‌دهد. قبل از ثبت‌نام چک کن.
‏CompTIA CySA+ : نسخه‌ی V4 با کد CS0-004 از ۲۳ ژوئن ۲۰۲۶ جای CS0-003 را گرفته است.
‏NIST SP 800-61r3 : نسخه‌ی نهایی آوریل ۲۰۲۵. جای r2 از سال ۲۰۱۲ را گرفته و incident response را در قالب CSF 2.0 تعریف می‌کند.
‏MITRE ATT&CK : نسخه‌ی فعلی v20 است، منتشرشده در ۱۳ اکتبر ۲۰۲۶.
تغییر مهم v19 : tactic قدیمی Defense Evasion دو تکه شد.
بخش اول با نام Stealth همان ID قبلی یعنی TA0005 را نگه داشت. بخش دوم یک tactic تازه با ID TA0112 برای تضعیف دفاع است.
نام دقیق انگلیسی tactic دوم را از سایت ATT&CK چک کن. منابع مختلف آن را کمی متفاوت نوشته‌اند.
نتیجه‌ی عملی : کتاب‌ها و rule‌های قدیمی‌تر هنوز Defense Evasion می‌نویسند. موقع map کردن rule به ATT&CK نسخه را کنارش بنویس.
‏Wazuh : شاخه‌ی پایدار 4.x است. نسخه‌ی 5.0 در زمان بررسی در مرحله‌ی beta و RC گزارش شده و upgrade درجا از 4.x ندارد.
تصمیم این سند : lab اصلی روی Wazuh 4.x ساخته می‌شود. قبل از نصب صفحه‌ی release را دوباره ببین.
‏Security Onion : شاخه‌ی 2.4. نسخه‌های اخیر روی Oracle Linux ساخته می‌شوند.
‏CyberDefenders : مدرک CCD به CCDL2 تغییر نام داده و مدرک ورودی CCDL1 اضافه شده است.
مدرک‌های عملی دیگر : HTB CDSA، TryHackMe SAL1 و SAL2، Security Blue Team BTL1 و BTL2.

دسترسی از ایران : بعضی پلتفرم‌های آموزشی و آزمون‌ها ممکن است به‌دلیل تحریم محدود باشند. پرداخت هم مسئله‌ی جداگانه‌ای است.
قبل از هر خرید، شرایط استفاده‌ی همان پلتفرم و امکان برگزاری آزمون از محل خودت را چک کن.
هسته‌ی این مسیر روی ابزار open source و دیتاست‌های عمومی GitHub بنا شده تا به آن پلتفرم‌ها وابسته نباشد.

---

## ۱. هر سطح چه کار می‌کند

| سطح | کار اصلی | خروجی | مهارت متمایز |
|---|---|---|---|
| Tier 1 | ‏triage هشدار، رد false positive، escalate | ‏ticket با verdict مستند | خواندن سریع log و پیدا کردن context |
| Tier 2 | بررسی عمیق حادثه، تعیین scope، containment | گزارش حادثه با timeline | ‏forensics روی endpoint و شبکه، triage بدافزار |
| Tier 3 | ‏threat hunting، detection engineering، رهبری حادثه‌ی بزرگ، mentoring | ‏rule و use-case جدید، گزارش hunt، بهبود فرایند | فرضیه‌سازی، فکر کردن مثل مهاجم، معماری داده‌ی SOC |

مرز سطح‌ها : در هر سازمان فرق می‌کند. در SOC‌های کوچک یک نفر هر سه نقش را دارد.
اثبات Tier 3 : با مدرک نیست. با portfolio و تجربه‌ی حادثه‌ی واقعی ثابت می‌شود.

---

## ۲. نقطه‌ی شروع تو

این‌ها را از قبل داری : شبکه، firewall، MikroTik، Windows Server، Active Directory، Exchange و عیب‌یابی.
یعنی نیمی از کار SOC را بلدی : می‌دانی محیط سالم چه شکلی است.
کمبودهای اصلی : نگاه مهاجم، خواندن log در حجم بالا، artifact‌های forensics، نوشتن query و rule، اسکریپت.
فاز BASE همین فاصله را پر می‌کند. چیزهایی را که بلدی تکرار نمی‌کند.

---

## ۳. نقشه‌ی مسیر

```mermaid
flowchart LR
  B[BASE : پل از زیرساخت به امنیت] --> L1[L1 : triage و SIEM]
  L1 --> G1{دروازه‌ی L1}
  G1 --> L2[L2 : incident response و forensics]
  L2 --> G2{دروازه‌ی L2}
  G2 --> P1[پروژه‌ی مستقل با scope محدود]
  G2 --> L3[L3 : hunting، detection engineering، DFIR در مقیاس]
  L3 --> G3{دروازه‌ی L3}
  G3 --> PRO[PRO : بسته‌بندی خدمت]
  P1 -.-> L3
```

---

## ۴. فصل‌ها

### فاز BASE : پل از زیرساخت به امنیت، ۵ فصل

‏BASE-01 Windows internals برای مدافع : process و thread، token و privilege، service، scheduled task، registry، WMI، logging در Windows، audit policy، Sysmon
‏BASE-02 Linux برای مدافع : محل log‌ها، journald و auditd، process و /proc، sudo، cron و systemd به‌عنوان persistence، SSH
‏BASE-03 Active Directory از نگاه مهاجم : Kerberos و NTLM، TGT و TGS، SPN، انواع delegation، ACL روی object، GPO، tiering، مسیرهای رایج privilege escalation
‏BASE-04 اسکریپت برای تحلیل‌گر : Python برای parse کردن log و صدا زدن API، PowerShell برای جمع‌آوری داده، regex، JSON، pipeline ساده در Bash
‏BASE-05 تحلیل ترافیک برای امنیت : Wireshark و tshark، DNS و HTTP و TLS از نگاه امنیتی، SNI و certificate، JA3 و JA4، الگوی beacon

### فاز L1 : triage و SIEM، ۸ فصل

‏L1-01 مدل عملیاتی SOC : نقش‌ها و شیفت، چرخه‌ی ticket، روش triage، true positive و false positive و benign true positive، معیار escalation، SLA، metric‌هایی مثل MTTD و MTTR
‏L1-02 SIEM و خط لوله‌ی log : agent و agentless، syslog، Windows Event Forwarding، parsing و normalization، decoder و rule در Wazuh، retention، همگام‌سازی زمان، Event ID‌های کلیدی، رویدادهای Sysmon
‏L1-03 ساخت lab ‏SOC : طراحی و segmentation، دامنه‌ی AD، کلاینت Windows و Linux، Wazuh 4.x، sensor ‏Security Onion 2.4، استقرار Sysmon با GPO، ارسال log از firewall و MikroTik، segment ایزوله برای مهاجم، snapshot
‏L1-04 تحلیل phishing و email : header و زنجیره‌ی Received، SPF و DKIM و DMARC، دامنه‌ی جعلی، لینک و redirect، attachment، sandbox، message tracking در Exchange
‏L1-05 network security monitoring : Suricata و Zeek، triage هشدار IDS، رفتن از alert به PCAP، تفاوت alert و evidence، tuning امضای پرسروصدا
‏L1-06 threat intelligence برای triage : انواع IOC، Pyramid of Pain، منابع reputation، enrichment، TLP، ساختار ATT&CK، تغییرات نسخه‌ها
‏L1-07 هشدارهای endpoint : process tree، LOLBins، PowerShell logging و AMSI، child process‌های Office، persistence رایج، مفاهیم EDR
‏L1-08 T-shoot : ۱۵ ticket هشدار برای triage، از BASE-01 تا L1-07

دروازه‌ی L1 : همه‌ی موارد زیر را بدون کمک انجام بدهی.
۱. ۵۰ هشدار را در lab خودت triage کرده باشی و verdict، شاهد و دلیل هر کدام مستند باشد.
۲. بدون مرجع بگویی 4624، 4625، 4688، 4720، 4769، 7045، 1102 و Sysmon 1، 3، 11 و 13 چه هستند و در چه بررسی‌ای به کار می‌آیند.
۳. خط لوله‌ی log را از Windows، Linux و firewall تا Wazuh ساخته باشی و وقتی یک log نمی‌رسد، علت را پیدا کنی.
۴. یک email مشکوک را از header تا verdict و فهرست گیرنده‌ها تحلیل کنی.
۵. حداقل ۸۰ درصد امتیاز T-shoot فصل L1-08 را بدون پاسخ‌نامه بگیری.
مدرک اختیاری : یکی از CCNA Cybersecurity، BTL1، TryHackMe SAL1 یا CCDL1.

### فاز L2 : incident response و forensics، ۱۱ فصل

‏L2-01 فرایند incident response : NIST SP 800-61r3 و توابع CSF 2.0، مقایسه با مدل قدیمی‌تر PICERL، نقش‌ها، ماتریس severity، playbook، برنامه‌ی ارتباطی، chain of custody، order of volatility، تصمیم containment در برابر observe
‏L2-02 forensics روی Windows : acquisition، Prefetch، Amcache، Shimcache، SRUM، LNK و Jump List، ShellBags، UserAssist، registry hive، event log، MFT و USN journal، ساخت timeline
‏L2-03 memory forensics : acquisition و دام‌هایش، Volatility 3، process و injection، network artifact در حافظه، مقایسه‌ی حافظه با دیسک
‏L2-04 forensics و incident response روی Linux : live response، داده‌ی volatile، محدودیت‌های bash history، wtmp و btmp، persistence، SSH key، webshell، مفاهیم rootkit مبتنی بر LD_PRELOAD
‏L2-05 network forensics : full PCAP در برابر flow و metadata، الگوی C2 و beacon، RITA، DNS tunneling، exfiltration روی HTTPS، file carving، NetFlow از تجهیزات شبکه به‌عنوان evidence
‏L2-06 تشخیص حمله به Active Directory : password spraying، Kerberoasting، AS-REP roasting، pass-the-hash، pass-the-ticket، DCSync، golden ticket و silver ticket، سوءاستفاده از AdminSDHolder و GPO، Event ID‌ها و محدودیت‌هایشان
‏L2-07 triage بدافزار : کار امن با نمونه، تحلیل static و dynamic پایه، sandbox، YARA پایه، استخراج IOC، گزارش
‏L2-08 log‌های cloud و هویت : sign-in و audit log در Entra ID، conditional access، MFA fatigue، token theft، سوءاستفاده از OAuth consent، inbox rule، unified audit log در Microsoft 365، مفاهیم CloudTrail و Azure Activity log
‏L2-09 vulnerability management : inventory دارایی، scan با و بدون credential، CVSS نسخه‌ی 3.1 و 4.0، EPSS، فهرست KEV، اولویت‌بندی بر پایه‌ی ریسک، compensating control، گزارش
‏L2-10 گزارش‌نویسی و ارتباط : گزارش فنی حادثه، خلاصه‌ی مدیریتی، قالب timeline، ارجاع به evidence، سطح اطمینان، توصیه، lessons learned
‏L2-11 T-shoot : ۱۲ ticket حادثه، از L2-01 تا L2-10

دروازه‌ی L2 : همه‌ی موارد زیر.
۱. یک حادثه‌ی شبیه‌سازی‌شده‌ی چندمرحله‌ای را در lab از اولین هشدار تا گزارش نهایی کار کرده باشی : scope، timeline، root cause، containment.
۲. از یک image دیسک و یک dump حافظه بدون راهنما بگویی چه چیزی اجرا شده، کی، با کدام کاربر و از کجا آمده.
۳. حداقل ۱۵ lab از CyberDefenders، HTB Sherlocks یا معادلشان را در سه دسته‌ی endpoint، شبکه و AD حل کرده باشی و برای هر کدام write-up نوشته باشی.
۴. سه گزارش حادثه‌ی نمونه‌ی sanitized داشته باشی که بشود به مشتری نشان داد.
۵. حداقل ۸۰ درصد امتیاز T-shoot فصل L2-11.
مدرک اختیاری : HTB CDSA، CCDL2، CySA+ V4، یا CCNP Cybersecurity با concentration ‏CBRFIR.

### فاز L3 : hunting، detection engineering و DFIR در مقیاس، ۱۰ فصل

‏L3-01 روش threat hunting : تفاوت hunting و detection، منبع فرضیه، چارچوب PEAK، نیاز داده، stacking و frequency analysis، long tail، baseline، مستندسازی hunt، تبدیل hunt به detection
‏L3-02 detection engineering : چرخه‌ی عمر detection، detection-as-code با Git، قالب Sigma و تبدیل آن، زبان rule در Wazuh، چارچوب ADS، severity و confidence، مدیریت false positive، metric پوشش
‏L3-03 اعتبارسنجی با adversary emulation : تفاوت emulation و red team و purple team، Atomic Red Team، MITRE Caldera، plan بر پایه‌ی CTI، ATT&CK Navigator، DeTT&CT، اندازه‌گیری gap
‏L3-04 DFIR در مقیاس سازمان : scoping سازمانی، Velociraptor و VQL، hunt روی همه‌ی endpointها، triage collection، Hayabusa و Chainsaw، super timeline با plaso، pivot از یک IOC به همه‌ی hostها
‏L3-05 تحلیل پیشرفته‌ی بدافزار : ساختار PE، packer و unpacking پایه، Ghidra، x64dbg، رمزگشایی string، استخراج config، ترفندهای anti-analysis، YARA دقیق
‏L3-06 cyber threat intelligence : چرخه‌ی intel، intelligence requirement، سطح strategic و operational و tactical، Diamond Model، ارزیابی منبع، MISP و OpenCTI، STIX و TAXII، نوشتن intel brief
‏L3-07 automation و SOAR : TheHive و Cortex، Shuffle، dedup هشدار، enrichment خودکار، containment با تایید انسان، Python به‌عنوان چسب، نقش AI در SOC و ریسک‌هایش
‏L3-08 مهندسی و معماری SOC : انتخاب log source بر پایه‌ی تهدید، حجم و هزینه‌ی داده، retention، use-case catalog، مدل بلوغ SOC-CMM، metric مفید و metric نمایشی، مدل شیفت، ساخت یا خرید یا MSSP
‏L3-09 رهبری حادثه‌ی بزرگ : incident command، playbook ‏ransomware، تصمیم‌های containment، reset دوباره‌ی krbtgt، اعتبارسنجی backup، ارتباط با مدیریت، tabletop exercise، post-incident review
‏L3-10 T-shoot : ۱۲ ticket سخت hunt و DFIR، از L3-01 تا L3-09

دروازه‌ی L3 : همه‌ی موارد زیر.
۱. ۱۰ hunt مستند داشته باشی، هر کدام با فرضیه، داده، query، نتیجه و detectionی که از آن درآمده.
۲. یک repo با حداقل ۳۰ rule ‏Sigma یا Wazuh داشته باشی، هر rule با تست، map به ATT&CK و توضیح false positive.
۳. coverage map ‏lab را در ATT&CK Navigator قبل و بعد از کارت ساخته باشی.
۴. یک حمله‌ی چندمرحله‌ای از initial access تا impact را در lab با Velociraptor روی همه‌ی ماشین‌ها scope کرده باشی.
۵. یک tabletop exercise طراحی و اجرا کرده باشی.
۶. تجربه‌ی حادثه‌ی واقعی : lab جای آن را کامل نمی‌گیرد. چند حادثه‌ی واقعی را کنار یک نفر باتجربه کار کرده باشی، یا از پروژه‌های کوچک‌تر جمعش کرده باشی.
مدرک اختیاری : CCNP Cybersecurity با CBRTHD، BTL2، یا GIAC مثل GCFA، GCIH و GCTI اگر دسترسی داری.

### فاز PRO : بسته‌بندی خدمت، ۲ فصل

‏PRO-01 بسته‌بندی خدمت : کاتالوگ خدمت، سوال‌های scoping، SOW، rules of engagement، مجوز کتبی، NDA و نگهداری داده، محدودیت مسئولیت، مدل قیمت‌گذاری، تحویل و handover، کنترل scope creep
‏PRO-02 پروژه‌ی capstone : یک engagement کامل روی lab مثل یک مشتری واقعی، از جلسه‌ی اول تا گزارش نهایی و خلاصه‌ی مدیریتی

---

## ۵. نقشه‌ی مدرک‌ها روی مسیر

مدرک در این مسیر checkpoint اختیاری است، نه هدف.

| مدرک | نوع آزمون | فصل‌های پوشش‌دهنده |
|---|---|---|
| CCNA Cybersecurity : 200-201 CBROPS | چندگزینه‌ای | ‏BASE و L1 |
| ‏BTL1، TryHackMe SAL1، CCDL1 | عملی | ‏L1 و بخشی از L2 |
| CompTIA CySA+ V4 | چندگزینه‌ای و performance-based | ‏L1 و L2، به‌خصوص L2-09 و L2-10 |
| ‏HTB CDSA، CCDL2 | عملی با گزارش یا سوال سناریو | L2 |
| CCNP Cybersecurity : 350-201 CBRCOR | چندگزینه‌ای | ‏L2 و L3-07 |
| CCNP Cybersecurity : 300-215 CBRFIR | چندگزینه‌ای | ‏L2-02 تا L2-07 و L3-04 |
| CCNP Cybersecurity : 300-220 CBRTHD | چندگزینه‌ای | ‏L3-01 تا L3-03 |
| BTL2 | عملی | ‏L3-01 تا L3-03 |
| ‏GIAC : GCIH، GCFA، GCTI | چندگزینه‌ای و CyberLive | ‏L2، L3-04 و L3-06 |

---

## ۶. از کجا می‌توانی پروژه‌ی مستقل بگیری

| نوع پروژه | حداقل سطح | ریسک برای تو | نکته |
|---|---|---|---|
| ارزیابی log readiness و hardening : audit policy، Sysmon، retention، logging روی firewall | پایان BASE و L1-02 | کم | از تجربه‌ی زیرساختی‌ات بیشترین استفاده را می‌کند |
| استقرار SIEM مثل Wazuh با rule پایه، بدون تعهد پایش | پایان L1، به‌علاوه‌ی L2-01 و L2-06 | کم تا متوسط | در قرارداد صریح بنویس که پایش ۲۴ ساعته جزو کار نیست |
| ‏vulnerability management دوره‌ای | پایان L2-09 | کم | گزارش اولویت‌بندی‌شده ارزش دارد، نه خروجی خام scanner |
| بررسی یک مورد مشکوک با scope محدود : یک ماشین، یک حساب یا یک email | پایان L2 | متوسط | باید بدانی کجا کار را به نفر باتجربه‌تر بسپاری |
| نوشتن و tuning ‏use-case برای SIEM موجود | پایان L3-02 | متوسط | تست و مستند هر rule را تحویل بده، نه فقط خود rule |
| ‏compromise assessment و threat hunting | پایان L3 | بالا | بدون hunt مستند در portfolio قبول نکن |
| ‏incident response برای حادثه‌ی بزرگ مثل ransomware | پایان L3 به‌علاوه‌ی تجربه‌ی واقعی | خیلی بالا | اوایل کار با یک تیم یا همکار باتجربه شریک شو |
| ‏MDR و پایش ۲۴ ساعته | پایان L3 به‌علاوه‌ی تیم | بالا و سازمانی | پروژه‌ی یک‌نفره نیست. تجربه‌ی سرپرستی شیفت و SLA در service desk اینجا مزیت است |

قاعده‌ی کلی : شروع واقعی پروژه‌ی مستقل پایان L2 است.
دلیل : در L1 می‌فهمی چیزی مشکوک است یا نه. در L2 می‌توانی بگویی چه اتفاقی افتاده و چه باید کرد. مشتری برای دومی پول می‌دهد.
استثنا : دو ردیف اول جدول زودتر ممکن‌اند، چون بیشتر کار مهندسی است و تو در آن قوی هستی.
پیش‌شرط غیرفنی ۱ : برای هر کار روی سیستم مشتری مجوز کتبی بگیر.
پیش‌شرط غیرفنی ۲ : درباره‌ی نگهداری، انتقال و امحای داده‌ی مشتری از قبل قرار بگذار.
پیش‌شرط غیرفنی ۳ : من وکیل نیستم. متن قرارداد و محدودیت مسئولیت را با مشاور حقوقی ببند.

---

## ۷. منابع کنار مسیر

### منابع فاز BASE

| منبع | نوع | هزینه | کاربرد |
|---|---|---|---|
| ‏Sysinternals و مستندات Microsoft Learn | ابزار و مستندات | رایگان | BASE-01 |
| ‏Windows Internals، ویرایش ۷ | کتاب | پولی | مرجع عمیق BASE-01 |
| ‏sysmon-modular از Olaf Hartong و sysmon-config از SwiftOnSecurity | ‏config روی GitHub | رایگان | ‏BASE-01 و L1-02 |
| ‏The Linux Command Line از William Shotts | کتاب | رایگان | BASE-02 |
| سایت adsecurity.org و The Hacker Recipes | سایت | رایگان | ‏BASE-03 و L2-06 |
| Automate the Boring Stuff with Python | کتاب آنلاین | رایگان | BASE-04 |
| ‏Practical Packet Analysis از Chris Sanders | کتاب | پولی | BASE-05 |

### منابع فاز L1

| منبع | نوع | هزینه | کاربرد |
|---|---|---|---|
| مسیر SOC Level 1 در TryHackMe | پلتفرم lab | بخشی رایگان | کل L1 |
| ‏Blue Team Labs Online و LetsDefend | پلتفرم lab | بخشی رایگان | ‏L1-04 تا L1-08 |
| مستندات Wazuh و Security Onion، دوره‌ی رایگان Security Onion Essentials | مستندات و دوره | رایگان | ‏L1-02 و L1-03 |
| سایت malware-traffic-analysis.net | تمرین PCAP | رایگان | ‏L1-05 و L2-05 |
| دیتاست‌های Splunk BOTS روی GitHub | دیتاست | رایگان | تمرین triage. دانلود خود Splunk ممکن است محدود باشد |
| ‏The Practice of Network Security Monitoring از Richard Bejtlich | کتاب | پولی | L1-05 |
| ‏Blue Team Handbook: SOC, SIEM, and Threat Hunting از Don Murdoch | کتاب | پولی | مرجع سریع L1 و L2 |
| ‏MITRE ATT&CK و Pyramid of Pain از David Bianco | چارچوب | رایگان | ‏L1-06 به بعد |

### منابع فاز L2

| منبع | نوع | هزینه | کاربرد |
|---|---|---|---|
| NIST SP 800-61r3 | استاندارد | رایگان | L2-01 |
| مسیر SOC Analyst و Sherlocks در HTB | پلتفرم lab | پولی | کل L2 و مسیر CDSA |
| CyberDefenders | پلتفرم lab | بخشی رایگان | ‏L2-02 تا L2-07 |
| ابزارهای Eric Zimmerman | ابزار | رایگان | L2-02 |
| کانال 13Cubed | ویدئو | رایگان | ‏L2-02 و L2-03 |
| ‏posterهای DFIR از SANS | poster | رایگان با ثبت‌نام | ‏L2-02 و L3-04 |
| The DFIR Report | گزارش نفوذ واقعی | رایگان | ‏L2 و L3، برای دیدن زنجیره‌ی واقعی حمله |
| ‏Incident Response & Computer Forensics، ویرایش ۳ | کتاب | پولی | ‏L2-01 و L2-02 |
| The Art of Memory Forensics | کتاب | پولی | ‏L2-03. قدیمی است ولی مفاهیمش معتبر است. دستورها را با Volatility 3 تطبیق بده |
| Practical Malware Analysis | کتاب | پولی | ‏L2-07 و L3-05. قدیمی ولی پایه |
| ‏REMnux و FLARE-VM | توزیع ابزار | رایگان | ‏L2-07 و L3-05 |

### منابع فاز L3

| منبع | نوع | هزینه | کاربرد |
|---|---|---|---|
| ‏SigmaHQ و sigma-cli | ‏rule و ابزار روی GitHub | رایگان | L3-02 |
| ‏Practical Threat Detection Engineering از Packt | کتاب | پولی | L3-02 |
| چارچوب ADS از Palantir | سند روی GitHub | رایگان | L3-02 |
| ‏Atomic Red Team و MITRE Caldera | ابزار emulation | رایگان | L3-03 |
| ‏ATT&CK Navigator و DeTT&CT | ابزار coverage | رایگان | L3-03 |
| چارچوب PEAK و ThreatHunter-Playbook | روش و hunt نمونه | رایگان | L3-01 |
| ‏Velociraptor، Hayabusa، Chainsaw، plaso | ابزار DFIR | رایگان | L3-04 |
| مسیر Advanced Endpoint Investigations در TryHackMe | پلتفرم lab | پولی | L3-04 |
| ‏Intelligence-Driven Incident Response، ویرایش ۲ | کتاب | پولی | L3-06 |
| ‏MISP و OpenCTI | پلتفرم CTI | رایگان | L3-06 |
| ‏TheHive، Cortex، Shuffle | ‏case management و SOAR | رایگان یا نسخه‌ی community | ‏L3-07. license نسخه‌ی فعلی TheHive را قبل از استفاده چک کن |
| ‏11 Strategies of a World-Class Cybersecurity Operations Center از MITRE | کتاب | رایگان | L3-08 |
| SOC-CMM | مدل بلوغ | رایگان | L3-08 |
| دوره‌های SANS مثل SEC504، FOR508 و FOR578 | دوره | خیلی گران | اختیاری. دسترسی از ایران را چک کن |

---

## ۸. افزوده‌ها

هر مورد زیر پیشنهاد من است و جدا از متن اصلی. طبق قرار قبلی همه را اجرا و ثبت کرده‌ام.

### افزوده ۱ : ارتباط با پلی‌بوک Cisco

این فصل‌های پلی‌بوک Cisco مستقیما به مسیر SOC کمک می‌کنند : CCNA-13، CCNA-15، CCNA-17، CCNA-19، SCOR-01 تا SCOR-04، SNCF-05، SNCF-08 و SNCF-09.
بقیه‌ی فصل‌های Cisco پیش‌نیاز مسیر SOC نیستند.
دو مسیر سر زمان تو با هم رقابت می‌کنند. یکی را مسیر اصلی بگیر و از دیگری فقط فصل‌های مرتبط را بردار.

### افزوده ۲ : برآورد زمان

برآورد با فرض ۱۵ ساعت مطالعه و lab در هفته و با سابقه‌ی فعلی تو است. عدد قطعی نیست.

| فاز | ساعت تقریبی | با ۱۵ ساعت در هفته |
|---|---|---|
| BASE | ۶۰ تا ۱۰۰ | ۱ تا ۲ ماه |
| L1 | ۱۲۰ تا ۱۸۰ | ۲ تا ۳ ماه |
| L2 | ۲۰۰ تا ۳۰۰ | ۳ تا ۵ ماه |
| L3 | ۳۰۰ تا ۴۵۰ | ۵ تا ۷ ماه |
| PRO | ۴۰ تا ۶۰ | حدود ۱ ماه |

جمع : حدود ۱۱ تا ۱۷ ماه.
دو پروژه‌ی اول جدول بخش ۶ : حدود ماه ۴ تا ۵.
شروع واقعی پروژه‌ی مستقل در پایان L2 : حدود ماه ۶ تا ۹.

### افزوده ۳ : مسیر سریع وقتی زمان کم است

اگر می‌خواهی زودتر به اولین پروژه برسی، این ترتیب را برو : BASE-01، BASE-03، L1-01، L1-02، L1-03، L2-01، L2-06.
بعد از آن دو نوع پروژه‌ی اول جدول بخش ۶ ممکن می‌شود.
بقیه‌ی L1 و L2 را موازی با همان پروژه‌ها ادامه بده.

### افزوده ۴ : portfolio به‌جای مدرک

اگر آزمون‌ها از محل تو در دسترس نباشند، portfolio مدرک اصلی تو است.
محتوای repo : rule‌ها با تست، گزارش‌های hunt و حادثه‌ی sanitized، write-up تمرین‌ها، معماری lab.
انتشار : write-up‌های فارسی را روی سایت خودت هم منتشر کن. برای مشتری ایرانی، نوشته‌ی فارسی دقیق اعتماد می‌سازد.

### افزوده ۵ : قواعد کار امن در lab

شبکه‌ی ایزوله : نمونه‌ی بدافزار فقط در شبکه‌ی جدا و بدون route به شبکه‌ی خانه یا کار اجرا شود.
‏snapshot : قبل از هر شبیه‌سازی حمله snapshot بگیر.
مرز lab : هیچ تکنیک حمله‌ای را بیرون از lab اجرا نکن، مگر با مجوز کتبی مشتری.
داده‌ی مشتری : log و evidence مشتری را روی lab شخصی و سرویس‌های عمومی نبر.

### افزوده ۶ : AI در SOC

کاربرد مفید : پیش‌نویس query، خلاصه‌ی log، پیش‌نویس گزارش، توضیح یک artifact ناآشنا.
ریسک اول : log مشتری را بدون رضایت او به یک سرویس عمومی AI نده.
ریسک دوم : هر query و هر ادعای فنی خروجی AI را روی داده‌ی واقعی تست کن.
نکته‌ی تازه : ATT&CK v20 تکنیک‌هایی برای prompt injection و سوءاستفاده از AI اضافه کرده است. سیستم‌های AI مشتری هم سطح حمله‌اند.

### افزوده ۷ : فایل پرامپت‌ها

فایل soc-in-action-prompts-en.md برای هر فصل این سند یک پرامپت دارد، با همان قالب Cisco in Action.
یک Project جدا برای آن بساز، چون Instruction آن با پروژه‌ی Cisco فرق دارد.

---

## منابع

- Cisco CCNA Cybersecurity : https://www.cisco.com/site/us/en/learn/training-certifications/certifications/cybersecurity/ccna-cybersecurity/exams-and-training.html
- Cisco CCNP Cybersecurity : https://www.cisco.com/site/us/en/learn/training-certifications/certifications/cybersecurity/ccnp-cybersecurity/exams-and-training.html
- Cisco CBRCOR 350-201 v1.2 exam topics : https://learningcontent.cisco.com/documents/marketing/exam-topics/350-201-CBRCOR-v1.2_02July2025.pdf
- CompTIA CySA+ V4 : https://www.comptia.org/en/certifications/cybersecurity-analyst/v4/
- NIST SP 800-61r3 : https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK updates : https://attack.mitre.org/resources/updates/
- Wazuh releases : https://github.com/wazuh/wazuh/releases
- Security Onion 2.4 release notes : https://docs.securityonion.net/en/2.4/release-notes.html
- HTB CDSA : https://www.hackthebox.com/blog/defensive-security-analyst-certification
- TryHackMe SOC Level 2 : https://tryhackme.com/path/outline/soclevel2
- Security Blue Team BTL2 : https://securityblue.team/btl2
- CyberDefenders certification guide : https://help.cyberdefenders.org/en/articles/15189676-cyberdefenders-certification-guide
- MITRE 11 Strategies : https://www.mitre.org/11strategies

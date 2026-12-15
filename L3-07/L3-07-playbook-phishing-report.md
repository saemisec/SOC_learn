# Playbook : phishing گزارش‌شده توسط کاربر، با سطح automation هر قدم

> فایل همراه فصل L3-07، بخش 4. نسخه 1.0، 2027-08-02. جایگزین روش دستی بخش 4.5 فصل L1-04 نیست؛ همان روش است با این تفاوت که کدام قدم را ماشین انجام می‌دهد.
> سطح‌ها از بخش 2.3 فصل : ۱ enrichment خودکار، ۲ پیشنهاد، ۳ عمل با تأیید، ۰ دستی.

## 1. قدم‌ها

| # | قدم | چه کسی | سطح | ابزار | ورودی و خروجی |
|---|---|---|---|---|---|
| 1 | گرفتن گزارش و message اصلی | ماشین | ۱ | ‏`L3-07-phish-intake.py` | ‏IMAPS از phish-report@corp.internal؛ ‏`.eml` در vault |
| 2 | ‏dedup با Message-ID | ماشین | ۱ | همان | یک alert برای همه‌ی گزارش‌ها؛ ‏`l307-reporters` |
| 3 | ‏parse ‏header و IOC بدون باز کردن | ماشین | ۱ | همان | ‏From، Reply-To، A-R، اولین hop بیرونی، URL، hash |
| 4 | ‏lookup در MISP، AbuseIPDB، VirusTotal، urlscan (Search)، RDAP | ماشین | ۱ | ‏Cortex | ‏taxonomy با سطح؛ فقط observable‌های TLP:GREEN |
| 5 | پیشنهاد verdict با دلیل | ماشین | ۲ | همان | ‏`l307-suggestion`، `l307-score`، فهرست دلیل‌ها |
| 6 | تشکر از گزارش‌دهنده | ماشین (اختیاری) | ۱ | ‏SMTP ‏EX01 | متن ثابت، بدون هیچ قضاوتی درباره‌ی پیام |
| 7 | ‏verdict | تحلیل‌گر | ۰ | ‏TheHive | ‏TP، FP، BTP، SIM با شاهد |
| 8 | ‏scope | تحلیل‌گر | ۰ | ‏`L1-04-Get-PhishingScope.ps1` روی EX01 | فهرست DELIVER |
| 9 | ‏purge | ‏it.admin بعد از تأیید SOC lead | ۳ | ‏`L1-04-Remove-PhishingMessage.ps1` | اول بدون `-Execute` |
| 10 | ‏block ‏IOC | تحلیل‌گر | ۰ | ‏DNS ‏DC01، FW01، MISP | ‏TLP:AMBER |
| 11 | بررسی host گیرنده‌ها | تحلیل‌گر | ۰ | ‏Wazuh | ‏rule‌های 101401 تا 101421 |
| 12 | ‏isolate ‏host اگر اجرا شده | تحلیل‌گر و تأییدکننده | ۳ | ‏WF-L307-CONTAIN | ‏Shuffle، Wazuh AR |
| 13 | بستن و بازخورد | تحلیل‌گر | ۰ | ‏TheHive | پیشنهاد درست بود؟ ثبت برای بازبینی ماهانه |

## 2. چرا purge خودکار نیست

حسابی که بتواند از همه‌ی mailbox‌ها purge کند، یکی از قوی‌ترین حساب‌های Exchange است.
اگر این حساب در SHUF01 باشد، نفوذ به SHUF01 یعنی دسترسی به email همه.
‏purge اشتباه هم برگشت‌پذیر کامل نیست : SoftDelete ‏message را به Recoverable Items می‌برد، ولی کاربر آن را گم‌شده می‌بیند و اعتماد از دست می‌رود.
تصمیم lab : ماشین دستور را آماده می‌کند، انسان با حساب خودش اجرا می‌کند.

## 3. بازبینی ماهانه‌ی پیشنهادها

هر ماه همه‌ی موارد `likely-benign` و یک نمونه‌ی تصادفی 20 درصدی از `needs-analyst` را دوباره بخوان.
هر `likely-benign` که TP درآمد، یک near-miss است : وزن‌ها یا قاعده باید عوض شوند، و rule ‏tuning در L3-02 ثبت شود.
ابزار : `L3-07-triage-metrics.py`، خط «likely-benign but TP».

## 4. متن تشکر از گزارش‌دهنده

```text
Subject: Thank you: your report reached the SOC
از گزارش شما ممنونیم. SOC در حال بررسی است.
لطفاً روی لینک‌ها یا فایل‌های آن پیام کلیک نکنید.
اگر قبلاً کلیک کرده‌اید یا فایلی را باز کرده‌اید، همین حالا با SOC تماس بگیرید.
```

متن تشکر هیچ‌وقت نمی‌گوید «این پیام امن است». حتی برای `likely-benign`. آن جمله فقط بعد از verdict انسان.

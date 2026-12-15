# ‏ADS : DE-YYYY-NNN : عنوان کوتاه و دقیق

> قالب Alerting and Detection Strategy فصل L3-02، بر پایه‌ی چارچوب ADS شرکت Palantir.
> ده بخش دارد، به همان ترتیب Palantir. هیچ بخشی خالی نمی‌ماند. اگر صدق نمی‌کند، «–» و یک جمله دلیل.
> قاعده‌ی Palantir : هر detection قبل از production این ده بخش را کامل دارد، FP‌هایش تا جای ممکن کم شده، یک validation مثبت دارد و یک نفر دوم آن را بازبینی کرده.
> این فایل کنار rule در Git است. تغییر rule بدون تغییر ADS در review رد می‌شود.

## DE-YYYY-NNN

| فیلد | مقدار |
|---|---|
| وضعیت | ‏idea، development، testing، production، tuning یا retired |
| ‏Sigma id | ‏UUID |
| ‏rule‌های Wazuh | ‏ID‌ها |
| ‏severity و confidence | مثلاً high و medium (تعریف در L3-02 بخش 2.8) |
| مالک | نام یا نقش |
| بازبین | نفر دوم |
| تاریخ ساخت و آخرین validation | ‏YYYY-MM-DD |
| تاریخ بازبینی بعدی | ‏YYYY-MM-DD |

### 1. Goal

یک تا سه جمله، به زبان ساده : چه رفتاری را می‌خواهیم ببینیم و چرا مهم است.
عنوان روی یک رفتار باشد، نه روی یک ابزار.

### 2. Categorization

‏ATT&CK با نسخه : tactic و technique و sub-technique. مثال : TA0006 Credential Access، T1003.002، ATT&CK v20.1.

### 3. Strategy Abstract

خلاصه‌ی منطق در چند خط : کدام داده، کدام شرط، کدام enrichment، چه چیزی برای کم کردن FP حذف شده.

### 4. Technical Context

آن‌چه analyst ‏Tier 1 باید بداند تا بدون متخصص موضوع، alert را بفهمد : تکنیک چطور کار می‌کند، event چه شکلی است، کدام field‌ها مهم‌اند.

### 5. Blind Spots and Assumptions

کجا fire نمی‌کند. چه فرضی درباره‌ی داده، config و محیط داریم. هر مورد یک خط.

### 6. False Positives

‏FP‌ها و BTP‌های شناخته‌شده، نشانه‌ی هر کدام، و این‌که در SIEM چطور مدیریت شده‌اند (یا چرا نشده‌اند). هر allowlist با مالک، ticket و تاریخ انقضا.

### 7. Validation

گام‌های تولید یک true positive در lab، مثل یک unit test. همراه با شناسه‌ی test event‌ها و نتیجه‌ی آخرین اجرا.

### 8. Priority

‏severity، confidence و قاعده‌ی تغییر اولویت (مثلاً روی DC01 یک پله بالاتر). ‏level ‏Wazuh و level ‏Sigma.

### 9. Response

گام‌های triage و investigation برای analyst بعدی، به ترتیب. کجا containment لازم است و تصمیمش با کیست.

### 10. Additional Resources

منبع‌ها : ATT&CK، مستند vendor، فصل‌های همین کتاب، ticket‌ها.

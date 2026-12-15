# L1-05 : NSM triage checklist

> چک‌لیست یک‌صفحه‌ای برای triage هر alert ‏Suricata در Security Onion.
> مکمل `L1-01/L1-01-triage-checklist.md` است، نه جایگزین آن.
> روش کامل و مثال در فصل L1-05 بخش 3 و 4.
> زمان‌ها همه به UTC. ‏PCAP و log ‏Zeek داده‌ی کاربر دارند؛ فقط در پوشه‌ی evidence همان ticket نگه‌شان دار.

## 1. خود alert (5 دقیقه)

- [ ] ‏rule را باز کردم و متنش را خواندم، نه فقط `msg` را. ‏(Detections یا فیلد rule در alert)
- [ ] ‏`flow` و جهت : ‏rule روی درخواست fire شده یا روی پاسخ؟ ‏source در alert یعنی کی؟
- [ ] ‏`content` دقیقاً روی کدام buffer است و در payload واقعی هست؟
- [ ] ‏`classtype`، `reference` و `metadata` (منبع، confidence، تاریخ) را دیدم.
- [ ] ‏rule ‏threshold یا suppress دارد؟ ‏(Detections، تب TUNING). اگر دارد، تعداد alert معیار حجم نیست.
- [ ] جهت شبکه : داخلی به بیرونی، بیرونی به داخلی، یا east-west؟ ‏HOME_NET برای این دو IP درست است؟

## 2. از alert به metadata ‏(Zeek)

- [ ] ‏Correlate یا `network.community_id` همان flow را در conn و http/dns/ssl/files پیدا کرد.
- [ ] ‏conn : ‏`conn_state`، `history`، بایت هر جهت، مدت. اتصال برقرار شد؟ داده رد و بدل شد؟
- [ ] ‏http : ‏method، host، uri، user_agent، status_code، اندازه‌ی request و response، mime type.
- [ ] ‏dns : چه کسی نام را پرسید، از کدام resolver، جواب چه بود، اولین بار کی؟
- [ ] ‏ssl : هست یا نیست؟ نبودنش هم یک یافته است.
- [ ] ‏files : فایلی جابه‌جا شد؟ جهت (`is_orig`)، نوع، اندازه، hash.

## 3. تکرار و scope

- [ ] همین الگو (IP، domain، UA، URI) در بازه‌ی 7 روز : چند host، از کی؟
- [ ] ریتم : یک بار یا تکراری؟ فاصله‌ها؟ ‏(BASE-05 برای beacon)
- [ ] اولین دیده‌شدن در شبکه، نه اولین alert.

## 4. ‏PCAP (وقتی metadata کافی نیست)

- [ ] ‏PCAP همان stream را از action ‏PCAP گرفتم و hash فایل دانلودی را ثبت کردم.
- [ ] ‏header‌ها کامل : ترتیب، header‌های اضافه یا غایب، Server پاسخ.
- [ ] ‏body درخواست و پاسخ : چه چیزی واقعاً رفت و برگشت؟
- [ ] ‏PCAP در بازه‌ی retention بود؟ اگر نبود، در ticket نوشتم.

## 5. از شبکه به host

- [ ] ‏IP مبدأ در آن زمان مال کدام host بود؟ ‏(DHCP، DNS، Wazuh agent)
- [ ] ‏Sysmon 3 با همان source port و زمان : کدام process؟
- [ ] ‏Sysmon 1 همان process : parent، command line، user.
- [ ] ‏persistence یا منشأ : task، service، run key، فایل.

## 6. حکم و قدم بعد

- [ ] ‏verdict برای هر source جدا : TP، BTP، FP یا Undetermined، با یک خط دلیل.
- [ ] چیزی که چک نکردم در بخش 8 ticket.
- [ ] ‏IOC‌ها defang شده در ticket.
- [ ] به زیرساخت مهاجم مستقیم وصل نشدم؛ نه curl، نه مرورگر، نه ping.
- [ ] اگر tuning لازم است : درخواست با شاهد، دامنه‌ی محدود، مالک و تاریخ انقضا. ‏canary‌های L1-03 هرگز.

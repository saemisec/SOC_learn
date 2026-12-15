# L2-07 : MAL-NET runbook (safe sample handling and analysis)

> همراه فصل L2-07. جای `L1-04-detonation-runbook.md` را برای کار با نمونه‌ی واقعی می‌گیرد. ‏runbook ‏L1-04 برای detonation سبک همچنان معتبر است.
> این runbook در محیط نوشتن اجرا نشده. نام‌ها و آدرس‌ها از فصل L2-07 : ‏MAL-NET ‏`vmbr3`، ‏`172.16.98.0/24`، REMnux ‏VM 170 ‏(`172.16.98.10`)، FLARE-VM ‏VM 171 ‏(`172.16.98.20`، `DESKTOP-FIN07`).
> زمان‌ها UTC. هر کار روی host ‏Proxmox با `L2-07-malnet.sh`.

## 1. قاعده‌هایی که هیچ‌وقت شکسته نمی‌شوند

- نمونه فقط در FLARE-VM اجرا می‌شود. هرگز روی host دامنه، ابزار SOC، SRV-LNX01، host ‏Proxmox یا ماشین شخصی.
- نمونه همیشه در archive رمزدار (`7z a -pinfected -mhe=on`) جابه‌جا می‌شود. روی host ‏Proxmox هرگز باز نمی‌شود.
- پسوند خنثی (`.bin`) تا لحظه‌ی اجرا در FLARE-VM.
- ‏snapshot تمیز قبل، rollback بعد. حتی اگر «هیچ اتفاقی نیفتاد».
- ‏VM ای که نمونه دیده، هرگز به vmbr0 یا هر شبکه‌ی دیگری وصل نمی‌شود.
- نتیجه فقط به شکل متن و log بیرون می‌آید (`outbox-export`). هیچ فایل اجرایی.
- نمونه‌ی مشتری به هیچ سرویس عمومی آپلود نمی‌شود مگر با اجازه‌ی کتبی مشتری و فقط اگر داده‌ی داخلی ندارد.
- ‏IOC در ticket و chat ‏defang.
- فقط نمونه‌های آموزشی شناخته‌شده یا نمونه‌های پرونده. هیچ نمونه‌ای از منبع ناشناس اینترنت «برای تمرین».

## 2. شروع هر پرونده

1. ‏`bash /root/L2-07-malnet.sh check` باید `0 failure(s)` بدهد. اگر نه، متوقف شو.
2. هر دو VM در وضعیت snapshot پایه (`malnet_clean_<date>`) هستند. اگر نه، `rollback`.
3. ‏`outbox-new` برای خروجی همین پرونده.
4. سقف زمان را در ticket بنویس : static و dynamic جدا.

## 3. ورود نمونه

- از host (مثلاً دانلود نمونه‌ی آموزشی) : archive رمزدار در `/root/malnet/inbox/<case>/`، بعد `mkiso` و `attach-iso 170 <label>`.
- از یک VM ‏LAN (مثلاً case vault روی SRV-LNX01، VM 130) : `inbox-new 130`، روی VM فقط archive رمزدار روی دیسک INBOX، `umount`، بعد `inbox-collect 130 <label>` و `attach-iso 170 <label>`.
- روی REMnux : `mount -o ro /dev/sr0 /mnt/inbox`، استخراج در `/cases/<case>/`، ‏`sha256sum` و مقایسه با evidence log.
- ‏REMnux به FLARE-VM با `scp`، قبل از روشن کردن FakeNet.

## 4. تحلیل

- ‏static روی REMnux (فصل بخش 3.4) : `file`، `diec`، `L2-07-pe-triage.py`، `strings -el`، `floss`، `capa`، `L2-07-unsmuggle.py`، `7z l`، `exiftool`.
- ‏dynamic روی FLARE-VM (فصل بخش 3.5) به این ترتیب : FakeNet، Procmon ‏capture بدون فیلتر، Process Explorer، اجرا با شرایط قربانی، 3 تا 5 دقیقه، توقف capture، ذخیره‌ی PML و CSV، log و PCAP ‏FakeNet.
- اگر نمونه به reboot نیاز دارد : ‏reboot داخل FLARE-VM قبل از rollback، و Autoruns قبل و بعد.
- اگر نمونه FakeNet را تشخیص می‌دهد : ‏FakeNet خاموش، ‏INetSim و DNS جعلی روی REMnux، ضبط با `tcpdump` روی REMnux.
- خلاصه با `L2-07-procmon-summary.py`، با CSV ای که فقط بر اساس Operation فیلتر شده.

## 5. پایان هر پرونده

1. خروجی‌ها روی دیسک OUTBOX در REMnux، فقط متن و log.
2. ‏`qm shutdown 170 && qm shutdown 171`.
3. ‏`outbox-export <case>` و بررسی `MANIFEST.sha256`.
4. ‏`detach-iso 170` (و 171 اگر ISO داشت).
5. ‏`rollback malnet_clean_<date>`.
6. ‏`lan-disk 130 /root/malnet/export/<case>` و انتقال به case vault روی SRV-LNX01، بعد `qm disk unlink 130 --idlist scsi8 --force 1`.
7. ‏`check` دوباره.
8. در ticket : چه اجرا شد، کجا، کی، با چه snapshot ای، چه چیزی بیرون آمد (manifest)، و rollback انجام شد.

## 6. چرخه‌ی به‌روزرسانی ابزارها

- فقط از snapshot پایه‌ای که هیچ نمونه‌ای ندیده.
- ‏`rollback` به snapshot پایه، NIC موقت روی vmbr0، به‌روزرسانی (`remnux update`؛ نصب‌کننده‌ی FLARE-VM)، NIC دوباره روی vmbr3، `check`، snapshot پایه‌ی جدید با تاریخ.
- snapshot پایه‌ی قبلی را تا اولین پرونده‌ی موفق با snapshot جدید نگه دار.
- هر به‌روزرسانی یک ردیف در as-built : تاریخ، نسخه‌ها، نام snapshot جدید.

## 7. ریسک‌های پذیرفته‌شده در lab

| ریسک | چرا پذیرفته شد | کاهش |
|---|---|---|
| ‏host ‏Proxmox دیسک ext4 ‏outbox ساخته‌شده در MAL-NET را mount می‌کند | جایگزین ساده‌تر و امن‌تری برای خروج متن نیست | ‏`ro,noexec,nosuid,nodev`، loop فقط‌خواندنی، allowlist نوع فایل، نابودی دیسک بعد از export |
| ‏FakeNet روی خود قربانی اجرا می‌شود | ساده و کافی برای بیشتر نمونه‌ها | حالت دوم با INetSim روی REMnux |
| ‏Defender روی FLARE-VM خاموش است | لازمه‌ی FLARE-VM | ‏check خودکار NIC‌ها، هیچ اتصال بیرون از vmbr3 |
| ‏snapshot روی همان storage است | ‏lab | ‏vzdump ‏VM‌های 170 و 171 فقط در وضعیت پایه، روی storage دیگر |

## 8. چک‌لیست قبل از خاموش کردن

- [ ] ‏rollback انجام شد؟
- [ ] ‏`check` ‏0 failure؟
- [ ] هیچ ISO پرونده روی VM‌ها نمانده؟
- [ ] دیسک‌های inbox، outbox و CASEOUT نابود شدند؟
- [ ] ‏`/root/malnet/inbox` و `/root/malnet/staging` این پرونده پاک شد؟ (archive اصلی در case vault است)
- [ ] ‏IOC‌ها در ticket و در CSV پرونده هستند؟

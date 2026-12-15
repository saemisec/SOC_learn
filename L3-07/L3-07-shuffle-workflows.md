# L3-07 : Shuffle workflows (build spec)

> این فایل export قابل import نیست. فرمت export ‏Shuffle 2.3 را تأیید نکرده‌ام؛ پس workflow را از روی همین spec در UI می‌سازی (بخش 3.10 فصل).
> نام action‌ها از `api.yaml` ‏Shuffle Tools 1.2.0 و app ‏`http` 1.4.0 در مخزن `Shuffle/python-apps` گرفته شده (دسامبر 2026). نام field‌های User Input را در Workflow Run Debugger خود Shuffle چک کن.
> هیچ secret ای در این فایل نیست. key‌ها در Shuffle به‌صورت authentication هر app یا در Datastore با دسترسی محدود نگه داشته می‌شوند.

## WF-L307-CONTAIN : درخواست containment با تأیید انسان

| # | node | ‏app و action | ورودی | خروجی و شرط |
|---|---|---|---|---|
| 0 | ‏Webhook | ‏trigger ‏Webhook، نام `l307-contain` | ‏POST از `custom-l307-thehive.py` با JSON درخواست | ‏URL را در `shuffle_contain_hook` می‌گذاری |
| 1 | ‏validate | ‏Shuffle Tools ‏`regex_capture_group` | ‏`$exec.agent_name` با `^(WS\d{2})$` | اگر match نشد، workflow تمام. لایه‌ی چهارم کنار سه لایه‌ی دیگر |
| 2 | ‏dedup | ‏Shuffle Tools ‏`check_cache_contains` | ‏key ‏`l307-req-$exec.case_id` | اگر هست، تمام : برای یک case فقط یک درخواست |
| 3 | ‏mark | ‏Shuffle Tools ‏`set_cache_value` | ‏key ‏`l307-req-$exec.case_id`، value ‏`$exec.request_id` | – |
| 4 | ‏approval | ‏trigger ‏User Input، گزینه‌ی Subflow به WF-L307-NOTIFY | متن پیام (پایین) | ‏continue : node 5. abort : workflow می‌ایستد |
| 5 | ‏auth | ‏http ‏POST | ‏`https://10.10.10.50:55000/security/user/authenticate?raw=true`، basic auth ‏`soar-ar` | ‏JWT ‏(اعتبار پیش‌فرض 900 ثانیه) |
| 6 | ‏active response | ‏http ‏PUT | ‏`https://10.10.10.50:55000/active-response?agents_list=$exec.agent_id`، header ‏`Authorization: Bearer $auth.body`، body پایین | ‏HTTP 200 و `failed_items` خالی |
| 7 | ‏task log | ‏http ‏POST | ‏`http://hive01.corp.internal:9000/api/v1/task/$exec.task_id/log`، header ‏Bearer ‏(key ‏soar-bot) | ‏body پایین |

### متن پیام User Input

```text
L3-07 containment request {{ $exec.request_id }}
Action   : isolate {{ $exec.agent_name }} (agent {{ $exec.agent_id }}), user {{ $exec.user }}
Evidence : Wazuh rule {{ $exec.rule_id }} level {{ $exec.rule_level }}, alert {{ $exec.wazuh_alert_id }}
Case     : #{{ $exec.case_number }}  {{ $exec.case_url }}
Expires  : {{ $exec.expires }} UTC. After that the endpoint refuses (default deny).
Rollback : {{ $exec.rollback }}
Lab test : {{ $exec.lab_test }}
Read the enrichment in the case BEFORE you approve. One answer only.
```

### body گام 6

```json
{
  "command": "l307-isolate",
  "arguments": [],
  "alert": {
    "data": {
      "l307": {
        "request_id": "$exec.request_id",
        "expires": "$exec.expires",
        "case_number": "$exec.case_number",
        "agent_name": "$exec.agent_name",
        "approved_via": "shuffle-userinput WF-L307-CONTAIN"
      }
    }
  }
}
```

- ‏`command` : نام `<command>` در ossec.conf ‏manager. اگر با `!` شروع شود، نام اسکریپت است نه نام command (مستند Wazuh API).
- ‏`alert.data` : همان چیزی است که اسکریپت روی endpoint از `parameters.alert` می‌خواند.
- گواهی API ‏Wazuh در lab ‏self-signed است. در app ‏http گزینه‌ی verify را فقط برای 10.10.10.50 خاموش کن، یا CA آن را به Shuffle بده. خاموش کردن verify برای همه‌ی مقصدها اشتباه است.

### body گام 7

```json
{ "message": "Containment request $exec.request_id APPROVED in Shuffle and sent to Wazuh at $auth.timestamp. Wazuh answer: $active_response.body. Check rule 103730 or 103731 on $exec.agent_name. Approver: write your name and reason below." }
```

## WF-L307-NOTIFY : رساندن لینک تأیید به case

| # | node | ‏app و action | ورودی | توضیح |
|---|---|---|---|---|
| 0 | ‏trigger | ‏Subflow (از User Input ‏WF-L307-CONTAIN) | ‏execution argument با لینک‌های continue و abort | نام field لینک‌ها را در Run Debugger ببین؛ مستندات چهار لینک می‌گوید : `frontend_continue`، `frontend_abort`، `API_continue`، `API_abort` |
| 1 | ‏task log | ‏http ‏POST | ‏`/api/v1/task/<task_id>/log` | متن : «برای تأیید : لینک frontend_continue. برای رد : لینک frontend_abort.» |

چرا لینک در TheHive و نه email؟
- تأییدکننده باید case و رنگ enrichment را کنار درخواست ببیند. email این را از هم جدا می‌کند.
- ‏Shuffle on-prem برای گزینه‌ی Email شاید به سرویس ابری shuffler.io تکیه کند (تأیید نشده، بند 10.4). در lab ایزوله نمی‌خواهیم داده‌ی case بیرون برود.

## kill switch

| سطح | چه چیزی را خاموش می‌کند | چطور |
|---|---|---|
| ۱ | درخواست تازه | ‏`"response_enabled": false` در `/var/ossec/etc/l307-soar.json`. ‏enrichment ادامه دارد. rule ‏103713 دلیل را نشان می‌دهد |
| ۲ | اجرای درخواست‌های در صف | ‏WF-L307-CONTAIN را در Shuffle غیرفعال کن |
| ۳ | هر active response از Shuffle | ‏`bash L3-07-wazuh-api-rbac.sh killswitch` روی wazuh |

## آزمون‌ها

| آزمون | کار | انتظار |
|---|---|---|
| مسیر کامل | ‏`L3-07-Invoke-SoarCanary.ps1` روی WS02، تأیید در کمتر از 30 دقیقه | ‏103700، 103710، 103712، بعد از تأیید 103730 و 103735 |
| ‏default deny | همان، ولی تأیید بعد از 30 دقیقه | ‏103731، بدون 103735 |
| ‏abort | کلیک abort | هیچ PUT ای به API نمی‌رود؛ در Shuffle run با وضعیت aborted |
| تکرار | دو بار continue روی یک request | یکی اجرا می‌شود، دومی 303 یا اصلاً اجرا نمی‌شود (یک جواب در User Input) |
| ‏RBAC | ‏`bash L3-07-wazuh-api-rbac.sh test` | ‏004 مجاز، 001 رد |

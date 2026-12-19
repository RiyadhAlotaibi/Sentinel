<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0F1311,55:1B3A26,100:22C9A0&height=200&section=header&text=Sentinel&fontSize=60&fontColor=C8F58A&fontAlignY=36&desc=AI-assisted%20threat%20detection%20for%20Linux%2C%20Windows%20and%20web%20logs&descSize=16&descAlignY=58" width="100%" alt="Sentinel"/>
</p>

<p align="center">
  <a href="https://github.com/RiyadhAlotaibi/sentinel/actions/workflows/tests.yml"><img src="https://github.com/RiyadhAlotaibi/sentinel/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-C8F58A?style=flat-square&labelColor=0F1311&logo=python&logoColor=C8F58A" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/FastAPI-API-C8F58A?style=flat-square&labelColor=0F1311&logo=fastapi&logoColor=C8F58A" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/scikit--learn-Isolation%20Forest-C8F58A?style=flat-square&labelColor=0F1311&logo=scikitlearn&logoColor=C8F58A" alt="scikit-learn"/>
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-C8F58A?style=flat-square&labelColor=0F1311" alt="MITRE ATT&CK"/>
  <img src="https://img.shields.io/badge/license-MIT-C8F58A?style=flat-square&labelColor=0F1311" alt="MIT license"/>
</p>

<div dir="rtl">

يقرأ Sentinel السجلات التي تكتبها خوادمك بالفعل، ويكتشف ما فيها من هجمات، ويشرح ما حدث. ويجمع بين طبقتين من الكشف:

1. **القواعد**: تكشف أنماط الهجوم المعروفة، مثل brute force، وpassword spraying، وSQL injection، وcredential dumping، والعبث بالسجلات. وكل قاعدة مرتبطة بتقنية من تقنيات MITRE ATT&CK.
2. **تعلم الآلة**: يبني ملفا سلوكيا لكل عنوان IP مصدر، وينبّه إلى أي سلوك لا يشبه شيئا آخر في السجل، حتى لو لم تنطبق عليه أي قاعدة.

النتائج متاحة من سطر الأوامر، وعبر REST API، وفي لوحة متابعة مباشرة، مع تنبيهات اختيارية إلى Telegram أو Discord.

<p align="center">
  <img src="docs/dashboard.jpg" width="90%" alt="لوحة متابعة Sentinel"/>
</p>

## المزايا

- **ثلاثة مصادر للسجلات مدعومة مباشرة:** سجلات `auth.log` و`secure` في Linux، وسجلات الوصول في Nginx وApache، وأحداث Security في Windows.
- **التعرف التلقائي على الصيغة:** أعطه أي ملف، وسيعرف نوعه بنفسه.
- **18 حالة كشف، منها 17 مرتبطة بتقنيات MITRE ATT&CK**، من الاستطلاع حتى التأثير.
- **ربط الأحداث لكشف الاختراق:** إذا نجح الدخول من عنوان IP بعد هجوم brute force منه، يعدّ Sentinel ذلك حادثة حرجة واحدة، لا حدثين منفصلين.
- **خطورة تراعي السياق:** محاولة SQL injection ردّ عليها الخادم بـ HTTP 200، أو مجلد <span dir="ltr">`.git`</span> أرسله فعلا، تأخذ خطورة أعلى من محاولة تم حجبها.
- **كشف السلوك الشاذ (anomaly detection) القابل للتفسير:** كل تنبيه يصدر عن تعلم الآلة يذكر السلوكيات التي ميّزت المصدر عن غيره.
- **لوحة متابعة مباشرة** فيها خط زمني، وتوزيع التنبيهات حسب الخطورة، وأبرز مصادر التهديد، وأدلة كل تنبيه تظهر عند توسيعه.
- **واجهة REST API** مع مفتاح API اختياري، وحدود للرفع، ومنع تكرار التنبيهات.
- **إشعارات فورية** إلى Telegram وDiscord للتنبيهات التي تتجاوز مستوى خطورة تختاره.

## البدء السريع

</div>

```bash
git clone https://github.com/RiyadhAlotaibi/sentinel.git
cd sentinel
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .

sentinel demo                    # writes sample logs with embedded attacks to ./samples
sentinel scan samples/auth.log samples/access.log samples/security.jsonl
```

<div dir="rtl">

مثال على المخرجات:

</div>

```text
Sentinel 0.1.0: 1143 events, 18 alerts

[CRITICAL] Successful login after brute force  203.0.113.45  T1078
           203.0.113.45 logged in as 'root' after 42 failed attempts. Treat this account as compromised.
[CRITICAL] Credential dumping tool  administrator  T1003
           administrator ran a suspicious command on FS01.corp.local: C:\Users\Public\m.exe "privilege::debug"
           "sekurlsa::logonpasswords" exit
[CRITICAL] Web application attack  192.0.2.77  T1190
           36 malicious requests from 192.0.2.77: Cross-site scripting, Path traversal, SQL injection.
           2 returned HTTP 2xx and need review.
[HIGH    ] Password spraying  198.51.100.23  T1110.003
           24 failed logins against 12 different accounts from 198.51.100.23.
[HIGH    ] Anomalous behavior (ML)  198.51.100.200
           198.51.100.200 behaves unlike other sources in this log: unusually high number of distinct URLs,
           unusually high request rate. Anomaly score -0.305.
```

<div dir="rtl">

ينتهي الأمر `sentinel scan` برمز الخروج `1` إذا وجد تنبيهات خطورتها عالية أو حرجة، لذا يمكنك استخدامه لإفشال مهمة CI أو فحص cron.

## لوحة المتابعة

</div>

```bash
sentinel ingest samples/*.log samples/*.jsonl --db sentinel.db
sentinel serve --db sentinel.db
```

<div dir="rtl">

افتح <http://127.0.0.1:8000> لترى لوحة المتابعة، أو <http://127.0.0.1:8000/docs> لمرجع API التفاعلي. ويمكنك أيضا رفع ملفات سجلات جديدة من لوحة المتابعة مباشرة.

<p align="center">
  <img src="docs/alerts.jpg" width="90%" alt="قائمة التنبيهات مع الأدلة"/>
</p>

## حالات الكشف

| حالة الكشف | المصدر | الخطورة | MITRE ATT&CK |
|---:|---:|:---:|:---:|
| محاولة دخول بأسلوب brute force | SSH وWindows | عالية | T1110.001 |
| هجوم password spraying | SSH وWindows | عالية | T1110.003 |
| دخول ناجح بعد هجوم brute force | SSH وWindows | حرجة | T1078 |
| هجوم على تطبيق ويب (SQLi، XSS، traversal، LFI، command injection) | الويب | عالية / حرجة | T1190 |
| user agent لأداة فحص ثغرات | الويب | متوسطة | T1595.002 |
| استكشاف المجلدات والملفات | الويب | متوسطة | T1595.003 |
| البحث عن ملفات حساسة (<span dir="ltr">`.env`</span>، <span dir="ltr">`.git`</span>، النسخ الاحتياطية) | الويب | متوسطة / عالية | T1083 |
| أداة credential dumping | Windows وLinux | حرجة | T1003 |
| حذف نسخ shadow copy | Windows | حرجة | T1490 |
| اتصال reverse shell | Windows وLinux | حرجة | T1059.004 |
| أوامر PowerShell مرمّزة أو مخفية | Windows | عالية | T1059.001 |
| تنزيل ملفات من مصدر بعيد (`certutil`، `curl \| sh`) | Windows وLinux | عالية | T1105 |
| تنفيذ بالوكالة عبر ملف تنفيذي موقّع (signed binary proxy execution) | Windows | عالية | T1218 |
| إنشاء حساب محلي | Windows وLinux | متوسطة | T1136.001 |
| إضافة حساب إلى مجموعة مسؤولين | Windows | عالية | T1098 |
| مسح سجل Security | Windows | حرجة | T1070.001 |
| فتح shell بصلاحيات root عبر sudo | Linux | منخفضة | T1548.003 |
| سلوك شاذ (تعلم الآلة) | جميع المصادر | متوسطة / عالية | |

## كيف يعمل كشف السلوك الشاذ

يبني Sentinel لكل عنوان IP مصدر ملفا سلوكيا من ثماني خصائص: عدد الطلبات، ومعدل الطلبات، ونسبة فشل تسجيل الدخول، ونسبة أخطاء HTTP، وعدد الحسابات التي جرّبها، وعدد عناوين URL المختلفة، وعدد قيم user agent المختلفة، والنشاط الليلي. ثم يحوّل قيم هذه الملفات إلى مقياس لوغاريتمي، ويوحّد مقاييسها، ويقيّمها بنموذج [Isolation Forest](https://scikit-learn.org/stable/modules/outlier_detection.html#isolation-forest).

لا يرفع Sentinel تنبيها عن عنوان IP إلا إذا تجاوزت درجته هامشا ثابتا، فلا يفرض النموذج حصة من التنبيهات على سجلات نظيفة. ويذكر التنبيه الخاصيتين الأكثر انحرافا، فيتحول الأمر من مجرد "النموذج يقول ذلك" إلى شيء يستطيع المحلل التحقق منه. ويتخطى النموذج العناوين التي سبق أن كشفتها قاعدة، حتى لا تظهر الحادثة نفسها مرتين.

في بيانات العرض التجريبي، يلتقط النموذج برنامج scraper يسحب 260 صفحة منتجات في ثلاث دقائق عند الساعة 1 بعد منتصف الليل. ولا تنطبق عليه أي قاعدة: فكل طلب سليم، ويعود بـ HTTP 200.

## البنية

</div>

```text
                 +-------------------+
  log files ---> |  parsers (auto)   |  auth.log, access.log, Windows JSON
                 +---------+---------+
                           | normalized events
                 +---------v---------+
                 |  detection engine |  rules (MITRE mapped) + Isolation Forest
                 +---------+---------+
                           | alerts
          +----------------+----------------+
          v                v                v
     CLI output      SQLite storage    Telegram / Discord
                           |
                    FastAPI REST API
                           |
                    Live dashboard
```

```text
sentinel/
  parsers/       linux_auth.py, web_access.py, windows_events.py
  detection/     rules.py, anomaly.py
  api.py         REST API and dashboard server
  storage.py     SQLite persistence with alert de-duplication
  notify.py      Telegram and Discord notifications
  cli.py         scan, ingest, serve, demo
  demo.py        realistic sample logs with embedded attacks
  static/        dashboard (single page, no build step)
tests/           parsers, rules, anomaly model, API
```

<div dir="rtl">

## واجهة REST API

| الطريقة | المسار | الوصف |
|---:|---:|---:|
| `POST` | <span dir="ltr">`/api/ingest`</span> | رفع ملف سجل (بصيغة multipart في الحقل `file`، والحقلان `fmt` و`use_ml` اختياريان) |
| `GET` | <span dir="ltr">`/api/alerts`</span> | قائمة التنبيهات، ويمكن تصفيتها بـ `?severity=critical` |
| `GET` | <span dir="ltr">`/api/alerts/{id}`</span> | تفاصيل التنبيه مع الأدلة |
| `GET` | <span dir="ltr">`/api/events`</span> | أحدث الأحداث، ويمكن تصفيتها بـ <span dir="ltr">`?source=web&ip=...`</span> |
| `GET` | <span dir="ltr">`/api/stats`</span> | الإجماليات، والتوزيع حسب الخطورة، والخط الزمني، وأبرز المصادر |
| `GET` | <span dir="ltr">`/api/health`</span> | فحص سلامة الخدمة |

</div>

```bash
curl -F "file=@/var/log/auth.log" -H "X-API-Key: $SENTINEL_API_KEY" http://127.0.0.1:8000/api/ingest
```

<div dir="rtl">

## الإعدادات

| المتغير | الغرض |
|---:|---:|
| `SENTINEL_DB` | مسار قاعدة بيانات SQLite (الافتراضي `sentinel.db`) |
| `SENTINEL_API_KEY` | يشترط وجود هذا المفتاح في ترويسة `X-API-Key` عند الرفع |
| `SENTINEL_TELEGRAM_TOKEN`، `SENTINEL_TELEGRAM_CHAT_ID` | إرسال التنبيهات إلى محادثة في Telegram |
| `SENTINEL_DISCORD_WEBHOOK` | إرسال التنبيهات إلى قناة في Discord |
| `SENTINEL_NOTIFY_MIN_SEVERITY` | أدنى مستوى خطورة يرسل عنده إشعار (الافتراضي `high`) |

## جمع أحداث Windows

شغّل ما يلي في PowerShell بصلاحيات المسؤول لتصدير أحدث أحداث Security بالصيغة التي يقرؤها Sentinel:

</div>

```powershell
Get-WinEvent -LogName Security -MaxEvents 5000 | ForEach-Object {
  $x = [xml]$_.ToXml(); $d = @{}
  $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{ TimeCreated = $_.TimeCreated.ToString('o'); Id = $_.Id; Computer = $_.MachineName; Data = $d } |
    ConvertTo-Json -Compress
} | Out-File security.jsonl -Encoding utf8
```

<div dir="rtl">

لا تظهر أسطر أوامر العمليات (الحدث 4688) في السجل إلا إذا كان الإعداد "Include command line in process creation events" مفعّلا في Group Policy.

## تشغيل الاختبارات

</div>

```bash
pip install -e ".[dev]"
pytest
```

<div dir="rtl">

## خارطة الطريق

- متابعة السجلات مباشرة أثناء كتابتها، واستقبالها عبر syslog
- دعم Sysmon، ودعم auditd في Linux
- إثراء عناوين IP المصدر ببيانات GeoIP واستخبارات التهديدات
- ملخصات للحوادث وplaybooks للاستجابة يكتبها LLM
- التخزين في PostgreSQL، وصورة Docker

## الاستخدام المسؤول

إن Sentinel أداة دفاعية. شغّله على سجلات الأنظمة التي تملكها أو المصرّح لك بمراقبتها. وتستخدم البيانات التجريبية نطاقات عناوين IP المخصصة للتوثيق في RFC 5737، فلا تشير إلى أجهزة حقيقية.

## المؤلف

من تطوير **Riyadh Alotaibi**، خبير تقنية معلومات ومتخصص في الذكاء الاصطناعي ومهندس قواعد بيانات، مقيم في الرياض بالمملكة العربية السعودية.

[![GitHub](https://img.shields.io/badge/GitHub-RiyadhAlotaibi-C8F58A?style=flat-square&labelColor=0F1311&logo=github&logoColor=C8F58A)](https://github.com/RiyadhAlotaibi)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Riyadh%20Alotaibi-C8F58A?style=flat-square&labelColor=0F1311&logo=linkedin&logoColor=C8F58A)](https://www.linkedin.com/in/RiyadhAlotaibi/)

إذا استخدمت Sentinel في عملك أو بنيت عليه، فاحتفظ من فضلك بإشعار حقوق النشر واذكر المؤلف الأصلي.

## الترخيص

حقوق النشر: Copyright (c) 2026 Riyadh Alotaibi. والمشروع منشور بموجب [MIT License](LICENSE).

</div>

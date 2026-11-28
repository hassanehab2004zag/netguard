# NetGuard - نتجارد

[English README](README.md)

أداة مفتوحة المصدر للنسخ الاحتياطي لإعدادات أجهزة الشبكة، وفحص الامتثال الأمني،
وكشف التغييرات (drift). بتدعم Cisco IOS/NX-OS وMikroTik وJuniper وFortinet.

## المميزات

- سحب الكونفيج عن طريق SSH (Netmiko، وNAPALM كاختيار إضافي)
- تخزين الكونفيج في Git repo محلي: commit لكل تغيير بالوقت والفرق
- قواعد امتثال في ملفات YAML (أكتر من 30 قاعدة مبنية على CIS) - تضيف قاعدة من غير كود
- نتيجة لكل جهاز ونتيجة كلية، متوزونة حسب خطورة القاعدة
- تقرير HTML نضيف ومتجاوب مع الموبايل، عربي/إنجليزي، وفيه الإصلاح لكل مشكلة
- تنبيهات على تليجرام وسلاك وإيميل أول ما الكونفيج يتغير
- إصلاح تلقائي بـ dry-run وموافقة وrollback تلقائي لو حاجة فشلت
- شرح بالذكاء الاصطناعي (Claude) اختياري - مفيش كونفيج أو IPs أو أسرار بتخرج أبدًا
- لوحة تحكم ويب (FastAPI + SQLite) عربي/إنجليزي فيها تاريخ النتائج وسجل التغييرات

## التشغيل السريع

```bash
git clone https://github.com/hassanehab2004zag/netguard && cd netguard
python -m venv .venv && source .venv/bin/activate
pip install -e .

cp inventory/devices.yaml.example inventory/devices.yaml   # عدّل الأجهزة
cp .env.example .env                                       # حط البيانات

netguard backup                  # سحب الكونفيج وتسجيل التغييرات
netguard audit --format html -o report.html
netguard diff core-rtr-01 --since 2026-11-01
netguard watch --interval 30m    # مراقبة مستمرة + تنبيهات
netguard fix core-rtr-01                  # تجربة إصلاح (dry-run)
netguard fix core-rtr-01 --apply --force  # تنفيذ فعلي (الخطير بيسأل الأول)
netguard explain --lang ar                # شرح بالعربي بالذكاء الاصطناعي
netguard serve --port 8000                # لوحة التحكم
```

بالدوكر:

```bash
docker compose up -d
```

معندكش أجهزة للتجربة؟ شوف [docs/containerlab](docs/containerlab/README.md) -
لاب افتراضي مجاني براوترين MikroTik.

## الإعدادات

مفيش ولا سر بيتكتب في الكود أو الـ inventory أو Git. كل جهاز بيشاور على
متغيرات البيئة اللي فيها بيانات الدخول:

| المتغير | الغرض |
| --- | --- |
| `NETGUARD_USERNAME` / `NETGUARD_PASSWORD` | بيانات دخول الأجهزة |
| `NETGUARD_ENABLE` | كلمة enable لسيسكو (اختياري) |
| `NETGUARD_TELEGRAM_BOT_TOKEN` / `NETGUARD_TELEGRAM_CHAT_ID` | تنبيهات تليجرام |
| `NETGUARD_SLACK_WEBHOOK_URL` | تنبيهات سلاك |
| `NETGUARD_SMTP_HOST` / `NETGUARD_SMTP_USER` / ... | تنبيهات الإيميل |
| `ANTHROPIC_API_KEY` | الشرح بالذكاء الاصطناعي (اختياري) |
| `NETGUARD_WEB_USERNAME` / `NETGUARD_WEB_PASSWORD` | دخول لوحة التحكم |

## قواعد الامتثال

القواعد في `rules/*.yaml`، ملف لكل vendor. كل قاعدة فيها: id وعنوان (إنجليزي
وعربي) وخطورة (low/medium/high/critical) وvendor ونوع المطابقة
(`regex_present` / `regex_absent` / `contains_block`) ونص الإصلاح بالعربي
والإنجليزي. إضافة قاعدة جديدة مش محتاجة كود - شوف
[CONTRIBUTING.md](CONTRIBUTING.md).

## ملاحظة الخصوصية (الشرح بالذكاء الاصطناعي)

أمر `netguard explain` بيبعت بس بيانات القواعد الواقعة (id والعنوان والخطورة
والإصلاح) لـ Claude API. أسماء الأجهزة بتتخفى (device-1 وdevice-2 ...) قبل
الإرسال. الكونفيج الخام وعناوين IP وأسماء الأجهزة والأسرار مبتخرجش من جهازك
أبدًا. ولو مفيش `ANTHROPIC_API_KEY` الميزة بتتخطى من غير مشاكل. الردود
بتتخزن مؤقتًا ببصمة المحتوى عشان ماتدفعش تكلفة مرتين.

## الإصلاح التلقائي

`netguard fix` بيعمل dry-run افتراضيًا. مع `--apply` بياخد backup متسجل في
Git الأول، وبعدين بيطبق أوامر الإصلاح، وبيتحقق إن الجهاز لسه شغال والقاعدة
عدت، ولو أي حاجة فشلت بيرجع rollback تلقائي. القواعد المتعلّمة `safe` بس هي
اللي بتتنفذ مباشرة؛ الخطيرة محتاجة `--force` وتأكيد (أو موافقة بزرار Approve
على تليجرام بـ `--telegram-approval`). كل إجراء بيتسجل في
`data/audit_log.jsonl` بمين وامتى وإيه والنتيجة.

## الرخصة

MIT

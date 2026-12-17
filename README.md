# موقع حضور كلية تقنية الحاسوب - غوط الشعال
## 1) قاعدة البيانات (Neon)
أنشئ حساباً في neon.com ثم مشروعاً جديداً، وانسخ رابط الاتصال (postgresql://...).
## 2) GitHub
أنشئ مستودعاً (يفضل Private) وارفع: index.php و logo.jpg و Dockerfile و README.md
## 3) Render
New ثم Web Service، اختر المستودع، Language: Docker، Instance Type: Free.
أضف متغيرين في Environment:
- DATABASE_URL = رابط Neon
- SETUP_KEY = رمز سري طويل من اختيارك
ثم اضغط Deploy.
## 4) أول تشغيل
افتح رابط الموقع فوراً وأنشئ حساب العميد بالرمز السري.

لا ترفع رابط قاعدة البيانات أو الرمز السري إلى GitHub.

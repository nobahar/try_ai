# MaiPDF Clone — تحلیل (Analysis)

تاریخ: 2026-12-02
منابع بررسی‌شده:
- https://maipdf.com/ (وب‌سایت، صفحه فرود تک‌فایل HTML)
- مخزن GitHub `mythenigma/maipdf` (README + index.html + پوشه downloads شامل نصب‌کننده‌های ویندوز/اندروید/مک + SHA256SUMS)

## ۱) محصول اصلی چیست؟
MaiPDF یک سرویس محافظت از PDF با دو حالت است:

### الف) Online Sharing (اشتراک آنلاین کنترل‌شده)
- آپلود PDF روی سرور → تولید لینک و QR کد
- قوانین: تاریخ انقضا (expiry)، سقف تعداد باز شدن (open limit)
- واترمارک داینامیک (ایمیل/IP کاربر در هر صفحه)
- ردیابی مطالعه (read tracking): چند بار باز شده، چه زمانی
- مرکز کنترل (control center): تغییر مجوزها و جایگزینی فایل پس از انتشار

### ب) App DRM (اپلیکیشن محافظت‌شده)
- رمزنگاری محلی PDF به بسته `.maipdf` (بدون آپلود اجباری محتوای خام)
- باز کردن فقط با اپ اختصاصی (ویندوز/اندروید/iOS/macOS)
- مجوز آنلاین (online authorization) + امکان pause/revoke حتی بعد از ارسال فایل
- محدودیت‌ها: انقضا، سقف باز شدن، سقف تعداد دستگاه، قوانین مخاطب (recipient)
- ضد اسکرین‌شات / ضبط صفحه در پلتفرم‌های پشتیبانی‌شده
- تشخیص Mirroring و «کد ردیاب» (trace code) روی هر صفحه
- حالت مهمان (guest) مگر فرستنده Sign-in الزامی کرده باشد
- نکته امنیتی خود سایت: عکس‌گرفتن از صفحه با دستگاه دیگر قابل جلوگیری نیست؛ trace code نشت را به لایسنس/دستگاه/رویداد باز شدن گره می‌زند.

## ۲) معماری مشهود از وب‌سایت/ریپو
- وب‌سایت: landing page تک‌فایل (HTML/CSS) + مسیر `/downloads/*` برای نصب‌کننده‌ها + `SHA256SUMS.txt`
- دامنه جدا برای DRM: drm.maipdf.com (سرور مجوزها/لایسنس)
- مدل توزیع: نسخه‌های قابل دانلود مستقیم + فروشگاه‌ها

## ۳) تصمیمات فنی کلون (این مخزن)
| جزء | تکنولوژی | دلیل |
|---|---|---|
| سرور | Python FastAPI + SQLite | سبک، قابل استقرار با docker، همان نقش drm server |
| رمزنگاری | AES-256-GCM (cryptography) | بسته `.maipdf` با DEK کپی‌شده با RSA-2048-OAEP |
| وب‌کلاینت (Online Sharing) | HTML/CSS/JS (ساده، RTL فارسی) | مشابه خود maipdf که landing ساده است |
| دسکتاپ ویندوز | Electron (Chromium) | اشتراک کد UI با وب؛ PDF.js رندر؛ FLAG_SECURE معادل غیرفعال‌سازی capture در Chromium سخت است اما watermark+trace پیاده می‌شود |
| اندروید | Kotlin native WebView host | FLAG_SECURE واقعی (ضد اسکرین‌شات/recents)، same shared renderer package با Electron |
| بروزرسانی | delta update: manifest JSON + patch فایل‌هایasar/app با sha256 | طبق خواسته: فقط تغییرات ارسال شود |

### ساختار بسته `.maipdf`
```
magic "MAIP" | version u8
header_len u32
header JSON (zstd/json): {
  file_id, title, alg:"AES-256-GCM", keywrap:"RSA-OAEP-2048",
  wrapped_key(b64), nonce(b64), policy{expires_at,max_opens,max_devices,
  require_login,allow_screenshot,watermark,trace}, issuer_pubkey_pem
}
payload: ciphertext || tag
signature: Ed25519/RSA over header+payload (اختیاری v2)
```
- کلید محتوا (DEK) تصادفی؛ با public-key سرور wrap می‌شود.
- هنگام authorize، سرور پس از بررسی policy، DEK unwrap‌شده را فقط به دستگاه مجاز می‌دهد.
- شمارش opens و device binding سمت سرور نگه داشته می‌شود (offline grace کوتاه با cache).

## ۴) API سرور (خلاصه)
- `POST /api/auth/register|login` → JWT
- `POST /api/keys/device` → ثبت public key دستگاه
- `POST /api/shares` (multipart pdf + policy) → share link + qr
- `GET /view/{share_id}` → پخش PDF با واترمارک/شمارش (online sharing)
- `POST /api/drm/packages` → ثبت متادیتای بسته .maipdf
- `POST /api/drm/authorize` {file_id, device_id, token} → allowed? + wrapped DEK (با کلید دستگاه) یا grant
- `POST /api/drm/open-event` → لاگ باز شدن
- `POST /api/files/{id}/revoke|pause|resume`, `PATCH policy`, `PUT replace`
- `GET /api/updates/manifest?platform=&current=` → نسخه‌ها + لیست patch (delta)
- `GET /api/updates/file/{hash}` → دانلود قطعه تغییرکرده

## ۵) قابلیت‌های پوشش‌داده‌شده در این پیاده‌سازی
✅ آپلود PDF، لینک + QR، expiry، open-limit، واترمارک داینامیک، read-tracking، control center (تغییر policy/replace/revoke)
✅ بسته .maipdf رمزنگاری‌شده، authorize آنلاین، device-limit، max-opens، revoke/pause، trace-code هر صفحه، guest mode
✅ ضداسکرین‌شات واقعی در اندروید (FLAG_SECURE)؛ در ویندوز: تلاش برای non-capturable surface + watermark پیش‌گیرانه
✅ اپ ویندوز (Electron NSIS installer) و اندروید (APK) قابل دانلود از مسیر `/downloads` سرور + SHA256SUMS
✅ Delta updater با manifest و hash-only-changed files

## ۶) محدودیت‌های آگاهانه
- iOS/macOS در این تحویل build نشده (زیرا Xcode/macOS لازم است) — کد Android+iOS-compatible renderer مشترک است.
- ضد اسکرین‌شات در ویندوز در حد Chromium محدود است؛ سند در docs/04 ذکر شده.
- تست end-to-end با ابزار CI واقعی (Android SDK) در محیط build این مخزن انجام شده تا حد ممکن؛ مراحل release در docs/05 آمده.

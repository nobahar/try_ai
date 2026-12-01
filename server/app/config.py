"""
config.py — تنظیمات مرکزی سرور MaiPDF
=====================================
همه مقادیر از متغیرهای محیطی خوانده می‌شوند تا استقرار در docker/production ساده باشد.
(README سرور: docs/03-SERVER-INSTALL.md)
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # .../server
DATA_DIR = Path(os.environ.get("MAIPDF_DATA", BASE_DIR / "data"))
UPLOAD_DIR = DATA_DIR / "uploads"        # PDF های خام اشتراک آنلاین
PKG_DIR    = DATA_DIR / "packages"       # بسته‌های .maipdf (متادیتا + cipher برای mirror اختیاری)
DL_DIR     = DATA_DIR / "downloads"      # نصب‌کننده‌های قابل دانلود اپ‌ها
PATCH_DIR  = DATA_DIR / "updates"        # قطعه‌های delta update
KEYS_DIR   = DATA_DIR / "keys"           # کلیدهای RSA سرور

for d in (DATA_DIR, UPLOAD_DIR, PKG_DIR, DL_DIR, PATCH_DIR, KEYS_DIR):
    d.mkdir(parents=True, exist_ok=True)

DB_PATH        = DATA_DIR / "maipdf.db"
SECRET_KEY     = os.environ.get("MAIPDF_SECRET", "dev-secret-change-me")
JWT_TTL_HOURS  = int(os.environ.get("MAIPDF_JWT_TTL_HOURS", "72"))
MAX_UPLOAD_MB  = int(os.environ.get("MAIPDF_MAX_UPLOAD_MB", "100"))
PUBLIC_BASE    = os.environ.get("MAIPDF_PUBLIC_BASE", "http://localhost:8000")
OFFLINE_GRACE_SECONDS = int(os.environ.get("MAIPDF_OFFLINE_GRACE", "86400"))  # مهلت اعتبار cache آفلاین اپ

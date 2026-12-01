"""
db.py — لایه پایگاه‌داده SQLite سرور MaiPDF
===========================================
جدول‌ها:
 users      : حساب‌های فرستنده/خواننده
 devices    : دستگاه‌های ثبت‌شده اپ (public key برای unwrap کلید محتوا)
 shares     : اشتراک آنلاین (لینک/QR) با policy و شمارش بازدید
 share_events : لاگ باز شدن اشتراک (read tracking)
 drm_files  : متادیتای بسته‌های .maipdf + policy DRM
 licenses   : اتصال drm_file -> device (سقف دستگاه، شمارش opens، وضعیت)
 events     : رویدادهای DRM (authorize/open/revoke)
 update_versions / update_files : سیستم بروزرسانی دلتا

طراحی: بدون ORM، stdlib sqlite3، WAL. کلیدها/توکن‌ها hash می‌شوند.
"""
import hashlib
import hmac
import secrets
import sqlite3
import time
from typing import Optional

from .config import DB_PATH, SECRET_KEY

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY,                -- uuid ساخت‌شده توسط اپ
  user_id INTEGER,                    -- nullable برای حالت guest
  name TEXT, platform TEXT,
  pubkey_pem TEXT NOT NULL,           -- RSA-2048 عمومی دستگاه
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS shares(
  id TEXT PRIMARY KEY,
  owner_id INTEGER NOT NULL,
  title TEXT, filename TEXT, path TEXT, size INTEGER, pages INTEGER,
  watermark INTEGER DEFAULT 1,
  expires_at REAL, max_opens INTEGER,
  require_login INTEGER DEFAULT 0,
  status TEXT DEFAULT 'active',       -- active|paused|revoked
  created REAL NOT NULL, opens INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS share_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT NOT NULL, ts REAL NOT NULL, ip TEXT, ua TEXT, viewer TEXT
);
CREATE TABLE IF NOT EXISTS drm_files(
  id TEXT PRIMARY KEY,
  owner_id INTEGER NOT NULL,
  title TEXT, magic TEXT, pkg_sha256 TEXT,
  alg TEXT, keywrap TEXT,
  dek_b64 TEXT,                       -- DEK رمزنگاری‌شده با کلید سرور (برای re-wrap به دستگاه)
  nonce_b64 TEXT,                     -- nonce پوشش DEK سمت سرور (AES-GCM با master key)
  policy TEXT NOT NULL,               -- JSON
  status TEXT DEFAULT 'active',
  created REAL NOT NULL, opens INTEGER DEFAULT 0, recipients TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS licenses(
  file_id TEXT NOT NULL, device_id TEXT NOT NULL,
  first_seen REAL NOT NULL, opens INTEGER DEFAULT 0, last_open REAL,
  status TEXT DEFAULT 'active',
  PRIMARY KEY(file_id, device_id)
);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL, ref TEXT, device_id TEXT, ts REAL NOT NULL, meta TEXT
);
CREATE TABLE IF NOT EXISTS update_versions(
  platform TEXT NOT NULL, version TEXT NOT NULL, channel TEXT DEFAULT 'stable',
  notes TEXT DEFAULT '', mandatory INTEGER DEFAULT 0, min_version TEXT DEFAULT '0.0.0',
  released REAL NOT NULL, full_url TEXT DEFAULT '', full_sha256 TEXT DEFAULT '',
  PRIMARY KEY(platform, version)
);
CREATE TABLE IF NOT EXISTS update_files(
  platform TEXT NOT NULL, from_version TEXT NOT NULL, to_version TEXT NOT NULL,
  rel_path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  op TEXT NOT NULL                    -- add|modify|delete
);
CREATE INDEX IF NOT EXISTS idx_ev_share ON share_events(share_id);
CREATE INDEX IF NOT EXISTS idx_ev_ref ON events(ref);
"""


def conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL;")
    return c


def init_db():
    with conn() as c:
        c.executescript(SCHEMA)


# ---------- helpers ----------
def now() -> float:
    return time.time()


def new_id(n: int = 10) -> str:
    return secrets.token_urlsafe(n)[:n]


def hash_pw(pw: str) -> str:
    salt = secrets.token_hex(8)
    h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
    return f"{salt}${h}"


def verify_pw(pw: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$")
        g = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
        return hmac.compare_digest(g, h)
    except Exception:
        return False


def make_session(user_id: int, ttl_hours: int) -> str:
    tok = secrets.token_urlsafe(32)
    with conn() as c:
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, user_id, now() + ttl_hours * 3600))
    return tok


def session_user(token: str) -> Optional[int]:
    with conn() as c:
        r = c.execute("SELECT user_id,expires FROM sessions WHERE token=?", (token,)).fetchone()
    if r and r["expires"] > now():
        return r["user_id"]
    return None


def sign_token(payload: str) -> str:
    """امضای HMAC برای grant های DRM (بدون JWT library)."""
    mac = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{mac}"


def check_token(tok: str) -> Optional[str]:
    try:
        payload, mac = tok.rsplit(".", 1)
    except ValueError:
        return None
    exp = payload.split(":")[-1]
    try:
        if float(exp) < now():
            return None
    except ValueError:
        return None
    want = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return payload if hmac.compare_digest(mac, want) else None


def log_event(kind: str, ref: str = "", device_id: str = "", meta: str = ""):
    with conn() as c:
        c.execute("INSERT INTO events(kind,ref,device_id,ts,meta) VALUES(?,?,?,?,?)",
                  (kind, ref, device_id, now(), meta))

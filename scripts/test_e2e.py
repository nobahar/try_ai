#!/usr/bin/env python3
"""
test_e2e.py — تست سرتاسری سرور MaiPDF (بدون وابستگی به اپ‌ها)
==============================================================
سناریو:
 1) ثبت‌نام/ورود
 2) ساخت PDF نمونه → اشتراک آنلاین → بررسی /view و شمارش open → pause/revoke
 3) ساخت بسته .maipdf (با crypto مشترک) → publish (metadata-only) →
    ثبت دستگاه (RSA) → authorize → unwrap با کلید خصوصی دستگاه →
    رمزگشایی PDF → سپس revoke و رد شدن authorize بعدی
 4) انتشار نسخه + manifest دلتا → دانلود فقط فایل تغییریافته
اجرا:  cd server && python3 ../scripts/test_e2e.py   (سرور باید روشن باشد)
"""
import json
import os
import sys
import urllib.request
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
BASE = os.environ.get("MAIPDF_TEST_BASE", "http://127.0.0.1:8123")

from app.crypto import build_maipdf, parse_maipdf          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa, padding   # noqa: E402
from cryptography.hazmat.primitives import serialization, hashes     # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM       # noqa: E402


def req(path, data=None, headers=None, method=None, raw=False):
    """helper ساده HTTP با فرم urlencoded یا JSON."""
    h = dict(headers or {})
    body = None
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
    elif isinstance(data, bytes):
        body = data
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method or ("POST" if body else "GET"))
    try:
        with urllib.request.urlopen(r) as resp:
            d = resp.read()
            if raw or "json" not in resp.headers.get("content-type", ""):
                return resp.status, d
            try:
                return resp.status, json.loads(d) if d else {}
            except json.JSONDecodeError:
                return resp.status, d
    except urllib.error.HTTPError as e:
        d = e.read()
        try:
            return e.code, json.loads(d)
        except Exception:
            return e.code, {"detail": d[:200].decode(errors="replace")}


def multipart(fname, field, blob, extra=None):
    """ساخت بدنه multipart/form-data دستی (برای آپلود فایل)."""
    b = "----maipdfboundary123"
    out = b""
    for k, v in (extra or {}).items():
        out += f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    out += f"--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
    out += blob + f"\r\n--{b}--\r\n".encode()
    return out, {"Content-Type": f"multipart/form-data; boundary={b}"}


# حداقل PDF معتبر (تک‌صفحه)
MINI_PDF = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
            b"trailer<</Root 1 0 R/Size 4>>\n%%EOF")

ok = fail = 0
def check(name, cond):
    """ثبت نتیجه؛ cond را به bool تبدیل می‌کند (some checks return truthy str)."""
    global ok, fail
    cond = bool(cond)
    print(("PASS " if cond else "FAIL ") + name)
    ok += int(cond); fail += int(not cond)


# ---------- 1) auth ----------
st, j = req("/api/auth/register", {"email": "a@b.co", "password": "secret12"})
check("register", st in (200, 409))
if st == 409:
    st, j = req("/api/auth/login", {"email": "a@b.co", "password": "secret12"})
check("login", st == 200 and "token" in j)
tok = j["token"]
AUTH = {"Authorization": "Bearer " + tok}

# ---------- 2) online share ----------
body, h = multipart("t.pdf", "file", MINI_PDF, {"title": "تست", "expires_days": "1", "max_opens": "2", "watermark": "1"})
st, j = req("/api/shares", body, {**AUTH, **h})
check("create share", st == 200 and j.get("share_id"))
sid = j["share_id"]
st, _ = req(f"/view/{sid}")
check("view share renders", st == 200)
st, _ = req(f"/view/{sid}")
st, _ = req(f"/view/{sid}")   # سومین بازدید => سقف ۲ رد می‌شود
check("open limit enforced", st == 403)
st, j = req(f"/api/shares/{sid}/stats", headers=AUTH)
check("read tracking counts", j.get("opens", 0) >= 2)
st, j = req(f"/api/shares/{sid}", {"status": "revoked"}, {**AUTH, "Content-Type": "application/json"}, method="PATCH") if False else req(f"/api/shares/{sid}", json.dumps({"status": "revoked"}).encode(), {**AUTH, "Content-Type": "application/json"}, method="PATCH")
check("revoke share", st == 200)
st, _ = req(f"/view/{sid}")
check("revoked blocked", st == 403)

# ---------- 3) DRM package ----------
pol = {"expires_at": "", "max_opens": 5, "max_devices": 2, "watermark": True,
       "allow_screenshot": False, "recipients": ""}
pkg, fid = build_maipdf("F" + "x" * 9, "قرارداد محرمانه", MINI_PDF, pol)
hdr, ct = parse_maipdf(pkg)
check("package roundtrip", hdr["file_id"] == fid and len(ct) > 0)

meta = dict(hdr); meta["magic"] = "MAIP"
body, h = multipart("hdr.json", "file", json.dumps(meta).encode(), {"policy": json.dumps(pol), "title": "قرارداد"})
st, j = req("/api/drm/packages", body, {**AUTH, **h})
check("publish metadata-only", st == 200 and j.get("file_id") == fid)

# دستگاه تست: RSA محلی + register
dev = rsa.generate_private_key(65537, 2048)
pub_pem = dev.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
st, j = req("/api/devices/register", {"device_id": "dev-test-1", "pubkey_pem": pub_pem,
                                      "name": "pytest", "platform": "linux"}, AUTH)
check("device register", st == 200)

import base64
st, j = req("/api/drm/authorize", {"device_id": "dev-test-1", "file_id": fid})
check("authorize grants key", st == 200 and "wrapped_dek" in j)
dek = dev.decrypt(base64.b64decode(j["wrapped_dek"]), padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)) if st == 200 else None
pdf_back = AESGCM(dek).decrypt(base64.b64decode(hdr["content_nonce"]), ct, fid.encode()) if dek else None
check("client decrypts original pdf", pdf_back == MINI_PDF)

st, j = req(f"/api/drm/{fid}/revoke", b"", AUTH, method="POST")
check("drm revoke", st == 200)
st, _ = req("/api/drm/authorize", {"device_id": "dev-test-1", "file_id": fid})
check("revoted file denied", st == 403)

# ---------- 4) delta update ----------
os.makedirs("../server/data/updates", exist_ok=True)
blob = b"console.log('renderer v1.0.1');"
sha = __import__("hashlib").sha256(blob).hexdigest()
Path("../server/data/updates/" + sha).write_bytes(blob)
import sqlite3
dbp = Path("../server/data/maipdf.db")
c = sqlite3.connect(dbp)
c.execute("INSERT OR REPLACE INTO update_versions VALUES('win','1.0.1','stable','fix',0,'1.0.0',?, '/downloads/x.exe','ab')", (__import__("time").time(),))
c.execute("INSERT OR REPLACE INTO update_files VALUES('win','1.0.0','1.0.1','app/renderer.js',?,?, 'modify')", (sha, len(blob)))
c.commit(); c.close()
st, j = req("/api/updates/manifest?platform=win&current=1.0.0")
check("delta manifest", st == 200 and j.get("mode") == "delta" and j["files"][0]["sha256"] == sha)
st, d = req(f"/api/updates/file/{sha}", raw=True)
check("delta blob download", st == 200 and d == blob)
st, j = req("/api/updates/manifest?platform=win&current=1.0.1")
check("no update when latest", st == 200 and not j.get("update_available"))

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)

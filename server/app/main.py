"""
main.py — سرور MaiPDF (FastAPI)
===============================
سه نقش در یک سرویس (قابل تفکیک با reverse-proxy):
 1) وب‌سایت/لندینگ + وب‌اپ اشتراک آنلاین (static از ../web)
 2) API اشتراک آنلاین: آپلود، لینک/QR، واترمارک، expiry/open-limit، tracking، control center
 3) API DRM: ثبت بسته .maipdf، authorize (دهی کلید به دستگاه مجاز)، revoke/pause، device limits
 4) توزیع نسخه‌ها (/downloads) و بروزرسانی دلتا (/api/updates/*)

اجرای توسعه : uvicorn app.main:app --port 8000
استقرار    : docs/03-SERVER-INSTALL.md
"""
import hashlib
import io
import json
import math
import os
import qrcode  # pip install qrcode[pil]
import secrets
import time
from pathlib import Path
from typing import Optional

from fastapi import (FastAPI, Form, HTTPException, Request, UploadFile, File, Depends)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pypdf import PdfReader, PdfWriter

from . import db
from .config import (UPLOAD_DIR, PKG_DIR, DL_DIR, PATCH_DIR, PUBLIC_BASE,
                     JWT_TTL_HOURS, MAX_UPLOAD_MB)
from .crypto import (ensure_server_keys, server_public_pem, encrypt_dek, decrypt_dek,
                     unwrap_server_wrapped_dek, wrap_for_device, build_maipdf, parse_maipdf)

app = FastAPI(title="MaiPDF Server", version="1.0.0")
db.init_db()
ensure_server_keys()

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


# ---------------- helpers ----------------
def auth_required(request: Request) -> int:
    """احراز هویت با هدر Authorization: Bearer <session token>."""
    h = request.headers.get("authorization", "")
    tok = h[7:] if h.startswith("Bearer ") else request.query_params.get("t", "")
    uid = db.session_user(tok) if tok else None
    if not uid:
        raise HTTPException(401, "login required")
    return uid


def qr_png_b64(text: str) -> str:
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    import base64
    return base64.b64encode(buf.getvalue()).decode()


def pdf_page_count(data: bytes) -> int:
    try:
        return len(PdfReader(io.BytesIO(data)).pages)
    except Exception:
        return 0


# ============================================================
# 1) Auth
# ============================================================
@app.post("/api/auth/register")
def register(email: str = Form(...), password: str = Form(...)):
    email = email.strip().lower()
    if "@" not in email or len(password) < 6:
        raise HTTPException(400, "invalid email/password (min 6 chars)")
    with db.conn() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            raise HTTPException(409, "email exists")
        cur = c.execute("INSERT INTO users(email,pw_hash,created) VALUES(?,?,?)",
                        (email, db.hash_pw(password), db.now()))
    uid = cur.lastrowid
    return {"token": db.make_session(uid, JWT_TTL_HOURS), "user_id": uid}


@app.post("/api/auth/login")
def login(email: str = Form(...), password: str = Form(...)):
    with db.conn() as c:
        r = c.execute("SELECT * FROM users WHERE email=?", (email.strip().lower(),)).fetchone()
    if not r or not db.verify_pw(password, r["pw_hash"]):
        raise HTTPException(401, "bad credentials")
    return {"token": db.make_session(r["id"], JWT_TTL_HOURS), "user_id": r["id"]}


# ============================================================
# 2) Devices (برای DRM: هر دستگاه اپ یک RSA keypair می‌سازد و public را ثبت می‌کند)
# ============================================================
@app.post("/api/devices/register")
def device_register(request: Request, device_id: str = Form(...),
                    pubkey_pem: str = Form(...), name: str = Form(""),
                    platform: str = Form("")):
    uid = auth_required(request)
    with db.conn() as c:
        c.execute("""INSERT INTO devices(id,user_id,name,platform,pubkey_pem,created)
                     VALUES(?,?,?,?,?,?)
                     ON CONFLICT(id) DO UPDATE SET pubkey_pem=excluded.pubkey_pem""",
                  (device_id, uid, name, platform, pubkey_pem, db.now()))
    return {"ok": True, "server_pub": server_public_pem().decode()}


@app.get("/api/serverpub")
def server_pub():
    """کلید عمومی سرور — اپ‌ها هنگام ساخت بسته .maipdf برای wrap کردن DEK استفاده می‌کنند."""
    return Response(server_public_pem(), media_type="text/plain")


# ============================================================
# 3) Online Sharing (لینک/QR + policy + tracking)
# ============================================================
@app.post("/api/shares")
async def create_share(request: Request, file: UploadFile = File(...),
                       title: str = Form(""), expires_days: int = Form(0),
                       max_opens: int = Form(0), watermark: int = Form(1),
                       require_login: int = Form(0)):
    uid = auth_required(request)
    data = await file.read()
    if len(data) > MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(413, f"max {MAX_UPLOAD_MB}MB")
    if not data[:5] == b"%PDF-":
        raise HTTPException(400, "not a PDF file")
    sid = db.new_id(11)
    path = UPLOAD_DIR / f"{sid}.pdf"
    path.write_bytes(data)
    exp = db.now() + expires_days * 86400 if expires_days > 0 else None
    with db.conn() as c:
        c.execute("""INSERT INTO shares(id,owner_id,title,filename,path,size,pages,
                     watermark,expires_at,max_opens,require_login,status,created)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (sid, uid, title or file.filename, file.filename, str(path), len(data),
                   pdf_page_count(data), watermark, exp, max_opens or None,
                   require_login, "active", db.now()))
    link = f"{PUBLIC_BASE}/view/{sid}"
    return {"share_id": sid, "url": link, "qr": qr_png_b64(link),
            "pages": pdf_page_count(data)}


def _get_share(sid: str):
    with db.conn() as c:
        return c.execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()


@app.patch("/api/shares/{sid}")
async def update_share(sid: str, request: Request):
    """Control center: تغییر policy (expiry/max_opens/watermark) یا pause/resume."""
    body = await request.json()
    uid = auth_required(request)
    s = _get_share(sid)
    if not s or s["owner_id"] != uid:
        raise HTTPException(404, "not found")
    sets, args = [], []
    for k in ("expires_days", "max_opens", "watermark", "require_login"):
        if k in body:
            if k == "expires_days":
                sets.append("expires_at=?")
                args.append(db.now() + int(body[k]) * 86400 if int(body[k]) > 0 else None)
            else:
                sets.append(f"{k}=?")
                args.append(int(body[k]) if body[k] not in (None, "") else None)
    if "status" in body and body["status"] in ("active", "paused", "revoked"):
        sets.append("status=?"); args.append(body["status"])
    if sets:
        args.append(sid)
        with db.conn() as c:
            c.execute(f"UPDATE shares SET {','.join(sets)} WHERE id=?", args)
        db.log_event("share.update", sid, meta=json.dumps(body))
    return {"ok": True}


@app.put("/api/shares/{sid}/replace")
async def replace_share_file(sid: str, request: Request, file: UploadFile = File(...)):
    """جایگزینی فایل پس از انتشار (لینک ثابت می‌ماند)."""
    uid = auth_required(request)
    s = _get_share(sid)
    if not s or s["owner_id"] != uid:
        raise HTTPException(404, "not found")
    data = await file.read()
    if not data[:5] == b"%PDF-":
        raise HTTPException(400, "not a PDF")
    Path(s["path"]).write_bytes(data)
    db.log_event("share.replace", sid)
    return {"ok": True}


@app.delete("/api/shares/{sid}")
def revoke_share(sid: str, request: Request):
    uid = auth_required(request)
    s = _get_share(sid)
    if not s or s["owner_id"] != uid:
        raise HTTPException(404, "not found")
    with db.conn() as c:
        c.execute("UPDATE shares SET status='revoked' WHERE id=?", (sid,))
    db.log_event("share.revoke", sid)
    return {"ok": True}


@app.get("/api/shares")
def list_shares(request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        rows = c.execute("SELECT * FROM shares WHERE owner_id=? ORDER BY created DESC",
                         (uid,)).fetchall()
    out = []
    for r in rows:
        d = dict(r); d.pop("path", None)
        d["url"] = f"{PUBLIC_BASE}/view/{r['id']}"
        out.append(d)
    return out


@app.get("/api/shares/{sid}/stats")
def share_stats(sid: str, request: Request):
    """Read tracking: لیست رویدادهای باز شدن."""
    uid = auth_required(request)
    s = _get_share(sid)
    if not s or s["owner_id"] != uid:
        raise HTTPException(404, "not found")
    with db.conn() as c:
        ev = c.execute("SELECT ts,ip,ua,viewer FROM share_events WHERE share_id=? "
                       "ORDER BY ts DESC LIMIT 500", (sid,)).fetchall()
    return {"opens": s["opens"], "events": [dict(e) for e in ev]}


VIEW_HTML = """<!doctype html><html dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>@@TITLE@@</title>
<style>
body{margin:0;background:#0b0a14;color:#ececf2;font-family:Tahoma,sans-serif}
.bar{padding:10px 16px;background:#16131f;border-bottom:1px solid #2a2540;
 display:flex;gap:10px;align-items:center;font-size:13px}
.badge{background:#7c3aed;padding:2px 10px;border-radius:20px;font-size:11px}
#wrap{position:relative;height:calc(100vh - 46px);overflow:auto}
.page{position:relative;margin:14px auto;width:min(820px,96%);box-shadow:0 8px 30px #0008}
canvas{width:100%;display:block}
.wm{position:absolute;inset:0;pointer-events:none;display:flex;flex-wrap:wrap;
 overflow:hidden;opacity:.16;transform:rotate(-24deg)}
.wm span{white-space:nowrap;font-size:15px;color:#fff;margin:60px 30px;user-select:none}
::selection{background:transparent}
</style></head><body>
<div class="bar"><b>@@TITLE@@</b><span class="badge">اشتراک امن MaiPDF</span>
<span id="trace"></span></div><div id="wrap"></div>
<script src="https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.min.js"></script>
<script>
/* رندر با PDF.js + واترمارک داینامیک + کد ردیاب. انتخاب متن/کلیک‌راست غیرفعال. */
pdfjsLib.GlobalWorkerOptions.workerSrc=
 'https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.worker.min.js';
const WM=@@WM@@, TRACE='@@TRACE@@', VIEWER='@@VIEWER@@', URL='@@URL@@';
fetch(URL).then(r=>r.blob()).then(async b=>{
 const doc=await pdfjsLib.getDocument({data:await b.arrayBuffer()}).promise;
 const wrap=document.getElementById('wrap');
 document.getElementById('trace').textContent='کد ردیاب: '+TRACE;
 for(let p=1;p<=doc.numPages;p++){
   const page=await doc.getPage(p), vp=page.getViewport({scale:1.4});
   const cv=document.createElement('canvas');cv.width=vp.width;cv.height=vp.height;
   const div=document.createElement('div');div.className='page';
   const wm=document.createElement('div');wm.className='wm';
   if(WM){for(let i=0;i<24;i++){const s=document.createElement('span');
     s.textContent=VIEWER+' • '+TRACE+' • صفحه '+p;wm.appendChild(s);}}
   div.appendChild(cv);div.appendChild(wm);wrap.appendChild(div);
   await page.render({canvasContext:cv.getContext('2d'),viewport:vp}).promise;
 }
}).catch(()=>{document.body.innerHTML='<p style="padding:2rem">خطا در بارگذاری.</p>';});
document.addEventListener('contextmenu',e=>e.preventDefault());
</script></body></html>"""


@app.get("/view/{sid}", response_class=HTMLResponse)
def view_share(sid: str, request: Request):
    """صفحه نمایش اشتراک آنلاین — بررسی policy، شمارش open، واترمارک، trace code."""
    s = _get_share(sid)
    if not s or s["status"] == "revoked":
        return HTMLResponse("<h2 style='font-family:sans-serif'>این اشتراک لغو شده است.</h2>", status_code=403)
    if s["status"] == "paused":
        return HTMLResponse("<h2 style='font-family:sans-serif'>موقتاً متوقف شده است.</h2>", status_code=403)
    if s["expires_at"] and s["expires_at"] < db.now():
        return HTMLResponse("<h2 style='font-family:sans-serif'>این لینک منقضی شده است.</h2>", status_code=410)
    if s["max_opens"] and s["opens"] >= s["max_opens"]:
        return HTMLResponse("<h2 style='font-family:sans-serif'>سقف بازدید reached.</h2>", status_code=403)
    viewer = "guest"
    ip = request.client.host if request.client else "?"
    ua = request.headers.get("user-agent", "")[:200]
    trace = secrets.token_hex(4).upper()          # کد ردیاب این نشست
    with db.conn() as c:
        c.execute("UPDATE shares SET opens=opens+1 WHERE id=?", (sid,))
        c.execute("INSERT INTO share_events(share_id,ts,ip,ua,viewer) VALUES(?,?,?,?,?)",
                  (sid, db.now(), ip, ua, viewer))
    # مسیر رندر به‌صورت str.replace انجام می‌شود (نه str.format) چون VIEW_HTML
    # شامل template-literal های جاوااسکریپت با {} است.
    html = (VIEW_HTML
            .replace("@@TITLE@@", (s["title"] or s["filename"]).replace("<", "&lt;"))
            .replace("@@WM@@", str(int(s["watermark"])))
            .replace("@@TRACE@@", trace)
            .replace("@@VIEWER@@", f"{ip}/{trace}")
            .replace("@@URL@@", f"/raw/{sid}"))
    return HTMLResponse(html)


@app.get("/raw/{sid}")
def raw_share(sid: str, request: Request):
    """PDF خام فقط برای صفحه view (بدون واترمارک سمت سرور؛ واترمارک UI سمت کلاینت است).
    در production می‌توان توکن یکبارمصرف بست."""
    s = _get_share(sid)
    if not s or s["status"] != "active":
        raise HTTPException(403)
    if s["expires_at"] and s["expires_at"] < db.now():
        raise HTTPException(410)
    return FileResponse(s["path"], media_type="application/pdf",
                        headers={"Content-Disposition": "inline",
                                 "Cache-Control": "no-store"})


# ============================================================
# 4) App DRM (.maipdf)
# ============================================================
@app.post("/api/drm/packages")
async def drm_publish(request: Request, file: UploadFile = File(...),
                      policy: str = Form("{}"), title: str = Form("")):
    """
    اپ دسکتاپ پس از ساخت محلی بسته .maipdf، آن را اینجا ثبت می‌کند تا
    authorize/revoke کار کند. (اگر کاربر نخواهد فایل روی سرور باشد، فقط
    هدر بسته ارسال می‌شود — حالت metadata-only با فلگ meta_only.)
    """
    uid = auth_required(request)
    data = await file.read()
    if data[:4] == b"MAIP":
        # حالت کامل: اپ بسته .maipdf را هم آپلود کرده (mirror سمت سرور)
        header, ct = parse_maipdf(data)
    else:
        # حالت metadata-only: فقط JSON هدر ارسال شده؛ فایل پیش مخاطب است
        header = json.loads(data)
        if header.get("magic") != "MAIP":
            raise HTTPException(400, "expected .maipdf package or header JSON")
    fid = header["file_id"]
    pol = json.loads(policy) if policy else header.get("policy", {})
    # امنیت مدل: DEK فایل در بسته با کلید عمومی *سرور* هم wrap شده
    # (فیلد dek_server_wrapped). فقط سرور می‌تواند آن را باز کند و هنگام
    # authorize مجدداً با کلید عمومی دستگاه مخاطب بپوشاند. اگر این فیلد نبود،
    # فایل قابل مجوزدهی آنلاین نیست (فقط حالت آفلاین مالک).
    dek_ct = header.get("dek_server_wrapped")
    if dek_ct:
        try:
            dek_plain = unwrap_server_wrapped_dek(dek_ct)   # فقط با کلید خصوصی سرور
        except Exception:
            raise HTTPException(400, "invalid server-wrapped DEK")
        enc, n2 = encrypt_dek(dek_plain)   # ذخیره پایدار با master key داخلی سرور
    else:
        raise HTTPException(400, "package missing server-wrapped DEK")
    pkg_path = PKG_DIR / f"{fid}.maipdf"
    pkg_path.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    with db.conn() as c:
        c.execute("""INSERT OR REPLACE INTO drm_files
           (id,owner_id,title,magic,pkg_sha256,alg,keywrap,dek_b64,nonce_b64,
            policy,status,created,recipients)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (fid, uid, title or header.get("title", ""), "MAIP", sha,
                   header["alg"], header["keywrap"], enc, n2,
                   json.dumps(pol), "active", db.now(),
                   pol.get("recipients", "")))
    return {"file_id": fid, "sha256": sha, "share_hint": f"فایل {fid}.maipdf را برای مخاطب بفرستید"}


@app.get("/api/drm/packages/{fid}")
def drm_get(fid: str, request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        r = c.execute("SELECT * FROM drm_files WHERE id=? AND owner_id=?", (fid, uid)).fetchone()
    if not r:
        raise HTTPException(404)
    d = dict(r); d.pop("dek_b64", None); d.pop("nonce_b64", None)
    d["policy"] = json.loads(d["policy"])
    return d


@app.post("/api/drm/authorize")
def drm_authorize(device_id: str = Form(...), file_id: str = Form(...),
                  token: str = Form(""), grant_ttl: int = Form(3600)):
    """
    قلب DRM: اپ اندروید/ویندوز قبل از باز کردن یک بسته صدا می‌زند.
    بررسی‌ها: status فایل، expiry، max_opens، max_devices، recipient/guest.
    در صورت موفق: DEK با کلید عمومی دستگاه wrap شده برمی‌گردد + grant امضاشده.
    """
    with db.conn() as c:
        f = c.execute("SELECT * FROM drm_files WHERE id=?", (file_id,)).fetchone()
        dev = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if not f:
        db.log_event("drm.deny", file_id, device_id, "unknown file")
        raise HTTPException(404, "file not registered — contact sender")
    if not dev:
        raise HTTPException(400, "register device first")
    if f["status"] in ("revoked", "paused"):
        db.log_event("drm.deny", file_id, device_id, f["status"])
        raise HTTPException(403, f"access {f['status']} by sender")
    pol = json.loads(f["policy"])
    # مقدار خالی/None برای expiry یعنی «بدون انقضا» (اپ ممکن است "" بفرستد)
    exp = pol.get("expires_at")
    if exp in ("", 0, "0"):
        exp = None
    if exp and time.time() > float(exp):
        db.log_event("drm.deny", file_id, device_id, "expired")
        raise HTTPException(403, "license expired")
    # recipient rule: اگر لیست ایمیل مشخص شده، کاربر دستگاه باید عضو باشد
    recs = [x.strip().lower() for x in (pol.get("recipients") or "").split(",") if x.strip()]
    if recs:
        if dev["user_id"] is None:
            raise HTTPException(403, "sign-in required by sender")
        with db.conn() as c:
            u = c.execute("SELECT email FROM users WHERE id=?", (dev["user_id"],)).fetchone()
        if not u or u["email"] not in recs:
            raise HTTPException(403, "you are not an allowed recipient")
    elif pol.get("require_login") and dev["user_id"] is None:
        raise HTTPException(403, "sign-in required by sender")

    with db.conn() as c:
        lic = c.execute("SELECT * FROM licenses WHERE file_id=? AND device_id=?",
                        (file_id, device_id)).fetchone()
        if not lic:
            n_dev = c.execute("SELECT COUNT(*) n FROM licenses WHERE file_id=? AND status='active'",
                              (file_id,)).fetchone()["n"]
            if pol.get("max_devices") and n_dev >= int(pol["max_devices"]):
                db.log_event("drm.deny", file_id, device_id, "device limit")
                raise HTTPException(403, "device limit reached")
            c.execute("INSERT INTO licenses(file_id,device_id,first_seen) VALUES(?,?,?)",
                      (file_id, device_id, db.now()))
            lic = c.execute("SELECT * FROM licenses WHERE file_id=? AND device_id=?",
                            (file_id, device_id)).fetchone()
        if lic["status"] != "active":
            raise HTTPException(403, "this device was blocked")
        mo = pol.get("max_opens")
        if mo and lic["opens"] >= int(mo):
            db.log_event("drm.deny", file_id, device_id, "open limit")
            raise HTTPException(403, "open limit reached")
        c.execute("UPDATE licenses SET opens=opens+1,last_open=? WHERE file_id=? AND device_id=?",
                  (db.now(), file_id, device_id))
        c.execute("UPDATE drm_files SET opens=opens+1 WHERE id=?", (file_id,))

    dek = decrypt_dek(f["dek_b64"], f["nonce_b64"])
    wrapped = wrap_for_device(dek, dev["pubkey_pem"])
    grant = db.sign_token(f"grant:{file_id}:{device_id}:{db.now()+grant_ttl:.0f}")
    db.log_event("drm.authorize", file_id, device_id)
    return {"allowed": True, "wrapped_dek": wrapped, "grant": grant,
            "offline_grace_seconds": int(pol.get("offline_grace", 86400)),
            "policy_view": {"allow_screenshot": bool(pol.get("allow_screenshot", False)),
                            "watermark": bool(pol.get("watermark", True)),
                            "trace": True}}


@app.post("/api/drm/{fid}/revoke")
def drm_revoke(fid: str, request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        r = c.execute("UPDATE drm_files SET status='revoked' WHERE id=? AND owner_id=?", (fid, uid))
        if r.rowcount == 0:
            raise HTTPException(404)
    db.log_event("drm.revoke", fid)
    return {"ok": True}


@app.post("/api/drm/{fid}/pause")
def drm_pause(fid: str, request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        r = c.execute("UPDATE drm_files SET status='paused' WHERE id=? AND owner_id=?", (fid, uid))
        if r.rowcount == 0:
            raise HTTPException(404)
    return {"ok": True}


@app.post("/api/drm/{fid}/resume")
def drm_resume(fid: str, request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        r = c.execute("UPDATE drm_files SET status='active' WHERE id=? AND owner_id=?", (fid, uid))
        if r.rowcount == 0:
            raise HTTPException(404)
    return {"ok": True}


@app.patch("/api/drm/{fid}/policy")
async def drm_policy(fid: str, request: Request):
    """Control center برای بسته‌های DRM (expiry/max_opens/max_devices/recipients...)."""
    body = await request.json()
    uid = auth_required(request)
    with db.conn() as c:
        f = c.execute("SELECT * FROM drm_files WHERE id=? AND owner_id=?", (fid, uid)).fetchone()
        if not f:
            raise HTTPException(404)
        pol = json.loads(f["policy"]); pol.update(body)
        c.execute("UPDATE drm_files SET policy=?, recipients=? WHERE id=?",
                  (json.dumps(pol), pol.get("recipients", ""), fid))
    db.log_event("drm.policy", fid, meta=json.dumps(body))
    return {"ok": True, "policy": pol}


@app.get("/api/drm/{fid}/events")
def drm_events(fid: str, request: Request):
    uid = auth_required(request)
    with db.conn() as c:
        f = c.execute("SELECT 1 FROM drm_files WHERE id=? AND owner_id=?", (fid, uid)).fetchone()
        if not f:
            raise HTTPException(404)
        ev = c.execute("SELECT kind,device_id,ts,meta FROM events WHERE ref=? "
                       "ORDER BY ts DESC LIMIT 300", (fid,)).fetchall()
        lic = c.execute("SELECT device_id,opens,last_open,status FROM licenses WHERE file_id=?",
                        (fid,)).fetchall()
    return {"events": [dict(e) for e in ev], "devices": [dict(l) for l in lic]}


# ============================================================
# 5) Downloads & Delta Updates
# ============================================================
@app.get("/downloads")
def downloads_index():
    files = sorted(os.listdir(DL_DIR))
    items = "".join(f'<li><a href="/downloads/{f}">{f}</a></li>' for f in files if f != "SHA256SUMS.txt")
    return HTMLResponse(f"<html dir='rtl'><body style='font-family:Tahoma;background:#0b0a14;color:#eee'>"
                        f"<h2>نصب‌کننده‌های MaiPDF</h2><ul>{items}"
                        f"<li><a href='/downloads/SHA256SUMS.txt'>SHA256SUMS.txt</a></li></ul></body></html>")


@app.get("/downloads/{fname}")
def download_file(fname: str):
    p = (DL_DIR / fname).resolve()
    if not str(p).startswith(str(DL_DIR.resolve())) or not p.is_file():
        raise HTTPException(404)
    return FileResponse(p, filename=fname)


def _ver_tuple(v: str):
    try:
        return tuple(int(x) for x in v.split("."))
    except Exception:
        return (0,)


@app.get("/api/updates/manifest")
def update_manifest(platform: str, current: str, channel: str = "stable"):
    """
    بروزرسانی دلتا: کلاینت نسخه فعلی را می‌فرستد؛ سرور جدیدترین نسخه و
    فهرست «فقط فایل‌های تغییرکرده» (add/modify/delete) بین current→latest را
    برمی‌گرداند. کلاینت هر فایل را با sha256 جای‌گذاری می‌کند.
    """
    with db.conn() as c:
        vers = c.execute("SELECT * FROM update_versions WHERE platform=? AND channel=? "
                         "ORDER BY released DESC", (platform, channel)).fetchall()
    if not vers:
        return {"update_available": False}
    latest = vers[0]
    if _ver_tuple(latest["version"]) <= _ver_tuple(current):
        return {"update_available": False, "current": current}
    with db.conn() as c:
        # بهترین مسیر: patch مستقیم از current؛ اگر نبود، full installer
        patches = c.execute("""SELECT rel_path,sha256,size,op FROM update_files
            WHERE platform=? AND from_version=? AND to_version=?""",
            (platform, current, latest["version"])).fetchall()
    mode = "delta" if patches else "full"
    return {"update_available": True, "version": latest["version"], "mode": mode,
            "mandatory": bool(latest["mandatory"]), "notes": latest["notes"],
            "min_version": latest["min_version"],
            "full": {"url": latest["full_url"], "sha256": latest["full_sha256"]} if mode == "full" else None,
            "files": [dict(p) for p in patches]}


@app.get("/api/updates/file/{sha256}")
def update_blob(sha256: str):
    p = (PATCH_DIR / sha256).resolve()
    if not str(p).startswith(str(PATCH_DIR.resolve())) or not p.is_file():
        raise HTTPException(404)
    return FileResponse(p)


# ============================================================
# 6) Website (landing + web app) — static last so APIs win
# ============================================================
@app.get("/healthz")
def health():
    return {"ok": True, "time": db.now()}

# mount در انتها: هر مسیر ناشناخته به وب‌اپ static می‌افتد و route های API
# که قبل از آن ثبت شده‌اند اولویت دارند.
if WEB_DIR.exists():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")

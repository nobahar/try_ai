/*
 * main.js — پروسه اصلی Electron اپ دسکتاپ MaiPDF (ویندوز)
 * ========================================================
 * مسئولیت‌ها:
 *  - ساخت پنجره بدون منو با تم تیره، بارگذاری renderer (UI + PDF.js)
 *  - IPC امن (contextIsolation) برای: احراز هویت، ساخت/ثبت بسته .maipdf،
 *    authorize + رمزگشایی، باز کردن PDF در ویور محافظت‌شده، control center
 *  - ضد اسکرین‌شات: غیرفعال‌سازی hardware acceleration تا سطح capture
 *    Chromium کاهش یابد + واترمارک اجباری trace-code (محدودیت مستند در
 *    docs/04-SECURITY.md؛ راه‌حل قطعی فقط اندروید FLAG_SECURE است)
 *  - Delta updater (updater.js) با IPC به بخش «درباره/بروزرسانی» UI
 */
"use strict";
const { app, BrowserWindow, ipcMain, dialog, session } = require("electron");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bridge = require("./crypto-bridge");
const { DeltaUpdater } = require("./updater");

// تنظیمات از env یا فایل کانفیگ کنار برنامه (برای استقرار داخلی)
const SERVER = process.env.MAIPDF_SERVER || readConfig().server || "http://localhost:8000";
const APP_VERSION = app.getVersion();

function readConfig() {
  try { return JSON.parse(fs.readFileSync(path.join(app.getAppPath(), "config.json"), "utf8")); }
  catch { return {}; }
}

// --- تلاش برای hardening صفحه (ضد capture در حد Chromium) ---------------
app.commandLine.appendSwitch("disable-gpu-shader-disk-cache");
if (!readConfig().allowGpu) app.disableHardwareAcceleration();

let win = null;
let deviceKeys = null;   // {privPem, pubPem}
let deviceId = null;     // uuid پایدار دستگاه
let authToken = null;    // توکن نشست کاربر (پس از login)

function createWindow() {
  win = new BrowserWindow({
    width: 1240, height: 820, minWidth: 900, minHeight: 600,
    autoHideMenuBar: true, backgroundColor: "#0b0a14", title: "MaiPDF",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true, nodeIntegration: false, sandbox: false,
    },
  });
  win.loadFile(path.join(__dirname, "../renderer/index.html"));
  // جلوگیری از DevTools و خروج لینک‌ها به مرورگر خارجی
  win.webContents.on("devtools-opened", () => win.webContents.closeDevTools());
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
}

app.whenReady().then(async () => {
  // کلیدهای دستگاه در userData (Roaming\MaiPDF روی ویندوز)
  deviceKeys = bridge.ensureDeviceKeys(app.getPath("userData"));
  const idFile = path.join(app.getPath("userData"), "device_id");
  if (!fs.existsSync(idFile)) fs.writeFileSync(idFile, crypto.randomUUID());
  deviceId = fs.readFileSync(idFile, "utf8").trim();
  createWindow();
});

/* ---------------------------------------------------------------- HTTP */
async function api(pathname, opts = {}, auth = true) {
  const headers = Object.assign({}, opts.headers);
  if (auth && authToken) headers["Authorization"] = "Bearer " + authToken;
  const res = await fetch(SERVER + pathname, { ...opts, headers });
  const ct = res.headers.get("content-type") || "";
  const body = ct.includes("json") ? await res.json() : Buffer.from(await res.arrayBuffer());
  if (!res.ok) throw Object.assign(new Error((body && body.detail) || `HTTP ${res.status}`), { status: res.status });
  return body;
}
const form = (obj) => {
  const fd = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) fd.set(k, String(v ?? ""));
  return { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: fd.toString() };
};
/** multipart دستی با fetch Node (برای publish هدر بسته) */
function multipartMime(fields, fileField, fileName, blob) {
  const b = "----maipdfdesktop" + crypto.randomBytes(8).toString("hex");
  let out = "";
  for (const [k, v] of Object.entries(fields))
    out += `--${b}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`;
  out += `--${b}\r\nContent-Disposition: form-data; name="${fileField}"; filename="${fileName}"\r\nContent-Type: application/octet-stream\r\n\r\n`;
  return {
    boundary: b,
    body: Buffer.concat([Buffer.from(out, "utf8"), Buffer.from(blob), Buffer.from(`\r\n--${b}--\r\n`, "utf8")]),
  };
}

/* ------------------------------------------------------------------ IPC */
ipcMain.handle("auth:login", async (_e, email, password) => {
  const r = await api("/api/auth/login", form({ email, password }), false);
  authToken = r.token; return r;
});
ipcMain.handle("auth:register", async (_e, email, password) => {
  const r = await api("/api/auth/register", form({ email, password }), false);
  authToken = r.token; return r;
});
ipcMain.handle("auth:logout", async () => { authToken = null; return true; });
ipcMain.handle("app:info", async () => ({ server: SERVER, version: APP_VERSION, deviceId }));

/** ثبت این دستگاه در سرور (لازم برای دریافت کلید هنگام authorize) */
ipcMain.handle("device:register", async () => {
  const mp = multipartMime(
    { device_id: deviceId, pubkey_pem: deviceKeys.pubPem, name: "Windows Desktop", platform: "win" },
    "none", "none", Buffer.alloc(0));
  // endpoint فرم-یوآرال است:
  return api("/api/devices/register", form({ device_id: deviceId, pubkey_pem: deviceKeys.pubPem, name: "Windows Desktop", platform: "win" }));
});

/* ---- سمت فرستنده: ساخت بسته .maipdf + publish متادیتا ---- */
ipcMain.handle("drm:create", async (_e, filePath, policy, title) => {
  const pdf = fs.readFileSync(filePath);
  if (pdf.subarray(0, 5).toString("ascii") !== "%PDF-") throw new Error("فایل انتخابی PDF نیست");
  const serverPub = await api("/api/serverpub", {}, false);
  const fileId = "F" + crypto.randomBytes(6).toString("base64url").replace(/[^A-Za-z0-9]/g, "x").slice(0, 9);
  const pkg = bridge.buildMaipdf(fileId, title || path.basename(filePath), pdf, policy, serverPub.toString("utf8"));
  const outDir = path.dirname(filePath);
  const outFile = path.join(outDir, fileId + ".maipdf");
  fs.writeFileSync(outFile, pkg);
  // publish هدر (metadata-only — محتوای خام هرگز آپلود نمی‌شود)
  const { header } = bridge.parseHeader(pkg);
  const meta = Object.assign({ magic: "MAIP" }, header);
  const mp = multipartMime({ policy: JSON.stringify(policy), title: meta.title }, "file", "hdr.json", Buffer.from(JSON.stringify(meta)));
  const pub = await api("/api/drm/packages", {
    method: "POST", headers: { "Content-Type": "multipart/form-data; boundary=" + mp.boundary }, body: mp.body,
  });
  return { file: outFile, fileId, published: pub };
});

/* ---- سمت گیرنده: باز کردن بسته ---- */
ipcMain.handle("drm:open", async (_e, pkgPath) => {
  const buf = fs.readFileSync(pkgPath);
  const { header, ciphertext } = bridge.parseHeader(buf);
  // 1) authorize آنلاین (قلب DRM — سرور policy را چک و DEK را با کلید ما wrap می‌کند)
  let wrappedDek, offline = false;
  try {
    const a = await api("/api/drm/authorize", form({ device_id: deviceId, file_id: header.file_id }), false);
    wrappedDek = a.wrapped_dek;
    fs.writeFileSync(path.join(app.getPath("userData"), "grant_" + header.file_id + ".json"),
      JSON.stringify({ grant: a.grant, ts: Date.now(), grace: a.offline_grace_seconds }, null, 2));
  } catch (err) {
    // 2) حالت آفلاین: اگر grant تازه‌تر از offline_grace باشد، از DEK کش‌شده استفاده کن
    const cache = path.join(app.getPath("userData"), "dek_" + header.file_id);
    const g = path.join(app.getPath("userData"), "grant_" + header.file_id + ".json");
    if (fs.existsSync(cache) && fs.existsSync(g)) {
      const gs = JSON.parse(fs.readFileSync(g, "utf8"));
      if (Date.now() / 1000 - gs.ts / 1000 < gs.grace) { wrappedDek = fs.readFileSync(cache, "utf8"); offline = true; }
    }
    if (!wrappedDek) throw err;
  }
  const dek = bridge.unwrapDek(wrappedDek, deviceKeys.privPem);
  fs.writeFileSync(path.join(app.getPath("userData"), "dek_" + header.file_id), wrappedDek);
  const pdf = bridge.decryptPackage(header, ciphertext, dek);
  // PDF فقط در حافظه به renderer می‌رود؛ روی دیسک ذخیره نمی‌شود
  return { pdf: pdf.toString("base64"), header, offline, allowScreenshot: !!header.policy.allow_screenshot };
});

/* ---- Control center ---- */
ipcMain.handle("drm:list", () => api("/api/shares"));
ipcMain.handle("drm:detail", (_e, fid) => api(`/api/drm/packages/${fid}`));
ipcMain.handle("drm:events", (_e, fid) => api(`/api/drm/${fid}/events`));
ipcMain.handle("drm:setStatus", async (_e, fid, status) => {
  await api(`/api/drm/${fid}/${status}`, { method: "POST" }); return true;
});
ipcMain.handle("drm:patchPolicy", (_e, fid, patch) =>
  api(`/api/drm/${fid}/policy`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(patch) }));

/* ---- Online sharing از داخل اپ هم ممکن است ---- */
ipcMain.handle("share:create", async (_e, filePath, opts) => {
  const pdf = fs.readFileSync(filePath);
  const mp = multipartMime(Object.assign({ title: path.basename(filePath) }, opts), "file", path.basename(filePath), pdf);
  return api("/api/shares", { method: "POST", headers: { "Content-Type": "multipart/form-data; boundary=" + mp.boundary }, body: mp.body });
});
ipcMain.handle("share:list", () => api("/api/shares"));
ipcMain.handle("share:patch", (_e, sid, patch) =>
  api(`/api/shares/${sid}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(patch) }));
ipcMain.handle("share:stats", (_e, sid) => api(`/api/shares/${sid}/stats`));

/* ---- Delta update ---- */
const updater = new DeltaUpdater(
  SERVER, "win", APP_VERSION,
  path.join(app.getPath("userData"), "app_patch"),
  path.join(app.getPath("userData"), "update_state.json"));
ipcMain.handle("update:check", () => updater.check());
ipcMain.handle("update:apply", async (_e) => {
  const m = await updater.check();
  if (!m.update_available) return { applied: false, reason: "latest" };
  if (m.mode === "full") return { applied: false, full: m.full, reason: "full-required" };
  const st = await updater.applyDelta(m, (pct, f) => win && win.webContents.send("update:progress", { pct, file: f }));
  return { applied: true, state: st };
});

/* ---- انتخاب فایل ---- */
ipcMain.handle("dialog:pickPdf", async () => {
  const r = await dialog.showOpenDialog(win, { filters: [{ name: "PDF", extensions: ["pdf"] }, { name: "MaiPDF", extensions: ["maipdf"] }], properties: ["openFile"] });
  return r.canceled ? null : r.filePaths[0];
});

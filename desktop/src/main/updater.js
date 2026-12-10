/*
 * updater.js — بروزرسانی دلتا (Delta Update) سمت کلاینت
 * ======================================================
 * طبق خواسته: فقط فایل‌های تغییریافته دانلود و جایگزین می‌شوند.
 * جریان:
 *  1) GET /api/updates/manifest?platform=win&current=<app version>
 *  2) اگر mode=="delta": برای هر فایل add/modify، blob را از
 *     /api/updates/file/<sha256> بگیر، sha256 را راستی‌آزمایی کن و در
 *     پوشه app_patch بنویس (Electron از app_patch با اولویت بالاتر می‌خواند).
 *     op=="delete" یعنی آن فایل در patch حذف علامت‌گذاری می‌شود (.deleted).
 *  3) اگر mode=="full": لینک نصب‌کننده کامل را به کاربر نشان بده.
 *  4) نسخه جدید در state.json ذخیره و پیام «ریستارت» داده می‌شود.
 *
 * چرا app_patch؟ بسته‌بندی NSIS فایل asar را امضا/قفل می‌کند؛ مسیر patch
 * جانبی ساده‌ترین روش delta بدون بازبسته‌بندی است (مستند در docs/06-UPDATE.md).
 */
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

class DeltaUpdater {
  /**
   * @param {string} baseUrl  آدرس سرور (مثل http://localhost:8000)
   * @param {string} platform "win" | "android"
   * @param {string} current  نسخه فعلی برنامه
   * @param {string} patchDir پوشه محلی فایل‌های patched
   * @param {string} stateFile فایل JSON ذخیره نسخه اعمال‌شده
   */
  constructor(baseUrl, platform, current, patchDir, stateFile) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.platform = platform;
    this.current = current;
    this.patchDir = patchDir;
    this.stateFile = stateFile;
    fs.mkdirSync(patchDir, { recursive: true });
  }

  async check() {
    const url = `${this.baseUrl}/api/updates/manifest?platform=${this.platform}&current=${this.current}`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`manifest HTTP ${res.status}`);
    return res.json();
  }

  /** اعمال دلتا؛ پیشرفت را به onProgress(percent, label) گزارش می‌کند */
  async applyDelta(manifest, onProgress = () => {}) {
    const files = manifest.files.filter((f) => f.op !== "delete");
    let done = 0;
    for (const f of files) {
      const res = await fetch(`${this.baseUrl}/api/updates/file/${f.sha256}`);
      if (!res.ok) throw new Error(`blob ${f.sha256}: HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      const sha = crypto.createHash("sha256").update(buf).digest("hex");
      if (sha !== f.sha256) throw new Error(`hash mismatch for ${f.rel_path}`);
      const dest = path.join(this.patchDir, f.rel_path);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, buf);
      done++;
      onProgress(Math.round((done / Math.max(1, files.length)) * 100), f.rel_path);
    }
    // حذف‌ها: علامت‌گذاری (بدون پاک‌کردن داخل asar)
    for (const f of manifest.files.filter((x) => x.op === "delete")) {
      const marker = path.join(this.patchDir, f.rel_path + ".deleted");
      fs.writeFileSync(marker, "");
    }
    const state = { version: manifest.version, applied_at: Date.now() };
    fs.writeFileSync(this.stateFile, JSON.stringify(state, null, 2));
    return state;
  }
}

module.exports = { DeltaUpdater };

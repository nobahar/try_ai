/*
 * crypto-bridge.js — هسته رمزنگاری اپ دسکتاپ MaiPDF (Node main process)
 * =====================================================================
 * قرارداد بسته .maipdf (باید با server/app/crypto.py و نسخه Kotlin اندروید
 * یکی باشد — سند: docs/02-ARCHITECTURE.md §3):
 *
 *   b"MAIP" | ver u8(=1) | hlen u32BE | header_json utf8 | ciphertext
 *   ciphertext = AES-256-GCM(DEK, pdf_bytes, AAD=file_id) || tag(16)
 *
 *   header = {
 *     file_id, title, alg:"AES-256-GCM", keywrap:"RSA-OAEP-2048-SHA256",
 *     dek_server_wrapped : base64(RSA-OAEP(server_pub, DEK))  <- حلقه اعتماد DRM
 *     dek_server_nonce   : base64(nonce) (برای سازگاری؛ در RSA استفاده نمی‌شود)
 *     content_nonce      : base64(nonce محتوا)
 *     policy             : {expires_at,max_opens,max_devices,require_login,
 *                           allow_screenshot,watermark,recipients,offline_grace}
 *   }
 *
 * - دستگاه هر اپ یک جفت‌کلید RSA-2048 محلی می‌سازد (device.key در userData).
 * - هنگام authorize، سرور DEK را با public-key این دستگاه wrap می‌کند؛
 *   فقط همین کلید خصوصی آن را باز می‌کند.
 */
"use strict";
const forge = require("node-forge");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto"); // برای AES-GCM بومی (سریع)

const OAEP = {
  md: forge.md.sha256.create(),
  mgf1: { md: forge.md.sha256.create() },
};

/** ساخت/بارگذاری کلیدهای RSA دستگاه (مانده بین اجراها در userData) */
function ensureDeviceKeys(userDataDir) {
  const dir = path.join(userDataDir, "keys");
  fs.mkdirSync(dir, { recursive: true });
  const privPath = path.join(dir, "device_private.pem");
  const pubPath = path.join(dir, "device_public.pem");
  if (!fs.existsSync(privPath)) {
    const kp = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    fs.writeFileSync(privPath, forge.pki.privateKeyToPem(kp.privateKey), { mode: 0o600 });
    fs.writeFileSync(pubPath, forge.pki.publicKeyToPem(kp.publicKey));
  }
  return {
    privPem: fs.readFileSync(privPath, "utf8"),
    pubPem: fs.readFileSync(pubPath, "utf8"),
  };
}

/** ساخت بسته .maipdf از PDF خام + پالیسی (سمت فرستنده، رمزنگاری محلی) */
function buildMaipdf(fileId, title, pdfBuf, policy, serverPubPem) {
  const dek = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", dek, nonce);
  cipher.setAAD(Buffer.from(fileId, "utf8"));
  const ct = Buffer.concat([cipher.update(pdfBuf), cipher.final(), cipher.getAuthTag()]);
  const srvPub = forge.pki.publicKeyFromPem(serverPubPem);
  const wrapped = Buffer.from(srvPub.encrypt(dek.toString("binary"), OAEP), "binary").toString("base64");
  const header = {
    file_id: fileId,
    title,
    alg: "AES-256-GCM",
    keywrap: "RSA-OAEP-2048-SHA256",
    dek_server_wrapped: wrapped,
    dek_server_nonce: Buffer.from(crypto.randomBytes(12)).toString("base64"),
    content_nonce: nonce.toString("base64"),
    policy,
  };
  const hb = Buffer.from(JSON.stringify(header), "utf8");
  const head = Buffer.alloc(9);
  head.write("MAIP", 0, "ascii");
  head.writeUInt8(1, 4);
  head.writeUInt32BE(hb.length, 5);
  return Buffer.concat([head, hb, ct]);
}

/** خواندن هدر یک بسته .maipdf (برای publish متادیتا) */
function parseHeader(buf) {
  if (buf.subarray(0, 4).toString("ascii") !== "MAIP") throw new Error("not a .maipdf file");
  const hlen = buf.readUInt32BE(5);
  const header = JSON.parse(buf.subarray(9, 9 + hlen).toString("utf8"));
  return { header, ciphertext: buf.subarray(9 + hlen) };
}

/** رمزگشایی DEK پوشیده‌شده برای این دستگاه (با کلید خصوصی device) */
function unwrapDek(wrappedB64, privPem) {
  const priv = forge.pki.privateKeyFromPem(privPem);
  const bin = priv.decrypt(Buffer.from(wrappedB64, "base64").toString("binary"), OAEP);
  return Buffer.from(bin, "binary");
}

/** بازگرداندن PDF اصلی از بسته + DEK (اعتبار GCM = ضد دستکاری) */
function decryptPackage(header, ciphertext, dek) {
  const nonce = Buffer.from(header.content_nonce, "base64");
  const dec = crypto.createDecipheriv("aes-256-gcm", dek, nonce);
  dec.setAAD(Buffer.from(header.file_id, "utf8"));
  dec.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([dec.update(ciphertext.subarray(0, ciphertext.length - 16)), dec.final()]);
}

module.exports = { ensureDeviceKeys, buildMaipdf, parseHeader, unwrapDek, decryptPackage };

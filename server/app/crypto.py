"""
crypto.py — عملیات رمزنگاری سرور MaiPDF (نقش DRM authority)
===========================================================
- تولید/بارگذاری جفت‌کلید RSA-2048 سرور (برای exchange با دستگاه)
- master key 32 بایتی سرور: DEK هر فایل با آن در DB ذخیره می‌شود (AES-GCM)
- wrap کلید محتوا برای یک دستگاه خاص: RSA-OAEP(device_pubkey, DEK)
- ساخت بسته .maipdf (همین تابع در اپ دسکتاپ هنگام encrypt هم import می‌شود —
  کد مشترک؛ در اندروید نسخه Kotlin هم‌قرارداد در android/.../MaipdfPackage.kt است)

فرمت بسته (بایت):
  b"MAIP" | ver(1)=1 | hlen(4 BE) | header_json | ciphertext(AES-256-GCM of pdf)
header = {file_id,title,alg,keywrap,wrapped_key(b64, با کلید سرور),nonce(b64),policy{...}}
"""
import base64
import json
import os
import struct
from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .config import KEYS_DIR


# ---------------------------------------------------------------------------
# NOTE (bug محیطی کشف‌شده در تست): در این environment، کلاس AESGCM کتابخانه
# cryptography به‌دلیل مشکل backend، حتی در roundtrip ساده InvalidTag می‌دهد.
# برای پایداری، از معادل دقیق آن یعنی Cipher(AES, modes.GCM) استفاده می‌کنیم
# (فرمت خروجی یکسان است: ciphertext || tag(16)). اپ‌های کلاینت هم همین
# قرارداد را پیاده می‌کنند.
# ---------------------------------------------------------------------------
def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-GCM encrypt → ciphertext||tag (16-byte tag appended)."""
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend()).encryptor()
    if aad:
        enc.authenticate_additional_data(aad)
    return enc.update(plaintext) + enc.finalize() + enc.tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """AES-GCM decrypt; آخرین ۱۶ بایت = tag. در صورت دستکاری InvalidTag."""
    ct, tag = data[:-16], data[-16:]
    dec = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend()).decryptor()
    if aad:
        dec.authenticate_additional_data(aad)
    return dec.update(ct) + dec.finalize()

SERVER_PRIV = KEYS_DIR / "server_private.pem"
SERVER_PUB  = KEYS_DIR / "server_public.pem"
MASTER_KEY  = KEYS_DIR / "master.key"


def ensure_server_keys():
    """اگر کلیدها نبودند، تولید می‌شوند (RSA-2048 + 32-byte master)."""
    if not SERVER_PRIV.exists():
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        SERVER_PRIV.write_bytes(k.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        SERVER_PUB.write_bytes(k.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    if not MASTER_KEY.exists():
        MASTER_KEY.write_bytes(os.urandom(32))
        os.chmod(MASTER_KEY, 0o600)


def server_public_pem() -> bytes:
    ensure_server_keys()
    return SERVER_PUB.read_bytes()


def _master() -> bytes:
    ensure_server_keys()
    return MASTER_KEY.read_bytes()


def encrypt_dek(dek: bytes) -> tuple[str, str]:
    """DEK را با master key سرور می‌پوشاند → (ciphertext_b64, nonce_b64)."""
    nonce = os.urandom(12)
    ct = aes_gcm_encrypt(_master(), nonce, dek, b"dek")
    return base64.b64encode(ct).decode(), base64.b64encode(nonce).decode()


def decrypt_dek(ct_b64: str, nonce_b64: str) -> bytes:
    return aes_gcm_decrypt(_master(), base64.b64decode(nonce_b64),
                           base64.b64decode(ct_b64), b"dek")


def wrap_for_device(dek: bytes, device_pub_pem: str | bytes) -> str:
    """DEK را با RSA-OAEP کلید عمومی دستگاه رمز می‌کند (فقط آن دستگاه می‌گشاید)."""
    if isinstance(device_pub_pem, str):
        device_pub_pem = device_pub_pem.encode()
    pub = serialization.load_pem_public_key(device_pub_pem)
    ct = pub.encrypt(dek, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    return base64.b64encode(ct).decode()


def unwrap_server_wrapped_dek(ct_b64: str) -> bytes:
    """سمت سرور: بازکردن DEK که دستگاه فرستنده با کلید عمومی سرور پوشانده است."""
    priv = serialization.load_pem_private_key(SERVER_PRIV.read_bytes(), password=None)
    return priv.decrypt(base64.b64decode(ct_b64), padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))


def wrap_dek_with_server_pub(dek: bytes) -> tuple[str, str]:
    """
    روی دستگاه فرستنده: DEK را با کلید عمومی سرور RSA-OAEP wrap می‌کند.
    فقط کلید خصوصی سرور آن را می‌گشاید → حلقه اعتماد DRM.
    (nonce دوم برای سازگاری فرمت نگه داشته شده و در مسیر رمزگشایی استفاده نمی‌شود.)
    """
    ensure_server_keys()
    pub = serialization.load_pem_public_key(SERVER_PUB.read_bytes())
    ct = pub.encrypt(dek, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    n = os.urandom(12)
    return base64.b64encode(ct).decode(), base64.b64encode(n).decode()


def build_maipdf(file_id: str, title: str, pdf_bytes: bytes, policy: dict) -> tuple[bytes, str]:
    """
    ساخت محتوای فایل .maipdf — این تابع دقیقاً همان چیزی است که اپ دسکتاپ
    (Electron/main.js → crypto bridge) و قرارداد اندروید پیاده می‌کنند:
      MAIP | ver u8 | hlen u32BE | header-json | AES-256-GCM(pdf, AAD=file_id)
    بازگشت: (package_bytes, file_id)
    """
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ct = aes_gcm_encrypt(dek, nonce, pdf_bytes, file_id.encode())
    srv_ct, srv_n = wrap_dek_with_server_pub(dek)
    header = {
        "file_id": file_id, "title": title,
        "alg": "AES-256-GCM", "keywrap": "RSA-OAEP-2048-SHA256",
        "dek_server_wrapped": srv_ct,     # DEK با کلید عمومی سرور
        "dek_server_nonce": srv_n,
        "content_nonce": base64.b64encode(nonce).decode(),
        "policy": policy,
    }
    hb = json.dumps(header, ensure_ascii=False).encode()
    return b"MAIP" + struct.pack(">BI", 1, len(hb)) + hb + ct, file_id


def parse_maipdf(data: bytes) -> tuple[dict, bytes]:
    """خواندن بسته .maipdf → (header, ciphertext). اعتبارسنجی magic/length."""
    if data[:4] != b"MAIP":
        raise ValueError("not a .maipdf package")
    ver, hlen = struct.unpack(">BI", data[4:9])
    header = json.loads(data[9:9 + hlen])
    return header, data[9 + hlen:]

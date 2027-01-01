"""Administrator credentials and optional TOTP 2FA shared by CLI and web API."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from urllib.parse import quote, urlencode

from werkzeug.security import generate_password_hash

from core import PanelError


def validate_username(username):
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", username):
        raise PanelError("用户名仅支持 1–80 位英文字母、数字、点、下划线和短横线")


def validate_password(password):
    if not isinstance(password, str) or not 7 <= len(password) <= 128:
        raise PanelError("密码需要 7–128 个字符")


def save_admin(db, username, password, *, previous_hash=None):
    password_hash = generate_password_hash(password, method="scrypt:32768:8:1")
    if previous_hash is None:
        db.execute("INSERT OR REPLACE INTO admin VALUES(1,?,?)", (username, password_hash))
    else:
        updated = db.execute("UPDATE admin SET username=?, password_hash=? WHERE id=1 AND password_hash=?",
                             (username, password_hash, previous_hash))
        if not updated.rowcount:
            raise PanelError("账户已更改，请重新登录")
    db.execute("DELETE FROM sessions")
    db.execute("DELETE FROM attempts")
    db.execute("DELETE FROM meta WHERE key='totp_pending'")


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def validate_totp_secret(secret):
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{16,64}", secret):
        raise PanelError("TOTP 密钥格式不正确")
    try:
        raw = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=False)
    except ValueError:
        raise PanelError("TOTP 密钥格式不正确") from None
    if len(raw) < 10:
        raise PanelError("TOTP 密钥长度不足")
    return secret


def totp_code(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=False)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def consume_totp(db, secret, code, *, now=None):
    """Verify and consume only once, inside the calling write transaction."""
    if not isinstance(code, str) or not re.fullmatch("[0-9]{6}", code):
        return False
    validate_totp_secret(secret)
    step = int((time.time() if now is None else now) // 30)
    row = db.execute("SELECT value FROM meta WHERE key='totp_last_step'").fetchone()
    last = int(row[0]) if row else -1
    for counter in (step, step - 1, step + 1):
        if counter > last and hmac.compare_digest(totp_code(secret, counter), code):
            db.execute("INSERT OR REPLACE INTO meta VALUES('totp_last_step', ?)", (str(counter),))
            return True
    return False


def totp_uri(secret, username, issuer="Personal Panel"):
    validate_totp_secret(secret)
    label = quote(f"{issuer}:{username}", safe=":")
    params = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def get_totp(db):
    rows = dict(db.execute("SELECT key, value FROM meta WHERE key IN ('totp_enabled', 'totp_secret')").fetchall())
    enabled = rows.get("totp_enabled") == "1"
    return enabled, rows.get("totp_secret", "") if enabled else ""


def start_setup(db, session_id):
    if get_totp(db)[0]:
        raise PanelError("已启用两步验证，不能重复绑定")
    secret = generate_totp_secret()
    pending = json.dumps([session_id, time.time() + 600, secret])
    db.execute("INSERT OR REPLACE INTO meta VALUES('totp_pending', ?)", (pending,))
    return secret


def enable_totp(db, session_id, code):
    if get_totp(db)[0]:
        raise PanelError("已启用两步验证，不能重复绑定")
    row = db.execute("SELECT value FROM meta WHERE key='totp_pending'").fetchone()
    bound, until, secret = json.loads(row[0]) if row else ("", 0, "")
    if not hmac.compare_digest(bound, session_id) or until <= time.time():
        raise PanelError("绑定已失效，请重新生成二维码")
    if not consume_totp(db, secret, code):
        raise PanelError("动态验证码不正确，请检查手机时间")
    db.execute("DELETE FROM meta WHERE key='totp_pending'")
    db.execute("INSERT OR REPLACE INTO meta VALUES('totp_secret', ?)", (secret,))
    db.execute("INSERT OR REPLACE INTO meta VALUES('totp_enabled', '1')")
    db.execute("DELETE FROM sessions")


def disable_totp(db):
    db.execute("DELETE FROM meta WHERE key IN ('totp_secret', 'totp_enabled', 'totp_last_step', 'totp_pending')")
    db.execute("DELETE FROM sessions")

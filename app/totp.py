"""教材用の時刻ベースワンタイムパスワード（RFC 6238 / HMAC-SHA1・30秒・6桁）の最小実装。

各アカウントの totp_secret（Base32）は lab_accounts に登録済み。
本番では検証済みのライブラリと、使用済みコードの再利用防止・試行回数制限を併用すること。
"""
import base64
import hashlib
import hmac
import struct
import time
from typing import Optional

STEP_SECONDS = 30
DIGITS = 6


def _key(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def totp_at(secret_b32: str, unix_time: float) -> str:
    counter = int(unix_time // STEP_SECONDS)
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return f"{code:0{DIGITS}d}"


def verify_totp(secret_b32: Optional[str], code: Optional[str], window: int = 1, now: Optional[float] = None) -> bool:
    """前後 window ステップ（既定 ±30秒）の時刻ずれを許して照合する。"""
    if not secret_b32 or not code:
        return False
    code = code.strip()
    if len(code) != DIGITS or not code.isdigit():
        return False
    t = time.time() if now is None else now
    for drift in range(-window, window + 1):
        if hmac.compare_digest(totp_at(secret_b32, t + drift * STEP_SECONDS), code):
            return True
    return False

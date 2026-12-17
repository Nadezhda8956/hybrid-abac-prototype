"""Одноразовые пароли TOTP (RFC 6238) и HOTP (RFC 4226)."""

import hashlib
import hmac
import struct


def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    """HOTP по RFC 4226: HMAC-SHA1 от счётчика, динамическое усечение."""
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp(secret: bytes, timestamp: float, step: int = 30, digits: int = 6) -> str:
    """TOTP по RFC 6238: HOTP от счётчика времени."""
    return hotp(secret, int(timestamp) // step, digits)


def verify(secret: bytes, code: str, timestamp: float,
           step: int = 30, window: int = 1, digits: int = 6) -> bool:
    """Проверка кода с допуском на рассинхронизацию часов (±1 шаг)."""
    counter = int(timestamp) // step
    for delta in range(-window, window + 1):
        c = counter + delta
        if c < 0:
            continue  # отрицательный счётчик недопустим по RFC 4226
        if hotp(secret, c, digits) == code:
            return True
    return False

"""Тесты TOTP по официальным векторам RFC 4226 и RFC 6238."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.totp import hotp, totp, verify

SECRET = b"12345678901234567890"
RFC4226_VECTORS = ["755224", "287082", "359152", "969429", "338314",
                   "254676", "287922", "162583", "399871", "520489"]


def test_hotp_rfc4226_vectors():
    for counter, expected in enumerate(RFC4226_VECTORS):
        assert hotp(SECRET, counter) == expected


def test_totp_rfc6238_vector():
    assert totp(SECRET, 59, digits=8) == "94287082"


def test_verify_with_window():
    assert verify(SECRET, RFC4226_VECTORS[0], 0)
    assert verify(SECRET, RFC4226_VECTORS[1], 0)       # соседний шаг - допуск
    assert not verify(SECRET, "000000", 0)

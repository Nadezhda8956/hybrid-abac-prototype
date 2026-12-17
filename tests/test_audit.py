"""Тесты журнала аудита: целостность и детекция подмены."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.audit import AuditLog, canon


def _fill(log, n=5):
    for i in range(n):
        log.append(canon(f"q{i}", "u1", "r1", "HYBRID", "GRANT", 0.1))


def test_chain_valid():
    log = AuditLog()
    _fill(log)
    assert log.verify()


def test_tampering_detected():
    log = AuditLog()
    _fill(log)
    h, _ = log.records[2]
    log.records[2] = (h, canon("q2", "u1", "r1", "HYBRID", "DENY", 0.9))
    assert not log.verify()


def test_deletion_detected():
    log = AuditLog()
    _fill(log, 4)
    del log.records[1]
    assert not log.verify()

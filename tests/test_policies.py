"""Тесты политик доступа RBAC / ABAC / гибрид."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.policies import rbac_decide, abac_decide, hybrid_decide, TAU_ABAC, TAU_HYBRID


def _q(**kw):
    base = {"query_id": "q1", "user_id": "u1", "resource_id": "r1",
            "risk": 0.1, "role_match": True, "session_anomaly": False, "mfa_ok": True}
    base.update(kw)
    return base


def test_rbac_by_role_only():
    assert rbac_decide(_q(role_match=True))
    assert not rbac_decide(_q(role_match=False))


def test_abac_threshold():
    assert abac_decide(_q(risk=0.10))
    assert not abac_decide(_q(risk=0.99))
    assert TAU_ABAC == 0.50


def test_hybrid_blocks_anomaly_and_high_risk():
    assert hybrid_decide(_q(risk=0.10))
    assert not hybrid_decide(_q(risk=0.10, session_anomaly=True))
    assert not hybrid_decide(_q(risk=0.99))
    assert TAU_HYBRID < TAU_ABAC  # гибрид строже классического ABAC


def test_hybrid_is_stricter_than_abac_on_stream():
    from hybrid_abac.generator import generate_queries
    qs = generate_queries(seed=99)
    g_abac = sum(1 for q in qs if abac_decide(q))
    g_hyb = sum(1 for q in qs if hybrid_decide(q))
    assert g_hyb <= g_abac

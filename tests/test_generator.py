"""Тесты генератора: объёмы модели и целевые показатели."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.generator import generate_queries, build_university, ATTACK_PLAN
from hybrid_abac.policies import POLICIES
from hybrid_abac.metrics import confusion, rates


def test_model_sizes():
    users, resources = build_university()
    assert len(users) == 4000 + 400 + 580
    assert len(resources) == 64


def test_attack_totals():
    assert sum(p["total"] for p in ATTACK_PLAN.values()) == 4100
    for p in ATTACK_PLAN.values():
        assert p["granted"] <= p["low_risk"] <= p["total"]


def test_targets_on_one_run():
    queries = generate_queries(seed=42)
    truths = [q["legit"] for q in queries]
    fars = {}
    for name in POLICIES:
        m = rates(confusion([POLICIES[name](q) for q in queries], truths))
        fars[name] = m
    assert abs(fars["RBAC"]["FAR"] - 0.5029) < 0.0005
    assert abs(fars["ABAC"]["FAR"] - 0.14) < 0.0005
    assert abs(fars["HYBRID"]["FAR"] - 0.0795) < 0.0005
    assert abs(fars["HYBRID"]["FRR"] - 0.0125) < 0.0005
    assert abs(fars["ABAC"]["FRR"] - 0.002) < 0.0005
    assert fars["RBAC"]["FRR"] == 0.0

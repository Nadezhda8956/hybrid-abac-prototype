"""Тесты метрик FAR/FRR/точности/F1."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.metrics import confusion, rates


def test_confusion_and_rates():
    # 3 легитимных (2 пропущены, 1 заблокирован), 2 атаки (1 блок, 1 пропуск)
    cm = confusion([True, True, False, False, True], [True, True, True, False, False])
    assert cm == {"TP": 1, "FN": 1, "TN": 2, "FP": 1}
    m = rates(cm)
    assert abs(m["FAR"] - 0.5) < 1e-12
    assert abs(m["FRR"] - 1 / 3) < 1e-12
    assert abs(m["accuracy"] - 0.6) < 1e-12


def test_empty_input():
    m = rates({"TP": 0, "FN": 0, "TN": 0, "FP": 0})
    assert m["FAR"] == 0.0 and m["FRR"] == 0.0

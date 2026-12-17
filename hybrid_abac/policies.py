"""Модели политик доступа: RBAC, ABAC и гибридная.

Пороги калиброваны на модельных данных университета (см. experiments/run_experiment.py).
Решение PEP: "разрешить" (True) / "запретить" (False).
"""

# Порог риска для ABAC: риск выше порога -> запрет.
TAU_ABAC = 0.50
# Порог риска для гибридной модели: ниже, т.к. добавляются контекстные проверки.
TAU_HYBRID = 0.40

POLICY_NAMES = ("RBAC", "ABAC", "HYBRID")


def rbac_decide(query: dict) -> bool:
    """Классический RBAC: доступ по совпадению роли пользователя и роли ресурса.

    Контекст запроса и атрибуты не анализируются.
    """
    return bool(query["role_match"])


def abac_decide(query: dict) -> bool:
    """ABAC: решение по интегральной оценке риска запроса."""
    return float(query["risk"]) < TAU_ABAC


def hybrid_decide(query: dict) -> bool:
    """Гибридная модель: ABAC-порог + контекстные признаки сеанса.

    Запрещает запрос, если риск >= порога ИЛИ сеанс аномален
    (подозрительная геолокация/время, сбои MFA, аномалия трафика).
    """
    if float(query["risk"]) >= TAU_HYBRID:
        return False
    if bool(query["session_anomaly"]):
        return False
    return True


POLICIES = {
    "RBAC": rbac_decide,
    "ABAC": abac_decide,
    "HYBRID": hybrid_decide,
}

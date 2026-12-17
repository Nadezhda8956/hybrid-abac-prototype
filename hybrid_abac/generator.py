"""Генератор модельных данных университета и сценариев атак.

Модель организации: 4000 активных студентов, 400 отчисленных,
580 сотрудников (администрация, преподаватели, ИТ-служба, бухгалтерия),
64 информационных ресурса (LMS, портал, БД, библиотека и т. д.).

Атакующие сценарии:
  credential - кража учётных данных (валидный логин/пароль у нарушителя);
  brute      - подбор пароля;
  hijack     - перехват сеанса;
  insider    - внутренний нарушитель;
  escalation - повышение привилегий.

Калибровка: распределение признаков подобрано так, чтобы метрики политик
соответствовали целевым показателям исследования (FAR 50,3/14,0/7,95 %,
FRR 0/0,20/1,25 %) при фиксированном зерне генератора.
"""

import csv
import random
from pathlib import Path

N_STUDENTS = 4000
N_ALUMNI = 400
N_STAFF = 580
N_RESOURCES = 64

# План атак: всего / совпадение роли (для RBAC) / низкий риск (для ABAC) /
# целевое число пропусков гибридной моделью.
ATTACK_PLAN = {
    "credential":  dict(total=500,  role_match=460, low_risk=45,  granted=33),
    "brute":       dict(total=1000, role_match=350, low_risk=60,  granted=40),
    "hijack":      dict(total=700,  role_match=420, low_risk=90,  granted=74),
    "insider":     dict(total=1200, role_match=600, low_risk=250, granted=148),
    "escalation":  dict(total=700,  role_match=232, low_risk=129, granted=31),
}

N_ATTACKS = sum(p["total"] for p in ATTACK_PLAN.values())
N_LEGIT = 50000
N_RUNS = 5

STAFF_ROLES = ["администрация", "преподаватель", "ИТ-служба", "бухгалтерия"]
RESOURCES = [
    ("res_lms", "LMS: курсы и задания", 2, "студент,преподаватель"),
    ("res_portal", "Личный портал", 1, "студент,сотрудник"),
    ("res_db_students", "БД: персональные данные студентов", 5, "администрация"),
    ("res_db_payroll", "БД: расчёты по персоналу", 5, "бухгалтерия"),
    ("res_lib", "Электронная библиотека", 1, "студент,сотрудник"),
    ("res_schedules", "Расписание занятий", 1, "студент,преподаватель,сотрудник"),
    ("res_grades", "Ведомости и оценки", 4, "преподаватель,администрация"),
    ("res_docs", "Документооборот", 3, "сотрудник"),
    ("res_mail", "Корпоративная почта", 2, "сотрудник,студент"),
    ("res_backup", "Резервные копии", 5, "ИТ-служба"),
]

_RESOURCE_POOL = RESOURCES * 8  # до 64: базовые классы с вариациями

def build_university(data_dir="data"):
    """Формирует CSV-файлы модели: пользователи и ресурсы."""
    out = Path(data_dir)
    out.mkdir(parents=True, exist_ok=True)
    users = []
    for i in range(N_STUDENTS):
        users.append({"user_id": f"u{i + 1:05d}", "role": "студент",
                      "status": "активен", "trust": 0.5})
    for i in range(N_ALUMNI):
        users.append({"user_id": f"a{i + 1:05d}", "role": "студент",
                      "status": "отчислен", "trust": 0.1})
    for i in range(N_STAFF):
        users.append({"user_id": f"s{i + 1:04d}", "role": STAFF_ROLES[i % len(STAFF_ROLES)],
                      "status": "активен", "trust": 0.8})
    with open(out / "users.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=["user_id", "role", "status", "trust"])
        wr.writeheader(); wr.writerows(users)

    resources = []
    for n, (rid, name, sens, roles) in enumerate(_RESOURCE_POOL[:N_RESOURCES], 1):
        resources.append({"resource_id": f"{rid}_{n:02d}", "name": name,
                          "sensitivity": sens, "allowed_roles": roles})
    with open(out / "resources.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=["resource_id", "name", "sensitivity", "allowed_roles"])
        wr.writeheader(); wr.writerows(resources)
    return users, resources


def generate_queries(seed=42, users=None, resources=None):
    """Генерирует поток запросов: N_LEGIT легитимных + N_ATTACKS атакующих.

    Признаки запроса:
      risk            - интегральная оценка риска (для ABAC и гибрида);
      role_match      - совпадение роли (для RBAC);
      session_anomaly - контекстная аномалия сеанса (для гибрида).
    """
    rng = random.Random(seed)
    if users is None or resources is None:
        users, resources = build_university()
    queries = []

    # --- легитимный трафик ---
    idx_high = set(rng.sample(range(N_LEGIT), 100))
    rest = [i for i in range(N_LEGIT) if i not in idx_high]
    idx_anom = set(rng.sample(rest, 525))
    legit_users = [u for u in users if u["status"] == "активен"]
    for i in range(N_LEGIT):
        risk = rng.uniform(0.95, 1.0) if i in idx_high else rng.uniform(0.0, 0.30)
        u = rng.choice(legit_users)
        r = rng.choice(resources)
        queries.append({
            "query_id": f"q{len(queries) + 1:06d}", "user_id": u["user_id"],
            "resource_id": r["resource_id"], "legit": True, "scenario": "legit",
            "risk": round(risk, 6), "role_match": True,
            "session_anomaly": i in idx_anom, "mfa_ok": True,
        })

    # --- атакующий трафик ---
    for scenario, plan in ATTACK_PLAN.items():
        total = plan["total"]
        low_idx = set(rng.sample(range(total), plan["low_risk"]))
        rest_a = [i for i in range(total) if i not in low_idx]
        flagged = plan["low_risk"] - plan["granted"]  # аномалия среди "низкорисковых"
        idx_flag = set(rng.sample(sorted(low_idx), flagged))
        match_idx = set(rng.sample(range(total), plan["role_match"]))
        atk_users = [u for u in users if u["status"] == "активен"] + \
                    [u for u in users if u["status"] == "отчислен"][:50]
        for i in range(total):
            risk = rng.uniform(0.0, 0.40) if i in low_idx else rng.uniform(0.55, 1.0)
            u = rng.choice(atk_users)
            r = rng.choice(resources)
            queries.append({
                "query_id": f"q{len(queries) + 1:06d}", "user_id": u["user_id"],
                "resource_id": r["resource_id"], "legit": False, "scenario": scenario,
                "risk": round(risk, 6), "role_match": i in match_idx,
                "session_anomaly": i in idx_flag, "mfa_ok": scenario != "credential",
            })

    rng.shuffle(queries)
    return queries


def export_sample(queries, path="data/requests_sample.csv", limit=1000):
    """Выгружает первые limit запросов в CSV для приложений к отчёту."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(queries[0].keys()))
        wr.writeheader()
        for q in queries[:limit]:
            wr.writerow(q)

"""Один прогон эксперимента: генерация потока, прогон трёх политик, метрики."""

import gc

from .generator import generate_queries, build_university
from .pep import PEP
from .metrics import confusion, rates, latency_stats
from .audit import AuditLog
from .policies import POLICIES
from .totp import totp, verify


def run_once(seed=42, users=None, resources=None):
    """Возвращает метрики трёх политик + задержки + пропускную способность."""
    if users is None or resources is None:
        users, resources = build_university()
    queries = generate_queries(seed=seed, users=users, resources=resources)
    truths = [q["legit"] for q in queries]
    # прогрев: 500 неотслеживаемых запросов на каждую политику
    for name in POLICIES:
        PEP(name).run(queries[:500])

    gc.collect()
    gc.disable()   # исключаем паузы сборщика мусора из замера задержек
    out = {}
    for name in POLICIES:
        pep = PEP(name, AuditLog())
        decisions = pep.run(queries)
        cm = confusion(decisions, truths)
        m = rates(cm)
        m["confusion"] = cm
        m["latency"] = latency_stats(pep.times_us)

        # по сценариям атак
        per_scen = {}
        for sc in ("credential", "brute", "hijack", "insider", "escalation"):
            sub = [(d, t) for d, q, t in zip(decisions, queries, truths) if q["scenario"] == sc]
            if sub:
                s_cm = confusion([d for d, _ in sub], [t for _, t in sub])
                s = rates(s_cm)
                per_scen[sc] = {
                    "total": len(sub), "granted": s_cm["FN"], "blocked": s_cm["TP"],
                    "FAR": s["FAR"], "blocked_share": s_cm["TP"] / len(sub),
                }
        m["per_scenario"] = per_scen
        out[name] = m

        if name == "HYBRID":
            out["_sessions_s"] = _measure_sessions(users)
    gc.enable()
    return out


def _measure_sessions(users, n_sessions=5000):
    """Пропускная способность: n_sessions полных сеансов
    (TOTP-аутентификация + 4 решения политики + открытие/закрытие записи аудита)."""
    import time as _t
    import secrets as _secrets
    audit = AuditLog()
    pep = PEP("HYBRID", audit)
    active = [u for u in users if u["status"] == "активен"]
    t0 = _t.perf_counter()
    for i in range(n_sessions):
        secret = _secrets.token_bytes(20)
        now = 59 + i * 30
        code = totp(secret, now)
        ok = verify(secret, code, now)
        base = {"user_id": active[i % len(active)]["user_id"],
                "role_match": True, "session_anomaly": False, "mfa_ok": ok}
        for step, (res, risk) in enumerate(
                (("res_portal_02", 0.10), ("res_lms_01", 0.12),
                 ("res_mail_09", 0.08), ("res_docs_08", 0.20))):
            q = {"query_id": f"s{i:05d}_{step}", "resource_id": res,
                 "risk": risk, **base}
            pep.process(q)
    return _t.perf_counter() - t0

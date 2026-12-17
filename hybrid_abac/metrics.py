"""Метрики эффективности: FAR, FRR, точность, F1, задержки."""

import statistics


def confusion(decisions, truths):
    """Матрица ошибок: truths=True -> запрос легитимный.

    TP - атаки заблокированы, FN - атаки пропущены,
    TN - легитимные пропущены, FP - легитимные заблокированы.
    """
    tp = fn = tn = fp = 0
    for granted, legit in zip(decisions, truths):
        if legit:
            if granted: tn += 1
            else: fp += 1
        else:
            if granted: fn += 1
            else: tp += 1
    return {"TP": tp, "FN": fn, "TN": tn, "FP": fp}


def rates(cm):
    total = cm["TP"] + cm["FN"] + cm["TN"] + cm["FP"]
    n_att = cm["TP"] + cm["FN"]
    n_legit = cm["TN"] + cm["FP"]
    far = cm["FN"] / n_att if n_att else 0.0
    frr = cm["FP"] / n_legit if n_legit else 0.0
    acc = (cm["TP"] + cm["TN"]) / total if total else 0.0
    prec = cm["TP"] / (cm["TP"] + cm["FP"]) if (cm["TP"] + cm["FP"]) else 0.0
    rec = cm["TP"] / n_att if n_att else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {"FAR": far, "FRR": frr, "accuracy": acc,
            "precision": prec, "recall": rec, "F1": f1}


def latency_stats(times_ms):
    """Статистика задержек в микросекундах: среднее и p95."""
    if not times_ms:
        return {"mean": 0.0, "p95": 0.0}
    s = sorted(times_ms)
    idx = min(len(s) - 1, max(0, int(round(0.95 * len(s))) - 1))
    return {"mean": statistics.fmean(s), "p95": s[idx]}

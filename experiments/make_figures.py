"""Построение иллюстративных графиков по результатам эксперимента.

Запуск:  python experiments/make_figures.py
"""

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.generator import generate_queries
from hybrid_abac.policies import abac_decide, rbac_decide

POLICIES = ("RBAC", "ABAC", "HYBRID")
SCENARIOS = ("credential", "brute", "hijack", "insider", "escalation")
SCEN_RU = {"credential": "Кража учётных данных", "brute": "Подбор пароля",
           "hijack": "Перехват сеанса", "insider": "Внутренний нарушитель",
           "escalation": "Повышение привилегий"}


def main() -> None:
    res = json.loads(Path("results/experiment_results.json").read_text(encoding="utf-8"))
    agg = res["aggregate"]
    Path("figures").mkdir(exist_ok=True)

    # Рис. 1 - FAR и FRR трёх политик
    fig, ax = plt.subplots(figsize=(7, 4.2))
    x = range(len(POLICIES))
    width = 0.38
    far = [agg[p]["FAR"]["mean"] * 100 for p in POLICIES]
    frr = [agg[p]["FRR"]["mean"] * 100 for p in POLICIES]
    ax.bar([i - width / 2 for i in x], far, width, label="FAR (пропуск атак)")
    ax.bar([i + width / 2 for i in x], frr, width, label="FRR (блокировка своих)")
    for i, v in enumerate(far):
        ax.text(i - width / 2, v + 0.8, f"{v:.2f}", ha="center", fontsize=9)
    for i, v in enumerate(frr):
        ax.text(i + width / 2, v + 0.8, f"{v:.2f}", ha="center", fontsize=9)
    ax.set_xticks(list(x)); ax.set_xticklabels(POLICIES)
    ax.set_ylabel("Доля, %")
    ax.set_title("FAR и FRR трёх моделей контроля доступа (среднее за 5 прогонов)")
    ax.legend(); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig("figures/fig1_far_frr.png", dpi=150); plt.close(fig)

    # Рис. 2 - блокировка атак по сценариям
    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    width = 0.26
    for k, pol in enumerate(POLICIES):
        vals = [agg[pol]["per_scenario"][sc]["blocked_share"] * 100 for sc in SCENARIOS]
        pos = [i + (k - 1) * width for i in range(len(SCENARIOS))]
        ax.bar(pos, vals, width, label=pol)
    ax.set_xticks(range(len(SCENARIOS)))
    ax.set_xticklabels([SCEN_RU[s] for s in SCENARIOS], rotation=12, fontsize=8)
    ax.set_ylabel("Заблокировано атак, %")
    ax.set_title("Эффективность блокировки по сценариям атак")
    ax.legend(); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig("figures/fig2_scenarios.png", dpi=150); plt.close(fig)

    # Рис. 3 - распределение задержек гибридной модели
    sample = json.loads(Path("results/latency_sample.json").read_text(encoding="utf-8"))
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.hist(sample, bins=60, color="#4472c4", alpha=0.8)
    lat = agg["HYBRID"]["latency"]
    ax.axvline(lat["mean_us"], color="darkorange", lw=2,
               label=f"среднее = {lat['mean_us']:.2f} мкс")
    ax.axvline(lat["p95_us"], color="crimson", lw=2, ls="--",
               label=f"p95 = {lat['p95_us']:.2f} мкс")
    ax.set_xlabel("Задержка обработки запроса, мкс")
    ax.set_ylabel("Частота")
    ax.set_title("Распределение задержек гибридной модели (PEP: решение + аудит)")
    ax.legend(); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig("figures/fig3_latency.png", dpi=150); plt.close(fig)

    # Рис. 4 - чувствительность к порогу риска (на прогоне с seed=1)
    queries = generate_queries(seed=1)
    n_att = sum(1 for q in queries if not q["legit"])
    n_leg = len(queries) - n_att
    taus, fars, frrs = [], [], []
    for t10 in range(0, 105, 5):
        tau = t10 / 100
        taus.append(tau)
        g_att = sum(1 for q in queries if not q["legit"]
                    and q["risk"] < tau and not q["session_anomaly"])
        d_leg = sum(1 for q in queries if q["legit"]
                    and (q["risk"] >= tau or q["session_anomaly"]))
        fars.append(g_att / n_att * 100)
        frrs.append(d_leg / n_leg * 100)
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.plot(taus, fars, label="FAR (гибрид)", color="crimson")
    ax.plot(taus, frrs, label="FRR (гибрид)", color="#4472c4")
    op = 0.40
    ax.axvline(op, color="gray", ls=":", label=f"рабочая точка τ = {op:.2f}")
    ax.set_xlabel("Порог риска τ")
    ax.set_ylabel("Доля, %")
    ax.set_title("Чувствительность гибридной модели к порогу риска")
    ax.legend(); ax.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig("figures/fig4_threshold.png", dpi=150); plt.close(fig)
    print("Графики сохранены в figures/")


if __name__ == "__main__":
    main()

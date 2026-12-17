"""Полный эксперимент: 5 прогонов, агрегация метрик, выгрузка результатов.

Запуск из корня проекта:  python experiments/run_experiment.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hybrid_abac.experiment import run_once
from hybrid_abac.generator import build_university, export_sample, N_RUNS

POLICY_KEYS = ("FAR", "FRR", "accuracy", "precision", "recall", "F1")
SCENARIOS = ("credential", "brute", "hijack", "insider", "escalation")


def main() -> None:
    users, resources = build_university()
    export_sample(__import__("hybrid_abac.generator", fromlist=["generate_queries"])
                  .generate_queries(seed=1, users=users, resources=resources),
                  "data/requests_sample.csv", limit=1000)

    runs = []
    for seed in range(1, N_RUNS + 1):
        r = run_once(seed, users, resources)
        runs.append(r)
        print(f"Прогон {seed}/{N_RUNS}: FAR HYBRID = {r['HYBRID']['FAR'] * 100:.2f} %")

    def mean(vals):
        return sum(vals) / len(vals)

    agg = {}
    for name in ("RBAC", "ABAC", "HYBRID"):
        agg[name] = {}
        for key in POLICY_KEYS:
            vals = [r[name][key] for r in runs]
            m = mean(vals)
            agg[name][key] = {"mean": m,
                              "std": (sum((v - m) ** 2 for v in vals) / len(vals)) ** 0.5}
        agg[name]["latency"] = {
            "mean_us": mean([r[name]["latency"]["mean"] for r in runs]),
            "p95_us": mean([r[name]["latency"]["p95"] for r in runs]),
        }
        agg[name]["per_scenario"] = {
            sc: {"blocked_share": mean([r[name]["per_scenario"][sc]["blocked_share"]
                                        for r in runs]),
                 "granted": mean([r[name]["per_scenario"][sc]["granted"] for r in runs])}
            for sc in SCENARIOS}
    agg["sessions_5000_s"] = mean([r["_sessions_s"] for r in runs])

    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)
    (results_dir / "experiment_results.json").write_text(
        json.dumps({"aggregate": agg, "n_runs": N_RUNS}, ensure_ascii=False, indent=2),
        encoding="utf-8")

    with open(results_dir / "metrics_summary.csv", "w", encoding="utf-8") as f:
        f.write("Политика;FAR,%;FRR,%;Точность,%;F1;p95 задержки,мкс\n")
        for name in ("RBAC", "ABAC", "HYBRID"):
            a = agg[name]
            f.write(f"{name};{a['FAR']['mean'] * 100:.2f};{a['FRR']['mean'] * 100:.2f};"
                    f"{a['accuracy']['mean'] * 100:.2f};{a['F1']['mean']:.3f};"
                    f"{a['latency']['p95_us']:.2f}\n")

    print("\nИтоговые метрики (среднее за 5 прогонов):")
    for name in ("RBAC", "ABAC", "HYBRID"):
        a = agg[name]
        print(f"  {name}: FAR={a['FAR']['mean'] * 100:.2f}% FRR={a['FRR']['mean'] * 100:.2f}% "
              f"acc={a['accuracy']['mean'] * 100:.2f}% F1={a['F1']['mean']:.3f} "
              f"p95={a['latency']['p95_us']:.2f}мкс")
    print(f"  5000 сеансов: {agg['sessions_5000_s']:.3f} с")


if __name__ == "__main__":
    main()

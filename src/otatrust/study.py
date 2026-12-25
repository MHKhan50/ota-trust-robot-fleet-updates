"""Run both experiments and write results/ (JSON, CSV, Markdown and figures)."""
from __future__ import annotations

import csv
import json
import pathlib
import statistics as st

from .clients import DESCRIPTIONS, DESIGNS
from .rollout import DEFECT_COMMON_REV, DEFECT_RARE_REV, GOOD, WAVES, simulate, summarise
from .scenarios import SCENARIOS, run_all

UPDATES = {"healthy release": GOOD, "defect on 5% revision": DEFECT_RARE_REV, "defect on 25% revision": DEFECT_COMMON_REV}
RUNS = 2000
BLUE, YELLOW, RED, GREEN = "#1f5fbf", "#f2c200", "#d62828", "#7fcf7f"


def _ci(xs: list[float]) -> tuple[float, float]:
    xs = sorted(xs)
    return xs[int(0.025 * len(xs))], xs[int(0.975 * len(xs)) - 1]


def run(out: pathlib.Path = pathlib.Path("results")) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    matrix = run_all()
    with open(out / "attack_matrix.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(matrix[0])); w.writeheader(); w.writerows(matrix)
    attacks = [s.name for s in SCENARIOS if s.kind == "attack"]
    blocked = {d: sum(r["correct"] for r in matrix if r["design"] == d and r["kind"] == "attack") for d in DESIGNS}
    legit_ok = {d: sum(r["correct"] for r in matrix if r["design"] == d and r["kind"] == "legitimate") for d in DESIGNS}

    rollout = {}
    for uname, upd in UPDATES.items():
        for strat in WAVES:
            rows = [simulate(strat, upd, False, seed) for seed in range(RUNS)]
            m = summarise(rows)
            m["failed_boots_95"] = _ci([r["failed_boots"] for r in rows])
            rollout[f"{uname} | {strat}"] = m
    summary = {"designs": DESCRIPTIONS, "attacks": len(attacks), "attacks_blocked": blocked,
               "legitimate_scenarios": 2, "legitimate_working": legit_ok, "rollout_runs": RUNS,
               "fleet_size": 1000, "rollout": rollout}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    _markdown(out, matrix, summary)
    _figure(out, matrix, summary)
    return summary


def _markdown(out, matrix, summary):
    L = ["# Results", "", "## Update-client designs against nine attacks and two legitimate changes", "",
         "| Scenario | " + " | ".join(DESIGNS) + " |", "|---|" + "---|" * len(DESIGNS)]
    for s in SCENARIOS:
        cells = {r["design"]: r["verdict"] for r in matrix if r["scenario"] == s.name}
        L.append(f"| {s.name} | " + " | ".join(cells[d] for d in DESIGNS) + " |")
    L += ["", "Attacks blocked: " + ", ".join(f"{d} {v}/{summary['attacks']}" for d, v in summary["attacks_blocked"].items()),
          "", f"## Staged rollout ({summary['rollout_runs']} runs, fleet of 1,000, single-slot robots)", "",
          "| Update | Strategy | Failed boots (mean) | 95% range | Robots exposed | Halted |", "|---|---|---|---|---|---|"]
    for k, m in summary["rollout"].items():
        u, s = k.split(" | ")
        lo, hi = m["failed_boots_95"]
        L.append(f"| {u} | {s} | {m['mean_failed_boots']:.1f} | {lo}-{hi} | {m['mean_exposed']:.0f} | {m['halt_rate']:.1%} |")
    (out / "summary.md").write_text("\n".join(L) + "\n")


def _figure(out, matrix, summary):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 5.2), gridspec_kw={"width_ratios": [1.25, 1]})
    names = [s.name for s in SCENARIOS]
    colour = {"works": GREEN, "safe": GREEN, "detected": GREEN, "unsafe": RED, "blocked": YELLOW}
    for i, n in enumerate(names):
        for j, d in enumerate(DESIGNS):
            v = next(r["verdict"] for r in matrix if r["scenario"] == n and r["design"] == d)
            a.add_patch(plt.Rectangle((j, i), 0.94, 0.9, color=colour[v]))
            a.text(j + 0.47, i + 0.45, v, ha="center", va="center", fontsize=8)
    a.set_xlim(0, len(DESIGNS)); a.set_ylim(len(names), 0)
    a.set_xticks([j + 0.47 for j in range(len(DESIGNS))], [d.replace("_", "\n") for d in DESIGNS], fontsize=9)
    a.set_yticks([i + 0.45 for i in range(len(names))], names, fontsize=8.5)
    a.tick_params(length=0); [a.spines[s].set_visible(False) for s in a.spines]
    a.set_title("Client designs vs attacks", loc="left", fontsize=11)
    a.legend(handles=[Patch(color=GREEN, label="safe / works"), Patch(color=RED, label="attack succeeds"),
                      Patch(color=YELLOW, label="legitimate update blocked")],
             loc="upper center", bbox_to_anchor=(0.45, -0.1), ncol=3, frameon=False, fontsize=8.5)

    ups = list(UPDATES)[1:]
    strats = list(WAVES)
    cols = {"all_at_once": RED, "staged_pooled": YELLOW, "staged_per_revision": BLUE}
    w = 0.26
    for k, s in enumerate(strats):
        vals = [summary["rollout"][f"{u} | {s}"]["mean_failed_boots"] for u in ups]
        bars = b.bar([i + (k - 1) * w for i in range(len(ups))], vals, w - 0.03, color=cols[s], label=s.replace("_", " "))
        for bar, v in zip(bars, vals):
            b.text(bar.get_x() + bar.get_width() / 2, v * 1.15, f"{v:.1f}", ha="center", fontsize=8.5)
    b.set_yscale("log"); b.set_ylim(0.5, 600)
    b.set_xticks(range(len(ups)), ups)
    b.set_ylabel("Robots with a failed boot (mean, log scale)")
    b.set_title("Defective update on a fleet of 1,000", loc="left", fontsize=11)
    b.legend(frameon=False, fontsize=8.5, loc="upper left")
    [b.spines[s].set_visible(False) for s in ("top", "right")]
    b.grid(axis="y", color="#ddd", lw=0.6); b.set_axisbelow(True)
    plt.tight_layout()
    plt.savefig(out / "ota_trust_results.png", dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    s = run()
    print(json.dumps({"attacks_blocked": s["attacks_blocked"], "legitimate_working": s["legitimate_working"]}))

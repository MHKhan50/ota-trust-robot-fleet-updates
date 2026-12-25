"""Staged rollout of an update across a robot fleet, with and without automatic A/B rollback.

A fleet has several hardware revisions. A defective update fails to boot mainly on one revision (the common real
pattern: a driver or bootloader change that breaks one board). Strategies push the update in waves and halt when the
failure rate in a wave crosses a threshold. On a single-slot robot a failed boot needs a technician ("bricked"); with
A/B slots and a boot counter the robot reverts to the old slot by itself and is only briefly offline.

Two halt rules are compared:

* ``staged_pooled``: random waves; halt when a wave has at least 2 failures and more than 2% of it failed.
* ``staged_per_revision``: every wave includes at least one robot of each hardware revision still waiting; halt
  when any revision in the wave has at least one failure and more than ``rev_halt_rate`` of that revision failed.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

WAVES = {
    "all_at_once": [1.0],
    "staged_pooled": [0.01, 0.05, 0.25, 1.0],
    "staged_per_revision": [0.01, 0.05, 0.25, 1.0],
}


@dataclass(frozen=True)
class Fleet:
    size: int = 1000
    revisions: tuple = (("rev-A", 0.70), ("rev-B", 0.25), ("rev-C", 0.05))

    def build(self, rng: random.Random) -> list[str]:
        out = []
        for name, share in self.revisions:
            out += [name] * round(self.size * share)
        rng.shuffle(out)
        return out[: self.size]


@dataclass(frozen=True)
class Update:
    """Boot-failure probability per hardware revision."""
    fail: dict

    def p(self, rev: str) -> float:
        return self.fail.get(rev, self.fail.get("*", 0.0))


GOOD = Update({"*": 0.003})                       # background boot-failure rate of a healthy release
DEFECT_RARE_REV = Update({"rev-C": 0.9, "*": 0.003})  # breaks the 5% revision
DEFECT_COMMON_REV = Update({"rev-B": 0.9, "*": 0.003})


def _wave_members(devices: list[int], fleet: list[str], n: int, stratified: bool, rng: random.Random) -> list[int]:
    if not stratified:
        return devices[:n]
    # take at least one robot of every revision still waiting, then fill proportionally
    by_rev: dict[str, list[int]] = {}
    for d in devices:
        by_rev.setdefault(fleet[d], []).append(d)
    pick = [v[0] for v in by_rev.values()]
    rest = [d for d in devices if d not in set(pick)]
    return pick + rest[: max(0, n - len(pick))]


def simulate(strategy: str, update: Update, ab_slots: bool, seed: int, fleet_spec: Fleet = Fleet(),
             halt_rate: float = 0.02, min_failures: int = 2, rev_halt_rate: float = 0.2) -> dict:
    rng = random.Random(seed)
    fleet = fleet_spec.build(rng)
    waiting = list(range(len(fleet)))
    rng.shuffle(waiting)
    updated = failed = waves_run = 0
    halted = False
    done = 0
    for frac in WAVES[strategy]:
        target = round(frac * len(fleet))
        n = max(1, target - done)
        members = _wave_members(waiting, fleet, n, strategy == "staged_per_revision", rng)
        waves_run += 1
        outcome = {d: rng.random() < update.p(fleet[d]) for d in members}
        wave_fail = sum(outcome.values())
        failed += wave_fail
        updated += len(members) - wave_fail
        done += len(members)
        chosen = set(members)
        waiting = [d for d in waiting if d not in chosen]
        if frac >= 1.0:
            break
        if strategy == "staged_pooled" and wave_fail >= min_failures and wave_fail / len(members) > halt_rate:
            halted = True
            break
        if strategy == "staged_per_revision":
            per: dict[str, list[bool]] = {}
            for d, f in outcome.items():
                per.setdefault(fleet[d], []).append(f)
            if any(sum(v) >= 1 and sum(v) / len(v) > rev_halt_rate for v in per.values()):
                halted = True
                break
    return {"strategy": strategy, "ab_slots": ab_slots, "seed": seed, "updated": updated, "failed_boots": failed,
            "bricked": 0 if ab_slots else failed, "auto_reverted": failed if ab_slots else 0,
            "halted": halted, "waves": waves_run, "exposed": done}


def summarise(rows: list[dict]) -> dict:
    import statistics as st
    n = len(rows)
    srt = sorted(r["failed_boots"] for r in rows)
    return {"runs": n, "mean_failed_boots": st.mean(srt), "p95_failed_boots": srt[min(n - 1, int(0.95 * n))],
            "mean_bricked": st.mean(r["bricked"] for r in rows), "halt_rate": sum(r["halted"] for r in rows) / n,
            "mean_exposed": st.mean(r["exposed"] for r in rows), "mean_updated": st.mean(r["updated"] for r in rows)}

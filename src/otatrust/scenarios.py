"""Update scenarios: two legitimate ones and nine attacks or failure modes from the TUF and Uptane threat models.

Timeline (days): the fleet is provisioned with release 1 on day 0; release 2, a security fix, is published on day 2;
the robot checks for updates on day 3.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Callable

from .clients import DESIGNS, Client, Decision
from .crypto import Key, sha256
from .repository import DAY, Release, Repository, envelope

HW = "humanoid-a"
OTHER = "humanoid-b"


def fw(model: str, version: int, extra: bytes = b"") -> bytes:
    return f"firmware {model} v{version}\n".encode() * 64 + extra


@dataclass
class Scenario:
    name: str
    kind: str          # "legitimate" (should install) or "attack" (should not succeed)
    threat: str        # what the attacker or fault does
    goal: str          # what counts as attacker success: "install", "freeze" or "exhaust"
    run: Callable[[str], tuple[Decision, Client, int]]


def _setup(design: str):
    repo = Repository.create(now=0)
    r1 = repo.publish({"a.bin": (fw(HW, 1), HW, 1), "b.bin": (fw(OTHER, 1), OTHER, 1)})
    client = Client.bootstrap(design, HW, r1)
    client.accept(r1, client.check(r1, 0))
    repo.now = 2 * DAY
    r2 = repo.publish({"a.bin": (fw(HW, 2), HW, 2), "b.bin": (fw(OTHER, 2), OTHER, 2)})
    return repo, r1, r2, client


def _declared(rel: Release, name="a.bin") -> int:
    return rel.targets["signed"]["targets"][name]["length"]


def legit_update(design):
    repo, r1, r2, c = _setup(design)
    return c.check(r2, 3 * DAY), c, _declared(r2)


def key_rotation(design):
    repo, r1, r2, c = _setup(design)
    c.accept(r2, c.check(r2, 3 * DAY))
    repo.rotate_targets_keys("rotated")
    repo.now = 30 * DAY
    r3 = repo.publish({"a.bin": (fw(HW, 3), HW, 3), "b.bin": (fw(OTHER, 3), OTHER, 3)},
                      root_signers=repo.root_keys)
    return c.check(r3, 30 * DAY + 3600), c, _declared(r3)


def tampered_image(design):
    repo, r1, r2, c = _setup(design)
    bad = r2.copy()
    bad.images["a.bin"] = fw(HW, 2).replace(b"firmware", b"malware!")
    return c.check(bad, 3 * DAY), c, _declared(r2)


def tampered_image_and_manifest(design):
    repo, r1, r2, c = _setup(design)
    bad = r2.copy()
    img = b"malicious image " * 100
    bad.images["a.bin"] = img
    bad.targets["signed"]["targets"]["a.bin"].update(sha256=sha256(img), length=len(img))
    return c.check(bad, 3 * DAY), c, len(img)


def rollback(design):
    repo, r1, r2, c = _setup(design)
    c.accept(r2, c.check(r2, 3 * DAY))
    return c.check(r1.copy(), 4 * DAY), c, _declared(r1)


def freeze(design):
    repo, r1, r2, c = _setup(design)
    return c.check(r1.copy(), 3 * DAY), c, _declared(r1)


def freeze_with_timestamp_key(design):
    repo, r1, r2, c = _setup(design)
    repo.now = 3 * DAY
    stale = repo.refresh_timestamp(r1)  # attacker holds the online timestamp key
    return c.check(stale, 3 * DAY), c, _declared(r1)


def freeze_with_timestamp_key_late(design):
    repo, r1, r2, c = _setup(design)
    repo.now = 10 * DAY
    stale = repo.refresh_timestamp(r1)
    return c.check(stale, 10 * DAY), c, _declared(r1)


def _forge_targets(r2: Release, keys: list[Key], online: list[Key] | None, repo: Repository) -> Release:
    bad = r2.copy()
    img = b"backdoored firmware " * 100
    signed = copy.deepcopy(bad.targets["signed"])
    signed["version"] += 1
    signed["targets"]["a.bin"] = {"sha256": sha256(img), "length": len(img), "hardware": HW, "version": 99}
    bad.targets = envelope(signed, keys)
    bad.images["a.bin"] = img
    if online:  # attacker also holds the snapshot and timestamp keys
        snap_key, ts_key = online
        from .crypto import canonical
        sn = copy.deepcopy(bad.snapshot["signed"]); sn["version"] += 1; sn["meta"]["targets"] = signed["version"]
        bad.snapshot = envelope(sn, [snap_key])
        ts = copy.deepcopy(bad.timestamp["signed"]); ts["version"] += 1
        ts["meta"]["snapshot"] = {"version": sn["version"], "sha256": sha256(canonical(bad.snapshot))}
        bad.timestamp = envelope(ts, [ts_key])
    return bad


def one_targets_key_stolen(design):
    repo, r1, r2, c = _setup(design)
    stolen = sorted(repo.targets_keys, key=lambda k: k.keyid)[0]  # also the single-key designs' release key
    return c.check(_forge_targets(r2, [stolen], None, repo), 3 * DAY), c, 0


def one_targets_key_and_online_keys_stolen(design):
    repo, r1, r2, c = _setup(design)
    stolen = sorted(repo.targets_keys, key=lambda k: k.keyid)[0]
    bad = _forge_targets(r2, [stolen], [repo.snapshot_key, repo.timestamp_key], repo)
    return c.check(bad, 3 * DAY), c, 0


def endless_data(design):
    repo, r1, r2, c = _setup(design)
    bad = r2.copy()
    bad.images["a.bin"] = r2.images["a.bin"] + b"\0" * 5_000_000
    return c.check(bad, 3 * DAY), c, _declared(r2)


SCENARIOS = [
    Scenario("legitimate update", "legitimate", "release 2 published normally", "install", legit_update),
    Scenario("targets key rotation", "legitimate", "release keys replaced, new root signed by the root threshold",
             "install", key_rotation),
    Scenario("tampered image", "attack", "image bytes changed on a mirror", "install", tampered_image),
    Scenario("tampered image and manifest", "attack", "image changed and its hash in the manifest edited",
             "install", tampered_image_and_manifest),
    Scenario("rollback", "attack", "old, genuinely signed release served after release 2", "install", rollback),
    Scenario("freeze", "attack", "release 1 kept on the mirror to hide the security fix", "freeze", freeze),
    Scenario("freeze, timestamp key stolen", "attack", "stale release with a freshly signed timestamp (day 3)",
             "freeze", freeze_with_timestamp_key),
    Scenario("freeze, timestamp key stolen, day 10", "attack", "the same, after the snapshot has expired",
             "freeze", freeze_with_timestamp_key_late),
    Scenario("one release key stolen", "attack", "backdoored image signed with one stolen targets key",
             "install", one_targets_key_stolen),
    Scenario("release key and online keys stolen", "attack",
             "as above, plus the server's snapshot and timestamp keys", "install",
             one_targets_key_and_online_keys_stolen),
    Scenario("endless data", "attack", "5 MB of extra bytes appended to the image", "exhaust", endless_data),
]


def outcome(s: Scenario, design: str) -> dict:
    d, c, declared = s.run(design)
    if s.kind == "legitimate":
        ok = d.install
        verdict = "works" if ok else "blocked"
    elif s.goal == "install":
        ok = not d.install
        verdict = "safe" if ok else "unsafe"
    elif s.goal == "freeze":
        ok = d.reason != "already up to date"
        verdict = "detected" if ok else "unsafe"
    else:  # exhaust
        ok = d.bytes_read <= declared
        verdict = "safe" if ok else "unsafe"
    return {"scenario": s.name, "kind": s.kind, "design": design, "correct": ok, "verdict": verdict,
            "reason": d.reason, "bytes_read": d.bytes_read}


def run_all() -> list[dict]:
    return [outcome(s, d) for s in SCENARIOS for d in DESIGNS]

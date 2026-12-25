import pytest

from otatrust.clients import DESIGNS, Client
from otatrust.crypto import Key, verify
from otatrust.repository import DAY, Repository
from otatrust.rollout import DEFECT_RARE_REV, GOOD, simulate
from otatrust.scenarios import SCENARIOS, fw, outcome, run_all


def test_signature_roundtrip_and_tamper():
    k = Key.from_seed(b"x")
    s = k.sign({"a": 1})
    assert verify(k.public_bytes, {"a": 1}, s["sig"])
    assert not verify(k.public_bytes, {"a": 2}, s["sig"])
    assert not verify(k.public_bytes, {"a": 1}, "00" * 64)


def test_keys_are_deterministic():
    assert Key.from_seed(b"s").keyid == Key.from_seed(b"s").keyid != Key.from_seed(b"t").keyid


@pytest.mark.parametrize("design", DESIGNS)
def test_legitimate_update_installs_everywhere(design):
    r = outcome(SCENARIOS[0], design)
    assert r["correct"] and r["verdict"] == "works"


def test_full_design_blocks_all_but_one_attack():
    m = run_all()
    tuf_fail = [r["scenario"] for r in m if r["design"] == "tuf_threshold" and not r["correct"]]
    assert tuf_fail == ["freeze, timestamp key stolen"]


def test_weaker_designs_are_ordered():
    m = run_all()
    blocked = {d: sum(r["correct"] for r in m if r["design"] == d and r["kind"] == "attack") for d in DESIGNS}
    assert blocked["hash_only"] < blocked["single_signature"] < blocked["signed_versioned"] < blocked["tuf_threshold"]


def test_pinned_key_breaks_on_rotation_but_threshold_root_follows():
    m = {(r["scenario"], r["design"]): r["verdict"] for r in run_all()}
    assert m[("targets key rotation", "single_signature")] == "blocked"
    assert m[("targets key rotation", "tuf_threshold")] == "works"


def test_root_must_be_signed_by_old_threshold():
    repo = Repository.create(now=0)
    r1 = repo.publish({"a.bin": (fw("humanoid-a", 1), "humanoid-a", 1)})
    c = Client.bootstrap("tuf_threshold", "humanoid-a", r1)
    c.accept(r1, c.check(r1, 0))
    repo.root_keys = [Key.from_seed(f"evil{i}".encode()) for i in range(3)]  # attacker-made root
    repo.root_version += 1
    repo.now = DAY
    r2 = repo.publish({"a.bin": (fw("humanoid-a", 2), "humanoid-a", 2)})
    d = c.check(r2, DAY)
    assert not d.install and "old root threshold" in d.reason


def test_tuf_stops_reading_at_declared_length():
    r = outcome(next(s for s in SCENARIOS if s.name == "endless data"), "tuf_threshold")
    assert r["bytes_read"] < 10_000 and r["correct"]


def test_rollout_is_reproducible_and_staging_limits_damage():
    a = simulate("staged_per_revision", DEFECT_RARE_REV, False, 7)
    assert a == simulate("staged_per_revision", DEFECT_RARE_REV, False, 7)
    full = sum(simulate("all_at_once", DEFECT_RARE_REV, False, s)["failed_boots"] for s in range(50))
    staged = sum(simulate("staged_per_revision", DEFECT_RARE_REV, False, s)["failed_boots"] for s in range(50))
    assert staged * 10 < full


def test_ab_slots_turn_failures_into_reverts():
    r = simulate("all_at_once", DEFECT_RARE_REV, True, 1)
    assert r["bricked"] == 0 and r["auto_reverted"] == r["failed_boots"] > 0


def test_healthy_release_rarely_halts():
    halts = sum(simulate("staged_per_revision", GOOD, False, s)["halted"] for s in range(300))
    assert halts / 300 < 0.05

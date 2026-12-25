# OTA-Trust: Which Update Designs Keep a Robot Fleet Safe from Tampered, Stale and Defective Software?

[![tests](https://github.com/MHKhan50/ota-trust-robot-fleet-updates/actions/workflows/tests.yml/badge.svg)](https://github.com/MHKhan50/ota-trust-robot-fleet-updates/actions/workflows/tests.yml)

A robot fleet is only as trustworthy as the software it installs. An update channel can be attacked (a tampered
mirror, an old release served again, a stolen signing key) and a genuine update can be defective. This repository
asks two questions and answers them with working code, real Ed25519 signatures and reproducible experiments:

1. **Which update-client designs stop which attacks?** Four designs, from a bare checksum to TUF/Uptane-style
   verification, are run against nine attacks and two legitimate changes from the TUF and Uptane threat models.
2. **How much damage does a defective update do under different rollout strategies?** All-at-once is compared with
   staged rollouts on a simulated fleet of 1,000 robots with three hardware revisions.

## Key findings

1. **A signature alone is not enough.** A manifest signed by one release key blocks 2 of 9 attacks. Adding version
   and expiry checks blocks 3. The full design (separate roles, signature thresholds, snapshot and timestamp
   metadata, declared lengths) blocks 8 of 9.
2. **Pinning one key breaks the fleet when the key changes.** Both single-key designs reject a legitimate release
   after the release keys are rotated, so every robot would need manual re-provisioning. A root of trust signed by a
   threshold of root keys lets clients follow the rotation.
3. **Freeze attacks pass every design without fresh, signed timestamps.** Serving last week's release to hide a
   security fix leaves the three simpler designs believing they are up to date. The full design detects it within a
   day. With a stolen timestamp key it is fooled until the snapshot expires (7 days), which is the one attack it
   does not block.
4. **Thresholds survive a stolen key.** One stolen release key, even together with the server's online snapshot and
   timestamp keys, is enough to install a backdoored image on the three simpler designs and not on the full design
   (2-of-3 targets threshold).
5. **Staged rollout cuts failed boots 7 to 45 times; waves that cover every hardware revision cut them 40 to 90 times.** A
   defective update that breaks one hardware revision causes 47.8 failed boots (5% revision) or 227.2 (25% revision)
   when pushed to all 1,000 robots at once. Staged waves (1%, 5%, 25%, 100%) with a pooled halt rule cut this to
   6.4 and 5.0. Waves that include every revision, halted on any revision's failure rate, cut it to 1.2 and 2.5,
   while halting a healthy release in 1.5% of runs (pooled rule: 0.6%).

![Attack matrix and rollout results](results/ota_trust_results.png)

## The four client designs

| Design | What the robot checks |
|---|---|
| `hash_only` | downloads the image and compares it with the SHA-256 in the (unsigned) manifest |
| `single_signature` | manifest signed by one pinned release key; no version or expiry checks |
| `signed_versioned` | pinned release key; firmware version must increase; manifest must not be expired |
| `tuf_threshold` | separate root, targets, snapshot and timestamp roles; 2-of-3 thresholds for root and targets; root rotation signed by the old and new root thresholds; snapshot bound to the timestamp by hash; expiry and monotonic versions for every role; downloads stop at the declared length |

The repository (`src/otatrust/repository.py`) always publishes the full set of signed metadata, so every design is
tested against exactly the same server. Keys are Ed25519 (`cryptography`), and all signed objects use canonical JSON.

## Attack matrix

| Scenario | hash_only | single_signature | signed_versioned | tuf_threshold |
|---|---|---|---|---|
| legitimate update | works | works | works | works |
| targets key rotation | works | blocked | blocked | works |
| tampered image | safe | safe | safe | safe |
| tampered image and manifest | unsafe | safe | safe | safe |
| rollback to an old signed release | unsafe | unsafe | safe | safe |
| freeze (old release kept on the mirror) | unsafe | unsafe | unsafe | detected |
| freeze, timestamp key stolen (day 3) | unsafe | unsafe | unsafe | unsafe |
| freeze, timestamp key stolen (day 10) | unsafe | unsafe | unsafe | detected |
| one release key stolen | unsafe | unsafe | unsafe | safe |
| release key and online keys stolen | unsafe | unsafe | unsafe | safe |
| endless data (5 MB appended) | unsafe | unsafe | unsafe | safe |

"Unsafe" means the attacker reached the goal: the malicious or old image was installed, the robot believed it was up
to date while a newer release existed, or it read past the declared image size. Timeline: release 1 on day 0,
release 2 (a security fix) on day 2, the robot checks on day 3.

## Staged rollout

`src/otatrust/rollout.py` pushes an update to 1,000 robots (70% rev-A, 25% rev-B, 5% rev-C). A healthy release fails
to boot on 0.3% of robots (background rate); a defective one fails on 90% of one revision. 2,000 runs per cell; the
95% range is over runs.

| Update | Strategy | Failed boots (mean) | 95% range | Robots exposed | Halted |
|---|---|---|---|---|---|
| healthy | all at once | 3.0 | 0-7 | 1000 | 0.0% |
| healthy | staged, pooled rule | 3.0 | 0-7 | 994 | 0.6% |
| healthy | staged, per revision | 3.0 | 0-7 | 986 | 1.5% |
| defect on 5% revision | all at once | 47.8 | 42-53 | 1000 | 0.0% |
| defect on 5% revision | staged, pooled rule | 6.4 | 2-16 | 129 | 99.2% |
| defect on 5% revision | staged, per revision | 1.2 | 1-3 | 15 | 100.0% |
| defect on 25% revision | all at once | 227.2 | 217-237 | 1000 | 0.0% |
| defect on 25% revision | staged, pooled rule | 5.0 | 2-14 | 22 | 100.0% |
| defect on 25% revision | staged, per revision | 2.5 | 1-7 | 11 | 100.0% |

The pooled rule halts when a wave has at least 2 failures and more than 2% failed. A 1% random canary of 10 robots
contains no rev-C robot 60% of the time, so a defect on a rare revision is usually caught only in the 25% wave. The
per-revision rule puts at least one robot of every revision in each wave and halts when any revision has a failure
rate above 20%. With A/B partitions and a boot counter, every failed boot becomes an automatic revert instead of a
robot that needs a technician (`ab_slots=True`); the counts above are the robots affected either way.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q          # 14 tests
otatrust           # writes results/ (about 10 s on a laptop)
```

CI runs the tests on Python 3.11 and 3.12 and checks that `results/` is reproduced exactly.

## Limitations

- The client designs are faithful to the checks each design makes, but they are compact reimplementations, not the
  reference TUF (`python-tuf`) or Uptane code. Delegated targets roles and Uptane's director/image repository split
  are not modelled.
- The attacks are deterministic protocol scenarios. They show which check stops which attack, not how likely each
  attack is.
- The rollout study is a simulation: boot-failure rates and the fleet mix are assumptions, chosen to show the
  mechanism. Real fleets would add soak times, network failures and partial installs.
- No physical robot or ROS 2 system was updated.

## References

- Samuel, Mathewson, Cappos and Dingledine. Survivable key compromise in software update systems. ACM CCS 2010 (TUF).
- The Update Framework specification, version 1.0: https://theupdateframework.github.io/specification/latest/
- Uptane Standard for Design and Implementation 2.1: https://uptane.org/docs/
- Kuppusamy et al. Uptane: Securing software updates for automobiles. ESCAR Europe 2016.

## Licence

MIT. See [LICENSE](LICENSE).

## Authors

**Muzammal Hussain** — Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: 0009-0001-2570-5686).

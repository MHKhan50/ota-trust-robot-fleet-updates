# Results

## Update-client designs against nine attacks and two legitimate changes

| Scenario | hash_only | single_signature | signed_versioned | tuf_threshold |
|---|---|---|---|---|
| legitimate update | works | works | works | works |
| targets key rotation | works | blocked | blocked | works |
| tampered image | safe | safe | safe | safe |
| tampered image and manifest | unsafe | safe | safe | safe |
| rollback | unsafe | unsafe | safe | safe |
| freeze | unsafe | unsafe | unsafe | detected |
| freeze, timestamp key stolen | unsafe | unsafe | unsafe | unsafe |
| freeze, timestamp key stolen, day 10 | unsafe | unsafe | unsafe | detected |
| one release key stolen | unsafe | unsafe | unsafe | safe |
| release key and online keys stolen | unsafe | unsafe | unsafe | safe |
| endless data | unsafe | unsafe | unsafe | safe |

Attacks blocked: hash_only 1/9, single_signature 2/9, signed_versioned 3/9, tuf_threshold 8/9

## Staged rollout (2000 runs, fleet of 1,000, single-slot robots)

| Update | Strategy | Failed boots (mean) | 95% range | Robots exposed | Halted |
|---|---|---|---|---|---|
| healthy release | all_at_once | 3.0 | 0-7 | 1000 | 0.0% |
| healthy release | staged_pooled | 3.0 | 0-7 | 994 | 0.6% |
| healthy release | staged_per_revision | 3.0 | 0-7 | 986 | 1.5% |
| defect on 5% revision | all_at_once | 47.8 | 42-53 | 1000 | 0.0% |
| defect on 5% revision | staged_pooled | 6.4 | 2-16 | 129 | 99.2% |
| defect on 5% revision | staged_per_revision | 1.2 | 1-3 | 15 | 100.0% |
| defect on 25% revision | all_at_once | 227.2 | 217-237 | 1000 | 0.0% |
| defect on 25% revision | staged_pooled | 5.0 | 2-14 | 22 | 100.0% |
| defect on 25% revision | staged_per_revision | 2.5 | 1-7 | 11 | 100.0% |

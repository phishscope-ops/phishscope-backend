# Which model production runs, and how to reproduce it

Last verified: 2026-12-12, against the live service.

## Production

- SMS: `sms_xgb_v4.5.0`
- URL: `url_xgb_v0.0.1-test`

Verified by calling `/api/warmup` on the live service with a session, which reports the models that
actually loaded, not the ones the registry wishes were active.

## Reproducible

`sms_xgb_v4.5.0` is reproducible from this repository alone:

- artifact: `models/sms_xgb_v4.5.0.joblib`
- sha256: `01709880e9b0fab4fca00091f0c4a6c8f33481c467197747fae2e972d6da1cd1`
- that value is identical to `artifact_sha256` in `models/sms_xgb_v4.5.0_metrics.json`
- feature space: the 1,514 names listed in `feature_names` in the same metrics file, fed from
  `app/analysis/sms_text.extract_sms_features` plus `models/sms_tfidf_vocab.json` and
  `models/known_domains.json`
- threshold: 0.5, also from the metrics file

Checked by loading the artifact, rebuilding the feature vector in `feature_names` order, and scoring the
fixed evaluation set. On the 22 items also pushed through the live API, the local decision agreed with the
live verdict 21 times out of 22; the one difference is a message production flags by rule, where the model
probability is 0.007.

## v4.6.0 is gone, on purpose

`sms_xgb_v4.6.0` was never active. Its artifact was committed as two directories with one file each
(part1 and part4) and parts 2 and 3 never existed, so it could not be assembled. The remnants were
deleted on 2026-12-12 rather than left in place to be mistaken for a usable model. If a real v4.6.0
artifact exists somewhere, it has to be uploaded as three proper files before it means anything.

## How to score a candidate before shipping it

1. Load the incumbent and the candidate.
2. Build features in `feature_names` order for every item in `eval/FixedEval_v1.jsonl`.
3. Report recall on malicious and false alarms on benign, separately, plus the Egyptian items separately,
   because the model catches almost none of those and the rules do.

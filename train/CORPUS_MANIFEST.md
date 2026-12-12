# Training corpus v1 (2026-12-12)

The data file is 1,478,571 bytes, above the size this repo's web editor can commit, so the corpus
itself lives in Kazem's Google Drive and this file is the pointer plus the checksums.

- File: `TrainingCorpus_v1_2026-12-12.jsonl`
- Drive: https://drive.google.com/file/d/1UoL7gC9XWcTj5KB0QLjSG1VMPPplfmJS/view
- Size: 1,478,571 bytes
- sha256: `2c877987ffa60803c41a3be14009309e48ca2e43194ff144140490b27b9ef7f0`
- Items: 4,863 (495 malicious, 4,368 benign)
- Source: UCI SMS Spam Collection v1, every row except the 300 rows used in FixedEval_v1
- Overlap with the fixed evaluation set: asserted zero, by sha256 of the normalised text
- Language: English only. There is no durable Egyptian Arabic training data yet.

## Evaluation set it must never overlap

`eval/FixedEval_v1.jsonl`, sha256 `4eb449ea1015f668bfb7778f5882d1be8593641387cedd80b35fdc4eccadaf80`,
306 items. The corpus build script drops any row whose normalised-text hash appears in the eval set and
asserts the intersection is empty before writing the file.

## Round result, 2026-12-12

A candidate trained on this corpus scored recall 137/156 (87.8 percent) and 1 false alarm out of 150 on
FixedEval_v1. The incumbent sms_xgb_v4.5.0, which is what production actually runs, scored recall
148/156 (94.9 percent) and 0 false alarms out of 150. The candidate regressed on both counts and was not
deployed. The corpus is kept because it is durable and the next round can extend it rather than rebuild it.

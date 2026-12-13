# PE Decision Tree baseline (M1 / LL-13)

An interpretable baseline classifier for PE files, trained offline on the Packt
Chapter 04 tabular dataset. It is a reference point for the Random Forest and
K-Means models, not a production detector.

## Scope

- Supervised binary classification of eight PE header features.
- Training is offline (`training/pe/train_decision_tree.py`); Flask never trains.
- Out of scope: score aggregation across models, Docker packaging, release
  bundle and manifest entry (handled by the artifact release workflow).

## Data

| Item | Value |
|---|---|
| Source | `PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity`, `Chapter04/datasets/MalwareArtifacts.csv` (obtained with `references/Chapter04/download_dataset.sh`) |
| File SHA-256 | `858a35b4eb4ede83cd8f6278d598682fb6fdba3913a114b7e0bcac3fd49a01ef` |
| Raw rows | 137,444 (104,774 exact duplicates) |
| After deduplication | 32,670 rows: 23,866 legitimate (73%), 8,804 malicious (27%) |
| Split | `training/pe/prepare_dataset.py`, stratified 80/20, seed 42 |
| Train | 26,136 rows (7,043 malicious, 19,093 legitimate), SHA-256 `a9f0650a63b0c8ecbd3f697ac2a5abe1ce316d897ec41418a348cfc0cc2f5bed` |
| Test | 6,534 rows (1,761 malicious, 4,773 legitimate), SHA-256 `af710d7a7f48406a440ad8f37d6a15cfb6f013a670266c584a57ddb11be79a76` |

Label column `legitimate`: `1` = legitimate, `0` = malicious. The class
distribution before deduplication (about 70% malicious) is reversed after it,
so deduplicating before splitting matters. The CSV and the processed splits are
never committed.

## Features

Schema `pe-chapter04-v1`, in this fixed order: `AddressOfEntryPoint`,
`MajorLinkerVersion`, `MajorImageVersion`, `MajorOperatingSystemVersion`,
`DllCharacteristics`, `SizeOfStackReserve`, `NumberOfSections`, `ResourceSize`.
Labels, hashes and family information are never used as features.

## Protocol

The shared preparation pipeline now uses a seeded 5-fold
`StratifiedGroupKFold` and keeps identical eight-feature vectors in one split.
Both Decision Tree and Random Forest must consume the same generated
`training/pe/processed/train.csv` and `test.csv`. The split manifest records
class counts, duplicate handling, feature overlap and SHA-256 hashes.

The metrics below were produced using the earlier stratified random split.
They are retained as historical evidence only and **must not be compared with
Random Forest results or presented as results on the current shared split**.
Retrain M1 on the current shared split and replace this section with newly
verified held-out metrics before declaring M1 evaluation complete.

Hyperparameter tuning remains restricted to the training split; the held-out
test split is used once for final evaluation.

Search grid: `max_depth` in {4, 6, 8, 12, 16, 24}, `min_samples_leaf` in
{1, 5, 20}, `class_weight` in {None, balanced}. Seed 42 everywhere.

Selected: `max_depth=16`, `min_samples_leaf=5`, `class_weight=None`
(cross-validation macro-F1 0.9302). The fitted tree has 696 leaves.

## Results (held-out test set)

| Metric | Value |
|---|---|
| Accuracy | 0.9405 |
| Macro precision / recall / F1 | 0.9270 / 0.9209 / 0.9239 |
| ROC-AUC (legitimate as positive class) | 0.9642 |
| Malicious class: precision / recall / F1 | 0.8984 / 0.8785 / 0.8883 |
| Legitimate class: precision / recall / F1 | 0.9555 / 0.9633 / 0.9594 |
| Malware missed rate | 0.1215 (214 of 1,761) |
| False alarm rate | 0.0367 (175 of 4,773) |
| Train macro-F1 (diagnostic only) | 0.9568 |

Confusion matrix (rows = true class, columns = predicted):

|  | Predicted malicious | Predicted legitimate |
|---|---|---|
| True malicious | 1,547 | 214 |
| True legitimate | 175 | 4,598 |

For context, always answering "legitimate" gives 73% accuracy on this test set.
The gap between train and test macro-F1 is about 0.03, which is moderate.

## Error analysis

**Missed malware (214).** This is the most serious error type.

- Only 5 of the 214 share their exact feature vector with a legitimate training
  row, so label conflicts explain very little of it.
- 174 of the 214 (81%) have `SizeOfStackReserve = 1,048,576`. That value is
  common among malicious samples (1,557 of 1,761) but also among legitimate
  ones (1,606 of 4,773), so it does not separate the classes on its own.
- Compared with correctly detected malware, missed samples have a much smaller
  median `ResourceSize` (1,306 versus 9,640, close to the legitimate median of
  1,104) and a higher median `DllCharacteristics` (1,024 versus 0).
- On average they end in leaves that are 82% legitimate; 40% end in leaves that
  are at least 90% legitimate. They look like legitimate files in these eight
  features.

**False alarms (175).** Only 4 share an exact feature vector with a malicious
training row.

**Duplicate contamination.** No identical row appears in both splits. 14 test
rows share a feature vector with a training row but carry the opposite label.
Across the deduplicated data, 44 feature vectors carry both labels, which caps
the achievable accuracy with these eight features.

## Interpretability

The three most important features are `SizeOfStackReserve` (0.354),
`ResourceSize` (0.224) and `MajorLinkerVersion` (0.179). They describe
correlations in this dataset, not general properties of malware.
`tree.txt` shows the first six levels of the tree.

## Reproduce

```bash
bash references/Chapter04/download_dataset.sh
python3 -m training.pe.prepare_dataset \
  --input references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/processed
python3 -m training.pe.train_decision_tree \
  --train training/pe/processed/train.csv \
  --test training/pe/processed/test.csv \
  --output-dir training/pe/models/decision_tree
python3 -m unittest discover -s tests/pe
```

Outputs: `model.joblib`, `training_report.json` (seed, library versions, file
hashes, tuning, metrics, limitations) and `tree.txt`. Keep them out of Git.
Metrics may differ slightly with other scikit-learn versions.

## Limitations

- Labels come from a public book dataset whose labelling process is not
  documented here.
- The split is random, not grouped by malware family or time. Related samples
  can sit on both sides, so scores are probably optimistic.
- Only eight header features are used; packed or obfuscated files can look
  legitimate.
- A single tree gives coarse probabilities (leaf class fractions), so ROC-AUC
  is indicative.
- A 12% missed-malware rate is too high for standalone use. The model must not
  produce a verdict by itself; the application keeps the PE verdict `unknown`.
- Results describe this dataset only and do not establish real-world accuracy.

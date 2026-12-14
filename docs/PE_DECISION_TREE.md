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

The metrics below were regenerated on 2026-12-14 on this shared split under
Python 3.12.3 (scikit-learn 1.5.2) and replace the earlier random-split metrics.

Hyperparameter tuning remains restricted to the training split; the held-out
test split is used once for final evaluation.

Search grid: `max_depth` in {4, 6, 8, 12, 16, 24}, `min_samples_leaf` in
{1, 5, 20}, `class_weight` in {None, balanced}; 5-fold CV macro-F1 on the
training split only. Seed 42.

Selected: `max_depth=12`, `min_samples_leaf=1`, `class_weight=None`
(cross-validation macro-F1 0.9322 +/- 0.0028). The fitted tree has 497 leaves.
Deeper trees fit the training data more closely (train macro-F1 0.982 at depth
16, 0.997 at depth 24) without improving cross-validated macro-F1.

## Results (held-out test set: 6,533 rows, 1,799 malicious / 4,734 legitimate)

| Metric | Value |
|---|---|
| Accuracy | 0.9510 |
| Macro precision / recall / F1 | 0.9404 / 0.9364 / 0.9384 |
| ROC-AUC (legitimate as positive class) | 0.9646 |
| Malicious class: precision / recall / F1 | 0.9171 / 0.9038 / 0.9104 |
| Legitimate class: precision / recall / F1 | 0.9637 / 0.9689 / 0.9663 |
| Malware missed rate | 0.0962 (173 of 1,799) |
| False alarm rate | 0.0311 (147 of 4,734) |
| Train macro-F1 (diagnostic only) | 0.9585 |

Confusion matrix (rows = true class, columns = predicted):

|  | Predicted malicious | Predicted legitimate |
|---|---|---|
| True malicious | 1,626 | 173 |
| True legitimate | 147 | 4,587 |

Always answering "legitimate" gives 72.5% accuracy on this test set. The gap
between train and test macro-F1 is about 0.02.

These numbers describe only the eight-feature Chapter 04 dataset after exact
de-duplication (which changes the class balance from about 70% malicious in the
raw file to about 27%). They are not evidence of performance on current
real-world malware.

## Error analysis

The detailed missed-malware / false-alarm analysis in earlier revisions was
computed on the superseded random split and has been removed. It has not been
recomputed on the shared split.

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

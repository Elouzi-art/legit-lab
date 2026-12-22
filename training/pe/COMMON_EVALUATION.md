# LL-21 / Q2 — Common PE model evaluation

## Goal

Compare Decision Tree and Random Forest on **exactly the same held-out
test set**, report K-Means separately as unsupervised clustering, and
keep HMM explicitly unavailable until a validated sequence corpus exists.

The evaluation is offline. It does not train models, modify Flask, execute
PE files, or load the runtime bundle. The existing single-model
`training.pe.evaluate` command remains unchanged.

## Requirements

- Latest `develop`, including the shared grouped dataset preparation and
  current three training scripts.
- Project Python 3.12 virtual environment with the dependencies installed.
- A locally prepared split with `train.csv`, `test.csv`, and
  `split_manifest.json`.
- Your own trusted, locally trained model directories and their original
  training reports. Never load a joblib from an upload, an untrusted source
  or an unknown contributor. Joblib deserialization can execute code;
  matching SHA-256 hashes do **not** authenticate an artifact.

## Prepare and train only if needed

Run from the repository root. The commands below are one line each and
work in PowerShell or Bash:

```bash
python -m training.pe.prepare_dataset --input references/Chapter04/datasets/MalwareArtifacts.csv --output-dir training/pe/processed --seed 42
python -m training.pe.train_decision_tree --train training/pe/processed/train.csv --test training/pe/processed/test.csv --output-dir training/pe/artifacts/decision_tree
python -m training.pe.train_random_forest --train training/pe/processed/train.csv --test training/pe/processed/test.csv --dataset references/Chapter04/datasets/MalwareArtifacts.csv --output-dir training/pe/artifacts/random_forest --provenance "Packt Chapter 04 MalwareArtifacts.csv"
python -m training.pe.train_kmeans --train training/pe/processed/train.csv --test training/pe/processed/test.csv --output-dir training/pe/artifacts/kmeans --k-values 2 3 4 5 --dataset references/Chapter04/datasets/MalwareArtifacts.csv --provenance "Packt Chapter 04 MalwareArtifacts.csv"
```

Do not redistribute the reference CSV without reviewing its licence.
If the CSV is not already present locally, follow the repository README's
dataset download instructions. If existing splits and models already pass
the verification below, do not retrain them merely to evaluate them.

Expected model directories:

```text
training/pe/artifacts/
  decision_tree/model.joblib
  decision_tree/training_report.json
  random_forest/model.joblib
  random_forest/manifest.json
  kmeans/model.joblib
  kmeans/clustering_report.json
```

## Run

```bash
python -m training.pe.common_evaluation --trusted-local-models
```

Optional explicit arguments:

```bash
python -m training.pe.common_evaluation --split-dir training/pe/processed --models-dir training/pe/artifacts --output-dir training/pe/processed/evaluation --trusted-local-models
```

The tool reads the three training report formats already in `develop`.
Before deserializing each artifact it checks train and test hashes, feature
schema and order, scikit-learn version and the model's SHA-256. It also checks
the actual split data for missing columns, empty/non-numeric/non-finite/
negative/fractional values, both labels, duplicate rows and feature-vector
overlap between train and test. Train-majority accuracy is the baseline.

### Outputs

- `training/pe/processed/evaluation/evaluation_report.json`: complete
  structured metrics, hashes, environment, split metadata and model status.
- `training/pe/processed/evaluation/evaluation_report.md`: human-readable
  comparison table, per-class scores, confusion matrices, clustering table
  and model availability.

For each supervised model, metrics include accuracy, macro precision,
macro recall, macro F1, per-class precision/recall/F1/support, and ROC-AUC
with malware as positive class. Labels are 0=malicious and 1=legitimate;
the confusion matrix always uses this order (rows=true, columns=predicted).
Malware missed rate = true malicious predicted legitimate / true malicious.
False alarm rate = true legitimate predicted malicious / true legitimate.

K-Means is evaluated on the trained scaler's transformed held-out data.
Silhouette (deterministic sample up to 2,000 rows), Calinski-Harabasz and
Davies-Bouldin are internal metrics. Purity, ARI and NMI use labels only for
external evaluation. They do not indicate malware classification accuracy,
and cluster IDs aren't probabilities. Degenerate clusterings show unavailable
internal metrics rather than fabricated results. HMM receives no metrics.

The command exits 0 when all three tabular models evaluate successfully,
1 for incomplete reports, and 2 for invalid shared inputs (argparse error).
A missing model is `not_trained`; an invalid artifact or mismatch is
`error`; neither receives fabricated scores. HMM's expected unavailable
status does not make a report incomplete. A failing command must not be
treated as a successful evaluation or cause a previous report to be reused.

### Tests

```bash
python -m unittest discover -s tests/pe -p "test_common_evaluation.py" -v
python -m unittest discover -s tests/pe -v
python -m pytest -q
```

The focused tests use synthetic feature data and temporary models.
They cover deterministic reports, CLI success and incomplete status,
trusted-artifact consent, file hashes, schema/version mismatch, corrupted
artifacts, train/test leakage, invalid data, confusion-matrix orientation,
malware ROC-AUC and degenerate clustering.

Validated in a separate Python 3.12.16 environment with scikit-learn 1.8.0:
14 focused tests passed; an additional integration run used the current
three trainers and the actual shared preparation script with synthetic
features and successfully generated both reports. These are not real-data
performance results. Re-run against the repository's pinned scikit-learn
1.5.2 on the actual project before merging.

## Limitations and review

The split-grouping policy prevents identical feature-vector leakage, not
malware-family or temporal leakage. The report measures this dataset only.
No trained model or dataset is included in Git; generated outputs default to
the ignored processed directory. Do not commit model binaries, CSV data,
secrets or generated artifacts. Reported classifier score estimates are not
necessarily calibrated. Review true held-out metrics, document limitations
and obtain a green CI and peer review before moving LL-21 to Done.

# LL-14 — PE Random Forest Classifier

## 1. Objective

Implement, train and evaluate a Random Forest classifier for static Portable Executable malware detection.

## 2. Dataset

- Source: Packt — Hands-On Artificial Intelligence for Cybersecurity, Chapter 04.
- Dataset: `MalwareArtifacts.csv`
- Feature schema: `pe-chapter04-v1`
- Input features: 8 numerical PE characteristics.
- Label 0: Malicious.
- Label 1: Legitimate.

Dataset provenance and redistribution terms must be reviewed before publication.

## 3. Dataset preparation

The dedicated preparation script is `training/pe/prepare_random_forest_dataset.py`.

The preparation pipeline validates numerical features and binary labels, rejects missing and non-finite values, and removes exact duplicate rows.

Conflicting feature vectors with different labels are retained. The observed dataset contains 44 conflicting feature groups.

StratifiedGroupKFold is used with five folds and random seed 42 to create an approximately 80/20 train/test split. Identical feature vectors are grouped together to prevent overlap between training and testing sets.

## 4. Model configuration

| Parameter | Value |
|---|---|
| Algorithm | RandomForestClassifier |
| Number of estimators | 300 |
| Minimum samples per leaf | 2 |
| Class weight | balanced_subsample |
| Random state | 42 |
| Parallel jobs | -1 |

## 5. Evaluation results

The reported local evaluation used 6,533 held-out samples.

| Metric | Result |
|---|---:|
| Accuracy | 95.68% |
| Macro F1-score | 94.68% |
| Malware precision | 90.03% |
| Malware recall | 94.83% |
| Malware F1-score | 92.37% |
| Legitimate recall | 96.01% |
| Malware ROC-AUC | 99.15% |

### Confusion matrix

| Actual / Predicted | Malicious | Legitimate |
|---|---:|---:|
| Malicious | 1706 | 93 |
| Legitimate | 189 | 4545 |

### Model complexity

- Number of trees: 300.
- Mean tree depth: 28.02.
- Total nodes: 558,444.

## 6. Generated artifacts

The training pipeline produces:

- `model.joblib`: trained Random Forest classifier.
- `metric.json`: held-out evaluation metrics.
- `manifest.json`: model metadata, dependencies, provenance and SHA-256 checksum.

Generated artifacts are stored locally in `training/pe/processed/random_forest/` and must not be committed to Git.

## 7. Reproduction

Run the preparation module from the project root:

`python -m training.pe.prepare_random_forest_dataset --input references/Chapter04/datasets/MalwareArtifacts.csv`

Train using the generated train.csv and test.csv files with the `training.pe.train_random_forest` module. Supply the original dataset path, provenance and output path.

Run the automated tests:

`python -m unittest discover -s tests/pe -v`

## 8. Limitations

- The eight static PE features cannot distinguish all malicious and legitimate files.
- The evaluation does not establish performance against previously unseen malware families.
- Random Forest probability estimates are not necessarily calibrated.
- The model must not be used as the sole source of a security verdict.
- A common evaluation split is required for a fair comparison with other classifiers.
- Local dataset completeness and provenance must be confirmed before release.
- Runtime integration and release bundle validation remain separate verification steps.
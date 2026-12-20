# Chapter 04 audit — PE feature and dataset foundations

## Scope and provenance

Primary reference: [Packt, Hands-On Artificial Intelligence for Cybersecurity, Chapter 04](https://github.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity/tree/master/Chapter04).

The original educational source files are kept separately under `references/Chapter04/`. The accompanying source-code license is MIT (Copyright Packt, 2019); preserve its notice when reusing source code. **The dataset's redistribution terms must be checked independently** and must not be inferred from the source-code license.

`MalwareArtifacts.csv` is intentionally not committed to this repository or included in the runtime Docker image. Obtain it from the upstream project only after reviewing its provenance and terms.

## Dataset contract

The Chapter 04 tabular dataset uses these eight PE metadata features:

1. `AddressOfEntryPoint`
2. `MajorLinkerVersion`
3. `MajorImageVersion`
4. `MajorOperatingSystemVersion`
5. `DllCharacteristics`
6. `SizeOfStackReserve`
7. `NumberOfSections`
8. `ResourceSize`

Label: `legitimate`, where `1 = legitimate` and `0 = malicious`.

The repository's versioned implementation is `pe-chapter04-v1` in `app/ml/pe/feature_schema.py`. Extraction and training must preserve feature names, order, integer semantics and label mapping. A schema mismatch must fail explicitly.

## Previously inspected class distribution

The local dataset inspection recorded the following distribution (re-check against the exact upstream CSV revision before any new training run):

| Label | Meaning | Rows | Share |
|---:|---|---:|---:|
| 0 | Malicious | 96,526 | 70.23% |
| 1 | Legitimate | 40,918 | 29.77% |
| **Total** | | **137,444** | **100%** |

This is a class-imbalanced binary dataset. Report per-class precision, recall and F1, macro-F1, confusion matrix and accuracy on a held-out test set. Use ROC-AUC only when the model exposes a valid score/probability for the positive class. Do not use training accuracy as evidence of generalization.

The counts above do **not** establish that the current downloaded CSV has no missing values, duplicates, conflicting labels or leakage. Those properties must be measured on the exact file used for each reproducible training run. Deduplication must happen before splitting; split strategy and random seed must be recorded.

## Audit of the original Chapter 04 examples

- `sources/extract_artifacts.py` is a legacy script, not production code. It uses Python 2's `file()`, a hard-coded Windows sample directory, writes CSV directly and does not reliably close each parsed PE object. Its header text also appears to contain an extra empty column. Reimplement the extraction for Python 3.12+; do not copy it verbatim.
- The Decision Tree, Random Forest and K-Means notebooks are educational examples tied to an older Python/scikit-learn environment. Reproduce the experiments with maintained scripts, pinned dependencies, reproducible splits and held-out evaluation rather than copying notebook outputs.
- `sources/hidden_markov_example.py` demonstrates Forward and Viterbi using manually defined states, transition/emission matrices and a tiny illustrative observation sequence. It does not train or evaluate a malware detector and supplies no PE sequence corpus.

## HMM suitability decision

The CSV is a fixed-width tabular feature matrix. It has no ordered observations per executable, no transition sequence, and no per-event timestamps or labels. It is suitable for supervised tabular models and clustering after validation; it is **not a valid sequence corpus for a meaningful HMM**.

Static PE imports are declarations in an import table. Their descriptor/thunk order is deterministic parser output, not the chronology of API calls during execution. The extractor output must not be described as runtime behavior or used to claim HMM detection performance.

## Required checks before training

- Record the exact source URL/revision, file SHA-256, acquisition date and applicable data license/terms.
- Validate required columns, dtypes, label values, missing values, duplicate rows and conflicting labels.
- Record class counts before and after deduplication.
- Check for leakage and choose a reproducible split; group by sample/family/source where provenance permits.
- Fit preprocessing only on training data.
- Record seed, dependency versions, schema version, split manifest and held-out metrics.
- Keep source datasets, processed datasets, notebooks, caches and samples out of the application image and Git history unless explicitly approved.

## Status

- **Implemented:** shared eight-feature schema, static PE feature extraction contract, tabular preparation script and static import-sequence extractor on its feature branch.
- **Reference only:** original Chapter 04 scripts/notebooks.
- **Not established by this audit:** current CSV missing-value/duplicate counts, family-level leakage analysis, or any validated model performance.
- **HMM:** unavailable pending a suitable, legally usable, labelled sequential corpus and a reviewed observation protocol.


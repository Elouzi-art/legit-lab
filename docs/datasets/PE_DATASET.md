# PE dataset: preparation and reproducible train/test split

Module: `app/pe_dataset.py` — Tests: `tests/test_pe_dataset.py`
Ticket: LL-8 (D2), parent LL-1 *PE Data & Feature Extraction*.

## What it does

1. **Loads** the labeled PE samples of [DikeDataset](https://github.com/iosifache/DikeDataset) (MIT licence; PE files from a CC BY 4.0 source).
2. **Validates and cleans** them, and reports everything that was removed.
3. **Splits** them into train/test, stratified and reproducible (same seed = same split, whatever the CSV row order).

It does **not** extract features from the binaries. That is the next step (feature extraction); it will join its features to the split by `hash`.

## DikeDataset layout (what we read)

```
DikeDataset/
├── files/benign/   files/malware/     # binaries, named by SHA-256
└── labels/benign.csv  labels/malware.csv
```
Label columns: `type, hash, malice, generic, trojan, ransomware, worm, backdoor, spyware, rootkit, encrypter, downloader`.

- `malice` is a score in [0, 1] computed from VirusTotal votes (benign files = 0).
- The family columns are VirusTotal-derived family scores.
- The dataset mixes PE and OLE (Office) files. Only PE files are kept.

## Usage

```python
# from the app/ directory (same flat-import style as ml_model.py)
from pe_dataset import (load_dike_labels, split_manifest,
                        save_manifest_split, DatasetError)

try:
    df, report = load_dike_labels("DikeDataset/labels",
                                  files_dir="DikeDataset/files")  # files_dir optional
    print(report)                       # what was read / dropped / kept
    train_df, test_df = split_manifest(df, test_size=0.2, seed=42)
    save_manifest_split(train_df, test_df, "data/pe_split")   # optional: freeze the split
except DatasetError as exc:
    print(f"Invalid dataset: {exc}")
```

`df` columns: `hash, label, malice, source, <family scores>[, path]` where `label` is 0 (benign) or 1 (malware), `source` is the folder it came from, and `path` is the binary's location (only if `files_dir` is given).

Defaults: `malice_threshold=0.4`, `pe_type=0`, `test_size=0.2`, `seed=42` (same seed as `generate_dataset.py`).

### Parameters of `load_dike_labels`

| Parameter | Meaning |
|---|---|
| `malice_threshold` | `label = 1` if `malice > threshold`. 0.4 is the example in Dike's README. Must be in [0, 1). |
| `pe_type` | Value of the `type` column that means "PE". `None` keeps everything. **Check this on your copy** (see below). |
| `files_dir` | If given, adds `path` and drops samples whose file is missing. |

### Errors (`DatasetError`)

Raised with a clear message for: wrong argument types, labels directory or files missing, empty or malformed CSV, missing columns (`type`, `hash`, `malice`), `malice_threshold` outside [0, 1), `files_dir` not found, no usable PE sample left, a single class, a class with fewer than 2 samples, `test_size` outside (0, 1), a dataset too small for the split.

### Cleaning rules (all counted in `DikeReport`)

- Non-PE rows (`type != pe_type`) dropped.
- Invalid SHA-256 hashes dropped; hashes lower-cased.
- `malice` missing, non-numeric or outside [0, 1] dropped.
- A hash present in **both** benign and malware is ambiguous: all its copies are dropped.
- Duplicate hashes: first kept.
- Samples with no file in `files_dir` dropped (only if `files_dir` is given).
- The result is sorted by hash, so the split does not depend on CSV row order.

## Important: do not use labels as features

`malice` and the family scores come from VirusTotal and describe the answer. Using them as model inputs would leak the label. Features must come from the binaries themselves.

## Assumptions

- `type == 0` means PE. This was inferred from the dataset's README and the first rows of `malware.csv`, not stated explicitly. **Verify on your copy**: `report.type_counts` shows the counts per `type`, and files with the `.ole` extension should be the other value. Adjust `pe_type` if needed.
- Binary classification. Label comes from the `malice` threshold, not from the folder name.
- Stratified 80/20 split, seed 42.
- Reproducibility requires the same dataset files, the same `seed` and the same scikit-learn version.

## Limitations

- **Labels are noisy.** They come from antivirus votes (VirusTotal), not from manual analysis.
- **Random split, not family- or time-based.** Samples of the same malware family can land in both train and test, which inflates test scores. A group-based split on family scores is a possible improvement.
- **Class imbalance is not corrected** (check `report.class_counts`).
- **Dedup by hash only.** Near-identical binaries with different hashes are not detected.
- Large `files/` folders are scanned with `os.listdir` per sample; this is fine for ~10k files but not optimised.
- **Handle the samples with care.** `files/malware/` contains real malware: use an isolated environment, never execute them, and do not commit them to the repository.

## Alternative: CSV of already-extracted features

If your team ends up with a CSV of PE features (`label` column + numeric columns), use the generic functions instead:

```python
from pe_dataset import load_pe_dataset, split_dataset, save_split

df, report = load_pe_dataset("data/pe_features.csv", id_cols=["sha256"])
X_train, X_test, y_train, y_test = split_dataset(df, test_size=0.2, seed=42)
```
Rules: `.csv` file, binary label (0/1 or benign/malware), numeric features; identifier columns go in `id_cols`; rows with missing values and exact duplicates are dropped and reported.

## Running the tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```
Tests use small synthetic data only; no real PE samples or malware are stored in the repo.

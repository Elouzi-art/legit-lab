"""Prepare one shared, leakage-aware PE train/test split for supervised models."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)

SEED = 42
N_SPLITS = 5


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def prepare(input_csv: Path, output_dir: Path, seed: int = SEED) -> dict:
    """Deduplicate, validate and group identical feature vectors before splitting."""
    source = Path(input_csv)
    if not source.is_file():
        raise ValueError(f"Dataset file not found: {source}")

    frame = pd.read_csv(source)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = sorted(set(required) - set(frame.columns))
    if missing:
        raise ValueError(f"Dataset missing columns: {missing}")
    frame = frame[required].copy()
    if frame.empty:
        raise ValueError("Dataset is empty")

    for column in required:
        try:
            frame[column] = pd.to_numeric(frame[column], errors="raise")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Non-numeric values in {column}") from exc

    if frame.isna().any().any():
        raise ValueError("Missing values detected; define a reviewed imputation policy first")
    if not np.isfinite(frame.to_numpy(dtype=float)).all():
        raise ValueError("Non-finite values detected")
    if not (frame[required] % 1 == 0).all().all():
        raise ValueError("Expected integer-valued PE features and labels")
    if (frame[list(FEATURE_COLUMNS)] < 0).any().any():
        raise ValueError("Negative PE features detected")
    if set(frame[LABEL_COLUMN].unique()) != {MALICIOUS_LABEL, LEGITIMATE_LABEL}:
        raise ValueError("Both labels are required: 0=malicious, 1=legitimate")

    original_rows = len(frame)
    exact_duplicates = int(frame.duplicated().sum())
    frame = frame.drop_duplicates().reset_index(drop=True)

    features = list(FEATURE_COLUMNS)
    conflicting_groups = int(
        frame.groupby(features, sort=True)[LABEL_COLUMN].nunique().gt(1).sum()
    )
    groups = frame.groupby(features, sort=True).ngroup()
    grouped_counts = (
        frame.assign(_group=groups)
        .groupby(LABEL_COLUMN)["_group"]
        .nunique()
    )
    if any(int(grouped_counts.get(label, 0)) < N_SPLITS for label in (0, 1)):
        raise ValueError("Not enough distinct feature groups per class for a 5-fold split")

    splitter = StratifiedGroupKFold(
        n_splits=N_SPLITS,
        shuffle=True,
        random_state=seed,
    )
    train_indices, test_indices = next(
        splitter.split(frame[features], frame[LABEL_COLUMN], groups=groups)
    )
    train = frame.iloc[train_indices].reset_index(drop=True)
    test = frame.iloc[test_indices].reset_index(drop=True)

    for name, split in (("train", train), ("test", test)):
        if set(split[LABEL_COLUMN].unique()) != {0, 1}:
            raise ValueError(f"{name} split does not contain both classes")

    overlap = train[features].merge(test[features], on=features, how="inner")
    if not overlap.empty:
        raise ValueError("Train/test feature overlap detected")

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    train_path = output / "train.csv"
    test_path = output / "test.csv"
    train.to_csv(train_path, index=False)
    test.to_csv(test_path, index=False)

    report = {
        "protocol": "StratifiedGroupKFold first fold; identical feature vectors kept in one split",
        "n_splits": N_SPLITS,
        "random_seed": seed,
        "raw_rows": original_rows,
        "exact_duplicate_rows_removed": exact_duplicates,
        "deduplicated_rows": len(frame),
        "conflicting_feature_groups_retained": conflicting_groups,
        "train_rows": len(train),
        "test_rows": len(test),
        "train_class_distribution": {
            str(int(k)): int(v) for k, v in train[LABEL_COLUMN].value_counts().items()
        },
        "test_class_distribution": {
            str(int(k)): int(v) for k, v in test[LABEL_COLUMN].value_counts().items()
        },
        "feature_overlap_rows": 0,
        "train_sha256": _sha256(train_path),
        "test_sha256": _sha256(test_path),
        "features": features,
        "label_mapping": {"0": "malicious", "1": "legitimate"},
    }
    (output / "split_manifest.json").write_text(
        json.dumps(report, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    print(report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument(
        "--output-dir", type=Path, default=Path("training/pe/processed")
    )
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    prepare(args.input, args.output_dir, args.seed)

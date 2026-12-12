
"""Prepare the Chapter 04 dataset for Random Forest."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)


def prepare(input_csv: Path, output_dir: Path, seed: int = 42):

    # 1. Load dataset
    frame = pd.read_csv(input_csv)

    features = list(FEATURE_COLUMNS)
    required = features + [LABEL_COLUMN]

    print("Original rows:", len(frame))

    # 2. Validate required columns
    missing = sorted(set(required) - set(frame.columns))

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    frame = frame[required].copy()

    # 3. Validate numeric data
    for column in required:
        frame[column] = pd.to_numeric(
            frame[column], errors="raise"
        )

    if frame.isna().any().any():
        raise ValueError("Missing values detected")

    if not np.isfinite(frame.to_numpy(dtype=float)).all():
        raise ValueError("Non-finite values detected")

    if not (frame % 1 == 0).all().all():
        raise ValueError("Expected integer-valued data")

    if (frame[features] < 0).any().any():
        raise ValueError("Negative PE features detected")

    if set(frame[LABEL_COLUMN].unique()) != {0, 1}:
        raise ValueError("Both binary labels are required")

    # 4. Remove exact duplicate rows
    duplicates = frame.duplicated().sum()

    frame = frame.drop_duplicates().reset_index(drop=True)

    print("Duplicates removed:", duplicates)

    # 5. Identify conflicting feature groups
    conflicts = (
        frame.groupby(features)[LABEL_COLUMN]
        .nunique()
        .gt(1)
        .sum()
    )

    print("Conflicting groups retained:", conflicts)

    # 6. Group identical feature vectors
    groups = frame.groupby(features, sort=True).ngroup()

    # 7. Group-aware train/test split
    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=seed,
    )

    train_idx, test_idx = next(
        splitter.split(
            frame[features],
            frame[LABEL_COLUMN],
            groups=groups,
        )
    )

    train = frame.iloc[train_idx]
    test = frame.iloc[test_idx]

    # 8. Validate both splits
    for split in (train, test):
        if set(split[LABEL_COLUMN].unique()) != {0, 1}:
            raise ValueError("Split must contain both labels")

    # 9. Prevent feature overlap
    overlap = train[features].merge(
        test[features],
        on=features,
        how="inner",
    )

    if not overlap.empty:
        raise ValueError("Train/test feature overlap detected")

    # 10. Save Random Forest datasets
    output_dir.mkdir(parents=True, exist_ok=True)

    train.to_csv(output_dir / "train.csv", index=False)
    test.to_csv(output_dir / "test.csv", index=False)

    print("\n--- Preparation results ---")
    print("Cleaned rows:", len(frame))
    print("Train rows:", len(train))
    print("Test rows:", len(test))
    print("Train/test overlap:", len(overlap))

    print("\nTrain distribution:")
    print(train[LABEL_COLUMN].value_counts())

    print("\nTest distribution:")
    print(test[LABEL_COLUMN].value_counts())

    print("\nDatasets saved to:", output_dir)


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(
            "training/pe/processed/random_forest"
        ),
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
    )

    args = parser.parse_args()

    prepare(args.input, args.output_dir, args.seed)

"""Validate and prepare the Packt Chapter 04 tabular dataset."""
from __future__ import annotations
import argparse
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split
from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)

def prepare(input_csv: Path, output_dir: Path, seed: int = 42):
    frame = pd.read_csv(input_csv)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = sorted(set(required) - set(frame.columns))
    if missing:
        raise ValueError(f"Dataset missing columns: {missing}")
    frame = frame[required].drop_duplicates()
    if frame.isna().any().any():
        raise ValueError("Missing values detected; define a reviewed imputation policy first")
    expected_labels = {MALICIOUS_LABEL, LEGITIMATE_LABEL}
    observed_labels = set(frame[LABEL_COLUMN].unique())

    if not observed_labels.issubset(expected_labels):
        raise ValueError("Expected label mapping: 0=malicious, 1=legitimate")

    if observed_labels != expected_labels:
        raise ValueError(
            "Dataset must contain both classes: "
            "0=malicious and 1=legitimate"
        )

    class_counts = frame[LABEL_COLUMN].value_counts()
    if class_counts.min() < 2:
        raise ValueError(
            "Each class must contain at least 2 samples for stratified splitting"
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    train, test = train_test_split(frame, test_size=0.2, random_state=seed,
                                   stratify=frame[LABEL_COLUMN])
    train.to_csv(output_dir / "train.csv", index=False)
    test.to_csv(output_dir / "test.csv", index=False)
    print({"rows": len(frame), "train": len(train), "test": len(test),
           "class_distribution": frame[LABEL_COLUMN].value_counts().to_dict()})

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("training/pe/processed"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    prepare(args.input, args.output_dir, args.seed)

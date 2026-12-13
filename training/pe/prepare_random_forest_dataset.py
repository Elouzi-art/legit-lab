"""Compatibility entry point for the shared supervised PE dataset split.

Decision Tree and Random Forest must consume the same generated train.csv and
test.csv files. This module intentionally delegates to the central preparation
pipeline rather than creating a model-specific split.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from training.pe.prepare_dataset import prepare


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("training/pe/processed"),
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    prepare(args.input, args.output_dir, args.seed)


if __name__ == "__main__":
    main()

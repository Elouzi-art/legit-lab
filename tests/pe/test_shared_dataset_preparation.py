"""Tests for the shared leakage-aware supervised PE split."""
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN
from training.pe.prepare_dataset import prepare


def make_dataset():
    rng = np.random.default_rng(7)
    rows = []
    for label, centre in ((0, 100), (1, 1000)):
        for index in range(30):
            values = rng.integers(centre, centre + 100, size=len(FEATURE_COLUMNS))
            rows.append([int(value) for value in values] + [label])
    return pd.DataFrame(rows, columns=list(FEATURE_COLUMNS) + [LABEL_COLUMN])


class SharedDatasetPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "dataset.csv"
        self.output = self.root / "processed"
        self.frame = make_dataset()

    def test_grouped_split_is_reproducible_and_has_no_feature_overlap(self):
        duplicate = self.frame.iloc[[0]].copy()
        conflict = self.frame.iloc[[1]].copy()
        conflict[LABEL_COLUMN] = 1 - int(conflict.iloc[0][LABEL_COLUMN])
        data = pd.concat([self.frame, duplicate, conflict], ignore_index=True)
        data.to_csv(self.source, index=False)

        first = prepare(self.source, self.output, seed=42)
        train_a = pd.read_csv(self.output / "train.csv")
        test_a = pd.read_csv(self.output / "test.csv")
        second = prepare(self.source, self.output, seed=42)
        train_b = pd.read_csv(self.output / "train.csv")
        test_b = pd.read_csv(self.output / "test.csv")

        self.assertEqual(first["train_sha256"], second["train_sha256"])
        self.assertEqual(first["test_sha256"], second["test_sha256"])
        self.assertTrue(train_a.equals(train_b))
        self.assertTrue(test_a.equals(test_b))
        overlap = train_a[list(FEATURE_COLUMNS)].merge(
            test_a[list(FEATURE_COLUMNS)],
            on=list(FEATURE_COLUMNS),
            how="inner",
        )
        self.assertTrue(overlap.empty)
        self.assertEqual(first["exact_duplicate_rows_removed"], 1)
        self.assertEqual(first["conflicting_feature_groups_retained"], 1)
        self.assertEqual(first["feature_overlap_rows"], 0)

    def test_rejects_missing_values(self):
        data = self.frame.copy()
        data.loc[0, FEATURE_COLUMNS[0]] = np.nan
        data.to_csv(self.source, index=False)
        with self.assertRaisesRegex(ValueError, "Missing values"):
            prepare(self.source, self.output)

    def test_rejects_invalid_labels(self):
        data = self.frame.copy()
        data.loc[0, LABEL_COLUMN] = 2
        data.to_csv(self.source, index=False)
        with self.assertRaisesRegex(ValueError, "Both labels"):
            prepare(self.source, self.output)

    def test_rejects_missing_class(self):
        data = self.frame[self.frame[LABEL_COLUMN] == 1]
        data.to_csv(self.source, index=False)
        with self.assertRaisesRegex(ValueError, "Both labels"):
            prepare(self.source, self.output)


if __name__ == "__main__":
    unittest.main()

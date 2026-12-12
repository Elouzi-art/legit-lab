
"""Tests for group-aware Random Forest dataset preparation."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)

from training.pe.prepare_random_forest_dataset import prepare


class RandomForestPreparationTests(unittest.TestCase):

    def setUp(self):

        self.df = pd.DataFrame(
            [
                [i * 100 + j for j in range(8)]
                for i in range(100)
            ],
            columns=FEATURE_COLUMNS,
        )

        self.df[LABEL_COLUMN] = [0, 1] * 50

    def test_group_aware_split(self):

        features = list(FEATURE_COLUMNS)

        # Create a conflicting feature group.
        conflict = self.df.iloc[[0]].copy()
        conflict[LABEL_COLUMN] = 1

        # Create an exact duplicate.
        duplicate = self.df.iloc[[1]].copy()

        frame = pd.concat(
            [self.df, conflict, duplicate],
            ignore_index=True,
        )

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)

            source = root / "dataset.csv"
            output = root / "processed"

            frame.to_csv(source, index=False)

            prepare(source, output, seed=42)

            train = pd.read_csv(output / "train.csv")
            test = pd.read_csv(output / "test.csv")

            overlap = train[features].merge(
                test[features],
                on=features,
                how="inner",
            )

            self.assertTrue(overlap.empty)

            self.assertEqual(
                set(train[LABEL_COLUMN]),
                {0, 1},
            )

            self.assertEqual(
                set(test[LABEL_COLUMN]),
                {0, 1},
            )

            combined = pd.concat(
                [train, test],
                ignore_index=True,
            )

            self.assertEqual(len(combined), 101)

            self.assertFalse(combined.duplicated().any())

            conflicts = (
                combined.groupby(features)[LABEL_COLUMN]
                .nunique()
                .gt(1)
                .sum()
            )

            self.assertEqual(conflicts, 1)

    def test_missing_values_rejected(self):

        frame = self.df.copy()
        frame.loc[0, FEATURE_COLUMNS[0]] = float("nan")

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)
            source = root / "dataset.csv"

            frame.to_csv(source, index=False)

            with self.assertRaises(ValueError):
                prepare(source, root / "processed")


if __name__ == "__main__":
    unittest.main()

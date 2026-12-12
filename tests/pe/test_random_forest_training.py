
"""Unit tests for Random Forest training."""

import tempfile
import unittest
from pathlib import Path

import joblib
import pandas as pd

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)

from training.pe.train_random_forest import (
    load_dataset,
    train_model,
    evaluate_model,
)


class RandomForestTrainingTests(unittest.TestCase):

    def setUp(self):

        self.df = pd.DataFrame(
            [
                [i * 100 + j for j in range(8)]
                for i in range(40)
            ],
            columns=FEATURE_COLUMNS,
        )

        self.df[LABEL_COLUMN] = [0, 1] * 20

    def load_frame(self, frame):

        with tempfile.TemporaryDirectory() as directory:

            path = Path(directory) / "dataset.csv"

            frame.to_csv(path, index=False)

            return load_dataset(path)

    def test_valid_dataset(self):

        X, y = self.load_frame(self.df)

        self.assertEqual(X.shape, (40, 8))
        self.assertEqual(len(y), 40)

    def test_missing_feature(self):

        df = self.df.drop(columns=[FEATURE_COLUMNS[0]])

        with self.assertRaises(ValueError):
            self.load_frame(df)

    def test_invalid_label(self):

        df = self.df.copy()
        df.loc[0, LABEL_COLUMN] = 5

        with self.assertRaises(ValueError):
            self.load_frame(df)

    def test_missing_value(self):

        df = self.df.copy()
        df.loc[0, FEATURE_COLUMNS[0]] = float("nan")

        with self.assertRaises(ValueError):
            self.load_frame(df)

    def test_exact_duplicate_rejected(self):

        df = pd.concat(
            [self.df, self.df.iloc[[0]]],
            ignore_index=True,
        )

        with self.assertRaises(ValueError):
            self.load_frame(df)

    def test_conflicting_labels_allowed(self):

        row = self.df.iloc[[0]].copy()
        row[LABEL_COLUMN] = 1

        df = pd.concat(
            [self.df, row],
            ignore_index=True,
        )

        X, y = self.load_frame(df)

        self.assertEqual(len(X), 41)

    def test_single_class_rejected(self):

        df = self.df.copy()
        df[LABEL_COLUMN] = 1

        with self.assertRaises(ValueError):
            self.load_frame(df)

    def test_training_and_evaluation(self):

        X, y = self.load_frame(self.df)

        model = train_model(X.iloc[:32], y.iloc[:32])

        metrics = evaluate_model(
            model,
            X.iloc[32:],
            y.iloc[32:],
        )

        self.assertEqual(len(model.estimators_), 300)
        self.assertIn("accuracy", metrics)
        self.assertIn("macro_f1", metrics)
        self.assertIn("confusion_matrix", metrics)

        self.assertGreaterEqual(metrics["accuracy"], 0)
        self.assertLessEqual(metrics["accuracy"], 1)

    def test_model_serialization(self):

        X, y = self.load_frame(self.df)

        model = train_model(X, y)

        with tempfile.TemporaryDirectory() as directory:

            path = Path(directory) / "model.joblib"

            joblib.dump(model, path)

            loaded = joblib.load(path)

            self.assertEqual(
                model.predict(X).tolist(),
                loaded.predict(X).tolist(),
            )


if __name__ == "__main__":
    unittest.main()

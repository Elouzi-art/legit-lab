"""Tests for the M1 Decision Tree training pipeline (synthetic data only)."""
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from app.ml.pe.adapters.decision_tree import DecisionTreeAdapter
from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)
from training.pe.train_decision_tree import TrainingDataError, run

SMALL_GRID = {"max_depth": [2, 4], "min_samples_leaf": [1, 5], "class_weight": [None, "balanced"]}


def make_frame(seed=0, malicious=120, legitimate=240):
    """Synthetic, partly overlapping classes with unique rows (no real PE data)."""
    rng = np.random.default_rng(seed)
    rows = []
    for label, count, centre in (
        (MALICIOUS_LABEL, malicious, 40),
        (LEGITIMATE_LABEL, legitimate, 60),
    ):
        for _ in range(count):
            row = {name: int(rng.normal(centre, 12)) for name in FEATURE_COLUMNS}
            row["AddressOfEntryPoint"] = int(rng.integers(0, 10**9))
            row[LABEL_COLUMN] = label
            rows.append(row)
    return pd.DataFrame(rows).drop_duplicates().reset_index(drop=True)


def split(frame, seed=0):
    return train_test_split(frame, test_size=0.25, random_state=seed, stratify=frame[LABEL_COLUMN])


class TrainDecisionTreeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.train, self.test = split(make_frame())

    def write(self, train=None, test=None):
        train_path = self.dir / "train.csv"
        test_path = self.dir / "test.csv"
        (self.train if train is None else train).to_csv(train_path, index=False)
        (self.test if test is None else test).to_csv(test_path, index=False)
        return train_path, test_path

    def run_pipeline(self, out="out", **kwargs):
        train_path, test_path = self.write()
        return run(train_path, test_path, self.dir / out, param_grid=SMALL_GRID, **kwargs)

    def test_writes_artifacts_and_report(self):
        report = self.run_pipeline()
        out = self.dir / "out"
        for name in ("model.joblib", "training_report.json", "tree.txt"):
            self.assertTrue((out / name).is_file(), name)
        saved = json.loads((out / "training_report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["seed"], 42)
        self.assertEqual(saved["feature_schema_version"], "pe-chapter04-v1")
        self.assertEqual(saved["features"], list(FEATURE_COLUMNS))
        self.assertEqual(len(saved["model_sha256"]), 64)
        self.assertEqual(saved["data"]["identical_rows_in_both_splits"], 0)
        self.assertIn("limitations", saved)
        self.assertEqual(report["tuning"]["cv_folds"], 5)

    def test_metrics_are_computed_on_the_test_file(self):
        report = self.run_pipeline()
        metrics = report["metrics_test"]
        matrix = metrics["confusion_matrix"]["matrix"]
        self.assertEqual(sum(sum(row) for row in matrix), len(self.test))
        self.assertEqual(sum(matrix[0]), int((self.test[LABEL_COLUMN] == MALICIOUS_LABEL).sum()))
        for key in ("accuracy", "macro_f1", "macro_precision", "macro_recall", "roc_auc_legitimate"):
            self.assertGreaterEqual(metrics[key], 0.0)
            self.assertLessEqual(metrics[key], 1.0)
        self.assertGreater(metrics["roc_auc_legitimate"], 0.6)

    def test_training_is_reproducible(self):
        first = self.run_pipeline("a")
        second = self.run_pipeline("b")
        self.assertEqual(first["tuning"]["best_params"], second["tuning"]["best_params"])
        self.assertEqual(first["metrics_test"], second["metrics_test"])
        self.assertEqual(first["model_sha256"], second["model_sha256"])

    def test_saved_model_works_with_runtime_adapter(self):
        self.run_pipeline()
        adapter = DecisionTreeAdapter()
        adapter.load(str(self.dir / "out"))
        sample = {name: float(self.test.iloc[0][name]) for name in FEATURE_COLUMNS}
        result = adapter.predict(sample)
        self.assertEqual(result.status, "ready")
        self.assertIn(result.prediction, (MALICIOUS_LABEL, LEGITIMATE_LABEL))

    def test_rejects_missing_file(self):
        with self.assertRaises(TrainingDataError):
            run(self.dir / "nope.csv", self.dir / "nope2.csv", self.dir / "out")

    def test_rejects_missing_column(self):
        train_path, test_path = self.write(train=self.train.drop(columns=["ResourceSize"]))
        with self.assertRaisesRegex(TrainingDataError, "missing columns"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)

    def test_rejects_missing_values(self):
        broken = self.train.astype(float)
        broken.loc[broken.index[0], "NumberOfSections"] = np.nan
        train_path, test_path = self.write(train=broken)
        with self.assertRaisesRegex(TrainingDataError, "missing values"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)

    def test_rejects_non_numeric_values(self):
        broken = self.train.astype(object)
        broken.loc[broken.index[0], "NumberOfSections"] = "many"
        train_path, test_path = self.write(train=broken)
        with self.assertRaisesRegex(TrainingDataError, "non-numeric"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)

    def test_rejects_invalid_labels(self):
        broken = self.train.copy()
        broken.loc[broken.index[0], LABEL_COLUMN] = 2
        train_path, test_path = self.write(train=broken)
        with self.assertRaisesRegex(TrainingDataError, "labels must be"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)

    def test_rejects_single_class_train(self):
        only_legit = self.train[self.train[LABEL_COLUMN] == LEGITIMATE_LABEL]
        train_path, test_path = self.write(train=only_legit)
        with self.assertRaisesRegex(TrainingDataError, "malicious samples"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)

    def test_rejects_rows_shared_by_train_and_test(self):
        leaked = pd.concat([self.test, self.train.head(3)], ignore_index=True)
        train_path, test_path = self.write(test=leaked)
        with self.assertRaisesRegex(TrainingDataError, "leakage"):
            run(train_path, test_path, self.dir / "out", param_grid=SMALL_GRID)


if __name__ == "__main__":
    unittest.main()

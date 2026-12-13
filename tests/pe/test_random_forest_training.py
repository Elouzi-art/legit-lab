"""Tests for the reproducible Random Forest training and evaluation pipeline."""
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from app.ml.pe.adapters.random_forest import RandomForestAdapter
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN
from training.pe.train_random_forest import (
    TrainingDataError,
    compare_hyperparameters,
    evaluate_model,
    load_dataset,
    run,
    train_model,
)


def make_frame(seed=4, per_class=50):
    rng = np.random.default_rng(seed)
    rows = []
    for label, centre in ((0, 100), (1, 1000)):
        for _ in range(per_class):
            values = rng.integers(centre, centre + 500, size=len(FEATURE_COLUMNS))
            rows.append([int(value) for value in values] + [label])
    return pd.DataFrame(rows, columns=list(FEATURE_COLUMNS) + [LABEL_COLUMN]).drop_duplicates()


class RandomForestTrainingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.frame = make_frame()
        self.dataset = self.root / "dataset.csv"
        self.frame.to_csv(self.dataset, index=False)
        features, labels = load_dataset(self.dataset)
        indices = np.arange(len(features))
        train_idx, test_idx = train_test_split(
            indices, test_size=0.25, random_state=42, stratify=labels
        )
        self.train = self.root / "train.csv"
        self.test = self.root / "test.csv"
        self.frame.iloc[train_idx].to_csv(self.train, index=False)
        self.frame.iloc[test_idx].to_csv(self.test, index=False)

    def test_valid_dataset_and_shared_schema(self):
        X, y = load_dataset(self.dataset)
        self.assertEqual(tuple(X.columns), tuple(FEATURE_COLUMNS))
        self.assertEqual(len(y), len(self.frame))

    def test_rejects_missing_column_and_invalid_labels(self):
        broken = self.frame.drop(columns=[FEATURE_COLUMNS[0]])
        broken.to_csv(self.dataset, index=False)
        with self.assertRaises(TrainingDataError):
            load_dataset(self.dataset)
        broken = self.frame.copy()
        broken.loc[0, LABEL_COLUMN] = 7
        broken.to_csv(self.dataset, index=False)
        with self.assertRaises(TrainingDataError):
            load_dataset(self.dataset)

    def test_grouped_hyperparameter_comparison(self):
        X, y = load_dataset(self.train)
        report = compare_hyperparameters(
            X,
            y,
            candidates=(
                {"n_estimators": 10, "min_samples_leaf": 1, "class_weight": None},
                {"n_estimators": 10, "min_samples_leaf": 2, "class_weight": "balanced"},
            ),
            cv_folds=3,
        )
        self.assertEqual(report["cv_folds"], 3)
        self.assertEqual(len(report["candidates"]), 2)
        self.assertIn("selected_parameters", report)
        self.assertEqual(
            sorted(
                item["cv_macro_f1_mean"] for item in report["candidates"]
            ),
            sorted(
                (item["cv_macro_f1_mean"] for item in report["candidates"]),
                reverse=True,
            ),
        )

    def test_evaluation_reports_error_rates_latency_and_complexity(self):
        X, y = load_dataset(self.train)
        model = train_model(
            X,
            y,
            config={"n_estimators": 10, "min_samples_leaf": 1, "class_weight": "balanced"},
        )
        X_test, y_test = load_dataset(self.test)
        metrics = evaluate_model(model, X_test, y_test)
        for key in (
            "accuracy",
            "macro_f1",
            "roc_auc_malware",
            "malware_missed_rate",
            "false_alarm_rate",
            "inference_latency_ms_per_sample",
        ):
            self.assertIn(key, metrics)
        self.assertGreaterEqual(metrics["inference_latency_ms_per_sample"], 0)
        self.assertEqual(metrics["complexity"]["n_estimators"], 10)
        self.assertEqual(len(metrics["feature_importance"]), len(FEATURE_COLUMNS))

    def test_run_saves_artifact_metadata_and_runtime_adapter_works(self):
        manifest = run(
            self.train,
            self.test,
            self.dataset,
            self.root / "out",
            "synthetic unit-test fixture",
        )
        self.assertEqual(manifest["status"], "trained_offline")
        self.assertGreater(manifest["artifact_bytes"], 0)
        self.assertEqual(len(manifest["sha256"]), 64)
        saved = json.loads((self.root / "out" / "manifest.json").read_text())
        self.assertEqual(saved["feature_schema_version"], "pe-chapter04-v1")
        adapter = RandomForestAdapter()
        adapter.load(str(self.root / "out"))
        X_test, _ = load_dataset(self.test)
        sample = {name: float(X_test.iloc[0][name]) for name in FEATURE_COLUMNS}
        result = adapter.predict(sample)
        self.assertEqual(result.status, "ready")
        self.assertIn(result.prediction, (0, 1))


if __name__ == "__main__":
    unittest.main()

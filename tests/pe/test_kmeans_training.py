"""Tests for the unsupervised K-Means training pipeline (synthetic data only)."""
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.pe.adapters.kmeans import KMeansAdapter
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN
from training.pe.train_kmeans import (
    KMeansDataError,
    evaluate_kmeans,
    load_dataset,
    run,
)


def make_frame(seed=42, per_class=30):
    rng = np.random.default_rng(seed)
    rows = []
    for label, centre in ((0, 0.0), (1, 8.0)):
        for _ in range(per_class):
            values = rng.normal(centre, 0.8, len(FEATURE_COLUMNS))
            rows.append([max(0, int(round(value * 100 + 1000))) for value in values] + [label])
    return pd.DataFrame(rows, columns=list(FEATURE_COLUMNS) + [LABEL_COLUMN]).drop_duplicates()


class KMeansTrainingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.frame = make_frame()
        self.csv = self.root / "dataset.csv"
        self.frame.to_csv(self.csv, index=False)

    def test_evaluates_multiple_k_values(self):
        features, labels = load_dataset(self.csv)
        report, models = evaluate_kmeans(features, labels, [2, 3, 4])
        self.assertEqual(set(report["candidates"]), {"2", "3", "4"})
        self.assertIn(report["selected_k_by_silhouette"], models)
        for metrics in report["candidates"].values():
            self.assertIn("silhouette", metrics)
            self.assertIn("external_purity", metrics)
            self.assertIn("external_adjusted_rand_index", metrics)
            self.assertIn("external_normalized_mutual_info", metrics)

    def test_fit_does_not_use_labels_as_features(self):
        features, labels = load_dataset(self.csv)
        report, models = evaluate_kmeans(features, labels, [2])
        self.assertEqual(models[2].named_steps["kmeans"].n_features_in_, len(FEATURE_COLUMNS))
        self.assertNotIn(LABEL_COLUMN, features.columns)

    def test_run_persists_pipeline_and_report(self):
        report = run(self.csv, self.root / "out", [2, 3])
        artifact = self.root / "out" / "model.joblib"
        report_file = self.root / "out" / "clustering_report.json"
        self.assertTrue(artifact.is_file())
        self.assertTrue(report_file.is_file())
        saved = json.loads(report_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["feature_schema_version"], "pe-chapter04-v1")
        self.assertEqual(saved["fit_semantics"], "Features only; labels used only for external evaluation.")
        self.assertGreater(saved["artifact_bytes"], 0)
        self.assertIn("not malware", " ".join(saved["limitations"]).lower())

    def test_runtime_adapter_does_not_expose_probability(self):
        run(self.csv, self.root / "out", [2])
        adapter = KMeansAdapter()
        adapter.load(str(self.root / "out"))
        sample = {name: float(self.frame.iloc[0][name]) for name in FEATURE_COLUMNS}
        result = adapter.predict(sample)
        self.assertEqual(result.status, "ready")
        self.assertIsNone(result.score)
        self.assertIsNone(result.score_kind)
        self.assertIn("not a malware probability", result.details["warning"])

    def test_rejects_missing_columns_and_duplicates(self):
        broken = self.frame.drop(columns=[FEATURE_COLUMNS[0]])
        broken.to_csv(self.csv, index=False)
        with self.assertRaises(KMeansDataError):
            load_dataset(self.csv)
        self.frame.to_csv(self.csv, index=False)
        duplicate = pd.concat([self.frame, self.frame.iloc[[0]]], ignore_index=True)
        duplicate.to_csv(self.csv, index=False)
        with self.assertRaisesRegex(KMeansDataError, "duplicate"):
            load_dataset(self.csv)


if __name__ == "__main__":
    unittest.main()

"""Tests for the train/test K-Means pipeline (synthetic data only)."""
import json
import hashlib
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from app.ml.pe.adapters.kmeans import KMeansAdapter
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN
from training.pe.train_kmeans import (
    KMeansDataError,
    evaluate_kmeans,
    load_dataset,
    run,
)


def make_frame(seed=42, per_class=60):
    rng = np.random.default_rng(seed)
    rows = []
    for label, centre in ((0, 0.0), (1, 8.0)):
        for _ in range(per_class):
            values = rng.normal(centre, 0.8, len(FEATURE_COLUMNS))
            rows.append(
                [max(0, int(round(value * 100 + 1000))) for value in values]
                + [label]
            )
    return pd.DataFrame(
        rows,
        columns=list(FEATURE_COLUMNS) + [LABEL_COLUMN],
    ).drop_duplicates()


class KMeansTrainingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.frame = make_frame()

        train, test = train_test_split(
            self.frame,
            test_size=0.25,
            random_state=42,
            stratify=self.frame[LABEL_COLUMN],
        )

        self.train_csv = self.root / "train.csv"
        self.test_csv = self.root / "test.csv"
        train.to_csv(self.train_csv, index=False)
        test.to_csv(self.test_csv, index=False)

        self.train_features, self.train_labels = load_dataset(self.train_csv)
        self.test_features, self.test_labels = load_dataset(self.test_csv)

    def test_evaluates_multiple_k_values(self):
        report, model = evaluate_kmeans(
            self.train_features,
            self.test_features,
            self.test_labels,
            [2, 3, 4],
        )

        self.assertEqual(set(report["candidates"]), {"2", "3", "4"})
        self.assertIn(
            str(report["selected_k_by_train_silhouette"]),
            report["candidates"],
        )
        self.assertEqual(report["selection_split"], "train")
        self.assertIn("silhouette", report["held_out_test"])
        self.assertIn("external_purity", report["held_out_test"])
        self.assertIn("external_adjusted_rand_index", report["held_out_test"])
        self.assertIn("external_normalized_mutual_info", report["held_out_test"])
        self.assertEqual(
            len(model.named_steps["kmeans"].labels_),
            len(self.train_features),
        )

    def test_scaler_is_fitted_on_train_only(self):
        _, model = evaluate_kmeans(
            self.train_features,
            self.test_features,
            self.test_labels,
            [2],
        )

        expected_mean = self.train_features.to_numpy(dtype=float).mean(axis=0)
        np.testing.assert_allclose(
            model.named_steps["scaler"].mean_,
            expected_mean,
        )
        self.assertEqual(
            model.named_steps["kmeans"].n_features_in_,
            len(FEATURE_COLUMNS),
        )
        self.assertNotIn(LABEL_COLUMN, self.train_features.columns)

    def test_rejects_identical_feature_vectors_across_splits(self):
        overlapping_test = self.test_features.copy()
        overlapping_test.iloc[0] = self.train_features.iloc[0]

        with self.assertRaisesRegex(KMeansDataError, "Identical feature vectors"):
            evaluate_kmeans(
                self.train_features,
                overlapping_test,
                self.test_labels,
                [2],
            )

    def test_run_persists_pipeline_and_report(self):
        output = self.root / "out"
        report = run(
            self.train_csv,
            self.test_csv,
            output,
            [2, 3],
            dataset_path=self.train_csv,
            provenance="Synthetic dataset used for unit testing.",
        )

        artifact = output / "model.joblib"
        report_file = output / "clustering_report.json"

        self.assertTrue(artifact.is_file())
        self.assertTrue(report_file.is_file())

        saved = json.loads(report_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["feature_schema_version"], "pe-chapter04-v1")
        self.assertIn("train features only", saved["fit_semantics"])
        self.assertIn("held-out test", saved["test_evaluation_semantics"].lower())
        self.assertEqual(saved["train_sample_count"], len(self.train_features))
        self.assertEqual(saved["test_sample_count"], len(self.test_features))
        self.assertGreater(saved["artifact_bytes"], 0)
        self.assertEqual(saved["model_sha256"], hashlib.sha256(artifact.read_bytes()).hexdigest())
        self.assertEqual(saved["train_sha256"], hashlib.sha256(self.train_csv.read_bytes()).hexdigest())
        self.assertEqual(saved["test_sha256"], hashlib.sha256(self.test_csv.read_bytes()).hexdigest())
        self.assertEqual(saved["dataset_sha256"], hashlib.sha256(self.train_csv.read_bytes()).hexdigest())
        self.assertEqual(saved["dataset"], self.train_csv.name)
        self.assertEqual(saved["dataset_provenance"], "Synthetic dataset used for unit testing.")
        self.assertIn("python", saved["environment"])
        self.assertIn("scikit_learn", saved["environment"])
        self.assertIn("pandas", saved["environment"])
        self.assertIn("numpy", saved["environment"])
        self.assertIn("joblib", saved["environment"])
        self.assertTrue(saved["trained_at"])
        self.assertIn("not malware", " ".join(saved["limitations"]).lower())
        self.assertEqual(
            report["selected_k_by_train_silhouette"],
            saved["selected_k_by_train_silhouette"],
        )

    def test_single_test_cluster_keeps_external_metrics(self):
        with patch(
            "training.pe.train_kmeans.KMeans.predict",
            return_value=np.zeros(len(self.test_features), dtype=int),
        ):
            report, _ = evaluate_kmeans(
                self.train_features,
                self.test_features,
                self.test_labels,
                [2],
            )

        metrics = report["held_out_test"]

        self.assertEqual(metrics["internal_metrics_status"], "unavailable")
        self.assertNotIn("silhouette", metrics)
        self.assertIn("internal_metrics_error", metrics)
        self.assertIn("external_purity", metrics)
        self.assertIn("external_adjusted_rand_index", metrics)
        self.assertIn("external_normalized_mutual_info", metrics)

    def test_runtime_adapter_does_not_expose_probability(self):
        output = self.root / "out"
        run(self.train_csv, self.test_csv, output, [2])

        adapter = KMeansAdapter()
        adapter.load(str(output))

        sample = {
            name: float(self.test_features.iloc[0][name])
            for name in FEATURE_COLUMNS
        }
        result = adapter.predict(sample)

        self.assertEqual(result.status, "ready")
        self.assertIsNone(result.score)
        self.assertIsNone(result.score_kind)
        self.assertIn("not a malware probability", result.details["warning"])

    def test_rejects_missing_columns_and_duplicates(self):
        broken = self.frame.drop(columns=[FEATURE_COLUMNS[0]])
        broken_path = self.root / "broken.csv"
        broken.to_csv(broken_path, index=False)

        with self.assertRaises(KMeansDataError):
            load_dataset(broken_path)

        duplicate = pd.concat(
            [self.frame, self.frame.iloc[[0]]],
            ignore_index=True,
        )
        duplicate_path = self.root / "duplicate.csv"
        duplicate.to_csv(duplicate_path, index=False)

        with self.assertRaisesRegex(KMeansDataError, "duplicate"):
            load_dataset(duplicate_path)


if __name__ == "__main__":
    unittest.main()

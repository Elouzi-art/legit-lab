"""LL-21/Q2 synthetic tests: no real dataset or model artifact is committed."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.cluster import KMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.ml.pe.feature_schema import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION, LABEL_COLUMN
from training.pe.common_evaluation import (
    EvaluationError, evaluate_all, main, markdown_report, sha256_file, validate_split,
    supervised_metrics, clustering_metrics,
)


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def fixture_frame(start, count):
    # Non-negative integer PE-like features; labels can be separated by feature 0.
    rows = []
    for i in range(start, start + count):
        label = i % 2
        rows.append([1000 * label + i, i, 2, 3, 4, 5, 6, 7, label])
    return pd.DataFrame(rows, columns=[*FEATURE_COLUMNS, LABEL_COLUMN])


class CommonEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.TemporaryDirectory()
        root = Path(cls.base.name)
        split = root / "split"
        models = root / "models"
        split.mkdir()
        train, test = fixture_frame(0, 40), fixture_frame(100, 12)
        train.to_csv(split / "train.csv", index=False)
        test.to_csv(split / "test.csv", index=False)
        hashes = {f"{name}_sha256": sha256_file(split / f"{name}.csv")
                  for name in ("train", "test")}
        write_json(split / "split_manifest.json", {
            **hashes, "features": list(FEATURE_COLUMNS),
            "label_mapping": {"0": "malicious", "1": "legitimate"},
            "protocol": "synthetic grouped test fixture", "random_seed": 42,
        })
        X = train[list(FEATURE_COLUMNS)]
        y = train[LABEL_COLUMN]
        candidates = {
            "decision_tree": DecisionTreeClassifier(random_state=42).fit(X.to_numpy(), y),
            "random_forest": RandomForestClassifier(n_estimators=5, random_state=42).fit(X.to_numpy(), y),
            "kmeans": Pipeline([
                ("scaler", StandardScaler()), ("kmeans", KMeans(n_clusters=2, n_init=2, random_state=42)),
            ]).fit(X),
        }
        common = {"feature_schema_version": FEATURE_SCHEMA_VERSION, "features": list(FEATURE_COLUMNS)}
        for name, model in candidates.items():
            folder = models / name
            folder.mkdir(parents=True)
            artifact = folder / "model.joblib"
            joblib.dump(model, artifact)
            sha = sha256_file(artifact)
            if name == "decision_tree":
                filename = "training_report.json"
                metadata = {"data": {s: {"sha256": hashes[f"{s}_sha256"]} for s in ("train", "test")},
                            "model_sha256": sha, "environment": {"scikit_learn": sklearn.__version__}}
            elif name == "random_forest":
                filename = "manifest.json"
                metadata = {"training": hashes, "sha256": sha,
                            "dependencies": {"scikit-learn": sklearn.__version__}}
            else:
                filename = "clustering_report.json"
                metadata = {**hashes, "model_sha256": sha, "scikit_learn_version": sklearn.__version__}
            write_json(folder / filename, {**common, **metadata})
        cls.fixture = root

    @classmethod
    def tearDownClass(cls):
        cls.base.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(self.fixture, self.root / "fixture")
        self.split = self.root / "fixture" / "split"
        self.models = self.root / "fixture" / "models"

    def evaluate(self):
        return evaluate_all(self.split, self.models, trusted_local_models=True)

    def update_json(self, path, **updates):
        data = json.loads(path.read_text(encoding="utf-8"))
        data.update(updates)
        write_json(path, data)

    def rehash_split(self, name):
        self.update_json(self.split / "split_manifest.json",
                         **{f"{name}_sha256": sha256_file(self.split / f"{name}.csv")})

    def test_complete_report_and_model_semantics(self):
        report = self.evaluate()
        self.assertTrue(report["complete"])
        self.assertEqual(report["split"]["test_rows"], 12)
        self.assertEqual(report["split"]["feature_overlap_rows"], 0)
        self.assertEqual(report["split"]["majority_baseline"]["accuracy"], 0.5)
        for name in ("decision_tree", "random_forest"):
            model = report["models"][name]
            self.assertEqual(model["status"], "evaluated")
            self.assertEqual(sum(map(sum, model["metrics"]["confusion_matrix"]["matrix"])), 12)
            self.assertIn("roc_auc_malware", model["metrics"])
        kmeans = report["models"]["kmeans"]["metrics"]
        self.assertIn("external_adjusted_rand_index", kmeans)
        self.assertNotIn("accuracy", kmeans)
        self.assertNotIn("malware_probability", kmeans)
        self.assertEqual(sum(kmeans["cluster_sizes"].values()), 12)
        self.assertEqual(report["models"]["hmm"]["status"], "unavailable")
        self.assertNotIn("metrics", report["models"]["hmm"])
        json.dumps(report, allow_nan=False)
        self.assertIn("Unsupervised clustering", markdown_report(report))

    def test_valid_report_is_repeatable(self):
        self.assertEqual(self.evaluate(), self.evaluate())

    def test_cli_writes_json_and_markdown(self):
        output = self.root / "output"
        rc = main(["--split-dir", str(self.split), "--models-dir", str(self.models),
                   "--output-dir", str(output), "--trusted-local-models"])
        self.assertEqual(rc, 0)
        parsed = json.loads((output / "evaluation_report.json").read_text(encoding="utf-8"))
        self.assertTrue(parsed["complete"])
        self.assertIn("ROC-AUC", (output / "evaluation_report.md").read_text(encoding="utf-8"))

    def test_requires_explicit_trust(self):
        with patch("training.pe.common_evaluation.joblib.load") as load:
            with self.assertRaisesRegex(EvaluationError, "trust"):
                evaluate_all(self.split, self.models)
            load.assert_not_called()

    def test_rejects_changed_split_hash(self):
        with (self.split / "test.csv").open("a") as stream:
            stream.write("\n")
        with self.assertRaisesRegex(EvaluationError, "manifest mismatch"):
            self.evaluate()

    def test_rejects_feature_overlap_even_with_updated_hash(self):
        test = pd.read_csv(self.split / "test.csv")
        train = pd.read_csv(self.split / "train.csv")
        test.iloc[0, :-1] = train.iloc[0, :-1]
        test.to_csv(self.split / "test.csv", index=False)
        self.rehash_split("test")
        with self.assertRaisesRegex(EvaluationError, "overlap"):
            validate_split(self.split)

    def test_rejects_missing_negative_and_nonfinite_features(self):
        original = pd.read_csv(self.split / "test.csv")
        for value in (np.nan, -1, np.inf, 0.5):
            with self.subTest(value=value):
                frame = original.astype(float)
                frame.loc[0, FEATURE_COLUMNS[0]] = value
                frame.to_csv(self.split / "test.csv", index=False)
                self.rehash_split("test")
                with self.assertRaises(EvaluationError):
                    validate_split(self.split)
        original.drop(columns=FEATURE_COLUMNS[0]).to_csv(self.split / "test.csv", index=False)
        self.rehash_split("test")
        with self.assertRaisesRegex(EvaluationError, "missing columns"):
            validate_split(self.split)

    def test_rejects_single_class_and_duplicate_rows(self):
        test = pd.read_csv(self.split / "test.csv")
        one = test.copy()
        one[LABEL_COLUMN] = 0
        one.to_csv(self.split / "test.csv", index=False)
        self.rehash_split("test")
        with self.assertRaisesRegex(EvaluationError, "both labels"):
            validate_split(self.split)
        pd.concat([test, test.iloc[:1]]).to_csv(self.split / "test.csv", index=False)
        self.rehash_split("test")
        with self.assertRaisesRegex(EvaluationError, "duplicate"):
            validate_split(self.split)

    def test_mismatched_training_metadata_is_not_comparable(self):
        path = self.models / "random_forest" / "manifest.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["training"]["test_sha256"] = "0" * 64
        write_json(path, data)
        with patch("training.pe.common_evaluation.joblib.load", wraps=joblib.load) as load:
            result = self.evaluate()
            self.assertEqual(load.call_count, 2)  # other two models only
        self.assertFalse(result["complete"])
        self.assertEqual(result["models"]["random_forest"]["status"], "error")
        self.assertNotIn("metrics", result["models"]["random_forest"])

    def test_refuses_modified_artifact_before_load(self):
        path = self.models / "decision_tree" / "model.joblib"
        with path.open("ab") as stream:
            stream.write(b"tampered")
        with patch("training.pe.common_evaluation.joblib.load", wraps=joblib.load) as load:
            report = self.evaluate()
            self.assertEqual(load.call_count, 2)
        self.assertIn("SHA-256", report["models"]["decision_tree"]["reason"])

    def test_missing_model_is_visible_and_cli_nonzero(self):
        shutil.rmtree(self.models / "random_forest")
        report = self.evaluate()
        self.assertFalse(report["complete"])
        self.assertEqual(report["models"]["random_forest"]["status"], "not_trained")
        with patch("builtins.print"):
            rc = main(["--split-dir", str(self.split), "--models-dir", str(self.models),
                       "--output-dir", str(self.root / "output"), "--trusted-local-models"])
        self.assertEqual(rc, 1)

    def test_schema_and_sklearn_version_mismatch(self):
        path = self.models / "kmeans" / "clustering_report.json"
        self.update_json(path, feature_schema_version="other")
        self.assertIn("schema version", self.evaluate()["models"]["kmeans"]["reason"])
        self.update_json(path, feature_schema_version=FEATURE_SCHEMA_VERSION,
                         scikit_learn_version="0.0")
        self.assertIn("version differs", self.evaluate()["models"]["kmeans"]["reason"])

    def test_malware_positive_class_and_confusion_orientation(self):
        class Model:
            classes_ = np.array([1, 0])  # deliberately reversed probability columns

            def predict(self, _):
                return np.array([0, 1, 1, 1])

            def predict_proba(self, _):
                return np.array([[.1, .9], [.6, .4], [.9, .1], [.8, .2]])

        features = fixture_frame(100, 4)[list(FEATURE_COLUMNS)]
        metrics = supervised_metrics(Model(), features, np.array([0, 0, 1, 1]))
        self.assertEqual(metrics["confusion_matrix"]["matrix"], [[1, 1], [0, 2]])
        self.assertEqual(metrics["malware_missed_rate"], 0.5)
        self.assertEqual(metrics["false_alarm_rate"], 0.0)
        self.assertEqual(metrics["roc_auc_malware"], 1.0)

    def test_degenerate_clustering_reports_unavailable_internal_metrics(self):
        features = fixture_frame(100, 4)[list(FEATURE_COLUMNS)]
        model = joblib.load(self.models / "kmeans" / "model.joblib")
        with patch.object(model, "predict", return_value=np.zeros(4, dtype=int)):
            metrics = clustering_metrics(model, features, np.array([0, 1, 0, 1]))
        self.assertIsNone(metrics["silhouette"])
        self.assertIsNone(metrics["calinski_harabasz"])
        self.assertEqual(metrics["external_purity"], 0.5)


if __name__ == "__main__":
    unittest.main()

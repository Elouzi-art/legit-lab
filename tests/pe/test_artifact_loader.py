
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.ml.pe.artifact_loader import (
    ArtifactValidationError,
    validate_bundle,
)
from app.ml.pe.artifact_manifest import (
    ManifestValidationError,
    validate_manifest_data,
)
from app.ml.pe.feature_schema import FEATURE_SCHEMA_VERSION


def valid_manifest() -> dict:
    models = {
        name: {
            "status": "unavailable",
            "reason": "Contribution not yet validated",
        }
        for name in (
            "decision_tree",
            "random_forest",
            "kmeans",
            "hmm",
        )
    }

    return {
        "manifest_version": 1,
        "bundle_version": "1.0.0-test",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "python_version": "3.12",
        "models": models,
    }


def ready_entry(artifact: str, digest: str) -> dict:
    return {
        "status": "ready",
        "model_version": "1.0.0",
        "algorithm": "SyntheticTestEstimator",
        "output_semantics": "supervised_binary_classification",
        "artifact": artifact,
        "sha256": digest,
        "dependencies": {
            "scikit-learn": "1.5.2",
            "joblib": "1.4.2",
        },
        "training": {
            "dataset": "synthetic",
            "dataset_provenance": "unit test fixture",
            "trained_at": "2026-01-01T00:00:00Z",
        },
        "evaluation": {
            "protocol": "unit test fixture; not a performance claim",
            "metrics": {"fixture": 1},
        },
    }


class ArtifactManifestTests(unittest.TestCase):

    def test_manifest_requires_all_four_model_entries(self):
        data = valid_manifest()
        del data["models"]["hmm"]

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_manifest_rejects_schema_mismatch(self):
        data = valid_manifest()
        data["feature_schema_version"] = "unknown-schema"

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_manifest_rejects_path_traversal(self):
        data = valid_manifest()

        data["models"]["decision_tree"] = ready_entry(
            "../outside.joblib",
            "a" * 64,
        )

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_manifest_rejects_non_python_312_bundle(self):
        data = valid_manifest()
        data["python_version"] = "3.13"

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_manifest_rejects_missing_dependencies(self):
        data = valid_manifest()

        entry = ready_entry(
            "models/decision_tree/model.joblib",
            "a" * 64,
        )

        del entry["dependencies"]
        data["models"]["decision_tree"] = entry

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_manifest_rejects_empty_dependency_version(self):
        data = valid_manifest()

        entry = ready_entry(
            "models/decision_tree/model.joblib",
            "a" * 64,
        )

        entry["dependencies"]["scikit-learn"] = ""
        data["models"]["decision_tree"] = entry

        with self.assertRaises(ManifestValidationError):
            validate_manifest_data(data)

    def test_bundle_accepts_explicit_unavailable_models(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "manifest.json").write_text(
                json.dumps(valid_manifest()),
                encoding="utf-8",
            )

            report = validate_bundle(root)

        self.assertEqual(report["ready_models"], [])

        self.assertEqual(
            set(report["unavailable_models"]),
            {
                "decision_tree",
                "random_forest",
                "kmeans",
                "hmm",
            },
        )

    def test_bundle_checks_sha256_before_marking_model_ready(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            artifact = (
                root
                / "models"
                / "decision_tree"
                / "model.joblib"
            )

            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"synthetic-not-a-real-model")

            data = valid_manifest()

            data["models"]["decision_tree"] = ready_entry(
                "models/decision_tree/model.joblib",
                hashlib.sha256(b"wrong-content").hexdigest(),
            )

            (root / "manifest.json").write_text(
                json.dumps(data),
                encoding="utf-8",
            )

            with self.assertRaises(ArtifactValidationError):
                validate_bundle(root)

    def test_bundle_can_require_a_specific_ready_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "manifest.json").write_text(
                json.dumps(valid_manifest()),
                encoding="utf-8",
            )

            with self.assertRaises(ArtifactValidationError):
                validate_bundle(
                    root,
                    required_models=("random_forest",),
                )

    def test_bundle_accepts_matching_artifact_checksum(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            artifact = (
                root
                / "models"
                / "decision_tree"
                / "model.joblib"
            )

            artifact.parent.mkdir(parents=True)

            payload = b"synthetic-not-a-real-model"
            artifact.write_bytes(payload)

            data = valid_manifest()

            data["models"]["decision_tree"] = ready_entry(
                "models/decision_tree/model.joblib",
                hashlib.sha256(payload).hexdigest(),
            )

            (root / "manifest.json").write_text(
                json.dumps(data),
                encoding="utf-8",
            )

            report = validate_bundle(
                root,
                required_models=("decision_tree",),
            )

        self.assertEqual(
            report["ready_models"],
            ["decision_tree"],
        )


if __name__ == "__main__":
    unittest.main()

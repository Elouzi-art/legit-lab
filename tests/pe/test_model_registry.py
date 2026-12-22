"""Tests for truthful PE model availability states."""
import json
import tempfile
import unittest
from pathlib import Path

from app.ml.pe.model_registry import PEModelRegistry


class RegistryTests(unittest.TestCase):
    def test_untrained_models_remain_unavailable_without_fake_predictions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = {
                "manifest_version": 1, "bundle_version": "0.0.0",
                "feature_schema_version": "pe-chapter04-v1", "python_version": "3.12",
                "models": {
                    "decision_tree": {"status": "not_trained", "reason": "not trained"},
                    "random_forest": {"status": "not_trained", "reason": "not trained"},
                    "kmeans": {"status": "not_trained", "reason": "not trained"},
                    "hmm": {"status": "unavailable", "reason": "no sequence data"}
                }
            }
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            registry = PEModelRegistry(root)
            status = registry.load()
            self.assertEqual(status["decision_tree"]["status"], "not_trained")
            results = registry.predict_all({})
            self.assertEqual(results["decision_tree"].status, "not_trained")
            self.assertIsNone(results["decision_tree"].prediction)


if __name__ == "__main__":
    unittest.main()

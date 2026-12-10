"""Tests for the HMM adapter's fail-closed availability behavior."""
import tempfile
import unittest
from pathlib import Path

from app.ml.pe.adapters.hmm import HMMAdapter


class HMMAdapterTests(unittest.TestCase):
    def setUp(self):
        self.adapter = HMMAdapter()

    def test_predict_without_sequence_is_unavailable(self):
        result = self.adapter.predict(features={})

        self.assertEqual(result.model_name, "hmm")
        self.assertEqual(result.status, "unavailable")
        self.assertIn("sequence", result.error.lower())

    def test_predict_with_static_import_sequence_is_still_unavailable(self):
        result = self.adapter.predict(
            features={},
            import_sequence=["kernel32.dll!CreateFileW"],
        )

        self.assertEqual(result.status, "unavailable")
        self.assertIn("No validated sequence model", result.error)

    def test_load_rejects_missing_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                self.adapter.load(directory)

    def test_load_refuses_unvalidated_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "model.joblib"
            artifact.write_bytes(b"placeholder-not-a-model")

            with self.assertRaisesRegex(RuntimeError, "sequence contract is validated"):
                self.adapter.load(directory)


if __name__ == "__main__":
    unittest.main()

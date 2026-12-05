"""Safety and schema tests for static PE feature extraction."""
import tempfile
import unittest
from pathlib import Path

from app.ml.pe.feature_extractor import PEExtractionError, extract_pe_features


class FeatureExtractorTests(unittest.TestCase):
    def test_rejects_non_pe_input(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "not-a-pe.exe"
            sample.write_bytes(b"this is not a Windows executable")
            with self.assertRaises(PEExtractionError):
                extract_pe_features(sample)

    def test_rejects_missing_file(self):
        with self.assertRaises(PEExtractionError):
            extract_pe_features("/definitely/not/a/real/file.exe")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for PE analysis orchestration and model availability."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from app.ml.pe.contracts import ModelResult
from app.services import pe_analysis_service as service_module


class PEAnalysisServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.sample = Path(self.temp_dir.name) / "sample.exe"
        self.sample.write_bytes(b"MZsynthetic-static-test")
        self.features = {
            "AddressOfEntryPoint": 4096,
            "MajorLinkerVersion": 14,
            "MajorImageVersion": 1,
            "MajorOperatingSystemVersion": 6,
            "DllCharacteristics": 0x8160,
            "SizeOfStackReserve": 1048576,
            "NumberOfSections": 3,
            "ResourceSize": 512,
        }

    def test_analysis_reports_hash_features_and_unavailable_models(self):
        registry = Mock()
        registry.status = {}
        registry.predict_all.return_value = {
            name: ModelResult(model_name=name, status="not_trained", error="not trained")
            for name in service_module.MODEL_NAMES
        }
        with patch.object(service_module, "PEModelRegistry", return_value=registry), \
             patch.object(service_module, "extract_pe_features", return_value=self.features), \
             patch.object(service_module, "extract_import_sequence", return_value=["kernel32.dll!CreateFileW"]):
            result = service_module.PEAnalysisService(Path(self.temp_dir.name) / "bundle").analyze(self.sample)

        self.assertEqual(result["sha256"], hashlib.sha256(self.sample.read_bytes()).hexdigest())
        self.assertEqual(result["features"], self.features)
        self.assertEqual(result["import_count"], 1)
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["models"]["decision_tree"]["status"], "not_trained")
        registry.load.assert_not_called()

    def test_invalid_existing_bundle_is_reported_as_error(self):
        bundle = Path(self.temp_dir.name) / "bundle"
        bundle.mkdir()
        (bundle / "manifest.json").write_text("{ invalid json", encoding="utf-8")
        registry = Mock()
        registry.load.side_effect = ValueError("bad manifest")
        registry.predict_all.return_value = {
            name: ModelResult(model_name=name, status="error", error="Model bundle validation failed")
            for name in service_module.MODEL_NAMES
        }
        with patch.object(service_module, "PEModelRegistry", return_value=registry), \
             patch.object(service_module, "extract_pe_features", return_value=self.features), \
             patch.object(service_module, "extract_import_sequence", return_value=[]):
            service = service_module.PEAnalysisService(bundle)
            result = service.analyze(self.sample)

        self.assertEqual(result["models"]["hmm"]["status"], "error")
        registry.load.assert_called_once()


if __name__ == "__main__":
    unittest.main()

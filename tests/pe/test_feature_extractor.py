"""Safety, schema and parser-cleanup tests for static PE extraction."""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.ml.pe.feature_extractor import PEExtractionError, extract_pe_features, extract_import_sequence
from app.ml.pe.feature_schema import FEATURE_COLUMNS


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

    def test_extracts_exact_schema_and_closes_parser(self):
        fake_pe = Mock()
        fake_pe.DOS_HEADER = object()
        fake_pe.NT_HEADERS = object()
        fake_pe.OPTIONAL_HEADER = SimpleNamespace(
            AddressOfEntryPoint=4096,
            MajorLinkerVersion=14,
            MajorImageVersion=1,
            MajorOperatingSystemVersion=6,
            DllCharacteristics=0x8160,
            SizeOfStackReserve=1048576,
            DATA_DIRECTORY=[None, None, SimpleNamespace(Size=512)],
        )
        fake_pe.FILE_HEADER = SimpleNamespace(NumberOfSections=3)
        fake_module = SimpleNamespace(PE=Mock(return_value=fake_pe))

        with patch.dict(sys.modules, {"pefile": fake_module}):
            features = extract_pe_features("fake.exe")

        self.assertEqual(tuple(features), tuple(FEATURE_COLUMNS))
        self.assertEqual(features["AddressOfEntryPoint"], 4096)
        self.assertEqual(features["ResourceSize"], 512)
        fake_pe.close.assert_called_once()

    def test_import_sequence_parser_is_closed_on_error(self):
        fake_pe = Mock()
        fake_pe.parse_data_directories.side_effect = ValueError("malformed import directory")
        fake_module = SimpleNamespace(
            PE=Mock(return_value=fake_pe),
            DIRECTORY_ENTRY={"IMAGE_DIRECTORY_ENTRY_IMPORT": 1},
        )
        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_import_sequence("fake.exe")
        fake_pe.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()

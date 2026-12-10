"""Safety, schema and parser-cleanup tests for static PE extraction."""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.ml.pe.feature_extractor import (
    PEExtractionError,
    extract_import_sequence,
    extract_pe_features,
)
from app.ml.pe.feature_schema import FEATURE_COLUMNS


class FeatureExtractorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.sample = Path(self.temp_dir.name) / "sample.exe"
        self.sample.write_bytes(b"MZsynthetic-test-input")

    def _fake_pe_module(self, pe):
        return SimpleNamespace(
            PE=Mock(return_value=pe),
            DIRECTORY_ENTRY={"IMAGE_DIRECTORY_ENTRY_IMPORT": 1},
        )

    def test_rejects_non_pe_input(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "not-a-pe.exe"
            sample.write_bytes(b"this is not a Windows executable")
            with self.assertRaises(PEExtractionError):
                extract_pe_features(sample)

    def test_rejects_missing_file(self):
        with self.assertRaises(PEExtractionError):
            extract_pe_features("/definitely/not/a/real/file.exe")
        with self.assertRaises(PEExtractionError):
            extract_import_sequence("/definitely/not/a/real/file.exe")

    def test_import_sequence_rejects_directory_and_empty_file(self):
        with self.assertRaises(PEExtractionError):
            extract_import_sequence(self.temp_dir.name)

        empty = Path(self.temp_dir.name) / "empty.exe"
        empty.touch()
        with self.assertRaises(PEExtractionError):
            extract_import_sequence(empty)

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
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            features = extract_pe_features(self.sample)

        self.assertEqual(tuple(features), tuple(FEATURE_COLUMNS))
        self.assertEqual(features["AddressOfEntryPoint"], 4096)
        self.assertEqual(features["ResourceSize"], 512)
        fake_pe.close.assert_called_once()

    def test_extracts_dll_and_symbol_order_with_ordinal_import(self):
        fake_pe = Mock()
        fake_pe.DOS_HEADER = object()
        fake_pe.NT_HEADERS = object()
        fake_pe.DIRECTORY_ENTRY_IMPORT = [
            SimpleNamespace(
                dll=b"KERNEL32.dll\x00",
                imports=[
                    SimpleNamespace(name=b"CreateFileW", ordinal=None),
                    SimpleNamespace(name=None, ordinal=17),
                ],
            ),
            SimpleNamespace(
                dll=b"USER32.dll",
                imports=[SimpleNamespace(name=b"MessageBoxW", ordinal=None)],
            ),
        ]
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            sequence = extract_import_sequence(self.sample)

        self.assertEqual(
            sequence,
            [
                "kernel32.dll!CreateFileW",
                "kernel32.dll!ordinal_17",
                "user32.dll!MessageBoxW",
            ],
        )
        fake_module.PE.assert_called_once_with(str(self.sample), fast_load=True)
        fake_pe.parse_data_directories.assert_called_once_with(directories=[1])
        fake_pe.close.assert_called_once()

    def test_returns_empty_sequence_when_import_table_is_absent(self):
        fake_pe = Mock()
        fake_pe.DOS_HEADER = object()
        fake_pe.NT_HEADERS = object()
        fake_pe.DIRECTORY_ENTRY_IMPORT = []
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            self.assertEqual(extract_import_sequence(self.sample), [])

        fake_pe.close.assert_called_once()

    def test_rejects_invalid_dll_name_and_closes_parser(self):
        fake_pe = Mock()
        fake_pe.DOS_HEADER = object()
        fake_pe.NT_HEADERS = object()
        fake_pe.DIRECTORY_ENTRY_IMPORT = [
            SimpleNamespace(dll=b"\xff.dll", imports=[])
        ]
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_import_sequence(self.sample)
        fake_pe.close.assert_called_once()

    def test_import_sequence_parser_is_closed_on_parser_error(self):
        fake_pe = Mock()
        fake_pe.DOS_HEADER = object()
        fake_pe.NT_HEADERS = object()
        fake_pe.parse_data_directories.side_effect = ValueError("malformed import directory")
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_import_sequence(self.sample)
        fake_pe.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()

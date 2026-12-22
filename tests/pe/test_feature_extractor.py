"""Safety, schema and parser-cleanup tests for static PE extraction."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.ml.pe import feature_extractor
from app.ml.pe.feature_extractor import (
    PEExtractionError,
    extract_import_sequence,
    extract_pe_features,
)
from app.ml.pe.feature_schema import FEATURE_COLUMNS


def build_synthetic_pe32() -> bytes:
    """Build a minimal, structurally coherent PE32 file; it is never executed."""
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"

    # IMAGE_FILE_HEADER
    struct.pack_into(
        "<HHIIIHH",
        image,
        0x84,
        0x014C,  # IMAGE_FILE_MACHINE_I386
        1,       # NumberOfSections
        0,
        0,
        0,
        224,     # SizeOfOptionalHeader
        0x010F,
    )

    optional = memoryview(image)[0x98:0x98 + 224]
    struct.pack_into("<HBB", optional, 0, 0x010B, 14, 0)  # PE32, linker 14
    struct.pack_into(
        "<IIIIIIIII",
        optional,
        4,
        0x200, 0x200, 0, 0x1000, 0x1000, 0,
        0x400000, 0x1000, 0x200,
    )
    struct.pack_into("<HHHHHH", optional, 40, 6, 0, 1, 0, 6, 0)
    struct.pack_into("<IIII", optional, 52, 0, 0x2000, 0x200, 0)
    struct.pack_into("<HH", optional, 68, 3, 0x8160)
    struct.pack_into(
        "<IIIIII",
        optional,
        72,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )

    # One data section; all data-directory entries remain zero.
    section_offset = 0x98 + 224
    image[section_offset:section_offset + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        image,
        section_offset + 8,
        0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020,
    )
    image[0x200:0x204] = b"\xC3\x90\x90\x90"
    return bytes(image)


class FeatureExtractorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.sample = Path(self.temp_dir.name) / "sample.exe"
        self.sample.write_bytes(b"MZsynthetic-test-input")

    def _set_valid_headers(self, pe):
        pe.DOS_HEADER = object()
        pe.NT_HEADERS = object()
        pe.FILE_HEADER = SimpleNamespace(NumberOfSections=1)
        pe.OPTIONAL_HEADER = SimpleNamespace(DATA_DIRECTORY=[])

    def _fake_pe_module(self, pe):
        return SimpleNamespace(
            PE=Mock(return_value=pe),
            DIRECTORY_ENTRY={"IMAGE_DIRECTORY_ENTRY_IMPORT": 1},
        )

    def test_rejects_non_pe_input_before_parser(self):
        sample = Path(self.temp_dir.name) / "not-a-pe.exe"
        sample.write_bytes(b"not a Windows executable")
        fake_pe = Mock()
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaisesRegex(PEExtractionError, "MZ signature"):
                extract_pe_features(sample)

        fake_module.PE.assert_not_called()

    def test_rejects_missing_file(self):
        missing = "/definitely/not/a/real/file.exe"
        with self.assertRaises(PEExtractionError):
            extract_pe_features(missing)
        with self.assertRaises(PEExtractionError):
            extract_import_sequence(missing)

    def test_rejects_directory_and_empty_file(self):
        for extractor in (extract_pe_features, extract_import_sequence):
            with self.subTest(extractor=extractor.__name__):
                with self.assertRaises(PEExtractionError):
                    extractor(self.temp_dir.name)

                empty = Path(self.temp_dir.name) / "empty.exe"
                empty.touch()
                with self.assertRaises(PEExtractionError):
                    extractor(empty)

    def test_rejects_oversized_file_before_parser(self):
        fake_pe = Mock()
        fake_module = self._fake_pe_module(fake_pe)
        with patch.object(feature_extractor, "MAX_PE_FILE_SIZE_BYTES", 4):
            with patch.dict(sys.modules, {"pefile": fake_module}):
                with self.assertRaisesRegex(PEExtractionError, "size limit"):
                    extract_pe_features(self.sample)
        fake_module.PE.assert_not_called()

    def test_rejects_symbolic_link(self):
        link = Path(self.temp_dir.name) / "linked.exe"
        try:
            link.symlink_to(self.sample)
        except (NotImplementedError, OSError):
            self.skipTest("Symbolic links are not available on this platform")

        with self.assertRaisesRegex(PEExtractionError, "symbolic link"):
            extract_pe_features(link)

    def test_real_pefile_extracts_features_from_synthetic_pe32(self):
        pe_path = Path(self.temp_dir.name) / "synthetic_pe.exe"
        pe_path.write_bytes(build_synthetic_pe32())

        features = extract_pe_features(pe_path)
        self.assertEqual(tuple(features), tuple(FEATURE_COLUMNS))
        self.assertEqual(features["AddressOfEntryPoint"], 0x1000)
        self.assertEqual(features["MajorLinkerVersion"], 14)
        self.assertEqual(features["NumberOfSections"], 1)
        self.assertEqual(features["ResourceSize"], 0)

        # No import directory is declared in this synthetic image.
        self.assertEqual(extract_import_sequence(pe_path), [])

    def test_extracts_exact_schema_and_closes_parser(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.OPTIONAL_HEADER = SimpleNamespace(
            AddressOfEntryPoint=4096,
            MajorLinkerVersion=14,
            MajorImageVersion=1,
            MajorOperatingSystemVersion=6,
            DllCharacteristics=0x8160,
            SizeOfStackReserve=1048576,
            DATA_DIRECTORY=[
                None,
                None,
                SimpleNamespace(Size=512, VirtualAddress=0x1000),
            ],
        )
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            features = extract_pe_features(self.sample)

        self.assertEqual(tuple(features), tuple(FEATURE_COLUMNS))
        self.assertEqual(features["AddressOfEntryPoint"], 4096)
        self.assertEqual(features["ResourceSize"], 512)
        fake_pe.close.assert_called_once()

    def test_missing_optional_header_is_rejected_and_parser_closed(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.OPTIONAL_HEADER = None
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaisesRegex(PEExtractionError, "optional header"):
                extract_pe_features(self.sample)

        fake_pe.close.assert_called_once()

    def test_feature_extraction_error_closes_parser(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.OPTIONAL_HEADER = SimpleNamespace(DATA_DIRECTORY=[])
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_pe_features(self.sample)

        fake_pe.close.assert_called_once()

    def test_rejects_incoherent_resource_directory_and_closes_parser(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.OPTIONAL_HEADER = SimpleNamespace(
            DATA_DIRECTORY=[
                None,
                None,
                SimpleNamespace(Size=512, VirtualAddress=0),
            ],
        )
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaisesRegex(PEExtractionError, "resource directory"):
                extract_pe_features(self.sample)

        fake_pe.close.assert_called_once()

    def test_extracts_dll_and_symbol_order_with_ordinal_import(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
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
        self._set_valid_headers(fake_pe)
        fake_pe.DIRECTORY_ENTRY_IMPORT = []
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            self.assertEqual(extract_import_sequence(self.sample), [])

        fake_pe.close.assert_called_once()

    def test_rejects_invalid_dll_name_and_closes_parser(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.DIRECTORY_ENTRY_IMPORT = [
            SimpleNamespace(dll=b"\xff.dll", imports=[])
        ]
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_import_sequence(self.sample)

        fake_pe.close.assert_called_once()

    def test_import_parser_is_closed_on_parser_error(self):
        fake_pe = Mock()
        self._set_valid_headers(fake_pe)
        fake_pe.parse_data_directories.side_effect = ValueError(
            "malformed import directory"
        )
        fake_module = self._fake_pe_module(fake_pe)

        with patch.dict(sys.modules, {"pefile": fake_module}):
            with self.assertRaises(PEExtractionError):
                extract_import_sequence(self.sample)

        fake_pe.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()

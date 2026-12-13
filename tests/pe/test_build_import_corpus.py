"""Tests for static import corpus preparation; all PE inputs are mocked."""
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.ml.pe.feature_extractor import PEExtractionError
from training.pe.build_import_corpus import (
    CorpusBuildError,
    UNKNOWN_TOKEN,
    build_corpus,
    load_manifest,
)


class ImportCorpusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = self.root / "manifest.csv"
        self.rows = [
            {"sample_id": "a", "label": "0", "path": "a.exe", "split": "train"},
            {"sample_id": "b", "label": "1", "path": "b.exe", "split": "train"},
            {"sample_id": "c", "label": "0", "path": "c.exe", "split": "test"},
        ]
        with self.manifest.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=["sample_id", "label", "path", "split"])
            writer.writeheader()
            writer.writerows(self.rows)

    @patch("training.pe.build_import_corpus.extract_import_sequence")
    def test_top_n_vocabulary_is_fitted_on_train_and_unknown_is_mapped(self, extract):
        extract.side_effect = [
            ["kernel32.dll!CreateFileW", "kernel32.dll!ReadFile"],
            ["kernel32.dll!CreateFileW", "user32.dll!MessageBoxW"],
            ["testonly.dll!TestOnly"],
        ]
        output = self.root / "corpus"
        report = build_corpus(self.manifest, output, max_vocab_size=2)
        vocab = json.loads((output / "vocabulary.json").read_text())
        records = [
            json.loads(line)
            for line in (output / "sequences.jsonl").read_text().splitlines()
        ]
        self.assertEqual(vocab["fit_split"], "train")
        self.assertEqual(len(vocab["tokens"]), 2)
        self.assertEqual(records[2]["observations"], [UNKNOWN_TOKEN])
        self.assertEqual(report["binary_samples_copied"], 0)
        self.assertIn("not a runtime", report["warning"])

    @patch("training.pe.build_import_corpus.extract_import_sequence")
    def test_parser_failure_is_reported_without_partial_success(self, extract):
        extract.side_effect = PEExtractionError("bad PE")
        with self.assertRaisesRegex(CorpusBuildError, "sample a"):
            build_corpus(self.manifest, self.root / "out")

    def test_rejects_duplicate_sample_ids(self):
        self.rows.append(dict(self.rows[0]))
        with self.manifest.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=["sample_id", "label", "path", "split"])
            writer.writeheader()
            writer.writerows(self.rows)
        with self.assertRaisesRegex(CorpusBuildError, "duplicate"):
            load_manifest(self.manifest)

    def test_rejects_missing_test_split(self):
        self.rows = self.rows[:2]
        with self.manifest.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=["sample_id", "label", "path", "split"])
            writer.writeheader()
            writer.writerows(self.rows)
        with self.assertRaisesRegex(CorpusBuildError, "test"):
            load_manifest(self.manifest)


if __name__ == "__main__":
    unittest.main()

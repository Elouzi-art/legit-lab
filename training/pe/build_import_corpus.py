"""Build a labelled PE import-sequence corpus from a local sample manifest.

The input binaries are read statically and are never copied to the output. The
vocabulary is learned from TRAIN sequences only; all other tokens map to <UNK>.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from app.ml.pe.feature_extractor import PEExtractionError, extract_import_sequence
from app.ml.pe.feature_schema import LEGITIMATE_LABEL, MALICIOUS_LABEL

UNKNOWN_TOKEN = "<UNK>"
REQUIRED_COLUMNS = {"sample_id", "label", "path", "split"}


class CorpusBuildError(ValueError):
    """Raised when the local sequence manifest is invalid."""


def load_manifest(manifest_path: str | Path) -> list[dict]:
    manifest = Path(manifest_path)
    if not manifest.is_file():
        raise CorpusBuildError(f"Manifest not found: {manifest}")
    with manifest.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise CorpusBuildError(f"Manifest missing columns: {sorted(missing)}")
        rows = list(reader)

    if not rows:
        raise CorpusBuildError("Manifest contains no samples")
    seen = set()
    normalized = []
    for row_number, row in enumerate(rows, start=2):
        sample_id = (row.get("sample_id") or "").strip()
        if not sample_id or sample_id in seen:
            raise CorpusBuildError(f"Missing or duplicate sample_id at row {row_number}")
        seen.add(sample_id)
        try:
            label = int(row["label"])
        except (TypeError, ValueError) as exc:
            raise CorpusBuildError(f"Invalid label at row {row_number}") from exc
        if label not in {MALICIOUS_LABEL, LEGITIMATE_LABEL}:
            raise CorpusBuildError(f"Label must be 0 or 1 at row {row_number}")
        split = (row.get("split") or "").strip().lower()
        if split not in {"train", "test"}:
            raise CorpusBuildError(f"Split must be train or test at row {row_number}")
        raw_path_value = (row.get("path") or "").strip()
        if not raw_path_value:
            raise CorpusBuildError(f"Missing path at row {row_number}")
        raw_path = Path(raw_path_value)
        sample_path = raw_path if raw_path.is_absolute() else manifest.parent / raw_path
        normalized.append(
            {
                "sample_id": sample_id,
                "label": label,
                "split": split,
                "path": sample_path,
            }
        )
    if not any(row["split"] == "train" for row in normalized):
        raise CorpusBuildError("At least one training sequence is required")
    if not any(row["split"] == "test" for row in normalized):
        raise CorpusBuildError("At least one held-out test sequence is required")
    return normalized


def build_corpus(
    manifest_path: str | Path,
    output_dir: str | Path,
    max_vocab_size: int = 5000,
) -> dict:
    if max_vocab_size < 1:
        raise CorpusBuildError("max_vocab_size must be positive")

    rows = load_manifest(manifest_path)
    extracted = []
    token_counts = Counter()
    for row in rows:
        try:
            sequence = extract_import_sequence(row["path"])
        except PEExtractionError as exc:
            raise CorpusBuildError(
                f"Could not extract imports for sample {row['sample_id']}: {exc}"
            ) from exc
        if row["split"] == "train":
            token_counts.update(sequence)
        extracted.append({**row, "sequence": sequence})

    vocabulary = [
        token for token, _count in sorted(
            token_counts.items(), key=lambda item: (-item[1], item[0])
        )[:max_vocab_size]
    ]
    vocabulary_set = set(vocabulary)
    if not vocabulary:
        raise CorpusBuildError("Training samples contain no static imports")

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    sequence_path = output / "sequences.jsonl"
    with sequence_path.open("w", encoding="utf-8") as stream:
        for row in extracted:
            encoded = [
                token if token in vocabulary_set else UNKNOWN_TOKEN
                for token in row["sequence"]
            ]
            record = {
                "sample_id": row["sample_id"],
                "label": row["label"],
                "split": row["split"],
                "observations": encoded,
            }
            stream.write(json.dumps(record, ensure_ascii=True) + "\n")

    vocab_path = output / "vocabulary.json"
    vocab_path.write_text(
        json.dumps(
            {
                "unknown_token": UNKNOWN_TOKEN,
                "max_vocab_size": max_vocab_size,
                "tokens": vocabulary,
                "fit_split": "train",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    report = {
        "samples": len(extracted),
        "train_samples": sum(row["split"] == "train" for row in extracted),
        "test_samples": sum(row["split"] == "test" for row in extracted),
        "vocabulary_size": len(vocabulary),
        "unknown_token": UNKNOWN_TOKEN,
        "empty_sequences": sum(not row["sequence"] for row in extracted),
        "output_files": [sequence_path.name, vocab_path.name],
        "binary_samples_copied": 0,
        "warning": (
            "Static import-table declaration order is not a runtime API-call trace. "
            "This corpus alone does not validate runtime HMM malware detection."
        ),
    }
    (output / "corpus_report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-vocab-size", type=int, default=5000)
    args = parser.parse_args()
    print(json.dumps(
        build_corpus(args.manifest, args.output_dir, args.max_vocab_size),
        indent=2,
    ))


if __name__ == "__main__":
    main()

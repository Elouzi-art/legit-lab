"""Tests for the Packt Chapter 04 dataset preparation pipeline."""

from pathlib import Path

import pandas as pd
import pytest

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)
from training.pe.prepare_dataset import prepare


def make_chapter04_frame(
    malicious_count=10,
    legitimate_count=10,
):
    """Build a synthetic Chapter 04-like dataset without PE binaries."""
    rows = []

    for label, count in (
        (MALICIOUS_LABEL, malicious_count),
        (LEGITIMATE_LABEL, legitimate_count),
    ):
        for index in range(count):
            rows.append({
                column: index + offset + label * 100
                for offset, column in enumerate(FEATURE_COLUMNS)
            } | {LABEL_COLUMN: label})

    return pd.DataFrame(rows)


def write_dataset(tmp_path: Path, frame: pd.DataFrame) -> Path:
    path = tmp_path / "MalwareArtifacts.csv"
    frame.to_csv(path, index=False)
    return path


def test_prepare_preserves_chapter04_label_mapping(tmp_path):
    source = write_dataset(tmp_path, make_chapter04_frame())
    output = tmp_path / "processed"

    prepare(source, output)

    train = pd.read_csv(output / "train.csv")
    test = pd.read_csv(output / "test.csv")
    combined = pd.concat([train, test], ignore_index=True)

    assert set(combined[LABEL_COLUMN].unique()) == {
        MALICIOUS_LABEL,
        LEGITIMATE_LABEL,
    }
    assert len(combined) == 20


def test_prepare_rejects_missing_required_column(tmp_path):
    frame = make_chapter04_frame().drop(columns=[FEATURE_COLUMNS[0]])
    source = write_dataset(tmp_path, frame)

    with pytest.raises(ValueError, match="missing columns"):
        prepare(source, tmp_path / "processed")


def test_prepare_rejects_invalid_labels(tmp_path):
    frame = make_chapter04_frame()
    frame.loc[0, LABEL_COLUMN] = 2
    source = write_dataset(tmp_path, frame)

    with pytest.raises(ValueError, match="label"):
        prepare(source, tmp_path / "processed")


def test_prepare_rejects_dataset_with_only_one_class(tmp_path):
    frame = make_chapter04_frame(legitimate_count=0)
    source = write_dataset(tmp_path, frame)

    with pytest.raises(ValueError, match="both classes"):
        prepare(source, tmp_path / "processed")


def test_prepare_rejects_class_with_insufficient_samples(tmp_path):
    frame = make_chapter04_frame(malicious_count=1)
    source = write_dataset(tmp_path, frame)

    with pytest.raises(ValueError, match="at least 2"):
        prepare(source, tmp_path / "processed")


def test_prepare_rejects_missing_values(tmp_path):
    frame = make_chapter04_frame()
    frame.loc[0, FEATURE_COLUMNS[0]] = None
    source = write_dataset(tmp_path, frame)

    with pytest.raises(ValueError, match="Missing values"):
        prepare(source, tmp_path / "processed")


def test_prepare_removes_exact_duplicates(tmp_path):
    frame = make_chapter04_frame()
    frame = pd.concat([frame, frame.iloc[[0]]], ignore_index=True)
    source = write_dataset(tmp_path, frame)
    output = tmp_path / "processed"

    prepare(source, output)

    train = pd.read_csv(output / "train.csv")
    test = pd.read_csv(output / "test.csv")

    assert len(train) + len(test) == 20


def test_prepare_split_is_reproducible(tmp_path):
    source = write_dataset(tmp_path, make_chapter04_frame())

    first_output = tmp_path / "first"
    second_output = tmp_path / "second"

    prepare(source, first_output, seed=42)
    prepare(source, second_output, seed=42)

    pd.testing.assert_frame_equal(
        pd.read_csv(first_output / "train.csv"),
        pd.read_csv(second_output / "train.csv"),
    )
    pd.testing.assert_frame_equal(
        pd.read_csv(first_output / "test.csv"),
        pd.read_csv(second_output / "test.csv"),
    )

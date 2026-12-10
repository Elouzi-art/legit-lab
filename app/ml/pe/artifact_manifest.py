
"""Validation helpers for versioned PE model bundle manifests.

The manifest is data, not executable code. Keep this module dependency-free.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .feature_schema import FEATURE_SCHEMA_VERSION

EXPECTED_MODELS = (
    "decision_tree",
    "random_forest",
    "kmeans",
    "hmm",
)

VALID_STATUSES = ("ready", "not_trained", "unavailable")

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


class ManifestValidationError(ValueError):
    """Raised when a model bundle manifest violates the contract."""


def _is_safe_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False

    candidate = Path(value)

    return not candidate.is_absolute() and all(
        part not in ("", ".", "..") for part in candidate.parts
    )


def _non_empty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_artifact_entry(
    model_name: str,
    entry: Any,
    errors: list[str],
) -> None:

    if not isinstance(entry, dict):
        errors.append(f"models.{model_name} must be an object")
        return

    status = entry.get("status")

    if status not in VALID_STATUSES:
        errors.append(
            f"models.{model_name}.status must be one of {VALID_STATUSES}"
        )
        return

    if status != "ready":
        if not _non_empty_string(entry.get("reason")):
            errors.append(
                f"models.{model_name}.reason must explain its unavailable status"
            )
        return

    # Validate required model metadata
    for field in (
        "model_version",
        "algorithm",
        "output_semantics",
    ):
        if not _non_empty_string(entry.get(field)):
            errors.append(
                f"models.{model_name}.{field} must be a non-empty string"
            )

    # Validate model dependencies
    dependencies = entry.get("dependencies")

    if not isinstance(dependencies, dict) or not dependencies:
        errors.append(
            f"models.{model_name}.dependencies must be a non-empty object"
        )
    else:
        for package, version in dependencies.items():

            if not _non_empty_string(package):
                errors.append(
                    f"models.{model_name}.dependencies contains an invalid package name"
                )

            if not _non_empty_string(version):
                errors.append(
                    f"models.{model_name}.dependencies.{package} "
                    "must have a non-empty version"
                )

    # Validate artifact path and checksum
    artifact = entry.get("artifact")
    checksum = entry.get("sha256")

    if not _is_safe_relative_path(artifact):
        errors.append(
            f"models.{model_name}.artifact must be a safe relative path"
        )

    if not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum):
        errors.append(
            f"models.{model_name}.sha256 must be a 64-character SHA-256"
        )

    # Validate training metadata
    training = entry.get("training")

    if not isinstance(training, dict):
        errors.append(
            f"models.{model_name}.training must contain provenance metadata"
        )
    else:
        for field in (
            "dataset",
            "dataset_provenance",
            "trained_at",
        ):
            if not _non_empty_string(training.get(field)):
                errors.append(
                    f"models.{model_name}.training.{field} "
                    "must be a non-empty string"
                )

    # Validate evaluation metadata
    evaluation = entry.get("evaluation")

    if not isinstance(evaluation, dict):
        errors.append(
            f"models.{model_name}.evaluation must be an object"
        )
    else:
        if not _non_empty_string(evaluation.get("protocol")):
            errors.append(
                f"models.{model_name}.evaluation.protocol is required"
            )

        if not isinstance(evaluation.get("metrics"), dict):
            errors.append(
                f"models.{model_name}.evaluation.metrics must be an object"
            )

    # Validate optional preprocessor
    preprocessor = entry.get("preprocessor")

    if preprocessor is not None:

        if not isinstance(preprocessor, dict):
            errors.append(
                f"models.{model_name}.preprocessor must be an object"
            )
        else:
            if not _is_safe_relative_path(preprocessor.get("artifact")):
                errors.append(
                    f"models.{model_name}.preprocessor.artifact "
                    "must be a safe relative path"
                )

            checksum = preprocessor.get("sha256")

            if (
                not isinstance(checksum, str)
                or not _SHA256_RE.fullmatch(checksum)
            ):
                errors.append(
                    f"models.{model_name}.preprocessor.sha256 "
                    "must be a 64-character SHA-256"
                )


def validate_manifest_data(data: Any) -> dict[str, Any]:
    """Validate the manifest structure and return it unchanged."""

    errors: list[str] = []

    if not isinstance(data, dict):
        raise ManifestValidationError(
            "Manifest root must be a JSON object"
        )

    if data.get("manifest_version") != 1:
        errors.append("manifest_version must equal 1")

    # Validate bundle metadata
    for field in (
        "bundle_version",
        "python_version",
    ):
        if not _non_empty_string(data.get(field)):
            errors.append(
                f"{field} must be a non-empty string"
            )

    # Validate Python version
    python_version = data.get("python_version")

    if (
        _non_empty_string(python_version)
        and python_version.split(".")[:2] != ["3", "12"]
    ):
        errors.append(
            "python_version must target Python 3.12"
        )

    # Validate feature schema
    if data.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        errors.append(
            "feature_schema_version must equal "
            f"{FEATURE_SCHEMA_VERSION!r}"
        )

    # Validate model entries
    models = data.get("models")

    if not isinstance(models, dict):
        errors.append("models must be an object")

    else:
        unexpected = sorted(
            set(models) - set(EXPECTED_MODELS)
        )

        if unexpected:
            errors.append(
                f"unexpected model entries: {', '.join(unexpected)}"
            )

        for model_name in EXPECTED_MODELS:

            if model_name not in models:
                errors.append(
                    f"models.{model_name} is missing"
                )

            else:
                _validate_artifact_entry(
                    model_name,
                    models[model_name],
                    errors,
                )

    if errors:
        raise ManifestValidationError(
            "; ".join(errors)
        )

    return data


def load_manifest(
    manifest_path: str | Path,
) -> dict[str, Any]:
    """Load JSON and validate its schema without loading model binaries."""

    path = Path(manifest_path)

    try:
        with path.open("r", encoding="utf-8") as stream:
            data = json.load(stream)

    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestValidationError(
            f"Cannot read manifest: {exc}"
        ) from exc

    return validate_manifest_data(data)

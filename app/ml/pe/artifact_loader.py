"""Validate a PE model bundle before any serialized model is loaded.

This module verifies JSON metadata and SHA-256 digests only. It deliberately
does not deserialize joblib/pickle files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from .artifact_manifest import ManifestValidationError, load_manifest


class ArtifactValidationError(ValueError):
    """Raised when a model bundle is incomplete or its files are invalid."""


def _resolve_artifact(root: Path, relative_path: str) -> Path:
    unresolved = root / relative_path
    current = root
    for part in Path(relative_path).parts:
        current = current / part
        if current.is_symlink():
            raise ArtifactValidationError(f"Symlinks are forbidden in bundles: {relative_path}")

    candidate = unresolved.resolve(strict=True)
    try:
        candidate.relative_to(root.resolve(strict=True))
    except ValueError as exc:
        raise ArtifactValidationError(
            f"Artifact path escapes bundle directory: {relative_path}"
        ) from exc
    if not candidate.is_file():
        raise ArtifactValidationError(f"Artifact is not a regular file: {relative_path}")
    return candidate


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_file(root: Path, relative_path: str, expected_sha256: str) -> None:
    try:
        artifact_path = _resolve_artifact(root, relative_path)
    except OSError as exc:
        raise ArtifactValidationError(
            f"Artifact is missing or unreadable: {relative_path}"
        ) from exc

    actual = _sha256(artifact_path)
    if actual.lower() != expected_sha256.lower():
        raise ArtifactValidationError(
            f"SHA-256 mismatch for {relative_path}: expected "
            f"{expected_sha256}, got {actual}"
        )


def validate_bundle(
    bundle_dir: str | Path,
    *,
    required_models: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Validate manifest, model availability declarations and artifact digests."""
    root = Path(bundle_dir).resolve()
    manifest = load_manifest(root / "manifest.json")
    ready: list[str] = []
    unavailable: list[str] = []

    for model_name, entry in manifest["models"].items():
        if entry["status"] != "ready":
            unavailable.append(model_name)
            continue

        _verify_file(root, entry["artifact"], entry["sha256"])
        preprocessor = entry.get("preprocessor")
        if preprocessor:
            _verify_file(root, preprocessor["artifact"], preprocessor["sha256"])
        ready.append(model_name)

    missing_required = sorted(set(required_models) - set(ready))
    if missing_required:
        raise ArtifactValidationError(
            "Required models are not ready or have no validated artifacts: "
            + ", ".join(missing_required)
        )

    return {
        "bundle_version": manifest["bundle_version"],
        "feature_schema_version": manifest["feature_schema_version"],
        "ready_models": sorted(ready),
        "unavailable_models": sorted(unavailable),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a Legit-Lab PE model bundle")
    parser.add_argument(
        "--bundle-dir",
        default="app/ml/pe/artifacts",
        help="Directory containing manifest.json and model artifacts",
    )
    parser.add_argument(
        "--require-model",
        action="append",
        default=[],
        choices=("decision_tree", "random_forest", "kmeans", "hmm"),
        help="Require this model to be ready; may be repeated",
    )
    args = parser.parse_args()

    try:
        report = validate_bundle(
            args.bundle_dir,
            required_models=tuple(args.require_model),
        )
    except (ArtifactValidationError, ManifestValidationError, OSError) as exc:
        print(f"[PE artifacts] validation failed: {exc}")
        return 1

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

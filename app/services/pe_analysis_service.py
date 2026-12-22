"""Orchestrate safe static PE inspection and model inference."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

if __package__ and __package__.startswith("app."):
    from app.ml.pe.feature_extractor import (
        extract_pe_features, extract_import_sequence, PEExtractionError,
    )
    from app.ml.pe.model_registry import PEModelRegistry
else:
    from ml.pe.feature_extractor import (
        extract_pe_features, extract_import_sequence, PEExtractionError,
    )
    from ml.pe.model_registry import PEModelRegistry


MODEL_NAMES = ("decision_tree", "random_forest", "kmeans", "hmm")


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class PEAnalysisService:
    def __init__(self, bundle_dir: str | Path):
        self.bundle_dir = Path(bundle_dir)
        self.registry = PEModelRegistry(self.bundle_dir)
        self.registry_loaded = False

    def _load_registry_once(self) -> None:
        if self.registry_loaded:
            return

        manifest_path = self.bundle_dir / "manifest.json"
        if not manifest_path.is_file():
            self.registry.status = {
                name: {"status": "unavailable", "reason": "No model bundle is installed"}
                for name in MODEL_NAMES
            }
        else:
            try:
                self.registry.load()
            except Exception:
                # A present but invalid bundle is an error, not an ordinary
                # not-trained state. Never silently downgrade integrity failures.
                self.registry.status = {
                    name: {"status": "error", "reason": "Model bundle validation failed"}
                    for name in MODEL_NAMES
                }
        self.registry_loaded = True

    def analyze(self, file_path: str | Path) -> dict[str, Any]:
        path = Path(file_path)
        features = extract_pe_features(path)
        try:
            imports = extract_import_sequence(path)
        except PEExtractionError:
            # Feature extraction can still be useful if only the import
            # directory is malformed. HMM remains unavailable without a sequence.
            imports = []

        self._load_registry_once()
        results = self.registry.predict_all(features, imports)
        return {
            "filename": path.name,
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "feature_schema_version": "pe-chapter04-v1",
            "features": features,
            "import_count": len(imports),
            "models": {
                name: {
                    "status": result.status,
                    "prediction": result.prediction,
                    "score": result.score,
                    "score_kind": result.score_kind,
                    "details": dict(result.details),
                    "error": result.error,
                }
                for name, result in results.items()
            },
            "verdict": "unknown",
            "notice": "Static analysis only; model outputs are decision support, not proof.",
        }

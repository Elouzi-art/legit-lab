"""Orchestrate safe static PE inspection and model inference."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

try:  # Container layout: app/ contents are copied to /app.
    from ml.pe.feature_extractor import extract_pe_features, extract_import_sequence, PEExtractionError
    from ml.pe.model_registry import PEModelRegistry
except ModuleNotFoundError:  # Source-tree / pytest layout.
    from app.ml.pe.feature_extractor import extract_pe_features, extract_import_sequence, PEExtractionError
    from app.ml.pe.model_registry import PEModelRegistry


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class PEAnalysisService:
    def __init__(self, bundle_dir: str | Path):
        self.registry = PEModelRegistry(bundle_dir)
        self.registry_loaded = False

    def analyze(self, file_path: str | Path) -> dict[str, Any]:
        path = Path(file_path)
        features = extract_pe_features(path)
        try:
            imports = extract_import_sequence(path)
        except PEExtractionError:
            imports = []
        if not self.registry_loaded:
            try:
                self.registry.load()
            except Exception:
                self.registry.status = {
                    name: {"status": "unavailable", "reason": "No validated model bundle"}
                    for name in ("decision_tree", "random_forest", "kmeans", "hmm")
                }
            self.registry_loaded = True
        results = self.registry.predict_all(features, imports)
        return {
            "filename": path.name,
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "feature_schema_version": "pe-chapter04-v1",
            "features": features,
            "import_count": len(imports),
            "models": {
                name: {"status": result.status, "prediction": result.prediction,
                       "score": result.score, "score_kind": result.score_kind,
                       "details": dict(result.details), "error": result.error}
                for name, result in results.items()
            },
            "verdict": "unknown",
            "notice": "Static analysis only; model outputs are decision support, not proof.",
        }

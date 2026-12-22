"""Trusted-artifact adapter primitives."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib

from ..contracts import ModelResult
from ..feature_schema import FEATURE_COLUMNS


class SklearnAdapter:
    name = "base"
    output_semantics = "unspecified"

    def __init__(self) -> None:
        self.model: Any = None

    def load(self, model_dir: str) -> None:
        artifact = Path(model_dir)
        if artifact.is_dir():
            artifact = artifact / "model.joblib"
        if not artifact.is_file():
            raise FileNotFoundError(f"Model artifact not found: {artifact}")
        # Only call after artifact_loader.validate_bundle() has verified the
        # trusted, pinned GitHub Release bundle. joblib is not safe for untrusted files.
        self.model = joblib.load(artifact)

    def _vector(self, features: Mapping[str, Any]) -> list[list[float]]:
        missing = [name for name in FEATURE_COLUMNS if name not in features]
        if missing:
            raise ValueError("Missing PE features: " + ", ".join(missing))
        vector = [float(features[name]) for name in FEATURE_COLUMNS]
        if not all(math.isfinite(value) for value in vector):
            raise ValueError("PE feature vector contains a non-finite value")
        return [vector]

    @staticmethod
    def _python_scalar(value: Any) -> Any:
        """Convert NumPy scalar outputs into JSON-compatible Python values."""
        if hasattr(value, "item"):
            value = value.item()
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        raise TypeError(f"Unsupported model prediction type: {type(value).__name__}")

    def predict(
        self,
        features: Mapping[str, Any],
        import_sequence: Sequence[str] | None = None,
    ) -> ModelResult:
        if self.model is None:
            return ModelResult(
                model_name=self.name, status="unavailable", error="Model is not loaded"
            )
        try:
            vector = self._vector(features)
            prediction = self._python_scalar(self.model.predict(vector)[0])
            return ModelResult(
                model_name=self.name,
                status="ready",
                prediction=prediction,
                details={"output_semantics": self.output_semantics},
            )
        except Exception as exc:
            return ModelResult(
                model_name=self.name, status="error", error=type(exc).__name__
            )

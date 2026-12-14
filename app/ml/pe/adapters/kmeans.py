"""K-Means adapter; cluster IDs are never interpreted as malware probabilities."""

from collections.abc import Mapping
from typing import Any, Sequence

import pandas as pd

from ..contracts import ModelResult
from ..feature_schema import FEATURE_COLUMNS
from .base import SklearnAdapter


class KMeansAdapter(SklearnAdapter):
    name = "kmeans"
    output_semantics = "unsupervised_cluster_assignment"

    def predict(
        self,
        features: Mapping[str, Any],
        import_sequence: Sequence[str] | None = None,
    ) -> ModelResult:
        if self.model is None:
            return ModelResult(
                model_name=self.name,
                status="unavailable",
                error="Model is not loaded",
            )

        try:
            vector = self._vector(features)
            frame = pd.DataFrame(vector, columns=FEATURE_COLUMNS)

            prediction = self._python_scalar(
                self.model.predict(frame)[0]
            )

            return ModelResult(
                model_name=self.name,
                status="ready",
                prediction=prediction,
                score=None,
                score_kind=None,
                details={
                    "output_semantics": self.output_semantics,
                    "warning": "Cluster ID is not a malware probability",
                },
            )

        except Exception as exc:
            return ModelResult(
                model_name=self.name,
                status="error",
                error=type(exc).__name__,
            )

"""Random Forest binary-classification adapter."""

import math
from collections.abc import Mapping
from typing import Any, Sequence

from ..contracts import ModelResult
from ..feature_schema import LEGITIMATE_LABEL, MALICIOUS_LABEL
from .base import SklearnAdapter


class RandomForestAdapter(SklearnAdapter):
    name = "random_forest"
    output_semantics = "supervised_binary_classification"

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

            classes = list(self.model.classes_)
            if (
                len(classes) != 2
                or set(classes) != {MALICIOUS_LABEL, LEGITIMATE_LABEL}
            ):
                raise ValueError("Expected binary classes 0 and 1")

            predict_proba = getattr(self.model, "predict_proba", None)
            if not callable(predict_proba):
                raise ValueError("Model does not support predict_proba")

            prediction = self._python_scalar(
                self.model.predict(vector)[0]
            )
            if prediction not in (MALICIOUS_LABEL, LEGITIMATE_LABEL):
                raise ValueError("Invalid binary prediction")

            probabilities = predict_proba(vector)[0]
            if len(probabilities) != len(classes):
                raise ValueError("Invalid probability vector length")

            probabilities = [float(value) for value in probabilities]

            if not all(
                math.isfinite(value) and 0 <= value <= 1
                for value in probabilities
            ):
                raise ValueError("Invalid probability values")

            if not math.isclose(
                sum(probabilities), 1.0, rel_tol=1e-5, abs_tol=1e-5
            ):
                raise ValueError("Probabilities must sum to 1")

            malware_index = classes.index(MALICIOUS_LABEL)
            malware_score = probabilities[malware_index]

            return ModelResult(
                model_name=self.name,
                status="ready",
                prediction=prediction,
                score=malware_score,
                score_kind="malware_probability_estimate",
                details={
                    "output_semantics": self.output_semantics,
                    "positive_class": MALICIOUS_LABEL,
                    "score_calibrated": False,
                },
            )

        except Exception as exc:
            return ModelResult(
                model_name=self.name,
                status="error",
                error=type(exc).__name__,
            )

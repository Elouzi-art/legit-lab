"""Shared, dependency-light contract for PE model adapters."""

from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Protocol, Sequence

from .feature_schema import FEATURE_SCHEMA_VERSION

ModelStatus = Literal["ready", "not_trained", "unavailable", "error"]


@dataclass(frozen=True)
class ModelResult:
    """Normalized envelope; the meaning of prediction/score is model-specific."""

    model_name: str
    status: ModelStatus
    schema_version: str = FEATURE_SCHEMA_VERSION
    prediction: Any = None
    score: float | None = None
    score_kind: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)
    error: str | None = None


class PEModel(Protocol):
    """Adapter interface implemented by each independently trained model."""

    name: str

    def load(self, model_dir: str) -> None:
        """Load and validate pre-trained artifacts; never train here."""
        ...

    def predict(
        self,
        features: Mapping[str, Any],
        import_sequence: Sequence[str] | None = None,
    ) -> ModelResult:
        """Return a model-specific result without executing the sample."""
        ...

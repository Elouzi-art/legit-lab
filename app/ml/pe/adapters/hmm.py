"""HMM adapter contract.

No tabular Chapter 04 model is accepted as an HMM. Sequence data and a
separately documented sequence feature contract are mandatory.
"""
from pathlib import Path
from typing import Mapping, Sequence
from ..contracts import ModelResult

class HMMAdapter:
    name = "hmm"
    output_semantics = "sequence_likelihood"

    def __init__(self):
        self.model = None

    def load(self, model_dir: str) -> None:
        artifact = Path(model_dir) / "model.joblib"
        if not artifact.is_file():
            raise FileNotFoundError("No validated HMM artifact is available")
        raise RuntimeError("HMM loading is disabled until the sequence contract is validated")

    def predict(self, features: Mapping, import_sequence: Sequence[str] | None = None) -> ModelResult:
        if not import_sequence:
            return ModelResult(model_name=self.name, status="unavailable",
                               error="Ordered import sequence is required")
        return ModelResult(model_name=self.name, status="unavailable",
                           error="No validated sequence model is currently available")

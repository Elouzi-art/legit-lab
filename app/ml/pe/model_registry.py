"""Central registry for validated, versioned PE model bundles."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .artifact_loader import validate_bundle
from .adapters.decision_tree import DecisionTreeAdapter
from .adapters.random_forest import RandomForestAdapter
from .adapters.kmeans import KMeansAdapter
from .adapters.hmm import HMMAdapter

ADAPTERS = {
    "decision_tree": DecisionTreeAdapter,
    "random_forest": RandomForestAdapter,
    "kmeans": KMeansAdapter,
    "hmm": HMMAdapter,
}

class PEModelRegistry:
    """Loads only manifest-declared ready models after checksum validation."""
    def __init__(self, bundle_dir: str | Path):
        self.bundle_dir = Path(bundle_dir)
        self.models: dict[str, Any] = {}
        self.status: dict[str, dict[str, str]] = {}

    def load(self) -> dict[str, dict[str, str]]:
        report = validate_bundle(self.bundle_dir)
        import json
        manifest = json.loads((self.bundle_dir / "manifest.json").read_text(encoding="utf-8"))
        for name, entry in manifest["models"].items():
            if entry["status"] != "ready":
                self.status[name] = {"status": entry["status"], "reason": entry.get("reason", "")}
                continue
            adapter = ADAPTERS[name]()
            artifact_path = (self.bundle_dir / entry["artifact"]).resolve()
            adapter.load(str(artifact_path))
            self.models[name] = adapter
            self.status[name] = {"status": "ready", "reason": ""}
        return self.status

    def predict_all(self, features, import_sequence=None):
        results = {}
        for name in ADAPTERS:
            adapter = self.models.get(name)
            if adapter is None:
                state = self.status.get(name, {"status": "unavailable"})
                from .contracts import ModelResult
                results[name] = ModelResult(model_name=name, status=state["status"],
                                            error=state.get("reason") or "Model unavailable")
            else:
                results[name] = adapter.predict(features, import_sequence)
        return results

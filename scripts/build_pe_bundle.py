#!/usr/bin/env python3
"""Assemble a LOCAL PE model bundle from artifacts you trained yourself.

Input : the three training output directories (decision_tree, random_forest,
        kmeans), each containing model.joblib and its training report.
Output: docker/pe-artifacts/ (manifest.json + models/<name>/model.joblib), the
        directory the Dockerfile copies into the image when it exists.

This is NOT a release. It does not download or publish anything. HMM is always
written as unavailable. The bundle is validated with the project's own
validator (SHA-256 of every artifact) before the script reports success.

Run it with the same Python version that trained the models (3.12).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.ml.pe.adapters.decision_tree import DecisionTreeAdapter  # noqa: E402
from app.ml.pe.adapters.kmeans import KMeansAdapter  # noqa: E402
from app.ml.pe.adapters.random_forest import RandomForestAdapter  # noqa: E402
from app.ml.pe.artifact_loader import validate_bundle  # noqa: E402
from app.ml.pe.feature_schema import FEATURE_SCHEMA_VERSION  # noqa: E402

HMM_REASON = "A suitable labelled sequential dataset and validated HMM do not exist yet."
PROVENANCE = "Packt Chapter 04 MalwareArtifacts.csv (local training, not redistributed)"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Cannot read {path}: {exc}")


def scalar_metrics(data: dict) -> dict:
    return {k: v for k, v in data.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def dependency_versions() -> dict:
    import joblib
    import numpy
    import pandas
    import sklearn

    return {
        "scikit-learn": sklearn.__version__,
        "pandas": pandas.__version__,
        "numpy": numpy.__version__,
        "joblib": joblib.__version__,
    }


def model_info(name: str, source: Path) -> tuple[str, dict, str]:
    """Return (trained_at, metrics, protocol) read from the model's own report."""
    if name == "decision_tree":
        report = read_json(source / "training_report.json")
        return report["trained_at"], scalar_metrics(report["metrics_test"]), "held-out grouped split (shared train/test)"
    if name == "random_forest":
        manifest = read_json(source / "manifest.json")
        metrics = scalar_metrics(read_json(source / "metric.json"))
        return manifest["training"]["trained_at"], metrics, "held-out grouped split (shared train/test)"
    report = read_json(source / "clustering_report.json")
    return (
        report["trained_at"],
        scalar_metrics(report["held_out_test"]),
        "unsupervised: internal + external metrics on held-out test; cluster IDs are not malware labels",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--models-dir", default="training/pe/artifacts",
                        help="Directory holding decision_tree/, random_forest/, kmeans/")
    parser.add_argument("--output-dir", default="docker/pe-artifacts")
    parser.add_argument("--bundle-version", default="0.0.0-local")
    args = parser.parse_args()

    if sys.version_info[:2] != (3, 12):
        raise SystemExit(f"Build the bundle with Python 3.12 (running {sys.version.split()[0]}).")

    models_dir = Path(args.models_dir)
    output = Path(args.output_dir)
    if output.exists():
        raise SystemExit(f"{output} already exists; remove it deliberately to rebuild.")

    adapters = {
        "decision_tree": DecisionTreeAdapter,
        "random_forest": RandomForestAdapter,
        "kmeans": KMeansAdapter,
    }
    deps = dependency_versions()
    entries: dict[str, dict] = {}
    output.mkdir(parents=True)
    try:
        for name, adapter in adapters.items():
            source = models_dir / name
            artifact = source / "model.joblib"
            if not artifact.is_file():
                raise SystemExit(f"Missing {artifact}. Train {name} first (see README).")
            try:
                trained_at, metrics, protocol = model_info(name, source)
            except (KeyError, TypeError) as exc:
                raise SystemExit(
                    f"{name}: the report in {source} is missing {exc}. It was produced by an "
                    "older training script: retrain with the current scripts (see README)."
                )
            target = output / "models" / name
            target.mkdir(parents=True)
            shutil.copy2(artifact, target / "model.joblib")
            entries[name] = {
                "status": "ready",
                "model_version": args.bundle_version,
                "algorithm": name,
                "output_semantics": adapter.output_semantics,
                "dependencies": deps,
                "artifact": f"models/{name}/model.joblib",
                "sha256": sha256(target / "model.joblib"),
                "training": {
                    "dataset": "MalwareArtifacts.csv",
                    "dataset_provenance": PROVENANCE,
                    "trained_at": trained_at,
                },
                "evaluation": {"protocol": protocol, "metrics": metrics},
            }
        entries["hmm"] = {"status": "unavailable", "reason": HMM_REASON}
        manifest = {
            "manifest_version": 1,
            "bundle_version": args.bundle_version,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "python_version": ".".join(map(str, sys.version_info[:3])),
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "models": entries,
        }
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        report = validate_bundle(output)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)  # never leave a half-built bundle
        raise

    print(json.dumps(report, indent=2, sort_keys=True))
    print(f"Local PE bundle written to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

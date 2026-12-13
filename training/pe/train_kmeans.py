"""Evaluate and train K-Means as an unsupervised PE anomaly signal.

Labels are used only for external cluster evaluation (purity/ARI/NMI), never
for fitting K-Means and never as malware probabilities.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.cluster import KMeans
from sklearn.metrics import (
    adjusted_rand_score,
    calinski_harabasz_score,
    davies_bouldin_score,
    normalized_mutual_info_score,
    silhouette_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    LABEL_COLUMN,
    MALICIOUS_LABEL,
    LEGITIMATE_LABEL,
)

SEED = 42
DEFAULT_K_VALUES = (2, 3, 4, 5)


class KMeansDataError(ValueError):
    """Raised when the clustering input violates the PE dataset contract."""


def load_dataset(path: str | Path) -> tuple[pd.DataFrame, np.ndarray]:
    """Load the eight PE features and optional external evaluation labels."""
    source = Path(path)
    if not source.is_file():
        raise KMeansDataError(f"Dataset not found: {source}")

    frame = pd.read_csv(source)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = [column for column in required if column not in frame.columns]
    if missing:
        raise KMeansDataError(f"Dataset missing columns: {missing}")
    frame = frame[required].copy()

    for column in required:
        try:
            frame[column] = pd.to_numeric(frame[column], errors="raise")
        except (TypeError, ValueError) as exc:
            raise KMeansDataError(f"Non-numeric values in {column}") from exc

    if frame.empty or frame.isna().any().any():
        raise KMeansDataError("Dataset is empty or contains missing values")
    if not np.isfinite(frame.to_numpy(dtype=float)).all():
        raise KMeansDataError("Dataset contains non-finite values")
    if not (frame[list(FEATURE_COLUMNS)] >= 0).all().all():
        raise KMeansDataError("PE features must be non-negative")
    if not set(frame[LABEL_COLUMN].unique()).issubset(
        {MALICIOUS_LABEL, LEGITIMATE_LABEL}
    ):
        raise KMeansDataError("Labels must be 0=malicious and 1=legitimate")
    if frame.duplicated().any():
        raise KMeansDataError("Exact duplicate rows must be removed before clustering")
    return frame[list(FEATURE_COLUMNS)], frame[LABEL_COLUMN].to_numpy(dtype=int)


def cluster_purity(labels_true: np.ndarray, clusters: np.ndarray) -> float:
    """Compute external cluster purity; this does not turn clusters into classes."""
    table = pd.crosstab(
        pd.Series(clusters, name="cluster"),
        pd.Series(labels_true, name="label"),
    )
    return float(table.max(axis=1).sum() / table.to_numpy().sum())


def evaluate_kmeans(
    features: pd.DataFrame,
    external_labels: np.ndarray,
    k_values: tuple[int, ...] | list[int] = DEFAULT_K_VALUES,
    seed: int = SEED,
) -> tuple[dict, dict[int, Pipeline]]:
    """Fit independent scaled K-Means pipelines and compare clustering metrics."""
    if len(features) < 3:
        raise KMeansDataError("At least three samples are required")
    if len(np.unique(external_labels)) < 2:
        raise KMeansDataError("External evaluation requires both labels")

    results: dict[str, dict] = {}
    models: dict[int, Pipeline] = {}
    for k in sorted(set(int(value) for value in k_values)):
        if k < 2 or k >= len(features):
            continue
        pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "kmeans",
                    KMeans(n_clusters=k, n_init=20, random_state=seed),
                ),
            ]
        )
        cluster_ids = pipeline.fit_predict(features.to_numpy(dtype=float))
        if len(np.unique(cluster_ids)) < 2:
            continue

        scaled = pipeline.named_steps["scaler"].transform(
            features.to_numpy(dtype=float)
        )
        results[str(k)] = {
            "k": k,
            "silhouette": float(silhouette_score(scaled, cluster_ids)),
            "calinski_harabasz": float(
                calinski_harabasz_score(scaled, cluster_ids)
            ),
            "davies_bouldin": float(davies_bouldin_score(scaled, cluster_ids)),
            "external_purity": cluster_purity(external_labels, cluster_ids),
            "external_adjusted_rand_index": float(
                adjusted_rand_score(external_labels, cluster_ids)
            ),
            "external_normalized_mutual_info": float(
                normalized_mutual_info_score(external_labels, cluster_ids)
            ),
            "cluster_sizes": {
                str(int(cluster)): int(count)
                for cluster, count in zip(
                    *np.unique(cluster_ids, return_counts=True)
                )
            },
            "semantics": "Unsupervised cluster assignment; not a malware probability.",
        }
        models[k] = pipeline

    if not results:
        raise KMeansDataError("No valid k value produced a usable clustering")
    best_k = max(results, key=lambda key: results[key]["silhouette"])
    return {"selected_k_by_silhouette": int(best_k), "candidates": results}, models


def run(
    input_csv: str | Path,
    output_dir: str | Path,
    k_values: tuple[int, ...] | list[int] = DEFAULT_K_VALUES,
    seed: int = SEED,
) -> dict:
    """Train candidates, save the silhouette-selected pipeline and report."""
    features, labels = load_dataset(input_csv)
    report, models = evaluate_kmeans(features, labels, k_values, seed)
    selected_k = report["selected_k_by_silhouette"]
    model = models[selected_k]

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    artifact = output / "model.joblib"
    joblib.dump(model, artifact)

    report.update(
        {
            "algorithm": "KMeans",
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "features": list(FEATURE_COLUMNS),
            "random_seed": seed,
            "sample_count": len(features),
            "fit_semantics": "Features only; labels used only for external evaluation.",
            "artifact": artifact.name,
            "artifact_bytes": artifact.stat().st_size,
            "scikit_learn_version": sklearn.__version__,
            "limitations": [
                "Cluster IDs are arbitrary and are not malware labels or probabilities.",
                "Purity, ARI and NMI are external evaluation metrics, not supervised training objectives.",
                "The result is an exploratory anomaly signal and must not produce a standalone verdict.",
            ],
        }
    )
    (output / "clustering_report.json").write_text(
        json.dumps(report, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("training/pe/models/kmeans"),
    )
    parser.add_argument("--k-values", type=int, nargs="+", default=list(DEFAULT_K_VALUES))
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    report = run(args.input, args.output_dir, args.k_values, args.seed)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

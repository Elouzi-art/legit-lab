"""Train and evaluate K-Means as an unsupervised PE anomaly signal.

Labels are used only for external evaluation, never for fitting or selecting k.
Cluster IDs are not malware labels, scores, or probabilities.
"""
from __future__ import annotations

import argparse
import hashlib
import platform
from datetime import datetime, timezone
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


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def load_dataset(path: str | Path) -> tuple[pd.DataFrame, np.ndarray]:
    """Load PE features and labels reserved for external evaluation."""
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

    features = frame[list(FEATURE_COLUMNS)]
    if not (features >= 0).all().all():
        raise KMeansDataError("PE features must be non-negative")

    labels = frame[LABEL_COLUMN]
    if not set(labels.unique()).issubset({MALICIOUS_LABEL, LEGITIMATE_LABEL}):
        raise KMeansDataError("Labels must be 0=malicious and 1=legitimate")
    if frame.duplicated().any():
        raise KMeansDataError("Exact duplicate rows must be removed before clustering")

    return features, labels.to_numpy(dtype=int)


def _validate_split(
    train_features: pd.DataFrame,
    test_features: pd.DataFrame,
    test_labels: np.ndarray,
) -> None:
    if len(train_features) < 3 or len(test_features) < 3:
        raise KMeansDataError("Train and test sets must each contain at least three samples")
    if len(test_features) != len(test_labels):
        raise KMeansDataError("Test features and labels have different lengths")
    if len(np.unique(test_labels)) < 2:
        raise KMeansDataError("External test evaluation requires both labels")

    train_vectors = set(map(tuple, train_features[list(FEATURE_COLUMNS)].to_numpy()))
    test_vectors = set(map(tuple, test_features[list(FEATURE_COLUMNS)].to_numpy()))
    if train_vectors.intersection(test_vectors):
        raise KMeansDataError(
            "Identical feature vectors occur across train/test splits"
        )


def _internal_metrics(
    features: np.ndarray,
    cluster_ids: np.ndarray,
) -> dict:
    unique_clusters = np.unique(cluster_ids)
    if len(unique_clusters) < 2 or len(unique_clusters) >= len(features):
        raise KMeansDataError("Internal metrics require between 2 and n-1 clusters")

    return {
        "silhouette": float(silhouette_score(features, cluster_ids)),
        "calinski_harabasz": float(
            calinski_harabasz_score(features, cluster_ids)
        ),
        "davies_bouldin": float(davies_bouldin_score(features, cluster_ids)),
        "cluster_sizes": {
            str(int(cluster)): int(count)
            for cluster, count in zip(
                *np.unique(cluster_ids, return_counts=True)
            )
        },
    }


def cluster_purity(labels_true: np.ndarray, clusters: np.ndarray) -> float:
    """Compute external cluster purity; this does not turn clusters into classes."""
    table = pd.crosstab(
        pd.Series(clusters, name="cluster"),
        pd.Series(labels_true, name="label"),
    )
    return float(table.max(axis=1).sum() / table.to_numpy().sum())


def evaluate_kmeans(
    train_features: pd.DataFrame,
    test_features: pd.DataFrame,
    test_labels: np.ndarray,
    k_values: tuple[int, ...] | list[int] = DEFAULT_K_VALUES,
    seed: int = SEED,
) -> tuple[dict, Pipeline]:
    """Select k on train-only silhouette, then evaluate once on held-out test."""
    _validate_split(train_features, test_features, test_labels)

    train_array = train_features.astype(float)
    test_array = test_features.astype(float)

    candidates: dict[str, dict] = {}
    models: dict[int, Pipeline] = {}

    for k in sorted(set(int(value) for value in k_values)):
        if k < 2 or k >= len(train_features):
            continue

        pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("kmeans", KMeans(n_clusters=k, n_init=20, random_state=seed)),
        ])

        train_clusters = pipeline.fit_predict(train_array)
        if len(np.unique(train_clusters)) < 2:
            continue

        scaled_train = pipeline.named_steps["scaler"].transform(train_array)
        try:
            metrics = _internal_metrics(scaled_train, train_clusters)
        except KMeansDataError:
            continue

        candidates[str(k)] = {
            "k": k,
            "train_metrics": metrics,
            "selection_metric": "train silhouette",
            "semantics": "Unsupervised clustering; not a malware probability.",
        }
        models[k] = pipeline

    if not candidates:
        raise KMeansDataError("No valid k value produced a usable clustering")

    best_k = max(
        candidates,
        key=lambda key: candidates[key]["train_metrics"]["silhouette"],
    )
    selected_model = models[int(best_k)]

    # The scaler is already fitted on train. Test is transformed, never fitted.
    scaled_test = selected_model.named_steps["scaler"].transform(test_array)
    test_clusters = selected_model.named_steps["kmeans"].predict(scaled_test)

    try:
        test_metrics = _internal_metrics(scaled_test, test_clusters)
        test_metrics["internal_metrics_status"] = "available"
    except KMeansDataError as exc:
        test_metrics = {
            "internal_metrics_status": "unavailable",
            "internal_metrics_error": str(exc),
        }

    test_metrics.update({
        "external_purity": cluster_purity(test_labels, test_clusters),
        "external_adjusted_rand_index": float(
            adjusted_rand_score(test_labels, test_clusters)
        ),
        "external_normalized_mutual_info": float(
            normalized_mutual_info_score(test_labels, test_clusters)
        ),
    })

    return {
        "selected_k_by_train_silhouette": int(best_k),
        "selection_split": "train",
        "candidates": candidates,
        "held_out_test": test_metrics,
    }, selected_model


def run(
    train_csv: str | Path,
    test_csv: str | Path,
    output_dir: str | Path,
    k_values: tuple[int, ...] | list[int] = DEFAULT_K_VALUES,
    seed: int = SEED,
    *,
    dataset_path: str | Path | None = None,
    provenance: str = "Source dataset provenance not supplied.",
) -> dict:
    """Train candidates on train data and evaluate the selected model on test."""
    train_features, _train_labels = load_dataset(train_csv)
    test_features, test_labels = load_dataset(test_csv)

    report, model = evaluate_kmeans(
        train_features,
        test_features,
        test_labels,
        k_values,
        seed,
    )

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    artifact = output / "model.joblib"
    joblib.dump(model, artifact)

    report.update({
        "algorithm": "KMeans",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "features": list(FEATURE_COLUMNS),
        "random_seed": seed,
        "train_sample_count": len(train_features),
        "test_sample_count": len(test_features),
        "fit_semantics": (
            "Scaler and K-Means fitted on train features only; "
            "labels are excluded from fitting and k selection."
        ),
        "test_evaluation_semantics": (
            "Held-out test features are transformed and predicted; "
            "test labels are used only for external evaluation."
        ),
        "artifact": artifact.name,
        "artifact_bytes": artifact.stat().st_size,
        "scikit_learn_version": sklearn.__version__,
        "python_version": platform.python_version(),
        "environment": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
        },
        "model_sha256": sha256_file(artifact),
        "dataset": Path(dataset_path).name if dataset_path else None,
        "dataset_provenance": provenance,
        "dataset_sha256": sha256_file(dataset_path) if dataset_path else None,
        "train_sha256": sha256_file(train_csv),
        "test_sha256": sha256_file(test_csv),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "limitations": [
            "Cluster IDs are arbitrary and are not malware labels or probabilities.",
            "Purity, ARI and NMI are external evaluation metrics, not training objectives.",
            "K-Means is an exploratory unsupervised signal, not a standalone verdict.",
            "Grouping identical feature vectors does not guarantee separation by malware family or time.",
        ],
    })

    (output / "clustering_report.json").write_text(
        json.dumps(report, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--test", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("training/pe/models/kmeans"),
    )
    parser.add_argument(
        "--k-values",
        type=int,
        nargs="+",
        default=list(DEFAULT_K_VALUES),
    )
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--dataset", type=Path)
    parser.add_argument(
        "--provenance",
        default="Source dataset provenance not supplied.",
    )
    args = parser.parse_args()

    report = run(
        args.train,
        args.test,
        args.output_dir,
        args.k_values,
        args.seed,
        dataset_path=args.dataset,
        provenance=args.provenance,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

"""Train and evaluate Random Forest on the shared, leakage-aware PE split."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)

SEED = 42
CV_FOLDS = 3
DEFAULT_CONFIG_CANDIDATES = (
    {"n_estimators": 100, "min_samples_leaf": 2, "class_weight": None},
    {"n_estimators": 100, "min_samples_leaf": 2, "class_weight": "balanced"},
    {"n_estimators": 300, "min_samples_leaf": 2, "class_weight": "balanced_subsample"},
)


class TrainingDataError(ValueError):
    """Raised when a supervised PE split violates the shared schema."""


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_dataset(path: str | Path) -> tuple[pd.DataFrame, pd.Series]:
    source = Path(path)
    if not source.is_file():
        raise TrainingDataError(f"Dataset file not found: {source}")
    frame = pd.read_csv(source)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = [column for column in required if column not in frame.columns]
    if missing:
        raise TrainingDataError(f"Missing columns: {missing}")
    frame = frame[required].copy()
    if frame.empty or frame.isna().any().any():
        raise TrainingDataError("Dataset is empty or contains missing values")

    for column in required:
        try:
            frame[column] = pd.to_numeric(frame[column], errors="raise")
        except (TypeError, ValueError) as exc:
            raise TrainingDataError(f"Non-numeric values in {column}") from exc
    if not np.isfinite(frame.to_numpy(dtype=float)).all():
        raise TrainingDataError("Dataset contains non-finite values")
    if not (frame[required] % 1 == 0).all().all():
        raise TrainingDataError("Expected integer-valued PE features and labels")
    if (frame[list(FEATURE_COLUMNS)] < 0).any().any():
        raise TrainingDataError("Negative PE features detected")
    if set(frame[LABEL_COLUMN].unique()) != {MALICIOUS_LABEL, LEGITIMATE_LABEL}:
        raise TrainingDataError("Both binary labels are required")
    if frame.duplicated().any():
        raise TrainingDataError("Exact duplicate rows must be removed before training")

    return frame[list(FEATURE_COLUMNS)], frame[LABEL_COLUMN].astype(int)


def _feature_groups(features: pd.DataFrame) -> np.ndarray:
    """Keep identical feature vectors together during cross-validation."""
    return features.groupby(list(FEATURE_COLUMNS), sort=True).ngroup().to_numpy()


def train_model(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    *,
    config: dict | None = None,
    random_state: int = SEED,
    n_jobs: int = -1,
) -> RandomForestClassifier:
    params = {
        "n_estimators": 300,
        "min_samples_leaf": 2,
        "class_weight": "balanced_subsample",
    }
    if config:
        params.update(config)
    model = RandomForestClassifier(
        **params,
        random_state=random_state,
        n_jobs=n_jobs,
    )
    # Runtime adapter supplies a positional vector, so train without feature
    # names as well; this avoids sklearn's feature-name mismatch warning.
    model.fit(X_train.to_numpy(dtype=float), y_train.to_numpy(dtype=int))
    return model


def compare_hyperparameters(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    candidates: tuple[dict, ...] = DEFAULT_CONFIG_CANDIDATES,
    cv_folds: int = CV_FOLDS,
    seed: int = SEED,
) -> dict:
    if cv_folds < 2:
        raise TrainingDataError("At least two CV folds are required")
    groups = _feature_groups(X_train)
    if len(np.unique(groups)) < cv_folds:
        raise TrainingDataError("Not enough distinct feature groups for grouped CV")
    splitter = StratifiedGroupKFold(
        n_splits=cv_folds,
        shuffle=True,
        random_state=seed,
    )
    results = []
    for candidate in candidates:
        estimator = RandomForestClassifier(
            **candidate,
            random_state=seed,
            n_jobs=1,
        )
        scores = cross_val_score(
            estimator,
            X_train.to_numpy(dtype=float),
            y_train.to_numpy(dtype=int),
            groups=groups,
            cv=splitter,
            scoring="f1_macro",
            n_jobs=-1,
        )
        results.append(
            {
                "parameters": dict(candidate),
                "cv_macro_f1_mean": float(np.mean(scores)),
                "cv_macro_f1_std": float(np.std(scores)),
                "fold_scores": [float(score) for score in scores],
            }
        )
    results.sort(key=lambda item: item["cv_macro_f1_mean"], reverse=True)
    return {
        "protocol": "StratifiedGroupKFold on training split; identical feature vectors grouped",
        "cv_folds": cv_folds,
        "random_seed": seed,
        "candidates": results,
        "selected_parameters": results[0]["parameters"],
    }


def evaluate_model(
    model: RandomForestClassifier,
    X_test: pd.DataFrame,
    y_test: pd.Series,
) -> dict:
    values = X_test.to_numpy(dtype=float)
    started = time.perf_counter()
    predictions = model.predict(values)
    inference_seconds = time.perf_counter() - started

    classes = list(model.classes_)
    if MALICIOUS_LABEL not in classes or LEGITIMATE_LABEL not in classes:
        raise TrainingDataError("Trained model does not contain both expected classes")
    malware_index = classes.index(MALICIOUS_LABEL)
    malware_scores = model.predict_proba(values)[:, malware_index]
    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[MALICIOUS_LABEL, LEGITIMATE_LABEL],
    )
    malicious_total = int(matrix[0].sum())
    legitimate_total = int(matrix[1].sum())

    return {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "macro_f1": float(f1_score(y_test, predictions, average="macro")),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=[MALICIOUS_LABEL, LEGITIMATE_LABEL],
            target_names=["malicious", "legitimate"],
            output_dict=True,
            zero_division=0,
        ),
        "confusion_matrix": {
            "labels": ["malicious", "legitimate"],
            "matrix": matrix.tolist(),
        },
        "roc_auc_malware": float(
            roc_auc_score(
                (y_test == MALICIOUS_LABEL).astype(int),
                malware_scores,
            )
        ),
        "malware_missed_rate": (
            float(matrix[0, 1] / malicious_total) if malicious_total else None
        ),
        "false_alarm_rate": (
            float(matrix[1, 0] / legitimate_total) if legitimate_total else None
        ),
        "inference_time_seconds": float(inference_seconds),
        "inference_latency_ms_per_sample": float(
            inference_seconds * 1000 / max(len(X_test), 1)
        ),
        "feature_importance": {
            name: float(value)
            for name, value in zip(FEATURE_COLUMNS, model.feature_importances_)
        },
        "complexity": {
            "n_estimators": len(model.estimators_),
            "mean_tree_depth": float(
                np.mean([tree.get_depth() for tree in model.estimators_])
            ),
            "total_nodes": int(
                sum(tree.tree_.node_count for tree in model.estimators_)
            ),
        },
    }


def save_results(
    model: RandomForestClassifier,
    metrics: dict,
    output_dir: str | Path,
    *,
    dataset_path: str | Path,
    train_path: str | Path,
    test_path: str | Path,
    provenance: str,
    tuning: dict,
) -> dict:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    artifact = output / "model.joblib"
    joblib.dump(model, artifact)

    manifest = {
        "status": "trained_offline",
        "model_version": "1.1.0",
        "algorithm": "RandomForestClassifier",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "features": list(FEATURE_COLUMNS),
        "output_semantics": "Binary classification: 0=malicious, 1=legitimate",
        "artifact": artifact.name,
        "artifact_bytes": artifact.stat().st_size,
        "sha256": sha256_file(artifact),
        "python_version": platform.python_version(),
        "dependencies": {
            "scikit-learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "joblib": joblib.__version__,
        },
        "training": {
            "dataset": Path(dataset_path).name,
            "dataset_provenance": provenance,
            "dataset_sha256": sha256_file(dataset_path),
            "train_sha256": sha256_file(train_path),
            "test_sha256": sha256_file(test_path),
            "random_seed": SEED,
            "tuning": tuning,
            "parameters": model.get_params(),
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        "evaluation": {
            "protocol": "Held-out test split from shared StratifiedGroupKFold preparation",
            "metrics": metrics,
        },
        "limitations": [
            "The eight static PE features do not establish real-world malware detection performance.",
            "The dataset labels and collection provenance have limitations.",
            "Random Forest scores are not necessarily calibrated.",
            "The model is not a standalone verdict and is not production-ready until reviewed and released.",
        ],
    }
    (output / "metric.json").write_text(
        json.dumps(metrics, indent=2, allow_nan=False), encoding="utf-8"
    )
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, allow_nan=False), encoding="utf-8"
    )
    return manifest


def run(
    train_path: str | Path,
    test_path: str | Path,
    dataset_path: str | Path,
    output_dir: str | Path,
    provenance: str,
) -> dict:
    X_train, y_train = load_dataset(train_path)
    X_test, y_test = load_dataset(test_path)
    if not X_train.columns.equals(X_test.columns):
        raise TrainingDataError("Train/test feature schemas differ")
    overlap = X_train.merge(X_test, on=list(FEATURE_COLUMNS), how="inner")
    if not overlap.empty:
        raise TrainingDataError("Train/test feature overlap detected")

    tuning = compare_hyperparameters(X_train, y_train)
    model = train_model(X_train, y_train, config=tuning["selected_parameters"])
    metrics = evaluate_model(model, X_test, y_test)
    return save_results(
        model,
        metrics,
        output_dir,
        dataset_path=dataset_path,
        train_path=train_path,
        test_path=test_path,
        provenance=provenance,
        tuning=tuning,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--test", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--provenance", required=True)
    args = parser.parse_args()
    manifest = run(
        args.train,
        args.test,
        args.dataset,
        args.output_dir,
        args.provenance,
    )
    print(json.dumps(manifest["evaluation"]["metrics"], indent=2))


if __name__ == "__main__":
    main()

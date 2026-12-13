
"""Train and evaluate the PE Random Forest classifier."""

import argparse
import hashlib
import json
import platform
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

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    LABEL_COLUMN,
    MALICIOUS_LABEL,
)


SEED = 42


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def load_dataset(path):
    """Load and validate a training or testing CSV."""

    df = pd.read_csv(path)

    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]

    missing = set(required) - set(df.columns)

    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")

    if df.empty:
        raise ValueError("Dataset is empty")

    df = df[required].copy()

    if df.isnull().any().any():
        raise ValueError("Missing values detected")

    for column in required:
        df[column] = pd.to_numeric(df[column], errors="raise")

    if not np.isfinite(df.to_numpy(dtype=float)).all():
        raise ValueError("Non-finite values detected")

    if not set(df[LABEL_COLUMN].unique()) == {0, 1}:
        raise ValueError("Both binary labels are required")

    if not (df % 1 == 0).all().all():
        raise ValueError("Expected integer-valued PE features")

    if (df[list(FEATURE_COLUMNS)] < 0).any().any():
        raise ValueError("Negative PE features detected")

    if df.duplicated().any():
        raise ValueError("Duplicate rows detected")

 

    X = df[list(FEATURE_COLUMNS)]
    y = df[LABEL_COLUMN].astype(int)

    return X, y


def train_model(X_train, y_train):

    model = RandomForestClassifier(
        n_estimators=300,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=SEED,
        n_jobs=-1,
    )

    model.fit(X_train, y_train)

    return model


def evaluate_model(model, X_test, y_test):

    predictions = model.predict(X_test)

    malware_index = list(model.classes_).index(
        MALICIOUS_LABEL
    )

    malware_scores = model.predict_proba(X_test)[
        :, malware_index
    ]

    metrics = {
        "accuracy": float(
            accuracy_score(y_test, predictions)
        ),
        "macro_f1": float(
            f1_score(y_test, predictions, average="macro")
        ),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=["malicious", "legitimate"],
            output_dict=True,
            zero_division=0,
        ),
        "confusion_matrix": confusion_matrix(
            y_test, predictions, labels=[0, 1]
        ).tolist(),
        "roc_auc_malware": float(
            roc_auc_score(
                (y_test == MALICIOUS_LABEL).astype(int),
                malware_scores,
            )
        ),
        "feature_importance": {
            name: float(value)
            for name, value in zip(
                FEATURE_COLUMNS,
                model.feature_importances_,
            )
        },
        "complexity": {
            "n_estimators": len(model.estimators_),
            "mean_tree_depth": float(np.mean([
                tree.get_depth()
                for tree in model.estimators_
            ])),
            "total_nodes": sum(
                tree.tree_.node_count
                for tree in model.estimators_
            ),
        },
    }

    return metrics


def save_results(model, metrics, args):

    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, output)

    metadata = {
        "status": "ready",
        "model_version": "1.0.0",
        "algorithm": "RandomForestClassifier",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "output_semantics": (
            "Binary classification: 0=malicious, 1=legitimate"
        ),
        "artifact": f"random_forest/{output.name}",
        "sha256": sha256_file(output),
        "python_version": platform.python_version(),
        "dependencies": {
            "scikit-learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "joblib": joblib.__version__,
        },
        "training": {
            "dataset": "MalwareArtifacts.csv",
            "dataset_provenance": args.provenance,
            "dataset_sha256": sha256_file(args.dataset),
            "trained_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "random_seed": SEED,
            "train_sha256": sha256_file(args.train),
            "test_sha256": sha256_file(args.test),
            "parameters": model.get_params(),
        },
        "evaluation": {
            "protocol": "Held-out test CSV",
            "metrics": metrics,
        },
    }

    for filename, data in [
        ("metric.json", metrics),
        ("manifest.json", metadata),
    ]:
        (output.parent / filename).write_text(
            json.dumps(data, indent=2, allow_nan=False),
            encoding="utf-8",
        )


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--test", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--provenance", required=True)

    args = parser.parse_args()

    X_train, y_train = load_dataset(args.train)
    X_test, y_test = load_dataset(args.test)

    # Reject identical feature vectors across both splits.
    overlap = X_train.merge(
        X_test,
        on=list(FEATURE_COLUMNS),
        how="inner",
    )

    if not overlap.empty:
        raise ValueError("Train/test feature overlap detected")

    print("Training Random Forest...")

    model = train_model(X_train, y_train)

    print("Evaluating Random Forest...")

    metrics = evaluate_model(model, X_test, y_test)

    save_results(model, metrics, args)

    print(json.dumps(metrics, indent=2))
    print(f"Model saved to: {args.output}")


if __name__ == "__main__":
    main()

"""Train and evaluate the M1 Decision Tree on the shared Chapter 04 PE split.

Run from the repository root:

    python3 -m training.pe.prepare_dataset \
        --input references/Chapter04/datasets/MalwareArtifacts.csv \
        --output-dir training/pe/processed

    python3 -m training.pe.train_decision_tree \
        --train training/pe/processed/train.csv \
        --test training/pe/processed/test.csv \
        --output-dir training/pe/models/decision_tree

Protocol
--------
* Hyperparameters are chosen by stratified cross-validation on the TRAIN file only.
* The TEST file is used once, after tuning, to report held-out metrics.
* Training accuracy is a diagnostic, never evidence of model quality.
* Label mapping: 1 = legitimate, 0 = malicious (see app/ml/pe/feature_schema.py).

Outputs (in --output-dir, keep them out of Git):
    model.joblib, training_report.json, tree.txt
"""
from __future__ import annotations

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
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold
from sklearn.tree import DecisionTreeClassifier, export_text

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    LABEL_COLUMN,
    LEGITIMATE_LABEL,
    MALICIOUS_LABEL,
)

SEED = 42
CV_FOLDS = 5
PARAM_GRID = {
    "max_depth": [4, 6, 8, 12, 16, 24],
    "min_samples_leaf": [1, 5, 20],
    "class_weight": [None, "balanced"],
}
CLASS_ORDER = [MALICIOUS_LABEL, LEGITIMATE_LABEL]
CLASS_NAMES = {MALICIOUS_LABEL: "malicious", LEGITIMATE_LABEL: "legitimate"}

LIMITATIONS = [
    "Labels come from the Packt Chapter 04 CSV; its labelling process is not documented here.",
    "Identical feature vectors are grouped during splitting and cross-validation; "
    "this does not guarantee separation by malware family or collection time.",
    "Only eight PE header features are used; this is a baseline, not a production detector.",
    "A single tree gives coarse probabilities (leaf class fractions); ROC-AUC is indicative.",
    "Scores describe this dataset only and do not establish real-world performance.",
]


class TrainingDataError(ValueError):
    """Raised when a train/test file does not satisfy the dataset contract."""


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_split(path: Path, name: str) -> pd.DataFrame:
    """Load and validate one split file (features + label, numeric, no gaps)."""
    path = Path(path)
    if not path.is_file():
        raise TrainingDataError(f"{name} file not found: {path}")

    frame = pd.read_csv(path)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = [column for column in required if column not in frame.columns]
    if missing:
        raise TrainingDataError(f"{name} file is missing columns: {missing}")

    frame = frame[required].copy()
    if frame.empty:
        raise TrainingDataError(f"{name} file has no rows")
    if frame.isna().any().any():
        raise TrainingDataError(f"{name} file contains missing values")

    try:
        for column in required:
            frame[column] = pd.to_numeric(frame[column], errors="raise")
    except (ValueError, TypeError) as exc:
        raise TrainingDataError(f"{name} file contains non-numeric values") from exc

    if not np.isfinite(frame.to_numpy(dtype=float)).all():
        raise TrainingDataError(f"{name} file contains non-finite values")
    if not set(frame[LABEL_COLUMN].unique()).issubset({MALICIOUS_LABEL, LEGITIMATE_LABEL}):
        raise TrainingDataError(
            f"{name} labels must be {MALICIOUS_LABEL} (malicious) or {LEGITIMATE_LABEL} (legitimate)"
        )

    frame[LABEL_COLUMN] = frame[LABEL_COLUMN].astype(int)
    return frame.reset_index(drop=True)


def require_class_counts(frame: pd.DataFrame, name: str, minimum: int) -> dict[str, int]:
    counts = frame[LABEL_COLUMN].value_counts()
    result = {}
    for label in CLASS_ORDER:
        count = int(counts.get(label, 0))
        if count < minimum:
            raise TrainingDataError(
                f"{name} needs at least {minimum} {CLASS_NAMES[label]} samples, found {count}"
            )
        result[CLASS_NAMES[label]] = count
    return result


def check_leakage(train: pd.DataFrame, test: pd.DataFrame) -> tuple[int, int]:
    """Return (identical rows in both splits, test rows whose features appear in train).

    Identical rows mean duplicate contamination and stop the run. Rows that share a
    feature vector but not the label are reported, not rejected.
    """
    columns = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    identical = len(train[columns].drop_duplicates().merge(test[columns], how="inner", on=columns))
    if identical:
        raise TrainingDataError(
            f"{identical} identical rows appear in both train and test: "
            "deduplicate before splitting (train/test leakage)"
        )
    features = list(FEATURE_COLUMNS)
    shared = int(
        test[features].merge(train[features].drop_duplicates(), how="inner", on=features).shape[0]
    )
    return identical, shared


def _feature_groups(features: pd.DataFrame) -> np.ndarray:
    """Keep identical feature vectors together during cross-validation."""
    return features.groupby(list(FEATURE_COLUMNS), sort=True).ngroup().to_numpy()


def tune_and_fit(train: pd.DataFrame, seed: int, param_grid: dict) -> GridSearchCV:
    """Pick hyperparameters by grouped cross-validation on training data only."""
    features = train[list(FEATURE_COLUMNS)]
    groups = _feature_groups(features)
    if len(np.unique(groups)) < CV_FOLDS:
        raise TrainingDataError(
            "Not enough distinct feature groups for grouped cross-validation"
        )

    splitter = StratifiedGroupKFold(
        n_splits=CV_FOLDS,
        shuffle=True,
        random_state=seed,
    )
    search = GridSearchCV(
        DecisionTreeClassifier(random_state=seed),
        param_grid,
        scoring="f1_macro",
        cv=splitter,
        return_train_score=True,
        refit=True,
        n_jobs=1,
    )
    search.fit(
        features.to_numpy(dtype=float),
        train[LABEL_COLUMN].to_numpy(dtype=int),
        groups=groups,
    )
    return search


def evaluate(model: DecisionTreeClassifier, frame: pd.DataFrame) -> dict:
    """Held-out metrics. Rows of the confusion matrix are the true class."""
    # Plain arrays, like the runtime adapter: column order is fixed by FEATURE_COLUMNS.
    features = frame[list(FEATURE_COLUMNS)].to_numpy()
    truth = frame[LABEL_COLUMN]
    predicted = model.predict(features)

    precision, recall, f1, support = precision_recall_fscore_support(
        truth, predicted, labels=CLASS_ORDER, zero_division=0
    )
    matrix = confusion_matrix(truth, predicted, labels=CLASS_ORDER)
    positive = list(model.classes_).index(LEGITIMATE_LABEL)
    probabilities = model.predict_proba(features)[:, positive]

    malicious_total = int(matrix[0].sum())
    legitimate_total = int(matrix[1].sum())
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "macro_precision": float(np.mean(precision)),
        "macro_recall": float(np.mean(recall)),
        "macro_f1": float(f1_score(truth, predicted, average="macro", zero_division=0)),
        "per_class": {
            CLASS_NAMES[label]: {
                "precision": float(precision[i]),
                "recall": float(recall[i]),
                "f1": float(f1[i]),
                "support": int(support[i]),
            }
            for i, label in enumerate(CLASS_ORDER)
        },
        "confusion_matrix": {
            "labels": [CLASS_NAMES[label] for label in CLASS_ORDER],
            "matrix": matrix.tolist(),
            "orientation": "rows = true class, columns = predicted class",
        },
        "malware_missed_rate": float(matrix[0][1] / malicious_total) if malicious_total else None,
        "false_alarm_rate": float(matrix[1][0] / legitimate_total) if legitimate_total else None,
        "roc_auc_legitimate": float(roc_auc_score(truth, probabilities)),
    }


def summarize_search(search: GridSearchCV) -> dict:
    results = pd.DataFrame(search.cv_results_)
    results["rank"] = results["rank_test_score"]
    top = results.sort_values(["rank", "param_max_depth"]).head(5)

    def entry(row) -> dict:
        return {
            "params": {k: (None if v is None else v) for k, v in row["params"].items()},
            "cv_macro_f1_mean": float(row["mean_test_score"]),
            "cv_macro_f1_std": float(row["std_test_score"]),
            "train_macro_f1_mean": float(row["mean_train_score"]),
        }

    by_depth = []
    for depth, group in results.groupby("param_max_depth"):
        best = group.sort_values("rank").iloc[0]
        by_depth.append({"max_depth": int(depth), **entry(best)})
    return {
        "scoring": "f1_macro",
        "cv_folds": CV_FOLDS,
        "best_params": dict(search.best_params_),
        "best_cv_macro_f1": float(search.best_score_),
        "top_candidates": [entry(row) for _, row in top.iterrows()],
        "best_by_max_depth": sorted(by_depth, key=lambda item: item["max_depth"]),
    }


def run(
    train_path: Path,
    test_path: Path,
    output_dir: Path,
    seed: int = SEED,
    param_grid: dict | None = None,
) -> dict:
    """Train, evaluate on the held-out file, write artifacts, return the report."""
    train = load_split(train_path, "train")
    test = load_split(test_path, "test")
    train_counts = require_class_counts(train, "train", minimum=CV_FOLDS)
    test_counts = require_class_counts(test, "test", minimum=1)
    identical, shared_vectors = check_leakage(train, test)

    search = tune_and_fit(train, seed, param_grid or PARAM_GRID)
    model = search.best_estimator_
    metrics = evaluate(model, test)
    train_macro_f1 = float(
        f1_score(
            train[LABEL_COLUMN], model.predict(train[list(FEATURE_COLUMNS)].to_numpy()), average="macro"
        )
    )

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model.joblib"
    joblib.dump(model, model_path)
    (output_dir / "tree.txt").write_text(
        export_text(model, feature_names=list(FEATURE_COLUMNS), max_depth=6), encoding="utf-8"
    )

    importances = sorted(
        zip(FEATURE_COLUMNS, model.feature_importances_), key=lambda pair: -pair[1]
    )
    report = {
        "model": "decision_tree",
        "algorithm": "sklearn.tree.DecisionTreeClassifier",
        "output_semantics": "supervised_binary_classification",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "features": list(FEATURE_COLUMNS),
        "label": {
            "column": LABEL_COLUMN,
            "mapping": {str(LEGITIMATE_LABEL): "legitimate", str(MALICIOUS_LABEL): "malicious"},
        },
        "protocol": (
            "Hyperparameters tuned by stratified cross-validation on the train file only; "
            "metrics computed once on the held-out test file."
        ),
        "seed": seed,
        "data": {
            "train": {
                "file": Path(train_path).name,
                "sha256": sha256_of(train_path),
                "rows": len(train),
                "class_counts": train_counts,
            },
            "test": {
                "file": Path(test_path).name,
                "sha256": sha256_of(test_path),
                "rows": len(test),
                "class_counts": test_counts,
            },
            "identical_rows_in_both_splits": identical,
            "test_rows_sharing_feature_vector_with_train": shared_vectors,
        },
        "tuning": summarize_search(search),
        "model_summary": {
            "tree_depth": int(model.get_depth()),
            "n_leaves": int(model.get_n_leaves()),
            "feature_importances": {name: float(value) for name, value in importances},
        },
        "metrics_test": metrics,
        "diagnostics": {
            "train_macro_f1": train_macro_f1,
            "note": "Diagnostic only. A large gap to the test macro-F1 signals overfitting.",
        },
        "model_sha256": sha256_of(model_path),
        "environment": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
        },
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "limitations": LIMITATIONS,
    }
    (output_dir / "training_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report


def print_summary(report: dict) -> None:
    metrics = report["metrics_test"]
    tuning = report["tuning"]
    print("Best params (cross-validation on train):", tuning["best_params"])
    print(f"Best CV macro-F1: {tuning['best_cv_macro_f1']:.4f}")
    print(
        f"Tree depth: {report['model_summary']['tree_depth']}, "
        f"leaves: {report['model_summary']['n_leaves']}"
    )
    print("--- Held-out test metrics ---")
    for key in ("accuracy", "macro_precision", "macro_recall", "macro_f1", "roc_auc_legitimate"):
        print(f"{key}: {metrics[key]:.4f}")
    for name, values in metrics["per_class"].items():
        print(
            f"{name}: precision={values['precision']:.4f} recall={values['recall']:.4f} "
            f"f1={values['f1']:.4f} support={values['support']}"
        )
    print("Confusion matrix (rows=true, cols=predicted; order: malicious, legitimate):")
    print(metrics["confusion_matrix"]["matrix"])
    print(f"Malware missed rate: {metrics['malware_missed_rate']:.4f}")
    print(f"False alarm rate: {metrics['false_alarm_rate']:.4f}")
    print(f"Train macro-F1 (diagnostic only): {report['diagnostics']['train_macro_f1']:.4f}")
    print("Top features:", list(report["model_summary"]["feature_importances"].items())[:3])


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train and evaluate the M1 Decision Tree.")
    parser.add_argument("--train", type=Path, required=True, help="train.csv from prepare_dataset")
    parser.add_argument("--test", type=Path, required=True, help="test.csv from prepare_dataset")
    parser.add_argument("--output-dir", type=Path, required=True, help="where to write artifacts")
    parser.add_argument("--seed", type=int, default=SEED)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    try:
        report = run(args.train, args.test, args.output_dir, seed=args.seed)
    except TrainingDataError as exc:
        raise SystemExit(f"Invalid dataset: {exc}") from exc
    print_summary(report)
    print(f"Artifacts written to: {args.output_dir}")


if __name__ == "__main__":
    main()

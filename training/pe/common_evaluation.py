"""LL-21/Q2: offline, reproducible evaluation of locally trained PE models.

Run from the repository root. Never pass untrusted joblib files to this tool:
deserialization can execute code. Hashes verify consistency, not authenticity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.cluster import KMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    adjusted_rand_score,
    calinski_harabasz_score,
    confusion_matrix,
    davies_bouldin_score,
    normalized_mutual_info_score,
    precision_recall_fscore_support,
    roc_auc_score,
    silhouette_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION, LABEL_COLUMN,
    LEGITIMATE_LABEL, MALICIOUS_LABEL,
)

CLASS_ORDER = [MALICIOUS_LABEL, LEGITIMATE_LABEL]
CLASS_NAMES = ["malicious", "legitimate"]
TABULAR_MODELS = ("decision_tree", "random_forest", "kmeans")
SILHOUETTE_LIMIT = 2000
SEED = 42


class EvaluationError(ValueError):
    """An input does not meet the shared evaluation protocol."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise EvaluationError(f"{path.name} must contain a JSON object")
    return data


def read_split(path: Path) -> pd.DataFrame:
    data = pd.read_csv(path)
    required = list(FEATURE_COLUMNS) + [LABEL_COLUMN]
    missing = set(required) - set(data.columns)
    if missing:
        raise EvaluationError(f"{path.name}: missing columns {sorted(missing)}")
    data = data[required].apply(pd.to_numeric, errors="raise")
    if data.empty or data.isna().any().any():
        raise EvaluationError(f"{path.name}: empty data or missing values")
    if not np.isfinite(data.to_numpy(dtype=float)).all():
        raise EvaluationError(f"{path.name}: non-finite values")
    if (data % 1 != 0).any().any() or (data < 0).any().any():
        raise EvaluationError(f"{path.name}: expected non-negative integer values")
    if set(data[LABEL_COLUMN].unique()) != set(CLASS_ORDER):
        raise EvaluationError(f"{path.name}: both labels 0=malicious and 1=legitimate are required")
    if data.duplicated().any():
        raise EvaluationError(f"{path.name}: duplicate rows; prepare the shared split again")
    data[LABEL_COLUMN] = data[LABEL_COLUMN].astype(int)
    return data


def validate_split(split_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    train_path = split_dir / "train.csv"
    test_path = split_dir / "test.csv"
    manifest = read_json(split_dir / "split_manifest.json")
    hashes = {
        "train_sha256": sha256_file(train_path),
        "test_sha256": sha256_file(test_path),
    }
    for key, value in hashes.items():
        if manifest.get(key) != value:
            raise EvaluationError(f"Split manifest mismatch: {key}; regenerate the shared split")
    if manifest.get("features") != list(FEATURE_COLUMNS):
        raise EvaluationError("Split manifest feature order does not match the PE schema")
    if manifest.get("label_mapping") != {"0": "malicious", "1": "legitimate"}:
        raise EvaluationError("Split manifest label mapping does not match the PE schema")
    train, test = read_split(train_path), read_split(test_path)
    columns = list(FEATURE_COLUMNS)
    if not train[columns].merge(test[columns], on=columns, how="inner").empty:
        raise EvaluationError("Train/test feature-vector overlap detected (data leakage)")
    counts = {name: int((test[LABEL_COLUMN] == label).sum())
              for label, name in zip(CLASS_ORDER, CLASS_NAMES)}
    # Choose the constant baseline on TRAIN, never from test labels.
    majority = max(CLASS_ORDER, key=lambda label: int((train[LABEL_COLUMN] == label).sum()))
    return train, test, {
        **hashes,
        "protocol": manifest.get("protocol"),
        "seed": manifest.get("random_seed"),
        "train_rows": len(train),
        "test_rows": len(test),
        "test_class_counts": counts,
        "feature_overlap_rows": 0,
        "majority_baseline": {
            "predicted_label": majority,
            "accuracy": float((test[LABEL_COLUMN] == majority).mean()),
        },
    }


def model_metadata(name: str, directory: Path) -> dict:
    """Normalize actual trainer report formats without changing the trainers."""
    if name == "decision_tree":
        raw = read_json(directory / "training_report.json")
        hashes = {key: raw["data"][split]["sha256"]
                  for key, split in (("train_sha256", "train"), ("test_sha256", "test"))}
        artifact_hash = raw["model_sha256"]
        version = raw["environment"]["scikit_learn"]
    elif name == "random_forest":
        raw = read_json(directory / "manifest.json")
        hashes = {key: raw["training"][key] for key in ("train_sha256", "test_sha256")}
        artifact_hash = raw["sha256"]
        version = raw["dependencies"]["scikit-learn"]
    elif name == "kmeans":
        raw = read_json(directory / "clustering_report.json")
        hashes = {key: raw[key] for key in ("train_sha256", "test_sha256")}
        artifact_hash = raw["model_sha256"]
        version = raw["scikit_learn_version"]
    else:
        raise EvaluationError(f"Unknown tabular model: {name}")
    return {
        **hashes,
        "sha256": artifact_hash,
        "feature_schema_version": raw["feature_schema_version"],
        "features": raw["features"],
        "scikit_learn_version": version,
    }


def load_verified_model(name: str, directory: Path, split: dict):
    """Verify source metadata and local bytes BEFORE deserializing."""
    metadata = model_metadata(name, directory)
    for key in ("train_sha256", "test_sha256"):
        if metadata[key] != split[key]:
            raise EvaluationError(f"{name}: {key} differs; retrain on the shared split")
    if metadata["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise EvaluationError(f"{name}: incompatible feature schema version")
    if metadata["features"] != list(FEATURE_COLUMNS):
        raise EvaluationError(f"{name}: incompatible feature order")
    if metadata["scikit_learn_version"] != sklearn.__version__:
        raise EvaluationError(f"{name}: scikit-learn version differs from training; use the matching environment")
    artifact = directory / "model.joblib"
    if artifact.is_symlink():
        raise EvaluationError(f"{name}: symlinked artifact refused")
    if not artifact.is_file():
        raise FileNotFoundError(f"{name}: missing local model.joblib")
    digest = sha256_file(artifact)
    if metadata["sha256"] != digest:
        raise EvaluationError(f"{name}: artifact SHA-256 mismatch; refusing to load")
    model = joblib.load(artifact)  # Only reviewed, trusted local artifacts.
    expected = {"decision_tree": DecisionTreeClassifier,
                "random_forest": RandomForestClassifier, "kmeans": Pipeline}[name]
    if not isinstance(model, expected):
        raise EvaluationError(f"{name}: estimator type does not match the trainer")
    if getattr(model, "n_features_in_", None) != len(FEATURE_COLUMNS):
        raise EvaluationError(f"{name}: incompatible model feature count")
    if hasattr(model, "feature_names_in_") and list(model.feature_names_in_) != list(FEATURE_COLUMNS):
        raise EvaluationError(f"{name}: fitted feature names/order differ")
    return model, {"artifact_sha256": digest, "artifact_bytes": artifact.stat().st_size}


def input_for(model, features: pd.DataFrame):
    # Current tree/forest trainers fit arrays; K-Means fits a named DataFrame.
    return features if hasattr(model, "feature_names_in_") else features.to_numpy(dtype=float)


def supervised_metrics(model, features: pd.DataFrame, labels: np.ndarray) -> dict:
    values = input_for(model, features)
    predictions = np.asarray(model.predict(values))
    if predictions.shape != labels.shape or not np.isin(predictions, CLASS_ORDER).all():
        raise EvaluationError("Invalid binary predictions")
    classes = list(model.classes_)
    if len(classes) != 2 or set(classes) != set(CLASS_ORDER):
        raise EvaluationError("Estimator must contain both expected binary classes")
    probabilities = np.asarray(model.predict_proba(values), dtype=float)
    if (probabilities.shape != (len(labels), 2)
            or not np.isfinite(probabilities).all()
            or (probabilities < 0).any() or (probabilities > 1).any()
            or not np.allclose(probabilities.sum(axis=1), 1.0)):
        raise EvaluationError("Invalid class probability estimates")
    precision, recall, f1, support = precision_recall_fscore_support(
        labels, predictions, labels=CLASS_ORDER, zero_division=0)
    matrix = confusion_matrix(labels, predictions, labels=CLASS_ORDER)
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "macro_precision": float(np.mean(precision)),
        "macro_recall": float(np.mean(recall)),
        "macro_f1": float(np.mean(f1)),
        "per_class": {
            name: {"precision": float(precision[i]), "recall": float(recall[i]),
                   "f1": float(f1[i]), "support": int(support[i])}
            for i, name in enumerate(CLASS_NAMES)
        },
        "confusion_matrix": {
            "labels": CLASS_NAMES, "orientation": "rows=true, columns=predicted",
            "matrix": matrix.tolist(),
        },
        "roc_auc_malware": float(roc_auc_score(
            (labels == MALICIOUS_LABEL).astype(int),
            probabilities[:, classes.index(MALICIOUS_LABEL)])),
        "malware_missed_rate": float(matrix[0, 1] / matrix[0].sum()),
        "false_alarm_rate": float(matrix[1, 0] / matrix[1].sum()),
    }


def clustering_metrics(model: Pipeline, features: pd.DataFrame, labels: np.ndarray) -> dict:
    if (list(model.named_steps) != ["scaler", "kmeans"]
            or not isinstance(model.named_steps["scaler"], StandardScaler)
            or not isinstance(model.named_steps["kmeans"], KMeans)):
        raise EvaluationError("Expected fitted StandardScaler -> KMeans pipeline")
    values = input_for(model, features)
    scaled = model.named_steps["scaler"].transform(values)
    clusters = np.asarray(model.predict(values))
    if clusters.shape != labels.shape or not np.isfinite(scaled).all():
        raise EvaluationError("Invalid clustering predictions or scaled features")
    ids, sizes = np.unique(clusters, return_counts=True)
    table = pd.crosstab(pd.Series(clusters), pd.Series(labels))
    metrics = {
        "configured_k": int(model.named_steps["kmeans"].n_clusters),
        "observed_clusters": int(len(ids)),
        "cluster_sizes": {str(int(k)): int(n) for k, n in zip(ids, sizes)},
        "external_purity": float(table.max(axis=1).sum() / len(labels)),
        "external_adjusted_rand_index": float(adjusted_rand_score(labels, clusters)),
        "external_normalized_mutual_info": float(normalized_mutual_info_score(labels, clusters)),
        "silhouette": None, "calinski_harabasz": None, "davies_bouldin": None,
        "silhouette_sample_size": min(len(labels), SILHOUETTE_LIMIT),
        "internal_metrics_status": "unavailable",
    }
    if 2 <= len(ids) < len(labels):
        metrics["calinski_harabasz"] = float(calinski_harabasz_score(scaled, clusters))
        metrics["davies_bouldin"] = float(davies_bouldin_score(scaled, clusters))
        try:
            metrics["silhouette"] = float(silhouette_score(
                scaled, clusters, sample_size=metrics["silhouette_sample_size"],
                random_state=SEED))
            metrics["internal_metrics_status"] = "available"
        except ValueError:
            metrics["internal_metrics_status"] = "partial: silhouette sample has insufficient cluster variation"
    else:
        metrics["internal_metrics_status"] = "unavailable: requires 2 to n-1 observed clusters"
    return metrics


def evaluate_all(split_dir: Path, models_dir: Path, *, trusted_local_models: bool = False) -> dict:
    if not trusted_local_models:
        raise EvaluationError("Only load self-trained/reviewed local joblib files; explicit trust is required")
    _, test, split = validate_split(split_dir)
    features = test[list(FEATURE_COLUMNS)]
    labels = test[LABEL_COLUMN].to_numpy(dtype=int)
    results = {}
    for name in TABULAR_MODELS:
        kind = "clustering" if name == "kmeans" else "supervised"
        try:
            model, evidence = load_verified_model(name, models_dir / name, split)
            metrics = (clustering_metrics(model, features, labels) if name == "kmeans"
                       else supervised_metrics(model, features, labels))
            # Reject any accidental non-finite derived output before reporting.
            json.dumps(metrics, allow_nan=False)
            results[name] = {"kind": kind, "status": "evaluated", **evidence, "metrics": metrics}
        except FileNotFoundError as exc:
            results[name] = {"kind": kind, "status": "not_trained", "reason": str(exc)}
        except Exception as exc:
            # A corrupt/mismatched trusted artifact cannot silently become a score.
            results[name] = {"kind": kind, "status": "error", "reason": f"{type(exc).__name__}: {exc}"}
    results["hmm"] = {
        "kind": "sequence", "status": "unavailable",
        "reason": "No validated labelled sequential dataset or HMM; tabular PE features are not sequences.",
    }
    return {
        "report_version": 1, "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "label_mapping": {"0": "malicious", "1": "legitimate"},
        "features": list(FEATURE_COLUMNS), "split": split,
        "environment": {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                        "numpy": np.__version__, "pandas": pd.__version__, "joblib": joblib.__version__},
        "complete": all(results[name]["status"] == "evaluated" for name in TABULAR_MODELS),
        "models": results,
        "limitations": [
            "Hashes verify consistency with trusted local reports, not artifact authenticity or model training provenance.",
            "Same held-out split and grouped feature vectors do not prove family-wise or temporal separation.",
            "These eight static features and dataset labels do not establish real-world detection performance.",
            "Classifier score estimates are not calibrated.",
            "Cluster IDs are not labels or malware probabilities; clustering metrics are not classification accuracy.",
            "Silhouette uses a deterministic sample of at most 2000 held-out rows; other clustering metrics use all rows.",
            "HMM is unavailable pending validated sequential data.",
        ],
    }


def fmt(value) -> str:
    return "N/A" if value is None else f"{value:.4f}"


def markdown_report(report: dict) -> str:
    split, models = report["split"], report["models"]
    lines = [
        "# Common PE model evaluation — LL-21", "",
        f"Status: **{'complete' if report['complete'] else 'incomplete'}** (HMM unavailable by design).",
        f"Shared held-out split: {split['test_rows']} rows; "
        f"{split['test_class_counts']['malicious']} malicious, "
        f"{split['test_class_counts']['legitimate']} legitimate.",
        f"Train rows: {split['train_rows']}; feature overlap: {split['feature_overlap_rows']}.",
        f"Train SHA-256: `{split['train_sha256']}`",
        f"Test SHA-256: `{split['test_sha256']}`",
        f"Training-majority baseline accuracy: {fmt(split['majority_baseline']['accuracy'])}.", "",
        "## Supervised classifiers (same test split)", "",
        "| Model | Status | Accuracy | Macro precision | Macro recall | Macro F1 | Malware ROC-AUC | Malware missed rate | False alarm rate |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    keys = ("accuracy", "macro_precision", "macro_recall", "macro_f1",
            "roc_auc_malware", "malware_missed_rate", "false_alarm_rate")
    for name in TABULAR_MODELS[:2]:
        item = models[name]
        row = [name, item["status"]] + [fmt(item.get("metrics", {}).get(key)) for key in keys]
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "Rates are fractions (0.10 = 10%).", ""]
    for name in TABULAR_MODELS[:2]:
        if models[name]["status"] != "evaluated":
            continue
        metrics = models[name]["metrics"]
        lines += [f"### {name}", "",
                  "| Class | Precision | Recall | F1 | Support |",
                  "|---|---:|---:|---:|---:|"]
        for label, row in metrics["per_class"].items():
            lines.append(f"| {label} | {fmt(row['precision'])} | {fmt(row['recall'])} | {fmt(row['f1'])} | {row['support']} |")
        matrix = metrics["confusion_matrix"]["matrix"]
        lines += ["", "Confusion matrix: rows=true, columns=predicted; malicious, legitimate.",
                  f"`{matrix}`", ""]
    lines += ["## Unsupervised clustering (not a classifier)", ""]
    km = models["kmeans"]
    if km["status"] == "evaluated":
        m = km["metrics"]
        lines += ["| Model | k | Silhouette | Calinski-Harabasz | Davies-Bouldin | Purity | ARI | NMI |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|",
                  "| kmeans | " + " | ".join([str(m["configured_k"])] + [
                      fmt(m[key]) for key in ("silhouette", "calinski_harabasz", "davies_bouldin",
                                             "external_purity", "external_adjusted_rand_index",
                                             "external_normalized_mutual_info")]) + " |",
                  "", f"Internal metrics: {m['internal_metrics_status']}. "
                  f"Silhouette sample size: {m['silhouette_sample_size']}.", ""]
    else:
        lines += [f"K-Means: {km['status']}; no metrics.", ""]
    lines += ["## Model availability", ""]
    for name, item in models.items():
        if item["status"] == "evaluated":
            lines.append(f"- {name}: evaluated (artifact SHA-256: `{item['artifact_sha256']}`).")
        else:
            reason = " ".join(item["reason"].split())
            lines.append(f"- {name}: {item['status']} — {reason}")
    lines += ["", "## Limitations", ""] + [f"- {note}" for note in report["limitations"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-dir", type=Path, default=Path("training/pe/processed"))
    parser.add_argument("--models-dir", type=Path, default=Path("training/pe/artifacts"))
    parser.add_argument("--output-dir", type=Path, default=Path("training/pe/processed/evaluation"))
    parser.add_argument("--trusted-local-models", action="store_true",
                        help="Confirm every joblib is self-trained or reviewed and trusted")
    args = parser.parse_args(argv)
    try:
        report = evaluate_all(args.split_dir, args.models_dir,
                              trusted_local_models=args.trusted_local_models)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "evaluation_report.json").write_text(
            json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        (args.output_dir / "evaluation_report.md").write_text(markdown_report(report), encoding="utf-8")
    except (ValueError, OSError, TypeError, KeyError) as exc:
        parser.error(str(exc))
    print(markdown_report(report))
    print(f"Reports written to {args.output_dir}")
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

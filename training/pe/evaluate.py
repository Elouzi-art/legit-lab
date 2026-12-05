"""Evaluate a supervised PE model on a held-out CSV."""
import argparse
import joblib
import pandas as pd
from pathlib import Path
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score)
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN, LEGITIMATE_LABEL


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--test", type=Path, required=True)
    args = parser.parse_args()
    data = pd.read_csv(args.test)
    model = joblib.load(args.model)
    features = data[list(FEATURE_COLUMNS)]
    labels = data[LABEL_COLUMN]
    predictions = model.predict(features)
    print({
        "accuracy": accuracy_score(labels, predictions),
        "precision_macro": precision_score(labels, predictions, average="macro", zero_division=0),
        "recall_macro": recall_score(labels, predictions, average="macro", zero_division=0),
        "f1_macro": f1_score(labels, predictions, average="macro", zero_division=0),
    })
    print(classification_report(labels, predictions, zero_division=0))
    print(confusion_matrix(labels, predictions))
    if hasattr(model, "predict_proba") and LEGITIMATE_LABEL in model.classes_:
        positive_index = list(model.classes_).index(LEGITIMATE_LABEL)
        print({"roc_auc_legitimate": roc_auc_score(labels, model.predict_proba(features)[:, positive_index])})


if __name__ == "__main__":
    main()

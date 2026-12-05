"""Train a Decision Tree; reports held-out metrics, not training accuracy."""
from pathlib import Path
import argparse, joblib, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import classification_report, confusion_matrix
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN

def main():
    p=argparse.ArgumentParser(); p.add_argument("--train",type=Path,required=True); p.add_argument("--test",type=Path,required=True); p.add_argument("--output",type=Path,required=True); a=p.parse_args()
    tr=pd.read_csv(a.train); te=pd.read_csv(a.test)
    model=DecisionTreeClassifier(max_depth=12,min_samples_leaf=5,class_weight="balanced",random_state=42)
    model.fit(tr[list(FEATURE_COLUMNS)],tr[LABEL_COLUMN])
    pred=model.predict(te[list(FEATURE_COLUMNS)])
    print(classification_report(te[LABEL_COLUMN],pred,zero_division=0)); print(confusion_matrix(te[LABEL_COLUMN],pred))
    a.output.parent.mkdir(parents=True,exist_ok=True); joblib.dump(model,a.output)
if __name__=="__main__": main()

"""Evaluate a supervised PE model on a held-out CSV."""
import argparse, joblib, pandas as pd
from pathlib import Path
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from app.ml.pe.feature_schema import FEATURE_COLUMNS, LABEL_COLUMN

def main():
    p=argparse.ArgumentParser(); p.add_argument("--model",type=Path,required=True); p.add_argument("--test",type=Path,required=True); a=p.parse_args()
    data=pd.read_csv(a.test); model=joblib.load(a.model); X=data[list(FEATURE_COLUMNS)]; y=data[LABEL_COLUMN]; pred=model.predict(X)
    print({"accuracy":accuracy_score(y,pred),"precision_macro":precision_score(y,pred,average="macro",zero_division=0),"recall_macro":recall_score(y,pred,average="macro",zero_division=0),"f1_macro":f1_score(y,pred,average="macro",zero_division=0)})
    print(classification_report(y,pred,zero_division=0)); print(confusion_matrix(y,pred))
    if hasattr(model,"predict_proba"): print({"roc_auc":roc_auc_score(y,model.predict_proba(X)[:,list(model.classes_).index(0)])})
if __name__=="__main__": main()

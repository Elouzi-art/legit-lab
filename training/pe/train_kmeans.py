"""Train K-Means for exploratory clustering; never outputs malware probabilities."""
from pathlib import Path
import argparse, joblib, pandas as pd
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import silhouette_score
from app.ml.pe.feature_schema import FEATURE_COLUMNS

def main():
    p=argparse.ArgumentParser(); p.add_argument("--input",type=Path,required=True); p.add_argument("--output",type=Path,required=True); a=p.parse_args()
    data=pd.read_csv(a.input); X=data[list(FEATURE_COLUMNS)]
    model=make_pipeline(StandardScaler(),KMeans(n_clusters=2,n_init=20,random_state=42))
    labels=model.fit_predict(X)
    print({"silhouette":float(silhouette_score(X,labels)),"cluster_sizes":pd.Series(labels).value_counts().to_dict(),
           "warning":"Cluster IDs are not malware labels or probabilities."})
    a.output.parent.mkdir(parents=True,exist_ok=True); joblib.dump(model,a.output)
if __name__=="__main__": main()

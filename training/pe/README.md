# PE training workspace

Training is offline and never runs in Flask startup or request handling.

## Dataset preparation and supervised models

1. Review Chapter 04 dataset provenance and redistribution terms.
2. Prepare a deduplicated split:
   `python -m training.pe.prepare_dataset --input references/Chapter04/datasets/MalwareArtifacts.csv`
3. Train Decision Tree and Random Forest with the scripts in this directory.
4. Evaluate supervised models on held-out data. Report precision, recall, F1,
   macro-F1, accuracy, confusion matrix, ROC-AUC where appropriate, false
   positives and missed malware.
5. Do not publish metrics until generated from the held-out set and reviewed.

**Evaluation protocol caveat:** the merged Decision Tree documentation currently
describes a stratified random split, while the merged Random Forest documentation
describes a group-aware split. Their published metrics are not directly
comparable until both models are retrained and evaluated on the same reviewed
split. Do not compare their scores as if they shared a test set.

## K-Means (M3)

Run the unsupervised clustering experiment with multiple candidate values of k:

```bash
python -m training.pe.train_kmeans \
  --input training/pe/processed/train.csv \
  --output-dir training/pe/models/kmeans \
  --k-values 2 3 4 5
```

The pipeline standardizes features, selects the candidate with the highest
silhouette score, and saves the scaler and K-Means model together. Silhouette,
Calinski-Harabasz and Davies-Bouldin are internal clustering metrics. Purity,
ARI and NMI are external evaluation only; labels are not used for fitting.
Cluster IDs are not malware labels or probabilities.

## HMM and import sequences (D5/M4)

The static import extractor reads PE import declarations without executing the
file. The local corpus builder accepts a manifest containing
`sample_id,label,path,split` and learns a top-N vocabulary from training
sequences only:

```bash
python -m training.pe.build_import_corpus \
  --manifest /secure/local-data/pe-manifest.csv \
  --output-dir /secure/local-data/import-corpus \
  --max-vocab-size 5000
```

The builder writes sequence-only JSONL, vocabulary and a report; it never copies
binary samples. Out-of-vocabulary tokens map to `<UNK>`. Import-table order is
not runtime API-call chronology. Therefore this corpus builder does not pass
the HMM runtime-behavior data gate, and the HMM adapter/training command must
remain unavailable until a suitable, legally usable sequential corpus is
validated.

## Generated data and artifacts

Generated datasets, local sequence corpora and model files must remain outside
Git unless a reviewed release workflow explicitly packages validated model
artifacts. Never commit malware samples, secrets, training caches or local
datasets.

# PE K-Means clustering (M3)

## Purpose and semantics

K-Means is an **unsupervised exploratory signal** over the eight Chapter 04 PE
features. It does not learn malware labels. Cluster IDs are arbitrary and must
never be exposed as malware labels, scores, or probabilities. The runtime
adapter deliberately returns no score and identifies its output as an
unsupervised cluster assignment.

## Training protocol

Run from the repository root:

```bash
python -m training.pe.train_kmeans \
  --input training/pe/processed/train.csv \
  --output-dir training/pe/models/kmeans \
  --k-values 2 3 4 5
```

The pipeline applies `StandardScaler` before K-Means, uses `n_init=20` and
random seed 42, and evaluates multiple candidate values of k. The candidate
with the highest silhouette score is persisted as `model.joblib`. The fitted
pipeline includes the scaler and cluster centroids.

## Metrics

Internal clustering metrics:
- Silhouette score (higher is better; used to select among candidate k values).
- Calinski-Harabasz index (higher is generally better).
- Davies-Bouldin index (lower is generally better).

External evaluation only (labels are not used during fitting):
- Cluster purity.
- Adjusted Rand Index (ARI).
- Normalized Mutual Information (NMI).

These metrics describe agreement/structure on the supplied dataset. They do
not establish malware-detection performance. Cluster-to-class majority
mapping is not a classifier and is not used by the runtime adapter.

## Artifacts

The training command writes:
- `model.joblib`: complete scaler + K-Means pipeline.
- `clustering_report.json`: candidate metrics, selected k, schema, seed,
  artifact size, semantics and limitations.

Keep generated artifacts, datasets and sample binaries out of Git. The model
is not production-ready and must not be used as a standalone verdict.

## Tests

```bash
python -m pytest -q tests/pe/test_kmeans_training.py
```

Tests use generated synthetic tabular data only; they do not include or execute
Windows binaries.

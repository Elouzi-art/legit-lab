# Decision Tree artifacts

**Status:** `not_trained`

No reviewed Decision Tree model has been trained and released.

## Output semantics

Supervised binary classification. Report class probabilities only when supported and validated.

## Expected artifact

The trained `model.joblib` must be produced by the reviewed training pipeline and included only in a versioned, validated GitHub Release bundle. Do not create an empty or placeholder binary.

## Evaluation

Populate `metric.json` only with reproducible held-out evaluation results. Record dataset provenance, split strategy, random seed, preprocessing and dependency versions in the release manifest.

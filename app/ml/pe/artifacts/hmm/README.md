# Hmm artifacts

**Status:** `unavailable`

A suitable ordered sequence dataset and validated HMM are not available.

## Output semantics

Sequential modelling only. The tabular Chapter 04 CSV alone is not sufficient.

## Expected artifact

The trained `model.joblib` must be produced by the reviewed training pipeline and included only in a versioned, validated GitHub Release bundle. Do not create an empty or placeholder binary.

## Evaluation

Populate `metric.json` only with reproducible held-out evaluation results. Record dataset provenance, split strategy, random seed, preprocessing and dependency versions in the release manifest.

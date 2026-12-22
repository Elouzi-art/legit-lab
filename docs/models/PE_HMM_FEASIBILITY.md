# PE HMM feasibility and implementation decision

## Decision

**The Legit-Lab HMM is not a validated malware detector and remains unavailable.** Do not train it from `MalwareArtifacts.csv`, and do not interpret the static PE import table as a runtime API-call trace.

This is a deliberate data-quality gate, not an incomplete claim of model performance.

## Why Chapter 04 is insufficient

`MalwareArtifacts.csv` contains one tabular row per PE sample with eight aggregate/header features and a binary `legitimate` label. It does not contain a variable-length sequence of ordered events per sample.

The Chapter 04 `hidden_markov_example.py` is a toy algorithm demonstration: it manually defines two states, two observation symbols, transition/emission matrices and four observations. It contains no malware samples, corpus, training procedure, held-out split or detector evaluation.

## Why static imports are not HMM runtime observations

`extract_import_sequence(file_path)` parses the PE import directory and returns symbols in descriptor/thunk order, for example `kernel32.dll!CreateFileW`. This order describes how imports are declared in the file. It does not establish whether an API is called, when it is called, how often it is called, or the order of calls at runtime.

Static import lists can support descriptive features or a future experiment explicitly framed as a sequence of declarations. They cannot support claims about chronological API behavior. The current project must not present such an experiment as runtime HMM malware detection.

## Minimum corpus requirements to reopen M4

A future HMM experiment requires a legally usable corpus with:

1. Multiple ordered observations per executable, with an explicit definition of each observation.
2. Stable sample identifiers and binary labels (or a justified alternative target).
3. Documented collection source, license/terms, collection procedure and provenance.
4. A documented symbol vocabulary, normalization policy, unknown-token handling and sequence truncation policy.
5. Duplicate and near-duplicate handling, plus family/source-aware split strategy where metadata permits.
6. A held-out evaluation protocol that prevents samples from the same source/family leaking across splits.
7. A reproducible manifest containing corpus version, hashes, preprocessing version, random seed and dependency versions.

A corpus of API-call traces may be considered only if those traces were collected independently in a controlled research environment. Legit-Lab itself remains static-only: uploaded files must never be executed or dynamically analyzed by this application.

## Proposed model semantics if the data gate is satisfied

- Define discrete observations and a fixed vocabulary before fitting.
- Train separate class-conditional HMMs (for example, one model per class) or justify another explicit objective.
- Compare sequence log-likelihoods or a documented likelihood ratio.
- Do not label raw likelihood as a calibrated malware probability.
- Tune any decision threshold on validation data only.
- Evaluate once on a held-out test set; report precision, recall, F1, macro-F1, confusion matrix and accuracy. Add ROC-AUC only if a valid continuous score and both classes are available.
- Report sequence coverage, unknown-token rate and performance by sequence length/source.
- Keep HMM likelihood semantics separate from supervised tabular probabilities and K-Means cluster/anomaly outputs.

## Current implementation status

| Component | Status | Meaning |
|---|---|---|
| Shared PE contract | Implemented | `predict(features, import_sequence=None)` is supported. |
| Static import extraction | Implemented on `feature/pe-import-sequence` | Deterministic import-table declarations, not runtime calls. |
| HMM adapter | Implemented as an availability guard | Returns `unavailable`; it does not load or score an unvalidated artifact. |
| HMM training entry point | Implemented as a fail-closed gate | Stops until a reviewed sequential dataset and protocol exist. |
| HMM training/evaluation/artifact | Not implemented | No suitable corpus has been validated; no metrics or model artifact may be claimed. |

## Reopening criteria

M4 can move from feasibility to implementation only after a corpus is approved and the observation/label/split protocol is reviewed. Until then, the correct production behavior is `unavailable`, never a fabricated prediction or a benign fallback.


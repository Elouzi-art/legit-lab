# Sprint 2 — AI Execution Guide

> Purpose: guide AI-assisted implementation and validation of model work and secure PE parsing. This guide does not replace Jira acceptance criteria or team ownership decisions.

## Sprint objective

Develop model contributions independently, establish the import-sequence path for HMM feasibility, and harden static PE parsing.

**Planned scope:** D5, M1, M2, M3, M4, O2  
**Primary Salmane scope:** D5 and M4.  
**Other model owners:** M1 — Elheyan; M2 — Bilal; M3 — Haytam.  
**O2:** shared owner TBD; do not assume assignment.

## Work items

### D5 — Import-sequence extraction (3 SP, Salmane + reviewer)

- Inspect the current implementation and PR before editing; avoid duplicate work.
- Extract imports statically in deterministic import-descriptor and thunk order.
- Normalize tokens consistently (DLL/function and ordinal representation).
- Define behavior for no import directory, malformed tables, unsupported symbols and unknown tokens.
- Close parser resources on every path and convert parser failures into controlled application errors.
- Document that PE import-table order is not a runtime API-call trace.
- State explicitly whether delay-load imports are included.

**Evidence:** focused unit tests, parser cleanup tests, sequence schema/tokenization documentation and reviewed PR.

### M1 — Decision Tree (5 SP, Elheyan)

- Use the agreed eight-feature schema and shared data split.
- Control overfitting with depth, leaf-size constraints and/or pruning.
- Evaluate on held-out data; never use training accuracy as model-quality evidence.
- Report precision, recall, F1, macro-F1, accuracy, confusion matrix and ROC-AUC where appropriate.
- Record seed, preprocessing, class imbalance strategy, artifact metadata and limitations.

**Evidence:** reproducible training/evaluation scripts, held-out report, tests and model documentation.

### M2 — Random Forest (5 SP, Bilal)

- Use the same agreed schema and split as other supervised models.
- Evaluate relevant hyperparameters and class imbalance handling.
- Report required held-out supervised metrics and false-positive behavior.
- Analyze feature importance with appropriate caveats.
- Measure model size, inference latency and complexity.

**Evidence:** reproducible scripts, metrics, feature-importance output, complexity analysis, tests and artifact metadata.

### M3 — K-Means (3 SP, Haytam)

- Apply and persist an appropriate scaling pipeline.
- Evaluate multiple values of k using clustering metrics such as silhouette score.
- Treat labels only as external evaluation where appropriate, not as supervised training targets.
- Never expose cluster IDs as malware probabilities.
- Persist centroids/preprocessing metadata and test stable transform/predict behavior.

**Evidence:** training/evaluation scripts, clustering report, tests and documented anomaly semantics.

### M4 — HMM feasibility / conditional experiment (5 SP, Salmane)

**Data gate comes first.** Do not implement a detector merely to satisfy the sprint.

- Identify a legally usable, labeled sequential corpus with meaningful observation ordering.
- Record provenance, license, label quality, sample counts, sequence construction and limitations.
- Assess whether the data represents actual sequences relevant to the intended detection task.
- Chapter 04 MalwareArtifacts.csv is tabular; the toy HMM example is not sufficient evidence for a meaningful detector.
- Static PE imports provide declared import-table order, not observed runtime call chronology. Do not claim otherwise.
- If no suitable corpus is found, document the search and evidence, keep HMM experimental/unavailable, and stop production-model implementation.
- If suitable data is validated, define a separate sequence protocol, train/evaluate on held-out sequences, and report class-conditional likelihood behavior.
- Do not compare raw HMM likelihoods directly with classifier probabilities without a justified calibration method.
- Keep HMM outside production verdict aggregation until reviewed and approved.

**Evidence:** feasibility report first. Training artifacts and metrics are required only if the data gate passes.

### O2 — Static parsing and temporary-file security (3 SP, shared owner TBD)

- Review upload, parser and temporary-file paths end-to-end.
- Confirm no subprocess, execution or executable loading path exists.
- Validate extension, signature, size and PE structure.
- Generate server-side temporary names; never trust user path components.
- Guarantee cleanup after success, parser exception and request failure.
- Add tests for malformed inputs, traversal attempts and cleanup.

**Evidence:** security-focused tests, review notes and documented threat assumptions.

## AI operating procedure

1. Read the current branch, relevant files, open PRs and test conventions.
2. Confirm story ownership; work only within the assigned scope.
3. Preserve shared schema and model contract; coordinate changes with other contributors.
4. Separate training code, runtime adapters and experimental notebooks.
5. Never fabricate corpus availability, labels, metrics or model readiness.
6. Run targeted tests and relevant regressions; record exact outputs.
7. Update docs with implemented, experimental, unavailable and blocked states accurately.

## Security and ML quality gates

- PE parsing remains static-only; never execute uploaded binaries.
- Use benign/synthetic fixtures in repository tests.
- No malware samples, secrets or private data in Git.
- Prevent train/test leakage and duplicate contamination.
- Use reproducible seeds and held-out evaluation.
- Keep supervised, unsupervised and sequence-model metrics semantically separate.
- Do not treat K-Means cluster IDs as probabilities.
- Do not claim HMM detection quality without appropriate sequential data.
- Preserve URL/PDF functionality.

## Current completion evidence (GitHub audit)

- D5 static import extraction and PE hardening are merged; the top-N vocabulary/corpus builder is being completed separately because static import order is not runtime behavior.
- M1 and M2 implementations are merged. A shared grouped split is being introduced; published historical metrics must be regenerated before cross-model comparison.
- M3 was a two-cluster prototype; multi-k evaluation, external metrics, persisted pipeline, tests and documentation are being added.
- M4 remains correctly unavailable pending a legally usable labeled sequential corpus.
- O2 upload validation and cleanup are implemented, but a hard analysis wall-clock timeout still requires a safe isolated-worker design and verification.

## Exit criteria

- [ ] D5 extractor, schema, tests and documentation are reviewed.
- [ ] M1–M3 contributors provide reproducible implementations and held-out evaluations.
- [ ] M4 has a documented data-gate decision; if blocked, the limitation is explicit.
- [ ] O2 has an accountable owner and security test evidence.
- [ ] All PRs include actual test results and a reviewer.
- [ ] No model is described as production-ready without evidence.

## Out of scope

Do not aggregate model scores, wire the PE service into the global verdict, or package unvalidated models into Docker in this sprint.

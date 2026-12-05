# Jira-ready Product Backlog — Legit-Lab PE analysis

**Target:** existing Jira project `LL`  
**Planning:** 4 one-week sprints; dates pending confirmation  
**Estimation:** proposed Fibonacci Story Points  
**Important:** compare against existing Jira issues before creation; reuse or update duplicates.

## Product goal

Allow an authorized user to upload a Windows PE file (`.exe` or `.dll`) and receive a safe, static analysis with validated metadata, clearly separated ML outputs, limitations and a downloadable PDF report, while preserving existing URL and PDF analysis.

## Technical invariants

1. Uploaded binaries are never executed, loaded as code, or launched through subprocess.
2. Validate extension, file signature, size and PE structure; treat filenames and extracted metadata as untrusted.
3. Use safe temporary storage and guaranteed cleanup on success and failure.
4. No malware samples, secrets, or private datasets are committed.
5. No model training during Flask startup or user requests.
6. Load only reviewed, schema-compatible model artifacts.
7. K-Means cluster IDs are not malware probabilities.
8. HMM is not production-ready without a suitable labeled sequence corpus. The Chapter 04 tabular CSV alone is insufficient.
9. VirusTotal, if later implemented, is a SHA-256 reputation lookup only; never upload a user's binary automatically.
10. URL and PDF behavior must remain compatible and be covered by regression tests.

## Story inventory

| ID | Epic | Story | Owner | SP | Planned sprint |
|---|---|---|---|---:|---|
| D1 | E1 | Implement safe extraction of the eight Chapter 04 PE features | Shared owner TBD | 5 | S1 |
| D2 | E1 | Prepare and document a clean, reproducible dataset and split | Shared owner TBD | 5 | S1 |
| D3 | E1 | Finalize shared runtime model contract and metadata schema | Shared owner TBD | 5 | S1 |
| D5 | E1 | Assess and extract ordered PE import sequences for HMM research | Salmane + reviewer TBD | 3 | S2 |
| M1 | E2 | Train and evaluate Decision Tree with overfitting controls | Elheyan | 5 | S2 |
| M2 | E2 | Train and evaluate Random Forest with feature importance and complexity analysis | Bilal | 5 | S2 |
| M3 | E2 | Build and evaluate K-Means as an unsupervised anomaly signal | Haytam | 3 | S2 |
| M4 | E2 | Determine HMM feasibility and implement only if valid sequence data exists | Salmane | 5 | S2* |
| O2 | E5 | Harden static PE parsing and temporary-file lifecycle | Shared owner TBD | 3 | S2 |
| M5 | E2 | Compare model outputs and define the supported default/aggregation policy | Shared owner TBD | 5 | S3 |
| I1 | E3 | Integrate PE analysis service and model registry into Flask | Shared owner TBD | 8 | S3 |
| I2 | E3 | Add secure `.exe`/`.dll` upload flow and clear errors | Shared owner TBD | 5 | S3 |
| Q2 | E4 | Create common evaluation script and model comparison report | Shared owner TBD | 5 | S3 |
| I3 | E3 | Integrate PE findings into the product's global verdict without breaking URL/PDF | Shared owner TBD | 5 | S4 |
| I4 | E3 | Generate a downloadable multilingual PDF report (FR/EN/AR) | Shared owner TBD | 5 | S4 |
| Q1 | E4 | Add PE end-to-end and URL/PDF regression tests | Shared owner TBD | 5 | S4 |
| O3 | E5 | Package and validate approved model artifacts in Docker runtime | Shared owner TBD | 3 | S4 |
| O4 | E6 | Complete developer docs, user guidance and integration demonstration | Shared owner TBD | 5 | S4 |
| Q4 | E4 | Add/verify CI checks for tests and quality gates | Shared owner TBD | 3 | S1 |
| O1 | E6 | Document contribution workflow and safe sample-handling policy | Shared owner TBD | 3 | S1 |

* M4 is conditional. If no suitable, labeled, legally usable sequence corpus is identified, close the production implementation scope as **blocked/experimental**, document the evidence and keep HMM out of the global verdict. Do not claim a validated HMM detector.

The existing repository already contains the initial PE architecture, feature schema and model adapter contract on a separate feature branch. During Jira setup, verify the actual merged state and link existing commits/PRs rather than creating duplicate implementation tasks.

## Story details and acceptance criteria

### D1 — PE feature extraction (5 SP, E1)
**Story:** As an analyst, I want the eight Chapter 04 PE features extracted from a structurally valid PE file so that model inputs follow one versioned schema.

Acceptance criteria:
- [ ] Python 3.12-compatible extraction module; no execution of the sample.
- [ ] Exact ordered fields: `AddressOfEntryPoint`, `MajorLinkerVersion`, `MajorImageVersion`, `MajorOperatingSystemVersion`, `DllCharacteristics`, `SizeOfStackReserve`, `NumberOfSections`, `ResourceSize`.
- [ ] Reject non-PE, truncated and malformed inputs with controlled errors.
- [ ] Missing/optional PE fields have an explicit policy; no silent schema drift.
- [ ] Unit tests cover valid benign fixtures and malformed inputs.

### D2 — Dataset preparation (5 SP, E1)
**Story:** As an ML contributor, I want a documented, reproducible dataset pipeline and shared split so that reported metrics are comparable and leakage is controlled.

Acceptance criteria:
- [ ] Inspect actual CSV shape, columns, label encoding, missing values, duplicates and class distribution; do not rely on unverified counts.
- [ ] Verify dataset source, license and redistribution conditions.
- [ ] Deduplicate before splitting and document the deduplication key.
- [ ] Use reproducible stratified train/validation/test splits where appropriate and prevent duplicate leakage.
- [ ] Record random seed, preprocessing, feature schema version and class weighting strategy.
- [ ] Keep source datasets out of the runtime Docker image and do not commit restricted data.

### D3 — Shared model contract (5 SP, E1)
**Story:** As an integrator, I want a stable runtime adapter contract and metadata format so all approved models can be loaded consistently.

Acceptance criteria:
- [ ] Runtime contract aligns with existing `PEModel.load(model_dir)` and `PEModel.predict(features, import_sequence=None)` protocol.
- [ ] Training APIs remain in training code; do not add a conflicting runtime `train()` requirement.
- [ ] Results distinguish status, prediction, score, score semantics, schema version and errors.
- [ ] Model artifacts include feature schema version, dependency versions and evaluation metadata.
- [ ] Loader validates artifact compatibility and fails safely; it never trains.
- [ ] Contract tests run against each adapter.

### D5 — Import-sequence extraction (3 SP, E1)
**Story:** As an HMM researcher, I want ordered imported function observations extracted statically so sequence-model feasibility can be assessed.

Acceptance criteria:
- [ ] Extract ordered DLL/function import observations without executing the file.
- [ ] Define stable tokenization and unknown-token handling.
- [ ] Handle files with no imports and malformed import tables.
- [ ] Store only approved derived sequence data; no binaries in Git.
- [ ] Document whether the sequence corpus has trustworthy labels and sufficient coverage.

### M1 — Decision Tree (5 SP, E2; Elheyan)
- [ ] Reproducible training/evaluation script using shared split and schema.
- [ ] Control overfitting with depth, leaf-size and/or pruning constraints.
- [ ] Report precision, recall, F1, macro-F1, accuracy, confusion matrix and ROC-AUC where appropriate.
- [ ] Record class imbalance handling and random seed.
- [ ] Export interpretable tree/feature information.
- [ ] Save a versioned artifact through the shared adapter.
- [ ] Tests cover loading, prediction and malformed feature input.

### M2 — Random Forest (5 SP, E2; Bilal)
- [ ] Reproducible training/evaluation script using shared split and schema.
- [ ] Evaluate `n_estimators`, class imbalance handling and relevant hyperparameters.
- [ ] Report the required supervised metrics and false-positive rate.
- [ ] Export feature importance with interpretation caveats.
- [ ] Measure model size, inference latency and complexity.
- [ ] Save a versioned artifact through the shared adapter.
- [ ] Tests cover loading and prediction.

### M3 — K-Means (3 SP, E2; Haytam)
- [ ] Use appropriate scaling and document the feature pipeline.
- [ ] Evaluate multiple values of `k` with silhouette and other appropriate clustering metrics.
- [ ] Compare clusters with labels only as an external evaluation, not as supervised training.
- [ ] Define cluster/anomaly output semantics; never expose cluster ID as a malware probability.
- [ ] Save preprocessing and centroids with metadata.
- [ ] Tests cover stable transform/predict behavior.

### M4 — HMM feasibility and experiment (5 SP, E2; Salmane)
- [ ] First identify a suitable, labeled and legally usable sequence corpus.
- [ ] Document provenance, label quality, sample counts and sequence construction.
- [ ] The Chapter 04 tabular CSV and toy HMM example are not sufficient evidence.
- [ ] If corpus is unavailable, mark HMM experimental/unavailable and document blocker.
- [ ] If valid data exists, evaluate class-specific sequence models using held-out sequences and report log-likelihood-based behavior.
- [ ] Do not compare HMM scores directly with tabular classifier probabilities without calibration and a justified method.
- [ ] Keep HMM out of production aggregation until approved.

### O2 — Static parsing and temporary-file security (3 SP, E5)
- [ ] No uploaded PE is executed, launched or loaded as code.
- [ ] Validate file size, extension, magic bytes and PE structure.
- [ ] Generate server-side temporary names; never use user path components.
- [ ] Guarantee cleanup on success, parser exception, timeout and request failure.
- [ ] Add tests for path traversal attempts, malformed PE and cleanup behavior.

### M5 — Model comparison and decision policy (5 SP, E2)
- [ ] Compare models on the same valid held-out split where their task/data permit.
- [ ] Present supervised metrics and K-Means clustering metrics separately.
- [ ] HMM is reported separately unless a justified comparable evaluation exists.
- [ ] Define score semantics and limitations; do not average incomparable scores.
- [ ] Recommend default model using false positives, recall, robustness, explainability and inference cost.
- [ ] Document whether a vote/ensemble is supported; do not assume one.

### I1 — Flask PE analysis integration (8 SP, E3)
- [ ] Add PE service alongside existing URL/PDF modules without rewriting them.
- [ ] Use central model registry and validated pre-trained artifacts.
- [ ] Load models once through an explicit lifecycle; never train at startup/request time.
- [ ] Separate validation, extraction, inference and presentation.
- [ ] Return structured per-model status/results and controlled errors.
- [ ] Unit/integration tests cover unavailable model and parser failure paths.

### I2 — Secure PE upload (5 SP, E3)
- [ ] Add `.exe` and `.dll` upload UI consistent with existing interface.
- [ ] Enforce server-side size limits and type/signature/structure validation.
- [ ] Use safe temporary storage and guaranteed cleanup.
- [ ] Protect against path traversal and unsafe filenames.
- [ ] Provide clear user-facing validation errors without exposing internals.
- [ ] Existing URL/PDF upload flows remain unchanged and regression-tested.

### Q2 — Shared evaluation (5 SP, E4)
- [ ] Common evaluation entry point for compatible supervised models.
- [ ] Report precision, recall, F1, macro-F1, accuracy and confusion matrix; ROC-AUC when appropriate.
- [ ] Highlight false positives and class imbalance.
- [ ] K-Means receives clustering-specific metrics.
- [ ] HMM evaluation is separate and sequence-based.
- [ ] Generate a reproducible comparison artifact with versions and split metadata.

### I3 — Global verdict integration (5 SP, E3)
- [ ] Integrate PE results without changing existing URL/PDF verdict behavior.
- [ ] Missing/unavailable model output is not silently treated as benign.
- [ ] Clearly distinguish prediction, heuristic findings and external reputation.
- [ ] Document aggregation logic and score semantics.
- [ ] Regression tests prove URL/PDF paths still work.

### I4 — Downloadable multilingual PDF report (5 SP, E3)
- [ ] Generate a downloadable PDF report, not only an HTML page.
- [ ] Include SHA-256, file metadata, extracted PE features, per-model status/results, findings and limitations.
- [ ] Include timestamp and schema/model versions where available.
- [ ] Support French, English and Arabic; verify Arabic shaping and right-to-left layout.
- [ ] Escape/untrusted metadata before rendering.
- [ ] Test report generation for valid, partial and failed analysis results.

### Q1 — End-to-end and regression tests (5 SP, E4)
- [ ] Exercise upload → validation → extraction → inference → report.
- [ ] Cover valid benign PE fixture, non-PE, malformed/truncated PE and oversized upload.
- [ ] Verify temp-file cleanup for success and failure.
- [ ] Verify existing URL and PDF analysis regression tests.
- [ ] Run in CI with benign/synthetic fixtures only; no malware samples committed.

### O3 — Docker model artifacts (3 SP, E5)
- [ ] Include only reviewed, validated model artifacts and required runtime dependencies.
- [ ] Exclude training datasets, malware samples, notebooks, caches and secrets.
- [ ] Pin compatible dependency versions and validate schema/model manifests.
- [ ] Run as non-root with least privilege, health check and safe temporary storage.
- [ ] Preserve existing URL model generation and startup behavior.
- [ ] Build and startup tests pass before any image publication.

### O4 — Documentation and demo (5 SP, E6)
- [ ] Update README, architecture, model training and integration docs.
- [ ] Document implemented vs experimental/unavailable features.
- [ ] Include reproducible commands and actual test results only.
- [ ] Provide a concise demo workflow and known limitations.
- [ ] Link Jira stories, GitHub branches and PRs.

### Q4 — CI quality gates (3 SP, E4)
- [ ] CI runs on pull requests to `develop` and relevant pushes.
- [ ] Run tests and configured lint/static checks.
- [ ] Include URL/PDF regression coverage.
- [ ] Docker build validation is added when practical without publishing images.
- [ ] Required checks and branch protection are verified rather than assumed.

### O1 — Contribution and sample-handling policy (3 SP, E6)
- [ ] Document branch, commit, PR and review workflow.
- [ ] Prohibit malware samples, secrets and private data in the repository.
- [ ] Explain benign/synthetic fixture policy and isolated research environments.
- [ ] Document static-only PE analysis constraints.

## Backlog items not committed to the four-sprint baseline

| ID | Item | Reason |
|---|---|---|
| D4 | Enriched PE features (section entropy, richer imports, packer indicators) | Extend only after baseline schema is stable |
| I5 | Public REST endpoint for PE analysis | API scope/security contract needs separate design |
| I6 | SHA-256 reputation lookup | Optional; lookup only, no automatic file upload |
| I7 | User-selectable model UI | Defer until model semantics and supported models are stable |
| M6 | Gradient Boosting experiment | Additional model beyond initial team scope |
| Q3 | Generalization against external PE corpus | Requires suitable licensed, representative external corpus |

## Dependencies

- D1 + D2 + D3 before reliable model training/integration.
- D5 and a suitable sequence corpus before any meaningful HMM claim.
- M1–M3 before supervised/clustering comparison; M4 only if data gate passes.
- M5 before production model aggregation policy.
- I1 + I2 before end-to-end PE upload analysis.
- I3 + I4 + Q1 + O3 before release candidate.
- Q4 and O1 are cross-cutting quality gates.

## Jira issue creation guidance

Create one Jira Story per ID above and use subtasks only for independently assignable work. Put acceptance criteria into the Jira description. Add Epic Link/Parent, component, labels, Story Points, assignee and sprint after verifying the actual Jira configuration. Keep IDs (D1, M1, etc.) in the summary or description for traceability.

# Sprint 3 — AI Execution Guide

> Purpose: coordinate model comparison and the first Flask PE integration slice. Confirm actual sprint commitment and accountable owners in team planning.

## Sprint objective

Compare model outputs using defensible evaluation semantics and integrate PE analysis into Flask through a service, model registry and secure upload flow.

**Planned scope:** M5, I1, I2, Q2  
**Ownership:** Product Backlog currently lists these as shared-owner TBD. Assign one accountable owner and reviewer per story before implementation.

## Work items

### M5 — Model comparison and decision policy (5 SP)

- Compare compatible supervised models on the same held-out split.
- Report precision, recall, F1, macro-F1, accuracy, confusion matrix and ROC-AUC where appropriate.
- Report K-Means clustering metrics separately.
- Report HMM separately unless a defensible comparable sequence evaluation exists.
- Define score semantics and limitations; do not average incomparable scores.
- Analyze false positives, recall, robustness, explainability and inference cost.
- Recommend an aggregation policy only when evidence supports it; do not assume a majority vote or ensemble.

**Evidence:** reproducible comparison report, false-positive analysis and documented decision policy.

### I1 — Flask PE analysis service (8 SP)

- Inspect current Flask routes, services, model registry and application lifecycle before editing.
- Add PE analysis behind a dedicated service; do not rewrite URL/PDF paths.
- Separate validation, feature extraction, inference and presentation.
- Load only validated, schema-compatible pre-trained artifacts.
- Load models through an explicit lifecycle; never train during startup or request handling.
- Return structured per-model status/results and controlled errors.
- Represent missing or unvalidated models explicitly as unavailable/not trained.

**Evidence:** service tests, registry/adapter contract tests, failure-path tests and URL/PDF regression results.

### I2 — Secure PE upload (5 SP)

- Add .exe/.dll upload support consistent with existing application conventions.
- Enforce server-side size, extension, signature and PE-structure validation.
- Use server-generated temporary filenames and safe storage.
- Guarantee cleanup on all success/failure paths.
- Protect against path traversal and unsafe metadata rendering.
- Return clear validation errors without leaking stack traces or internal paths.
- Do not alter existing URL/PDF upload behavior.

**Evidence:** upload tests for valid benign fixture, wrong extension, non-PE, malformed/truncated PE, oversized file, traversal input and cleanup.

### Q2 — Common evaluation (5 SP)

- Provide a reproducible evaluation entry point for compatible supervised models.
- Record dataset/split version, seed, schema and dependency versions.
- Report required supervised metrics and false-positive behavior.
- Keep clustering metrics for K-Means and sequence metrics for HMM separate.
- Generate machine-readable evaluation output plus a human-readable summary.
- Never report training accuracy as held-out performance.

**Evidence:** evaluation scripts, tests and generated report from approved data.

## AI operating procedure

1. Read the current Flask architecture and all affected routes/services.
2. Inspect URL/PDF behavior and tests before touching shared code.
3. Confirm the story owner, reviewer and interface contract.
4. Propose the smallest integration change that meets acceptance criteria.
5. Keep model availability and score semantics explicit in API/service results.
6. Run unit tests, Flask integration tests and URL/PDF regression tests.
7. Record real command output; distinguish local results from CI results.

## Architecture and security constraints

- Keep route handlers thin; business logic belongs in services.
- Do not duplicate model registries or feature schemas.
- Never train or download model artifacts during a user request.
- Never execute uploaded PE files.
- Use safe temporary-file handling and guaranteed cleanup.
- Treat all extracted strings/metadata as untrusted.
- Preserve URL and PDF analysis.
- HMM remains unavailable/experimental unless its sequence data gate has passed.
- K-Means outputs must not be represented as malware probabilities.

## Exit criteria

- [ ] M5 defines evidence-based comparison and score semantics.
- [ ] I1 integrates PE analysis through a dedicated service and registry.
- [ ] I2 upload validation and cleanup are covered by tests.
- [ ] Q2 evaluation is reproducible and separates incompatible metric types.
- [ ] URL/PDF regression tests pass and evidence is recorded.
- [ ] Peer review and CI checks are complete.

## Out of scope

Multilingual PDF report completion, final global verdict, Docker release packaging and publication belong to Sprint 4 or later approval.

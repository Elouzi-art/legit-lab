# Sprint 4 — AI Execution Guide

> Purpose: guide release-readiness work for the PE analysis vertical slice. A planned task is not considered committed or complete until the team confirms ownership and evidence.

## Sprint objective

Complete the user-facing PE verdict/report flow, prove end-to-end and URL/PDF regression behavior, validate runtime Docker artifacts, and finalize documentation/demo.

**Planned scope:** I3, I4, Q1, O3, O4  
**Ownership:** Product Backlog currently lists these as shared-owner TBD. Confirm one accountable owner and reviewer for each story.

## Work items

### I3 — Global verdict integration (5 SP)

- Integrate PE findings without changing existing URL/PDF verdict semantics.
- Distinguish model predictions, static heuristics, metadata and external reputation.
- Do not treat unavailable models as benign.
- Do not convert K-Means cluster IDs into malware probabilities.
- Keep HMM out of production aggregation unless its data, evaluation and approval gates have passed.
- Document aggregation rules, confidence/score semantics and limitations.

**Evidence:** aggregation policy, unit/integration tests and URL/PDF regression results.

### I4 — Downloadable multilingual PDF report (5 SP)

- Generate an actual downloadable PDF report for PE analysis.
- Include SHA-256, file metadata, extracted PE features, per-model status/results, findings and limitations.
- Include timestamp and schema/model versions when available.
- Support French, English and Arabic; validate Arabic shaping and right-to-left layout.
- Escape untrusted metadata before rendering.
- Handle complete, partial and failed analysis results without misleading output.

**Evidence:** report-generation tests, FR/EN/AR rendering checks and benign-fixture report examples.

### Q1 — End-to-end and regression tests (5 SP)

- Exercise upload → validation → extraction → inference → report.
- Cover valid benign PE fixture, non-PE, malformed/truncated PE and oversized upload.
- Verify temporary-file cleanup on success and failure.
- Verify unavailable-model and parser-failure behavior.
- Run existing URL/PDF regression coverage.
- Use benign/synthetic fixtures only; never add malware samples to the repository.

**Evidence:** repeatable test commands, actual output and CI run.

### O3 — Docker model artifacts (3 SP)

- Follow the approved model distribution decision: model artifacts are distributed via GitHub Releases (Option B).
- Inspect current Dockerfile, entrypoint, downloader, lock/manifest and artifact validation before changes.
- Include only approved runtime dependencies and validated artifacts.
- Exclude datasets, malware samples, notebooks, training caches and secrets.
- Pin dependencies and validate artifact hashes/schema compatibility.
- Use non-root runtime, least privilege, health check and safe temporary storage.
- Preserve existing URL model generation and startup behavior.
- Build and run integration checks before proposing publication.
- Never update Docker Hub latest or overwrite a release without explicit approval.

**Evidence:** Docker build/startup test output, artifact validation, vulnerability scan review and documented limitations.

### O4 — Documentation and demonstration (5 SP)

- Update README, architecture, training and integration docs.
- Clearly label implemented, experimental, unavailable and planned capabilities.
- Include reproducible setup/demo commands and actual test results only.
- Prepare a short demo workflow using benign fixtures.
- Link relevant GitHub branches/PRs and Jira stories.
- Ensure docs do not claim unsupported model accuracy or HMM detection.

**Evidence:** reviewed documentation, reproducible demo steps and final PR review.

## AI operating procedure

1. Inspect the current release branch, Docker configuration and artifact workflow before editing.
2. Confirm the Option B release workflow and current artifact manifest; do not assume artifacts exist.
3. Make focused changes and preserve URL/PDF compatibility.
4. Never publish images, releases or update latest without explicit approval.
5. Run tests before Docker build; run integration/security checks after build.
6. Report exact commands, results, warnings and unresolved blockers.
7. Update docs only with verified implementation state.

## Release and security gates

- No PE sample is executed.
- Upload validation, parser failure handling and temporary-file cleanup are tested.
- No malware samples, secrets or restricted datasets are committed or packaged.
- Only validated model artifacts are shipped; unavailable models remain explicit.
- URL/PDF regressions are covered.
- Docker runs as non-root with least privilege and safe temporary storage.
- Dependency and image vulnerability findings are reviewed.
- Publication and latest update require explicit approval.

## Exit criteria

- [ ] I3 verdict semantics and model limitations are documented and tested.
- [ ] I4 PDF report works for FR/EN/AR, including RTL verification.
- [ ] Q1 end-to-end and URL/PDF regression tests pass.
- [ ] O3 Docker image builds and starts with validated runtime artifacts.
- [ ] Vulnerability scan is reviewed and findings are triaged.
- [ ] O4 documentation and demo are reproducible.
- [ ] Peer review and CI are complete.
- [ ] Release/publication approval is explicitly recorded before publishing.

## Out of scope

Do not add unapproved models, change the feature schema without review, upload binaries to third-party reputation services, or publish a Docker image as part of documentation-only work.

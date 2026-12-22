# Contributing to Legit-Lab

Thank you for contributing to Legit-Lab. This guide explains the workflow and the expected deliverables for each type of task in the PE analysis project.

## 1. Project scope and non-negotiable rules

Legit-Lab is a Flask application with existing URL and PDF analysis. PE analysis is an additional module; contributions must not break URL/PDF behavior.

- Python 3.12 is the target runtime.
- PE analysis is static only. Never execute, load or launch an uploaded `.exe` or `.dll`.
- Never commit malware samples, suspicious binaries, secrets, API keys, private data or restricted datasets.
- Use benign fixtures and synthetic feature records for tests.
- Validate file extension, signature, size and PE structure. Treat filenames and extracted metadata as untrusted.
- Use safe temporary files and guarantee cleanup, including on exceptions.
- Never train a model during Flask startup or a user request.
- Load only reviewed model artifacts compatible with the versioned feature schema.
- Keep original Packt Chapter 04 material under `references/Chapter04/` as educational reference. Inspect licensing and attribution before adapting or redistributing.
- Do not claim a model is production-ready without suitable data, reproducible evaluation and review.

## 2. Team ownership

| Contributor | Primary model responsibility | Required work |
|---|---|---|
| Elheyan | Decision Tree (M1) | Implementation, training, evaluation, overfitting controls, tests and documentation |
| Bilal | Random Forest (M2) | Implementation, training, evaluation, feature importance, complexity analysis, tests and documentation |
| Haytam | K-Means (M3) | Unsupervised implementation, clustering evaluation, anomaly semantics, tests and documentation |
| Salmane | HMM feasibility / experiment (D5, M4) | Find and validate sequence data, extract ordered observations, evaluate feasibility, implement only if data is suitable |

These are technical ownership areas, not Scrum role assignments. Product Owner, Scrum Master and technical coordinator are confirmed by the team separately.

### Shared work

The following tasks affect multiple contributors. Their accountable owner and reviewer must be agreed during refinement; do not assign all of them automatically to one model owner:

- D1: PE feature extraction and schema compatibility.
- D2: dataset provenance, licensing, inspection, deduplication and shared split.
- D3: runtime model contract, output semantics and artifact metadata.
- Q4: CI and repository quality gates.
- O1: contribution and sample-handling policy.
- O2: secure static parsing and temporary-file lifecycle.
- M5/Q2: model comparison and common evaluation policy.
- I1/I2/I3/I4: Flask integration, upload, verdict and reporting.
- Q1: end-to-end and URL/PDF regression tests.
- O3: validated model artifacts in Docker.
- O4: final docs and demonstration.

A shared story must have one accountable assignee, supporting contributors if needed, and a reviewer. Confirm these in Jira before sprint commitment.

## 3. Task-by-task contribution guide

### Sprint 1 — Foundations

| Task | What the contributor must do | Required deliverables |
|---|---|---|
| D1 — PE feature extraction | Implement safe static parsing for valid PE32/PE32+ inputs; extract the exact eight Chapter 04 fields in the agreed order; handle missing fields and malformed files explicitly. | Python module, schema-aligned output, unit tests for valid and malformed fixtures, usage documentation. |
| D2 — Dataset preparation | Inspect the real CSV schema, labels, missing values, class distribution and duplicates; verify source/license; deduplicate before a reproducible split and prevent duplicate leakage. | Preparation script, data report, split metadata/seed, documented preprocessing and class-imbalance policy. Do not commit the dataset unless redistribution is approved. |
| D3 — Shared model contract | Define the common runtime adapter contract, result/status semantics, feature-schema version and artifact metadata; keep training separate from inference. | Contract/schema, adapter examples or contract tests, artifact metadata specification and integration documentation. |
| Q4 — CI baseline | Inspect existing workflows first; add or improve checks without duplicating pipelines; run relevant tests on push and pull request. | Workflow changes, documented checks, successful run links or exact failure details. |
| O1 — Contribution policy | Document branch naming, PR review, tests, attribution, secrets policy and safe sample handling. | Updated `CONTRIBUTING.md`, sample-handling rules and reviewer checklist. |

All Sprint 1 tasks are cross-cutting. Their owners are **TBD until the team agrees**. The initial total is 21 SP, subject to team estimation and capacity.

### Sprint 2 — Model implementations and safe parsing

| Task | Primary owner | What the contributor must do | Required deliverables |
|---|---|---|---|
| D5 — Import sequences | Salmane + reviewer | Extract ordered DLL/function imports statically; define tokenization, vocabulary and unknown-token handling; assess whether a trustworthy labeled sequence corpus exists. | Extractor, sequence schema, tests, corpus provenance/quality report and HMM feasibility decision. |
| M1 — Decision Tree | Elheyan | Train on the agreed eight-feature schema and shared split; control overfitting using depth/leaf constraints or pruning; inspect errors and false positives. | Training script, evaluation script/results, confusion matrix and required metrics, model artifact/manifest, tests, feature/decision explanation and README. |
| M2 — Random Forest | Bilal | Train on the same schema and split; evaluate class imbalance and hyperparameters; analyze feature importance, model size and inference complexity. | Training script, evaluation report, feature-importance output, complexity/latency measurements, artifact/manifest, tests and README. |
| M3 — K-Means | Haytam | Scale features correctly; test several values of k; evaluate clustering quality and define an anomaly signal without interpreting cluster IDs as probabilities. | Training script, preprocessing pipeline, clustering metrics (e.g. silhouette), centroids/artifact metadata, tests and README. |
| M4 — HMM | Salmane | Proceed only if a suitable, labeled, legally usable sequential dataset exists. The tabular Chapter 04 CSV and toy example alone are insufficient. Compare class-conditional sequence likelihoods only if the data supports it. | Data feasibility report first; if feasible, reproducible training/evaluation, sequence tests, artifact/manifest and limitations. Otherwise document `unavailable` / `experimental`; do not fabricate a detector. |
| O2 — Static parsing security | Shared owner TBD | Verify no execution path exists; validate upload and PE structure; use randomized temporary paths, limits and guaranteed cleanup. | Security tests, malformed-file tests, cleanup tests, documented threat assumptions and review evidence. |

### Sprint 3 — Integration vertical slice

| Task | What the assigned contributor must do | Required deliverables |
|---|---|---|
| M5 — Model comparison | Compare models using held-out evaluation and consistent metrics; define score semantics and which outputs can contribute to a verdict. Evaluate HMM separately if its sequence data differs. | Comparison report, justified selection/aggregation policy, false-positive analysis and limitations. |
| I1 — PE analysis service | Integrate the extractor, model registry and adapters behind a service; load validated artifacts once; return explicit unavailable/error states. | Flask service, integration tests, error/status contract and developer documentation. |
| I2 — Secure upload | Add the PE upload path with extension/signature/size checks, safe temporary storage, cleanup and clear errors. | Route/UI changes, upload validation tests, oversized/malformed-file tests and security review. |
| Q2 — Common evaluation | Provide a shared evaluation pipeline and comparable reports; separate supervised and unsupervised metrics. | Reproducible evaluation script, machine-readable results and comparison table/report. |

### Sprint 4 — Product completion and release readiness

| Task | What the assigned contributor must do | Required deliverables |
|---|---|---|
| I3 — Global verdict | Integrate PE findings without allowing unavailable models or K-Means cluster IDs to create false probabilities; preserve URL/PDF behavior. | Documented aggregation policy, integration tests and regression evidence. |
| I4 — PDF report | Produce a clear FR/EN/AR report with hashes, PE metadata, model outputs, evidence and limitations; verify Arabic RTL. | Report implementation, translations, rendering tests and sample report from a benign fixture. |
| Q1 — End-to-end/regression | Test valid PE, non-PE, malformed PE, oversized file and failure cleanup; run URL/PDF regression coverage. | End-to-end tests, CI integration and recorded results. |
| O3 — Docker artifacts | Package only reviewed runtime artifacts and pinned dependencies; exclude datasets, notebooks, malware, training caches and secrets. | Docker changes, artifact validation, image startup/integration test evidence and security review. |
| O4 — Documentation/demo | Update setup, architecture, model limitations and user guidance; prepare a reproducible demo. | Updated docs, demo steps/results and final reviewed PR. |

## 4. Required deliverables for every model contributor

Each model owner must provide all of the following:

1. **Implementation** — production code separated from notebooks and experiments.
2. **Training script** — reproducible command-line training; no training at application startup.
3. **Evaluation** — use the shared split and report appropriate held-out metrics.
4. **Tests** — preprocessing, input validation, artifact loading and prediction behavior.
5. **Artifact** — versioned, schema-compatible artifact with manifest and provenance.
6. **Documentation** — data source/license, features, parameters, commands, metrics, limitations and known failure modes.
7. **Pull request** — focused diff, linked Jira issue, test evidence and a reviewer other than the author.

For supervised Decision Tree and Random Forest, report precision, recall, F1, macro-F1, accuracy, confusion matrix and ROC-AUC where appropriate. For K-Means, report clustering metrics and do not call a cluster ID a malware probability. HMM results require sequential data and must be reported separately if they are not comparable to tabular models.

## 5. Development workflow

### Branches

- `main`: stable releases; never push directly.
- `develop`: integration branch.
- `feature/<story-id>-<short-name>`: feature work.
- `fix/<story-id>-<short-name>`: bug fixes.
- `docs/<short-name>`: documentation.

Start from the latest `develop`:

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feature/LEGIT-D1-pe-feature-extraction
```

For fork-based work, push to your fork and open a PR targeting `Elouzi-art/legit-lab:develop`.

### Before coding

1. Read the Jira issue and acceptance criteria.
2. Check dependencies, existing implementation and current branch.
3. Comment on the issue if scope or ownership is unclear.
4. Confirm the feature schema and shared interfaces before building model-specific code.
5. Keep changes focused; do not perform unrelated refactoring.

### Before opening a PR

```bash
python -m pytest
```

Run additional targeted checks for the modified module. If a command cannot be run, state why. Never invent a successful result.

The PR must include:
- Jira issue key and objective;
- concise implementation summary;
- files/components changed;
- tests executed and actual results;
- security/compatibility impact;
- limitations and follow-up work;
- screenshots or report examples only when useful and safe.

At least one contributor other than the author must review the PR. Security-sensitive parsing/upload changes require security-aware review. Model performance claims require review of data splitting and evaluation methodology.

## 6. Commit conventions

Use concise Conventional Commit messages and include the Jira/story key where available:

```text
feat(pe): add static feature extraction [D1]
fix(pe): reject malformed optional headers [D1]
test(pe): cover truncated PE inputs [D1]
docs: document dataset split policy [D2]
ci: add Python test workflow [Q4]
```

Do not squash away useful attribution or overwrite another contributor's branch. Never force-push shared branches.

## 7. Definition of Ready

A task can enter a sprint only when:
- its goal and acceptance criteria are clear and testable;
- dependencies and risks are identified;
- one accountable owner and a reviewer are agreed;
- the estimate is accepted by the team;
- required data, license and schema decisions are understood;
- it fits the actual sprint capacity.

## 8. Definition of Done

A task is complete only when all applicable conditions are met:
- implementation matches acceptance criteria;
- tests pass and CI is green;
- another contributor approved the PR;
- URL/PDF regressions are checked where relevant;
- no binaries, secrets or restricted data were committed;
- documentation and limitations are updated;
- Jira links to the merged PR/commit;
- actual test evidence is recorded.

A checklist is not evidence. Do not mark a task Done merely because code was pushed.

## 9. Collaboration and blockers

- Raise blockers early in the Jira issue and daily Scrum.
- Do not silently change a shared feature schema or model output contract.
- Discuss cross-module changes with affected contributors before implementation.
- Record decisions that affect dataset versions, score semantics, model availability or Docker packaging.
- If the HMM data gate fails, document the evidence and keep the HMM unavailable/experimental.
- If a sprint commitment becomes unrealistic, re-plan with the team rather than lowering the Definition of Done.
## CI quality checks

Every pull request to `develop` (and every push to `develop`, `feature/**` and `docs/**`) runs the `CI` workflow. A PR must be green before merge.

| Check | Purpose |
|---|---|
| Syntax check (`compileall`) | Detects Python syntax errors in `app`, `scripts`, `training` and `tests`. |
| Lint (`ruff`, critical rules E9, F63, F7, F82) | Detects syntax errors and undefined names. |
| Forbidden files guard | Fails if `.exe`, `.dll`, `.joblib`, `.pkl` or `.env` files are tracked by Git. |
| PE and Flask regression tests | Runs `python -m unittest discover -s tests/pe -v`. |
| Downloader syntax | Compiles `scripts/fetch_pe_models.py`. |

Run the same checks locally before opening a PR:

    python3 -m compileall -q app scripts training tests
    ruff check --select E9,F63,F7,F82 app scripts training tests
    python3 -m unittest discover -s tests/pe -v
## 10. Related project documents

- [Jira-ready backlog](setup/jira/PRODUCT_BACKLOG.md)
- [Sprint plan](setup/jira/SPRINT_PLAN.md)
- [Team and roles](setup/jira/TEAM_AND_ROLES.md)
- [Definition of Ready / Done](setup/jira/DEFINITION_OF_DONE.md)
- [PE architecture](docs/architecture/PE_ANALYSIS_ARCHITECTURE.md)
- [PE and Docker integration](docs/deployment/PE_ML_DOCKER_INTEGRATION.md)

Thank you for contributing responsibly to Legit-Lab.

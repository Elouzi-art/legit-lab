# Legit-Lab — Project Technical Contract

**Document type:** shared product and engineering contract  
**Repository:** `Elouzi-art/legit-lab`  
**Integration branch:** `develop`  
**Runtime target:** Python 3.12 / Flask  
**Status:** baseline contract; implementation status must be checked against the current branch and CI before each release.

This document defines what Legit-Lab must do, how its components fit together, where code and documentation belong, how data moves through the application, who delivers each part, and what evidence is required before work can be declared complete.

It is a technical agreement, not a claim that every planned feature is already implemented. The repository and CI are the evidence of implementation.

---

## 1. Product definition

Legit-Lab is an open-source security triage application. Its purpose is to inspect user-provided indicators and files, collect static and external evidence where configured, and present understandable results.

The product has three analysis domains:

| Module | Input | Main purpose | Expected output |
|---|---|---|---|
| URL | URL string | Identify suspicious URL characteristics, phishing signals and reputation | Static findings, URL ML result, optional threat-intelligence results and report |
| PDF | PDF document | Inspect document structure and potentially dangerous features without opening it in a viewer | Static findings, embedded indicators, optional reputation checks and report |
| Windows PE | `.exe` / `.dll` | Inspect executable structure statically and evaluate compatible ML models | Hashes, PE metadata, feature vector, per-model results, limitations and report |

### Product-level completion objective

A release candidate is complete only when all three modules work together without regressions, the PE module has truthful model availability states, reports explain their evidence and limitations, and the application passes its security, test and deployment gates.

A module being present in the navigation or accepting an upload does not by itself mean the module is complete.

## 2. Repository map and folder responsibilities

The following map describes the intended responsibilities and the paths verified in the repository. A path marked **planned/conditional** must not be represented as an implemented feature until the code and tests exist.

```text
legit-lab/
|
|-- app/
|   |-- app.py
|   |   Flask application factory/entry point, global configuration,
|   |   existing URL/PDF routes and registration of the PE blueprint.
|   |
|   |-- routes/
|   |   |-- pe.py
|   |       POST /analyze/pe upload endpoint (static analysis only).
|   |   |-- url.py                 [planned extraction/refactor]
|   |   |-- pdf.py                 [planned extraction/refactor]
|   |
|   |-- services/
|   |   |-- pe_analysis_service.py
|   |       Orchestrates PE extraction, hashes, model registry and response.
|   |
|   |-- ml/
|   |   |-- pe/
|   |       |-- feature_schema.py
|   |       |-- contracts.py
|   |       |-- feature_extractor.py
|   |       |-- model_registry.py
|   |       |-- artifact_loader.py
|   |       |-- adapters/
|   |       |   |-- decision_tree.py
|   |       |   |-- random_forest.py
|   |       |   |-- kmeans.py
|   |       |   |-- hmm.py
|   |       |-- artifacts/
|   |           |-- manifest.json
|   |
|   |-- templates/
|   |   |-- index.html
|   |   |-- report.html
|   |   |-- settings.html
|   |
|   |-- uploads/                  Runtime upload storage; never commit uploads.
|   |-- pdf_analysis.py           Existing PDF analysis implementation.
|   |-- url_analysis.py           Existing URL analysis implementation.
|   |-- api_clients.py             Optional external reputation clients.
|   |-- ml_model.py                Existing URL ML implementation.
|   |-- llm_report.py              Optional AI report summaries.
|   |-- module_summaries.py        Human-readable module explanations.
|   |-- i18n.py                    FR / EN / AR translations.
|   |-- settings_store.py          Session/runtime API settings.
|
|-- training/
|   |-- pe/
|       |-- README.md
|       |-- prepare_dataset.py
|       |-- train_decision_tree.py
|       |-- train_random_forest.py
|       |-- train_kmeans.py
|       |-- train_hmm.py
|       |-- evaluate.py
|       Training and evaluation only; never imported as a runtime training step.
|
|-- references/
|   |-- Chapter04/
|       Original Packt educational material and attribution.
|       Not production application code.
|
|-- docker/
|   |-- pe-models.lock
|   |-- pe-artifacts/             Download/staging destination; generated, not source.
|
|-- scripts/
|   |-- fetch_pe_models.py         Downloads the exact approved model release.
|
|-- tests/
|   |-- test_pe_*.py               PE extraction, adapters, registry, service and routes.
|   |-- test_*url*.py              URL behavior and regression coverage.
|   |-- test_*pdf*.py              PDF behavior and regression coverage.
|
|-- docs/
|   |-- PROJECT_CONTRACT.md        This product/engineering contract.
|   |-- PE_ANALYSIS_ARCHITECTURE.md
|   |-- PE_ML_DOCKER_INTEGRATION.md
|   |-- ...
|
|-- setup/
|   |-- jira/                      Jira project/backlog setup documentation.
|
|-- .github/
|   |-- workflows/                 CI workflows.
|
|-- Dockerfile
|-- docker-compose.yml
|-- requirements.txt
|-- .env.example
|-- .gitignore
|-- README.md
|-- CONTRIBUTING.md
|-- PRODUCT_BACKLOG.md
|-- sprint1_ai.md
|-- baklog_ai.md
```

### Important repository layout rules

1. The verified application currently keeps the URL and PDF route handlers in `app/app.py`. The files `app/routes/url.py` and `app/routes/pdf.py` are a planned separation unless the current branch proves otherwise. Do not move the existing handlers as part of PE work without a focused regression-tested change.
2. The PE endpoint is separated in `app/routes/pe.py`; orchestration belongs in `app/services/pe_analysis_service.py`.
3. Runtime PE code belongs in `app/ml/pe/`. Training code belongs in `training/pe/`. Never put training logic in a Flask route or runtime adapter.
4. Original Packt resources belong in `references/Chapter04/`. Adapted production code must be independently reviewed, attributed where required and license-compatible.
5. Generated datasets, split files, caches, model binaries, upload samples and temporary output must not be committed by default.
6. If the actual repository tree differs from this map, update this document through a reviewed PR. Do not create duplicate modules just to match a diagram.

## 3. Existing application: URL and PDF

### 3.1 URL analysis flow

Current integration in `app/app.py`:

1. Receive a URL from the web form.
2. Normalize the scheme when necessary.
3. Run local static URL analysis through `url_analysis.py`.
4. Query optional VirusTotal, URLhaus and Google Safe Browsing clients through `api_clients.py`.
5. Run the existing URL ML model through `ml_model.py`.
6. Combine the available verdict evidence using the existing verdict logic.
7. Generate a localized explanation using `module_summaries.py` and `llm_report.py`.
8. Render the shared report template.

The URL model is a separate existing product feature. PE work must not replace its dataset generation, training, inference or Docker build behavior without a separately approved migration.

### 3.2 PDF analysis flow

Current integration in `app/app.py`:

1. Receive the PDF upload.
2. Sanitize the display filename and generate a server-side unique storage name.
3. Save the file under the application's upload directory.
4. Inspect it through `pdf_analysis.py`.
5. Query optional file reputation and embedded URL intelligence when configured.
6. Prepare a normalized analysis result and localized summaries.
7. Render the report.
8. Delete the temporary file in a `finally` block.

PDF analysis must remain independent of PE parsing. Do not pass a PDF to the PE parser or change its existing behavior as a side effect of PE integration.

## 4. Windows PE analysis: target runtime flow

The PE module accepts Windows Portable Executable files only: `.exe` and `.dll`.

### 4.1 Upload and validation

Endpoint: `POST /analyze/pe`  
Upload field: `pe_file`

The route must:

1. Reject missing uploads and empty filenames.
2. Sanitize the filename for display only.
3. Allow only the configured `.exe` and `.dll` extensions.
4. Enforce the configured request/file size limit.
5. Store bytes under a generated temporary name; never use a user path.
6. Check the DOS `MZ` signature and let the parser validate the PE structure.
7. Return controlled client errors for unsupported or malformed files.
8. Delete temporary files in `finally`, including after parser or model errors.
9. Never execute, emulate, dynamically load or launch the submitted binary.

The extension and `MZ` signature are preliminary checks, not proof that a file is a valid PE. The parser must validate the actual headers and structures.

### 4.2 Static extraction and identification

The PE extraction layer must obtain, as applicable:

- File size and original display filename.
- SHA-256 as the primary content identifier.
- SHA-1 and MD5 only where compatibility/reference use is required.
- PE type/architecture and relevant header metadata.
- Section metadata and imports where safely parseable.
- The versioned feature vector used by the Chapter 04 models.
- An ordered import observation sequence for HMM research, if available.

Extracted strings, names, section labels and metadata are untrusted input. Escape them before HTML/PDF rendering.

### 4.3 Feature schema: `pe-chapter04-v1`

The initial shared schema contains exactly these eight ordered features:

| Order | Feature | Meaning at a high level |
|---:|---|---|
| 1 | `AddressOfEntryPoint` | RVA of the program entry point |
| 2 | `MajorLinkerVersion` | Major version of the linker recorded in the optional header |
| 3 | `MajorImageVersion` | Major image version field |
| 4 | `MajorOperatingSystemVersion` | Major required OS version field |
| 5 | `DllCharacteristics` | Bit flags describing DLL/image characteristics |
| 6 | `SizeOfStackReserve` | Reserved stack size declared by the image |
| 7 | `NumberOfSections` | Number of PE sections |
| 8 | `ResourceSize` | Size derived from the PE resource directory/section policy |

The canonical definition and order live in `app/ml/pe/feature_schema.py`. The label in the educational dataset is `legitimate`: `1 = legitimate`, `0 = malicious`.

**Contract:** training and inference must use identical feature names, order, types, transformations and missing-value policy. A schema change requires a new schema version, updated tests and model compatibility review. Do not silently replace missing fields with arbitrary values.

Before training, inspect the actual dataset, feature extraction definitions, labels, missing values, duplicates, class distribution, provenance and license. Dataset statistics must be measured from the exact dataset version used; do not copy old counts into reports without rechecking.

### 4.4 PE orchestration service

`app/services/pe_analysis_service.py` coordinates the runtime pipeline:

1. Extract the feature vector and optional import sequence.
2. Load/check the model registry once.
3. Invoke available adapters with the feature vector and sequence.
4. Preserve each model's own status, prediction, score semantics and diagnostics.
5. Return a normalized result with hashes, schema version and explicit limitations.

A missing model bundle is an availability condition. A present but invalid bundle is an integrity error. Neither condition may be silently converted into a benign verdict.

### 4.5 Model adapter contract

The shared contract is defined in `app/ml/pe/contracts.py`:

```python
class PEModel:
    def load(self, model_dir):
        ...

    def predict(self, features, import_sequence=None):
        ...
```

The runtime adapter loads an already trained and validated artifact. It never trains.

Every model result must identify at least:

- Model name and availability status.
- Feature schema version.
- Prediction, if one is legitimately available.
- Score and `score_kind`, when meaningful.
- Model-specific details.
- Error/unavailability reason when applicable.

Allowed statuses are `ready`, `not_trained`, `unavailable` and `error`.

### 4.6 Model responsibilities and output semantics

| Model | Owner | Type | Valid output interpretation |
|---|---|---|---|
| Decision Tree | Elheyan | Supervised | Predicted class; probability only if supported and evaluated |
| Random Forest | Bilal | Supervised | Predicted class; probability only if supported and evaluated; feature importance |
| K-Means | Haytam | Unsupervised | Cluster assignment and/or distance/anomaly signal |
| HMM | Salmane | Sequential model | Sequence likelihood or sequence-specific result, subject to a valid corpus |

Rules:

- Decision Tree: control overfitting with depth/leaf constraints, pruning or justified alternatives.
- Random Forest: document hyperparameters, feature importance, model size and inference complexity.
- K-Means: scale inputs appropriately and use clustering metrics. Cluster IDs and distances are not malware probabilities.
- HMM: the tabular Chapter 04 CSV is not sequential data. Do not claim meaningful HMM detection without a suitable, labelled and legally usable sequence corpus, a defined sequence schema and held-out evaluation. If the data gate fails, keep HMM `unavailable` or `experimental`.

Never average or vote across incompatible scores. A global PE verdict/aggregation policy must be justified, documented and tested before use. Until then, return `unknown` rather than fabricating certainty.

## 5. Training and evaluation contract

Training is offline and reproducible. It must not run during Flask startup, upload handling or inference.

Training workspace: `training/pe/`.

Each contributor must:

1. Inspect the dataset schema, labels, missing values, class distribution and duplicates.
2. Verify source provenance, license and redistribution conditions.
3. Prevent duplicate leakage between train, validation and test sets.
4. Use a reproducible split and fixed random seeds.
5. Document preprocessing, scaling, missing-value handling and imbalance strategy.
6. Train only the assigned model, keeping experiments separate from production adapters.
7. Evaluate on held-out data, not training accuracy.
8. Record package versions, dataset identity, schema version and parameters.
9. Export an artifact only after review and successful adapter compatibility tests.

For supervised models, report precision, recall, F1-score, macro-F1, accuracy, confusion matrix and ROC-AUC when appropriate. Include false-positive/false-negative analysis.

For K-Means, report suitable clustering metrics such as silhouette score and explain the relationship between clusters and labels only as an external evaluation.

For HMM, evaluate ordered held-out sequences and explain likelihood semantics. Do not compare sequence likelihoods directly with tabular classifier probabilities without a justified calibration method.

## 6. Model artifacts and GitHub Releases

The selected distribution strategy is **versioned GitHub Releases**.

Expected lifecycle:

1. A contributor submits code, training/evaluation evidence and artifact metadata.
2. A reviewer checks data provenance, evaluation, schema compatibility and artifact trust.
3. Approved artifacts are assembled into a release archive with a root `manifest.json`.
4. The archive contains model-specific directories under `models/`.
5. The manifest identifies each model's version, algorithm, output semantics, artifact path, SHA-256, schema version, data provenance, dependencies, training time and measured evaluation.
6. The release tag, asset name and SHA-256 are pinned in `docker/pe-models.lock`.
7. The downloader verifies the pinned asset and archive constraints before staging.
8. The loader validates manifest, paths and hashes before any deserialization.

Serialized `joblib` files can execute code during deserialization. Only reviewed artifacts from trusted project workflows may be loaded. A checksum proves integrity against the pinned digest; it does not independently prove who created the artifact.

Current lock values may remain `UNSET` until a real reviewed release exists. Do not create fake model files or fake metrics to satisfy a folder structure.

## 7. Docker contract

The Docker image must contain only what is needed at runtime:

- Application source.
- Pinned runtime dependencies.
- Existing URL model behavior/artifacts required by the current build.
- Only the approved PE model bundle, once a real release is available.
- Required templates, translations and configuration defaults.

The image must exclude:

- Training datasets and split caches.
- Malware samples or suspicious binaries.
- Jupyter notebooks and exploratory outputs.
- Training caches and temporary artifacts.
- `.env`, API keys, tokens and other secrets.

Security requirements for the production image:

- Pinned and maintained base image.
- Non-root runtime user.
- Least privilege and restricted writable paths.
- Safe temporary storage and upload limits.
- Health check.
- No secret baked into an image layer.
- Dependency and image vulnerability review.

**Compatibility gate:** the existing Dockerfile builds the URL ML dataset/model during image build. Preserve this behavior until a separate reviewed change proves that a replacement is safe. PE model distribution must not break URL startup or inference.

Do not publish `latest` until tests, artifact validation, Docker startup/integration checks and vulnerability review pass and publication is explicitly approved.

## 8. Security and privacy requirements

These requirements apply to every contribution:

- Never execute uploaded PE files.
- Never use `subprocess`, shell commands or executable loaders on uploaded binaries.
- Validate type, size and structure; never trust extension alone.
- Generate server-side filenames and prevent path traversal.
- Guarantee temporary-file cleanup.
- Treat extracted metadata as untrusted output.
- Keep secrets in environment variables or approved secret stores.
- Never commit `.env`, credentials, malware samples or restricted data.
- Do not upload user files automatically to VirusTotal or another external provider.
- If VirusTotal file reputation is integrated for PE, query by SHA-256 only unless the user explicitly authorizes a different operation.
- Explain external data sharing and provider limitations to users.
- Do not expose stack traces or internal paths to clients.

## 9. Reports and user experience

The final PE analysis experience should provide an HTML result and a downloadable PDF report using one normalized analysis payload.

The report should include, where available:

- Original filename as display-only metadata, size and timestamp.
- SHA-256 and compatibility hashes where used.
- PE architecture, headers, sections, imports and extracted features.
- Schema version and model versions.
- Separate status and output for every model.
- Clear distinction between supervised prediction, unsupervised cluster/anomaly signal, HMM sequence result and static heuristic.
- Optional hash reputation result and its source.
- Final assessment with evidence and limitations.
- Parser/model/provider errors and unavailable components.
- A disclaimer that static analysis and ML are decision-support tools, not proof of benignness or maliciousness.

The report must support French, English and Arabic. Arabic shaping and right-to-left layout must be tested. Do not mark multilingual PDF support complete until rendering is verified, not merely translated.

## 10. Team ownership and deliverables

| Contributor | Primary responsibility | Required completion package |
|---|---|---|
| Elheyan | Decision Tree (M1) | Implementation, reproducible training, held-out evaluation, overfitting controls, tests, artifact/manifest and documentation |
| Bilal | Random Forest (M2) | Implementation, reproducible training, evaluation, feature importance, complexity/latency analysis, tests, artifact/manifest and documentation |
| Haytam | K-Means (M3) | Implementation, preprocessing/scaling, clustering evaluation, correct anomaly semantics, tests, artifact/manifest and documentation |
| Salmane | HMM feasibility (D5/M4) | Sequence-data research, provenance/label assessment, ordered import sequence work, feasibility report, and implementation only if the data gate passes |

Shared tasks (feature extraction, dataset preparation, model contract, CI, integration, reporting, Docker and regression tests) require one accountable owner and a reviewer to be agreed by the team in Jira. Do not silently assign every shared task to one model owner.

### Minimum deliverables for every model owner

- Production Python implementation, separate from notebook experiments.
- Command-line training script.
- Reproducible evaluation script/report.
- Unit and adapter contract tests.
- Versioned artifact and manifest, only if the model is validated.
- Documentation: data, license, features, parameters, commands, metrics, limitations and known failure modes.
- Focused Pull Request linked to the Jira Story.

## 11. GitHub collaboration contract

Branches:

- `main`: stable release branch.
- `develop`: integration branch.
- `feature/<story-id>-<short-name>`: feature development.
- `fix/<story-id>-<short-name>`: bug fixes.
- `docs/<short-name>`: documentation.

Workflow:

1. Read the Jira Story and acceptance criteria.
2. Update local `develop` using fast-forward only.
3. Create a focused branch.
4. Implement only the agreed scope.
5. Run targeted tests and the relevant regression suite.
6. Open a Pull Request targeting `develop`.
7. Obtain review from another contributor.
8. Fix review findings and verify CI.
9. Merge only according to repository protections and team approval.

Never push directly to `main`, force-push shared branches, overwrite another contributor's work or merge/release without authorization.

Each PR must state its Jira key, purpose, changed paths, tests actually executed and results, security impact, compatibility impact, limitations and reviewer notes.

## 12. Jira and Scrum contract

Jira project: `LL` on `https://alhyanem8.atlassian.net`. Target Scrum board: `2`. Verify the live tenant, project, board and issue state before any write.

Proposed epics:

1. PE Data & Feature Extraction.
2. PE Machine Learning Models.
3. Flask & Product Integration.
4. Quality & Regression.
5. Security & DevSecOps.
6. Documentation & Collaboration.

Proposed workflow: To Do → In Progress → In Review → Testing → Done.

A Story is Done only when its acceptance criteria and Definition of Done are met. Sprint dates, capacity, estimates, owners and assignments must be confirmed by the team; never invent them.

Use `baklog_ai.md` as the backlog reconciliation/creation procedure and `sprint1_ai.md` as the Sprint 1 creation procedure. These are AI execution instructions, not proof that Jira issues or sprints already exist. The AI must inspect live Jira, detect duplicates, present a preview and wait for explicit approval before creating or changing records.

## 13. Definition of Ready

A task can enter a sprint only when:

- The goal and acceptance criteria are clear and testable.
- Dependencies and risks are identified.
- One accountable owner and reviewer are agreed.
- The team accepts the estimate.
- Required data, licenses, schema and interfaces are understood.
- The task fits actual sprint capacity.
- The task does not rely on an unverified assumption about another module.

## 14. Definition of Done

A task is complete only when all applicable items are satisfied:

- [ ] Implementation meets every acceptance criterion.
- [ ] Code follows the repository's Python and architecture conventions.
- [ ] Unit and integration tests cover success and failure paths.
- [ ] Relevant URL/PDF regression tests pass for cross-cutting changes.
- [ ] Security checks are addressed, especially for uploads, parsing and artifacts.
- [ ] No malware sample, secret, restricted dataset or training cache was committed.
- [ ] Documentation and known limitations are updated.
- [ ] CI results are green and linked or recorded accurately.
- [ ] A contributor other than the author reviewed and approved the PR.
- [ ] PR is merged into `develop` according to project rules.
- [ ] Jira Story links to the PR/commit and records actual evidence.

A pushed commit, a completed checklist without evidence, or a notebook with training accuracy is not sufficient to mark a task Done.

## 15. Definition of Done for each model

A model is considered **implemented and evaluated** only when:

- Its training data and license are documented.
- Data cleaning, duplicate handling, split and seed are reproducible.
- Its preprocessing matches `pe-chapter04-v1` or a documented new schema.
- Evaluation uses held-out data and appropriate metrics.
- Failure modes and limitations are documented.
- Its adapter passes contract tests.
- Its artifact and manifest pass integrity/schema validation.
- A reviewer has approved the implementation and evaluation.

A model is **production-ready** only after the artifact is included in an approved versioned release, loaded successfully in the target runtime, tested in the Flask pipeline and validated in the Docker image.

HMM cannot pass these criteria without suitable sequential data. K-Means cannot be described as a supervised malware classifier.

## 16. Definition of Done for the complete product / release candidate

The project may be declared release-candidate complete only when all of the following are demonstrated:

### Product behavior
- [ ] URL analysis works as before.
- [ ] PDF analysis works as before.
- [ ] PE upload, validation, static extraction and response work for valid files.
- [ ] Invalid, malformed, unsupported and oversized files fail safely.
- [ ] Temporary files are removed on every path.
- [ ] Every model reports truthful availability and output semantics.
- [ ] No missing model is silently treated as benign.
- [ ] HTML and PDF reporting meet the approved scope and multilingual rendering is verified.

### ML quality
- [ ] Dataset provenance and redistribution conditions are reviewed.
- [ ] Leakage and duplicate handling are documented.
- [ ] Supervised models have held-out metrics and error analysis.
- [ ] K-Means has appropriate clustering evaluation.
- [ ] HMM is either independently validated on suitable sequence data or explicitly unavailable/experimental.
- [ ] Model artifacts and manifests are validated and versioned.

### Quality and security
- [ ] Unit, integration, malformed-file, upload-limit and cleanup tests pass.
- [ ] URL/PDF regression tests pass.
- [ ] CI checks pass on the release candidate commit.
- [ ] Static PE analysis is confirmed; no binary execution path exists.
- [ ] No secrets, samples, restricted datasets or caches are in Git or the image.
- [ ] Dependency and Docker vulnerability findings are reviewed.

### Deployment
- [ ] Exact model release tag and SHA-256 are pinned.
- [ ] Docker image builds from the reviewed commit.
- [ ] Container startup and health check pass.
- [ ] Runtime uses a non-root account and least privilege.
- [ ] URL model generation and behavior are preserved.
- [ ] Versioned image publication is approved.
- [ ] `latest` is updated only after explicit approval.

### Handover
- [ ] README and architecture docs match the actual implementation.
- [ ] Training and evaluation commands are reproducible.
- [ ] Setup, configuration, API limitations and known issues are documented.
- [ ] Jira backlog and completed stories link to merged PRs and evidence.
- [ ] A reproducible demonstration has been performed.

## 17. Current status snapshot — do not confuse with final scope

The following is a baseline observed in the repository when this contract was prepared. Re-check the branch and CI before relying on it:

| Area | Observed state | Not yet proven by this status |
|---|---|---|
| URL analysis | Existing implementation in place | New PE changes must still pass regression tests |
| PDF analysis | Existing static analysis and report flow in place | Full regression under every deployment environment |
| PE upload | Flask blueprint and `POST /analyze/pe` route present | Full production hardening and user-facing report |
| PE extraction | Versioned eight-feature schema and static extraction components present | Validation against a broad, representative corpus |
| Model adapters | Four adapter/registry architecture present | Real validated trained artifacts |
| Decision Tree / Random Forest / K-Means | Marked not trained until validated artifacts exist | Production predictions |
| HMM | Unavailable pending sequential data | Meaningful HMM detection |
| PE report | Normalized JSON analysis response present | Final HTML/PDF report and verified FR/EN/AR rendering |
| GitHub Release | Downloader/manifest workflow prepared | A reviewed model release and pinned lock values |
| Docker PE integration | Not complete while lock values are UNSET | PE artifact bundled in production image |
| Docker publication | Existing image workflow/documentation exists | New validated build, scan and publication |
| Jira | Planning documents exist | Live issues/sprints unless independently verified |

The status table is intentionally conservative. Update it only with evidence from the current code, tests, CI, release assets and deployment.

## 18. Main reference documents

- `README.md`: product overview, user setup and existing features.
- `CONTRIBUTING.md`: contributor workflow and task-specific deliverables.
- `PRODUCT_BACKLOG.md`: product-level backlog summary.
- `setup/jira/PRODUCT_BACKLOG.md`: detailed Jira-ready Stories and acceptance criteria.
- `setup/jira/SPRINT_PLAN.md`: proposed sprint plan.
- `sprint1_ai.md`: controlled AI procedure for Sprint 1.
- `baklog_ai.md`: controlled AI procedure for backlog reconciliation/creation.
- `docs/PE_ANALYSIS_ARCHITECTURE.md`: PE design, schema and runtime architecture.
- `docs/PE_ML_DOCKER_INTEGRATION.md`: model release and Docker artifact workflow.
- `references/Chapter04/`: original Packt educational references and attribution.

## 19. Change control

This contract evolves with the repository. Any change to the feature schema, model result semantics, PE upload security, artifact format, global verdict policy, Docker release process or URL/PDF behavior requires:

1. A focused proposal and impact analysis.
2. Review by affected contributors.
3. Updated implementation and tests.
4. Updated documentation and Jira acceptance criteria.
5. A reviewed Pull Request into `develop`.

No contributor may unilaterally change a shared contract and expect the other modules to adapt silently.

---

**Final principle:** Legit-Lab is complete when the integrated product is demonstrably safe, reproducible, tested, documented and deployable—not merely when the four algorithms have been coded.

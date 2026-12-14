# Windows PE Analysis Architecture

## Status

This document defines the integration contract and implementation sequence for the Windows PE module. It does not claim that any PE model is trained or available.

Target branch: `feature/pe-analysis-application` (stacked on `feature/pe-artifact-release`).

## Scope

Add a dedicated `.exe` / `.dll` analysis flow alongside the existing PDF and URL flows. Preserve the existing Flask routes, URL model generation, PDF analysis behavior, translations, and API integrations.

The PE pipeline is strictly static. Uploaded files must never be executed, loaded as native code, passed to a shell, or opened with execution-oriented APIs.

## Runtime pipeline

1. Validate the upload size, extension, DOS `MZ` signature, PE signature and parseability.
2. Store the upload under a generated temporary filename, outside any user-controlled path.
3. Calculate SHA-256 (primary identifier), SHA-1 and MD5 (compatibility/reference only) incrementally.
4. Extract PE metadata and the versioned feature vector using a pinned parser.
5. Extract an ordered import-symbol sequence for a future HMM adapter.
6. Invoke each model adapter that has a validated, compatible artifact.
7. Aggregate only semantically compatible evidence. Preserve each model's raw result and availability status.
8. Query VirusTotal by SHA-256 only; do not upload the sample automatically.
9. Render the HTML report and provide a separately generated downloadable PDF report.
10. Remove temporary files in a `finally` block, including on parser, model, API or rendering errors.

The upload limit should initially follow the existing 20 MiB Flask limit unless a later security review changes it. Add request rate limiting before exposing the endpoint publicly.

## Feature schema v1

The initial supervised schema follows the eight Chapter 04 dataset columns. The label is `legitimate` (1 = legitimate, 0 = malicious).

| Order | Feature |
|---:|---|
| 1 | `AddressOfEntryPoint` |
| 2 | `MajorLinkerVersion` |
| 3 | `MajorImageVersion` |
| 4 | `MajorOperatingSystemVersion` |
| 5 | `DllCharacteristics` |
| 6 | `SizeOfStackReserve` |
| 7 | `NumberOfSections` |
| 8 | `ResourceSize` |

The extractor and training pipeline must use the same names, order, types, transformations and missing-value policy. Do not silently fill missing or unparseable fields with arbitrary values. Reject incompatible schemas and record the schema version in every model manifest.

Before implementing extraction/training, inspect the original dataset and Chapter 04 source code, confirm the exact feature definitions and units, check missing values and labels, and verify the applicable license/redistribution terms. The original dataset must not be assumed to be included in the runtime image.

## Model adapter contract

Each adapter implements the shared interface:

```python
class PEModel:
    def load(self, model_dir):
        ...

    def predict(self, features, import_sequence=None):
        ...
```

Each result must identify the model, status, schema version, prediction semantics, optional score/probabilities, and diagnostic details. A model that is absent, untrained, incompatible or failed to load must report an explicit unavailable/error status; it must never fabricate a prediction.

### Model semantics

- Decision Tree: supervised classification; report class and calibrated probability only if the model supports a meaningful probability estimate. Control overfitting during training.
- Random Forest: supervised classification; report class, probabilities when valid, feature importance and inference metadata.
- K-Means: unsupervised cluster assignment and distance/anomaly signal. Never label a cluster ID or distance as a malware probability.
- HMM: sequential model over ordered import observations. It remains unavailable until a labelled, suitable sequence corpus exists and the trained model is evaluated independently. The tabular Chapter 04 CSV is not sequence data.

Do not force a majority vote across incompatible outputs. In particular, keep HMM likelihood comparisons and K-Means anomaly signals separate from supervised class probabilities unless a documented, evaluated calibration/aggregation method is introduced.

## Artifact policy

- Training datasets, notebooks, malware samples and training caches stay outside the production image.
- Only reviewed, versioned model artifacts, preprocessors and manifests may be packaged into the runtime image.
- PE model bundles are distributed through versioned GitHub Releases; the exact release tag, asset name and SHA-256 are pinned in `docker/pe-models.lock`.
- The release manifest records model name/version, algorithm/output semantics, artifact checksum, feature schema version, training dataset provenance, dependency versions, label mapping, training timestamp and evaluation metrics.
- Validate the release archive and every ready artifact checksum before deserializing any model. The validator must not call `joblib.load`.
- See [PE ML Artifact Distribution and Docker Integration](../deployment/PE_ML_DOCKER_INTEGRATION.md) for the release and build workflow.
- Never train during Flask startup, upload handling or inference.
- Keep URL model generation unchanged until it is separately reviewed and migrated.

## Upload and parser security

- Allow only `.exe` and `.dll` extensions, but never trust the extension alone.
- Validate `MZ`, PE signature and parser structure.
- Use generated temporary names; never join a user-supplied filename into a filesystem path.
- Enforce the request size limit and a bounded analysis timeout.
- Catch malformed-file and parser exceptions without exposing stack traces.
- Do not execute, emulate, dynamically load or invoke uploaded binaries.
- Always clean up temporary files in `finally`.
- Treat strings, imports, section names and metadata extracted from the sample as untrusted data; escape them in HTML and PDF output.

## Report contents

The HTML and PDF reports should share one normalized analysis payload and include:

- Original filename (display only), file size, analysis timestamp and PE type/architecture.
- SHA-256, SHA-1 and MD5.
- PE headers, section metadata, imports and suspicious static indicators.
- One clearly labelled result/status per model, with model-specific semantics.
- VirusTotal hash lookup status and detection counts when available.
- Final assessment with transparent evidence and explicit limitations.
- Parser/model/API errors and unavailable modules.
- Disclaimer that static ML analysis is decision support, not proof of benignness or maliciousness.

The PDF generator must be independent of the existing HTML report and must not alter current URL/PDF routes. Ensure FR/EN/AR rendering, including Arabic fonts and right-to-left layout, is tested before release.

## Integration points

- Static extraction and model adapters: `app/ml/pe/`.
- Shared contracts and schema: `app/ml/pe/`.
- Orchestration: `app/services/pe_analysis_service.py`.
- Flask endpoint: `app/routes/pe.py`, registered as a blueprint by `app/app.py` at `POST /analyze/pe`.
- Existing URL/PDF route handlers remain in `app/app.py` for now to avoid a risky routing refactor; moving them into separate blueprints is a later, regression-tested cleanup.
- New upload tab/form: `app/templates/index.html`.
- PE report section: `app/templates/report.html` or a dedicated PE template.
- Translations: `app/i18n.py`.
- Hash lookup: reuse/refactor `api_clients.virustotal_file` only after verifying it uses the already computed SHA-256 without re-reading the file unnecessarily.
- PDF report generation: dedicated report module and dependency, with tests.

## Implementation order

1. Inspect the original Chapter 04 dataset, extractor, notebooks and licensing.
2. Finalize the feature schema and extraction tests.
3. Implement upload validation, hashing and static extraction.
4. Define adapters, artifact manifests and registry behavior.
5. Train/evaluate each contributor's model independently; do not mark unavailable models as implemented.
6. Integrate the Flask route and interface without modifying existing URL/PDF behavior.
7. Add normalized HTML/PDF reporting and translations.
8. Add regression, malformed PE, upload-limit, artifact and Docker tests.
9. Build and scan the Docker image only after tests pass.

## Acceptance criteria

- Existing URL and PDF routes remain behaviorally unchanged.
- Invalid, malformed and oversized uploads fail safely.
- No uploaded binary is executed.
- Temporary files are removed on every exit path.
- Hashes and metadata are deterministic for the same input.
- Each model reports a truthful availability state and its correct output semantics.
- No training occurs at runtime.
- The report exposes evidence, model limitations and missing modules.
- The production image contains no datasets, malware samples, notebooks, training caches or secrets.

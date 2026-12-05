# PE ML Artifact Distribution and Docker Integration

## Status

This document defines the selected distribution workflow for PE model artifacts.

- Source code is versioned in Git.
- Trained PE model bundles are distributed through GitHub Releases.
- Docker images contain the exact PE model bundle pinned at build time.
- No model bundle or production image is published by this change.
- The current URL model generation and PDF analysis paths remain unchanged.

## 1. Release and versioning strategy

Application releases and PE model bundle releases are independent.

Example:

| Component | Version |
|---|---|
| Legit-Lab application | \`v1.2.0\` |
| PE model bundle | \`pe-models-v1.0.0\` |
| Docker image | \`elouzi09/legit-lab:1.2.0\` |

A Docker build must never resolve a floating release such as "latest". The exact release tag, asset filename and SHA-256 are pinned in \`docker/pe-models.lock\`.

The lock file intentionally contains \`UNSET\` placeholders until a reviewed model bundle has actually been published. The downloader must fail closed while these placeholders remain.

## 2. Release asset format

A GitHub Release uses the tag \`pe-models-vX.Y.Z\` and contains:

- \`pe-models-vX.Y.Z.tar.gz\`
- \`pe-models-vX.Y.Z.tar.gz.sha256\` (human-readable checksum record)
- \`manifest.json\` (optional convenience copy; the archive manifest is authoritative)

The archive contains one top-level directory:

\`\`\`text
pe-models-v1.0.0/
├── manifest.json
└── models/
    ├── decision_tree/
    │   ├── model.joblib
    │   └── preprocessor.joblib       # optional
    ├── random_forest/
    │   ├── model.joblib
    │   └── preprocessor.joblib       # optional
    ├── kmeans/
    │   ├── model.joblib
    │   └── preprocessor.joblib       # optional
    └── hmm/
        └── model.joblib              # only when validated
\`\`\`

The bundle must contain an entry for all four models. A model that is not validated must be explicitly marked \`unavailable\` or \`not_trained\`; it must not contain a fabricated model artifact. HMM remains unavailable until an appropriate labelled sequence dataset and independent evaluation exist.

## 3. Manifest contract

The archive root contains \`manifest.json\`. The initial manifest contract is:

\`\`\`json
{
  "manifest_version": 1,
  "bundle_version": "1.0.0",
  "feature_schema_version": "pe-chapter04-v1",
  "python_version": "3.12",
  "created_at": "2026-12-05T00:00:00Z",
  "models": {
    "decision_tree": {
      "status": "ready",
      "model_version": "1.0.0",
      "algorithm": "DecisionTreeClassifier",
      "output_semantics": "supervised_binary_classification",
      "artifact": "models/decision_tree/model.joblib",
      "sha256": "<64-hex-character-digest>",
      "training": {
        "dataset": "MalwareArtifacts.csv",
        "dataset_provenance": "Packt Chapter 04; redistribution review recorded separately",
        "trained_at": "2026-12-05T00:00:00Z"
      },
      "evaluation": {
        "protocol": "deduplicated stratified holdout; fixed random seed",
        "metrics": {
          "precision_macro": 0.0,
          "recall_macro": 0.0,
          "f1_macro": 0.0,
          "accuracy": 0.0
        }
      }
    },
    "random_forest": {
      "status": "not_trained",
      "reason": "Contribution not yet validated"
    },
    "kmeans": {
      "status": "not_trained",
      "reason": "Contribution not yet validated"
    },
    "hmm": {
      "status": "unavailable",
      "reason": "No validated labelled sequential dataset"
    }
  }
}
\`\`\`

The numeric metrics above are placeholders for the specification only, not measured results. Never publish them as actual evaluation results.

For each model marked \`ready\`, the manifest must include:

- Model version and algorithm.
- Output semantics (classification, clustering/anomaly signal, or sequence likelihood).
- Relative artifact path and SHA-256.
- Dataset name and provenance.
- Training timestamp.
- Evaluation protocol and model-appropriate metrics.
- Preprocessor path and SHA-256 when a separate preprocessor is required.

The manifest must use \`pe-chapter04-v1\` for the current eight-feature tabular schema. A sequential HMM input contract must be documented separately; do not pretend that the tabular feature vector is a sequence.

## 4. Artifact trust and loading policy

Serialized \`joblib\` files can execute code during deserialization. Therefore:

1. Only publish artifacts produced by reviewed project workflows and trusted contributors.
2. Verify the release asset SHA-256 against the independently reviewed value in \`docker/pe-models.lock\`.
3. Validate the manifest schema, feature schema version, paths and per-file SHA-256 values before loading any serialized artifact.
4. Reject absolute paths, path traversal, symlinks and special files in release archives.
5. Do not accept artifacts uploaded by users or downloaded from arbitrary URLs.
6. Pin compatible Python and dependency versions.
7. Treat the checksum as an integrity control, not proof of publisher identity. Protect release permissions and tags; add artifact attestations/signatures as a later hardening step.

The current \`artifact_loader.py\` verifies metadata and hashes only. It deliberately does not call \`joblib.load\`. The model registry will deserialize artifacts only after this validation and only from the trusted bundle directory.

## 5. Local and CI download workflow

1. Read \`docker/pe-models.lock\`.
2. Refuse unset values.
3. Download the exact asset from the exact GitHub Release tag.
4. Enforce download and unpacked-size limits.
5. Verify the archive SHA-256 before extraction.
6. Reject unsafe archive entries and extract into a temporary directory.
7. Validate \`manifest.json\` and every ready model artifact checksum.
8. Copy the validated bundle to \`docker/pe-artifacts/\`.
9. Build the Docker image from that staged directory.

Run locally after a release has been approved and the lock file updated:

\`\`\`bash
python scripts/fetch_pe_models.py
python -m app.ml.pe.artifact_loader --bundle-dir docker/pe-artifacts
\`\`\`

The downloader refuses to overwrite an existing staging directory. Remove it deliberately before fetching another version.

## 6. Docker build integration

The current application Dockerfile is not changed by the artifact-contract foundation. The existing URL model generation in the Docker build and entrypoint must remain intact.

Once a real PE release exists, a separate reviewed change will:

- Stage the pinned bundle before \`docker build\`.
- Copy \`docker/pe-artifacts/\` into the runtime image.
- Validate the bundle during build or startup before model loading.
- Keep training datasets, notebooks, malware samples and training caches out of the image.
- Keep secrets out of Docker build arguments and image layers.
- Preserve the existing Flask URL/PDF behavior and URL model generation.

The staged \`docker/pe-artifacts/\` directory is intentionally Git-ignored but must remain inside the Docker build context. Do not add it to \`.dockerignore\`.

A development build may omit the PE bundle while PE models are unavailable. A production image that advertises PE inference must contain a validated bundle and must fail its release gate if the bundle is missing or invalid.

## 7. GitHub Actions responsibilities

Recommended separation:

| Workflow | Trigger | Permission |
|---|---|---|
| PE artifact contract tests | Pull request / push | \`contents: read\` |
| Publish PE model bundle | Manual, after review | Minimal release-write permission |
| Build and publish application image | Approved application release | Read release asset; Docker Hub credentials only in protected secrets |

The current \`.github/workflows/pe-artifact-contract.yml\` only runs unit tests and syntax validation. It does not publish a release, download models, build Docker, or push an image.

A future publication workflow must use protected environments/approvals and immutable version tags. Updating Docker Hub \`latest\` requires explicit release approval.

## 8. Contributor hand-off contract

Each model contributor supplies:

- Training and evaluation scripts.
- Tests and documentation.
- Serialized model and any required preprocessor.
- Model-specific manifest entry.
- SHA-256 digest.
- Dataset provenance and license/redistribution review.
- Evaluation protocol and appropriate held-out metrics.
- Dependency versions and model limitations.

The integration reviewer verifies the adapter contract and artifact format before including a model in a bundle. Do not require all models to be ready in order to represent their current state honestly; unavailable entries must remain explicit.

## 9. Validation gates

Before publishing a PE model release:

- [ ] All included model contributions reviewed and tested.
- [ ] Dataset provenance and redistribution terms reviewed.
- [ ] Train/test leakage and duplicates addressed.
- [ ] Model-specific metrics generated on held-out data.
- [ ] Feature schema and preprocessing compatibility verified.
- [ ] HMM sequence data suitability demonstrated before marking HMM ready.
- [ ] Manifest validated.
- [ ] Every artifact and preprocessor checksum verified.
- [ ] Archive path traversal, symlink and size protections tested.
- [ ] Release tag and asset names are immutable and versioned.
- [ ] Release publication explicitly approved.

Before publishing a Docker image:

- [ ] Exact model release pinned in the lock file.
- [ ] Asset checksum verified before extraction.
- [ ] Bundle validation passes.
- [ ] Existing URL model generation preserved.
- [ ] URL and PDF regression tests pass.
- [ ] PE parser, upload and model tests pass.
- [ ] Docker startup and health check pass.
- [ ] No datasets, malware samples, caches or secrets in image.
- [ ] Image vulnerability scan reviewed.
- [ ] Versioned image publication approved before updating \`latest\`.

## 10. Current implementation status

Implemented on \`feature/pe-artifact-release\`:

- Manifest structure validation.
- Artifact path and SHA-256 validation.
- Explicit states for ready, not-trained and unavailable models.
- Pinned release lock file (intentionally unset).
- Safe GitHub Release archive downloader.
- Unit tests for manifest and checksum validation.
- CI workflow for the artifact contract.

Not implemented yet:

- Real trained model artifacts or a published GitHub Release.
- Model-specific adapters and central model registry.
- Dockerfile integration of the downloaded bundle.
- Automated model-bundle publication.
- Docker Hub publication workflow.

These are intentionally separate follow-up steps, because no validated model bundle currently exists.

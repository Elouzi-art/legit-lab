# PE ML Artifact Distribution and Docker Integration

## Status

- Source code is versioned in Git.
- Trained PE model bundles are distributed through versioned GitHub Releases.
- Docker images will contain the exact PE model bundle pinned at build time.
- No model bundle or production image has been published.
- Existing URL model generation and PDF analysis remain in place.
- The PE application foundation now includes static feature extraction, four adapter classes, a registry, a service, a Flask blueprint and training entry points.
- The current local manifest honestly marks Decision Tree, Random Forest and K-Means as not trained, and HMM unavailable.
- The Dockerfile runs gunicorn as a non-root user and copies a verified bundle from `docker/pe-artifacts/` only if one has been staged; no reviewed release exists yet, so images currently report PE models as `not_trained`/`unavailable`.

## 1. Release and versioning strategy

Application releases and PE model bundle releases are independent.

| Component | Example |
|---|---|
| Legit-Lab application | `v1.2.0` |
| PE model bundle | `pe-models-v1.0.0` |
| Docker image | `elouzi09/legit-lab:1.2.0` |

A Docker build must never resolve a floating release such as `latest`. The exact release tag, asset filename and SHA-256 are pinned in `docker/pe-models.lock`. The lock intentionally contains `UNSET` placeholders until a reviewed model bundle exists.

## 2. Release asset format

A GitHub Release uses a tag `pe-models-vX.Y.Z` and contains an archive plus a SHA-256 record. The archive root contains `manifest.json` and `models/{decision_tree,random_forest,kmeans,hmm}/`. Each ready model entry references its artifact and checksum. Untrained models have no dummy `model.joblib`.

The bundle must contain entries for all four models. HMM remains unavailable until suitable labelled sequential data and independent evaluation exist. The tabular Chapter 04 CSV is not sequence data.

## 3. Manifest contract

A ready model entry requires model version, algorithm, output semantics, relative artifact path, SHA-256, dataset provenance, training timestamp, evaluation protocol and measured metrics. Preprocessor artifacts also require checksums. The current local manifest at `app/ml/pe/artifacts/manifest.json` marks all models unavailable/not trained and is used for development only.

Never publish placeholder metrics as measured results. The archive manifest is authoritative.

## 4. Artifact trust and loading policy

Serialized `joblib` files can execute code during deserialization. Therefore:

1. Only publish artifacts produced by reviewed project workflows and trusted contributors.
2. Verify the release asset SHA-256 against the independently reviewed value in `docker/pe-models.lock`.
3. Validate manifest schema, feature schema version, paths and per-file SHA-256 values before deserialization.
4. Reject absolute paths, traversal, symlinks and special files in release archives.
5. Never accept artifacts uploaded by users or downloaded from arbitrary URLs.
6. Pin compatible Python and dependency versions.
7. Treat checksums as integrity controls, not proof of publisher identity.

`artifact_loader.py` verifies metadata and hashes only; it never calls `joblib.load`. The registry deserializes only after validation, from the trusted pinned bundle directory. The registry also checks that manifest output semantics match the adapter contract and isolates individual adapter load failures.

## 5. Local and CI workflow

After an approved release exists and `docker/pe-models.lock` is updated:

```bash
python scripts/fetch_pe_models.py
python -m app.ml.pe.artifact_loader --bundle-dir docker/pe-artifacts
```

The downloader refuses unset lock values and refuses to overwrite an existing staging directory.

## 6. Application and Docker integration

The PE endpoint is `POST /analyze/pe`, exposed through a dedicated Flask blueprint. It accepts only `.exe` and `.dll`, enforces the configured request limit, checks the DOS signature, parses PE headers statically and deletes temporary uploads in a `finally` block. It never executes uploaded binaries.

### Current Docker behaviour (Sprint 2)

- Base image `python:3.12-slim`; runtime user `legitlab` (uid 10001); no compilers.
- The URL phishing model is still generated at **image build time**. Nothing is
  trained at container start or per request; `entrypoint.sh` only starts
  gunicorn (`app:app`, 1 worker x 4 threads by default).
- PE bundle selection: `LEGIT_LAB_PE_BUNDLE_DIR` if set (e.g. a read-only
  volume); otherwise `/opt/pe-models` if the build staged `docker/pe-artifacts/`;
  otherwise the in-repo bundle whose manifest marks all models unavailable.
  The app starts in every case; a bundle with a bad checksum yields `error`
  statuses and is never deserialized.
- Health check: `GET /healthz` (no model loading, no external calls).
- Training data, tests, docs, notebooks, `.env` and `.git` are excluded by
  `.dockerignore`.

The new `docker-compose.yml` is a local development configuration with a read-only root filesystem, bounded tmpfs mounts and `no-new-privileges`. The tmpfs mounts use uid/gid 10001 so the non-root user can write uploads and temporary PE files.

## 7. Training responsibilities and model semantics

- Decision Tree: supervised classification; control overfitting.
- Random Forest: supervised classification; report feature importance and complexity.
- K-Means: unsupervised clustering; cluster IDs and distances are not malware probabilities.
- HMM: sequence model; training is deliberately blocked until a suitable ordered sequence corpus and explicit sequence schema are reviewed.

Training scripts run offline. No training occurs during Flask startup or a user request. Supervised evaluation reports held-out metrics; K-Means uses clustering metrics. Review data duplicates, leakage, missing values, class imbalance and provenance before training.

## 8. Validation gates

Before publishing a PE model release:
- [ ] Contributions reviewed and tested.
- [ ] Dataset provenance and redistribution terms reviewed.
- [ ] Duplicates/leakage addressed and split reproducible.
- [ ] Model-specific held-out metrics generated.
- [ ] Feature/preprocessing schema compatibility verified.
- [ ] HMM sequence data suitability demonstrated.
- [ ] Manifest and artifact checksums validated.
- [ ] Archive traversal, symlink and size protections tested.
- [ ] Immutable release tag and asset names approved.

Before publishing a Docker image:
- [ ] Exact model release pinned and checksum verified.
- [ ] Existing URL model generation preserved.
- [ ] URL/PDF regression tests and PE upload/model tests pass.
- [ ] Docker startup and health check pass.
- [ ] No datasets, malware, caches or secrets in image.
- [ ] Vulnerability scan reviewed.
- [ ] Versioned image publication approved before updating `latest`.

## 9. Current implementation status

Latest verified GitHub Actions run: [PE artifact contract #35](https://github.com/Elouzi-art/legit-lab/actions/runs/47496854981) — **30 tests passed** on commit `39c9de3`. This run includes a generated minimal PE32 fixture that exercises the actual parser, extraction service, Flask upload endpoint and the no-trained-model response. It does not execute the uploaded PE.


Implemented on `feature/pe-analysis-application`:
- Versioned feature schema and shared model contract.
- Static PE feature and import extraction using `pefile`.
- Decision Tree, Random Forest, K-Means and HMM adapter classes.
- Central registry with manifest/checksum validation and output-semantics checks.
- PE analysis service and Flask `/analyze/pe` endpoint.
- Training/preparation/evaluation entry points.
- Local manifest with truthful not-trained/unavailable states.
- GitHub Release downloader and artifact contract CI.
- Initial PE tests, Flask upload integration tests, service tests, adapter JSON-serialization tests and local Docker Compose configuration.

Not implemented/validated yet:
- Real trained Decision Tree, Random Forest or K-Means artifacts.
- HMM sequence dataset, implementation and evaluation.
- HTML/PDF PE report and VirusTotal SHA-256 integration.
- Execution of the full Flask regression suite against the existing URL/PDF service integrations (current tests verify their routes remain registered and the homepage renders without invoking external services).
- Dockerfile integration of the release bundle, Docker build and image scan.
- GitHub Release or Docker Hub publication.

No model prediction should be represented as available until its artifact is reviewed, loaded and independently evaluated.

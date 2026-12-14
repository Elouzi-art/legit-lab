# Legit-Lab — URL, PDF & Windows PE Security Triage

<p align="center">
<img src="assets/legit-lab-banner.png" alt="Legit-Lab — Security Analyzer" width="100%">
</p>

<p align="center">
<strong>Fast, open-source security triage.</strong><br>
Analyze suspicious URLs, PDF documents and Windows executables (<code>.exe</code> / <code>.dll</code>) with static heuristics, machine learning, threat intelligence and optional AI reports.
</p>

<p align="center">
<a href="#quick-start-docker">Quick start</a> ·
<a href="#docker-image-with-the-pe-ml-models">Image with ML</a> ·
<a href="#pe-analysis-and-machine-learning">PE &amp; ML</a> ·
<a href="#development-setup-python-312">Dev setup</a> ·
<a href="#contributor-workflow">Contributor workflow</a> ·
<a href="docs/README.md">Documentation</a> ·
<a href="PROJECT_STATUS.md">Project status</a> ·
<a href="../../issues">Report a bug</a>
</p>

---

## What it does

| Module | Input | Analysis | Status |
|---|---|---|---|
| **URL** | a URL | lexical heuristics (IP hosts, TLDs, homographs, typosquatting), local logistic-regression model, VirusTotal / URLhaus / Safe Browsing (optional) | stable |
| **PDF** | a `.pdf` | JavaScript, auto/launch actions, embedded files, URLs, VirusTotal (optional) | stable |
| **Windows PE** | a `.exe` / `.dll` | **static** header parsing → 8 features → Decision Tree, Random Forest, K-Means | Sprint 2 — models are trained locally; no public model release yet |

Reports are available in French, English and Arabic. Core analysis works without any API key.

> **PE files are never executed.** They are parsed as data with `pefile` and deleted after the request.

## Quick start (Docker)

Requires Docker. From the repository root:

```bash
docker build -t legit-lab:sprint-2 .
docker run -d --name legit-lab -p 5000:5000 legit-lab:sprint-2
curl http://localhost:5000/healthz        # {"status":"ok"}
```

Open <http://localhost:5000>. Stop with `docker rm -f legit-lab`.

This image runs **Python 3.12**, as a non-root user (uid 10001) behind **gunicorn**. Nothing is trained when the container starts (the small URL model is generated once, at image build time). Without PE models the container still starts and `POST /analyze/pe` reports the PE models as `not_trained` and the HMM as `unavailable`.

> The older image on Docker Hub (`elouzi09/legit-lab`) predates the PE module. Build locally to get the current version.

### Optional API keys

All integrations are optional. Copy the template and fill in only what you use:

```bash
cp .env.example .env          # never commit .env
docker run -d --name legit-lab -p 5000:5000 --env-file .env legit-lab:sprint-2
```

Keys can also be entered in the web UI's **API Settings** page (kept in server memory only).

| Variable | Purpose | Default |
|---|---|---|
| `VT_API_KEY`, `GSB_API_KEY`, `URLHAUS_AUTH_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY` | threat-intel / LLM keys | unset |
| `PORT` | listening port in the container | `5000` |
| `WEB_CONCURRENCY`, `GUNICORN_THREADS`, `GUNICORN_TIMEOUT` | gunicorn workers / threads / timeout (s) | `1`, `4`, `60` |
| `FLASK_SECRET_KEY` | session secret (set it if you raise workers above 1) | random per process |
| `LEGIT_LAB_PE_BUNDLE_DIR` | directory of a verified PE model bundle (e.g. a read-only mount) | built-in "not trained" bundle |

Hardened local run with a read-only filesystem: `docker compose up --build`.

## Docker image with the PE ML models

No trained model is stored in Git (a `joblib` file can execute code when loaded, so models are never committed or accepted from users). To get an image **with** the ML models, train them locally, assemble a bundle, then build.

**Prerequisite:** the Chapter 04 dataset `references/Chapter04/datasets/MalwareArtifacts.csv` (obtain it with `references/Chapter04/download_dataset.sh`; it is not committed and never enters the image) and a Python 3.12 environment ([setup](#development-setup-python-312)).

```bash
# 1. Prepare the shared, leakage-free train/test split (seed 42)
python -m training.pe.prepare_dataset \
  --input references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/processed --seed 42

# 2. Train the three models (about a minute in total)
python -m training.pe.train_decision_tree \
  --train training/pe/processed/train.csv --test training/pe/processed/test.csv \
  --output-dir training/pe/artifacts/decision_tree

python -m training.pe.train_random_forest \
  --train training/pe/processed/train.csv --test training/pe/processed/test.csv \
  --dataset references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/artifacts/random_forest \
  --provenance "Packt Chapter 04 MalwareArtifacts.csv"

python -m training.pe.train_kmeans \
  --train training/pe/processed/train.csv --test training/pe/processed/test.csv \
  --output-dir training/pe/artifacts/kmeans --k-values 2 3 4 5 \
  --dataset references/Chapter04/datasets/MalwareArtifacts.csv \
  --provenance "Packt Chapter 04 MalwareArtifacts.csv"

# 3. Assemble and SHA-256-validate a local bundle (written to docker/pe-artifacts/, git-ignored)
python scripts/build_pe_bundle.py

# 4. Build the image: the Dockerfile copies docker/pe-artifacts/ into /opt/pe-models
docker build -t legit-lab:sprint-2-ml .
docker run -d --name legit-lab-ml -p 5000:5000 legit-lab:sprint-2-ml
```

Check that the models are loaded, using any `.exe`/`.dll` you are allowed to analyze:

```bash
curl -s -F "pe_file=@/path/to/sample.exe" http://localhost:5000/analyze/pe | python -m json.tool
```

`decision_tree`, `random_forest` and `kmeans` must report `"status": "ready"`, and `hmm` must stay `"unavailable"`.

Alternatives: mount the bundle instead of baking it in —
`docker run -v "$PWD/docker/pe-artifacts:/models/pe:ro" -e LEGIT_LAB_PE_BUNDLE_DIR=/models/pe -p 5000:5000 legit-lab:sprint-2`.

**Notes**
- Build the bundle with the **same Python version** that trained the models (3.12); the manifest rejects other versions.
- If any artifact is modified, the bundle fails its checksum, **no model is loaded**, and every model reports `error`.
- This is a *local* bundle (`0.0.0-local`). The project's planned distribution is a pinned GitHub Release `pe-models-vX.Y.Z` fetched with `scripts/fetch_pe_models.py`; no such release exists yet, so do not push an image with these models as an official one.

## PE analysis and machine learning

**Pipeline** (`POST /analyze/pe`, field `pe_file`): validate extension and `MZ` signature and size → parse headers statically → extract 8 features → validate against the shared schema → run each available model → return JSON. Temporary files are removed in all cases.

**Features** (schema `pe-chapter04-v1`): `AddressOfEntryPoint`, `MajorLinkerVersion`, `MajorImageVersion`, `MajorOperatingSystemVersion`, `DllCharacteristics`, `SizeOfStackReserve`, `NumberOfSections`, `ResourceSize`. Labels: `0` = malicious, `1` = legitimate.

**Dataset.** 137,444 rows → 32,670 after exact de-duplication → 26,137 train / 6,533 test (seeded `StratifiedGroupKFold`; identical feature vectors never straddle the split; the split reproduces bit-for-bit).

| Model | Type | Accuracy | Macro-F1 | Malware missed | False alarms |
|---|---|---|---|---|---|
| Decision Tree (depth 12) | supervised | 0.951 | 0.938 | 9.6 % | 3.1 % |
| Random Forest (100 trees) | supervised | 0.961 | 0.951 | 6.9 % | 2.8 % |
| K-Means (k = 3) | **unsupervised** | — | — | — | — |
| HMM | sequence | **unavailable** | | | |

Held-out test set, 6,533 rows (always answering "legitimate" scores 72.5 %). Random Forest ROC-AUC (malware as positive): 0.992.

**Read these results with care**
- **K-Means is not a detector.** Cluster IDs are not malware labels or probabilities. Its held-out purity (0.7246) equals the majority-class baseline and ARI/NMI are ≈ 0.09 / 0.03: the clusters do not separate malware from legitimate files. The API returns the cluster ID with `score: null` and a warning.
- **HMM stays unavailable by design.** The dataset is tabular; there is no ordered API-call/event corpus, and sequences are never fabricated.
- Metrics describe eight static header fields of one public dataset, not real-world detection. 44 groups of identical features carry conflicting labels. Exact de-duplication changes the class balance (≈ 70 % malicious raw → ≈ 27 %).
- Random Forest `score` is a malware-probability *estimate*, not calibrated. The response `verdict` is always `unknown`: model outputs are decision support, not proof.

**Model states** (per model in the JSON): `ready`, `not_trained`, `unavailable`, `error`. Training never happens at startup or during a request, and no model is ever silently replaced by another.

More detail: [architecture](docs/architecture/PE_ANALYSIS_ARCHITECTURE.md) · [Decision Tree](docs/models/PE_DECISION_TREE.md) · [Random Forest](docs/models/PE_RANDOM_FOREST.md) · [K-Means](docs/models/PE_KMEANS.md) · [HMM feasibility](docs/models/PE_HMM_FEASIBILITY.md) · [Docker & bundles](docs/deployment/PE_ML_DOCKER_INTEGRATION.md) · [dataset](docs/datasets/PE_DATASET.md).

## Development setup (Python 3.12)

The target runtime is Python 3.12. With [uv](https://docs.astral.sh/uv/):

```bash
uv venv --python 3.12 .venv && source .venv/bin/activate
uv pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                      # 171 tests
python app/app.py                        # dev server on http://localhost:5000 (local use only)
```

Without uv: `python3.12 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt -r requirements-dev.txt`.

## Project layout

The repository is organized by responsibility. The application and runtime paths remain unchanged; this is the navigation map for the existing tree.

```text
legit-lab/
├── app/                     Flask application (URL, PDF and PE)
│   ├── routes/               HTTP routes
│   ├── services/             Analysis services
│   └── ml/pe/                 PE features, adapters and model registry
├── training/pe/              Offline dataset preparation and model training
├── scripts/                  Model bundle and maintenance scripts
├── tests/                    Unit, regression and integration tests
├── references/Chapter04/     Original educational source material
├── docker/                   Model bundle pin and local bundle location
├── setup/jira/               Jira planning, sprint guides and execution notes
├── docs/
│   ├── architecture/         System architecture and technical contract
│   ├── datasets/             Dataset audit and feature-sequence notes
│   ├── models/                Decision Tree, Random Forest, K-Means and HMM
│   ├── deployment/            Docker and model-bundle integration
│   ├── reports/               Sprint and verification reports
│   ├── project-management/   Product backlog and planning references
│   └── user-guide/            Historical user guide
├── README.md                 Project entry point and quick start
├── PROJECT_STATUS.md         Verified implementation status and known issues
├── CONTRIBUTING.md           Contribution workflow
└── CODE_OF_CONDUCT.md        Community standards
```

For the full documentation map and direct links, see [Documentation index](docs/README.md). Jira planning material is indexed in [setup/jira](setup/jira/README.md).

## Security and privacy

- **PE is static only.** Extension, `MZ` signature, size and PE structure are checked; filenames are sanitized; temporary files are always removed; the upload is never executed.
- **Model loading.** `joblib` can run code on load. Models come only from the controlled bundle directory, after the manifest and every artifact's SHA-256 are verified, never from users or arbitrary URLs. Symlinks, absolute paths and `..` are rejected in bundles and archives.
- **Container.** Non-root user, no compilers, no `.env`/tests/datasets/Git history in the image, gunicorn instead of the Flask dev server, graceful SIGTERM shutdown, `/healthz` health check. `docker-compose.yml` adds a read-only filesystem and `no-new-privileges`.
- **Exposure.** There is no built-in authentication or rate limiting. Keep it on localhost or a trusted network; put authentication and HTTPS in front of it before any wider exposure.
- **Third parties.** With API keys configured, URLs, hashes or files may be sent to VirusTotal, URLhaus, Google, Gemini or DeepSeek. Do not submit confidential material without authorization.
- **Secrets.** Never commit `.env` or bake keys into an image.

## Known limitations

- The URL model is trained on a **synthetic** rule-generated dataset; treat its output as experimental.
- No PE model release is published. A request wall-clock timeout and rate limiting for `/analyze/pe` are not implemented yet.
- Image vulnerability scanning has not been done. Current verified state: see [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Roadmap

- [ ] Published, reviewed PE model release (`pe-models-vX.Y.Z`) with independent evaluation on external PE samples
- [ ] Isolated worker with a hard timeout for PE parsing; rate limiting
- [ ] HMM, only after a legal, labelled sequential dataset exists
- [ ] HTML/PDF PE report and VirusTotal lookup by SHA-256
- [ ] Documented REST API (a future item, not currently offered)
- [ ] Validated real-world URL dataset

## Contributor workflow

This section describes the recommended workflow for contributors working from a fork. The shared integration branch is `develop`; do not push feature work directly to it.

### 1. Clone the repository

If you only want to use the project:

```bash
git clone https://github.com/Elouzi-art/legit-lab.git
cd legit-lab
```

If you plan to contribute, first click **Fork** on GitHub, then clone your own fork (replace `YOUR_GITHUB_USERNAME`):

```bash
git clone https://github.com/YOUR_GITHUB_USERNAME/legit-lab.git
cd legit-lab

# Register the official repository as upstream
git remote add upstream https://github.com/Elouzi-art/legit-lab.git
git remote -v
```

### 2. Synchronize your local repository

Before starting work, retrieve the latest changes from the official `develop` branch:

```bash
git fetch upstream
git switch develop
git pull --ff-only upstream develop
git push origin develop
```

If your local clone does not have a `develop` branch yet:

```bash
git fetch upstream
git switch --track -c develop upstream/develop
git push -u origin develop
```

### 3. Create a feature branch

Create one branch per task; do not work directly on `develop`:

```bash
git switch develop
git pull --ff-only upstream develop
git switch -c feature/short-description
```

Examples: `feature/pdf-report`, `fix/url-validation`, `docs/contributor-guide`.

### 4. Install dependencies and run tests

Use Python 3.12:

```bash
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

Before committing, inspect the changes:

```bash
git status
git diff --check
git diff
```

Keep datasets, malware samples, generated model bundles, `.env`, credentials and other secrets out of Git.

### 5. Commit, push and open a pull request

```bash
git add <files-you-changed>
git commit -m "type: describe your change"
git push -u origin feature/short-description
```

Then open a Pull Request on GitHub:
- **Base repository:** `Elouzi-art/legit-lab`
- **Base branch:** `develop`
- **Head repository:** your fork
- **Compare branch:** `feature/short-description`

Describe the purpose, relevant issue, tests executed and any known limitations. Do not merge your own change unless the maintainers have authorized it.

## Docker lifecycle for contributors

Docker commands below are run from the repository root. The examples use the image name `legit-lab:development` and container name `legit-lab`.

### Build the image

```bash
docker build -t legit-lab:development .
```

### Start the container

Basic local run:

```bash
docker run -d --name legit-lab -p 5000:5000 legit-lab:development
```

Or use the hardened Compose configuration (read-only root filesystem, restricted temporary directories and `no-new-privileges`):

```bash
docker compose up -d --build
```

Open <http://localhost:5000>.

### Check status and health

```bash
docker ps
docker ps -a
docker inspect --format='{{.State.Health.Status}}' legit-lab
curl -f http://localhost:5000/healthz
```

With Compose:

```bash
docker compose ps
docker compose logs -f
```

### View logs

```bash
docker logs -f legit-lab
```

Press `Ctrl+C` to stop following the logs; this does **not** stop the container.

### Stop, restart and start again

```bash
docker stop legit-lab       # graceful stop
docker start legit-lab      # start an existing stopped container
docker restart legit-lab    # restart it
```

With Compose:

```bash
docker compose stop
docker compose start
docker compose restart
```

### Stop and remove the container

```bash
docker stop legit-lab
docker rm legit-lab
```

Or remove it directly, including when it is running:

```bash
docker rm -f legit-lab
```

With Compose, stop and remove the project containers and network:

```bash
docker compose down
```

### Rebuild after pulling code changes

A Git pull updates your source files; it does not update an image that has already been built. Rebuild and recreate the container:

```bash
git pull --ff-only upstream develop
docker compose up -d --build
```

For the basic `docker run` workflow:

```bash
docker build -t legit-lab:development .
docker rm -f legit-lab 2>/dev/null || true
docker run -d --name legit-lab -p 5000:5000 legit-lab:development
```

### Optional environment file

If you need external API integrations, create a local environment file:

```bash
cp .env.example .env
# Edit .env and add only the API keys you intend to use.
```

Compose reads `.env` when it exists. For `docker run`, pass it explicitly:

```bash
docker run -d --name legit-lab -p 5000:5000 --env-file .env legit-lab:development
```

Never commit `.env`, publish its contents, or include API keys in a Docker image.

### Clean up unused Docker resources

Inspect disk usage first:

```bash
docker system df
```

Remove only the project image when it is no longer needed:

```bash
docker image rm legit-lab:development
```

Avoid `docker system prune -a --volumes` on a shared development machine: it can remove unrelated images, containers, caches and volumes.

---

<p align="center"><strong>Built for faster security triage. Improved through open-source collaboration.</strong></p>

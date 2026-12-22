# Legit-Lab — URL, PDF & Windows PE Security Triage

<p align="center">
<img src="assets/legit-lab-banner-krimson.png" alt="Legit-Lab — Security Analyzer" width="100%">
</p>

<p align="center">
<strong>Fast, open-source security triage.</strong><br>
Analyze suspicious URLs, PDF documents and Windows executables (<code>.exe</code> / <code>.dll</code>) with static heuristics, machine learning, free threat-intelligence sources and optional AI reports.
</p>

<p align="center">
<a href="#part-1--run-the-image-5-steps">Run the image</a> ·
<a href="#part-2--build-the-image-with-the-pe-ml-models">Image with ML</a> ·
<a href="#using-the-application">Using it</a> ·
<a href="#troubleshooting">Troubleshooting</a> ·
<a href="#development-python-312">Development</a> ·
<a href="PROJECT_STATUS.md">Project status</a>
</p>

---

## What it does

| Module | Input | Analysis |
|---|---|---|
| **URL** | a URL | lexical heuristics, a local ML model, and up to 10 free reputation sources |
| **PDF** | a `.pdf` | JavaScript, auto/launch actions, embedded files and URLs, hash reputation |
| **Windows PE** | a `.exe` / `.dll` | **static** header parsing → 8 features → Decision Tree, Random Forest, K-Means, plus hash reputation |

Reports come in French, English and Arabic (right-to-left included), dark or light theme. Everything works without any API key; keys only add sources.

> **PE files are never executed.** They are parsed as data and deleted right after the request.

---

## Part 1 — Run the image (5 steps)

**You need:** [Docker](https://docs.docker.com/get-docker/) (Docker Desktop on Windows/macOS, with WSL2 on Windows), [Git](https://git-scm.com/), about 2 GB of free disk space and an internet connection for the first build. Python is **not** required to run the image.

### Step 1 — Get the code

```bash
git clone https://github.com/Elouzi-art/legit-lab.git
cd legit-lab
```

### Step 2 — Configure your keys (optional)

Skip this step to start with the keyless sources only.

```bash
cp .env.example .env
nano .env            # any editor
```

- Write `VT_API_KEY=abc123`, **not** `VT_API_KEY="abc123"`: Docker keeps the quotes as part of the key.
- Leave a line empty to skip that service. Free sign-up links are in `.env.example` and on the app's **Settings** page.
- `URLHAUS_AUTH_KEY` (abuse.ch) also unlocks MalwareBazaar and ThreatFox.
- Set `LEGIT_LAB_NONCOMMERCIAL=1` to enable OpenPhish and Shodan InternetDB. They are free **for non-commercial use only**; setting the variable is your declaration.
- Never commit `.env` (it is git-ignored) and never put keys in an image.

### Step 3 — Build the image

```bash
docker build -t legit-lab:sprint-2 .
```

The first build takes about 5–8 minutes (system updates and Python packages); later builds reuse the cache and take seconds. The result is a Python 3.12 image of about **530 MB** that runs as a non-root user behind gunicorn.

### Step 4 — Start the container

```bash
docker run -d --name legit-lab -p 5000:5000 --env-file .env legit-lab:sprint-2
```

No `.env`? Drop `--env-file .env`. Port 5000 already used? Use `-p 5001:5000` and open port 5001 instead.

### Step 5 — Check that it works

```bash
sleep 15
docker ps --filter name=legit-lab        # STATUS must show: (healthy)
curl -s http://localhost:5000/healthz    # {"status":"ok"}
docker exec legit-lab id                 # uid=10001(legitlab): not root
docker logs legit-lab --tail 5           # only gunicorn lines, no training
```

Open **<http://localhost:5000>**. You should see three tabs (PDF, URL, Windows PE) and, on the **Settings** page, the state of every reputation source.

Without a PE model bundle the PE report shows the models as `NOT TRAINED` (and the HMM as `UNAVAILABLE`, by design). To get working models, continue with Part 2.

### Stop, restart, update, remove

```bash
docker stop legit-lab && docker start legit-lab      # restart (keeps the same environment)
docker logs -f legit-lab                             # follow the logs
docker rm -f legit-lab                               # remove the container

git pull && docker build -t legit-lab:sprint-2 .     # update to the latest code
docker rm -f legit-lab && docker run -d --name legit-lab -p 5000:5000 --env-file .env legit-lab:sprint-2
```

Editing `.env` has **no effect on a running container**: remove and recreate it (last line above).

**Hardened variant** (read-only filesystem, `no-new-privileges`): `docker compose up -d --build`, then `docker compose down`.

---

## Part 2 — Build the image with the PE ML models

No trained model is stored in Git: a `joblib` file can execute code when loaded, so models are never committed and never accepted from users. You train them once on your machine, package them into a **bundle** (a folder with the models and a `manifest.json` containing a SHA-256 of every file), then build the image. At load time the app recomputes every hash and refuses the whole bundle if a single byte differs.

**You need:** Python 3.12 (see [Development](#development-python-312)) and the dataset.

### Step A — Download the dataset (once)

```bash
bash references/Chapter04/download_dataset.sh
```

It downloads `MalwareArtifacts.csv` from the Packt *Hands-On Artificial Intelligence for Cybersecurity* repository into `references/Chapter04/datasets/` and refuses to overwrite an existing file. The folder is git-ignored: **never commit the dataset**, and check its license before redistributing anything derived from it.

### Step B — Prepare the data and train (about 1–2 minutes)

```bash
source .venv/bin/activate        # the Python 3.12 environment from Development

python -m training.pe.prepare_dataset \
  --input references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/processed --seed 42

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
```

The split is seeded and reproducible. Expected held-out results (6,533 test files): Decision Tree accuracy 0.951, Random Forest 0.961. See [Machine learning](#machine-learning-what-the-numbers-mean) before quoting them.

### Step C — Package the bundle

```bash
python scripts/build_pe_bundle.py
```

It writes `docker/pe-artifacts/` (git-ignored), checks every SHA-256 with the project's own validator and refuses to overwrite an existing bundle (delete the folder deliberately to rebuild). Use the **same Python version** (3.12) that trained the models, otherwise the manifest rejects them.

### Step D — Build and run the image with the models

```bash
docker rm -f legit-lab 2>/dev/null
docker build -t legit-lab:sprint-2-ml .          # the Dockerfile copies docker/pe-artifacts/ into /opt/pe-models
docker run -d --name legit-lab-ml -p 5000:5000 --env-file .env legit-lab:sprint-2-ml
sleep 15
docker logs legit-lab-ml | head -1               # must mention: PE bundle: /opt/pe-models
```

Upload a `.exe`/`.dll` you are allowed to analyze on the **Windows PE** tab: Decision Tree, Random Forest and K-Means must show `READY`, the HMM `UNAVAILABLE`.

**Mount the bundle instead of baking it in** (same image for every bundle):

```bash
docker run -d --name legit-lab-ml -p 5000:5000 --env-file .env \
  -v "$PWD/docker/pe-artifacts:/models/pe:ro" -e LEGIT_LAB_PE_BUNDLE_DIR=/models/pe legit-lab:sprint-2
```

This is a *local* bundle (`0.0.0-local`), not a release. Do not publish an image containing it as an official one: the project's planned distribution is a reviewed GitHub Release (`pe-models-vX.Y.Z`, fetched by `scripts/fetch_pe_models.py`) that does not exist yet.

---

## Using the application

| Endpoint | Purpose |
|---|---|
| `GET /` | web interface (`?lang=fr`, `en`, `ar`) |
| `POST /analyze/url` | URL report (form field `url`) |
| `POST /analyze/pdf` | PDF report (form field `pdf_file`) |
| `POST /analyze/pe/report` | PE report as a web page (form field `pe_file`) |
| `POST /analyze/pe` | PE analysis as **JSON** (field `pe_file`) |
| `GET /settings` | API keys (kept in server memory only) and source status |
| `GET /healthz` | liveness probe for Docker and monitoring |

```bash
curl -s -F "pe_file=@/path/to/sample.exe" http://localhost:5000/analyze/pe | python -m json.tool
```

Limits and answers: only `.exe`/`.dll` (HTTP 415 otherwise), 20 MiB maximum (413), a valid `MZ` header (400 otherwise).

### Reading a PE report

- **Models** — each one reports `READY`, `NOT TRAINED`, `UNAVAILABLE` or `ERROR`. The Random Forest gauge is an *uncalibrated estimate*, not a probability you can quote.
- **Reputation** — hash lookups in free databases. Only the SHA-256 leaves the server, never the file.
- **Verdict** — the reputation verdict is separate from the models. The only "legitimate" signal is a hash that CIRCL knows as a clean file; *not found* never means safe.

### Machine learning: what the numbers mean

| Model | Type | Accuracy | Macro-F1 | Malware missed |
|---|---|---|---|---|
| Decision Tree (depth 12) | supervised | 0.951 | 0.938 | 9.6 % |
| Random Forest (100 trees) | supervised | 0.961 | 0.951 | 6.9 % |
| K-Means (k = 3) | **unsupervised** | — | — | — |
| HMM | sequence | **unavailable** | | |

- Held-out set of 6,533 files; answering "legitimate" every time scores 72.5 %.
- The models see **8 header fields of one public dataset** (`AddressOfEntryPoint`, `MajorLinkerVersion`, `MajorImageVersion`, `MajorOperatingSystemVersion`, `DllCharacteristics`, `SizeOfStackReserve`, `NumberOfSections`, `ResourceSize`). They can recognize a build toolchain rather than malicious behavior, so a CTF binary compiled with MinGW may look "malicious". These are not real-world detection rates.
- **K-Means is not a detector**: its clusters are not malware labels (purity 0.725 equals the majority-class baseline). The API returns the cluster number with no score.
- **The HMM stays unavailable by design**: it needs ordered API-call sequences and the dataset is tabular. Nothing is fabricated.
- Training never runs at startup or during a request.

Details: [architecture](docs/architecture/PE_ANALYSIS_ARCHITECTURE.md) · [Decision Tree](docs/models/PE_DECISION_TREE.md) · [Random Forest](docs/models/PE_RANDOM_FOREST.md) · [K-Means](docs/models/PE_KMEANS.md) · [HMM feasibility](docs/models/PE_HMM_FEASIBILITY.md) · [dataset](docs/datasets/PE_DATASET.md) · [Docker & bundles](docs/deployment/PE_ML_DOCKER_INTEGRATION.md).

---

## Configuration reference

All variables are optional.

| Variable | Purpose | Default |
|---|---|---|
| `VT_API_KEY`, `GSB_API_KEY`, `URLHAUS_AUTH_KEY`, `HYBRID_ANALYSIS_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY` | reputation and AI-summary keys | unset |
| `LEGIT_LAB_OFFLINE` | `1` = no third-party reputation lookup at all | unset |
| `LEGIT_LAB_NONCOMMERCIAL` | `1` = enable OpenPhish and Shodan InternetDB (non-commercial licenses) | unset |
| `LEGIT_LAB_RESOLVE_DNS` | `0` = never resolve the analyzed host's DNS (disables AbuseIPDB/InternetDB for URLs) | `1` |
| `LEGIT_LAB_PE_BUNDLE_DIR` | directory of a verified PE model bundle (e.g. a read-only mount) | built-in "not trained" bundle |
| `INTEL_TIMEOUT`, `INTEL_DEADLINE`, `LLM_TIMEOUT` | per-service, overall and AI-summary waits, in seconds | `8`, `12`, `20` |
| `GEMINI_MODEL` | Gemini model name | `gemini-flash-latest` |
| `PORT`, `WEB_CONCURRENCY`, `GUNICORN_THREADS`, `GUNICORN_TIMEOUT` | server port, workers, threads, timeout (s) | `5000`, `1`, `4`, `60` |
| `FLASK_SECRET_KEY` | session secret (set it if you raise workers above 1) | random per process |

The free sources, what is sent to each, their licenses and how the verdict is built: [docs/THREAT_INTEL_SOURCES.md](docs/architecture/THREAT_INTEL_SOURCES.md). Check which sources answer from **your** network (needs the Python environment):

```bash
python scripts/check_intel_sources.py
```

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `port is already allocated` | Port 5000 is taken. Use `-p 5001:5000` and open `localhost:5001`. |
| Container restarts or shows `exec ... no such file or directory` (Windows) | `entrypoint.sh` has Windows line endings (a clone made before `.gitattributes` existed). Re-clone, or run `git add --renormalize . && git checkout -- entrypoint.sh`, then rebuild. |
| Status stays `starting` or becomes `unhealthy` | `docker logs legit-lab`. Wait 15 s after start; check that the build finished without errors. |
| A new key in `.env` is ignored | Containers read `.env` only at creation: `docker rm -f legit-lab`, then `docker run ...` again. |
| A source says `key rejected (HTTP 401)` | The key is invalid, revoked, or still wrapped in quotes in `.env`. Regenerate it and remove the quotes. |
| A source says `unreachable` or `timeout` | The service is down or blocked by your network. The report still works without it. |
| A source says `NO KEY` or `DISABLED` | No key set, or the source is opt-in (`LEGIT_LAB_NONCOMMERCIAL`) or offline mode is on. See **Settings**. |
| PE models show `NOT TRAINED` | The image has no bundle. Follow Part 2, or mount one with `LEGIT_LAB_PE_BUNDLE_DIR`. |
| PE models show `ERROR` | The bundle failed its SHA-256 check or was built with another Python version. Delete `docker/pe-artifacts/`, rerun Steps B–C with Python 3.12. |
| The report takes a long time | The AI summary waits for Gemini (it can answer 503 when overloaded). Add a DeepSeek key as fallback, set `LLM_TIMEOUT=10`, or leave both AI keys empty for an instant template summary. |
| `mounts denied` when mounting a bundle (Docker Desktop) | The path is not shared with Docker. Use a folder under your home directory, not `/tmp`. |
| `Only .exe and .dll files are accepted` (415) / `exceeds size limit` (413) | The upload is not a PE file or is larger than 20 MiB. |

---

## Development (Python 3.12)

The target runtime is Python 3.12. With [uv](https://docs.astral.sh/uv/) (no root access needed):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh        # then reopen the terminal
uv venv --python 3.12 .venv && source .venv/bin/activate
uv pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                                    # full suite
python app/app.py                                      # dev server on http://localhost:5000 (local use only)
```

Without uv: `python3.12 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt -r requirements-dev.txt`.

**Front-end.** The CSS is precompiled; the image needs no Node.js. After editing templates or design tokens, rebuild with `cd frontend && npm ci && npm run build` and commit `app/static/css/app.css` ([docs/FRONTEND.md](docs/architecture/FRONTEND.md)).

**Continuous integration:** `CI` (compilation and `tests/pe`) runs on pull requests to `develop` and on pushes to `develop`, `feature/**` and `docs/**`; `Full tests` runs the whole suite on pushes to `main` and `develop` and on pull requests. Still run `python -m pytest -q` before pushing.

### Project layout

```
app/                Flask app and the image's /app
  routes/pe.py      PE upload: JSON API and HTML report
  ml/pe/            feature extractor, schema, adapters, registry, bundle validation
  intel/            free threat-intel providers and parallel runner
  templates/ static/ UI (Jinja, compiled CSS, bundled fonts and icons)
frontend/           CSS build tooling (not in the image)
training/pe/        offline training and evaluation (never run by the app)
scripts/            fetch_pe_models.py · build_pe_bundle.py · check_intel_sources.py
docker/             pe-models.lock (release pin) · pe-artifacts/ (local bundle, git-ignored)
tests/              PE, URL/PDF regression, UI and threat-intel tests
docs/               architecture, per-model reports, sources, front-end
```

---

## Security and privacy

- **PE is static only.** Extension, `MZ` signature, size and structure are checked; filenames are sanitized; temporary files are always removed; the upload is never executed.
- **Model loading.** `joblib` can run code on load. Models come only from the controlled bundle directory, after the manifest and every artifact's SHA-256 are verified, never from users or URLs. Symlinks, absolute paths and `..` are rejected in bundles and archives.
- **Container.** Non-root user, no compilers, no `.env`, tests, datasets or Git history in the image, gunicorn instead of the Flask dev server, graceful shutdown, health check. `docker-compose.yml` adds a read-only filesystem and `no-new-privileges`.
- **Third parties.** Only hashes, URLs, domains and public IPs are sent, never a file; private addresses are never sent and the analyzed site is never contacted. API keys travel in headers, never in URLs. Provider data is escaped before display and only `http(s)` links are rendered. `LEGIT_LAB_OFFLINE=1` disables all of it.
- **Exposure.** There is no authentication, CSRF protection or rate limiting. Keep the app on localhost or a trusted network, and put authentication and HTTPS in front of it before any wider use.
- **Secrets.** Never commit `.env`, API keys or the dataset.

## Known limitations

- The URL model is trained on a **synthetic** rule-generated dataset; treat its output as experimental.
- No PE model release is published; there is no request timeout enforced inside PE parsing; no rate limiting.
- The reputation sources were tested with simulated responses. Run `scripts/check_intel_sources.py` to confirm each one from your network; some endpoints could not be re-verified against provider documentation ([details](docs/architecture/THREAT_INTEL_SOURCES.md)).
- No image vulnerability scan has been done. Current verified state: [PROJECT_STATUS.md](PROJECT_STATUS.md).
- The older image on Docker Hub (`elouzi09/legit-lab`) predates the PE module; build from source to get the current version.

## Roadmap

- [ ] Reviewed PE model release (`pe-models-vX.Y.Z`) with evaluation on external PE samples
- [ ] Isolated worker with a hard timeout for PE parsing; rate limiting; CSRF protection
- [ ] HMM, only after a legal, labelled sequential dataset exists
- [ ] Front-end freshness check in CI
- [ ] Validated real-world URL dataset; documented REST API

## Contributing

1. Fork and create a branch from `develop`.
2. Set up Python 3.12 ([above](#development-python-312)) and run `python -m pytest -q`.
3. Keep datasets, malware samples, model files and secrets out of Git.
4. Open a pull request describing the change and how you tested it ([CONTRIBUTING.md](CONTRIBUTING.md)).

## License

See [LICENSE](LICENSE). The reference dataset and notebooks under `references/Chapter04/` come from a third party and keep their own license ([references/Chapter04/LICENSE](references/Chapter04/LICENSE)).

---

<p align="center"><strong>Built for faster security triage. Improved through open-source collaboration.</strong></p>

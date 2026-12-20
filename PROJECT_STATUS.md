# Legit-Lab — Project status

Last verified: 2026-12-14 · Branch: `feature/sprint-2-completion` · Target: `develop` · PR #15: merged into `develop` (follow-up changes: new PR)

Legend: **Implemented** = code exists · **Tested** = automated tests pass ·
**Validated** = run against the real dataset / real process · **Released** = published.

> This file did not exist before this audit. Everything below was verified in
> the working tree on 2026-12-14 under Python 3.12.3 unless marked otherwise.

## Sprint 2 summary

| Area | Implemented | Tested | Validated | Released |
|---|---|---|---|---|
| Decision Tree (M1) | yes | yes | yes (shared split, Py 3.12) | no |
| Random Forest (M2) | yes | yes | yes (shared split, Py 3.12) | no |
| K-Means (M3) | yes | yes | yes (real data; no malware signal, see below) | no |
| HMM (M4) | fail-closed adapter only | yes | n/a — unavailable by design | no |
| Model registry / bundle validation | yes | yes | yes (valid + tampered bundle served live) | no |
| PE Flask route (static only) | yes | yes | yes (live gunicorn, non-root) | no |
| URL / PDF regression | pre-existing | yes (new, 9 tests) | yes (live routes return 200) | n/a |
| Docker image | yes | yes (health, non-root, startup, PE route) | yes (built and run on Docker 29.10.2, 2026-12-14) | no |

## Machine learning (held-out test set, 6,533 rows: 1,799 malicious / 4,734 legitimate)

| Model | Accuracy | Macro-F1 | ROC-AUC | Missed malware | False alarms |
|---|---|---|---|---|---|
| Decision Tree (depth 12, 497 leaves) | 0.9510 | 0.9384 | 0.9646 (legit positive) | 9.62 % | 3.11 % |
| Random Forest (100 trees) | 0.9608 | 0.9510 | 0.9916 (malware positive) | 6.89 % | 2.79 % |

- Both use the same grouped split (identical feature vectors never straddle train/test; overlap = 0). Majority-class baseline accuracy: 72.5 %.
- Random Forest retrained under Python 3.12.3 is byte-identical (same SHA-256) to the earlier Python 3.13-era artifact.
- **K-Means** (k=3 chosen on train silhouette): held-out silhouette 0.408, Calinski-Harabasz 60.1, Davies-Bouldin 1.963, purity 0.7246 (equals the majority baseline), ARI 0.087, NMI 0.035. Clusters do **not** separate malware from legitimate files. Runtime returns the cluster ID with `score=None` and a warning; it is exploratory only.
- **HMM**: stays `unavailable`. The Chapter 04 CSV is tabular; no ordered API-call/event corpus exists. No sequences were fabricated.
- All metrics describe eight static header features of one public dataset, not real-world detection performance. 44 feature-vector groups carry conflicting labels (retained, documented). Exact de-duplication changes the class balance from ~70 % malicious (raw) to ~27 %.

## Dataset (verified)

`references/Chapter04/datasets/MalwareArtifacts.csv` (SHA-256 `858a35b4…01ef`): 137,444 rows → 104,774 exact duplicates removed → 32,670 → train 26,137 / test 6,533. `StratifiedGroupKFold`, 5 folds, seed 42, no nulls. Re-running `prepare_dataset` under Python 3.12 reproduced train/test/manifest hashes exactly. Labels: 0 = malicious, 1 = legitimate. Licensing/redistribution of the CSV has not been re-reviewed in this pass; it is not committed and not in the image.

## Python 3.12 validation

Dependencies install from `requirements.txt` (Python 3.12.3); `compileall` clean; training, joblib round-trip, registry loading, Flask and gunicorn all run on 3.12. A staged 3.12 bundle (decision tree, random forest, k-means) loaded as `ready` through the live server; appending one byte to an artifact turned every model into `error` before any `joblib.load`.

## Tests (2026-12-14, Python 3.12.3)

| Command | Result |
|---|---|
| `python -m compileall -q app training tests scripts` | passed |
| `pytest -q tests/pe/` | 97 passed (initially blocked by a K-Means test syntax error, fixed) |
| `pytest -q` (full suite) | **171 passed**, 0 failed, 0 skipped |
| `git diff --check` | clean |

Not covered by automated tests: request wall-clock timeout (see Remaining issues).

## Docker

Files: `Dockerfile` (python:3.12-slim, non-root uid 10001, gunicorn, `/healthz` health check, URL model built at build time, optional pinned PE bundle), `entrypoint.sh` (no training), `.dockerignore`, `docker-compose.yml`. See README "Build and run locally".

**Status: built and run on 2026-12-14 (Docker 29.10.2, Docker Desktop).**

- `docker build --no-cache -t legit-lab:sprint-2 .` succeeded (459 s); image about 529 MB.
- Container reached `healthy`; `GET /healthz` returned `{"status":"ok"}`.
- `docker exec ... id` returned `uid=10001(legitlab)`: not root.
- Logs show only gunicorn startup; no training at start.
- `/app` contains no `.env`, tests, docs, training data or PE datasets (only the URL model files generated at build time, as before).
- `POST /analyze/pe` in the container: invalid MZ -> 400, `.txt` -> 415, missing field -> 400; homepage -> 200.
- ML image: bundle built with `scripts/build_pe_bundle.py` from models retrained under Python 3.12.16; `legit-lab:sprint-2-ml` (557 MB) loads decision_tree, random_forest and kmeans as `ready` (hmm `unavailable`) from `/opt/pe-models`. Random Forest score on the synthetic test PE matches the independent run (0.38365733...).
- Tampered bundle (1 byte appended, mounted via `LEGIT_LAB_PE_BUNDLE_DIR`): all four models report `error`, HTTP 200, no crash, no joblib load.
- `docker compose up -d --build` (read-only root filesystem, no-new-privileges): healthy, `/healthz` 200, `/analyze/pe` 200, write to `/app` refused.
- Not done: image vulnerability scan; the local bundle (`0.0.0-local`) is not a published release.

Run: `docker run -d --name legit-lab -p 5000:5000 --env-file .env legit-lab:sprint-2`.

## Remaining issues

1. Image vulnerability scan not yet done.
2. O2: no enforceable per-request wall-clock timeout for PE parsing (size, signature and cleanup are enforced and tested). Needs an isolated worker/process.
3. No PE model release exists; `docker/pe-models.lock` is `UNSET`. Models are deliberately not published or committed. A release needs approval, dataset-license review and an independent evaluation on external PE samples.
4. CI has not been run on these changes; no vulnerability scan of the image.
5. Uncommitted work: all changes (including earlier K-Means/RF work) are in the working tree, not committed or pushed.
6. The shared ZIP contained a populated `.env` (git-ignored, not tracked) and a 3.13 `.venv`; rotate those API keys if the archive was shared.
7. `/analyze/pe` has no rate limiting (architecture doc requires it before public exposure).


## UI and reputation sources (2026-12-19)

| Area | Implemented | Tested | Validated | Released |
|---|---|---|---|---|
| KrimsonTrace-style UI (all pages, FR/EN/AR, RTL, dark/light, offline assets) | yes | yes (rendering, languages, no external resources, escaping) | served with gunicorn in the dev environment; **not yet reviewed visually in a browser** | no |
| PE HTML report (`POST /analyze/pe/report`) | yes | yes | yes (real PE fixture, error cases, JSON API unchanged) | no |
| Free reputation sources (12 providers, parallel, capped wait) | yes | yes, with **simulated** responses | **no live call tested** | no |
| Docker image with the new UI | yes (assets live in `app/static`) | no | **not rebuilt yet** | no |

- Tests: full suite 212 passed (new: `tests/test_intel.py`, `tests/test_ui.py`).
- Privacy controls: `LEGIT_LAB_OFFLINE`, `LEGIT_LAB_NONCOMMERCIAL` (opt-in for OpenPhish / InternetDB), only hashes/URLs/domains/public IPs sent, provider links limited to http(s), provider data HTML-escaped.
- Image weight added: about 150 KB (CSS 22 KB, fonts 90 KB, icons 7 KB); no Python dependency added.
- Not carried over from the design mockup (no engine behind them): YARA rules, MITRE ATT&CK, "48/72 engines".

Remaining: run `python scripts/check_intel_sources.py` from the target network and fix any source that errors; ThreatFox, OTX, AbuseIPDB, urlscan.io and RDAP parsing were written from API knowledge and not re-checked against current documentation; review the UI in a browser (desktop, mobile, Arabic RTL, light theme); rebuild and re-test the Docker image; no CSRF protection on forms and no rate limiting (keep the app on a trusted network).

## Documentation organization

Documentation navigation has been consolidated without changing application or runtime files:

- `docs/architecture/`: architecture and project contract.
- `docs/datasets/`: Chapter 04 audit, dataset and static import-sequence notes.
- `docs/models/`: Decision Tree, Random Forest, K-Means and HMM notes.
- `docs/deployment/`: Docker and PE model bundle integration.
- `docs/reports/`: sprint completion report.
- `docs/project-management/`: product backlog.
- `docs/user-guide/`: retained historical installation guide.
- `setup/jira/`: Jira planning and AI execution guides; legacy Sprint 1 guide archived.

The repository root README now contains the hierarchy and links to the documentation index. This organization-only change does not imply that tests or Docker were rerun.

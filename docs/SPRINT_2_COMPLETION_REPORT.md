# Sprint 2 — Completion audit

Date: 2026-12-13  
Repository: `Elouzi-art/legit-lab`  
Integration target: `develop`  
Working branch: `feature/sprint-2-completion`  
Pull request: [#15](https://github.com/Elouzi-art/legit-lab/pull/15) (draft)

This report separates merged work, current implementation, and remaining
acceptance gates. A merged PR is not by itself proof that every Sprint 2
acceptance criterion has been met.

## Ticket status

| Ticket | Evidence | Status at this audit |
|---|---|---|
| D5 — Static import extraction | PR #9 merged; PE extraction and import-order tests/docs exist. PR #15 adds a local corpus builder with top-N vocabulary learned from train only and `<UNK>` mapping. | Implementation extended; needs CI and reviewer validation. Static import order remains non-runtime data. |
| M1 — Decision Tree | PR #12 merged; reproducible tuning, held-out metrics, tests and report exist. | Code delivered. Previous metrics are from a random split and must be regenerated on the new shared grouped split. |
| M2 — Random Forest | PR #13 merged; model, feature importance, complexity, tests and report exist. PR #15 adds grouped CV tuning, error rates, latency and artifact metadata. | Updated pipeline awaits CI and a local training run on the shared split. |
| M3 — K-Means | Existing implementation was only a fixed k=2 prototype. PR #15 adds multi-k evaluation, scaling pipeline persistence, internal/external metrics, tests and documentation. | Implementation added; CI and actual dataset run still required. |
| M4 — HMM | PR #11 merged; fail-closed adapter and feasibility documentation. | Correctly unavailable. No valid, legally reviewed labeled sequential corpus has been established. Static imports do not satisfy runtime sequence requirements. |
| O2 — PE static-only and cleanup | PR #14 merged; path, signature, size, PE structure and cleanup hardening. PR #15 adds cleanup tests for parser and unexpected analysis failures. | Partial: a hard analysis wall-clock timeout is still not implemented or verified. |

## Cross-model evaluation protocol

The previous M1 and M2 metrics were produced using different split strategies.
PR #15 centralizes preparation through seeded `StratifiedGroupKFold`, keeping
identical feature vectors in one split. Both supervised models must use the
same generated `train.csv` and `test.csv`.

The prior Decision Tree metrics are explicitly historical. Both models must be
retrained and evaluated on the same split before a direct comparison is made.
Do not compare old metrics as if they came from a common test set.

## Commands for local validation

From the repository root, with the project virtual environment activated:

```bash
python -m pytest -q \
  tests/pe/test_build_import_corpus.py \
  tests/pe/test_kmeans_training.py \
  tests/pe/test_shared_dataset_preparation.py \
  tests/pe/test_random_forest_training.py \
  tests/pe/test_flask_integration.py
```

Then, with the locally obtained Chapter 04 dataset (never commit it):

```bash
python -m training.pe.prepare_dataset \
  --input references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/processed \
  --seed 42

python -m training.pe.train_decision_tree \
  --train training/pe/processed/train.csv \
  --test training/pe/processed/test.csv \
  --output-dir training/pe/models/decision_tree

python -m training.pe.train_random_forest \
  --train training/pe/processed/train.csv \
  --test training/pe/processed/test.csv \
  --dataset references/Chapter04/datasets/MalwareArtifacts.csv \
  --output-dir training/pe/models/random_forest \
  --provenance "Packt Chapter 04 MalwareArtifacts.csv"

python -m training.pe.train_kmeans \
  --input training/pe/processed/train.csv \
  --output-dir training/pe/models/kmeans \
  --k-values 2 3 4 5
```

The outputs must remain outside Git. Replace historical M1/M2 metrics only
after inspecting the generated reports and hashes.

## Remaining blockers before Sprint 2 can be closed

1. CI must pass on PR #15 and the changes must receive cross-review.
2. M1 and M2 must be retrained on the same grouped split; update their reports
   with actual outputs.
3. M3 must be run on the real prepared dataset and its generated report
   reviewed; synthetic tests alone do not establish clustering quality.
4. O2 needs a safe, enforceable wall-clock timeout. A request-thread timeout
   that cannot stop parsing is not sufficient; use an isolated worker/process
   design and test termination/cleanup before marking this criterion complete.
5. M4 remains unavailable until a suitable sequential corpus is legally and
   scientifically validated. This is an accepted data gate, not a fabricated
   model deliverable.
6. Jira status was not updated during this audit because the connected Jira
   search service reported exhausted Rovo credits. No Jira issue was modified.

## Security invariants

- Uploaded PE files are parsed as data only and are never executed.
- No malware samples, dataset CSV, model artifacts, secrets or local training
  outputs are committed.
- URL/PDF route implementations are not modified by this Sprint 2 branch.
- No production model readiness, HMM detection performance, release or Docker
  publication is claimed.

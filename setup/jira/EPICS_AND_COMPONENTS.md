# Jira epics, components and labels

## Proposed epics

Create these epics only after checking whether equivalent epics already exist in project `LL`.

| Epic key (suggested) | Epic name | Scope |
|---|---|---|
| E1 | PE Data & Feature Extraction | PE parsing, feature schema, dataset preparation and import sequences |
| E2 | PE Machine Learning Models | Decision Tree, Random Forest, K-Means, HMM feasibility and model evaluation |
| E3 | Flask & Product Integration | PE analysis service, upload flow, UI, global verdict and report |
| E4 | Quality & Regression | Unit/integration tests, model evaluation, URL/PDF regression and CI |
| E5 | Security & DevSecOps | Static-only guarantees, safe uploads/temp files, artifact validation and Docker |
| E6 | Documentation & Collaboration | Contribution guidance, architecture, demo, Jira/GitHub traceability |

Suggested epic keys are planning labels, not actual Jira issue keys. Jira will assign real keys when epics are created.

## Proposed components

| Component | Scope |
|---|---|
| `pe-extraction` | PE parsing, metadata and import extraction |
| `pe-dataset` | Dataset preparation, labels, deduplication and splits |
| `pe-models` | Model adapters, registry and model implementations |
| `flask-integration` | Routes, services, upload UI and result presentation |
| `reporting` | PDF/HTML output and translations |
| `security` | Validation, temporary files, static analysis and threat controls |
| `testing-ci` | pytest, regression tests and GitHub Actions |
| `docker` | Runtime image and model artifact packaging |
| `documentation` | User/developer docs and project process |

## Labels

Use a small, consistent label vocabulary:

- `pe` — PE module work.
- `ml` — machine-learning work.
- `data` — dataset or feature work.
- `security` — security-sensitive work.
- `regression` — URL/PDF compatibility checks.
- `integration` — cross-module integration.
- `documentation` — documentation-only work.
- `blocked` — external dependency or unresolved blocker.
- `hmm-experimental` — HMM work not yet approved for production.
- `needs-refinement` — acceptance criteria or scope incomplete.

Avoid labels that duplicate issue type, status or priority.

## Priority convention

- **Highest / Blocker:** prevents a committed sprint goal or creates a critical security issue.
- **High:** required for the PE vertical slice or release acceptance.
- **Medium:** valuable but can be sequenced after critical dependencies.
- **Low:** optional enhancement.

Map these to the priority values actually configured in Jira; do not assume custom priority names exist.

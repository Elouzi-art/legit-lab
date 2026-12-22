# Four-sprint delivery plan

Sprint dates are intentionally unset until the team confirms a start date, timezone and contributor availability. Each sprint lasts one calendar week.

## Capacity principle

The previous planning baseline estimated 91 Story Points across four sprints. Treat these as initial estimates, not commitments. Sprint 2 is relatively dense and must be re-estimated during planning. Do not force work into a sprint to preserve an old point total.

## Sprint 1 — Foundations

**Goal:** establish a reproducible PE data pipeline, shared model contract and contribution/CI baseline.

| Story | Scope | SP | Accountable owner |
|---|---|---:|---|
| D1 | PE feature extraction | 5 | Shared owner TBD |
| D2 | Dataset inspection, cleaning and split | 5 | Shared owner TBD |
| D3 | Runtime model contract and artifact metadata | 5 | Shared owner TBD |
| Q4 | CI baseline | 3 | Shared owner TBD |
| O1 | Contribution and sample policy | 3 | Shared owner TBD |

**Exit criteria**
- [ ] Schema and extraction behavior are tested.
- [ ] Dataset provenance, label mapping, duplicate strategy and split are documented.
- [ ] All contributors agree on model contract and schema version.
- [ ] CI and contribution rules are usable by the team.

## Sprint 2 — Independent model work and safe parsing

**Goal:** build/evaluate independent model implementations and establish HMM feasibility without overstating results.

| Story | Scope | SP | Accountable owner |
|---|---|---:|---|
| D5 | Import-sequence extraction and HMM data assessment | 3 | Salmane + reviewer TBD |
| M1 | Decision Tree | 5 | Elheyan |
| M2 | Random Forest | 5 | Bilal |
| M3 | K-Means | 3 | Haytam |
| M4 | HMM feasibility/experiment (conditional) | 5 | Salmane |
| O2 | Static parsing and temp-file security | 3 | Shared owner TBD |

**Exit criteria**
- [ ] Each available model has reproducible training/evaluation, tests and docs.
- [ ] Supervised models use the shared split and report required metrics.
- [ ] K-Means is described as clustering/anomaly signal only.
- [ ] HMM has a documented data gate; absent sequence data means experimental/unavailable.
- [ ] PE parsing remains static and temporary files are safely cleaned.

## Sprint 3 — Flask vertical slice

**Goal:** deliver a working PE analysis path in the existing application and make model comparison decisions.

| Story | Scope | SP | Accountable owner |
|---|---|---:|---|
| M5 | Model comparison and decision policy | 5 | Shared owner TBD |
| I1 | Flask PE service and registry integration | 8 | Shared owner TBD |
| I2 | Secure PE upload flow | 5 | Shared owner TBD |
| Q2 | Common evaluation and comparison report | 5 | Shared owner TBD |

**Exit criteria**
- [ ] Valid PE fixture can be uploaded and analyzed statically.
- [ ] Model statuses and score semantics are explicit.
- [ ] Unavailable models do not silently create benign results.
- [ ] URL and PDF flows remain unchanged.
- [ ] Model comparison is based on held-out evaluation, not training accuracy.

## Sprint 4 — Product completion and release readiness

**Goal:** integrate results, produce a multilingual PDF report, verify regressions and validate Docker packaging.

| Story | Scope | SP | Accountable owner |
|---|---|---:|---|
| I3 | Global verdict integration | 5 | Shared owner TBD |
| I4 | Downloadable PDF report FR/EN/AR | 5 | Shared owner TBD |
| Q1 | PE end-to-end + URL/PDF regression tests | 5 | Shared owner TBD |
| O3 | Docker model artifact integration | 3 | Shared owner TBD |
| O4 | Documentation and demo | 5 | Shared owner TBD |

**Exit criteria**
- [ ] PE results integrate without regressions to URL/PDF.
- [ ] PDF report contains hashes, metadata, findings, model outputs and limitations.
- [ ] Arabic RTL and multilingual rendering are verified.
- [ ] End-to-end and regression tests pass.
- [ ] Docker image contains only runtime code/dependencies/validated artifacts.
- [ ] No image is published and no `latest` tag is overwritten without approval.

## Ceremony proposal

- Sprint Planning: first day, 45–60 minutes.
- Daily Scrum: 15 minutes.
- Backlog Refinement: mid-week, 30 minutes.
- Sprint Review: final day, 30–45 minutes.
- Retrospective: final day, 20–30 minutes.

## Sprint readiness rules

A story enters a sprint only when its goal, acceptance criteria, dependencies, estimate and accountable owner are clear. Confirm sprint capacity against actual availability. Re-plan when a blocker invalidates a commitment; do not hide the blocker by marking the issue complete.

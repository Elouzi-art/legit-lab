# Team ownership and responsibilities

## Model ownership

| Contributor | Primary responsibility | Required deliverables |
|---|---|---|
| Elheyan | Decision Tree | Implementation, reproducible training, evaluation, tests, model artifact and documentation |
| Bilal | Random Forest | Implementation, reproducible training, evaluation, feature importance, complexity/inference analysis, tests and documentation |
| Haytam | K-Means | Unsupervised implementation, clustering evaluation, anomaly-signal semantics, tests and documentation |
| Salmane | HMM | Sequence-data feasibility, sequence model implementation only if suitable data exists, evaluation, tests and documentation |

Names above identify technical ownership only. Jira assignees must be mapped to verified Atlassian account IDs; do not guess usernames or email addresses.

## Shared responsibilities

The following work affects multiple modules or contributors and must have an explicitly agreed owner and reviewer during refinement:

- PE feature extraction and shared feature schema.
- Dataset provenance, licensing, cleaning, deduplication and split strategy.
- Shared model adapter contract and model registry.
- Import-sequence extraction and HMM dataset feasibility.
- Flask route, upload validation and result presentation.
- Global verdict and model-result semantics.
- PDF report generation and localization.
- URL/PDF regression tests.
- Docker integration, artifact validation and security review.
- CI, documentation and release readiness.

A model owner may contribute to shared work, but model ownership does not automatically make that person accountable for the entire integration or security stream.

## Role definitions

| Role | Responsibility | Assignment |
|---|---|---|
| Product Owner | Prioritizes backlog, clarifies acceptance criteria and accepts outcomes | To be confirmed by the team |
| Scrum Master | Facilitates ceremonies and removes process blockers | To be confirmed; may rotate |
| Technical coordinator | Maintains architecture consistency and coordinates integration | To be confirmed |
| Contributors | Deliver assigned stories and maintain tests/docs | As above |
| Reviewer | Independently reviews implementation and tests | Assigned per story/PR |

Do not assume the repository owner or the person preparing this plan is automatically Product Owner or Scrum Master.

## Cross-review policy

- Every implementation PR needs at least one reviewer other than its author.
- Prefer cross-review between model contributors.
- Security-sensitive upload, parsing and temporary-file changes require a reviewer with security context.
- Model artifacts and evaluation claims require review of the training/evaluation procedure, not just code style.
- The PR must link its Jira issue and include test evidence.

## Capacity and assignment rules

- Confirm each contributor's availability before sprint commitment.
- Do not allocate all cross-cutting tasks to one contributor.
- A story has one accountable assignee; supporting contributors and reviewer can be recorded separately.
- Split stories that cannot be completed by one owner within the sprint.
- Re-estimate after technical discovery; story points are team estimates, not hours.

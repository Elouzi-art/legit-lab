# Backlog — AI execution guide for Jira

> Final operational instructions for an AI assistant that will inspect and populate the **existing** Legit-Lab Jira backlog. The assistant must use the connected Jira integration for live state; this Markdown file is the planning specification, not a substitute for Jira verification.

## 1. Target and outcome

- Jira site: https://alhyanem8.atlassian.net
- Existing project: `LL`
- Existing Scrum board: `2`
- GitHub source: https://github.com/Elouzi-art/legit-lab
- Planning horizon: four one-week sprints.
- Goal: create or reconcile a complete, traceable Jira backlog for the PE analysis work while preserving existing URL/PDF functionality.

**Do not create a new Jira project or board.** Do not assume that a previous Jira connection to a different Atlassian site grants access to this site.

## 2. Source-of-truth hierarchy

Use sources in this order:

1. Live Jira state for existing issue keys, workflow, fields, members, components, sprints and board configuration.
2. `setup/jira/PRODUCT_BACKLOG.md` for Jira-ready stories and acceptance criteria.
3. `setup/jira/SPRINT_PLAN.md` for sprint goals and proposed sequencing.
4. `setup/jira/TEAM_AND_ROLES.md` for ownership policy.
5. `setup/jira/EPICS_AND_COMPONENTS.md` for proposed epics, components and labels.
6. `setup/jira/DEFINITION_OF_DONE.md` for readiness and completion gates.
7. `PRODUCT_BACKLOG.md` for product context only; if it conflicts with the Jira-ready package, flag the discrepancy and prefer the more recent Jira-ready specification.

GitHub is the source of truth for implementation. Jira tracks planning, assignment and delivery. Never infer implementation completion from a Jira ticket alone.

## 3. Mandatory discovery phase — read only

Before writing to Jira:

1. Verify access to `alhyanem8.atlassian.net`.
2. Read project `LL`, board `2`, all existing epics, issues, sprints, members, issue types, workflows, priorities, components, labels and Story Point field.
3. Search for duplicates by story ID (`D1`, `D2`, etc.), summary, description and acceptance criteria. Existing Jira issue keys may not equal the internal story IDs.
4. Check whether equivalent epics already exist. Reuse them; do not create duplicates.
5. Map Elheyan, Bilal, Haytam and Salmane to verified Jira account IDs. If an identity is missing or ambiguous, leave the assignee unset and report it.
6. Check whether story points and the proposed issue types are supported by the current Jira configuration.
7. Compare current Jira state with all repository planning documents listed above.
8. Prepare a reconciliation report before creating or modifying issues.

If the correct site/project/board cannot be read, stop. Do not guess, create a replacement project, or use another tenant.

## 4. Approval gate

The assistant must present a preview before any write operation. The preview must list:
- epics to create versus epics to reuse;
- issues to create versus issues to update/reuse;
- summary, issue type, epic, priority, estimate, proposed sprint and owner for each;
- account mappings that are unresolved;
- duplicate candidates and conflicts;
- fields unavailable in the current Jira configuration.

Only create or update Jira records after the user explicitly approves the preview. Preserve existing issue history, comments, attachments and links. Never bulk-overwrite descriptions without comparing their current content.

## 5. Epic structure

Create only if no equivalent epic already exists:

| Epic | Name | Scope |
|---|---|---|
| E1 | PE Data & Feature Extraction | PE parsing, feature schema, dataset preparation, import sequences |
| E2 | PE Machine Learning Models | Decision Tree, Random Forest, K-Means, HMM feasibility and evaluation |
| E3 | Flask & Product Integration | PE service, secure upload, UI, verdict and report |
| E4 | Quality & Regression | Unit/integration tests, evaluation, URL/PDF regression, CI |
| E5 | Security & DevSecOps | Static-only guarantees, upload/temp-file security, artifact validation, Docker |
| E6 | Documentation & Collaboration | Contribution guide, architecture, demo and traceability |

These are proposed names, not existing Jira keys. Let Jira generate actual epic keys. Link stories to actual epic keys, not the labels E1–E6.

## 6. Backlog inventory

Create or reconcile the following 20 stories. Internal IDs (D1, M1, etc.) must appear in the Jira summary or description so they remain searchable. Preserve the acceptance criteria from `setup/jira/PRODUCT_BACKLOG.md`.

| ID | Epic | Story scope | Priority | SP | Planned sprint | Ownership |
|---|---|---|---|---:|---|---|
| D1 | E1 | Safe extraction of the eight Chapter 04 PE features | High | 5 | S1 | Shared owner TBD |
| D2 | E1 | Dataset provenance, inspection, deduplication and reproducible split | High | 5 | S1 | Shared owner TBD |
| D3 | E1 | Shared runtime model contract and artifact metadata | High | 5 | S1 | Shared owner TBD |
| Q4 | E4 | CI baseline and quality checks | High | 3 | S1 | Shared owner TBD |
| O1 | E6 | Contribution guide and safe sample-handling policy | High | 3 | S1 | Shared owner TBD |
| D5 | E1 | Static ordered PE import-sequence extraction and HMM data assessment | Medium | 3 | S2 | Salmane + reviewer TBD |
| M1 | E2 | Decision Tree training, overfitting controls and evaluation | High | 5 | S2 | Elheyan |
| M2 | E2 | Random Forest training, feature importance and complexity evaluation | High | 5 | S2 | Bilal |
| M3 | E2 | K-Means clustering and anomaly-signal evaluation | Medium | 3 | S2 | Haytam |
| M4 | E2 | HMM feasibility/experiment, conditional on valid sequential data | Medium | 5 | S2* | Salmane |
| O2 | E5 | Static PE parsing and secure temporary-file lifecycle | High | 3 | S2 | Shared owner TBD |
| M5 | E2 | Model comparison and supported decision/aggregation policy | High | 5 | S3 | Shared owner TBD |
| I1 | E3 | Flask PE analysis service and model registry integration | High | 8 | S3 | Shared owner TBD |
| I2 | E3 | Secure .exe/.dll upload flow and error handling | High | 5 | S3 | Shared owner TBD |
| Q2 | E4 | Common model evaluation and comparison report | High | 5 | S3 | Shared owner TBD |
| I3 | E3 | Integrate PE findings into global verdict without URL/PDF regressions | High | 5 | S4 | Shared owner TBD |
| I4 | E3 | Multilingual PE PDF report (FR/EN/AR) | Medium | 5 | S4 | Shared owner TBD |
| Q1 | E4 | PE end-to-end tests and URL/PDF regression suite | High | 5 | S4 | Shared owner TBD |
| O3 | E5 | Package validated model artifacts in Docker runtime | High | 3 | S4 | Shared owner TBD |
| O4 | E6 | Final technical documentation and demonstration | High | 5 | S4 | Shared owner TBD |

* M4 is conditional. Do not promise an operational HMM detector unless a suitable, labeled, legally usable sequential dataset is found and evaluated. The Chapter 04 tabular CSV and toy HMM example are not sufficient. If the data gate fails, record the blocker and keep HMM unavailable/experimental and out of the global verdict.

The estimates above are initial team proposals. Do not silently alter them. The team must validate estimates and capacity during refinement/planning.

## 7. Deferred backlog — do not add to the four sprint commitments

Keep these as future backlog items only if they do not already exist:

| ID | Scope | Priority | SP |
|---|---|---|---:|
| D4 | Enriched PE features (section entropy, imports, packer indicators) | Medium | 8 |
| M6 | Gradient Boosting research extension | Low | 5 |
| I5 | Additional `POST /api/analyze/pe` endpoint | Medium | 5 |
| I6 | SHA-256 reputation lookup with VirusTotal (hash lookup only; no automatic file upload) | Medium | 5 |
| I7 | User-selectable model in the interface | Low | 3 |
| Q3 | Generalization evaluation on external PE files | Medium | 5 |

Do not move deferred stories into a sprint without explicit team agreement.

## 8. Assignment rules

- Elheyan owns Decision Tree implementation (M1).
- Bilal owns Random Forest implementation (M2).
- Haytam owns K-Means implementation (M3).
- Salmane owns HMM feasibility and any conditional HMM experiment (D5/M4).
- Cross-cutting stories remain **Shared owner TBD** until the team agrees on one accountable assignee.
- A story has one accountable assignee; supporting contributors and reviewer are recorded separately.
- Do not assign Product Owner or Scrum Master based on repository ownership. The team confirms those roles.
- Never guess Atlassian account IDs, usernames or emails.

## 9. Jira field mapping

Use the closest existing field/configuration; do not create custom fields or alter workflows without separate approval.

- Issue type: Story for implementation work; Task for operational/documentation work only if that is the project's convention.
- Summary: `[D1] Extract the eight PE features safely` (retain the stable internal ID).
- Description: user story, context, dependencies, detailed acceptance criteria, security constraints and GitHub repository link.
- Epic Link / Parent: actual Jira epic key.
- Priority: map High/Medium/Low to configured Jira values.
- Story Points: use the configured field; never put points only in free text if a field exists.
- Assignee: verified account ID only; otherwise unassigned.
- Components/labels: use only existing or explicitly approved values from `setup/jira/EPICS_AND_COMPONENTS.md`.
- Sprint: add only when sprint membership has been approved.
- Links: use Jira issue links for dependencies and GitHub PR/commit links when implementation begins.

Do not create a new workflow, statuses, components, labels or custom fields just because a suggested value is absent. Report the mismatch for approval.

## 10. Sprint mapping

Create the four sprint containers only after the team confirms schedule and capacity. Sprint 1 has a dedicated procedure in `sprint1_ai.md`.

| Sprint | Goal | Included stories |
|---|---|---|
| S1 — Foundations | Reproducible data pipeline, shared contract, contribution and CI baseline | D1, D2, D3, Q4, O1 |
| S2 — Models & safe parsing | Independent model work, HMM feasibility, secure parsing | D5, M1, M2, M3, M4*, O2 |
| S3 — Flask vertical slice | PE service/upload integration and model comparison | M5, I1, I2, Q2 |
| S4 — Release readiness | Verdict, multilingual report, regressions, Docker and docs | I3, I4, Q1, O3, O4 |

Do not create calendar dates from the phrase “one week”. Ask the team for the start date and confirm capacity. Keep sprints unstarted until explicitly approved.

## 11. Technical invariants to include in relevant issues

1. PE files are analyzed statically only; never execute, load or launch uploaded binaries.
2. Validate extension, signature, size and PE structure; filenames and extracted metadata are untrusted.
3. Use safe temporary storage and guaranteed cleanup on success and failure.
4. No malware samples, secrets or restricted datasets in Git.
5. Never train models during Flask startup or a user request.
6. Load only reviewed artifacts compatible with the shared feature schema.
7. K-Means cluster IDs are not malware probabilities.
8. HMM needs sequential observations and a suitable labeled sequence corpus; otherwise it remains unavailable/experimental.
9. Preserve existing URL and PDF analysis behavior and require regression tests.
10. VirusTotal work, if approved later, is hash reputation lookup only; do not automatically upload user binaries.

## 12. Definition of Ready / Done

A story is Ready only when its objective, testable acceptance criteria, dependencies, owner, estimate and capacity are agreed.

A story is Done only when applicable:
- implementation and tests are complete;
- CI checks pass;
- a reviewer other than the author approves the PR;
- URL/PDF regression tests pass when shared behavior could be affected;
- security constraints are tested;
- documentation and known limitations are updated;
- Jira issue links to the relevant GitHub PR/commit;
- actual commands and test results are recorded.

For supervised models, report precision, recall, F1, macro-F1, accuracy, confusion matrix and ROC-AUC where appropriate. For K-Means, report clustering metrics. Never use training accuracy as evidence of model quality.

## 13. Execution sequence for the AI assistant

1. **Inspect** live Jira state (read-only).
2. **Reconcile** existing epics/issues/sprints with this specification.
3. **Preview** exact create/update/reuse operations and unresolved decisions.
4. **Wait for explicit approval.**
5. **Create/reuse epics**, then create/reconcile stories and acceptance criteria.
6. **Set estimates and verified assignments** only where approved.
7. **Create sprint containers and add issues** only after schedule/capacity approval.
8. **Read back** all created/updated records and verify relationships.
9. **Report** Jira URLs, keys, sprint membership, points, assignees, skipped actions and errors.

Never claim that a backlog, epic, issue or sprint was created unless Jira returned confirmation and a read-back verifies it.

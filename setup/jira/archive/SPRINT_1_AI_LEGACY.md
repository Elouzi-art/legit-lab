<!-- Archived historical execution guide. The current Sprint 1 guidance is setup/jira/SPRINT_1_AI.md. Kept to preserve planning history. -->

# Sprint 1 — AI execution guide for Jira

> Operational instructions for an AI assistant connected to the **existing** Legit-Lab Jira site. This file is a procedure, not evidence that a sprint has already been created.

## 1. Objective

Create the first one-week Scrum sprint in the existing Jira project after checking the current project state.

- Jira site: https://alhyanem8.atlassian.net
- Project key: `LL`
- Scrum board: `2`
- Sprint name: `Sprint 1 - Foundations`
- Sprint goal: establish a reproducible PE data pipeline, a shared runtime model contract, and the contribution/CI baseline.
- Planned scope: `D1`, `D2`, `D3`, `Q4`, `O1`
- Initial estimate: **21 Story Points** (5 + 5 + 5 + 3 + 3). This is a proposal, not a commitment; the team must confirm capacity.

## 2. Mandatory pre-flight checks

Before creating or editing anything:

1. Verify that the connected Jira account is authorized on `alhyanem8.atlassian.net`. Do not substitute another Atlassian site.
2. Read project `LL` and Scrum board `2`; confirm that the board belongs to the intended project.
3. Inspect existing sprints, active sprint, backlog issues, issue types, statuses, priorities, components, labels, and available Story Point field.
4. Find the existing issues for `D1`, `D2`, `D3`, `Q4`, and `O1` using their summary and acceptance criteria. Reuse their real Jira keys. Never create duplicates.
5. Read `setup/jira/PRODUCT_BACKLOG.md`, `setup/jira/SPRINT_PLAN.md`, `setup/jira/TEAM_AND_ROLES.md`, and `setup/jira/DEFINITION_OF_DONE.md` from the repository if available.
6. Check whether an equivalent Sprint 1 already exists. If it does, inspect and reconcile it; do not create a second Sprint 1.
7. Confirm that the proposed stories are not already assigned to another active or future sprint.

If the correct Jira site is unavailable, stop and report the connection problem. Do not create a project or board.

## 3. Sprint creation procedure

After pre-flight checks, present a short preview containing:
- existing sprint state;
- the five real issue keys and summaries;
- current and proposed Story Points;
- dependencies and blockers;
- total points and any capacity warning;
- any fields that cannot be mapped to the existing Jira configuration.

Create the sprint only after the user explicitly approves that preview.

Create the sprint on board `2` with:
- Name: `Sprint 1 - Foundations`
- Goal: the sprint goal above.
- Duration: one week.
- Start and end dates: do not invent dates. If Jira allows a sprint to remain in the backlog without dates, create it as an unstarted sprint and leave dates unset. Otherwise ask the user for the start date before proceeding.

Do not start the sprint automatically. Starting a sprint is a separate action and requires explicit approval.

## 4. Sprint issue scope

Add only these existing backlog issues to the sprint:

| Issue ID | Scope | SP | Owner policy |
|---|---|---:|---|
| D1 | Safe extraction of the eight Chapter 04 PE features | 5 | Shared owner to be agreed by the team |
| D2 | Dataset inspection, deduplication, provenance and reproducible split | 5 | Shared owner to be agreed by the team |
| D3 | Shared runtime model contract and artifact metadata | 5 | Shared owner to be agreed by the team |
| Q4 | CI baseline and automated quality checks | 3 | Shared owner to be agreed by the team |
| O1 | Contribution workflow and safe sample-handling policy | 3 | Shared owner to be agreed by the team |

Do not assign these cross-cutting tasks automatically to Elheyan, Bilal, Haytam or Salmane. Confirm the accountable owner and reviewer with the team first. Do not guess Jira account IDs, usernames or email addresses.

## 5. Issue quality checks

For each issue, verify that the Jira description includes:
- user story / objective;
- context and dependencies;
- testable acceptance criteria;
- estimate agreed by the team;
- linked epic (if the matching epic exists);
- relevant component and labels, only if configured;
- GitHub repository link.

Use the repository's Jira-ready backlog as the detailed acceptance-criteria source. Do not replace a more precise existing Jira description with a shorter one. Preserve comments, history, attachments and existing links.

Sprint-specific acceptance checkpoints:

### D1 — PE feature extraction
- Python 3.12-compatible static extraction.
- Exact ordered feature schema:
  `AddressOfEntryPoint`, `MajorLinkerVersion`, `MajorImageVersion`, `MajorOperatingSystemVersion`, `DllCharacteristics`, `SizeOfStackReserve`, `NumberOfSections`, `ResourceSize`.
- Reject malformed/non-PE inputs safely; test valid and malformed fixtures.
- Never execute the uploaded binary.

### D2 — Dataset preparation
- Inspect actual columns, label mapping, missing values, duplicates and class distribution.
- Verify provenance and license.
- Deduplicate before splitting and prevent duplicate leakage across splits.
- Define a reproducible split and seed; document preprocessing and imbalance handling.
- Do not commit restricted datasets or malware samples.

### D3 — Shared model contract
- Align all adapters to the agreed runtime contract and versioned feature schema.
- Separate training code from runtime inference.
- Define output/status/score semantics and artifact metadata.
- Validate model/schema compatibility; no training during Flask startup or user requests.

### Q4 — CI baseline
- Verify the existing GitHub Actions workflows before adding anything.
- Avoid duplicate workflows.
- Run relevant tests on pushes and pull requests.
- Do not require a Docker build or release workflow that the project cannot currently validate.

### O1 — Contribution and sample policy
- Document branch/PR/review workflow.
- Explicitly prohibit executing PE samples and committing malware binaries or secrets.
- Require safe fixtures, upload validation, cleanup and documentation.

## 6. Sprint start and tracking

After the sprint and issues are created:
1. Read back the sprint name, goal, dates, state and issue membership from Jira.
2. Verify each issue appears in the intended sprint exactly once.
3. Report the actual total Story Points; do not silently change estimates to reach 21.
4. Leave the sprint in the backlog / not started.
5. Do not transition issues to `In Progress` until contributors actually begin work.
6. Do not mark work Done without evidence and the Definition of Done.

## 7. Completion report

Return:
- Jira sprint URL and sprint ID;
- project and board verified;
- issue keys added, summaries and Story Points;
- total points;
- assigned owners and reviewers, or explicitly `TBD`;
- dates and sprint state;
- duplicates reused or conflicts found;
- any operation skipped and why.

Never claim success unless Jira confirms the changes.

# Jira project configuration

## Existing Jira target

| Field | Value |
|---|---|
| Atlassian site | `alhyanem8.atlassian.net` |
| Existing project name | Legit-Lab (to verify in Jira) |
| Project key | `LL` |
| Board | Scrum board |
| Board ID | `2` |
| Backlog URL | https://alhyanem8.atlassian.net/jira/software/projects/LL/boards/2/backlog |
| GitHub repository | https://github.com/Elouzi-art/legit-lab |
| Integration branch | `develop` |
| Stable branch | `main` |

The target site and project key are taken from the supplied Jira URL. Project name, permissions, issue types, workflow, board filters, existing backlog and sprint history must be verified after the Atlassian site is connected.

## Proposed project settings

| Setting | Proposal | Status |
|---|---|---|
| Project type | Existing Jira Software project | Verify; do not recreate |
| Method | Scrum | Proposed |
| Sprint duration | 1 week | Proposed |
| Number of planned sprints | 4 | Proposed |
| Estimation | Story points, Fibonacci (1, 2, 3, 5, 8, 13) | Proposed |
| Issue hierarchy | Epic → Story/Task/Bug → Sub-task | Proposed; verify supported issue types |
| Integration | GitHub development branch `develop` | Existing project convention |
| Sprint dates | To be confirmed | Not set |
| Project lead / Product Owner | To be confirmed | Not assigned |
| Scrum Master | To be confirmed | Not assigned |

## Proposed workflow

`To Do → In Progress → In Review → Testing → Done`

Use the existing workflow if it already provides equivalent states. Avoid changing a shared workflow without confirming its impact on other projects.

### Status semantics

- **To Do:** accepted work, not started.
- **In Progress:** implementation or investigation is active.
- **In Review:** pull request or deliverable awaits peer review.
- **Testing:** review accepted; validation or integration checks are running.
- **Done:** acceptance criteria met, evidence linked, documentation updated, and required checks passed.

A blocked item should remain in its current status with a visible `blocked` label and a comment describing the blocker. Do not create extra workflow statuses unless the project administrator approves.

## Components

Proposed Jira components are listed in [EPICS_AND_COMPONENTS.md](EPICS_AND_COMPONENTS.md). If project components are unavailable or unnecessary, use the agreed labels instead.

## Board configuration

- Board filter must include the intended project issues and exclude unrelated projects.
- Show Epics and Stories in the backlog.
- Enable estimation by Story Points if supported.
- Use swimlanes by Epic only if they improve readability.
- Keep unestimated items in the backlog until refinement.
- Do not start a sprint with unrefined work or unresolved dependencies.

## Required audit before configuration

- [ ] Confirm the connected Atlassian site is `alhyanem8.atlassian.net`.
- [ ] Confirm project key `LL` and board ID `2`.
- [ ] Inspect existing issue types, workflow and permissions.
- [ ] Inspect all existing issues and identify duplicates.
- [ ] Inspect active, future and completed sprints.
- [ ] Resolve the four contributors to actual Jira accounts.
- [ ] Confirm project owner, Product Owner and Scrum Master.
- [ ] Confirm sprint start date, timezone and capacity.
- [ ] Approve the final backlog and sprint allocation.

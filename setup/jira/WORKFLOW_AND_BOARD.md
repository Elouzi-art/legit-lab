# Jira workflow, board and issue conventions

## Workflow proposal

Use the existing project workflow if it already matches these semantics. Proposed flow:

`To Do → In Progress → In Review → Testing → Done`

| Status | Entry condition | Exit condition |
|---|---|---|
| To Do | Scope and acceptance criteria are clear | Work starts |
| In Progress | An assignee is actively working | PR/deliverable ready for review |
| In Review | PR linked and review requested | Review accepted or changes requested |
| Testing | Review accepted; validation underway | Required tests pass or issue returns to In Progress |
| Done | Acceptance criteria and Definition of Done satisfied | Terminal |

Do not customize a shared Jira workflow until its scope and side effects are understood.

## Issue types and hierarchy

Recommended hierarchy:
- **Epic:** coherent delivery area.
- **Story:** user-facing capability or model deliverable.
- **Task:** technical work not naturally expressed as a user story.
- **Bug:** defect against expected behavior.
- **Sub-task:** independently assignable work within a parent story.

Use the issue types already available in project `LL`. Avoid creating new issue types unless required and approved.

## Required issue fields

Every Story/Task should include:
- Summary with stable backlog ID (for example `[D1] Extract PE features`).
- Description and context.
- Acceptance criteria as checkboxes.
- Epic/parent.
- Priority.
- Story Points (for estimable work).
- Component or agreed labels.
- Assignee after account verification.
- Sprint only after planning.
- Dependencies / blocked-by links where supported.
- GitHub links when implementation begins.

## Branch and commit conventions

Branch from the integration branch and keep work focused:

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feature/LL-D1-pe-feature-extraction
```

Examples:
- `feature/LL-M1-decision-tree`
- `feature/LL-M2-random-forest`
- `fix/LL-I2-upload-validation`
- `docs/LL-O1-sample-policy`

Commit example:

```text
feat(pe): add static PE feature extraction [LL-D1]
```

Pull requests target `develop`, not `main`. Each PR references its Jira issue and includes tests, documentation and security impact.

## Linking Jira and GitHub

- Use Jira issue keys in branch names, commits and PR titles/descriptions.
- Link PRs to their Jira issues.
- Do not infer that a Jira issue is Done merely because a branch or commit exists.
- Do not merge directly to `main`.
- A PR must be reviewed and required CI checks must pass before merge.

## Blocked work

When blocked:
1. Keep the current status.
2. Add the `blocked` label if available.
3. Comment with the blocking dependency, owner and next action.
4. Link the blocking issue.
5. Reassess sprint scope during the next team sync.

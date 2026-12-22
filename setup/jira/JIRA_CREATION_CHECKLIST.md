# Jira execution checklist — pending site authorization

This document is the execution runbook for applying the approved plan to the existing Jira project.

## Phase 1 — Access and audit (read-only)

- [ ] Connect the Atlassian account/site `alhyanem8.atlassian.net` to ChatGPT.
- [ ] Verify the site appears in the authorized Atlassian resources.
- [ ] Verify project key `LL` and board ID `2`.
- [ ] Confirm the connected account can view project settings and backlog.
- [ ] Inspect project roles and permissions.
- [ ] Inspect issue types, workflow, priorities, components and estimation settings.
- [ ] Export/list existing epics, stories, tasks and bugs.
- [ ] Inspect active/future/completed sprints and board filter.
- [ ] Resolve Elheyan, Bilal, Haytam and Salmane to Jira account IDs.
- [ ] Record existing items that overlap with this package.

**Stop condition:** if project `LL` or board `2` cannot be accessed, do not create anything. Ask the Jira administrator to verify site access.

## Phase 2 — Reconciliation and approval

- [ ] Compare existing Jira issues with [PRODUCT_BACKLOG.md](PRODUCT_BACKLOG.md).
- [ ] Reuse/update duplicates rather than creating parallel issues.
- [ ] Confirm epic names and component strategy.
- [ ] Confirm Product Owner, Scrum Master and cross-cutting owners.
- [ ] Confirm story estimates and dependencies.
- [ ] Confirm sprint dates, timezone and contributor capacity.
- [ ] Confirm HMM data gate and conditional scope.
- [ ] Present the final issue/sprint mapping for approval.

**Stop condition:** no Jira writes until the user explicitly approves the final mapping.

## Phase 3 — Create/update Jira structure

In the approved order:
1. Create or reconcile epics.
2. Create or update stories/tasks and acceptance criteria.
3. Set components/labels/priorities and estimates.
4. Assign only verified Jira users.
5. Link dependencies and relevant GitHub work.
6. Create four one-week sprints only after dates and capacity are confirmed.
7. Add the planned stories to their approved sprint.
8. Verify board visibility, backlog ordering and issue links.

## Phase 4 — Post-configuration verification

- [ ] Every planned story appears exactly once.
- [ ] Every story belongs to the correct epic.
- [ ] Assignees resolve to the intended team members.
- [ ] Estimates and acceptance criteria are present.
- [ ] Dependencies are represented.
- [ ] Sprint dates and goals are correct.
- [ ] No existing unrelated issue or sprint was changed.
- [ ] Export a final issue-key mapping to this folder or project documentation.
- [ ] Report all created/updated items and any failures.

## Change safety

- Never create a second Jira project for Legit-Lab.
- Never delete issues or sprints as part of setup.
- Never bulk-reassign users based on display-name guesses.
- Never modify a shared workflow without approval.
- Never start sprints using unconfirmed dates.
- Never claim configuration succeeded until Jira confirms it.

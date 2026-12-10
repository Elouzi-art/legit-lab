# Sprint 1 — AI Execution Guide

> Purpose: keep AI-assisted work strictly aligned with the approved Product Backlog. This file is an execution guide, not a Jira commitment or an assignment of ownership.

## Sprint objective

Establish the foundations required for reliable PE analysis: a stable feature schema, reproducible dataset preparation, a shared model contract, baseline CI checks, and safe contribution rules.

**Planned scope:** D1, D2, D3, Q4, O1  
**Planning status:** dates and individual owners must be confirmed by the team. D1, D2, D3, Q4 and O1 are cross-cutting tasks; do not assume they are all assigned to Salmane.

## Work items and expected evidence

### D1 — PE feature extraction (5 SP, shared owner TBD)

- Inspect the current extractor, schema and tests before editing.
- Extract exactly the agreed Chapter 04 fields, in schema order: AddressOfEntryPoint, MajorLinkerVersion, MajorImageVersion, MajorOperatingSystemVersion, DllCharacteristics, SizeOfStackReserve, NumberOfSections, ResourceSize.
- Handle PE32/PE32+, missing optional values, malformed and truncated files explicitly.
- Keep parsing static; never execute or load the uploaded binary as code.
- Deliver extractor, schema-aligned output, benign/synthetic fixtures, tests and usage documentation.

**Evidence:** test output for valid, non-PE, malformed and missing-field cases; documented missing-value policy.

### D2 — Dataset preparation (5 SP, shared owner TBD)

- Inspect the actual CSV columns, row count, label encoding, missing values, class balance and duplicates.
- Verify source provenance, attribution and redistribution terms before copying or publishing data.
- Deduplicate before splitting; document the deduplication key and leakage controls.
- Use reproducible splits and record seed, schema version and preprocessing.
- Keep datasets and generated split files out of the runtime image and Git unless explicitly approved.

**Evidence:** data inspection report, preparation script, split metadata and documented limitations. Never invent dataset statistics.

### D3 — Shared model contract (5 SP, shared owner TBD)

- Reuse the existing contract where possible; do not create a competing interface.
- Preserve the conceptual API: load(model_dir) and predict(features, import_sequence=None).
- Keep training offline and separate from Flask startup/request handling.
- Ensure results distinguish status, prediction, score, score semantics, schema version, details and errors.
- Validate artifact metadata and schema compatibility.

**Evidence:** contract tests, metadata specification and adapter compatibility notes.

### Q4 — CI baseline (3 SP, shared owner TBD)

- Inspect existing workflows before changing CI; avoid duplicate pipelines.
- Verify Python 3.12 installation, dependency installation and current test commands.
- Cover pull requests targeting develop and relevant pushes.
- Include URL/PDF regression tests where the workflow can affect shared application behavior.
- Report actual workflow results; do not assume branch protection or required checks.

**Evidence:** focused workflow change and a successful run link, or exact failure details and blocker.

### O1 — Contribution and sample-handling policy (3 SP, shared owner TBD)

- Verify the existing CONTRIBUTING.md before editing.
- Document branch/PR/review conventions, tests, attribution and secrets handling.
- Prohibit committing malware samples, secrets, private data and unapproved datasets.
- Require benign/synthetic fixtures for automated tests.
- State that PE analysis is static-only.

**Evidence:** reviewed documentation and consistency with repository workflow.

## AI operating procedure

1. Read the current repository state and branch before proposing edits.
2. Identify existing implementation and tests; prefer incremental changes.
3. Confirm the accountable owner for shared stories before taking ownership.
4. State the exact files to change and regression risks before implementation.
5. Use the project's supported Python version and existing conventions.
6. Run targeted tests, then relevant regression tests; record exact commands and outputs.
7. Do not mark a story Done from a checklist alone. Require review and evidence.

## Security and compatibility gates

- Never execute uploaded PE files.
- Validate file type, signature, size and PE structure.
- Treat filenames, strings and metadata as untrusted input.
- Guarantee temporary-file cleanup on success and failure.
- Preserve existing URL and PDF analysis behavior.
- Do not train during application startup or a user request.
- Do not commit datasets, malware samples, secrets or model caches.

## Exit criteria

- [ ] D1–D3 have reviewed implementations, tests and documentation.
- [ ] Dataset provenance, licensing and leakage controls are documented.
- [ ] CI runs the agreed checks and its results are recorded.
- [ ] Contribution/sample policy is reviewed.
- [ ] Shared owners and reviewers are confirmed by the team.
- [ ] Remaining blockers are explicit; no unsupported completion claims.

## Out of scope

Model-specific training and production integration belong to later sprint work. Do not use Sprint 1 to add unrelated features or restructure the application.

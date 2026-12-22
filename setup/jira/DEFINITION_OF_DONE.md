# Definition of Ready and Definition of Done

## Definition of Ready

A story can enter a sprint when:
- [ ] The goal and expected outcome are understandable.
- [ ] Acceptance criteria are testable.
- [ ] Dependencies and risks are identified.
- [ ] One accountable owner is assigned.
- [ ] Estimate is agreed by the team.
- [ ] Required design/schema decisions are recorded.
- [ ] Data provenance and licensing are understood where datasets are involved.
- [ ] The story fits the sprint capacity.

## Definition of Done

A story is Done only when all applicable checks are satisfied:

### Implementation
- [ ] Code follows project conventions and is scoped to the story.
- [ ] Existing functionality is preserved.
- [ ] Errors and unavailable dependencies are handled explicitly.
- [ ] No unsupported feature or result is presented as implemented.

### Quality
- [ ] Unit and relevant integration tests pass.
- [ ] URL/PDF regression tests pass for changes that can affect shared application behavior.
- [ ] CI checks pass.
- [ ] A peer reviewer other than the author approved the PR.

### Machine learning
- [ ] Training and evaluation are reproducible.
- [ ] Train/test leakage and duplicate contamination are addressed.
- [ ] Supervised metrics include precision, recall, F1, macro-F1, accuracy and confusion matrix; ROC-AUC where appropriate.
- [ ] K-Means uses clustering metrics and is not represented as a probability.
- [ ] HMM claims are supported by an appropriate sequential dataset; otherwise it remains experimental/unavailable.
- [ ] Artifact schema, dependency versions and evaluation metadata are recorded.

### Security
- [ ] PE samples are never executed.
- [ ] Upload validation, size restrictions and parser error handling are tested.
- [ ] Temporary files are cleaned on all paths.
- [ ] No malware samples, secrets, tokens or private data are committed.
- [ ] Extracted metadata is treated as untrusted input.

### Documentation and traceability
- [ ] Documentation and translations are updated where relevant.
- [ ] Jira issue links to its GitHub PR/commit.
- [ ] PR records actual test commands and results.
- [ ] Known limitations and follow-up work are documented.

### Release-specific checks
- [ ] Only validated model artifacts are included in runtime packaging.
- [ ] Datasets, notebooks, training caches, malware samples and secrets are excluded from Docker.
- [ ] Docker build, startup and integration checks pass.
- [ ] Vulnerability scan is reviewed.
- [ ] Publication and `latest` update receive explicit approval.

A checklist must not be marked complete without evidence. If a check is not applicable, explain why in the issue or PR.

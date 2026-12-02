# Contributing to Legit-Lab

Thank you for helping improve Legit-Lab. Contributions are welcome, including bug fixes, detection improvements, machine-learning experiments, tests, translations, and documentation.

## Before you start

1. Read the [README](README.md), especially the security and machine-learning limitations.
2. Search existing [issues](../../issues) before opening a new one.
3. For substantial changes, open an issue first to discuss the design and scope.
4. Never publish API keys, credentials, private URLs, confidential documents, or malware samples.

## Development workflow

The project uses the following branch model:

- `main`: stable releases; do not push directly.
- `develop`: integration branch for accepted work.
- `feature/<short-description>`: new functionality.
- `fix/<short-description>`: bug fixes.
- `docs/<short-description>`: documentation-only changes.

If a task is tracked in the project backlog, include its identifier in the branch and commit, for example:

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feature/LEGIT-D1-pe-feature-extraction
```

For contributors working from a fork, push the branch to the fork and open a pull request against `Elouzi-art/legit-lab:develop`.

## Coding expectations

- Keep changes focused and avoid unrelated refactoring.
- Follow the existing project structure and coding style.
- Prefer clear names, small functions, and explicit error handling.
- Do not add a dependency unless it is needed; explain why it is required.
- Do not commit generated files, local configuration, secrets, or datasets unless their inclusion has been explicitly reviewed.
- Add or update tests for changed behavior.
- Update documentation when commands, configuration, interfaces, or behavior change.

## Security rules for analysis features

Legit-Lab handles potentially suspicious URLs and documents. Treat all submitted content as untrusted.

- PE analysis must remain static: never execute an uploaded executable or DLL.
- Do not commit malware binaries, suspicious executables, or other potentially harmful samples.
- Do not include real user files, personal data, API keys, access tokens, or confidential indicators in issues, logs, tests, or pull requests.
- Use benign test fixtures or synthetic feature records in the repository.
- Validate file type, size, and parsing errors; do not trust a filename or extension as proof of file type.
- Ensure temporary uploads are cleaned up, including when analysis fails.
- Do not weaken upload restrictions, secret handling, or security controls without documenting the reason and adding tests.

If you need to research malware samples, use an appropriately isolated environment and follow your institution's or organization's safety procedures. Do not attach samples to GitHub.

## Machine-learning contributions

For model or dataset changes:

- Document the dataset source, license, label meaning, and preprocessing steps.
- Keep train/validation/test separation reproducible and prevent duplicate samples from leaking across splits.
- Report precision, recall, F1-score, confusion matrix, and ROC-AUC where appropriate; highlight false positives.
- Record random seeds, feature names and order, dependency versions, and model metadata.
- Do not present synthetic-data results as evidence of real-world detection performance.
- Explain known limitations, including dataset age, class imbalance, packed files, and distribution shift.

## Tests and local checks

Run the checks relevant to your change before opening a pull request. At minimum, run the project's available test suite:

```bash
pytest
```

If you change dependencies, update the appropriate dependency file and verify that the Docker build still works. If a check cannot be run, state why in the pull request.

## Commit messages

Use concise, descriptive commit messages. Conventional Commit prefixes are encouraged:

- `feat:` new functionality
- `fix:` bug fix
- `docs:` documentation
- `test:` tests
- `refactor:` code restructuring
- `build:` dependencies or build tooling
- `ci:` continuous integration

Example:

```
feat(pe): add static PE metadata extraction [LEGIT-D1]
```

## Pull requests

1. Open pull requests against `develop`, not `main`.
2. Use the pull request template and link the related issue or backlog item.
3. Explain the problem, the implementation, and any security or compatibility impact.
4. Include tests and documentation updates where relevant.
5. Request review from at least one other contributor. Cross-review is expected for project work.
6. Resolve review comments and ensure required checks pass before merging.

A pull request may be returned for changes if it contains secrets, malware samples, unrelated changes, missing tests, or unsupported claims about model performance.

## Review and release policy

Accepted pull requests are integrated into `develop`. Changes reach `main` only through a deliberate release or stable-version merge by a maintainer.

Thank you for contributing responsibly to Legit-Lab.

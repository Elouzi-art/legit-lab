# PE import-sequence extraction

## Purpose

The PE feature extractor exposes `extract_import_sequence(file_path)` for sequence-model integrations. It parses the Windows PE import directory as data; it never executes or loads the uploaded binary as code.

## Output contract

The function returns a `list[str]` in this format:

- Named import: `lowercase_dll_name!ImportedSymbol`
- Ordinal import: `lowercase_dll_name!ordinal_<number>`

Descriptors are traversed in the order returned by the PE import directory, and each descriptor's thunk entries are traversed in their parser-provided order. An absent or empty import directory produces an empty list.

Missing files, directories, empty files, malformed or unsupported PE structures, invalid import names, and parser failures raise `PEExtractionError`. Parser resources are closed in a `finally` block.

## Critical interpretation limitation

This output is **not** a runtime API-call trace. It is a static list of symbols declared in the PE import table. It does not establish whether, when, how often, or in what order the program calls those APIs. Dynamic API resolution (for example, resolving symbols at runtime) is also not represented by the ordinary import table.

Consequently, this extractor alone does not provide meaningful runtime sequences for an HMM. Do not train or evaluate an HMM as if these observations were chronological execution events. A defensible HMM workflow still requires a suitable sequence corpus, an explicit observation-generation protocol, labels, and a held-out evaluation design. The Chapter 04 tabular feature CSV is not such a corpus.

## Scope

- Static import directory only; delay-load imports are not currently included.
- No malware sample is required by the unit tests; parser behavior is tested with synthetic files and mocked PE structures.
- This feature does not change the Chapter 04 tabular feature schema or the URL/PDF analysis paths.

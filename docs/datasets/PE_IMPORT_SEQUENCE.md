# Static PE import sequence

`extract_import_sequence(path)` reads the PE import directory as data and
returns deterministic descriptor/thunk order tokens in the form
`lowercase_dll!Function` or `lowercase_dll!ordinal_N`. It does not execute
the file. Delay-load imports are not included.

## Local corpus builder

The optional builder accepts a CSV manifest with these columns:

| Column | Meaning |
|---|---|
| `sample_id` | Stable, unique identifier |
| `label` | `0` malicious or `1` legitimate |
| `path` | Local path to a PE sample; relative paths resolve from the manifest |
| `split` | `train` or `test`, assigned before vocabulary fitting |

Example:

```bash
python -m training.pe.build_import_corpus \
  --manifest /secure/local-data/pe-manifest.csv \
  --output-dir /secure/local-data/import-corpus \
  --max-vocab-size 5000
```

The script extracts import tokens statically, learns the top-N vocabulary from
**training samples only**, maps all out-of-vocabulary tokens (including
test-only tokens) to `<UNK>`, and writes `sequences.jsonl`,
`vocabulary.json` and `corpus_report.json`. Binary files are never copied
into the output or repository. Keep the source corpus in controlled local
storage and review its provenance and license before research use.

## Critical scientific limitation

These are ordered declarations in a PE import table, not chronological runtime
API calls. The generated corpus therefore does **not** satisfy the HMM runtime
behavior data gate and must not be used to claim runtime malware detection.
HMM remains unavailable until an appropriate, legally usable, labeled
sequential corpus and held-out protocol are independently validated.

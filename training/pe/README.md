# PE training workspace

Training is offline and never runs in Flask startup or request handling.

1. Review Chapter 04 dataset provenance and redistribution terms.
2. Prepare a deduplicated, stratified split:
   `python training/pe/prepare_dataset.py --input references/Chapter04/datasets/MalwareArtifacts.csv`
3. Train Decision Tree, Random Forest and K-Means with the scripts in this directory.
4. Evaluate supervised models on the held-out test split with `evaluate.py`.
5. Do not publish metrics until generated from the held-out set and reviewed.

The HMM script intentionally blocks training until a suitable ordered sequence corpus, schema, labels and evaluation protocol are documented. The tabular CSV is not sequence data.

Generated datasets and model files must remain outside Git unless a reviewed release workflow explicitly packages model artifacts.

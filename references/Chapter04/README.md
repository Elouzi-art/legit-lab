# Packt Chapter 04 — Reference Materials

This directory preserves the original Chapter 04 educational examples used as a reference for Legit-Lab's PE malware analysis work.

**Upstream repository:** https://github.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity  
**Chapter 04:** https://github.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity/tree/master/Chapter04  
**Upstream revision:** `master` (see upstream links for the latest version).  
**Copyright:** Packt Publishing, 2019. See the accompanying `LICENSE` file.

## Included original materials

- `sources/extract_artifacts.py` — original PE feature extraction example.
- `sources/hidden_markov_example.py` — toy HMM forward/Viterbi example.
- `sources/Decision Tree Malware Detector.ipynb`
- `sources/K-means malware clustering.ipynb`
- `sources/Random Forest Malware Classifier.ipynb`

These are **unmodified educational reference files**, not production-ready Legit-Lab modules. In particular, the extraction script uses Python 2 syntax and a local sample path; the notebooks target an old Python/scikit-learn environment. Review and adapt them before use. Never execute submitted PE files.

## Dataset

The upstream dataset is `datasets/MalwareArtifacts.csv` (about 4.87 MB). It is intentionally not duplicated in this repository to avoid adding a large training dataset to the application source tree. Download it from the original source when you have verified the applicable data redistribution terms:

https://raw.githubusercontent.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity/master/Chapter04/datasets/MalwareArtifacts.csv

Suggested local destination (keep out of runtime Docker images):

`references/Chapter04/datasets/MalwareArtifacts.csv`

## Legit-Lab adaptation rules

1. Preserve Packt attribution and the accompanying MIT license when reusing these files.
2. Verify the dataset's provenance and redistribution terms separately before committing or redistributing it.
3. Keep original examples separate from adapted production code.
4. Audit duplicates, class imbalance, label semantics and data leakage before training.
5. The tabular dataset alone is not sequential training data for a meaningful HMM.
6. Do not treat K-Means cluster IDs as malware probabilities.
7. Do not copy notebook outputs or reported accuracy as validated Legit-Lab model performance.

See [the PE/ML/Docker integration plan](../../docs/deployment/PE_ML_DOCKER_INTEGRATION.md).

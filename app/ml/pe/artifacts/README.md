# PE model artifacts

This directory contains the local development manifest only. It intentionally contains no serialized models.

Production model bundles are distributed as versioned GitHub Release assets and staged/validated by `scripts/fetch_pe_models.py`. Never commit a placeholder `model.joblib`, fabricated metrics, datasets or malware samples.

The release bundle uses one root `manifest.json` with entries for all four models. Models without reviewed artifacts remain `not_trained` or `unavailable`.

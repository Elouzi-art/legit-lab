"""K-Means adapter; cluster IDs are never interpreted as malware probabilities."""
from .base import SklearnAdapter

class KMeansAdapter(SklearnAdapter):
    name = "kmeans"
    output_semantics = "unsupervised_cluster_assignment"

    def predict(self, features, import_sequence=None):
        result = super().predict(features, import_sequence)
        if result.status == "ready":
            from dataclasses import replace
            result = replace(result, score=None, score_kind=None,
                             details={**result.details, "warning": "Cluster ID is not a malware probability"})
        return result

"""Random Forest binary-classification adapter."""
from .base import SklearnAdapter

class RandomForestAdapter(SklearnAdapter):
    name = "random_forest"
    output_semantics = "supervised_binary_classification"

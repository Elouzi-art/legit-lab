"""Decision Tree binary-classification adapter."""
from .base import SklearnAdapter

class DecisionTreeAdapter(SklearnAdapter):
    name = "decision_tree"
    output_semantics = "supervised_binary_classification"

"""Tests for model adapter prediction normalization and input validation."""
import json
import unittest

import numpy as np

from app.ml.pe.adapters.decision_tree import DecisionTreeAdapter
from app.ml.pe.adapters.kmeans import KMeansAdapter


class FakeModel:
    def __init__(self, value):
        self.value = value

    def predict(self, _features):
        return np.asarray([self.value])


class AdapterOutputTests(unittest.TestCase):
    def setUp(self):
        self.features = {
            "AddressOfEntryPoint": 4096,
            "MajorLinkerVersion": 14,
            "MajorImageVersion": 1,
            "MajorOperatingSystemVersion": 6,
            "DllCharacteristics": 0x8160,
            "SizeOfStackReserve": 1048576,
            "NumberOfSections": 3,
            "ResourceSize": 512,
        }

    def test_numpy_class_prediction_is_json_serializable(self):
        adapter = DecisionTreeAdapter()
        adapter.model = FakeModel(np.int64(1))
        result = adapter.predict(self.features)
        self.assertEqual(result.prediction, 1)
        json.dumps({"prediction": result.prediction})

    def test_kmeans_output_is_explicitly_not_a_probability(self):
        adapter = KMeansAdapter()
        adapter.model = FakeModel(np.int64(0))
        result = adapter.predict(self.features)
        self.assertEqual(result.prediction, 0)
        self.assertIsNone(result.score)
        self.assertIn("not a malware probability", result.details["warning"])

    def test_non_finite_feature_is_rejected(self):
        adapter = DecisionTreeAdapter()
        adapter.model = FakeModel(np.int64(1))
        self.features["ResourceSize"] = float("nan")
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertIsNone(result.prediction)


if __name__ == "__main__":
    unittest.main()

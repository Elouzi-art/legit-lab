import unittest

from app.ml.pe.contracts import ModelResult
from app.ml.pe.feature_schema import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
)
from app.ml.pe.adapters.decision_tree import DecisionTreeAdapter
from app.ml.pe.adapters.random_forest import RandomForestAdapter
from app.ml.pe.adapters.kmeans import KMeansAdapter
from app.ml.pe.adapters.hmm import HMMAdapter


class FakeEstimator:
    """Small estimator used only for adapter contract tests."""

    classes_ = [0, 1]

    def predict(self, features):
        return [1]

    def predict_proba(self, features):
        return [[0.2, 0.8]]


class FakeEstimatorWithoutProbabilities:
    classes_ = [0, 1]

    def predict(self, features):
        return [1]


class FakeEstimatorInvalidClasses(FakeEstimator):
    classes_ = [0, 2]


class FakeEstimatorInvalidProbabilities(FakeEstimator):
    def predict_proba(self, features):
        return [[0.2]]


class FakeEstimatorNonFiniteProbabilities(FakeEstimator):
    def predict_proba(self, features):
        return [[float("nan"), 0.8]]


class FakeEstimatorInvalidProbabilitySum(FakeEstimator):
    def predict_proba(self, features):
        return [[0.2, 0.6]]


class ModelContractTests(unittest.TestCase):

    def setUp(self):
        self.features = {column: 1 for column in FEATURE_COLUMNS}

    def test_model_result_has_expected_schema_version(self):
        result = ModelResult(
            model_name="decision_tree",
            status="ready",
            prediction=1,
        )
        self.assertEqual(result.schema_version, FEATURE_SCHEMA_VERSION)

    def test_decision_tree_adapter_returns_model_result(self):
        adapter = DecisionTreeAdapter()
        adapter.model = FakeEstimator()
        result = adapter.predict(self.features)
        self.assertIsInstance(result, ModelResult)
        self.assertEqual(result.model_name, "decision_tree")
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.prediction, 1)

    def test_random_forest_adapter_returns_model_result(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimator()
        result = adapter.predict(self.features)
        self.assertIsInstance(result, ModelResult)
        self.assertEqual(result.model_name, "random_forest")
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.prediction, 1)
        self.assertEqual(result.score, 0.2)
        self.assertEqual(result.score_kind, "malware_probability_estimate")
        self.assertEqual(result.details["positive_class"], 0)
        self.assertFalse(result.details["score_calibrated"])

    def test_random_forest_rejects_missing_predict_proba(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimatorWithoutProbabilities()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "ValueError")

    def test_random_forest_rejects_invalid_classes(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimatorInvalidClasses()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "ValueError")

    def test_random_forest_rejects_invalid_probability_length(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimatorInvalidProbabilities()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "ValueError")

    def test_random_forest_rejects_non_finite_probabilities(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimatorNonFiniteProbabilities()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "ValueError")

    def test_random_forest_rejects_probability_sum_not_equal_to_one(self):
        adapter = RandomForestAdapter()
        adapter.model = FakeEstimatorInvalidProbabilitySum()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "ValueError")

    def test_kmeans_does_not_return_malware_probability(self):
        adapter = KMeansAdapter()
        adapter.model = FakeEstimator()
        result = adapter.predict(self.features)
        self.assertEqual(result.status, "ready")
        self.assertIsNone(result.score)
        self.assertIsNone(result.score_kind)
        self.assertIn(
            "Cluster ID is not a malware probability",
            result.details["warning"],
        )

    def test_hmm_is_unavailable_without_sequence_model(self):
        result = HMMAdapter().predict(self.features)
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.prediction)

    def test_hmm_requires_import_sequence(self):
        result = HMMAdapter().predict(self.features, import_sequence=None)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("Ordered import sequence is required", result.error)

    def test_adapter_reports_missing_features(self):
        adapter = DecisionTreeAdapter()
        adapter.model = FakeEstimator()
        result = adapter.predict({})
        self.assertEqual(result.status, "error")
        self.assertIn("ValueError", result.error)

    def test_adapter_without_loaded_model_is_unavailable(self):
        result = RandomForestAdapter().predict(self.features)
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.prediction)


if __name__ == "__main__":
    unittest.main()

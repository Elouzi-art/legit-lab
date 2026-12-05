"""Flask integration and legacy-route regression tests for PE upload."""
from __future__ import annotations

import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

# The production container copies app/ to /app. Mirror that import layout while
# retaining the repository package so app.app can also be imported by pytest.
APP_DIR = Path(__file__).resolve().parents[2] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import app.app as app_module
from app.routes import pe as pe_routes


class FakePEAnalysisService:
    def __init__(self):
        self.received_path = None

    def analyze(self, path):
        self.received_path = Path(path)
        return {"filename": self.received_path.name, "verdict": "unknown", "models": {}}


class PEFlaskIntegrationTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True, MAX_CONTENT_LENGTH=20 * 1024 * 1024)
        self.client = app_module.app.test_client()

    def test_legacy_url_and_pdf_routes_remain_registered(self):
        rules = {rule.rule for rule in app_module.app.url_map.iter_rules()}
        self.assertIn("/", rules)
        self.assertIn("/analyze/url", rules)
        self.assertIn("/analyze/pdf", rules)
        self.assertIn("/analyze/pe", rules)

    def test_homepage_still_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Windows PE", response.data)

    def test_missing_upload_is_rejected(self):
        response = self.client.post("/analyze/pe", data={})
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())

    def test_unapproved_extension_is_rejected(self):
        response = self.client.post(
            "/analyze/pe",
            data={"pe_file": (io.BytesIO(b"MZpayload"), "sample.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 415)

    def test_invalid_dos_signature_is_rejected(self):
        response = self.client.post(
            "/analyze/pe",
            data={"pe_file": (io.BytesIO(b"NOPEpayload"), "sample.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("DOS signature", response.get_json()["error"])

    def test_valid_upload_calls_service_and_removes_temporary_file(self):
        service = FakePEAnalysisService()
        with patch.object(pe_routes, "_get_service", return_value=service):
            response = self.client.post(
                "/analyze/pe",
                data={"pe_file": (io.BytesIO(b"MZsynthetic-test-data"), "../../sample.exe")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["filename"], "sample.exe")
        self.assertIsNotNone(service.received_path)
        self.assertFalse(service.received_path.exists())

    def test_request_size_limit_returns_json_413(self):
        app_module.app.config["MAX_CONTENT_LENGTH"] = 1024
        response = self.client.post(
            "/analyze/pe",
            data={"pe_file": (io.BytesIO(b"MZ" + b"x" * 4096), "large.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 413)
        self.assertIn("error", response.get_json())


if __name__ == "__main__":
    unittest.main()

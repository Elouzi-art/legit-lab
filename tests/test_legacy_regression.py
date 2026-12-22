"""Regression tests for the URL and PDF modules, health probe and PE bundle override.

Only network boundaries (threat-intel APIs, LLM summary) are stubbed. The real
static analysers, ML wrapper, templates and routes run.
"""
from __future__ import annotations

import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
# Flat modules (pdf_analysis, ...) live in app/; the repo root must come first so
# that "app" resolves to the package rather than app/app.py.
for entry in (str(APP_DIR), str(ROOT)):
    if entry in sys.path:
        sys.path.remove(entry)
    sys.path.insert(0, entry)

import app.app as app_module  # noqa: E402
from app.routes import pe as pe_routes  # noqa: E402

NO_KEY = {"status": "no_api_key", "found": False}


def _stub_network():
    return (
        patch.object(app_module.api_clients, "virustotal_url", return_value=dict(NO_KEY)),
        patch.object(app_module.api_clients, "virustotal_file", return_value=dict(NO_KEY)),
        patch.object(app_module.api_clients, "urlhaus_url", return_value=dict(NO_KEY)),
        patch.object(app_module.api_clients, "safe_browsing_url", return_value=dict(NO_KEY)),
        patch.object(app_module.llm_report, "generate_summary", return_value="stub summary"),
    )


class LegacyRegressionTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()
        self.patches = _stub_network()
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_healthz_is_cheap_and_ok(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_homepage_renders(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_url_static_analysis_flags_suspicious_url(self):
        import url_analysis

        result = url_analysis.analyze_url("http://192.168.0.1/login-paypal-secure@evil.example/")
        self.assertIn(result["verdict"], {"legit", "suspicious", "malicious", "unknown"})
        self.assertNotEqual(result["verdict"], "legit")

    def test_url_route_renders_report(self):
        response = self.client.post("/analyze/url", data={"url": "https://example.com/", "lang": "en"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"example.com", response.data)

    def test_url_route_empty_input_redirects(self):
        response = self.client.post("/analyze/url", data={"url": "  "})
        self.assertEqual(response.status_code, 302)

    def test_pdf_route_renders_report_and_cleans_upload(self):
        import pikepdf

        buffer = io.BytesIO()
        pdf = pikepdf.new()
        pdf.add_blank_page()
        pdf.save(buffer)
        uploads = Path(app_module.UPLOAD_DIR)
        before = set(os.listdir(uploads))

        response = self.client.post(
            "/analyze/pdf",
            data={"pdf_file": (io.BytesIO(buffer.getvalue()), "sample.pdf"), "lang": "en"},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(os.listdir(uploads)), before)

    def test_pdf_route_without_file_redirects(self):
        self.assertEqual(self.client.post("/analyze/pdf", data={}).status_code, 302)


class PEBundleOverrideTests(unittest.TestCase):
    def setUp(self):
        pe_routes._service = None
        self.addCleanup(setattr, pe_routes, "_service", None)

    def test_env_override_selects_bundle_directory(self):
        with patch.dict(os.environ, {"LEGIT_LAB_PE_BUNDLE_DIR": "/nonexistent/bundle"}):
            with app_module.app.test_request_context():
                service = pe_routes._get_service()
        self.assertEqual(service.bundle_dir, Path("/nonexistent/bundle"))

    def test_missing_bundle_reports_unavailable_not_crash(self):
        with patch.dict(os.environ, {"LEGIT_LAB_PE_BUNDLE_DIR": "/nonexistent/bundle"}):
            with app_module.app.test_request_context():
                service = pe_routes._get_service()
                service._load_registry_once()
        self.assertTrue(all(v["status"] == "unavailable" for v in service.registry.status.values()))
        self.assertEqual(service.registry.status["hmm"]["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()

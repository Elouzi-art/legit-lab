"""Web UI: every page renders in FR/EN/AR, works offline, and shows real analysis data."""
from __future__ import annotations

import ast
import json
import re
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
for entry in (str(APP_DIR), str(ROOT)):
    if entry in sys.path:
        sys.path.remove(entry)
    sys.path.insert(0, entry)

import app.app as app_module  # noqa: E402

NO_KEY = {"status": "no_api_key", "found": False}


def build_minimal_pe() -> bytes:
    """Reuse the PE fixture builder from the PE integration tests (without importing that module)."""
    source = (ROOT / "tests" / "pe" / "test_flask_integration.py").read_text(encoding="utf-8")
    func = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "build_minimal_pe")
    namespace = {"struct": struct}
    exec(compile(ast.Module([func], []), "fixture", "exec"), namespace)
    return namespace["build_minimal_pe"]()


def row(id_, label, status="ok", verdict="unknown", code="", details=None, link=None, group="file"):
    return {"id": id_, "label": label, "group": group, "status": status, "verdict": verdict,
            "code": code, "details": details or {}, "link": link, "ms": 1}


class UiTestCase(unittest.TestCase):
    def setUp(self):
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()
        env = patch.dict("os.environ", {"LEGIT_LAB_OFFLINE": "1"})
        env.start()
        self.addCleanup(env.stop)

    def pe_post(self, name="sample.exe", data=None, lang="en"):
        import io
        payload = build_minimal_pe() if data is None else data
        return self.client.post("/analyze/pe/report", data={"lang": lang, "pe_file": (io.BytesIO(payload), name)},
                                content_type="multipart/form-data")


class PageTests(UiTestCase):
    def test_pages_render_in_every_language_with_correct_direction(self):
        for lang, direction in (("fr", "ltr"), ("en", "ltr"), ("ar", "rtl")):
            for path in ("/", "/settings"):
                html = self.client.get(path, query_string={"lang": lang}).get_data(as_text=True)
                self.assertIn(f'dir="{direction}"', html, (lang, path))
                self.assertIn(f'lang="{lang}"', html)
                self.assertNotIn("{{", html)
                self.assertNotIn("{%", html)

    def test_homepage_offers_pdf_url_and_pe_forms(self):
        html = self.client.get("/").get_data(as_text=True)
        for action in ("/analyze/pdf", "/analyze/url", "/analyze/pe/report"):
            self.assertIn(f'action="{action}"', html)

    def test_pages_load_no_external_resources(self):
        pages = [self.client.get("/").get_data(as_text=True), self.client.get("/settings").get_data(as_text=True),
                 self.pe_post().get_data(as_text=True)]
        pattern = re.compile(r'<(?:link|script|img|iframe|source)\b[^>]*\b(?:src|href)="https?://', re.I)
        for html in pages:
            self.assertIsNone(pattern.search(html))
            self.assertNotIn("fonts.googleapis.com", html)
            self.assertNotIn("cdn.tailwindcss.com", html)

    def test_referenced_static_files_and_icons_exist(self):
        sprite = (APP_DIR / "static" / "icons.svg").read_text(encoding="utf-8")
        for template in (APP_DIR / "templates").glob("*.html"):
            text = template.read_text(encoding="utf-8")
            for name in re.findall(r"icon\('([a-z0-9-]+)'", text):
                self.assertIn(f'id="i-{name}"', sprite, f"{template.name}: missing icon {name}")
        for asset in ("css/app.css", "js/app.js", "icons.svg"):
            self.assertGreater((APP_DIR / "static" / asset).stat().st_size, 500, asset)
        css = (APP_DIR / "static" / "css" / "app.css").read_text(encoding="utf-8")
        for font in re.findall(r"url\(\.\./fonts/([^)]+)\)", css):
            self.assertTrue((APP_DIR / "static" / "fonts" / font).is_file(), font)

    def test_settings_lists_every_key_and_source(self):
        html = self.client.get("/settings").get_data(as_text=True)
        for name in app_module.settings_store.KEY_NAMES:
            self.assertIn(f'name="{name}"', html)
        for label in ("CIRCL hashlookup", "MalwareBazaar", "AbuseIPDB", "Shodan InternetDB", "RDAP (domain age)"):
            self.assertIn(label, html)


class PEReportTests(UiTestCase):
    def test_report_shows_models_features_and_hash(self):
        response = self.pe_post()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        for label in ("Decision Tree", "Random Forest", "K-Means", "HMM", "SHA-256", "AddressOfEntryPoint"):
            self.assertIn(label, html)
        self.assertIn("NOT TRAINED", html)  # no model bundle in the test environment
        self.assertIn("UNAVAILABLE", html)  # HMM is unavailable by design

    def test_report_embeds_valid_json_export(self):
        html = self.pe_post().get_data(as_text=True)
        payload = re.search(r'<script type="application/json" id="report-json">(.*?)</script>', html, re.S).group(1)
        data = json.loads(payload)
        self.assertEqual(data["filename"], "sample.exe")
        self.assertIn("intel", data)
        self.assertEqual(data["models"]["hmm"]["status"], "unavailable")

    def test_reputation_results_are_displayed_and_drive_the_verdict(self):
        rows = [row("malwarebazaar", "MalwareBazaar", "ok", "malicious", "known_malware",
                    {"signature": "AgentTesla", "file_type": "exe", "first_seen": "2026-01-01"},
                    "https://bazaar.abuse.ch/sample/x/"),
                row("circl", "CIRCL hashlookup", "not_found", "unknown", "not_found")]
        with patch.object(app_module.intel, "run_lookups", return_value=rows):
            html = self.pe_post().get_data(as_text=True)
        self.assertIn("AgentTesla", html)
        self.assertIn("MALICIOUS", html)
        self.assertIn("https://bazaar.abuse.ch/sample/x/", html)
        self.assertIn('rel="noopener noreferrer"', html)

    def test_known_good_hash_is_the_only_legitimate_signal(self):
        rows = [row("circl", "CIRCL hashlookup", "ok", "clean", "known_good",
                    {"trust": 100, "name": "notepad.exe", "source": "NSRL"})]
        with patch.object(app_module.intel, "run_lookups", return_value=rows):
            html = self.pe_post().get_data(as_text=True)
        self.assertIn("notepad.exe", html)
        self.assertIn("LEGITIMATE", html)

    def test_untrusted_provider_data_is_escaped_in_html_and_json(self):
        rows = [row("malwarebazaar", "MalwareBazaar", "ok", "malicious", "known_malware",
                    {"signature": "<script>alert(1)</script>", "file_type": "exe", "first_seen": "x"})]
        with patch.object(app_module.intel, "run_lookups", return_value=rows):
            html = self.pe_post().get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        payload = re.search(r'<script type="application/json" id="report-json">(.*?)</script>', html, re.S).group(1)
        self.assertNotIn("</script>", payload)  # cannot break out of the JSON block
        json.loads(payload)

    def test_reputation_failure_never_hides_the_static_analysis(self):
        with patch.object(app_module.intel, "run_lookups", side_effect=RuntimeError("boom")):
            response = self.pe_post()
        self.assertEqual(response.status_code, 200)
        self.assertIn("Decision Tree", response.get_data(as_text=True))

    def test_errors_are_html_with_the_same_status_codes_as_the_api(self):
        cases = [(self.pe_post("a.txt"), 415, "Only .exe and .dll"),
                 (self.pe_post("a.exe", b"NOPE" * 10), 400, "Invalid DOS signature"),
                 (self.client.post("/analyze/pe/report", data={}), 400, "Missing pe_file")]
        for response, status, message in cases:
            self.assertEqual(response.status_code, status)
            self.assertIn("text/html", response.content_type)
            self.assertIn(message, response.get_data(as_text=True))

    def test_unknown_language_falls_back_to_french(self):
        response = self.pe_post(lang="zz")
        self.assertIn('lang="fr"', response.get_data(as_text=True))

    def test_json_api_is_unchanged(self):
        import io
        response = self.client.post("/analyze/pe", data={"pe_file": (io.BytesIO(build_minimal_pe()), "t.exe")},
                                    content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content_type, "application/json")
        self.assertNotIn("intel", response.get_json())


class URLReportTests(UiTestCase):
    def test_url_report_merges_legacy_and_new_sources(self):
        patches = (
            patch.object(app_module.api_clients, "virustotal_url", return_value=dict(NO_KEY, status="skipped")),
            patch.object(app_module.api_clients, "urlhaus_url", return_value={"status": "ok", "found": False}),
            patch.object(app_module.api_clients, "safe_browsing_url", return_value=dict(NO_KEY, status="skipped")),
            patch.object(app_module.llm_report, "generate_summary", return_value={"status": "ok", "source": "template", "text": "stub"}),
            patch.object(app_module.intel, "indicators_for_url", return_value={"url": "http://p.test/", "domain": "p.test"}),
            patch.object(app_module.intel, "run_lookups", return_value=[
                row("phishtank", "PhishTank", "ok", "malicious", "phish_listed", group="url")]),
        )
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        html = self.client.post("/analyze/url", data={"url": "http://p.test/", "lang": "en"}).get_data(as_text=True)
        for label in ("VirusTotal", "URLhaus", "Google Safe Browsing", "PhishTank"):
            self.assertIn(label, html)
        self.assertIn("Verified phishing URL", html)
        self.assertIn("MALICIOUS", html)  # one malicious reputation source raises the final verdict
        self.assertIn("p.test", html)


if __name__ == "__main__":
    unittest.main()

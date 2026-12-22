"""Flask integration and legacy-route regression tests for PE upload."""
from __future__ import annotations

import io
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

APP_DIR = Path(__file__).resolve().parents[2] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import app.app as app_module
from app.routes import pe as pe_routes


def build_minimal_pe() -> bytes:
    """Build a tiny valid PE32 executable fixture; it is never executed."""
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH", image, 0x84,
        0x014C, 1, 0, 0, 0, 224, 0x010F,
    )

    optional = memoryview(image)[0x98:0x98 + 224]
    struct.pack_into("<HBB", optional, 0, 0x010B, 14, 0)
    struct.pack_into(
        "<IIIIIIIII", optional, 4,
        0x200, 0x200, 0, 0x1000, 0x1000, 0x2000,
        0x400000, 0x1000, 0x200,
    )
    struct.pack_into("<HHHHHH", optional, 40, 6, 0, 1, 0, 6, 0)
    struct.pack_into("<IIII", optional, 52, 0, 0x2000, 0x200, 0)
    struct.pack_into("<HH", optional, 68, 3, 0x8160)
    struct.pack_into("<IIIIII", optional, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    section_offset = 0x98 + 224
    image[section_offset:section_offset + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI", image, section_offset + 8,
        0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020,
    )
    image[0x200:0x204] = b"\xC3\x90\x90\x90"
    return bytes(image)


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

    def test_valid_pe_runs_static_pipeline_without_trained_models(self):
        pe_routes._service = None
        response = self.client.post(
            "/analyze/pe",
            data={"pe_file": (io.BytesIO(build_minimal_pe()), "synthetic.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        result = response.get_json()
        self.assertEqual(result["filename"], "synthetic.exe")
        self.assertEqual(result["feature_schema_version"], "pe-chapter04-v1")
        self.assertEqual(result["features"]["NumberOfSections"], 1)
        self.assertEqual(result["features"]["MajorLinkerVersion"], 14)
        self.assertEqual(result["models"]["decision_tree"]["status"], "not_trained")
        self.assertEqual(result["models"]["hmm"]["status"], "unavailable")
        self.assertEqual(result["verdict"], "unknown")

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


    def test_parser_failure_removes_temporary_file(self):
        class FailingService:
            def __init__(self):
                self.received_path = None

            def analyze(self, path):
                self.received_path = Path(path)
                raise pe_routes.PEExtractionError("synthetic parser failure")

        service = FailingService()
        with patch.object(pe_routes, "_get_service", return_value=service):
            response = self.client.post(
                "/analyze/pe",
                data={"pe_file": (io.BytesIO(b"MZsynthetic-test-data"), "sample.exe")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 400)
        self.assertIsNotNone(service.received_path)
        self.assertFalse(service.received_path.exists())

    def test_unexpected_analysis_failure_removes_temporary_file(self):
        class FailingService:
            def __init__(self):
                self.received_path = None

            def analyze(self, path):
                self.received_path = Path(path)
                raise RuntimeError("synthetic internal failure")

        service = FailingService()
        with patch.object(pe_routes, "_get_service", return_value=service):
            response = self.client.post(
                "/analyze/pe",
                data={"pe_file": (io.BytesIO(b"MZsynthetic-test-data"), "sample.exe")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 500)
        self.assertIsNotNone(service.received_path)
        self.assertFalse(service.received_path.exists())

    def test_mz_file_with_malformed_pe_headers_is_rejected_and_cleaned(self):
        pe_routes._service = None
        response = self.client.post(
            "/analyze/pe",
            data={"pe_file": (io.BytesIO(b"MZ" + b"not-a-valid-pe"), "broken.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)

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

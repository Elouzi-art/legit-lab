"""Windows PE upload endpoint; static parsing only."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

if __package__ and __package__.startswith("app."):
    from app.services.pe_analysis_service import PEAnalysisService
    from app.ml.pe.feature_extractor import (
        MAX_PE_FILE_SIZE_BYTES,
        PEExtractionError,
    )
else:
    from services.pe_analysis_service import PEAnalysisService
    from ml.pe.feature_extractor import MAX_PE_FILE_SIZE_BYTES, PEExtractionError

pe_bp = Blueprint("pe", __name__)
# Flat modules living next to app.py (the same layout in "python app.py", gunicorn and tests).
import intel
import report_helpers
from i18n import TRANSLATIONS, t

_ALLOWED_EXTENSIONS = {".exe", ".dll"}
_service = None


def _get_service():
    global _service
    if _service is None:
        # Optional trusted location (e.g. a read-only volume) for a verified
        # release bundle; defaults to the in-repo, truthfully "not trained" bundle.
        override = os.environ.get("LEGIT_LAB_PE_BUNDLE_DIR", "").strip()
        bundle = (
            Path(override)
            if override
            else Path(current_app.root_path) / "ml" / "pe" / "artifacts"
        )
        _service = PEAnalysisService(bundle)
    return _service


@pe_bp.errorhandler(RequestEntityTooLarge)
def handle_pe_upload_too_large(_error):
    return jsonify({"error": "Upload exceeds configured size limit"}), 413


def _analyze_upload():
    """Validate the upload and analyze it statically (the file is never executed).

    Returns (analysis, None) on success or (None, (message, http_status)) on failure.
    Shared by the JSON API route and the HTML report route so both enforce the same checks.
    """
    try:
        upload = request.files.get("pe_file")
    except RequestEntityTooLarge:
        return None, ("Upload exceeds configured size limit", 413)
    if upload is None or not upload.filename:
        return None, ("Missing pe_file upload", 400)

    original_name = secure_filename(upload.filename) or "uploaded-binary"
    suffix = Path(original_name).suffix.lower()
    if suffix not in _ALLOWED_EXTENSIONS:
        return None, ("Only .exe and .dll files are accepted", 415)

    configured_limit = current_app.config.get("MAX_CONTENT_LENGTH")
    limit = min(
        configured_limit or MAX_PE_FILE_SIZE_BYTES,
        MAX_PE_FILE_SIZE_BYTES,
    )
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="legitlab-pe-", suffix=suffix, delete=False) as tmp:
            temp_path = tmp.name
            total = 0
            while True:
                chunk = upload.stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    return None, ("Upload exceeds configured size limit", 413)
                tmp.write(chunk)

        with open(temp_path, "rb") as stream:
            if stream.read(2) != b"MZ":
                return None, ("Invalid DOS signature", 400)

        analysis = _get_service().analyze(temp_path)
        # Do not expose the server-side temporary filename in the report.
        analysis["filename"] = original_name
        return analysis, None
    except PEExtractionError as exc:
        return None, (str(exc), 400)
    except RequestEntityTooLarge:
        return None, ("Upload exceeds configured size limit", 413)
    except Exception:
        current_app.logger.exception("PE analysis failed")
        return None, ("PE analysis failed safely", 500)
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                current_app.logger.warning("Could not remove temporary PE upload")


@pe_bp.post("/analyze/pe")
def analyze_pe():
    analysis, error = _analyze_upload()
    if error:
        message, status = error
        return jsonify({"error": message}), status
    return jsonify(analysis), 200


@pe_bp.post("/analyze/pe/report")
def analyze_pe_report():
    """HTML report: static analysis + ML models + hash reputation (only the SHA-256 leaves the server)."""
    try:
        lang = request.form.get("lang", "fr")
    except RequestEntityTooLarge:
        lang = "fr"
    lang = lang if lang in TRANSLATIONS else "fr"
    analysis, error = _analyze_upload()
    if error:
        message, status = error
        return render_template("error.html", t=t(lang), lang=lang, message=message, nav="analyze"), status
    try:
        rows = intel.run_lookups(intel.indicators_for_hash(analysis.get("sha256", "")),
                                 report_helpers.collect_keys())
    except Exception:  # a broken reputation source must never hide the static analysis
        current_app.logger.exception("Threat-intel lookup failed")
        rows = []
    analysis["intel"] = rows
    analysis["final_verdict"] = intel.overall(rows)
    return render_template("pe_report.html", t=t(lang), lang=lang, analysis=analysis, rows=rows,
                           cov=intel.counts(rows), nav="analyze")

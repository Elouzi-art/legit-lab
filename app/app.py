# -*- coding: utf-8 -*-
"""
Lab de Triage de Légitimité — application Flask.
Analyse un PDF ou une URL via heuristiques statiques, API externes
(VirusTotal, URLhaus, Safe Browsing) et un modèle ML, puis génère
un rapport multilingue (FR/EN/AR), avec synthèse optionnelle par LLM.
"""
import os
import secrets
import uuid
from flask import Flask, render_template, request, redirect, url_for
from werkzeug.utils import secure_filename

from concurrent.futures import ThreadPoolExecutor

import pdf_analysis
import url_analysis
import api_clients
import ml_model
import llm_report
import settings_store
import module_summaries
import intel
import report_helpers
from i18n import t, TRANSLATIONS

BASE_DIR = os.path.dirname(__file__)
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB max upload
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)


def combine_verdict(*scores_and_verdicts):
    """Combine plusieurs verdicts partiels en un verdict final prudent."""
    order = {"malicious": 3, "suspicious": 2, "legit": 1, "unknown": 0}
    worst = "unknown"
    for verdict in scores_and_verdicts:
        if verdict and order.get(verdict, 0) > order.get(worst, 0):
            worst = verdict
    return worst


@app.template_filter("intel_text")
def _intel_text_filter(result, translations):
    return intel.intel_text(result, translations)


def _page(template, lang, **ctx):
    return render_template(template, t=t(lang), lang=lang, **ctx)


@app.route("/")
def index():
    lang = request.args.get("lang", "fr")
    return _page("index.html", lang, langs=list(TRANSLATIONS.keys()), switch_endpoint="index",
                 nav="analyze", sources=report_helpers.sources_summary())


@app.route("/healthz")
def healthz():
    """Liveness probe: no external calls, no model loading, no training."""
    return {"status": "ok"}, 200


@app.route("/settings", methods=["GET", "POST"])
def settings_route():
    lang = request.args.get("lang") or request.form.get("lang", "fr")
    saved = False
    if request.method == "POST":
        settings_store.save_keys(request.form)
        saved = True
    status = settings_store.status_for_session()
    return _page("settings.html", lang, langs=list(TRANSLATIONS.keys()), switch_endpoint="settings_route",
                 nav="settings", status=status, key_names=settings_store.KEY_NAMES, saved=saved,
                 sources=report_helpers.sources_summary())


def _url_intel(url, keys):
    """Indicators (domain, resolved public IP) plus every free reputation lookup; never raises."""
    try:
        indicators = intel.indicators_for_url(url)
        return indicators, intel.run_lookups(indicators, keys)
    except Exception:  # a broken source must never break the report
        app.logger.exception("Threat-intel lookup failed")
        return {}, []


@app.route("/analyze/pdf", methods=["POST"])
def analyze_pdf_route():
    lang = request.form.get("lang", "fr")
    file = request.files.get("pdf_file")
    if not file or file.filename == "":
        return redirect(url_for("index", lang=lang))
    safe_name = secure_filename(file.filename) or "upload.pdf"
    fname = f"{uuid.uuid4().hex}_{safe_name}"
    fpath = os.path.join(UPLOAD_DIR, fname)
    file.save(fpath)
    try:
        static_result = pdf_analysis.analyze_pdf(fpath)
        keys = report_helpers.collect_keys()
        sha256 = api_clients.hash_file(fpath)
        urls_in_pdf = static_result.get("urls_found", [])[:5]
        urlhaus_key = keys["URLHAUS_AUTH_KEY"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            intel_future = pool.submit(intel.run_lookups, intel.indicators_for_hash(sha256), keys,
                                       exclude=("virustotal_hash",))  # VirusTotal is queried below
            vt_future = pool.submit(api_clients.virustotal_file, fpath, api_key=keys["VT_API_KEY"])
            urlhaus_results = list(pool.map(lambda u: api_clients.urlhaus_url(u, api_key=urlhaus_key), urls_in_pdf))
            vt_result = vt_future.result()
            try:
                intel_results = intel_future.result()
            except Exception:
                app.logger.exception("Threat-intel lookup failed")
                intel_results = []
        final_verdict = combine_verdict(static_result["verdict"], _vt_file_verdict(vt_result),
                                        report_helpers.intel_vote(intel_results))
        analysis = {"filename": file.filename, "sha256": sha256, "static": static_result, "virustotal": vt_result,
            "urlhaus_on_embedded_urls": list(zip(urls_in_pdf, urlhaus_results)), "intel": intel_results,
            "ml": {"status": "not_applicable_for_pdf"}, "final_verdict": final_verdict}
        summary = llm_report.generate_summary(analysis, lang,
            gemini_key=keys["GEMINI_API_KEY"], deepseek_key=keys["DEEPSEEK_API_KEY"])
        module_conclusions = {"static": module_summaries.static_summary(static_result, lang),
            "virustotal": module_summaries.virustotal_summary(vt_result, lang)}
        rows = report_helpers.legacy_rows(analysis, "pdf") + intel_results
        return _page("report.html", lang, analysis=analysis, summary=summary, kind="pdf",
                     module_conclusions=module_conclusions, rows=rows, cov=intel.counts(rows), nav="analyze")
    finally:
        try:
            os.remove(fpath)
        except OSError:
            pass


@app.route("/analyze/url", methods=["POST"])
def analyze_url_route():
    lang = request.form.get("lang", "fr")
    target_url = request.form.get("url", "").strip()
    if not target_url:
        return redirect(url_for("index", lang=lang))
    if not target_url.lower().startswith(("http://", "https://")):
        target_url = "http://" + target_url
    static_result = url_analysis.analyze_url(target_url)
    # Independent reputation lookups run concurrently: total wait = slowest one, not the sum.
    # Keys are resolved here (request context), not inside the worker threads.
    keys = report_helpers.collect_keys()
    with ThreadPoolExecutor(max_workers=4) as pool:
        vt_future = pool.submit(api_clients.virustotal_url, target_url, api_key=keys["VT_API_KEY"])
        urlhaus_future = pool.submit(api_clients.urlhaus_url, target_url, api_key=keys["URLHAUS_AUTH_KEY"])
        gsb_future = pool.submit(api_clients.safe_browsing_url, target_url, api_key=keys["GSB_API_KEY"])
        intel_future = pool.submit(_url_intel, target_url, keys)
        vt_result = vt_future.result()
        urlhaus_result = urlhaus_future.result()
        gsb_result = gsb_future.result()
        indicators, intel_results = intel_future.result()
    ml_result = ml_model.predict_url(target_url)
    final_verdict = combine_verdict(static_result["verdict"], _vt_url_verdict(vt_result),
        "malicious" if urlhaus_result.get("found") else None,
        "malicious" if gsb_result.get("found") else None, ml_result.get("verdict"),
        report_helpers.intel_vote(intel_results))
    analysis = {"url": target_url, "indicators": indicators, "static": static_result, "virustotal": vt_result,
        "urlhaus": urlhaus_result, "safe_browsing": gsb_result, "intel": intel_results, "ml": ml_result,
        "final_verdict": final_verdict}
    summary = llm_report.generate_summary(analysis, lang,
        gemini_key=keys["GEMINI_API_KEY"], deepseek_key=keys["DEEPSEEK_API_KEY"])
    module_conclusions = {"static": module_summaries.static_summary(static_result, lang),
        "virustotal": module_summaries.virustotal_summary(vt_result, lang),
        "urlhaus": module_summaries.urlhaus_summary(urlhaus_result, lang),
        "safe_browsing": module_summaries.safe_browsing_summary(gsb_result, lang),
        "ml": module_summaries.ml_summary(ml_result, lang)}
    rows = report_helpers.legacy_rows(analysis, "url") + intel_results
    return _page("report.html", lang, analysis=analysis, summary=summary, kind="url",
                 module_conclusions=module_conclusions, rows=rows, cov=intel.counts(rows), nav="analyze")


def _vt_file_verdict(vt_result):
    if vt_result.get("status") != "ok" or not vt_result.get("found"):
        return None
    stats = vt_result.get("stats", {})
    if stats.get("malicious", 0) > 0: return "malicious"
    if stats.get("suspicious", 0) > 0: return "suspicious"
    return "legit"


def _vt_url_verdict(vt_result):
    return _vt_file_verdict(vt_result)


# Keep the legacy URL/PDF route handlers untouched. Import the PE blueprint
# correctly both when running "python app.py" and when importing app.app in tests.
if __package__:
    from .routes.pe import pe_bp
else:
    from routes.pe import pe_bp

app.register_blueprint(pe_bp)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

# -*- coding: utf-8 -*-
"""Glue between the analysis routes and the templates (no Flask routing here)."""
from __future__ import annotations

import intel
import settings_store


def collect_keys() -> dict:
    """Resolve every API key once, inside the request context (session first, then environment)."""
    return {name: settings_store.get_key(name) for name in settings_store.KEY_NAMES}


def sources_summary() -> dict:
    rows = intel.catalog(collect_keys())
    return {"rows": rows, "total": len(rows), "ready": sum(1 for r in rows if r["state"] == "ready")}


def _row(id_: str, label: str, group: str, status: str, verdict: str = "unknown", code: str = "",
         details: dict | None = None, link: str | None = None) -> dict:
    return {"id": id_, "label": label, "group": group, "status": status, "verdict": verdict,
            "code": code, "details": details or {}, "link": link, "ms": 0}


def _from_legacy(id_: str, label: str, result: dict, *, listed_code: str = "", vt: bool = False) -> dict:
    """Normalize the original api_clients results (VirusTotal / URLhaus / Safe Browsing)."""
    status = result.get("status")
    if status == "skipped":
        return _row(id_, label, "url", "skipped", code="no_key")
    if status == "error":
        return _row(id_, label, "url", "error", "unknown", "error", {"message": str(result.get("message", ""))[:200]})
    if vt:
        link = result.get("permalink")
        if not result.get("found"):
            return _row(id_, label, "url", "not_found", code="not_found", link=link)
        stats = result.get("stats", {})
        verdict = ("malicious" if stats.get("malicious", 0) > 0 else
                   "suspicious" if stats.get("suspicious", 0) > 0 else "clean")
        return _row(id_, label, "url", "ok", verdict, "vt_stats",
                    {k: stats.get(k, 0) for k in ("malicious", "suspicious", "harmless")}, link)
    if result.get("found"):
        return _row(id_, label, "url", "ok", "malicious", listed_code, {"threat": result.get("threat", "?")})
    return _row(id_, label, "url", "not_found", code="not_found")


def legacy_rows(analysis: dict, kind: str) -> list[dict]:
    rows = []
    if analysis.get("virustotal") is not None:
        rows.append(_from_legacy("virustotal", "VirusTotal", analysis["virustotal"], vt=True))
    if kind == "url":
        rows.append(_from_legacy("urlhaus", "URLhaus", analysis["urlhaus"], listed_code="urlhaus_listed"))
        rows.append(_from_legacy("safe_browsing", "Google Safe Browsing", analysis["safe_browsing"],
                                 listed_code="gsb_listed"))
    return rows


def intel_vote(results: list[dict]) -> str | None:
    """Vote to merge into the legacy final verdict (None = no opinion)."""
    verdict = intel.overall(results)
    return verdict if verdict in ("malicious", "suspicious") else None

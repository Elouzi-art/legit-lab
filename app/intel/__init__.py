# -*- coding: utf-8 -*-
"""Runs the free threat-intel providers concurrently and normalizes their output.

Policy knobs (environment):
- LEGIT_LAB_OFFLINE=1          no third-party lookup at all.
- LEGIT_LAB_NONCOMMERCIAL=1    enables providers whose free terms are non-commercial
                               (OpenPhish community feed, Shodan InternetDB). Setting it
                               is your declaration that your use is non-commercial.
- INTEL_TIMEOUT / INTEL_DEADLINE  per-request / global wait, in seconds (8 / 12).
- LEGIT_LAB_RESOLVE_DNS=0      do not resolve the URL host to an IP (skips AbuseIPDB/InternetDB).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlsplit

from . import providers
from .providers import KEY_NAMES, REGISTRY

__all__ = ["run_lookups", "indicators_for_url", "indicators_for_hash", "overall", "catalog", "counts",
           "KEY_NAMES", "REGISTRY", "intel_text"]

DEADLINE = float(os.environ.get("INTEL_DEADLINE", "12"))
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def resolve_public_ip(host: str, timeout: float = 3.0) -> str | None:
    """First public IP of a host, or None (private/loopback/unresolvable).

    A DNS lookup reaches the resolver (and possibly the site's name server), never the site itself.
    """
    if _is_public(host):
        return host
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(socket.getaddrinfo, host, None)
        try:
            infos = future.result(timeout=timeout)
        except Exception:
            return None
    for info in infos:
        address = info[4][0]
        if _is_public(address):
            return address
    return None


def indicators_for_url(url: str, resolve: bool | None = None) -> dict:
    host = (urlsplit(url).hostname or "").lower()
    ind = {"url": url}
    if not host:
        return ind
    if _is_public(host) or ":" in host:
        if _is_public(host):
            ind["ip"] = host
        return ind
    ind["domain"] = host
    do_resolve = resolve if resolve is not None else os.environ.get("LEGIT_LAB_RESOLVE_DNS", "1") != "0"
    if do_resolve and not _truthy(os.environ.get("LEGIT_LAB_OFFLINE")):
        ip = resolve_public_ip(host)
        if ip:
            ind["ip"] = ip
    return ind


def indicators_for_hash(sha256: str) -> dict:
    return {"sha256": sha256.lower()} if sha256 and _SHA256.match(sha256) else {}


def _state(provider: dict, ind: dict, keys: dict, env: dict) -> tuple[str, str]:
    """('run'|'disabled'|'skipped', reason_code)."""
    if _truthy(env.get("LEGIT_LAB_OFFLINE")):
        return "disabled", "offline"
    if provider.get("optin") and not _truthy(env.get(provider["optin"])):
        return "disabled", "optin"
    if provider["key"] and not keys.get(provider["key"]) and not provider.get("key_optional"):
        return "skipped", "no_key"
    return "run", ""


def _safe_link(link) -> str | None:
    """Only http(s) links are ever rendered: provider data is untrusted (no javascript:/data: URLs)."""
    if isinstance(link, str) and link.lower().startswith(("https://", "http://")):
        return link
    return None


def _friendly(exc: Exception, secrets: list[str]) -> str:
    """Short, safe error text for the report (no URLs, no library internals, no keys)."""
    import requests

    if isinstance(exc, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "unreachable"
    if isinstance(exc, requests.exceptions.HTTPError):
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            return f"key rejected (HTTP {status})"
        if status:
            return f"HTTP {status}"
    return _redact(str(exc), secrets)[:120]


def _redact(message: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            message = message.replace(secret, "***")
    return message[:200]


def run_lookups(indicators: dict, keys: dict, *, env: dict | None = None,
                deadline: float | None = None, exclude: tuple = ()) -> list[dict]:
    """Query every applicable provider concurrently. ``keys`` maps key name -> value.

    Returns one dict per provider (registry order): id, label, group, status, verdict, code,
    details, link, ms. Statuses: ok | not_found | skipped | disabled | error.
    """
    env = os.environ if env is None else env
    deadline = DEADLINE if deadline is None else deadline
    secrets = [v for v in keys.values() if v]
    plan = []
    for provider in REGISTRY:
        if provider["id"] in exclude or not any(indicators.get(name) for name in provider["needs"]):
            continue
        state, reason = _state(provider, indicators, keys, env)
        plan.append((provider, state, reason))

    base = lambda p: {"id": p["id"], "label": p["label"], "group": p["group"], "ms": 0}  # noqa: E731
    results: dict[str, dict] = {}
    runnable = [(p, s, r) for p, s, r in plan if s == "run"]
    for provider, state, reason in plan:
        if state != "run":
            results[provider["id"]] = {**base(provider), **providers._res(state, "unknown", reason)}

    if runnable:
        pool = ThreadPoolExecutor(max_workers=min(8, len(runnable)))
        started = {}
        futures = {}
        for provider, _s, _r in runnable:
            started[provider["id"]] = time.monotonic()
            futures[pool.submit(provider["func"], indicators, keys.get(provider["key"] or "", ""))] = provider
        done, pending = wait(futures, timeout=deadline)
        for future in done:
            provider = futures[future]
            ms = int((time.monotonic() - started[provider["id"]]) * 1000)
            try:
                outcome = future.result()
            except Exception as exc:  # network error, quota, bad JSON ...
                outcome = providers._res("error", "unknown", "error", {"message": _friendly(exc, secrets)})
            results[provider["id"]] = {**base(provider), **outcome, "ms": ms,
                                       "link": _safe_link(outcome.get("link"))}
        for future in pending:
            provider = futures[future]
            results[provider["id"]] = {**base(provider),
                                       **providers._res("error", "unknown", "error", {"message": "timeout"})}
        pool.shutdown(wait=False, cancel_futures=True)  # never block the request on a slow tier

    return [results[p["id"]] for p, _s, _r in plan]


def overall(results: list[dict]) -> str:
    """malicious > suspicious > legit (only when a strong clean source exists) > unknown."""
    verdicts = [r["verdict"] for r in results if r["status"] == "ok"]
    if "malicious" in verdicts:
        return "malicious"
    if "suspicious" in verdicts:
        return "suspicious"
    if any(r["status"] == "ok" and r["code"] == "known_good" for r in results):
        return "legit"
    return "unknown"


def counts(results: list[dict]) -> dict:
    ok = [r for r in results if r["status"] in ("ok", "not_found")]
    return {
        "queried": len(ok),
        "flagged": sum(1 for r in results if r["status"] == "ok" and r["verdict"] in ("malicious", "suspicious")),
        "total": len(results),
        "unavailable": sum(1 for r in results if r["status"] in ("skipped", "disabled", "error")),
    }


def catalog(keys: dict, env: dict | None = None) -> list[dict]:
    """Provider list with its current availability (for the settings page)."""
    env = os.environ if env is None else env
    rows = []
    for p in REGISTRY:
        offline = _truthy(env.get("LEGIT_LAB_OFFLINE"))
        if offline:
            state = "offline"
        elif p.get("optin") and not _truthy(env.get(p["optin"])):
            state = "optin"
        elif p["key"] and not keys.get(p["key"]) and not p.get("key_optional"):
            state = "needs_key"
        else:
            state = "ready"
        rows.append({"id": p["id"], "label": p["label"], "group": p["group"], "key": p["key"], "state": state})
    return rows


class _Safe(dict):
    def __missing__(self, key):
        return "?"


def intel_text(result: dict, t: dict) -> str:
    """Localized one-line summary for a provider result (``t`` = translation dict)."""
    status, code = result.get("status"), result.get("code")
    if status in ("skipped", "disabled"):
        template = t.get(f"intel_{code}") or t.get("intel_generic")
    elif status == "error":
        message = (result.get("details") or {}).get("message")
        template = t.get(f"intel_err_{message}") or t.get("intel_error")
    else:
        template = t.get(f"intel_{code}") or t.get("intel_generic")
    template = template or ""
    try:
        return template.format_map(_Safe(result.get("details") or {}))
    except (ValueError, IndexError):
        return template

# -*- coding: utf-8 -*-
"""Free threat-intelligence providers (hash, URL/phishing, domain/IP).

Rules every provider follows:
- Only hashes, URLs, domains and public IPs leave the server. Never a file.
- API keys travel in HTTP headers, never in URLs (so they cannot leak through
  exception messages or logs).
- A provider returns structured data (a machine ``code`` plus ``details``);
  the web layer turns that into FR/EN/AR text. Nothing here is localized.
- No new dependency: only ``requests`` and the standard library.

Indicators dict (all optional): sha256, url, domain, ip.
"""
from __future__ import annotations

import base64
import os
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests
import tldextract

TIMEOUT = float(os.environ.get("INTEL_TIMEOUT", "8"))
USER_AGENT = "Legit-Lab/2 (+https://github.com/Elouzi-art/legit-lab)"
OTX_SUSPICIOUS_PULSES = 5  # a single pulse mention is not evidence of maliciousness
NEW_DOMAIN_DAYS = 30
FEED_TTL_SECONDS = 12 * 3600  # OpenPhish community feed refreshes every 12 h
FEED_MAX_BYTES = 15 * 1024 * 1024

_extract = tldextract.TLDExtract(suffix_list_urls=())  # bundled snapshot, never the network


def _http(method: str, url: str, **kwargs) -> requests.Response:
    """Single network entry point (tests patch this)."""
    kwargs.setdefault("timeout", TIMEOUT)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    headers.update(kwargs.pop("headers", None) or {})
    return requests.request(method, url, headers=headers, **kwargs)


def _res(status: str, verdict: str = "unknown", code: str = "", details: dict | None = None,
         link: str | None = None) -> dict:
    return {"status": status, "verdict": verdict, "code": code, "details": details or {}, "link": link}


def _not_found() -> dict:
    return _res("not_found", "unknown", "not_found")


def _json(response: requests.Response) -> dict:
    data = response.json()
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------- hashes
def circl_hashlookup(ind: dict, key: str) -> dict:
    """Known-good file database (NSRL and others). No key. Counters false positives."""
    h = ind["sha256"].lower()
    r = _http("GET", f"https://hashlookup.circl.lu/lookup/sha256/{h}")
    if r.status_code == 404:
        return _not_found()
    r.raise_for_status()
    d = _json(r)
    try:
        trust = int(d.get("hashlookup:trust"))
    except (TypeError, ValueError):
        trust = None
    details = {"trust": trust if trust is not None else "?", "name": d.get("FileName") or "?",
               "source": d.get("source") or "?"}
    if trust is not None and trust >= 50:
        return _res("ok", "clean", "known_good", details)
    return _res("ok", "unknown", "known_low_trust", details)


def malwarebazaar(ind: dict, key: str) -> dict:
    h = ind["sha256"].lower()
    r = _http("POST", "https://mb-api.abuse.ch/api/v1/", headers={"Auth-Key": key},
              data={"query": "get_info", "hash": h})
    r.raise_for_status()
    d = _json(r)
    status = d.get("query_status")
    if status == "hash_not_found":
        return _not_found()
    if status != "ok":
        raise RuntimeError(f"MalwareBazaar: {status}")
    item = (d.get("data") or [{}])[0]
    details = {"signature": item.get("signature") or "?", "file_type": item.get("file_type") or "?",
               "first_seen": item.get("first_seen") or "?"}
    return _res("ok", "malicious", "known_malware", details, f"https://bazaar.abuse.ch/sample/{h}/")


def virustotal_hash(ind: dict, key: str) -> dict:
    h = ind["sha256"].lower()
    r = _http("GET", f"https://www.virustotal.com/api/v3/files/{h}", headers={"x-apikey": key})
    link = f"https://www.virustotal.com/gui/file/{h}"
    if r.status_code == 404:
        return _res("not_found", "unknown", "not_found", link=link)
    r.raise_for_status()
    stats = (((_json(r).get("data") or {}).get("attributes") or {}).get("last_analysis_stats")) or {}
    details = {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
               "harmless": stats.get("harmless", 0)}
    verdict = ("malicious" if details["malicious"] > 0 else
               "suspicious" if details["suspicious"] > 0 else "clean")
    return _res("ok", verdict, "vt_stats", details, link)


def hybrid_analysis(ind: dict, key: str) -> dict:
    h = ind["sha256"].lower()
    r = _http("GET", f"https://www.hybrid-analysis.com/api/v2/overview/{h}",
              headers={"api-key": key, "User-Agent": "Falcon Sandbox"})
    link = f"https://www.hybrid-analysis.com/sample/{h}"
    if r.status_code == 404:
        return _res("not_found", "unknown", "not_found", link=link)
    r.raise_for_status()
    d = _json(r)
    label = str(d.get("verdict") or "").lower()
    verdict = ("malicious" if "malicious" in label else "suspicious" if "suspicious" in label else
               "clean" if label in ("whitelisted", "no specific threat") else "unknown")
    details = {"verdict": d.get("verdict") or "?", "score": d.get("threat_score", "?"),
               "family": d.get("vx_family") or "-"}
    return _res("ok", verdict, "sandbox_verdict", details, link)


def threatfox(ind: dict, key: str) -> dict:
    """IOC database (abuse.ch). Same Auth-Key as URLhaus / MalwareBazaar."""
    terms = [t for t in (ind.get("sha256"), ind.get("url"), ind.get("domain")) if t]
    for term in terms:
        r = _http("POST", "https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": key},
                  json={"query": "search_ioc", "search_term": term, "exact_match": True})
        r.raise_for_status()
        d = _json(r)
        status = d.get("query_status")
        if status == "no_result":
            continue
        if status != "ok":
            raise RuntimeError(f"ThreatFox: {status}")
        item = (d.get("data") or [{}])[0]
        details = {"malware": item.get("malware_printable") or "?", "threat": item.get("threat_type") or "?",
                   "confidence": item.get("confidence_level", "?")}
        return _res("ok", "malicious", "ioc_match", details,
                    "https://threatfox.abuse.ch/browse.php?search=" + quote(f"ioc:{term}", safe=""))
    return _not_found()


def otx(ind: dict, key: str) -> dict:
    """AlienVault OTX: how many community threat reports mention the indicator."""
    if ind.get("sha256"):
        section, value = "file", ind["sha256"].lower()
    elif ind.get("domain"):
        section, value = "domain", ind["domain"]
    else:
        return _not_found()
    r = _http("GET", f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
              headers={"X-OTX-API-KEY": key})
    if r.status_code == 404:
        return _not_found()
    r.raise_for_status()
    d = _json(r)
    count = int((d.get("pulse_info") or {}).get("count") or 0)
    link = f"https://otx.alienvault.com/indicator/{section}/{quote(value, safe='')}"
    if d.get("validation"):
        return _res("ok", "clean", "whitelisted", {"count": count}, link)
    if count == 0:
        return _res("not_found", "unknown", "not_found", link=link)
    verdict = "suspicious" if count >= OTX_SUSPICIOUS_PULSES else "unknown"
    return _res("ok", verdict, "pulses", {"count": count}, link)


# ------------------------------------------------------------ URL / phishing
def phishtank(ind: dict, key: str) -> dict:
    """Verified phishing database. Registration is closed, so the keyless quota applies."""
    app_key = os.environ.get("PHISHTANK_APP_KEY", "")
    payload = {"url": base64.b64encode(ind["url"].encode()).decode(), "format": "json"}
    if app_key:
        payload["app_key"] = app_key
    r = _http("POST", "https://checkurl.phishtank.com/checkurl/", data=payload,
              headers={"User-Agent": "phishtank/legit-lab"})
    if r.status_code == 509:
        raise RuntimeError("PhishTank rate limit reached")
    r.raise_for_status()
    res = _json(r).get("results") or {}
    if res.get("in_database") and str(res.get("valid", "")).lower() in ("y", "true"):
        return _res("ok", "malicious", "phish_listed", {}, res.get("phish_detail_page"))
    return _not_found()


_feed_lock = threading.Lock()
_feed = {"fetched": 0.0, "urls": set(), "hosts": {}}


def _norm_url(url: str) -> str:
    parts = urlsplit(url.strip())
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}{parts.path.rstrip('/')}" + \
        (f"?{parts.query}" if parts.query else "")


def _load_openphish() -> None:
    """Download the community feed (cached 12 h) and match locally: the checked URL is never sent."""
    with _feed_lock:
        if time.time() - _feed["fetched"] < FEED_TTL_SECONDS and _feed["urls"]:
            return
        r = _http("GET", "https://openphish.com/feed.txt", stream=True, headers={"Accept": "text/plain"})
        r.raise_for_status()
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > FEED_MAX_BYTES:
                raise RuntimeError("OpenPhish feed too large")
        urls, hosts = set(), {}
        for line in data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line.startswith(("http://", "https://")):
                urls.add(_norm_url(line))
                host = (urlsplit(line).hostname or "").lower()
                hosts[host] = hosts.get(host, 0) + 1
        _feed.update(fetched=time.time(), urls=urls, hosts=hosts)


def openphish(ind: dict, key: str) -> dict:
    _load_openphish()
    if _norm_url(ind["url"]) in _feed["urls"]:
        return _res("ok", "malicious", "phish_in_feed")
    host = (urlsplit(ind["url"]).hostname or "").lower()
    count = _feed["hosts"].get(host, 0)
    if count:
        return _res("ok", "suspicious", "host_in_feed", {"n": count})
    return _not_found()


def urlscan(ind: dict, key: str) -> dict:
    """Public scans of this host on urlscan.io. The key is optional (higher quota)."""
    host = ind["domain"]
    headers = {"API-Key": key} if key else {}
    r = _http("GET", "https://urlscan.io/api/v1/search/", params={"q": f"domain:{host}", "size": 10},
              headers=headers)
    if r.status_code == 429:
        raise RuntimeError("urlscan.io rate limit reached")
    r.raise_for_status()
    d = _json(r)
    results = d.get("results") or []
    flagged = sum(1 for x in results if (((x.get("verdicts") or {}).get("overall")) or {}).get("malicious"))
    link = f"https://urlscan.io/domain/{quote(host, safe='')}"
    if not results:
        return _res("not_found", "unknown", "not_found", link=link)
    verdict = "suspicious" if flagged else "unknown"
    return _res("ok", verdict, "urlscan", {"total": d.get("total", len(results)), "malicious": flagged}, link)


# --------------------------------------------------------------- domain / IP
def rdap_domain(ind: dict, key: str) -> dict:
    """Registration date from RDAP. Newly registered domains are a classic phishing signal."""
    apex = _extract(ind["domain"]).registered_domain
    if not apex:
        return _not_found()
    r = _http("GET", f"https://rdap.org/domain/{quote(apex, safe='')}", headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        return _not_found()
    r.raise_for_status()
    for event in _json(r).get("events") or []:
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            registered = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=timezone.utc)
            days = max((datetime.now(timezone.utc) - registered).days, 0)
            verdict = "suspicious" if days < NEW_DOMAIN_DAYS else "unknown"
            return _res("ok", verdict, "domain_age", {"days": days, "date": registered.date().isoformat(),
                                                      "domain": apex})
    return _not_found()


def abuseipdb(ind: dict, key: str) -> dict:
    ip = ind["ip"]
    r = _http("GET", "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
              headers={"Key": key})
    if r.status_code == 429:
        raise RuntimeError("AbuseIPDB daily quota reached")
    r.raise_for_status()
    d = _json(r).get("data") or {}
    score = int(d.get("abuseConfidenceScore") or 0)
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
    return _res("ok", verdict, "abuse_score",
                {"score": score, "reports": d.get("totalReports", 0), "country": d.get("countryCode") or "?",
                 "isp": d.get("isp") or "?"}, f"https://www.abuseipdb.com/check/{ip}")


def internetdb(ind: dict, key: str) -> dict:
    """Open ports, tags and CVEs for an IPv4 (Shodan InternetDB). Free for non-commercial use."""
    ip = ind["ip"]
    if ":" in ip:
        return _res("not_found", "unknown", "ipv4_only")
    r = _http("GET", f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        return _not_found()
    r.raise_for_status()
    d = _json(r)
    tags = d.get("tags") or []
    risky = {"malware", "compromised", "c2", "botnet"} & {str(t).lower() for t in tags}
    return _res("ok", "suspicious" if risky else "unknown", "ports",
                {"ports": ", ".join(map(str, (d.get("ports") or [])[:12])) or "-",
                 "vulns": len(d.get("vulns") or []), "tags": ", ".join(map(str, tags)) or "-"},
                f"https://www.shodan.io/host/{ip}")


# Order = display order. ``needs``: at least one of these indicators must exist.
# ``key``: env/settings name (None = keyless). ``key_optional``: runs without it.
# ``optin``: env var that must be "1" (providers whose terms are non-commercial only).
REGISTRY = [
    {"id": "circl", "label": "CIRCL hashlookup", "group": "file", "needs": ("sha256",), "key": None, "func": circl_hashlookup},
    {"id": "malwarebazaar", "label": "MalwareBazaar", "group": "file", "needs": ("sha256",), "key": "URLHAUS_AUTH_KEY", "func": malwarebazaar},
    {"id": "virustotal_hash", "label": "VirusTotal", "group": "file", "needs": ("sha256",), "key": "VT_API_KEY", "func": virustotal_hash},
    {"id": "hybrid", "label": "Hybrid Analysis", "group": "file", "needs": ("sha256",), "key": "HYBRID_ANALYSIS_API_KEY", "func": hybrid_analysis},
    {"id": "threatfox", "label": "ThreatFox", "group": "file", "needs": ("sha256", "url", "domain"), "key": "URLHAUS_AUTH_KEY", "func": threatfox},
    {"id": "otx", "label": "AlienVault OTX", "group": "file", "needs": ("sha256", "domain"), "key": "OTX_API_KEY", "func": otx},
    {"id": "phishtank", "label": "PhishTank", "group": "url", "needs": ("url",), "key": None, "func": phishtank},
    {"id": "openphish", "label": "OpenPhish (community feed)", "group": "url", "needs": ("url",), "key": None, "optin": "LEGIT_LAB_NONCOMMERCIAL", "func": openphish},
    {"id": "urlscan", "label": "urlscan.io", "group": "url", "needs": ("domain",), "key": "URLSCAN_API_KEY", "key_optional": True, "func": urlscan},
    {"id": "rdap", "label": "RDAP (domain age)", "group": "network", "needs": ("domain",), "key": None, "func": rdap_domain},
    {"id": "abuseipdb", "label": "AbuseIPDB", "group": "network", "needs": ("ip",), "key": "ABUSEIPDB_API_KEY", "func": abuseipdb},
    {"id": "internetdb", "label": "Shodan InternetDB", "group": "network", "needs": ("ip",), "key": None, "optin": "LEGIT_LAB_NONCOMMERCIAL", "func": internetdb},
]
KEY_NAMES = sorted({p["key"] for p in REGISTRY if p["key"]})

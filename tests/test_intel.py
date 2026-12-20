"""Threat-intel providers: parsing, safety rules and runner behaviour (network fully mocked)."""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
for entry in (str(APP_DIR), str(ROOT)):
    if entry in sys.path:
        sys.path.remove(entry)
    sys.path.insert(0, entry)

from app import intel  # noqa: E402
from app.intel import providers  # noqa: E402

SHA = "ab" * 32
KEYS_ALL = {name: f"secret-{name}" for name in intel.KEY_NAMES}


def response(status=200, payload=None, text="", lines=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = payload if payload is not None else {}
    r.text = text
    r.iter_content.return_value = [("\n".join(lines or [])).encode()]
    if status >= 400 and status != 404:
        import requests
        r.raise_for_status.side_effect = requests.exceptions.HTTPError(f"{status} Error")
    return r


class ProviderParsingTests(unittest.TestCase):
    def call(self, func, ind, payload=None, status=200, key="k"):
        with patch.object(providers, "_http", return_value=response(status, payload)) as http:
            return func(ind, key), http

    def test_circl_known_good_and_unknown(self):
        out, _ = self.call(providers.circl_hashlookup, {"sha256": SHA},
                           {"hashlookup:trust": 75, "FileName": "notepad.exe", "source": "NSRL"})
        self.assertEqual((out["verdict"], out["code"]), ("clean", "known_good"))
        out, _ = self.call(providers.circl_hashlookup, {"sha256": SHA}, status=404)
        self.assertEqual(out["status"], "not_found")
        out, _ = self.call(providers.circl_hashlookup, {"sha256": SHA}, {"hashlookup:trust": 10})
        self.assertEqual(out["verdict"], "unknown")

    def test_malwarebazaar_hit_and_miss(self):
        out, http = self.call(providers.malwarebazaar, {"sha256": SHA},
                              {"query_status": "ok", "data": [{"signature": "AgentTesla", "file_type": "exe"}]})
        self.assertEqual((out["verdict"], out["details"]["signature"]), ("malicious", "AgentTesla"))
        self.assertEqual(http.call_args.kwargs["headers"], {"Auth-Key": "k"})
        out, _ = self.call(providers.malwarebazaar, {"sha256": SHA}, {"query_status": "hash_not_found"})
        self.assertEqual(out["status"], "not_found")
        with self.assertRaises(RuntimeError):
            self.call(providers.malwarebazaar, {"sha256": SHA}, {"query_status": "unauthorized"})

    def test_virustotal_hash_verdicts(self):
        def vt(m, s, h):
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": m, "suspicious": s, "harmless": h}}}}
        self.assertEqual(self.call(providers.virustotal_hash, {"sha256": SHA}, vt(3, 0, 60))[0]["verdict"], "malicious")
        self.assertEqual(self.call(providers.virustotal_hash, {"sha256": SHA}, vt(0, 2, 60))[0]["verdict"], "suspicious")
        self.assertEqual(self.call(providers.virustotal_hash, {"sha256": SHA}, vt(0, 0, 60))[0]["verdict"], "clean")

    def test_hybrid_analysis(self):
        out, http = self.call(providers.hybrid_analysis, {"sha256": SHA},
                              {"verdict": "malicious", "threat_score": 100, "vx_family": "Emotet"})
        self.assertEqual((out["verdict"], out["details"]["family"]), ("malicious", "Emotet"))
        self.assertEqual(http.call_args.kwargs["headers"]["api-key"], "k")
        out, _ = self.call(providers.hybrid_analysis, {"sha256": SHA}, {"verdict": "whitelisted"})
        self.assertEqual(out["verdict"], "clean")

    def test_threatfox_tries_url_then_domain(self):
        replies = [response(200, {"query_status": "no_result"}),
                   response(200, {"query_status": "ok", "data": [{"malware_printable": "Cobalt Strike",
                                                                  "threat_type": "botnet_cc", "confidence_level": 90}]})]
        with patch.object(providers, "_http", side_effect=replies):
            out = providers.threatfox({"url": "http://e.test/x", "domain": "e.test"}, "k")
        self.assertEqual((out["verdict"], out["details"]["malware"]), ("malicious", "Cobalt Strike"))

    def test_otx_threshold_and_whitelist(self):
        out, _ = self.call(providers.otx, {"domain": "e.test"}, {"pulse_info": {"count": 2}})
        self.assertEqual(out["verdict"], "unknown")
        out, _ = self.call(providers.otx, {"domain": "e.test"}, {"pulse_info": {"count": 9}})
        self.assertEqual(out["verdict"], "suspicious")
        out, _ = self.call(providers.otx, {"domain": "e.test"}, {"pulse_info": {"count": 9}, "validation": [{"name": "w"}]})
        self.assertEqual(out["verdict"], "clean")

    def test_abuseipdb_scores(self):
        for score, verdict in ((90, "malicious"), (40, "suspicious"), (0, "clean")):
            out, _ = self.call(providers.abuseipdb, {"ip": "8.8.8.8"}, {"data": {"abuseConfidenceScore": score}})
            self.assertEqual(out["verdict"], verdict)

    def test_internetdb(self):
        out, _ = self.call(providers.internetdb, {"ip": "8.8.8.8"}, {"ports": [53], "tags": ["malware"], "vulns": []})
        self.assertEqual(out["verdict"], "suspicious")
        out, _ = self.call(providers.internetdb, {"ip": "8.8.8.8"}, {"ports": [80, 443], "tags": ["cdn"]})
        self.assertEqual(out["verdict"], "unknown")
        out, _ = self.call(providers.internetdb, {"ip": "8.8.8.8"}, status=404)
        self.assertEqual(out["status"], "not_found")
        self.assertEqual(providers.internetdb({"ip": "2001:4860::1"}, "")["code"], "ipv4_only")

    def test_phishtank(self):
        out, _ = self.call(providers.phishtank, {"url": "http://p.test/"},
                           {"results": {"in_database": True, "valid": "y", "phish_detail_page": "http://pt/1"}})
        self.assertEqual(out["verdict"], "malicious")
        out, _ = self.call(providers.phishtank, {"url": "http://p.test/"}, {"results": {"in_database": False}})
        self.assertEqual(out["status"], "not_found")
        with self.assertRaises(RuntimeError):
            self.call(providers.phishtank, {"url": "http://p.test/"}, status=509)

    def test_rdap_new_and_old_domain(self):
        fresh = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3 * 86400)))
        out, _ = self.call(providers.rdap_domain, {"domain": "evil.example.com"},
                           {"events": [{"eventAction": "registration", "eventDate": fresh}]})
        self.assertEqual((out["verdict"], out["details"]["domain"]), ("suspicious", "example.com"))
        out, _ = self.call(providers.rdap_domain, {"domain": "old.example.com"},
                           {"events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}]})
        self.assertEqual(out["verdict"], "unknown")

    def test_urlscan_optional_key_header(self):
        out, http = self.call(providers.urlscan, {"domain": "e.test"},
                              {"total": 3, "results": [{"verdicts": {"overall": {"malicious": True}}}, {}]}, key="")
        self.assertEqual((out["verdict"], out["details"]["malicious"]), ("suspicious", 1))
        self.assertNotIn("API-Key", http.call_args.kwargs["headers"])

    def test_openphish_local_matching_sends_no_url(self):
        providers._feed.update(fetched=0.0, urls=set(), hosts={})
        feed = response(200, lines=["http://bad.test/login/", "http://bad.test/other"])
        with patch.object(providers, "_http", return_value=feed) as http:
            hit = providers.openphish({"url": "http://bad.test/login"}, "")
            host = providers.openphish({"url": "http://bad.test/new"}, "")
            miss = providers.openphish({"url": "http://good.test/"}, "")
        self.assertEqual((hit["verdict"], host["verdict"], miss["status"]), ("malicious", "suspicious", "not_found"))
        self.assertEqual(http.call_count, 1)  # cached, and only the feed URL was ever requested
        self.assertNotIn("bad.test", http.call_args.args[1])

    def test_no_provider_puts_its_key_in_the_url(self):
        calls = []

        def fake(method, url, **kw):
            calls.append(url + str(kw.get("params", "")))
            return response(404)

        with patch.object(providers, "_http", side_effect=fake):
            ind = {"sha256": SHA, "url": "http://e.test/", "domain": "e.test", "ip": "8.8.8.8"}
            for p in intel.REGISTRY:
                if p["id"] == "openphish":
                    continue
                try:
                    p["func"](ind, "SUPERSECRET")
                except Exception:  # unexpected payloads may raise; only the request matters here
                    pass
        self.assertTrue(calls)
        self.assertFalse([c for c in calls if "SUPERSECRET" in c])


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.ok = patch.object(providers, "_http", return_value=response(404))
        self.http = self.ok.start()
        self.addCleanup(self.ok.stop)

    def run_file(self, keys, env):
        return intel.run_lookups({"sha256": SHA}, keys, env=env)

    def test_offline_mode_disables_everything_and_calls_nothing(self):
        results = self.run_file(KEYS_ALL, {"LEGIT_LAB_OFFLINE": "1"})
        self.assertTrue(results)
        self.assertTrue(all(r["status"] == "disabled" for r in results))
        self.http.assert_not_called()

    def test_missing_keys_are_skipped_but_keyless_still_run(self):
        results = {r["id"]: r for r in self.run_file({}, {})}
        self.assertEqual(results["circl"]["status"], "not_found")
        self.assertEqual(results["malwarebazaar"]["status"], "skipped")
        self.assertEqual(results["hybrid"]["code"], "no_key")

    def test_noncommercial_providers_need_optin(self):
        ind = {"url": "http://e.test/", "domain": "e.test", "ip": "8.8.8.8"}
        off = {r["id"]: r for r in intel.run_lookups(ind, {}, env={})}
        self.assertEqual((off["openphish"]["status"], off["openphish"]["code"]), ("disabled", "optin"))
        self.assertEqual(off["internetdb"]["status"], "disabled")
        on = {r["id"]: r for r in intel.run_lookups(ind, {}, env={"LEGIT_LAB_NONCOMMERCIAL": "1"})}
        self.assertNotEqual(on["internetdb"]["status"], "disabled")

    def test_provider_error_is_contained_and_key_redacted(self):
        def boom(method, url, **kw):
            raise RuntimeError("failed for key secret-URLHAUS_AUTH_KEY")

        with patch.object(providers, "_http", side_effect=boom):
            results = {r["id"]: r for r in self.run_file(KEYS_ALL, {})}
        self.assertEqual(results["malwarebazaar"]["status"], "error")
        self.assertNotIn("secret-", results["malwarebazaar"]["details"]["message"])

    def test_error_messages_are_short_and_free_of_internals(self):
        import requests

        def http_error(status):
            err = requests.exceptions.HTTPError(f"{status} Client Error for url: https://x/?key=SECRET")
            err.response = MagicMock(status_code=status)
            return err

        cases = [(requests.exceptions.ConnectionError("HTTPSConnectionPool(host='x'): Max retries"), "unreachable"),
                 (requests.exceptions.ReadTimeout("slow"), "timeout"),
                 (http_error(401), "key rejected (HTTP 401)"), (http_error(429), "HTTP 429")]
        for exc, expected in cases:
            with patch.object(providers, "_http", side_effect=exc):
                results = {r["id"]: r for r in self.run_file(KEYS_ALL, {})}
            self.assertEqual(results["malwarebazaar"]["details"]["message"], expected)

    def test_global_deadline_marks_slow_provider_as_timeout(self):
        def slow(method, url, **kw):
            time.sleep(1.5)
            return response(404)

        started = time.monotonic()
        with patch.object(providers, "_http", side_effect=slow):
            results = intel.run_lookups({"sha256": SHA}, {}, env={}, deadline=0.3)
        self.assertLess(time.monotonic() - started, 1.2)
        self.assertEqual(results[0]["details"]["message"], "timeout")

    def test_overall_verdict_rules(self):
        mk = lambda verdict, code="x", status="ok": {"status": status, "verdict": verdict, "code": code}  # noqa: E731
        self.assertEqual(intel.overall([mk("clean", "known_good"), mk("malicious")]), "malicious")
        self.assertEqual(intel.overall([mk("suspicious"), mk("clean", "known_good")]), "suspicious")
        self.assertEqual(intel.overall([mk("clean", "known_good")]), "legit")
        self.assertEqual(intel.overall([mk("clean", "vt_stats")]), "unknown")  # one clean source proves nothing
        self.assertEqual(intel.overall([]), "unknown")


class LocalizedErrorTests(unittest.TestCase):
    def test_common_errors_are_localized(self):
        from app.ui_strings import UI_STRINGS
        result = {"status": "error", "code": "error", "details": {"message": "unreachable"}}
        texts = {lang: intel.intel_text(result, strings) for lang, strings in UI_STRINGS.items()}
        self.assertEqual(texts["fr"], "Service injoignable")
        self.assertEqual(texts["en"], "Service unreachable")
        self.assertEqual(len(set(texts.values())), 3)
        other = {"status": "error", "code": "error", "details": {"message": "HTTP 429"}}
        self.assertEqual(intel.intel_text(other, UI_STRINGS["en"]), "Error: HTTP 429")


class UntrustedDataTests(unittest.TestCase):
    def test_only_http_links_survive_the_runner(self):
        for link, expected in (("javascript:alert(1)", None), ("data:text/html,x", None), ("", None),
                               ("https://ok.test/a", "https://ok.test/a"), ("HTTP://ok.test/b", "HTTP://ok.test/b")):
            payload = {"results": {"in_database": True, "valid": "y", "phish_detail_page": link}}
            with patch.object(providers, "_http", return_value=response(200, payload)):
                out = intel.run_lookups({"url": "http://p.test/"}, {}, env={}, deadline=5)
            phish = next(r for r in out if r["id"] == "phishtank")
            self.assertEqual(phish["link"], expected, link)


class IndicatorTests(unittest.TestCase):
    def test_private_and_loopback_addresses_are_never_sent(self):
        for url in ("http://192.168.1.10/x", "http://127.0.0.1/", "http://10.0.0.5:8080/"):
            self.assertNotIn("ip", intel.indicators_for_url(url, resolve=False))
        self.assertEqual(intel.indicators_for_url("http://8.8.8.8/x")["ip"], "8.8.8.8")

    def test_domain_resolution_keeps_only_public_ips(self):
        with patch.object(intel, "resolve_public_ip", return_value=None):
            self.assertNotIn("ip", intel.indicators_for_url("http://intranet.test/", resolve=True))
        with patch.object(intel, "resolve_public_ip", return_value="93.184.216.34"):
            self.assertEqual(intel.indicators_for_url("http://example.test/", resolve=True)["ip"], "93.184.216.34")

    def test_hash_validation(self):
        self.assertEqual(intel.indicators_for_hash(SHA.upper()), {"sha256": SHA})
        self.assertEqual(intel.indicators_for_hash("not-a-hash"), {})

    def test_localized_text_falls_back_safely(self):
        r = {"status": "ok", "code": "known_malware", "details": {"signature": "X"}}
        self.assertEqual(intel.intel_text(r, {"intel_known_malware": "Known: {signature} ({file_type})"}), "Known: X (?)")


if __name__ == "__main__":
    unittest.main()

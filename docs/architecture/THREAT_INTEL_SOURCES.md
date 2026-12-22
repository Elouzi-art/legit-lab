# Threat-intelligence sources

Legit-Lab queries free reputation services **in parallel**, with a global wait of at most 12 s
(`INTEL_DEADLINE`) and 8 s per service (`INTEL_TIMEOUT`). A failing or slow service never blocks
a report: it is shown as an error row. Only `requests` is used, so the image gains no dependency.

## Verification status (read this before trusting a result)

- **Checked against the provider's documentation on 2026-12-19:** MalwareBazaar (endpoint,
  `Auth-Key` header shared with URLhaus), CIRCL hashlookup, PhishTank (keyless use still possible,
  registration closed), OpenPhish community feed (non-commercial, 12 h refresh), Hybrid Analysis
  (`api-key` header), Shodan InternetDB (keyless, IPv4, non-commercial).
- **Written from knowledge of the public API, not re-checked:** ThreatFox, AlienVault OTX, AbuseIPDB,
  urlscan.io, RDAP, and the HTTPS form of the PhishTank endpoint.
- **No live call was tested.** The development environment cannot reach these services, so the tests
  use simulated responses. Parsing is defensive (unexpected data becomes an error row or "not listed"),
  but run each source once against real data and check the row it produces before relying on it.

These are third-party services and their terms or formats can change.

## What leaves the server

| Data | Sent to | Never sent |
|---|---|---|
| SHA-256 of an uploaded PE / PDF | hash services | the file itself |
| analyzed URL | VirusTotal, URLhaus, Safe Browsing, PhishTank, ThreatFox | OpenPhish (matched locally against a downloaded feed) |
| domain / public IP of the URL | OTX, urlscan.io, RDAP, AbuseIPDB, InternetDB | private, loopback and link-local addresses |

The site being analyzed is **never contacted**. The host name is resolved through DNS only to
obtain its public IP (`LEGIT_LAB_RESOLVE_DNS=0` disables this).

## Sources

| Group | Service | Key | Notes |
|---|---|---|---|
| Hash | CIRCL hashlookup | none | known-good file database; the **only** source that can yield a "legitimate" signal (trust >= 50) |
| Hash | MalwareBazaar | abuse.ch `URLHAUS_AUTH_KEY` | a hit means a known malware sample |
| Hash | VirusTotal | `VT_API_KEY` | hash lookup only, no upload |
| Hash | Hybrid Analysis | `HYBRID_ANALYSIS_API_KEY` | free key, sandbox verdict by hash |
| Hash / URL | ThreatFox | abuse.ch `URLHAUS_AUTH_KEY` | IOC database (hash, URL, domain) |
| Hash / domain | AlienVault OTX | `OTX_API_KEY` | >= 5 community reports => suspicious; allow-listed => clean |
| URL | PhishTank | none (quota-limited) | new registrations are closed; set `PHISHTANK_APP_KEY` only if you already own one |
| URL | OpenPhish community feed | none, **opt-in** | non-commercial use; feed cached 12 h; matched locally |
| Domain | urlscan.io | `URLSCAN_API_KEY` optional | public scans of the host |
| Domain | RDAP | none | registration date; < 30 days => suspicious |
| IP | AbuseIPDB | `ABUSEIPDB_API_KEY` | score >= 75 malicious, >= 25 suspicious |
| IP | Shodan InternetDB | none, **opt-in** | non-commercial use, IPv4 only |

Existing sources (VirusTotal URL/file, URLhaus, Google Safe Browsing, Gemini, DeepSeek) are unchanged.

## Policy switches

- `LEGIT_LAB_OFFLINE=1`: no lookup at all. Every row reads "disabled".
- `LEGIT_LAB_NONCOMMERCIAL=1`: enables OpenPhish and InternetDB, free for non-commercial use only.
  Setting it is your declaration that your use is non-commercial. Do not set it in a commercial deployment.

## How the verdict is built

Provider verdicts are `malicious`, `suspicious`, `clean` or `unknown`. The overall reputation is
`malicious` if any source says so, else `suspicious`, else `legitimate` **only** when CIRCL confirms a
known-good file, else `unknown`. One "clean" answer from any other source proves nothing, and a hash
or URL that is simply not listed is never reported as safe. For URLs and PDFs the reputation vote is
merged into the existing combined verdict. For PE files the ML models stay "decision support":
the reputation verdict is shown separately from the model outputs.

## Adding a provider

Write a function `fn(indicators, key) -> dict` in `app/intel/providers.py` (return
`_res(status, verdict, code, details, link)`), add an entry to `REGISTRY`, add its `intel_<code>`
sentence in FR/EN/AR in `app/ui_strings.py`, and add a mocked test in `tests/test_intel.py`.
Keys must go in headers, never in URLs.

#!/usr/bin/env python3
"""Query every threat-intel source once with harmless, well-known indicators.

Use it to see which sources work from YOUR network with YOUR keys. Keys are read from the
environment (or .env if python-dotenv is installed); values are never printed.

    python scripts/check_intel_sources.py              # keyless sources + the keys you set
    LEGIT_LAB_NONCOMMERCIAL=1 python scripts/check_intel_sources.py   # also OpenPhish / InternetDB
    docker exec legit-lab python /app/check_intel_sources.py          # inside the container (copy the file in)
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

import intel  # noqa: E402

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # standard antivirus test file
INDICATORS = {
    "file": {"sha256": EICAR_SHA256},
    "url": {"url": "http://example.com/", "domain": "example.com", "ip": "8.8.8.8"},
}


def main() -> int:
    keys = {name: os.environ.get(name, "") for name in intel.KEY_NAMES}
    print(f"Keys set: {', '.join(n for n, v in keys.items() if v) or 'none'}")
    print(f"Offline={os.environ.get('LEGIT_LAB_OFFLINE', '')!r}  NonCommercial={os.environ.get('LEGIT_LAB_NONCOMMERCIAL', '')!r}\n")
    failures = 0
    for title, indicators in INDICATORS.items():
        print(f"== {title}: {indicators}")
        for r in intel.run_lookups(indicators, keys):
            note = r["details"].get("message") or r["code"]
            print(f"  {r['label']:<28} {r['status']:<10} {r['verdict']:<10} {r['ms']:>5} ms  {note}")
            failures += r["status"] == "error"
        print()
    print(f"{failures} source(s) returned an error." if failures else "No source returned an error.")
    print("'skipped' = no key, 'disabled' = offline/opt-in, 'not_found' = reachable but nothing listed.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

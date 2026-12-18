# A471 Web Posture
A minimally invasive tool for reviewing HTTP security response headers in an authorized web assessment or security-hardening review.

## Features
- Offline assessment of a saved JSON header map.
- Optional one-request HTTPS HEAD assessment, only for a system you are authorized to test.
- Uses the platform's trusted TLS certificates. No bypassing certificate checks, redirect following, crawling, payloads, authentication or response body collection.
- JSON output with clearly labeled review items.

## Usage
Python 3.10+ (standard library).
```bash
python posture.py --headers examples/headers.json
python -m unittest discover -s tests -v
```
For authorized environments, the CLI also accepts a single HTTPS URL with the explicit --authorized flag. Use offline mode for all other analysis.

## Interpretation
A missing header is not a proven vulnerability. The appropriate policy varies by application architecture, and the presence of a header does not prove its effectiveness. This is a scoped baseline review, not a replacement for a full audit. No customer data is included.

## Portfolio evidence
Demonstrates security header review and scoped, authorized web assessment for the red-team laboratory and hardening cases in the [portfolio](https://crisgtz09.github.io/#proyectos). No customer findings are represented.

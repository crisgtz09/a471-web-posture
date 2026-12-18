"""Review HTTP security headers from a saved response or one authorized HTTPS request."""
import argparse, json, ssl, sys
from pathlib import Path
from urllib.parse import urlsplit
import http.client

RULES = {
    "content-security-policy": ("CSP", "Review a policy tailored to the application's resources and behavior."),
    "x-content-type-options": ("Content type sniffing", "Review whether nosniff is appropriate."),
    "referrer-policy": ("Referrer policy", "Choose a policy limiting unnecessary referrer disclosure."),
    "permissions-policy": ("Browser permissions", "Restrict platform features not required by the application."),
}

def assess(headers, scheme="https"):
    """Headers are evidence, not a vulnerability determination."""
    normalized = {str(k).lower().strip(): str(v).strip() for k,v in headers.items()}
    checks = dict(RULES)
    if scheme == "https":
        checks["strict-transport-security"] = ("HSTS", "Evaluate an HSTS policy after verifying HTTPS coverage.")
    findings = []
    for key, (label, guidance) in checks.items():
        value = normalized.get(key)
        status = "present" if value else "review"
        if key == "x-content-type-options" and value and value.lower() != "nosniff":
            status = "review"
        findings.append({"control": label, "header":key, "status": status,
                         "value":value, "guidance":guidance if status == "review" else None})
    csp = normalized.get("content-security-policy","").lower()
    framing = normalized.get("x-frame-options","").upper()
    findings.append({"control":"Framing restriction","header":"frame-ancestors / X-Frame-Options",
                     "status":"present" if "frame-ancestors" in csp or framing in ("DENY","SAMEORIGIN") else "review",
                     "guidance":"Review framing policy against application requirements."})
    return findings

def authorized_head(url, timeout=8):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise ValueError("Use one HTTPS URL without credentials or fragment.")
    if parts.query:
        raise ValueError("Query parameters are not accepted in live mode.")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                      context=ssl.create_default_context())
    try:
        conn.request("HEAD", parts.path or "/", headers={"User-Agent":"A471-Web-Posture/1.0"})
        response = conn.getresponse()
        # No redirect following and no response body collection.
        headers = dict(response.getheaders())
        # Never include session cookies or authentication data in results.
        allowed = {k:v for k,v in headers.items() if k.lower() in RULES or k.lower() in
                   {"strict-transport-security","x-frame-options"}}
        return {"mode":"live-head","url":url,"status":response.status,"checks":assess(allowed)}
    finally:
        conn.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--headers",type=Path,help="Local JSON object of HTTP response headers")
    group.add_argument("--url",help="One HTTPS URL, only on systems you are permitted to assess")
    parser.add_argument("--authorized",action="store_true",help="Confirm authorization for the live HEAD request")
    parser.add_argument("--scheme",choices=["http","https"],default="https",help="Scheme for offline evidence")
    args=parser.parse_args()
    try:
        if args.url:
            if not args.authorized:
                parser.error("Live mode requires --authorized")
            result=authorized_head(args.url)
        else:
            data=json.loads(args.headers.read_text(encoding="utf-8"))
            if not isinstance(data,dict):
                raise ValueError("Expected an object containing header names and values.")
            result={"mode":"offline","scheme":args.scheme,"checks":assess(data,args.scheme)}
        result["note"]="Presence does not establish effectiveness; missing controls are review leads, not confirmed vulnerabilities."
        sys.stdout.write(json.dumps(result,indent=2)+"\n")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        parser.exit(2,f"Error: {exc}\n")
if __name__=="__main__":
    main()

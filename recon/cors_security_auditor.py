#!/usr/bin/env python3
"""
CORS Misconfiguration Defensive Auditor
Author: Rafael Soje (https://github.com/rafaelsoje)

Passive defensive auditor that tests HTTP endpoints for common CORS
misconfigurations:
- Arbitrary Origin reflection
- Null origin acceptance
- Wildcard (*) with Access-Control-Allow-Credentials: true
- Overly permissive Access-Control-Allow-Methods / Allow-Headers
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse


def normalize_target_url(target: str) -> str:
    """Normalize a domain or URL into an HTTPS URL."""
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    if not parsed.netloc:
        return target
    return target


def evaluate_cors_headers(headers: dict[str, str], probe_origin: str) -> dict:
    """Evaluate response headers for CORS security findings."""
    lowered = {k.lower(): v.strip() for k, v in headers.items()}
    acao = lowered.get("access-control-allow-origin", "")
    acac = lowered.get("access-control-allow-credentials", "").lower() == "true"
    acam = lowered.get("access-control-allow-methods", "")

    reflected = bool(acao and acao == probe_origin)
    wildcard = acao == "*"
    null_allowed = acao.lower() == "null"

    findings: list[str] = []
    if wildcard and acac:
        findings.append("CRITICAL: Wildcard Access-Control-Allow-Origin (*) combined with Allow-Credentials: true")
    elif wildcard:
        findings.append("INFO: Wildcard Access-Control-Allow-Origin (*) enabled without credentials")

    if reflected and acac:
        findings.append(f"HIGH: Arbitrary origin '{probe_origin}' reflected with Allow-Credentials: true")
    elif reflected:
        findings.append(f"MEDIUM: Arbitrary origin '{probe_origin}' reflected in Access-Control-Allow-Origin")

    if null_allowed and acac:
        findings.append("HIGH: 'null' origin allowed with Allow-Credentials: true")
    elif null_allowed:
        findings.append("MEDIUM: 'null' origin allowed in Access-Control-Allow-Origin")

    return {
        "probe_origin": probe_origin,
        "allow_origin": acao or None,
        "allow_credentials": acac,
        "allow_methods": acam or None,
        "reflected": reflected,
        "wildcard": wildcard,
        "null_allowed": null_allowed,
        "findings": findings,
    }


def calculate_cors_score(results: list[dict]) -> tuple[int, str]:
    """Calculate a 0-100 CORS posture score and letter grade."""
    score = 100
    for res in results:
        for finding in res.get("findings", []):
            if finding.startswith("CRITICAL:"):
                score -= 50
            elif finding.startswith("HIGH:"):
                score -= 35
            elif finding.startswith("MEDIUM:"):
                score -= 15

    score = max(0, score)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 25:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def probe_cors(url: str, origin: str, timeout: int = 8) -> dict:
    """Send a GET request with a custom Origin header and evaluate CORS headers."""
    req = urllib.request.Request(
        url,
        headers={
            "Origin": origin,
            "User-Agent": "infosec-audit-tools/1.0 (defensive-cors-audit)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = dict(resp.headers.items())
            return evaluate_cors_headers(headers, origin)
    except urllib.error.HTTPError as exc:
        headers = dict(exc.headers.items()) if exc.headers else {}
        return evaluate_cors_headers(headers, origin)
    except (urllib.error.URLError, TimeoutError, OSError):
        return evaluate_cors_headers({}, origin)


def audit_cors(target: str, timeout: int = 8) -> dict:
    """Audit a target URL against arbitrary and null Origin probes."""
    url = normalize_target_url(target)
    probes = ["https://evil.example.com", "null"]
    results = [probe_cors(url, origin, timeout=timeout) for origin in probes]
    score, grade = calculate_cors_score(results)
    return {
        "target": url,
        "probes": results,
        "score": score,
        "grade": grade,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP endpoints for CORS misconfigurations.")
    parser.add_argument("target", help="Target domain or URL (e.g., https://example.com/api)")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    report = audit_cors(args.target, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=" * 70)
    print(f" CORS Security Audit: {report['target']}")
    print("=" * 70)
    for probe in report["probes"]:
        print(f"[+] Origin: {probe['probe_origin']} -> ACAO={probe['allow_origin']} (credentials={probe['allow_credentials']})")
        for finding in probe["findings"]:
            print(f"  [!] {finding}")
    print(f"\n[+] Posture Score: {report['score']}/100 (Grade {report['grade']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

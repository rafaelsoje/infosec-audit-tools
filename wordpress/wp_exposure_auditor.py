#!/usr/bin/env python3
"""
WordPress Defensive Exposure Auditor
Author: Rafael Soje (https://github.com/rafaelsoje)

Passive defensive auditor that checks WordPress sites for common public
information/attack-surface exposures:
- /xmlrpc.php enabled
- /wp-json/wp/v2/users user enumeration
- /readme.html version disclosure
- /wp-config.php~ or /wp-config.php.bak backup exposure
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse


def normalize_wp_url(target: str) -> str:
    """Normalize a domain or URL into an HTTPS base URL without trailing slash."""
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path
    return f"{scheme}://{netloc}".rstrip("/")


def evaluate_wp_endpoint(path: str, status: int | None, body: str) -> dict:
    """Evaluate a single WordPress endpoint response for defensive findings."""
    exposed = False
    severity = "INFO"
    detail = "Not exposed"

    if path == "/xmlrpc.php" and status in (200, 405):
        exposed = True
        severity = "MEDIUM"
        detail = f"xmlrpc.php is reachable (HTTP {status})"
    elif path == "/wp-json/wp/v2/users" and status == 200 and '"slug"' in body:
        exposed = True
        severity = "HIGH"
        detail = "REST API user enumeration is enabled (/wp-json/wp/v2/users)"
    elif path == "/readme.html" and status == 200 and "WordPress" in body:
        exposed = True
        severity = "LOW"
        detail = "readme.html is publicly accessible (version disclosure)"
    elif path in ("/wp-config.php~", "/wp-config.php.bak") and status == 200 and "DB_NAME" in body:
        exposed = True
        severity = "CRITICAL"
        detail = f"Backup configuration file exposed at {path}"

    return {
        "path": path,
        "status": status,
        "exposed": exposed,
        "severity": severity,
        "detail": detail,
    }


def calculate_wp_score(checks: list[dict]) -> tuple[int, str]:
    """Calculate a 0-100 WordPress exposure score and letter grade."""
    score = 100
    penalties = {"CRITICAL": 60, "HIGH": 30, "MEDIUM": 15, "LOW": 5}
    for chk in checks:
        if chk.get("exposed"):
            score -= penalties.get(chk.get("severity", "LOW"), 5)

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


def fetch_endpoint(url: str, timeout: int = 8) -> tuple[int | None, str]:
    """Fetch an endpoint and return (status_code, body)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "infosec-audit-tools/1.0 (defensive-wp-audit)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return getattr(resp, "status", 200), resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, TimeoutError, OSError):
        return None, ""


def audit_wordpress(target: str, timeout: int = 8) -> dict:
    """Run passive exposure checks against a WordPress target."""
    base_url = normalize_wp_url(target)
    paths = ("/xmlrpc.php", "/wp-json/wp/v2/users", "/readme.html", "/wp-config.php~", "/wp-config.php.bak")
    checks = []
    for path in paths:
        status, body = fetch_endpoint(base_url + path, timeout=timeout)
        checks.append(evaluate_wp_endpoint(path, status, body))

    score, grade = calculate_wp_score(checks)
    return {
        "target": base_url,
        "checks": checks,
        "score": score,
        "grade": grade,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit WordPress sites for common public exposures.")
    parser.add_argument("target", help="Target domain or URL (e.g., https://example.com)")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    report = audit_wordpress(args.target, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=" * 70)
    print(f" WordPress Exposure Audit: {report['target']}")
    print("=" * 70)
    for chk in report["checks"]:
        marker = "[!]" if chk["exposed"] else "[OK]"
        print(f"  {marker} {chk['path']} ({chk['severity']}): {chk['detail']}")
    print(f"\n[+] Posture Score: {report['score']}/100 (Grade {report['grade']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

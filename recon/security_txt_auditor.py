#!/usr/bin/env python3
"""
RFC 9116 security.txt & robots.txt Defensive Exposure Auditor
Author: Rafael Soje (https://github.com/rafaelsoje)

Passive defensive auditor that inspects:
- Presence and RFC 9116 compliance of /.well-known/security.txt (fallback /security.txt)
- Required fields (Contact, Expires) and expiration status
- Recommended fields (Encryption, Policy, Acknowledgments, Canonical, Hiring)
- Sensitive path disclosures in /robots.txt (e.g., /.env, /.git, /admin, /backup)
"""

import argparse
from datetime import datetime, timezone
import json
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse


SENSITIVE_ROBOTS_PATTERNS = (
    r"/\.env",
    r"/\.git",
    r"/\.svn",
    r"/backup",
    r"/backups",
    r"/db",
    r"/dump",
    r"/config",
    r"/phpmyadmin",
    r"/wp-admin",
    r"/wp-login",
    r"/admin",
    r"/internal",
    r"/private",
    r"/api/internal",
)


def normalize_base_url(target: str) -> str:
    """Normalize a domain or URL into an HTTPS base URL without trailing slash."""
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path
    return f"{scheme}://{netloc}".rstrip("/")


def parse_security_txt(content: str, now: datetime | None = None) -> dict:
    """Parse RFC 9116 security.txt directives and validate Contact and Expires."""
    if now is None:
        now = datetime.now(timezone.utc)

    fields: dict[str, list[str]] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)

    contacts = fields.get("contact", [])
    expires_raw = fields.get("expires", [None])[0]
    expires_valid = False
    expired = False
    days_left = None

    if expires_raw:
        try:
            normalized = expires_raw.replace("Z", "+00:00")
            expires_dt = datetime.fromisoformat(normalized)
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=timezone.utc)
            expires_valid = True
            delta = expires_dt - now
            days_left = delta.days
            expired = expires_dt <= now
        except ValueError:
            expires_valid = False

    return {
        "fields": fields,
        "has_contact": len(contacts) > 0,
        "contacts": contacts,
        "expires_raw": expires_raw,
        "expires_valid": expires_valid,
        "expired": expired,
        "days_left": days_left,
        "has_encryption": "encryption" in fields,
        "has_policy": "policy" in fields,
        "has_canonical": "canonical" in fields,
    }


def analyze_robots_txt(content: str) -> dict:
    """Inspect robots.txt for Disallow rules that may reveal sensitive paths."""
    disallowed: list[str] = []
    sensitive_hits: list[str] = []

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, path = line.split(":", 1)
        if directive.strip().lower() != "disallow":
            continue
        path = path.strip()
        if not path:
            continue
        disallowed.append(path)
        for pattern in SENSITIVE_ROBOTS_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                sensitive_hits.append(path)
                break

    return {
        "disallow_count": len(disallowed),
        "sensitive_hits": sorted(set(sensitive_hits)),
    }


def calculate_security_txt_score(parsed_sec: dict | None, robots_info: dict | None) -> tuple[int, str]:
    """Calculate a 0-100 posture score and letter grade."""
    score = 0
    if parsed_sec:
        score += 30
        if parsed_sec["has_contact"]:
            score += 20
        if parsed_sec["expires_valid"] and not parsed_sec["expired"]:
            score += 20
        if parsed_sec["has_encryption"]:
            score += 10
        if parsed_sec["has_policy"]:
            score += 10
        if parsed_sec["has_canonical"]:
            score += 10

    if robots_info and robots_info["sensitive_hits"]:
        penalty = min(20, len(robots_info["sensitive_hits"]) * 5)
        score = max(0, score - penalty)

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


def fetch_text(url: str, timeout: int = 8) -> tuple[int | None, str]:
    """Fetch a URL and return (status_code, text_body), or (None, '') on error."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "infosec-audit-tools/1.0 (defensive-audit)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            return status, body
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, TimeoutError, OSError):
        return None, ""


def audit_target(target: str, timeout: int = 8) -> dict:
    """Run RFC 9116 security.txt and robots.txt audit against a target."""
    base_url = normalize_base_url(target)

    sec_url = None
    sec_parsed = None
    for path in ("/.well-known/security.txt", "/security.txt"):
        status, body = fetch_text(base_url + path, timeout=timeout)
        if status == 200 and body.strip():
            sec_url = base_url + path
            sec_parsed = parse_security_txt(body)
            break

    robots_status, robots_body = fetch_text(base_url + "/robots.txt", timeout=timeout)
    robots_info = analyze_robots_txt(robots_body) if robots_status == 200 else None

    score, grade = calculate_security_txt_score(sec_parsed, robots_info)
    return {
        "target": base_url,
        "security_txt_url": sec_url,
        "security_txt": sec_parsed,
        "robots_txt": robots_info,
        "score": score,
        "grade": grade,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit RFC 9116 security.txt compliance and robots.txt path exposure."
    )
    parser.add_argument("target", help="Target domain or URL (e.g., example.com)")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    result = audit_target(args.target, timeout=args.timeout)
    if args.json:
        print(json.dumps(result, indent=2, default=str))
        return 0

    print("=" * 70)
    print(f" RFC 9116 security.txt & robots.txt Audit: {result['target']}")
    print("=" * 70)
    if result["security_txt"]:
        sec = result["security_txt"]
        print(f"[+] Found: {result['security_txt_url']}")
        print(f"  - Contacts:   {', '.join(sec['contacts']) if sec['contacts'] else 'Missing'}")
        print(f"  - Expires:    {sec['expires_raw'] or 'Missing'} (valid={sec['expires_valid']}, expired={sec['expired']})")
        print(f"  - Encryption: {'Yes' if sec['has_encryption'] else 'No'}")
        print(f"  - Policy:     {'Yes' if sec['has_policy'] else 'No'}")
        print(f"  - Canonical:  {'Yes' if sec['has_canonical'] else 'No'}")
    else:
        print("[-] No security.txt found at /.well-known/security.txt or /security.txt")

    if result["robots_txt"]:
        rob = result["robots_txt"]
        print(f"\n[+] robots.txt Disallow entries: {rob['disallow_count']}")
        if rob["sensitive_hits"]:
            print(f"  [!] Sensitive paths exposed: {', '.join(rob['sensitive_hits'])}")
    else:
        print("\n[-] No robots.txt found")

    print(f"\n[+] Posture Score: {result['score']}/100 (Grade {result['grade']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

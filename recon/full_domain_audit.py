#!/usr/bin/env python3
"""
Full Passive Domain Security Audit Orchestrator
Author: Rafael Soje (https://github.com/rafaelsoje)

Runs passive defensive auditors against a target domain and generates a
consolidated Markdown or JSON posture report covering:
- HTTP Security Headers
- Email Security (SPF, DMARC, DKIM, MX)
- DNSSEC & CAA
- RFC 9116 security.txt & robots.txt
- CORS Misconfigurations
- WordPress Exposure (optional --wordpress)
"""

import argparse
import csv
import html
import io
import json
import sys

from recon.cors_security_auditor import audit_cors
from recon.dnssec_caa_auditor import audit_domain as audit_dnssec_caa
from recon.email_security_auditor import audit_domain_email_security, clean_domain
from recon.http_security_headers_auditor import audit_url as audit_http_headers
from recon.security_txt_auditor import audit_target as audit_security_txt
from wordpress.wp_exposure_auditor import audit_wordpress


def compute_overall_grade(scores: list[int]) -> tuple[int, str]:
    """Compute average posture score (0-100) and letter grade."""
    if not scores:
        return 0, "F"
    avg = round(sum(scores) / len(scores))
    if avg >= 90:
        grade = "A"
    elif avg >= 75:
        grade = "B"
    elif avg >= 50:
        grade = "C"
    elif avg >= 25:
        grade = "D"
    else:
        grade = "F"
    return avg, grade


def format_markdown_report(report: dict) -> str:
    """Render a consolidated audit report as Markdown."""
    lines = [
        f"# Passive Security Posture Report: `{report['target']}`",
        "",
        f"- **Overall Score:** {report['overall_score']}/100 (Grade **{report['overall_grade']}**)",
        "",
        "## Module Breakdown",
        "",
        "| Module | Score | Grade |",
        "| :--- | :---: | :---: |",
    ]
    for name, mod in report["modules"].items():
        score = mod.get("score", 0)
        grade = mod.get("grade", "N/A")
        lines.append(f"| `{name}` | {score}/100 | {grade} |")
    return "\n".join(lines)


def format_csv_report(report: dict) -> str:
    """Render module scores as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["target", "module", "score", "grade"])
    for name, mod in report["modules"].items():
        writer.writerow([report["target"], name, mod.get("score", 0), mod.get("grade", "N/A")])
    return buf.getvalue().strip()


def format_html_report(report: dict) -> str:
    """Render a standalone HTML posture report."""
    target = html.escape(str(report["target"]))
    rows = []
    for name, mod in report["modules"].items():
        rows.append(
            f"<tr><td>{html.escape(name)}</td><td>{mod.get('score', 0)}/100</td>"
            f"<td>{html.escape(str(mod.get('grade', 'N/A')))}</td></tr>"
        )
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>Security Posture: {target}</title></head><body>"
        f"<h1>Passive Security Posture Report: {target}</h1>"
        f"<p><strong>Overall Score:</strong> {report['overall_score']}/100 "
        f"(Grade {html.escape(str(report['overall_grade']))})</p>"
        "<table border='1' cellpadding='6' cellspacing='0'>"
        "<tr><th>Module</th><th>Score</th><th>Grade</th></tr>"
        + "".join(rows)
        + "</table></body></html>"
    )


def _safe_run(fn, *args, **kwargs) -> dict:
    try:
        res = fn(*args, **kwargs)
        if isinstance(res, dict):
            return res
    except Exception as exc:
        return {"score": 0, "grade": "F", "error": str(exc)}
    return {"score": 0, "grade": "F", "error": "Unexpected result"}


def run_full_audit(target: str, include_wp: bool = False, timeout: int = 8) -> dict:
    """Execute all passive audit modules against a target domain."""
    domain = clean_domain(target)
    url = target if target.startswith(("http://", "https://")) else f"https://{domain}"

    modules: dict[str, dict] = {
        "http_security_headers": _safe_run(audit_http_headers, url, timeout=timeout),
        "email_security": _safe_run(audit_domain_email_security, domain, timeout=timeout),
        "dnssec_caa": _safe_run(audit_dnssec_caa, domain),
        "security_txt_robots": _safe_run(audit_security_txt, url, timeout=timeout),
        "cors_security": _safe_run(audit_cors, url, timeout=timeout),
    }
    if include_wp:
        modules["wordpress_exposure"] = _safe_run(audit_wordpress, url, timeout=timeout)

    scores = [int(m.get("score", 0)) for m in modules.values()]
    overall_score, overall_grade = compute_overall_grade(scores)
    return {
        "target": domain,
        "overall_score": overall_score,
        "overall_grade": overall_grade,
        "modules": modules,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run consolidated passive security audit for a domain.")
    parser.add_argument("target", help="Target domain or URL (e.g., example.com)")
    parser.add_argument("--wordpress", action="store_true", help="Include WordPress exposure checks")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--json", action="store_true", help="Output consolidated report as JSON")
    parser.add_argument("--csv", action="store_true", help="Output consolidated report as CSV")
    parser.add_argument("--html", action="store_true", help="Output consolidated report as HTML")
    args = parser.parse_args()

    report = run_full_audit(args.target, include_wp=args.wordpress, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    elif args.csv:
        print(format_csv_report(report))
    elif args.html:
        print(format_html_report(report))
    else:
        print(format_markdown_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Full Passive Domain Security Audit Orchestrator
Author: Rafael Soje (https://github.com/rafaelsoje)

Runs passive defensive auditors against a target domain and generates a
consolidated Markdown or JSON posture report.
"""

import argparse
import json
import sys

from recon.cors_security_auditor import audit_cors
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
        lines.append(f"| `{name}` | {mod['score']}/100 | {mod['grade']} |")
    return "\n".join(lines)


def run_full_audit(target: str, include_wp: bool = False, timeout: int = 8) -> dict:
    """Execute passive audit modules against a target domain."""
    modules: dict[str, dict] = {
        "security_txt_robots": audit_security_txt(target, timeout=timeout),
        "cors_security": audit_cors(target, timeout=timeout),
    }
    if include_wp:
        modules["wordpress_exposure"] = audit_wordpress(target, timeout=timeout)

    scores = [m["score"] for m in modules.values()]
    overall_score, overall_grade = compute_overall_grade(scores)
    return {
        "target": target,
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
    args = parser.parse_args()

    report = run_full_audit(args.target, include_wp=args.wordpress, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(format_markdown_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())

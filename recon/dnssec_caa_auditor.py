#!/usr/bin/env python3
"""
DNSSEC, CAA & Zone Security Defensive Auditor
Author: Rafael Soje (https://github.com/rafaelsoje)
Specialization: Information Security & DevSecOps

Passive auditor for domain DNSSEC and CAA (Certificate Authority Authorization) posture:
- Validates DNSSEC status (RFC 4033, RFC 4034, RFC 4035) via DoH (DNS over HTTPS)
- Validates CAA records (RFC 8659) to prevent unauthorized certificate issuance
- Inspects 'issue', 'issuewild', and 'iodef' incident reporting directives
- Evaluates technical security score (0-100) and letter grade (A+ through F)
- Outputs formatted terminal reports and supports structured JSON export
"""

import argparse
from datetime import datetime, timezone
import json
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

try:
    import requests
except ImportError:
    print("[ERROR] Library 'requests' not found. Install via: pip install requests", file=sys.stderr)
    sys.exit(1)

# Cloudflare & Google DNS-over-HTTPS endpoints
DOH_ENDPOINTS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
]


def query_doh(name: str, record_type: str, dnssec: bool = False, timeout: int = 8) -> Optional[Dict[str, Any]]:
    """Query DNS over HTTPS with fallback endpoints."""
    headers = {"Accept": "application/dns-json"}
    params = {"name": name, "type": record_type}
    if dnssec:
        params["do"] = "true"

    for endpoint in DOH_ENDPOINTS:
        try:
            resp = requests.get(endpoint, params=params, headers=headers, timeout=timeout)
            if resp.status_code == 200:
                return resp.json()
        except requests.RequestException:
            continue
    return None


def parse_caa_data(data_str: str) -> Dict[str, Any]:
    """Parse raw CAA record string (presentation or RFC 3597 hex wire format) into structured directives."""
    cleaned = data_str.strip()

    # Decode RFC 3597 hexadecimal wire format: "\# <len> <hex bytes>"
    if cleaned.startswith("\\#"):
        hex_parts = cleaned.split()
        if len(hex_parts) >= 3:
            hex_payload = "".join(hex_parts[2:])
            try:
                raw_bytes = bytes.fromhex(hex_payload)
                if len(raw_bytes) >= 2:
                    flag = str(raw_bytes[0])
                    tag_len = raw_bytes[1]
                    if len(raw_bytes) >= 2 + tag_len:
                        tag = raw_bytes[2 : 2 + tag_len].decode("ascii", errors="ignore").lower()
                        val = raw_bytes[2 + tag_len :].decode("utf-8", errors="ignore").strip().strip('"')
                        return {"flag": flag, "tag": tag, "value": val}
            except ValueError:
                pass

    cleaned = cleaned.strip('"')
    parts = cleaned.split(None, 2)
    if len(parts) >= 3:
        flag, tag, val = parts[0], parts[1].lower(), parts[2].strip().strip('"')
        return {"flag": flag, "tag": tag, "value": val}
    elif len(parts) == 2:
        tag, val = parts[0].lower(), parts[1].strip().strip('"')
        return {"flag": "0", "tag": tag, "value": val}
    return {"raw": cleaned}


def audit_dnssec(domain: str) -> Dict[str, Any]:
    """Audit DNSSEC validation state and cryptographic keys."""
    res = query_doh(domain, "SOA", dnssec=True)
    dnskey_res = query_doh(domain, "DNSKEY", dnssec=True)
    ds_res = query_doh(domain, "DS", dnssec=True)

    status = "NOT_CONFIGURED"
    authenticated_data = False
    dnskey_present = False
    ds_present = False

    if res:
        authenticated_data = bool(res.get("AD", False))

    if dnskey_res and dnskey_res.get("Answer"):
        dnskey_present = True

    if ds_res and ds_res.get("Answer"):
        ds_present = True

    if authenticated_data:
        status = "SECURE"
    elif dnskey_present or ds_present:
        status = "CONFIGURED_UNVALIDATED"
    else:
        status = "NOT_CONFIGURED"

    return {
        "status": status,
        "authenticated_data": authenticated_data,
        "dnskey_records_found": dnskey_present,
        "ds_records_found": ds_present,
    }


def audit_caa(domain: str) -> Dict[str, Any]:
    """Audit CAA records and security directives."""
    res = query_doh(domain, "CAA", dnssec=False)
    records: List[Dict[str, Any]] = []
    issue_cas: List[str] = []
    issuewild_cas: List[str] = []
    iodef: Optional[str] = None

    if res and res.get("Answer"):
        for ans in res["Answer"]:
            if ans.get("type") == 257:  # CAA record type
                data = ans.get("data", "")
                parsed = parse_caa_data(data)
                records.append(parsed)
                tag = parsed.get("tag")
                val = parsed.get("value")
                if tag == "issue" and val:
                    issue_cas.append(val)
                elif tag == "issuewild" and val:
                    issuewild_cas.append(val)
                elif tag == "iodef" and val:
                    iodef = val

    has_caa = len(records) > 0
    return {
        "configured": has_caa,
        "records": records,
        "issue": issue_cas,
        "issuewild": issuewild_cas,
        "iodef": iodef,
    }


def calculate_score(dnssec_data: Dict[str, Any], caa_data: Dict[str, Any]) -> Tuple[int, str, List[str], List[str]]:
    """Compute score (0-100), letter grade, findings and remediation recommendations."""
    score = 0
    findings: List[str] = []
    recommendations: List[str] = []

    # DNSSEC Scoring (Max 55 points)
    if dnssec_data.get("status") == "SECURE":
        score += 55
        findings.append("DNSSEC is fully enabled and cryptographically validated (AD flag confirmed).")
    elif dnssec_data.get("status") == "CONFIGURED_UNVALIDATED":
        score += 25
        findings.append("DNSSEC records detected (DS or DNSKEY) but chain of trust is not fully authenticated.")
        recommendations.append("Ensure parent zone has valid DS records matching domain KSK.")
    else:
        findings.append("DNSSEC is not configured. Domain is vulnerable to DNS cache poisoning and spoofing.")
        recommendations.append("Enable DNSSEC at your DNS registrar and authoritative DNS provider.")

    # CAA Scoring (Max 45 points)
    if caa_data.get("configured"):
        score += 30
        issue_list = caa_data.get("issue", [])
        forbids_all = len(issue_list) > 0 and all(item.strip() == ";" for item in issue_list)
        if forbids_all:
            findings.append("CAA records explicitly forbid all certificate issuance (issue ';').")
        else:
            findings.append(f"CAA records configured. Restricting issuance to: {', '.join(issue_list) if issue_list else 'None'}.")
        if caa_data.get("iodef"):
            score += 15
            findings.append(f"CAA iodef reporting configured: {caa_data['iodef']}.")
        else:
            recommendations.append("Add a CAA 'iodef' record to receive alerts on unauthorized certificate requests.")

        if not forbids_all and not caa_data.get("issuewild") and issue_list:
            recommendations.append("Consider setting 'issuewild' explicitly if wildcard certificate restrictions are desired.")
    else:
        findings.append("No CAA records found. Any public Certificate Authority can issue certificates for this domain.")
        recommendations.append("Define CAA DNS records specifying permitted CAs (e.g., 'issue letsencrypt.org').")

    score = min(100, max(0, score))

    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return score, grade, findings, recommendations


def audit_domain(domain: str) -> Dict[str, Any]:
    """Run full DNSSEC and CAA audit on domain."""
    clean_domain = re.sub(r"^https?://", "", domain).split("/")[0].strip().lower()
    dnssec_data = audit_dnssec(clean_domain)
    caa_data = audit_caa(clean_domain)
    score, grade, findings, recommendations = calculate_score(dnssec_data, caa_data)

    return {
        "domain": clean_domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "grade": grade,
        "dnssec": dnssec_data,
        "caa": caa_data,
        "findings": findings,
        "recommendations": recommendations,
    }


def print_cli_report(result: Dict[str, Any], use_color: bool = True) -> None:
    """Print structured CLI report."""
    c_blue = "\033[1;34m" if use_color else ""
    c_green = "\033[1;32m" if use_color else ""
    c_yellow = "\033[1;33m" if use_color else ""
    c_red = "\033[1;31m" if use_color else ""
    c_bold = "\033[1m" if use_color else ""
    c_reset = "\033[0m" if use_color else ""

    grade = result["grade"]
    grade_color = c_green if grade in ["A+", "A"] else (c_yellow if grade in ["B", "C"] else c_red)

    print(f"\n{c_bold}======================================================================{c_reset}")
    print(f"{c_blue}[*] DNSSEC, CAA & Zone Security Audit: {result['domain']}{c_reset}")
    print(f"{c_bold}======================================================================{c_reset}")
    print(f"Timestamp: {result['timestamp']}")
    print(f"Overall Score: {grade_color}{result['score']}/100{c_reset} | Grade: {grade_color}{grade}{c_reset}\n")

    print(f"{c_bold}[+] DNSSEC Security Posture:{c_reset}")
    dnssec = result["dnssec"]
    status_color = c_green if dnssec["status"] == "SECURE" else (c_yellow if dnssec["status"] == "CONFIGURED_UNVALIDATED" else c_red)
    print(f"  - Status: {status_color}{dnssec['status']}{c_reset}")
    print(f"  - Authenticated Data (AD): {dnssec['authenticated_data']}")
    print(f"  - DNSKEY Records: {dnssec['dnskey_records_found']}")
    print(f"  - DS Records: {dnssec['ds_records_found']}\n")

    print(f"{c_bold}[+] CAA (Certificate Authority Authorization):{c_reset}")
    caa = result["caa"]
    caa_color = c_green if caa["configured"] else c_red
    print(f"  - Configured: {caa_color}{caa['configured']}{c_reset}")
    if caa["configured"]:
        print(f"  - Permitted CAs (issue): {', '.join(caa['issue']) if caa['issue'] else 'None'}")
        print(f"  - Wildcard CAs (issuewild): {', '.join(caa['issuewild']) if caa['issuewild'] else 'Default / Unrestricted'}")
        print(f"  - Incident Reporting (iodef): {caa['iodef'] if caa['iodef'] else 'Not set'}")
    print()

    print(f"{c_bold}[+] Findings:{c_reset}")
    for finding in result["findings"]:
        print(f"  [i] {finding}")
    print()

    if result["recommendations"]:
        print(f"{c_bold}[!] Recommendations:{c_reset}")
        for rec in result["recommendations"]:
            print(f"  [-] {rec}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Defensive DNSSEC, CAA & Domain Security Posture Auditor"
    )
    parser.add_argument("domain", help="Domain to audit (e.g. example.com)")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    parser.add_argument("--no-color", action="store_true", help="Disable colored terminal output")
    args = parser.parse_args()

    result = audit_domain(args.domain)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_cli_report(result, use_color=not args.no_color)


if __name__ == "__main__":
    main()

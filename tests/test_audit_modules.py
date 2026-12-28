#!/usr/bin/env python3
"""
Unit tests for infosec-audit-tools recon and wordpress audit modules.
"""

import unittest
from unittest.mock import patch, MagicMock

from recon.dnssec_caa_auditor import (
    parse_caa_data,
    calculate_score as calculate_dnssec_score,
)
from recon.http_security_headers_auditor import (
    validate_hsts,
    validate_csp,
    validate_xfo,
    validate_referrer_policy,
    calculate_grade,
)
from recon.email_security_auditor import (
    clean_domain,
    calculate_spoofing_risk,
    calculate_grade as calculate_email_grade,
)


class TestDnssecCaaAuditor(unittest.TestCase):
    def test_parse_caa_data_issue(self):
        data = '0 issue "letsencrypt.org"'
        res = parse_caa_data(data)
        self.assertEqual(res["flag"], "0")
        self.assertEqual(res["tag"], "issue")
        self.assertEqual(res["value"], "letsencrypt.org")

    def test_parse_caa_data_iodef(self):
        data = '0 iodef "mailto:security@example.com"'
        res = parse_caa_data(data)
        self.assertEqual(res["flag"], "0")
        self.assertEqual(res["tag"], "iodef")
        self.assertEqual(res["value"], "mailto:security@example.com")

    def test_parse_caa_data_rfc3597_hex(self):
        # 00 05 "issue" "letsencrypt.org"
        hex_payload = "0005" + "issue".encode("ascii").hex() + "letsencrypt.org".encode("ascii").hex()
        length = len(bytes.fromhex(hex_payload))
        data = f"\\# {length} {hex_payload}"
        res = parse_caa_data(data)
        self.assertEqual(res["flag"], "0")
        self.assertEqual(res["tag"], "issue")
        self.assertEqual(res["value"], "letsencrypt.org")

    def test_calculate_score_forbid_all_caa(self):
        dnssec = {"status": "SECURE", "authenticated_data": True}
        caa = {
            "configured": True,
            "issue": [";"],
            "issuewild": [],
            "iodef": "mailto:sec@example.com",
        }
        score, grade, findings, recs = calculate_dnssec_score(dnssec, caa)
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A+")
        self.assertTrue(any("forbid all certificate issuance" in f for f in findings))
        self.assertEqual(len(recs), 0)

    def test_calculate_score_optimal(self):
        dnssec = {"status": "SECURE", "authenticated_data": True}
        caa = {
            "configured": True,
            "issue": ["letsencrypt.org"],
            "issuewild": [],
            "iodef": "mailto:sec@example.com",
        }
        score, grade, findings, recs = calculate_dnssec_score(dnssec, caa)
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A+")

    def test_calculate_score_unconfigured(self):
        dnssec = {"status": "NOT_CONFIGURED", "authenticated_data": False}
        caa = {"configured": False, "issue": [], "issuewild": [], "iodef": None}
        score, grade, findings, recs = calculate_dnssec_score(dnssec, caa)
        self.assertEqual(score, 0)
        self.assertEqual(grade, "F")
        self.assertTrue(len(recs) >= 2)


class TestHttpHeadersAuditor(unittest.TestCase):
    def test_hsts_validation(self):
        valid, _ = validate_hsts("max-age=31536000; includeSubDomains; preload")
        self.assertTrue(valid)

        invalid, _ = validate_hsts("max-age=100")
        self.assertFalse(invalid)

    def test_csp_validation(self):
        valid, _ = validate_csp("default-src 'self'; script-src 'self'")
        self.assertTrue(valid)

        invalid, _ = validate_csp("default-src 'unsafe-inline'")
        self.assertFalse(invalid)

    def test_xfo_validation(self):
        valid_deny, _ = validate_xfo("DENY")
        self.assertTrue(valid_deny)

        valid_sameorigin, _ = validate_xfo("SAMEORIGIN")
        self.assertTrue(valid_sameorigin)

        invalid, _ = validate_xfo("ALLOW")
        self.assertFalse(invalid)


    def test_referrer_policy_validation(self):
        valid, _ = validate_referrer_policy("strict-origin-when-cross-origin")
        self.assertTrue(valid)

        invalid, _ = validate_referrer_policy("unsafe-url")
        self.assertFalse(invalid)

    def test_calculate_grade(self):
        self.assertEqual(calculate_grade(100), "A+")
        self.assertEqual(calculate_grade(90), "A")
        self.assertEqual(calculate_grade(75), "B")
        self.assertEqual(calculate_grade(60), "C")
        self.assertEqual(calculate_grade(45), "D")
        self.assertEqual(calculate_grade(30), "F")


class TestEmailSecurityAuditor(unittest.TestCase):
    def test_clean_domain(self):
        self.assertEqual(clean_domain("https://example.com/path"), "example.com")
        self.assertEqual(clean_domain("http://SUB.Example.COM"), "sub.example.com")
        self.assertEqual(clean_domain("example.com"), "example.com")

    def test_calculate_spoofing_risk_critical(self):
        spf = {"present": False, "all_mechanism": None}
        dmarc = {"present": False, "policy": None}
        mx = {"present": True}
        risk, _ = calculate_spoofing_risk(spf, dmarc, mx)
        self.assertEqual(risk, "CRÍTICO")

    def test_calculate_spoofing_risk_high(self):
        spf = {"present": True, "all_mechanism": "-all"}
        dmarc = {"present": True, "policy": "none", "percentage": 100}
        mx = {"present": True}
        risk, _ = calculate_spoofing_risk(spf, dmarc, mx)
        self.assertEqual(risk, "ALTO")

    def test_calculate_spoofing_risk_secure(self):
        spf = {"present": True, "all_mechanism": "-all"}
        dmarc = {"present": True, "policy": "reject", "percentage": 100}
        mx = {"present": True}
        risk, _ = calculate_spoofing_risk(spf, dmarc, mx)
        self.assertEqual(risk, "BAIXO (SEGURO)")

    def test_calculate_email_grade(self):
        self.assertEqual(calculate_email_grade(96), "A+")
        self.assertEqual(calculate_email_grade(88), "A")
        self.assertEqual(calculate_email_grade(78), "B")
        self.assertEqual(calculate_email_grade(65), "C")
        self.assertEqual(calculate_email_grade(45), "D")
        self.assertEqual(calculate_email_grade(20), "F")


from recon.security_txt_auditor import (
    analyze_robots_txt,
    calculate_security_txt_score,
    normalize_base_url,
    parse_security_txt,
)


class TestSecurityTxtAuditor(unittest.TestCase):
    def test_normalize_base_url(self):
        self.assertEqual(normalize_base_url("example.com/"), "https://example.com")
        self.assertEqual(normalize_base_url("http://example.com:8080/path"), "http://example.com:8080")

    def test_parse_security_txt_valid(self):
        from datetime import datetime, timezone

        sample = (
            "Contact: mailto:security@example.com\n"
            "Expires: 2027-01-01T00:00:00Z\n"
            "Encryption: https://example.com/pgp-key.txt\n"
            "Policy: https://example.com/security-policy\n"
            "Canonical: https://example.com/.well-known/security.txt\n"
        )
        now = datetime(2026, 12, 17, tzinfo=timezone.utc)
        parsed = parse_security_txt(sample, now=now)
        self.assertTrue(parsed["has_contact"])
        self.assertTrue(parsed["expires_valid"])
        self.assertFalse(parsed["expired"])
        self.assertTrue(parsed["has_encryption"])
        self.assertTrue(parsed["has_policy"])
        self.assertTrue(parsed["has_canonical"])

    def test_parse_security_txt_expired(self):
        from datetime import datetime, timezone

        sample = "Contact: mailto:sec@example.com\nExpires: 2025-01-01T00:00:00Z\n"
        now = datetime(2026, 12, 17, tzinfo=timezone.utc)
        parsed = parse_security_txt(sample, now=now)
        self.assertTrue(parsed["expires_valid"])
        self.assertTrue(parsed["expired"])

    def test_analyze_robots_txt_sensitive_paths(self):
        robots = (
            "User-agent: *\n"
            "Disallow: /.env\n"
            "Disallow: /admin/\n"
            "Disallow: /assets/\n"
        )
        info = analyze_robots_txt(robots)
        self.assertEqual(info["disallow_count"], 3)
        self.assertEqual(info["sensitive_hits"], ["/.env", "/admin/"])

    def test_calculate_security_txt_score(self):
        from datetime import datetime, timezone

        sample = (
            "Contact: mailto:security@example.com\n"
            "Expires: 2027-01-01T00:00:00Z\n"
            "Encryption: https://example.com/pgp.txt\n"
            "Policy: https://example.com/policy\n"
            "Canonical: https://example.com/.well-known/security.txt\n"
        )
        parsed = parse_security_txt(sample, now=datetime(2026, 12, 17, tzinfo=timezone.utc))
        score, grade = calculate_security_txt_score(parsed, {"sensitive_hits": []})
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A")

        score_missing, grade_missing = calculate_security_txt_score(None, None)
        self.assertEqual(score_missing, 0)
        self.assertEqual(grade_missing, "F")


from recon.cors_security_auditor import (
    calculate_cors_score,
    evaluate_cors_headers,
    normalize_target_url,
)


class TestCorsSecurityAuditor(unittest.TestCase):
    def test_normalize_target_url(self):
        self.assertEqual(normalize_target_url("example.com"), "https://example.com")
        self.assertEqual(normalize_target_url("http://api.example.com/v1"), "http://api.example.com/v1")

    def test_evaluate_cors_reflected_with_credentials(self):
        headers = {
            "Access-Control-Allow-Origin": "https://evil.example.com",
            "Access-Control-Allow-Credentials": "true",
        }
        res = evaluate_cors_headers(headers, "https://evil.example.com")
        self.assertTrue(res["reflected"])
        self.assertTrue(res["allow_credentials"])
        self.assertTrue(any("HIGH:" in f for f in res["findings"]))

    def test_evaluate_cors_wildcard_with_credentials(self):
        headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }
        res = evaluate_cors_headers(headers, "https://evil.example.com")
        self.assertTrue(res["wildcard"])
        self.assertTrue(any("CRITICAL:" in f for f in res["findings"]))

    def test_evaluate_cors_null_origin(self):
        headers = {"Access-Control-Allow-Origin": "null"}
        res = evaluate_cors_headers(headers, "null")
        self.assertTrue(res["null_allowed"])
        self.assertTrue(any("MEDIUM:" in f for f in res["findings"]))

    def test_calculate_cors_score(self):
        clean_score, clean_grade = calculate_cors_score([{"findings": []}])
        self.assertEqual(clean_score, 100)
        self.assertEqual(clean_grade, "A")

        bad_score, bad_grade = calculate_cors_score([
            {"findings": ["CRITICAL: Wildcard", "HIGH: Reflected"]}
        ])
        self.assertEqual(bad_score, 15)
        self.assertEqual(bad_grade, "F")


from wordpress.wp_exposure_auditor import (
    calculate_wp_score,
    evaluate_wp_endpoint,
    normalize_wp_url,
)


class TestWpExposureAuditor(unittest.TestCase):
    def test_normalize_wp_url(self):
        self.assertEqual(normalize_wp_url("example.com/"), "https://example.com")
        self.assertEqual(normalize_wp_url("http://blog.example.com"), "http://blog.example.com")

    def test_evaluate_wp_endpoint(self):
        xmlrpc = evaluate_wp_endpoint("/xmlrpc.php", 405, "")
        self.assertTrue(xmlrpc["exposed"])
        self.assertEqual(xmlrpc["severity"], "MEDIUM")

        users = evaluate_wp_endpoint("/wp-json/wp/v2/users", 200, '[{"id":1,"slug":"admin"}]')
        self.assertTrue(users["exposed"])
        self.assertEqual(users["severity"], "HIGH")

        clean = evaluate_wp_endpoint("/readme.html", 404, "")
        self.assertFalse(clean["exposed"])

    def test_calculate_wp_score(self):
        score, grade = calculate_wp_score([
            {"exposed": True, "severity": "HIGH"},
            {"exposed": True, "severity": "MEDIUM"},
        ])
        self.assertEqual(score, 55)
        self.assertEqual(grade, "C")


from recon.full_domain_audit import (
    compute_overall_grade,
    format_csv_report,
    format_html_report,
    format_markdown_report,
)


class TestFullDomainAudit(unittest.TestCase):
    def test_compute_overall_grade(self):
        self.assertEqual(compute_overall_grade([100, 80]), (90, "A"))
        self.assertEqual(compute_overall_grade([60, 40]), (50, "C"))
        self.assertEqual(compute_overall_grade([]), (0, "F"))

    def test_format_markdown_report(self):
        md = format_markdown_report({
            "target": "example.com",
            "overall_score": 85,
            "overall_grade": "B",
            "modules": {
                "cors_security": {"score": 100, "grade": "A"},
                "security_txt_robots": {"score": 70, "grade": "C"},
            },
        })
        self.assertIn("# Passive Security Posture Report: `example.com`", md)
        self.assertIn("| `cors_security` | 100/100 | A |", md)

    def test_format_csv_and_html_report(self):
        sample = {
            "target": "example.com",
            "overall_score": 90,
            "overall_grade": "A",
            "modules": {"cors_security": {"score": 90, "grade": "A"}},
        }
        csv_out = format_csv_report(sample)
        self.assertIn("target,module,score,grade", csv_out)
        self.assertIn("example.com,cors_security,90,A", csv_out)

        html_out = format_html_report(sample)
        self.assertIn("<h1>Passive Security Posture Report: example.com</h1>", html_out)
        self.assertIn("<td>cors_security</td><td>90/100</td><td>A</td>", html_out)


from recon.ssl_tls_security_auditor import parse_target


class TestSslTlsAuditor(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(parse_target("example.com"), ("example.com", 443))
        self.assertEqual(parse_target("https://example.com:8443/path"), ("example.com", 8443))


if __name__ == "__main__":
    unittest.main()

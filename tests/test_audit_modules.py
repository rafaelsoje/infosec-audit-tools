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


if __name__ == "__main__":
    unittest.main()

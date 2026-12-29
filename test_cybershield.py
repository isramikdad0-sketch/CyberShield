"""
test_cybershield.py - Automated Unit Tests for CyberShield.

Run all tests with:
    python -m unittest test_cybershield.py -v

Covers:
    1. Normal / legitimate URLs
    2. Suspicious URLs (HTTP, long URLs, excessive subdomains, hyphens, '@', punycode)
    3. IP-based URLs (IPv4, IPv6, obfuscated decimal/hex IPs)
    4. Shortened URLs (bit.ly, tinyurl.com, etc.)
    5. Malformed & unsafe URLs (empty, javascript:, file://, spaces, bad port)
    6. URLs containing suspicious keywords and brand impersonation
    7. Sensitive query parameter redaction & SQLite database CRUD
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from database import (
    clear_scan_history,
    export_history_csv,
    get_dashboard_stats,
    get_scan_history,
    init_db,
    save_scan,
)
from detector import ThreatIntelProvider, analyze_url, classify_risk
from validator import redact_sensitive_params, split_domain_parts, validate_url


def triggered_rule_ids(url: str) -> set[str]:
    """Helper to return the set of triggered rule IDs for a given URL."""
    result = analyze_url(url)
    return {rule.rule_id for rule in result.triggered_rules}


class TestURLValidator(unittest.TestCase):
    """Tests for validator.py input checking, normalization, and redaction."""

    def test_valid_https_url(self) -> None:
        res = validate_url("https://www.wikipedia.org/wiki/Python")
        self.assertTrue(res.is_valid)
        self.assertEqual(res.components["scheme"], "https")
        self.assertEqual(res.components["registered_domain"], "wikipedia.org")
        self.assertFalse(res.scheme_assumed)

    def test_missing_scheme_assumes_http_with_warning(self) -> None:
        res = validate_url("example.com/about")
        self.assertTrue(res.is_valid)
        self.assertTrue(res.scheme_assumed)
        self.assertEqual(res.normalized_url, "http://example.com/about")
        self.assertTrue(len(res.warnings) > 0)

    def test_multipart_tld_splitting(self) -> None:
        sub, reg, tld = split_domain_parts("login.portal.example.co.uk")
        self.assertEqual(sub, "login.portal")
        self.assertEqual(reg, "example.co.uk")
        self.assertEqual(tld, "co.uk")

    def test_sensitive_query_param_redaction(self) -> None:
        url = "https://example.com/reset?user=alice&password=SuperSecret123&token=abcXYZ"
        sanitized, redacted, names = redact_sensitive_params(url)
        self.assertTrue(redacted)
        self.assertNotIn("SuperSecret123", sanitized)
        self.assertNotIn("abcXYZ", sanitized)
        self.assertIn("password", names)
        self.assertIn("token", names)
        self.assertIn("user=alice", sanitized)

    def test_malformed_and_unsafe_urls_rejected(self) -> None:
        bad_urls = [
            "",
            "   ",
            "not a valid url",
            "javascript:alert(1)",
            "data:text/html,<h1>Hi</h1>",
            "file:///etc/passwd",
            "ftp://files.example.com",
            "http://",
            "https://example.com:99999/test",
            "http:example.com",
            "/relative/path/only",
            "https://exa..mple.com",
            "https://example.com/" + "a" * 2100,
            "https://example.com/bad\nline",
        ]
        for bad in bad_urls:
            with self.subTest(url=bad[:60]):
                res = validate_url(bad)
                self.assertFalse(res.is_valid, f"Expected invalid for: {bad!r}")
                with self.assertRaises(ValueError):
                    analyze_url(bad)


class TestPhishingDetector(unittest.TestCase):
    """Tests for detector.py classification thresholds and all 9 rules."""

    def test_classification_boundaries(self) -> None:
        self.assertEqual(classify_risk(0), "Low Risk")
        self.assertEqual(classify_risk(24), "Low Risk")
        self.assertEqual(classify_risk(25), "Suspicious")
        self.assertEqual(classify_risk(49), "Suspicious")
        self.assertEqual(classify_risk(50), "High Risk")
        self.assertEqual(classify_risk(100), "High Risk")

    def test_normal_urls_are_low_risk(self) -> None:
        normal_urls = [
            "https://www.wikipedia.org",
            "https://github.com/python/cpython",
            "https://www.python.org/downloads/",
            "https://www.paypal.com/signin",
        ]
        for url in normal_urls:
            with self.subTest(url=url):
                result = analyze_url(url)
                self.assertEqual(result.classification, "Low Risk")
                self.assertLessEqual(result.risk_score, 24)

    def test_ip_based_urls(self) -> None:
        # Standard IPv4 over HTTP -> Suspicious (IP + HTTP = 45)
        res_v4 = analyze_url("http://192.168.1.50/admin")
        self.assertIn("ip_address", {r.rule_id for r in res_v4.triggered_rules})
        self.assertIn("missing_https", {r.rule_id for r in res_v4.triggered_rules})
        self.assertGreaterEqual(res_v4.risk_score, 45)

        # Standard IPv4 over HTTPS with login lure -> High Risk
        res_v4_phish = analyze_url("https://203.0.113.10/login-verify")
        self.assertIn("ip_address", {r.rule_id for r in res_v4_phish.triggered_rules})
        self.assertIn("suspicious_keywords", {r.rule_id for r in res_v4_phish.triggered_rules})

        # IPv6 address
        self.assertIn("ip_address", triggered_rule_ids("http://[2001:db8::1]/home"))

        # Decimal obfuscated IP (192.168.1.1 = 3232235777)
        res_dec = analyze_url("http://3232235777/login")
        self.assertIn("ip_address", {r.rule_id for r in res_dec.triggered_rules})
        self.assertEqual(res_dec.classification, "High Risk")

    def test_shortened_urls(self) -> None:
        for short_url in [
            "https://bit.ly/3xDemoLink",
            "https://tinyurl.com/sample123",
            "https://t.co/abcde123",
        ]:
            with self.subTest(url=short_url):
                res = analyze_url(short_url)
                self.assertIn("url_shortener", {r.rule_id for r in res.triggered_rules})
                self.assertGreaterEqual(res.risk_score, 25)
                self.assertIn(res.classification, {"Suspicious", "High Risk"})

    def test_suspicious_at_symbol(self) -> None:
        url = "https://paypal.com@evil-login.xyz/verify"
        res = analyze_url(url)
        ids = {r.rule_id for r in res.triggered_rules}
        self.assertIn("at_symbol", ids)
        self.assertIn("suspicious_keywords", ids)
        self.assertEqual(res.classification, "High Risk")
        self.assertEqual(res.domain, "evil-login.xyz")

    def test_excessive_subdomains_and_hyphens(self) -> None:
        url = "https://a.b.c.d.secure-login-verify-portal.example.com/"
        ids = triggered_rule_ids(url)
        self.assertIn("excessive_subdomains", ids)
        self.assertIn("excessive_hyphens", ids)
        self.assertIn("suspicious_keywords", ids)

    def test_unusually_long_url(self) -> None:
        url = "https://example.com/path/" + ("segment/" * 16)
        self.assertGreater(len(url), 120)
        self.assertIn("long_url", triggered_rule_ids(url))

    def test_suspicious_keywords_and_brand_impersonation(self) -> None:
        url = "http://paypal-secure-login-verify-account.example.com/update"
        res = analyze_url(url)
        ids = {r.rule_id for r in res.triggered_rules}
        self.assertIn("suspicious_keywords", ids)
        self.assertIn("missing_https", ids)
        self.assertIn("excessive_hyphens", ids)
        self.assertEqual(res.classification, "High Risk")

    def test_suspicious_domain_patterns(self) -> None:
        # Punycode IDN homograph
        self.assertIn("suspicious_domain_patterns", triggered_rule_ids("https://xn--pypal-4ve.com/"))
        # Lookalike digit substitution
        self.assertIn("suspicious_domain_patterns", triggered_rule_ids("https://paypa1-security.com/"))
        # Non-standard port
        self.assertIn("suspicious_domain_patterns", triggered_rule_ids("https://example.com:8443/login"))
        # Risky TLD
        self.assertIn("suspicious_domain_patterns", triggered_rule_ids("https://bonus-offer.xyz/"))
        # Double-slash redirect in path
        self.assertIn("suspicious_domain_patterns", triggered_rule_ids("https://example.com/go//https://other.com"))

    def test_future_threat_intel_provider_hook(self) -> None:
        class DummyProvider(ThreatIntelProvider):
            def check_url(self, url: str):
                return 20, ["Mock threat feed flagged this URL"]

        res = analyze_url("https://www.wikipedia.org", threat_intel_providers=[DummyProvider()])
        self.assertEqual(res.risk_score, 20)
        self.assertEqual(len(res.threat_intel_notes), 1)


class TestDatabasePersistence(unittest.TestCase):
    """Tests for database.py using an isolated temporary SQLite database."""

    def test_crud_stats_and_csv_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "test_cybershield.db"
            init_db(db_path)

            s1 = analyze_url("https://www.wikipedia.org")
            s2 = analyze_url("https://bit.ly/3xDemoLink")
            s3 = analyze_url("https://paypal.com@evil-login.xyz/verify?password=secret")

            id1 = save_scan(s1, db_path)
            save_scan(s2, db_path)
            save_scan(s3, db_path)
            self.assertGreaterEqual(id1, 1)

            stats = get_dashboard_stats(db_path)
            self.assertEqual(stats["total"], 3)
            self.assertEqual(stats["low_risk"], 1)
            self.assertEqual(stats["suspicious"], 1)
            self.assertEqual(stats["high_risk"], 1)

            # Verify password was NOT stored in SQLite
            history = get_scan_history(db_path=db_path)
            self.assertEqual(len(history), 3)
            self.assertNotIn("secret", history[0]["url"])
            self.assertTrue(history[0]["url_redacted"])

            # Verify filtering & search
            high_only = get_scan_history(classification_filter="High Risk", db_path=db_path)
            self.assertEqual(len(high_only), 1)
            search_res = get_scan_history(search_query="bit.ly", db_path=db_path)
            self.assertEqual(len(search_res), 1)

            # Verify CSV export
            csv_data = export_history_csv(db_path).decode("utf-8")
            self.assertIn("Risk Score", csv_data)
            self.assertIn("evil-login.xyz", csv_data)

            # Verify clear history
            deleted = clear_scan_history(db_path)
            self.assertEqual(deleted, 3)
            self.assertEqual(get_dashboard_stats(db_path)["total"], 0)


if __name__ == "__main__":
    unittest.main()

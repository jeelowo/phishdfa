"""Unit tests for the eight automata and the classifier.

Run directly:
    python tests/test_dfas.py
or through the one-command check:
    python test_detector.py
"""

from __future__ import annotations

import unittest

from classifier import classify
from dfas import (
    at_symbol,
    dangerous_keyword,
    dots_hyphens,
    long_url,
    lookalike_subdomain,
    raw_ip,
    suspicious_tld,
    url_shortener,
)


class TestAtSymbol(unittest.TestCase):
    def test_accepts_userinfo(self):
        trace = at_symbol.trace("https://a.com@b.com/")
        self.assertTrue(trace.accepted)
        self.assertEqual(trace.final_state, "q2")
        self.assertEqual(trace.text, "https://a.com@b.com/")

    def test_accepts_user_and_password(self):
        self.assertTrue(at_symbol.run("http://user:pass@example.com/"))

    def test_accepts_bare_host(self):
        # The parser normalizes a missing scheme to http:// before scanning.
        self.assertTrue(at_symbol.run("a.com@b.com"))

    def test_rejects_at_after_path(self):
        self.assertFalse(at_symbol.run("https://example.com/path@x"))

    def test_rejects_at_in_query(self):
        self.assertFalse(at_symbol.run("https://example.com/?next=a@b"))

    def test_rejects_non_http_scheme(self):
        self.assertFalse(at_symbol.run("mailto:user@example.com"))


class TestRawIP(unittest.TestCase):
    def test_accepts_private_address(self):
        self.assertTrue(raw_ip.run("http://192.168.1.1/login"))

    def test_accepts_public_address(self):
        self.assertTrue(raw_ip.run("http://8.8.8.8/"))

    def test_accepts_maximum_octets(self):
        self.assertTrue(raw_ip.run("http://255.255.255.255/"))

    def test_rejects_octet_over_255(self):
        self.assertFalse(raw_ip.run("http://256.1.1.1/"))

    def test_rejects_three_octets(self):
        self.assertFalse(raw_ip.run("http://1.2.3/"))

    def test_rejects_five_octets(self):
        self.assertFalse(raw_ip.run("http://1.2.3.4.5/"))

    def test_rejects_leading_zero(self):
        self.assertFalse(raw_ip.run("http://01.2.3.4/"))

    def test_rejects_domain(self):
        self.assertFalse(raw_ip.run("https://example.com/"))


class TestSuspiciousTLD(unittest.TestCase):
    def test_each_listed_tld(self):
        for tld in ("tk", "zip", "xyz", "ru"):
            with self.subTest(tld=tld):
                self.assertTrue(suspicious_tld.run(f"https://example.{tld}/"))

    def test_rejects_common_tld(self):
        self.assertFalse(suspicious_tld.run("https://example.com/"))

    def test_rejects_tld_not_at_end(self):
        self.assertFalse(suspicious_tld.run("https://example.tk.evil.com/"))

    def test_rejects_host_without_dot(self):
        self.assertFalse(suspicious_tld.run("https://tk/"))


class TestDotsHyphens(unittest.TestCase):
    def test_three_dots_is_allowed(self):
        self.assertFalse(dots_hyphens.run("http://a.b.c.d/"))

    def test_four_dots_is_flagged(self):
        self.assertTrue(dots_hyphens.run("http://a.b.c.d.e/"))

    def test_one_hyphen_is_allowed(self):
        self.assertFalse(dots_hyphens.run("http://a-b.example.com/"))

    def test_two_hyphens_is_flagged(self):
        self.assertTrue(dots_hyphens.run("http://a-b-c.example.com/"))

    def test_counts_are_capped(self):
        trace = dots_hyphens.trace("http://" + "-" * 12 + "/")
        self.assertTrue(trace.accepted)
        self.assertEqual(trace.final_state, "q02")

    def test_punycode_host_triggers_the_hyphen_rule(self):
        # xn-- labels always contain two hyphens; this is a known false positive.
        self.assertTrue(dots_hyphens.run("https://xn--bcher-kva.example/"))


class TestLookalike(unittest.TestCase):
    def test_brand_then_term(self):
        self.assertTrue(lookalike_subdomain.run("https://paypal-secure.example.com/"))

    def test_term_then_brand(self):
        self.assertTrue(lookalike_subdomain.run("https://secure-paypal.example.com/"))

    def test_local_brand(self):
        self.assertTrue(lookalike_subdomain.run("https://gcash-login.example.com/"))

    def test_plain_brand_is_not_enough(self):
        self.assertFalse(lookalike_subdomain.run("https://paypal.example.com/"))

    def test_www_prefix_is_ignored(self):
        self.assertTrue(lookalike_subdomain.run("https://www.paypal-secure.example.com/"))

    def test_match_in_earlier_label_is_remembered(self):
        self.assertTrue(
            lookalike_subdomain.run("https://paypal-secure.login.example.com/")
        )

    def test_extra_suffix_does_not_match(self):
        self.assertFalse(lookalike_subdomain.run("https://paypal-securex.example.com/"))

    def test_brand_and_term_in_separate_labels_are_not_matched(self):
        # Documented limitation: the label must itself contain both parts.
        self.assertFalse(lookalike_subdomain.run("https://paypal.secure.example.com/"))


class TestLongURL(unittest.TestCase):
    def test_75_characters_is_allowed(self):
        url = "https://example.com/" + "a" * 55
        self.assertEqual(len(url), 75)
        self.assertFalse(long_url.run(url))

    def test_76_characters_is_flagged(self):
        url = "https://example.com/" + "a" * 56
        self.assertEqual(len(url), 76)
        self.assertTrue(long_url.run(url))


class TestDangerousKeyword(unittest.TestCase):
    def test_login(self):
        self.assertTrue(dangerous_keyword.run("https://example.com/login"))

    def test_case_insensitive(self):
        self.assertTrue(dangerous_keyword.run("https://example.com/LOGIN"))

    def test_compound_path(self):
        self.assertTrue(dangerous_keyword.run("https://example.com/verify-account"))

    def test_query_string(self):
        self.assertTrue(dangerous_keyword.run("https://example.com/?next=/update"))

    def test_clean_path(self):
        self.assertFalse(dangerous_keyword.run("https://example.com/home"))

    def test_host_is_not_scanned(self):
        # "login" is in the host, not in the path/query, so this must not fire.
        self.assertFalse(dangerous_keyword.run("https://login.example.com/home"))


class TestShortener(unittest.TestCase):
    def test_bit_ly(self):
        self.assertTrue(url_shortener.run("https://bit.ly/abc123"))

    def test_www_is_stripped(self):
        self.assertTrue(url_shortener.run("https://www.bit.ly/abc123"))

    def test_tinyurl(self):
        self.assertTrue(url_shortener.run("https://tinyurl.com/abc123"))

    def test_t_co(self):
        self.assertTrue(url_shortener.run("https://t.co/abc123"))

    def test_lookalike_host_is_not_a_match(self):
        self.assertFalse(url_shortener.run("https://bit.ly.example.com/"))

    def test_prefix_is_not_a_match(self):
        self.assertFalse(url_shortener.run("https://notbit.ly/abc123"))


class TestClassifier(unittest.TestCase):
    def test_clean_url_has_no_flags(self):
        result = classify("https://www.google.com")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["classification"], "No flags detected")
        self.assertEqual(result["triggered"], [])

    def test_at_plus_ip_is_suspicious(self):
        result = classify("https://netflix.com@10.0.0.5/")
        self.assertEqual(result["score"], 55)
        self.assertEqual(result["classification"], "Suspicious")
        self.assertIn("@ in authority", result["triggered"])
        self.assertIn("Raw IPv4 host", result["triggered"])

    def test_ip_plus_keyword_is_exactly_suspicious(self):
        result = classify("http://192.168.1.1/login")
        self.assertEqual(result["score"], 50)
        self.assertEqual(result["classification"], "Suspicious")

    def test_high_risk_combination(self):
        result = classify(
            "https://paypal.com@paypal-secure.example.tk/login/verify?update=1"
        )
        self.assertEqual(result["score"], 80)
        self.assertEqual(result["classification"], "High Risk")

    def test_lookalike_alone_is_still_low_risk_under_proposal_weights(self):
        # Documented calibration consequence: 30 + 15 = 45 < 50.
        result = classify("https://paypal-secure.example.com/login")
        self.assertEqual(result["score"], 45)
        self.assertEqual(result["classification"], "Low Risk")

    def test_trace_is_exposed_for_every_indicator(self):
        result = classify("https://a.com@b.com/")
        self.assertEqual(len(result["indicators"]), 8)
        at = next(d for d in result["indicators"] if d["key"] == "at_symbol")
        self.assertTrue(at["accepted"])
        self.assertEqual(at["trace"].final_state, "q2")
        entered = [
            step
            for step in at["trace"].steps
            if step.source == "q1" and step.target == "q2"
        ]
        self.assertEqual(len(entered), 1)
        self.assertEqual(entered[0].char, "@")

    def test_required_hand_trace_input(self):
        trace = at_symbol.trace("https://a.com@b.com/")
        self.assertEqual(trace.states[0], "q0")
        self.assertEqual(trace.states[-1], "q2")
        self.assertEqual(len(trace.states), len("https://a.com@b.com/") + 1)

    def test_groups_collapse_repeated_states(self):
        trace = at_symbol.trace("https://a.com@b.com/")
        self.assertEqual(
            trace.groups,
            (("q0", 6), ("q0c", 1), ("q0d", 1), ("q1", 6), ("q2", 7)),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

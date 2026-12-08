"""Hand-picked sample URLs for a quick end-to-end report.

This is not an accuracy benchmark; it is the demonstration set from the
proposal.  ``test_detector.py`` runs it after the unit tests.
"""

from __future__ import annotations

from classifier import classify

# (url, expected_classification, expected_score)
SAMPLE_URLS = [
    ("https://www.google.com", "No flags detected", 0),
    ("https://netflix.com@10.0.0.5/", "Suspicious", 55),
    ("http://192.168.1.1/login", "Suspicious", 50),
    ("https://example.tk/login", "Low Risk", 30),
    ("https://paypal-secure.example.com/login", "Low Risk", 45),
    ("https://bit.ly/abc123", "Low Risk", 15),
    ("https://paypal.com@paypal-secure.example.tk/login/verify?update=1", "High Risk", 80),
]


def run_samples() -> bool:
    """Print the sample report; return True when every expectation matches."""
    ok = True
    for url, expected_class, expected_score in SAMPLE_URLS:
        result = classify(url)
        matched = (
            result["classification"] == expected_class and result["score"] == expected_score
        )
        ok = ok and matched
        status = "OK" if matched else "MISMATCH"
        print(f"[{status}] {url}")
        print(
            f"         score={result['score']} "
            f"classification={result['classification']} "
            f"(expected {expected_score} / {expected_class})"
        )
        print(f"         triggered={result['triggered']}")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if run_samples() else 1)

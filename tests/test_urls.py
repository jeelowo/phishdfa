"""
Hand-picked sample URLs for tracing through the pipeline by hand, as the
proposal describes (Development Plan step 2). Not a formal accuracy test —
just a sanity check that each DFA fires on the case it's meant to catch.

Fill in `expected` once each DFA is implemented, then run:
    python -m tests.test_urls
"""

from classifier import classify

SAMPLE_URLS = [
    # (url, expected_classification)
    ("https://www.google.com", "Safe"),
    ("https://netflix.com@10.0.0.5/", None),          # @ symbol
    ("http://192.168.1.1/login", None),               # raw IP + keyword
    ("https://example.tk/login", None),               # suspicious TLD + keyword
    ("https://paypal-secure.example.com/login", None),  # lookalike subdomain
    ("https://bit.ly/abc123", None),                  # shortener
]


def run_samples() -> None:
    for url, expected in SAMPLE_URLS:
        result = classify(url)
        status = "?" if expected is None else ("OK" if result["classification"] == expected else "MISMATCH")
        print(f"[{status}] {url}")
        print(f"      score={result['score']} classification={result['classification']}")
        print(f"      triggered={result['triggered']}")


if __name__ == "__main__":
    run_samples()

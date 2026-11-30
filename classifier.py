"""
Classification automaton: aggregates the 8 indicator DFAs into a weighted
score and maps it to a risk classification.

Thresholds (from the proposal):
  Safe              S < 50
  Suspicious        50 <= S < 65
  Highly Suspicious 65 <= S < 75
  High Risk         S >= 75
"""

from dfas import (
    at_symbol,
    raw_ip,
    suspicious_tld,
    dots_hyphens,
    lookalike_subdomain,
    long_url,
    dangerous_keyword,
    url_shortener,
)

INDICATORS = [
    at_symbol,
    raw_ip,
    suspicious_tld,
    dots_hyphens,
    lookalike_subdomain,
    long_url,
    dangerous_keyword,
    url_shortener,
]


def classify(url: str) -> dict:
    """
    Run all 8 indicator DFAs against the URL, sum their weights, and
    return a dict with the score, classification, and which indicators
    were triggered (the "trace" the proposal promises to show).
    """
    triggered = []
    score = 0

    for indicator in INDICATORS:
        if indicator.run(url):
            triggered.append(indicator.NAME)
            score += indicator.WEIGHT

    if score < 50:
        classification = "Safe"
    elif score < 65:
        classification = "Suspicious"
    elif score < 75:
        classification = "Highly Suspicious"
    else:
        classification = "High Risk"

    return {
        "url": url,
        "score": score,
        "classification": classification,
        "triggered": triggered,
    }

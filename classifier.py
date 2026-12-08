"""Classification automaton: aggregate the eight indicator DFAs.

The classifier is the top layer of the design.  It runs every indicator,
sums the fixed weights of the ones that accepted, and maps the total to a
verdict: "No flags detected" at zero, then Low Risk, Suspicious, Highly
Suspicious and High Risk.  It also keeps each indicator's trace so the web
page can explain *why* a URL received its score.
"""

from __future__ import annotations

import config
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

# Presentation order follows proposal Table 1.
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
    """Run all eight DFAs and return the score, verdict and full traces."""
    raw = (url or "").strip()
    triggered: list[str] = []
    details: list[dict] = []
    score = 0

    for indicator in INDICATORS:
        trace = indicator.trace(raw)
        if trace.accepted:
            triggered.append(indicator.NAME)
            score += indicator.WEIGHT

        details.append(
            {
                "key": indicator.KEY,
                "name": indicator.NAME,
                "weight": indicator.WEIGHT,
                "accepted": trace.accepted,
                "input": trace.text,
                "final_state": trace.final_state,
                "trace": trace,
            }
        )

    return {
        "url": raw,
        "score": score,
        "score_max": config.MAX_SCORE,
        "classification": config.classify_score(score),
        "triggered": triggered,
        "indicators": details,
        "weights": config.WEIGHTS,
    }

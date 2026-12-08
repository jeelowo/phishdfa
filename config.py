"""Single source of truth for the detector's fixed reference lists and weights.

These values are the **defaults**.  The web UI's Settings page can override
them at runtime; overrides are stored in a per-user JSON file (see
``settings.py``) so this file stays a clean, checked-in baseline.

Week 1 deliverable
------------------
The proposal (Table 1) fixes the *rules* and the weights, but the actual
lists are a group decision.  The values below are seeded from the proposal
and from the constants that were already in the scaffold.  Edit them here --
every DFA and the classifier import this module, so no other file has to
change.

The detector is intentionally lexical: nothing here resolves DNS, fetches a
page, or decodes percent-encoded characters.
"""

from __future__ import annotations

# --- Reference lists -------------------------------------------------------

# Indicator 3: a final label in this set is considered suspicious.
# Seeded from the original set (tk, zip, xyz, ru) plus TLDs observed in
# phishing-domain rankings (May 2025 - Apr 2026) and high abuse-score TLDs.
# Deliberately excludes com, net, org and info: they rank high only because of
# their size, so flagging them would catch almost every legitimate URL.
SUSPICIOUS_TLDS = frozenset(
    {
        "bond",
        "cc",
        "cfd",
        "click",
        "icu",
        "live",
        "online",
        "pro",
        "ru",
        "sbs",
        "shop",
        "tk",
        "top",
        "vip",
        "win",
        "xin",
        "xyz",
        "zip",
    }
)

# Indicator 5: a subdomain label made from a brand plus one of these terms.
# The list keeps the original seeds (paypal, gcash, bdo, bpi) and adds common
# Philippine banks, e-wallets, shops, couriers and government services, plus
# widely impersonated global brands.
BRAND_NAMES = frozenset(
    {
        "amazon",
        "apple",
        "bdo",
        "bpi",
        "egovph",
        "facebook",
        "gcash",
        "google",
        "landbank",
        "lazada",
        "lbc",
        "maya",
        "metrobank",
        "microsoft",
        "netflix",
        "pagibig",
        "paypal",
        "philhealth",
        "shopee",
        "sss",
        "unionbank",
    }
)
MISLEADING_TERMS = frozenset(
    {
        "account",
        "billing",
        "claim",
        "confirm",
        "login",
        "otp",
        "password",
        "promo",
        "reward",
        "secure",
        "signin",
        "support",
        "verify",
        "wallet",
    }
)

# Indicator 7: words that commonly appear in credential-stealing paths.
DANGEROUS_KEYWORDS = frozenset(
    {
        "account",
        "billing",
        "claim",
        "confirm",
        "login",
        "otp",
        "password",
        "promo",
        "reward",
        "secure",
        "signin",
        "support",
        "update",
        "verify",
        "wallet",
    }
)

# Indicator 8: hosts that hide the real destination behind a redirect.
# Original seeds plus shorteners reported as abused by Cofense, in PH bank
# phishing campaigns, or created specifically for fake bank login pages.
KNOWN_SHORTENERS = frozenset(
    {
        "bit.ly",
        "cutt.ly",
        "goo.su",
        "is.gd",
        "kn8.site",
        "loom.ly",
        "qrco.de",
        "rebrand.ly",
        "shortener.space",
        "shorter.gg",
        "shorturl.at",
        "t.co",
        "t.ly",
        "tinyurl.com",
        "vt7.site",
    }
)

# The separator used to build the lookalike labels (e.g. "paypal-secure").
LOOKALIKE_SEPARATOR = "-"


# --- Numeric thresholds ----------------------------------------------------

MAX_DOTS = 3          # flag when dots  > MAX_DOTS
MAX_HYPHENS = 1       # flag when hyphens > MAX_HYPHENS
MAX_URL_LENGTH = 75   # flag when the URL is longer than this

# Very long inputs are rejected by the web form instead of being scanned.
MAX_INPUT_LENGTH = 2048

# Classification automaton thresholds: (lower bound, label).
SAFE_BELOW = 50
SUSPICIOUS_BELOW = 65
HIGHLY_SUSPICIOUS_BELOW = 75

# --- Weights (proposal Table 1) -------------------------------------------

WEIGHTS = {
    "at_symbol": 20,
    "raw_ip": 35,
    "suspicious_tld": 15,
    "dots_hyphens": 10,
    "lookalike_subdomain": 30,
    "long_url": 10,
    "dangerous_keyword": 15,
    "url_shortener": 15,
}

MAX_SCORE = sum(WEIGHTS.values())


def classify_score(score: int) -> str:
    """Map a cumulative score to a verdict.

    A score of zero is reported separately as "No flags detected" so the UI
    never calls a URL "Low Risk" when nothing matched at all.  Any positive
    score below ``SAFE_BELOW`` is the Low Risk band.
    """
    if score == 0:
        return "No flags detected"
    if score < SAFE_BELOW:
        return "Low Risk"
    if score < SUSPICIOUS_BELOW:
        return "Suspicious"
    if score < HIGHLY_SUSPICIOUS_BELOW:
        return "Highly Suspicious"
    return "High Risk"

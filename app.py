"""Flask web interface.

Run:
    python app.py
then open http://127.0.0.1:5000

The page is server-rendered on purpose: no build step, no CDN, and the URL is
never sent anywhere except this local process.

The same app object is embedded by ``desktop.py`` and frozen into
``PhishDFA.exe``; the explicit template/static folders below let Flask find
them inside the PyInstaller bundle.
"""

from __future__ import annotations

import sys
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import config
import settings
from classifier import INDICATORS, classify

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

# Apply settings saved from a previous run before serving anything.
settings.bootstrap()

_LONG_PATH = "a" * 80

# Grouped so the page can put every example behind one collapsible panel.
# Each entry is (short label, URL); the URL is only ever analyzed locally.
#
# Every sample is deliberately chosen so that no two share the same set of
# triggered DFAs.  That makes the library a compact tour of the combinations
# the detector can produce, instead of 25 variations of one verdict.  The
# uniqueness is enforced by tests/test_samples.py.
SAMPLE_GROUPS = [
    (
        "Authority and host tricks",
        [
            ("@ only", "https://a.com@b.com/"),
            ("@ + keyword", "https://paypal.com@billing-check.example/login"),
            ("Raw IPv4 only", "https://192.168.1.1/"),
            ("@ + IPv4 + keyword", "https://netflix.com@10.0.0.5/login"),
        ],
    ),
    (
        "Lookalike and brand abuse",
        [
            ("Lookalike only", "https://paypal-secure.example.com/"),
            ("Lookalike + keyword", "https://gcash-verify.example.com/account"),
            ("Lookalike + dots", "https://paypal-secure.a.b.example.com/"),
            ("Lookalike + long", f"https://apple-account.example.com/{_LONG_PATH}"),
        ],
    ),
    (
        "Suspicious TLDs",
        [
            ("TLD only", "https://example.tk/"),
            ("TLD + keyword", "https://example.icu/login"),
            ("TLD + dots", "https://a-b-c.example.tk/"),
            ("TLD + lookalike", "https://paypal-login.example.icu/"),
        ],
    ),
    (
        "URL shorteners",
        [
            ("Shortener only", "https://bit.ly/abc123"),
            ("Shortener + keyword", "https://t.ly/login"),
            ("Shortener + long", f"https://cutt.ly/{_LONG_PATH}"),
            ("@ + shortener", "https://a.com@shorturl.at/abc"),
        ],
    ),
    (
        "Structure and length",
        [
            ("Dots only", "https://a-b-c.example.com/"),
            ("Long only", f"https://example.com/{_LONG_PATH}"),
            ("Long + keyword", f"https://example.com/{_LONG_PATH}/login"),
            ("Long + TLD", f"https://example.tk/{_LONG_PATH}"),
        ],
    ),
    (
        "Combined chains",
        [
            ("@ + TLD", "https://a.com@example.tk/"),
            ("Lookalike + TLD + keyword", "https://unionbank-login.example.sbs/verify"),
            (
                "Full chain",
                "https://paypal.com@paypal-secure.example.tk/login/verify?update=1",
            ),
        ],
    ),
    (
        "Controls",
        [
            ("Clean", "https://www.google.com"),
            ("Real brand + keyword", "https://www.paypal.com/signin"),
        ],
    ),
]

SAMPLE_COUNT = sum(len(items) for _, items in SAMPLE_GROUPS)


def _rules() -> list[tuple[str, int, str]]:
    """Read the rule summaries after any runtime settings change."""
    return [(indicator.NAME, indicator.WEIGHT, indicator.RULE) for indicator in INDICATORS]


def _render(url: str = "", result: dict | None = None, error: str | None = None):
    with settings.LOCK:
        return render_template(
            "index.html",
            url=url,
            result=result,
            error=error,
            sample_groups=SAMPLE_GROUPS,
            sample_count=SAMPLE_COUNT,
            rules=_rules(),
            indicator_count=len(INDICATORS),
            thresholds={
                "safe": config.SAFE_BELOW,
                "suspicious": config.SUSPICIOUS_BELOW,
                "highly_suspicious": config.HIGHLY_SUSPICIOUS_BELOW,
            },
            max_input_length=config.MAX_INPUT_LENGTH,
        )


def _settings_context(values: dict, errors: list[str] | None = None, notice: str | None = None):
    return {
        "values": values,
        "errors": errors or [],
        "notice": notice,
        "weight_fields": [
            (
                indicator.KEY,
                indicator.NAME,
                values["WEIGHTS"].get(indicator.KEY, indicator.WEIGHT),
            )
            for indicator in INDICATORS
        ],
        "list_keys": settings.LIST_KEYS,
        "list_text": {
            key: "\n".join(values[key])
            for key in settings.LIST_KEYS
            if isinstance(values.get(key), (list, tuple))
        },
        "labels": settings.LABELS,
        "numeric_keys": settings.NUMERIC_KEYS,
        "numeric_limits": settings.NUMERIC_LIMITS,
        "threshold_keys": settings.THRESHOLD_KEYS,
        "limit_keys": (
            "MAX_DOTS",
            "MAX_HYPHENS",
            "MAX_URL_LENGTH",
            "MAX_INPUT_LENGTH",
        ),
        "settings_path": str(settings.settings_path()),
    }


@app.get("/")
def index():
    url = (request.args.get("url") or "").strip()
    if not url:
        return _render()
    if len(url) > config.MAX_INPUT_LENGTH:
        return _render(
            url=url,
            error=f"That URL is {len(url)} characters; the limit is {config.MAX_INPUT_LENGTH}.",
        ), 400
    with settings.LOCK:
        return _render(url=url, result=classify(url))


@app.post("/analyze")
def analyze():
    url = (request.form.get("url") or "").strip()
    if not url:
        return _render(error="Enter a URL first."), 400
    if len(url) > config.MAX_INPUT_LENGTH:
        return _render(
            url=url,
            error=f"That URL is {len(url)} characters; the limit is {config.MAX_INPUT_LENGTH}.",
        ), 400
    with settings.LOCK:
        return _render(url=url, result=classify(url))


@app.get("/settings")
def settings_page():
    notice = None
    if request.args.get("saved"):
        notice = "Settings saved and applied."
    elif request.args.get("reset"):
        notice = "Settings reset to the defaults in config.py."
    return render_template(
        "settings.html",
        **_settings_context(settings.current(), notice=notice),
    )


@app.post("/settings")
def settings_update():
    values, errors = settings.parse_form(request.form)
    if errors:
        return render_template(
            "settings.html",
            **_settings_context(values, errors=errors),
        ), 400

    try:
        settings.save(values)
        settings.apply(values)
    except (OSError, ValueError) as exc:
        return render_template(
            "settings.html",
            **_settings_context(values, errors=[f"Could not save settings: {exc}"]),
        ), 500

    return redirect(url_for("settings_page", saved=1))


@app.post("/settings/reset")
def settings_reset():
    try:
        settings.reset()
    except OSError as exc:
        return render_template(
            "settings.html",
            **_settings_context(
                settings.current(),
                errors=[f"Could not reset settings: {exc}"],
            ),
        ), 500
    return redirect(url_for("settings_page", reset=1))


if __name__ == "__main__":
    # Local-only: the tool is deliberately not exposed to the network.
    app.run(host="127.0.0.1", port=5000, debug=False)

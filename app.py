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
# triggered DFAs.  The library favors multi-flag combinations so the sidebar
# shows how indicators stack; a small control set keeps the clean/single-flag
# cases visible.  Uniqueness is enforced by tests/test_samples.py.
SAMPLE_GROUPS = [
    (
        "Controls",
        [
            ("Clean", "https://www.google.com"),
            ("Raw IPv4 only", "https://192.168.1.1/"),
            ("Shortener only", "https://bit.ly/abc123"),
        ],
    ),
    (
        "Two-flag combinations",
        [
            ("@ + keyword", "https://paypal.com@billing-check.example/login"),
            ("Raw IP + keyword", "http://192.168.1.1/login"),
            ("Lookalike + keyword", "https://gcash-verify.example.com/account"),
            ("TLD + keyword", "https://example.icu/login"),
            ("Shortener + keyword", "https://t.ly/login"),
            ("Lookalike + TLD", "https://paypal-login.example.icu/"),
            ("Dots + TLD", "https://a-b-c.example.tk/"),
            ("@ + lookalike", "https://a.com@paypal-secure.example.com/"),
        ],
    ),
    (
        "Three-flag combinations",
        [
            ("@ + IPv4 + keyword", "https://netflix.com@10.0.0.5/login"),
            ("@ + lookalike + keyword", "https://a.com@paypal-secure.example.com/login"),
            ("@ + shortener + keyword", "https://a.com@bit.ly/login"),
            ("Lookalike + TLD + keyword", "https://unionbank-login.example.sbs/verify"),
            ("Dots + lookalike + keyword", "https://paypal-secure.a.b.example.com/login"),
            ("TLD + long + keyword", f"https://example.tk/{_LONG_PATH}/login"),
            ("Shortener + long + keyword", f"https://t.ly/{_LONG_PATH}/login"),
            ("Dots + lookalike + TLD", "https://paypal-secure.a.b.example.tk/"),
        ],
    ),
    (
        "Four+ flag combinations",
        [
            ("@ + raw IP + long + keyword", f"https://netflix.com@10.0.0.5/{_LONG_PATH}/login"),
            ("Dots + lookalike + TLD + keyword", "https://paypal-secure.a.b.example.tk/login"),
            ("@ + dots + lookalike + keyword", "https://a.com@paypal-secure.a.b.example.com/login"),
            ("Lookalike + long + TLD + keyword", f"https://paypal-secure.example.tk/{_LONG_PATH}/login"),
            ("Dots + TLD + long + keyword", f"https://a-b-c.example.tk/{_LONG_PATH}/login"),
            ("@ + lookalike + TLD + long + keyword", f"https://a.com@paypal-secure.example.tk/{_LONG_PATH}/login"),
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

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

from flask import Flask, render_template, request

from classifier import INDICATORS, classify
from config import MAX_INPUT_LENGTH

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

SAMPLES = [
    ("@ in authority", "https://a.com@b.com/"),
    ("IP + keyword", "http://192.168.1.1/login"),
    ("Lookalike", "https://paypal-secure.example.com/login"),
    ("Shortener", "https://bit.ly/abc123"),
    ("Clean", "https://www.google.com"),
]

RULES = [(indicator.NAME, indicator.WEIGHT, indicator.RULE) for indicator in INDICATORS]


def _render(url: str = "", result: dict | None = None, error: str | None = None):
    return render_template(
        "index.html",
        url=url,
        result=result,
        error=error,
        samples=SAMPLES,
        rules=RULES,
        indicator_count=len(INDICATORS),
    )


@app.get("/")
def index():
    url = (request.args.get("url") or "").strip()
    if not url:
        return _render()
    if len(url) > MAX_INPUT_LENGTH:
        return _render(
            url=url,
            error=f"That URL is {len(url)} characters; the limit is {MAX_INPUT_LENGTH}.",
        ), 400
    return _render(url=url, result=classify(url))


@app.post("/analyze")
def analyze():
    url = (request.form.get("url") or "").strip()
    if not url:
        return _render(error="Enter a URL first."), 400
    if len(url) > MAX_INPUT_LENGTH:
        return _render(
            url=url,
            error=f"That URL is {len(url)} characters; the limit is {MAX_INPUT_LENGTH}.",
        ), 400
    return _render(url=url, result=classify(url))


if __name__ == "__main__":
    # Local-only: the tool is deliberately not exposed to the network.
    app.run(host="127.0.0.1", port=5000, debug=False)

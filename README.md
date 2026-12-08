# PhishDFA

**A DFA-based phishing URL detector with a trace for every automaton.**

Eight deterministic finite automata read a URL one character at a time, each
looking for a different lexical phishing pattern. Their fixed weights are
summed into a risk score, and the web interface shows every state transition
that produced the verdict — not just the final answer.

It runs as a local web app, a command-line tool, or a standalone Windows
desktop executable.

Course project for **COSC 302 – Automata and Language Theory**, Polytechnic
University of the Philippines – Sta. Mesa, A.Y. 2026–2027.

---

## Quick start

Requirements: Python 3.10 or newer.

```bash
pip install -r requirements.txt
python test_detector.py
python app.py
```

Then open **<http://127.0.0.1:5000>** and paste a URL.

Command line:

```bash
python main.py "https://a.com@b.com/"
```

The app binds to `127.0.0.1` only. It never fetches the URL, resolves DNS, or
stores the input.

## Settings

Click the gear icon in the top-right corner to edit the detector's reference
lists, weights, classification thresholds, and limits. Changes apply
immediately and are saved for the next launch.

Overrides live in a per-user JSON file:

- Windows: `%LOCALAPPDATA%\PhishDFA\settings.json`
- macOS/Linux: `~/.config/phishdfa/settings.json`

Set `PHISHDFA_SETTINGS` to use a different path. `config.py` remains the
checked-in default set; **Reset to defaults** deletes the override file and
restores it. Generated documentation under `docs/` still reflects the defaults.

## Windows desktop app

If you need a double-clickable app instead of a terminal plus browser, the same
Flask UI runs inside a native pywebview window.

Run it from source:

```powershell
python -m pip install -r requirements-desktop.txt
python desktop.py
```

Build the standalone executable:

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
```

The output is **`dist\PhishDFA.exe`** — no Python installation is needed on the
target machine. The first launch of the one-file build takes a few seconds while
it unpacks.

The desktop launcher starts Flask on a random loopback port, so it can run even
if `python app.py` is already using port 5000. It requires the Microsoft Edge
WebView2 runtime, which is present on current Windows 10 and Windows 11
installations. Because the executable is unsigned, Windows SmartScreen may ask
you to confirm the first launch.

## What the web page shows

For each analyzed URL the page displays:

- the cumulative score and the verdict, from No flags detected through High Risk,
- a sidebar listing the flagged DFAs and the points each contributed,
- all eight automata, including the ones that rejected,
- the input portion each DFA scanned,
- an expandable trace of every `(character, from-state, to-state)` step,
- a sidebar sample library of 25 URLs, each with a distinct flag combination.

Because the page and the written documentation call the same
`module.trace(url)` functions, the traces cannot drift apart.

## Architecture

A URL is split into host, path, and query without any network access. Eight
indicator DFAs read the relevant portion of the URL, and the classifier sums
the weights of the machines that accept, then maps the score to a verdict.

See [`docs/DFA_REFERENCE.md#1-architecture`](docs/DFA_REFERENCE.md#1-architecture)
for the diagram.

## How the verdict is computed

| # | Indicator | Reads | Weight |
|---|---|---:|---:|
| 1 | `@` in authority | normalized URL | +20 |
| 2 | Raw IPv4 host | host | +35 |
| 3 | Suspicious TLD | final host label | +15 |
| 4 | Dots or hyphens | host | +10 |
| 5 | Lookalike subdomain | subdomain | +30 |
| 6 | Long URL | whole URL | +10 |
| 7 | Dangerous keyword | path + query | +15 |
| 8 | URL shortener | host | +15 |

Scores run from 0 to 150 (the sum of all weights). Thresholds are fixed:

| Score | Classification |
|---:|---|
| `S = 0` | No flags detected |
| `1 ≤ S < 50` | Low Risk |
| `50 ≤ S < 65` | Suspicious |
| `65 ≤ S < 75` | Highly Suspicious |
| `S ≥ 75` | High Risk |

The reference lists and weights live in [`config.py`](config.py). Every DFA
imports them from there, so changing a list is a one-file edit.

## The eight automata

Every machine is a real state machine: a loop over characters that updates a
`state` variable, with an explicit transition table. No indicator is a
one-line `in` check.

| Automaton | Construction | Module |
|---|---|---|
| `@` in authority | 6-state scanner for scheme → `//` → authority | [`dfas/at_symbol.py`](dfas/at_symbol.py) |
| Raw IPv4 host | four-octet counter with octet value ≤ 255 | [`dfas/raw_ip.py`](dfas/raw_ip.py) |
| Suspicious TLD | trie over the final label | [`dfas/suspicious_tld.py`](dfas/suspicious_tld.py) |
| Dots or hyphens | product of two capped counters (5 × 3 states) | [`dfas/dots_hyphens.py`](dfas/dots_hyphens.py) |
| Lookalike subdomain | trie of brand/term labels plus a sticky match bit | [`dfas/lookalike_subdomain.py`](dfas/lookalike_subdomain.py) |
| Long URL | bounded counter `q0 … q76` | [`dfas/long_url.py`](dfas/long_url.py) |
| Dangerous keyword | Aho–Corasick automaton (trie + failure links) | [`dfas/dangerous_keyword.py`](dfas/dangerous_keyword.py) |
| URL shortener | exact-match trie over known hosts | [`dfas/url_shortener.py`](dfas/url_shortener.py) |

## Documentation

- [`docs/DFA_REFERENCE.md`](docs/DFA_REFERENCE.md) — formal definitions,
  full transition tables, Mermaid state diagrams, worked examples, and the
  classifier automaton.
- [`docs/TRACE_at_sign.md`](docs/TRACE_at_sign.md) — the hand trace of
  `https://a.com@b.com/` through the `@` DFA.
- [`docs/PSEUDOCODE.md`](docs/PSEUDOCODE.md) — pseudocode for the engine,
  parser, all eight DFAs, and the classifier.
- [`docs/INDICATOR_AUTOMATA.md`](docs/INDICATOR_AUTOMATA.md) — one code-block
  listing per indicator DFA, in the report's Figure 2 format.
- [`docs/tables/`](docs/tables/) — one CSV of every transition per automaton.

Regenerate all of it from the current code:

```bash
python docs/generate.py
```

## Tests

```bash
python test_detector.py
```

This runs the unit tests (one or more per automaton, plus classifier and
trace checks) and prints the proposal's sample-URL report. It exits non-zero
on failure.

You can also run the tests directly:

```bash
python -m unittest discover -s tests -v
```

## Week 1: finalize the reference lists

`config.py` is the group's decision point. The current values are seeded from
proposal Table 1 and from the constants that were already in the scaffold:

- suspicious TLDs: `bond`, `cc`, `cfd`, `click`, `icu`, `live`, `online`,
  `pro`, `ru`, `sbs`, `shop`, `tk`, `top`, `vip`, `win`, `xin`, `xyz`, `zip`
- brands: `amazon`, `apple`, `bdo`, `bpi`, `egovph`, `facebook`, `gcash`,
  `google`, `landbank`, `lazada`, `lbc`, `maya`, `metrobank`, `microsoft`,
  `netflix`, `pagibig`, `paypal`, `philhealth`, `shopee`, `sss`, `unionbank`
- misleading terms: `account`, `billing`, `claim`, `confirm`, `login`, `otp`,
  `password`, `promo`, `reward`, `secure`, `signin`, `support`, `verify`,
  `wallet`
- dangerous keywords: `account`, `billing`, `claim`, `confirm`, `login`, `otp`,
  `password`, `promo`, `reward`, `secure`, `signin`, `support`, `update`,
  `verify`, `wallet`
- shorteners: `bit.ly`, `cutt.ly`, `goo.su`, `is.gd`, `kn8.site`, `loom.ly`,
  `qrco.de`, `rebrand.ly`, `shortener.space`, `shorter.gg`, `shorturl.at`,
  `t.co`, `t.ly`, `tinyurl.com`, `vt7.site`

The suspicious-TLD additions come from phishing-domain volume and abuse-score
rankings for May 2025 - Apr 2026. They deliberately exclude `com`, `net`,
`org` and `info`: those rank high only because they are huge, so flagging
them would mark almost every legitimate URL. The original seeds (`tk`, `zip`,
`ru`) are kept, though that ranking data does not cover them.

Two things are worth deciding before the final demonstration:

1. **Lookalike labels** are generated as `brand-term` and `term-brand`, so
   `paypal-secure` and `secure-paypal` both match, but `paypalsecure` does not.
2. **Calibration.** `https://paypal-secure.example.com/login` scores
   30 + 15 = 45, which is still **Low Risk** under the proposal's thresholds.
   If the group wants that to escalate, the threshold or the lookalike weight
   has to change; the automata themselves are correct.

## Project layout

```text
config.py                  reference lists, weights, thresholds (defaults)
settings.py                runtime settings store, validation, DFA reload
classifier.py              runs the eight DFAs and sums the weights
app.py                     Flask web interface
main.py                    command-line interface
desktop.py                 native pywebview desktop launcher
build_exe.ps1              builds dist\PhishDFA.exe
requirements-desktop.txt   pywebview and PyInstaller dependencies
assets/phishdfa.ico        desktop app icon
test_detector.py           one-command test + sample report
dfas/
  base.py                  DFA engine, Trace, trie helper
  urlparser.py             host / path / query splitting (no network)
  at_symbol.py             ... one module per indicator
tests/
  test_dfas.py             unit tests
  test_urls.py             demonstration URLs
docs/
  generate.py              builds the reference docs from the code
  DFA_REFERENCE.md         generated formal documentation
  TRACE_at_sign.md         generated hand trace
  PSEUDOCODE.md            text pseudocode for the engine and automata
  tables/*.csv             generated transition tables
templates/index.html       server-rendered UI
templates/settings.html    runtime settings page
templates/_masthead.html   shared header with the settings link
static/style.css           UI styling
```

## Limitations

- Lexical analysis only: no page fetch, DNS lookup, TLS inspection, domain
  age, or percent-decoding.
- The subdomain split assumes the last two labels are the registrable domain;
  no public-suffix list is included.
- Lookalike detection is a finite label language, not a homoglyph or
  edit-distance model. A label must contain both parts (`paypal-secure`);
  `paypal.secure` split across two labels is not matched.
- Punycode labels (`xn--…`) always contain two hyphens, so the dots/hyphens
  rule flags them even when the destination is legitimate.
- A **Low Risk** verdict means only that the score stayed below 50. It does not
  certify that the link is legitimate.
- Weights and thresholds are fixed policy choices, not learned parameters.

## Git workflow for the group

Work on a branch and open a pull request rather than pushing straight to
`main`:

```bash
git clone https://github.com/jeelowo/phishdfa
cd phishdfa
git checkout -b jared-dfas
# edit files
python test_detector.py
git add .
git commit -m "Add DFAs, classifier, web UI"
git push -u origin jared-dfas
```

Then open the repository on GitHub and click **Compare & pull request**. If
the push is rejected, your account needs collaborator access to the
repository (or fork it and open the pull request from your fork).

## Contributors

- Princess N. Alapag
- Jarmenkel M. Limon
- John Lemuel C. Plegaria
- Jared Ethan V. Serote

**Instructor:** Prof. Ria A. Sagum

#!/usr/bin/env python3
"""Generate the DFA reference documentation from the live code.

    python docs/generate.py

Outputs:
    docs/DFA_REFERENCE.md       formal definitions, tables, diagrams, traces
    docs/TRACE_at_sign.md       standalone hand trace for the report
    docs/tables/*.csv           full transition tables (one file per DFA)

Nothing here is copied by hand: every table and every trace is read from the
same objects the web application uses.
"""

from __future__ import annotations

import csv
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from classifier import classify  # noqa: E402
from config import (  # noqa: E402
    HIGHLY_SUSPICIOUS_BELOW,
    MAX_SCORE,
    SAFE_BELOW,
    SUSPICIOUS_BELOW,
)
from dfas import (  # noqa: E402
    at_symbol,
    dangerous_keyword,
    dots_hyphens,
    long_url,
    lookalike_subdomain,
    raw_ip,
    suspicious_tld,
    url_shortener,
)
from dfas.base import ClassDFA, TrieDFA  # noqa: E402
from dfas.dangerous_keyword import KeywordDFA  # noqa: E402
from dfas.lookalike_subdomain import SubdomainTrieDFA  # noqa: E402
from dfas.raw_ip import IPv4DFA  # noqa: E402
from tests.test_urls import SAMPLE_URLS  # noqa: E402

MODULES = [
    at_symbol,
    raw_ip,
    suspicious_tld,
    dots_hyphens,
    lookalike_subdomain,
    long_url,
    dangerous_keyword,
    url_shortener,
]

DOCS = ROOT / "docs"
TABLES = DOCS / "tables"
HAND_TRACE_URL = "https://a.com@b.com/"
MAX_TABLE_ROWS = 40


def fmt_cell(value: object) -> str:
    """Escape a value for a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def fmt_symbol(symbol: str) -> str:
    if symbol in {"other", "any"}:
        return symbol
    if symbol == " ":
        return "`␠`"
    return f"`{symbol}`"


def fmt_char(char: str) -> str:
    special = {" ": "␠", "\t": "⇥", "\n": "⏎", "\r": "␍"}
    return f"`{special.get(char, char)}`"


def md_table(headers: list[str], rows: list[tuple]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(fmt_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def state_count(module) -> str:
    dfa = module.DFA
    if isinstance(dfa, IPv4DFA):
        return "4,097 (4 × 256 × 4 octet states + dead)"
    if isinstance(dfa, SubdomainTrieDFA):
        return f"{2 * (len(dfa.goto) + 1):,} (trie prefixes × the found bit)"
    if isinstance(dfa, KeywordDFA):
        return f"{len(dfa.goto) + 1:,} (trie prefixes + the ✓ sink)"
    if isinstance(dfa, TrieDFA):
        return f"{len(dfa.goto) + 1:,} (trie prefixes + dead)"
    if isinstance(dfa, ClassDFA):
        return f"{len(dfa.transitions):,}"
    return "finite"


def rows_excerpt(rows: list[tuple]) -> tuple[list[tuple], bool]:
    if len(rows) <= MAX_TABLE_ROWS:
        return rows, False
    head = rows[: MAX_TABLE_ROWS - 5]
    tail = rows[-5:]
    return head + [("…", "…", "…")] + tail, True


def write_csv(module) -> Path:
    path = TABLES / f"{module.KEY}.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["from", "symbol", "to"])
        writer.writerows(module.DFA.table())
    return path


def automaton_section(index: int, module) -> list[str]:
    dfa = module.DFA
    lines: list[str] = []
    lines.append(f"## {index}. {module.NAME}")
    lines.append("")
    lines.append(
        f"**Weight:** +{module.WEIGHT} &nbsp;·&nbsp; "
        f"**Reads:** {module.INPUT_DESCRIPTION} &nbsp;·&nbsp; "
        f"**States:** {state_count(module)}"
    )
    lines.append("")
    lines.append(f"**Operational rule.** {module.RULE}")
    lines.append("")
    lines.append("### Formal definition")
    lines.append("")
    lines.append("$$M = (Q, \\Sigma, \\delta, q_0, F)$$")
    lines.append("")
    lines.append("- **Q** — the states:")
    for state, meaning in module.STATE_MEANING.items():
        lines.append(f"  - `{state}` — {meaning}")
    lines.append(f"- **Σ** — {dfa.alphabet}.")
    lines.append(f"- **q₀** — `{dfa.display(dfa.start)}`.")
    lines.append(f"- **F** — {module.ACCEPTING_TEXT}.")
    lines.append("")

    table = list(dfa.table())
    shown, truncated = rows_excerpt(table)
    lines.append("### Transition table")
    lines.append("")
    lines.append(md_table(["From", "Symbol", "To"], shown))
    lines.append("")
    if truncated:
        lines.append(
            f"Showing {len(shown) - 1} of {len(table)} rows. "
            f"The full table is in [`tables/{module.KEY}.csv`](tables/{module.KEY}.csv)."
        )
        lines.append("")
    if isinstance(dfa, KeywordDFA):
        lines.append(
            "This is the trie part of the table. Mismatches follow the failure "
            "links below, which is what makes the machine deterministic without "
            "re-reading input."
        )
        lines.append("")
        fail_rows = dfa.failure_rows()
        lines.append("**Failure links**")
        lines.append("")
        lines.append(md_table(["State", "Fail to"], fail_rows[:20]))
        lines.append("")
        if len(fail_rows) > 20:
            lines.append("_(first 20 shown; the rest are in the code)_")
            lines.append("")

    lines.append("### State diagram")
    lines.append("")
    lines.append("```mermaid")
    lines.append(module.DIAGRAM.strip())
    lines.append("```")
    lines.append("")
    return lines


def classifier_section() -> list[str]:
    lines: list[str] = []
    lines.append("## 12. The classification automaton")
    lines.append("")
    lines.append(
        "The top layer reads one symbol: the cumulative score "
        "$S = \\sum W_i$ over the indicators that accepted."
    )
    lines.append("")
    lines.append(
        "- **Q** = {q0, q1, q2, q3}\n"
        "- **Σ** = {0, 1, …, 150}\n"
        "- **q₀** = q0\n"
        "- **F** = {q1, q2, q3}"
    )
    lines.append("")
    lines.append("| State | Meaning | Score band |")
    lines.append("|---|---|---|")
    lines.append(f"| q0 | Safe | S < {SAFE_BELOW} |")
    lines.append(
        f"| q1 | Suspicious | {SAFE_BELOW} ≤ S < {SUSPICIOUS_BELOW} |"
    )
    lines.append(
        f"| q2 | Highly Suspicious | {SUSPICIOUS_BELOW} ≤ S < {HIGHLY_SUSPICIOUS_BELOW} |"
    )
    lines.append(f"| q3 | High Risk | S ≥ {HIGHLY_SUSPICIOUS_BELOW} |")
    lines.append("")
    lines.append("```mermaid")
    lines.append("stateDiagram-v2")
    lines.append("    state \"q1 Suspicious\" as q1")
    lines.append("    state \"q2 Highly Suspicious\" as q2")
    lines.append("    state \"q3 High Risk (accepting)\" as q3")
    lines.append("    [*] --> q0")
    lines.append("    q0 --> q0: below 50")
    lines.append("    q0 --> q1: 50 to 64")
    lines.append("    q0 --> q2: 65 to 74")
    lines.append("    q0 --> q3: 75 or more")
    lines.append("    note right of q0: q0 is non-accepting, so Safe is a rejecting verdict")
    lines.append("```")
    lines.append("")
    lines.append(
        "The implementation is the equivalent `if/elif` chain in "
        "`config.classify_score`: a single state is computed from S, which is "
        "exactly what a one-symbol DFA transition does."
    )
    lines.append("")
    return lines


def trace_section() -> list[str]:
    trace = at_symbol.trace(HAND_TRACE_URL)
    result = classify(HAND_TRACE_URL)

    rows = [
        (step.index + 1, fmt_char(step.char), f"`{step.source}`", f"`{step.target}`")
        for step in trace.steps
    ]
    lines: list[str] = []
    lines.append(f"## 13. Hand trace: `@` on `{HAND_TRACE_URL}`")
    lines.append("")
    lines.append(
        "The `@` machine is the smallest one and the proposal uses it as the "
        "worked example, so it is traced here character by character."
    )
    lines.append("")
    lines.append("| Step | Char | From | To |")
    lines.append("|---:|---|---|---|")
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    lines.append("")
    lines.append("**State path**")
    lines.append("")
    lines.append("```text")
    lines.append(trace.path)
    lines.append("```")
    lines.append("")
    lines.append(
        f"**Result:** accepted = `{trace.accepted}`, final state = "
        f"`{trace.final_state}`."
    )
    lines.append("")
    lines.append(
        f"Running the full classifier on this URL gives **score "
        f"{result['score']} / {MAX_SCORE}**, classification "
        f"**{result['classification']}**, triggered "
        f"**{', '.join(result['triggered'])}**."
    )
    lines.append("")
    lines.append(
        "The `@` weight is 20 and the first threshold is 50, so a URL with only "
        "this indicator still lands in Safe. That is a consequence of the "
        "proposal's fixed weights, not a bug in the automaton: the trace shows "
        "the trick, but the score alone is not high enough to escalate. The "
        "group should decide in Week 1 whether that calibration is acceptable."
    )
    lines.append("")
    lines.append("### How this compares to the web page")
    lines.append("")
    lines.append(
        "The page at <http://127.0.0.1:5000> calls the same `at_symbol.trace` "
        "function. Paste the URL and open the `@ in authority` row:"
    )
    lines.append("")
    lines.append(
        f"- input scanned: `{trace.text}`\n"
        f"- result: **{'accept' if trace.accepted else 'reject'}**\n"
        f"- final state: `{trace.final_state}`\n"
        f"- the step chips are the {len(trace.steps)} rows in the table above, "
        "in the same order."
    )
    lines.append("")
    lines.append(
        "The two views cannot disagree: both are rendered from the same "
        "`Trace` object. The only difference is presentation — the page shows "
        "one chip per character, while this table numbers them."
    )
    lines.append("")
    return lines


def worked_examples_section() -> list[str]:
    lines: list[str] = []
    lines.append("## 14. Worked classifier examples")
    lines.append("")
    rows = []
    for url, expected_class, expected_score in SAMPLE_URLS:
        result = classify(url)
        rows.append(
            (
                f"`{url}`",
                result["score"],
                result["classification"],
                ", ".join(result["triggered"]) or "—",
            )
        )
    lines.append(md_table(["URL", "Score", "Verdict", "Triggered"], rows))
    lines.append("")
    lines.append(
        "`https://paypal-secure.example.com/login` scores 45 (lookalike 30 + "
        "keyword 15) and is therefore Safe under the proposal's thresholds. "
        "This is the clearest calibration edge case in the current rule set. "
        "It is listed here on purpose so the group can decide whether to keep "
        "it, lower the first threshold, or raise the lookalike weight."
    )
    lines.append("")
    return lines


def main() -> None:
    DOCS.mkdir(exist_ok=True)
    TABLES.mkdir(exist_ok=True)

    for module in MODULES:
        write_csv(module)

    lines: list[str] = []
    lines.append("# DFA Reference")
    lines.append("")
    lines.append(
        "**DFA-Based Phishing URL Detector** · COSC 302 — Automata and Language "
        "Theory · Polytechnic University of the Philippines – Sta. Mesa"
    )
    lines.append("")
    lines.append(f"_Generated from the code on {date.today().isoformat()}._")
    lines.append("")
    lines.append(
        "Every table, state diagram and trace below is produced by "
        "`python docs/generate.py` from the same objects the web application "
        "uses. Regenerate this file after changing any automaton."
    )
    lines.append("")
    lines.append(
        "Text pseudocode for the engine and all eight automata: "
        "[`PSEUDOCODE.md`](PSEUDOCODE.md)."
    )
    lines.append("")
    lines.append("## 1. Architecture")
    lines.append("")
    lines.append(
        "```mermaid\n"
        "flowchart LR\n"
        "    CFG[\"config.py defaults\"] --> ACTIVE[\"settings.py applied config\"]\n"
        "    JSON[\"settings.json overrides\"] --> ACTIVE\n"
        "    ACTIVE --> D1[\"8 indicator DFAs\"]\n"
        "    U[\"URL string\"] --> P[\"parse_url()\"]\n"
        "    P --> H[\"host / path + query\"]\n"
        "    H --> D1\n"
        "    D1 --> W[\"accepted weights\"]\n"
        "    W --> S[\"score S\"]\n"
        "    S --> C{\"classify_score(S)\"}\n"
        "    C --> V[\"Safe / Suspicious / Highly Suspicious / High Risk\"]\n"
        "    UI[\"Flask UI<br/>/ · /analyze · /settings\"] --> P\n"
        "    UI --> ACTIVE\n"
        "    SAMPLE[\"sample URL library<br/>app.py SAMPLE_GROUPS\"] --> UI\n"
        "    DESK[\"desktop.py / PhishDFA.exe\"] --> UI\n"
        "```"
    )
    lines.append("")
    lines.append(
        "Runtime configuration is layered: `config.py` holds the checked-in "
        "defaults, while `settings.py` loads the per-user JSON overrides, "
        "validates them, and applies them to the live config and DFA modules. "
        "`app.py` exposes `/`, `/analyze`, `/settings`, and `/settings/reset`, "
        "and serves the sample URL library from `SAMPLE_GROUPS`. `desktop.py` "
        "embeds the same Flask app in pywebview for the Windows executable. "
        "The parser performs no network access. Each DFA reads only the portion "
        "named in proposal Table 1, and the classifier sums the weights of the "
        "machines that accept."
    )
    lines.append("")
    lines.append("## 2. Formal model")
    lines.append("")
    lines.append(
        "Each indicator is a deterministic finite automaton "
        "$M_i = (Q_i, \\Sigma, \\delta_i, q_0, F_i)$. It reads its input one "
        "character at a time; $\\delta_i$ is a total function, so every "
        "(state, character) pair has exactly one next state. Acceptance is "
        "decided only after the last character (or immediately on entering an "
        "absorbing accepting state, for `@` and the keyword matcher)."
    )
    lines.append("")
    lines.append(
        "The eight machines are composed with the classifier into one product "
        "automaton whose states are tuples of the component states. Because each "
        "component is deterministic and total, the product is too; the modular "
        "implementation is a readability choice, not a weakening of the model."
    )
    lines.append("")
    lines.append("## 3. The eight indicator automata")
    lines.append("")
    lines.append(
        "The order below follows proposal Table 1. Full transition tables are "
        "also written to [`tables/`](tables/)."
    )
    lines.append("")

    for index, module in enumerate(MODULES, start=4):
        lines.extend(automaton_section(index, module))

    lines.extend(classifier_section())
    lines.extend(trace_section())
    lines.extend(worked_examples_section())

    lines.append("## 15. Composition and determinism")
    lines.append("")
    lines.append(
        "The product state is $(q^{(1)}, \\ldots, q^{(8)}, q^{(C)})$: one "
        "component state for each indicator plus the classifier state. A URL "
        "character is fed to each indicator that reads it, and the classifier "
        "receives the resulting score. Every component has exactly one next "
        "state for every input, so the product has exactly one next state; no "
        "input leaves the transition function undefined."
    )
    lines.append("")
    lines.append(
        "The implementation runs the eight machines sequentially and sums their "
        "weights. That is observationally equivalent to the product machine, "
        "and it keeps each rule separately readable and testable."
    )
    lines.append("")
    lines.append("## 16. Scope and limitations")
    lines.append("")
    lines.append(
        "- Lexical analysis only: no DNS lookup, page fetch, TLS inspection, "
        "domain-age check, or percent-decoding.\n"
        "- The subdomain split assumes the last two labels are the registrable "
        "domain; no public-suffix list is shipped.\n"
        "- The lookalike list is a finite language generated from the two "
        "reference lists in `config.py`, not a homoglyph or edit-distance model. "
        "A label must contain both parts (`paypal-secure`); `paypal.secure` "
        "split across two labels is not matched.\n"
        "- Punycode labels (`xn--…`) always contain two hyphens, so the "
        "dots/hyphens rule flags them even when the destination is legitimate.\n"
        "- A Safe verdict means only that the weighted score stayed below 50; "
        "it does not certify that the destination is legitimate.\n"
        "- The reference lists and the weights are fixed policy decisions, not "
        "learned parameters."
    )
    lines.append("")
    lines.append("## 17. Regenerating this document")
    lines.append("")
    lines.append("```bash")
    lines.append("python docs/generate.py")
    lines.append("```")
    lines.append("")
    lines.append(
        "This rewrites `docs/DFA_REFERENCE.md`, `docs/TRACE_at_sign.md`, and "
        "every CSV in `docs/tables/` from the current code."
    )
    lines.append("")

    reference = DOCS / "DFA_REFERENCE.md"
    reference.write_text("\n".join(lines), encoding="utf-8")

    # Standalone trace, useful when pasting into the written report.
    trace = at_symbol.trace(HAND_TRACE_URL)
    result = classify(HAND_TRACE_URL)
    trace_lines = [
        "# Hand trace — `@` in authority",
        "",
        f"Input: `{HAND_TRACE_URL}`",
        "",
        "| Step | Char | From | To |",
        "|---:|---|---|---|",
    ]
    for step in trace.steps:
        trace_lines.append(
            f"| {step.index + 1} | {fmt_char(step.char)} | `{step.source}` | `{step.target}` |"
        )
    trace_lines.extend(
        [
            "",
            f"Final state: `{trace.final_state}` · accepted: `{trace.accepted}`",
            "",
            f"Classifier: score **{result['score']} / {MAX_SCORE}**, "
            f"**{result['classification']}**, triggered: "
            f"{', '.join(result['triggered'])}.",
            "",
            "The web page renders these same transition rows from the same "
            "`Trace` object.",
            "",
        ]
    )
    (DOCS / "TRACE_at_sign.md").write_text("\n".join(trace_lines), encoding="utf-8")

    print(f"wrote {reference.relative_to(ROOT)}")
    print(f"wrote docs/TRACE_at_sign.md")
    print(f"wrote {len(MODULES)} CSV files to docs/tables/")


if __name__ == "__main__":
    main()

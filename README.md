# DFA-Based Phishing URL Detector

A Python-based web application that uses **Deterministic Finite Automata (DFA)** to detect suspicious URL patterns and classify potential phishing links through a weighted risk-scoring system.

## Features

- DFA-based detection using eight lexical indicators.
- Weighted risk scoring for detected patterns.
- Four-level risk classification.
- Explainable results showing detected indicators.
- URL analysis without accessing the destination website.

## Detection Indicators

| Indicator | Weight |
|---|---:|
| `@` Symbol in Authority | 20 |
| Raw IPv4 Host | 35 |
| Suspicious TLD | 15 |
| Excessive Dots or Hyphens | 10 |
| Lookalike Subdomain | 30 |
| Long URL (>75 characters) | 10 |
| Dangerous Keywords | 15 |
| URL Shortener | 15 |

## Risk Classification

| Score | Classification |
|---|---|
| Below 50 | Safe |
| 50–64 | Suspicious |
| 65–74 | Highly Suspicious |
| 75 and above | High Risk |

## Technology Stack

- Python
- HTML
- CSS
- JavaScript

## Limitations

- Analyzes URL strings only.
- Does not load webpages or resolve DNS.
- Does not inspect webpage content, certificates, or domain age.
- A Safe classification does not guarantee that a URL is legitimate.

## Academic Context

Developed as a course project for **COSC 302 – Automata and Language Theory** at the Polytechnic University of the Philippines – Sta. Mesa, A.Y. 2026–2027.

### Contributors

- Princess N. Alapag
- Jarmenkel M. Limon
- John Lemuel C. Plegaria
- Jared Ethan V. Serote

**Instructor:** Prof. Ria A. Sagum

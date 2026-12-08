# DFA Reference

**DFA-Based Phishing URL Detector** · COSC 302 — Automata and Language Theory · Polytechnic University of the Philippines – Sta. Mesa

_Generated from the code on 2026-12-08._

Every table, state diagram and trace below is produced by `python docs/generate.py` from the same objects the web application uses. Regenerate this file after changing any automaton.

Text pseudocode for the engine and all eight automata: [`PSEUDOCODE.md`](PSEUDOCODE.md).

## 1. Architecture

```mermaid
flowchart LR
    CFG["config.py defaults"] --> ACTIVE["settings.py applied config"]
    JSON["settings.json overrides"] --> ACTIVE
    ACTIVE --> D1["8 indicator DFAs"]
    U["URL string"] --> P["parse_url()"]
    P --> H["host / path + query"]
    H --> D1
    D1 --> W["accepted weights"]
    W --> S["score S"]
    S --> C{"classify_score(S)"}
    C --> V["Safe / Suspicious / Highly Suspicious / High Risk"]
    UI["Flask UI<br/>/ · /analyze · /settings"] --> P
    UI --> ACTIVE
    SAMPLE["sample URL library<br/>app.py SAMPLE_GROUPS"] --> UI
    DESK["desktop.py / PhishDFA.exe"] --> UI
```

Runtime configuration is layered: `config.py` holds the checked-in defaults, while `settings.py` loads the per-user JSON overrides, validates them, and applies them to the live config and DFA modules. `app.py` exposes `/`, `/analyze`, `/settings`, and `/settings/reset`, and serves the sample URL library from `SAMPLE_GROUPS`. `desktop.py` embeds the same Flask app in pywebview for the Windows executable. The parser performs no network access. Each DFA reads only the portion named in proposal Table 1, and the classifier sums the weights of the machines that accept.

## 2. Formal model

Each indicator is a deterministic finite automaton $M_i = (Q_i, \Sigma, \delta_i, q_0, F_i)$. It reads its input one character at a time; $\delta_i$ is a total function, so every (state, character) pair has exactly one next state. Acceptance is decided only after the last character (or immediately on entering an absorbing accepting state, for `@` and the keyword matcher).

The eight machines are composed with the classifier into one product automaton whose states are tuples of the component states. Because each component is deterministic and total, the product is too; the modular implementation is a readability choice, not a weakening of the model.

## 3. The eight indicator automata

The order below follows proposal Table 1. Full transition tables are also written to [`tables/`](tables/).

## 4. @ in authority

**Weight:** +20 &nbsp;·&nbsp; **Reads:** the normalized URL (a missing scheme is filled in with http://) &nbsp;·&nbsp; **States:** 6

**Operational rule.** Flag when @ appears before the first slash after the scheme.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `q0` — reading the scheme
  - `q0c` — colon after the scheme
  - `q0d` — one slash after the colon
  - `q1` — inside the authority (before /, ? or #)
  - `q2` — an @ was read inside the authority (accepting)
  - `q3` — dead: authority ended without an @
- **Σ** — every character; grouped as colon, slash, at, other.
- **q₀** — `q0`.
- **F** — {q2}.

### Transition table

| From | Symbol | To |
|---|---|---|
| q0 | colon | q0c |
| q0 | slash | q0d |
| q0 | other | q0 |
| q0c | colon | q0c |
| q0c | slash | q0d |
| q0c | other | q0 |
| q0d | slash | q1 |
| q0d | other | q3 |
| q1 | at | q2 |
| q1 | slash | q3 |
| q1 | query | q3 |
| q1 | fragment | q3 |
| q1 | other | q1 |
| q2 | other | q2 |
| q3 | other | q3 |

### State diagram

```mermaid
stateDiagram-v2
    state "q2 (accepting)" as q2
    [*] --> q0
    q0 --> q0: other
    q0 --> q0c: colon
    q0 --> q0d: slash
    q0c --> q0c: colon
    q0c --> q0: other
    q0c --> q0d: slash
    q0d --> q1: slash
    q0d --> q3: other
    q1 --> q1: other
    q1 --> q2: at
    q1 --> q3: slash / query / fragment
    q2 --> q2: any
    q3 --> q3: any
```

## 5. Raw IPv4 host

**Weight:** +35 &nbsp;·&nbsp; **Reads:** the host (userinfo and port are removed by the parser) &nbsp;·&nbsp; **States:** 4,097 (4 × 256 × 4 octet states + dead)

**Operational rule.** Flag when the host is a dotted-decimal IPv4 address.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `o_i=v` — octet i currently has value v and at least one digit
  - `o_i=∅` — octet i has no digits yet
  - `∅` — dead state
- **Σ** — digits 0-9, '.' and every other character.
- **q₀** — `o0=∅`.
- **F** — states with octet_index = 3 and digits > 0.

### Transition table

| From | Symbol | To |
|---|---|---|
| o_i = v, 0 <= v <= 255, 0 < digits < 3 | digit c | o_i = 10v + c, digits + 1 |
| o_i = v, 0 < digits < 3, 10v + c > 255 | digit c | ∅ |
| o_i = 0, digits = 1 | digit c | ∅ (leading zero) |
| o_i = v, digits > 0 | . | o_(i+1) = ∅ |
| o_3 = v, digits > 0 | . | ∅ (fifth octet) |
| o_i = ∅ | . | ∅ (empty octet) |
| any | other | ∅ |
| ∅ | any | ∅ |

### State diagram

```mermaid
stateDiagram-v2
    state "octet 0" as o0
    state "octet 1" as o1
    state "octet 2" as o2
    state "octet 3 (accepting when input ends)" as o3
    state "dead" as dead
    [*] --> o0
    o0 --> o0: digit
    o1 --> o1: digit
    o2 --> o2: digit
    o3 --> o3: digit
    o0 --> o1: dot
    o1 --> o2: dot
    o2 --> o3: dot
    o3 --> dead: dot
    o0 --> dead: dot before a digit
    o0 --> dead: digit makes value > 255 / leading zero
    o1 --> dead: digit makes value > 255 / leading zero
    o2 --> dead: digit makes value > 255 / leading zero
    o3 --> dead: digit makes value > 255 / leading zero
    dead --> dead: any
```

## 6. Suspicious TLD

**Weight:** +15 &nbsp;·&nbsp; **Reads:** the final label of the host &nbsp;·&nbsp; **States:** 56 (trie prefixes + dead)

**Operational rule.** Flag when the final host label is in the agreed TLD list.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `ε` — start, no matching prefix yet
  - `tk` — the whole final label is tk (accepting)
  - `zip` — the whole final label is zip (accepting)
  - `xyz` — the whole final label is xyz (accepting)
  - `ru` — the whole final label is ru (accepting)
  - `∅` — dead state
- **Σ** — letters of the final host label.
- **q₀** — `ε`.
- **F** — {bond, cc, cfd, click, icu, live, online, pro, ru, sbs, shop, tk, top, vip, win, xin, xyz, zip}.

### Transition table

| From | Symbol | To |
|---|---|---|
| ε | b | b |
| ε | c | c |
| ε | i | i |
| ε | l | l |
| ε | o | o |
| ε | p | p |
| ε | r | r |
| ε | s | s |
| ε | t | t |
| ε | v | v |
| ε | w | w |
| ε | x | x |
| ε | z | z |
| ε | other | ∅ |
| b | o | bo |
| b | other | ∅ |
| bo | n | bon |
| bo | other | ∅ |
| bon | d | bond |
| bon | other | ∅ |
| bond | other | ∅ |
| c | c | cc |
| c | f | cf |
| c | l | cl |
| c | other | ∅ |
| cc | other | ∅ |
| cf | d | cfd |
| cf | other | ∅ |
| cfd | other | ∅ |
| cl | i | cli |
| cl | other | ∅ |
| cli | c | clic |
| cli | other | ∅ |
| clic | k | click |
| clic | other | ∅ |
| … | … | … |
| z | other | ∅ |
| zi | p | zip |
| zi | other | ∅ |
| zip | other | ∅ |
| ∅ | any | ∅ |

Showing 40 of 110 rows. The full table is in [`tables/suspicious_tld.csv`](tables/suspicious_tld.csv).

### State diagram

```mermaid
stateDiagram-v2
    state "tk (accepting)" as tk
    state "zip (accepting)" as zip
    state "xyz (accepting)" as xyz
    state "ru (accepting)" as ru
    state "dead" as dead
    [*] --> root
    root --> t: t
    t --> tk: k
    root --> z: z
    z --> zi: i
    zi --> zip: p
    root --> x: x
    x --> xy: y
    xy --> xyz: z
    root --> r: r
    r --> ru: u
    root --> dead: other
    t --> dead: other
    z --> dead: other
    zi --> dead: other
    x --> dead: other
    xy --> dead: other
    r --> dead: other
    tk --> dead: other
    zip --> dead: other
    xyz --> dead: other
    ru --> dead: other
    dead --> dead: any
```

## 7. Dots or hyphens

**Weight:** +10 &nbsp;·&nbsp; **Reads:** the host &nbsp;·&nbsp; **States:** 15

**Operational rule.** Flag when the host has more than 3 dots or more than 1 hyphens.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `q{d}{h}` — d dots (capped at 4) and h hyphens (capped at 2)
- **Σ** — every character; grouped as dot, hyphen, other.
- **q₀** — `q00`.
- **F** — states with d = 4 or h = 2.

### Transition table

| From | Symbol | To |
|---|---|---|
| q00 | dot | q10 |
| q00 | hyphen | q01 |
| q00 | other | q00 |
| q01 | dot | q11 |
| q01 | hyphen | q02 |
| q01 | other | q01 |
| q02 | dot | q12 |
| q02 | hyphen | q02 |
| q02 | other | q02 |
| q10 | dot | q20 |
| q10 | hyphen | q11 |
| q10 | other | q10 |
| q11 | dot | q21 |
| q11 | hyphen | q12 |
| q11 | other | q11 |
| q12 | dot | q22 |
| q12 | hyphen | q12 |
| q12 | other | q12 |
| q20 | dot | q30 |
| q20 | hyphen | q21 |
| q20 | other | q20 |
| q21 | dot | q31 |
| q21 | hyphen | q22 |
| q21 | other | q21 |
| q22 | dot | q32 |
| q22 | hyphen | q22 |
| q22 | other | q22 |
| q30 | dot | q40 |
| q30 | hyphen | q31 |
| q30 | other | q30 |
| q31 | dot | q41 |
| q31 | hyphen | q32 |
| q31 | other | q31 |
| q32 | dot | q42 |
| q32 | hyphen | q32 |
| … | … | … |
| q41 | hyphen | q42 |
| q41 | other | q41 |
| q42 | dot | q42 |
| q42 | hyphen | q42 |
| q42 | other | q42 |

Showing 40 of 45 rows. The full table is in [`tables/dots_hyphens.csv`](tables/dots_hyphens.csv).

### State diagram

```mermaid
stateDiagram-v2
    [*] --> q00
    q00 --> q10: dot
    q10 --> q20: dot
    q20 --> q30: dot
    q30 --> q40: dot
    q01 --> q11: dot
    q11 --> q21: dot
    q21 --> q31: dot
    q31 --> q41: dot
    q02 --> q12: dot
    q12 --> q22: dot
    q22 --> q32: dot
    q32 --> q42: dot
    q00 --> q01: hyphen
    q01 --> q02: hyphen
    q10 --> q11: hyphen
    q11 --> q12: hyphen
    q20 --> q21: hyphen
    q21 --> q22: hyphen
    q30 --> q31: hyphen
    q31 --> q32: hyphen
    q40 --> q41: hyphen
    q41 --> q42: hyphen
    note right of q42: accepting: q40-q42, q02, q12, q22, q32, q42
    note left of q00: every other character self-loops
```

## 8. Lookalike subdomain

**Weight:** +30 &nbsp;·&nbsp; **Reads:** the subdomain (all labels left of the last two) &nbsp;·&nbsp; **States:** 7,092 (trie prefixes × the found bit)

**Operational rule.** Flag when a subdomain label combines a brand name with a misleading term.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `ε` — start of a label
  - `ε +M` — a previous label already matched (accepting when input ends)
  - `prefix` — trie prefix of a generated lookalike label
  - `prefix +M` — a previous label matched and this one is still being read
  - `∅` — dead state, until the next '.' resets the trie
- **Σ** — every character; '.' separates labels.
- **q₀** — `ε`.
- **F** — states where found = true, or the trie node is a complete label.

### Transition table

| From | Symbol | To |
|---|---|---|
| ∅ | . | ε |
| ∅ | other | ∅ |
| ∅ +M | . | ε +M |
| ∅ +M | other | ∅ +M |
| ε | a | a |
| ε | b | b |
| ε | c | c |
| ε | e | e |
| ε | f | f |
| ε | g | g |
| ε | l | l |
| ε | m | m |
| ε | n | n |
| ε | o | o |
| ε | p | p |
| ε | r | r |
| ε | s | s |
| ε | u | u |
| ε | v | v |
| ε | w | w |
| ε | . | ε |
| ε | other | ∅ |
| ε +M | a | a +M |
| ε +M | b | b +M |
| ε +M | c | c +M |
| ε +M | e | e +M |
| ε +M | f | f +M |
| ε +M | g | g +M |
| ε +M | l | l +M |
| ε +M | m | m +M |
| ε +M | n | n +M |
| ε +M | o | o +M |
| ε +M | p | p +M |
| ε +M | r | r +M |
| ε +M | s | s +M |
| … | … | … |
| wallet-unionban +M | other | ∅ +M |
| wallet-unionbank | . | ε +M |
| wallet-unionbank | other | ∅ |
| wallet-unionbank +M | . | ε +M |
| wallet-unionbank +M | other | ∅ +M |

Showing 40 of 21272 rows. The full table is in [`tables/lookalike_subdomain.csv`](tables/lookalike_subdomain.csv).

### State diagram

```mermaid
stateDiagram-v2
    state "paypal-secure (accepting)" as secure
    [*] --> root
    root --> p: p
    p --> pa: a
    pa --> pay: y
    pay --> payp: p
    payp --> paypa: a
    paypa --> paypal: l
    paypal --> dash: -
    dash --> s: s
    s --> se: e
    se --> sec: c
    sec --> secu: u
    secu --> secur: r
    secur --> secure: e
    root --> root: dot
    secure --> root: dot
    note right of secure: 588 labels are generated from 21 brands x 14 terms x 2 orders
    note left of root: every state also has a dead transition (not drawn) that resets on dot
```

## 9. Long URL

**Weight:** +10 &nbsp;·&nbsp; **Reads:** the URL exactly as typed (after stripping surrounding whitespace) &nbsp;·&nbsp; **States:** 77

**Operational rule.** Flag when the URL is longer than 75 characters.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `q{n}` — n characters consumed (capped at 76)
- **Σ** — every character.
- **q₀** — `q0`.
- **F** — {q76}.

### Transition table

| From | Symbol | To |
|---|---|---|
| q0 | any | q1 |
| q1 | any | q2 |
| q2 | any | q3 |
| q3 | any | q4 |
| q4 | any | q5 |
| q5 | any | q6 |
| q6 | any | q7 |
| q7 | any | q8 |
| q8 | any | q9 |
| q9 | any | q10 |
| q10 | any | q11 |
| q11 | any | q12 |
| q12 | any | q13 |
| q13 | any | q14 |
| q14 | any | q15 |
| q15 | any | q16 |
| q16 | any | q17 |
| q17 | any | q18 |
| q18 | any | q19 |
| q19 | any | q20 |
| q20 | any | q21 |
| q21 | any | q22 |
| q22 | any | q23 |
| q23 | any | q24 |
| q24 | any | q25 |
| q25 | any | q26 |
| q26 | any | q27 |
| q27 | any | q28 |
| q28 | any | q29 |
| q29 | any | q30 |
| q30 | any | q31 |
| q31 | any | q32 |
| q32 | any | q33 |
| q33 | any | q34 |
| q34 | any | q35 |
| … | … | … |
| q72 | any | q73 |
| q73 | any | q74 |
| q74 | any | q75 |
| q75 | any | q76 |
| q76 | any | q76 |

Showing 40 of 77 rows. The full table is in [`tables/long_url.csv`](tables/long_url.csv).

### State diagram

```mermaid
stateDiagram-v2
    state "q76 (accepting)" as q76
    [*] --> q0
    q0 --> q1: any
    q1 --> q2: any
    q2 --> q3: any
    q3 --> q75: one state per character
    q75 --> q76: any
    q76 --> q76: any
    note right of q76: entered on the 76th character
```

## 10. Dangerous keyword

**Weight:** +15 &nbsp;·&nbsp; **Reads:** path + '?' + query, lowercased &nbsp;·&nbsp; **States:** 88 (trie prefixes + the ✓ sink)

**Operational rule.** Flag when the path or query contains a listed word.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `ε` — start / no partial keyword
  - `prefix` — characters read so far match a trie prefix
  - `✓` — a keyword has been found (accepting, absorbing)
- **Σ** — every character (input is lowercased first).
- **q₀** — `ε`.
- **F** — {✓}.

### Transition table

| From | Symbol | To |
|---|---|---|
| ε | a | a |
| ε | b | b |
| ε | c | c |
| ε | l | l |
| ε | o | o |
| ε | p | p |
| ε | r | r |
| ε | s | s |
| ε | u | u |
| ε | v | v |
| ε | w | w |
| a | c | ac |
| ac | c | acc |
| acc | o | acco |
| acco | u | accou |
| accou | n | accoun |
| accoun | t | account |
| b | i | bi |
| bi | l | bil |
| bil | l | bill |
| bill | i | billi |
| billi | n | billin |
| billin | g | billing |
| c | l | cl |
| c | o | co |
| cl | a | cla |
| cla | i | clai |
| clai | m | claim |
| co | n | con |
| con | f | conf |
| conf | i | confi |
| confi | r | confir |
| confir | m | confirm |
| l | o | lo |
| lo | g | log |
| … | … | … |
| w | a | wa |
| wa | l | wal |
| wal | l | wall |
| wall | e | walle |
| walle | t | wallet |

Showing 40 of 86 rows. The full table is in [`tables/dangerous_keyword.csv`](tables/dangerous_keyword.csv).

This is the trie part of the table. Mismatches follow the failure links below, which is what makes the machine deterministic without re-reading input.

**Failure links**

| State | Fail to |
|---|---|
| a | ε |
| b | ε |
| c | ε |
| l | ε |
| o | ε |
| p | ε |
| r | ε |
| s | ε |
| u | ε |
| v | ε |
| w | ε |
| ac | c |
| bi | ε |
| cl | l |
| co | o |
| lo | o |
| ot | ε |
| pa | a |
| pr | r |
| re | ε |

_(first 20 shown; the rest are in the code)_

### State diagram

```mermaid
stateDiagram-v2
    state "✓ (accepting)" as hit
    [*] --> root
    root --> l: l
    l --> lo: o
    lo --> log: g
    log --> logi: i
    logi --> login: n
    root --> v: v
    v --> ve: e
    ve --> ver: r
    ver --> veri: i
    veri --> verif: f
    verif --> verify: y
    logi --> hit: n
    verif --> hit: y
    hit --> hit: any
    note right of hit: update, secure and account have their own trie branches
    note left of root: failure links (not drawn) resume the scan after a mismatch
```

## 11. URL shortener

**Weight:** +15 &nbsp;·&nbsp; **Reads:** the host, with a leading www. removed &nbsp;·&nbsp; **States:** 107 (trie prefixes + dead)

**Operational rule.** Flag when the host is a known shortener.

### Formal definition

$$M = (Q, \Sigma, \delta, q_0, F)$$

- **Q** — the states:
  - `ε` — start, no matching prefix yet
  - `bit.ly / tinyurl.com / t.co` — the whole host is a listed shortener (accepting)
  - `∅` — dead state
- **Σ** — letters, digits, '.' and every other host character.
- **q₀** — `ε`.
- **F** — {bit.ly, cutt.ly, goo.su, is.gd, kn8.site, loom.ly, qrco.de, rebrand.ly, shortener.space, shorter.gg, shorturl.at, t.co, t.ly, tinyurl.com, vt7.site}.

### Transition table

| From | Symbol | To |
|---|---|---|
| ε | b | b |
| ε | c | c |
| ε | g | g |
| ε | i | i |
| ε | k | k |
| ε | l | l |
| ε | q | q |
| ε | r | r |
| ε | s | s |
| ε | t | t |
| ε | v | v |
| ε | other | ∅ |
| b | i | bi |
| b | other | ∅ |
| bi | t | bit |
| bi | other | ∅ |
| bit | . | bit. |
| bit | other | ∅ |
| bit. | l | bit.l |
| bit. | other | ∅ |
| bit.l | y | bit.ly |
| bit.l | other | ∅ |
| bit.ly | other | ∅ |
| c | u | cu |
| c | other | ∅ |
| cu | t | cut |
| cu | other | ∅ |
| cut | t | cutt |
| cut | other | ∅ |
| cutt | . | cutt. |
| cutt | other | ∅ |
| cutt. | l | cutt.l |
| cutt. | other | ∅ |
| cutt.l | y | cutt.ly |
| cutt.l | other | ∅ |
| … | … | … |
| vt7.si | other | ∅ |
| vt7.sit | e | vt7.site |
| vt7.sit | other | ∅ |
| vt7.site | other | ∅ |
| ∅ | any | ∅ |

Showing 40 of 212 rows. The full table is in [`tables/url_shortener.csv`](tables/url_shortener.csv).

### State diagram

```mermaid
stateDiagram-v2
    state "bit.ly (accepting)" as bitly
    state "tinyurl.com (accepting)" as tinycom
    state "t.co (accepting)" as tco
    [*] --> root
    root --> b: b
    b --> bi: i
    bi --> bit: t
    bit --> bitdot: .
    bitdot --> bitl: l
    bitl --> bitly: y
    root --> t: t
    t --> ti: i
    ti --> tin: n
    tin --> tiny: y
    tiny --> tinyu: u
    tinyu --> tinyur: r
    tinyur --> tinyurl: l
    tinyurl --> tinydot: .
    tinydot --> tinyc: c
    tinyc --> tinyco: o
    tinyco --> tinycom: m
    t --> tdot: .
    tdot --> tc: c
    tc --> tco: o
    note right of bitly: www. is stripped before the scan
```

## 12. The classification automaton

The top layer reads one symbol: the cumulative score $S = \sum W_i$ over the indicators that accepted.

- **Q** = {q0, q1, q2, q3}
- **Σ** = {0, 1, …, 150}
- **q₀** = q0
- **F** = {q1, q2, q3}

| State | Meaning | Score band |
|---|---|---|
| q0 | Safe | S < 50 |
| q1 | Suspicious | 50 ≤ S < 65 |
| q2 | Highly Suspicious | 65 ≤ S < 75 |
| q3 | High Risk | S ≥ 75 |

```mermaid
stateDiagram-v2
    state "q1 Suspicious" as q1
    state "q2 Highly Suspicious" as q2
    state "q3 High Risk (accepting)" as q3
    [*] --> q0
    q0 --> q0: below 50
    q0 --> q1: 50 to 64
    q0 --> q2: 65 to 74
    q0 --> q3: 75 or more
    note right of q0: q0 is non-accepting, so Safe is a rejecting verdict
```

The implementation is the equivalent `if/elif` chain in `config.classify_score`: a single state is computed from S, which is exactly what a one-symbol DFA transition does.

## 13. Hand trace: `@` on `https://a.com@b.com/`

The `@` machine is the smallest one and the proposal uses it as the worked example, so it is traced here character by character.

| Step | Char | From | To |
|---:|---|---|---|
| 1 | `h` | `q0` | `q0` |
| 2 | `t` | `q0` | `q0` |
| 3 | `t` | `q0` | `q0` |
| 4 | `p` | `q0` | `q0` |
| 5 | `s` | `q0` | `q0` |
| 6 | `:` | `q0` | `q0c` |
| 7 | `/` | `q0c` | `q0d` |
| 8 | `/` | `q0d` | `q1` |
| 9 | `a` | `q1` | `q1` |
| 10 | `.` | `q1` | `q1` |
| 11 | `c` | `q1` | `q1` |
| 12 | `o` | `q1` | `q1` |
| 13 | `m` | `q1` | `q1` |
| 14 | `@` | `q1` | `q2` |
| 15 | `b` | `q2` | `q2` |
| 16 | `.` | `q2` | `q2` |
| 17 | `c` | `q2` | `q2` |
| 18 | `o` | `q2` | `q2` |
| 19 | `m` | `q2` | `q2` |
| 20 | `/` | `q2` | `q2` |

**State path**

```text
q0 → q0 → q0 → q0 → q0 → q0 → q0c → q0d → q1 → q1 → q1 → q1 → q1 → q1 → q2 → q2 → q2 → q2 → q2 → q2 → q2
```

**Result:** accepted = `True`, final state = `q2`.

Running the full classifier on this URL gives **score 20 / 150**, classification **Safe**, triggered **@ in authority**.

The `@` weight is 20 and the first threshold is 50, so a URL with only this indicator still lands in Safe. That is a consequence of the proposal's fixed weights, not a bug in the automaton: the trace shows the trick, but the score alone is not high enough to escalate. The group should decide in Week 1 whether that calibration is acceptable.

### How this compares to the web page

The page at <http://127.0.0.1:5000> calls the same `at_symbol.trace` function. Paste the URL and open the `@ in authority` row:

- input scanned: `https://a.com@b.com/`
- result: **accept**
- final state: `q2`
- the step chips are the 20 rows in the table above, in the same order.

The two views cannot disagree: both are rendered from the same `Trace` object. The only difference is presentation — the page shows one chip per character, while this table numbers them.

## 14. Worked classifier examples

| URL | Score | Verdict | Triggered |
|---|---|---|---|
| `https://www.google.com` | 0 | Safe | — |
| `https://netflix.com@10.0.0.5/` | 55 | Suspicious | @ in authority, Raw IPv4 host |
| `http://192.168.1.1/login` | 50 | Suspicious | Raw IPv4 host, Dangerous keyword |
| `https://example.tk/login` | 30 | Safe | Suspicious TLD, Dangerous keyword |
| `https://paypal-secure.example.com/login` | 45 | Safe | Lookalike subdomain, Dangerous keyword |
| `https://bit.ly/abc123` | 15 | Safe | URL shortener |
| `https://paypal.com@paypal-secure.example.tk/login/verify?update=1` | 80 | High Risk | @ in authority, Suspicious TLD, Lookalike subdomain, Dangerous keyword |

`https://paypal-secure.example.com/login` scores 45 (lookalike 30 + keyword 15) and is therefore Safe under the proposal's thresholds. This is the clearest calibration edge case in the current rule set. It is listed here on purpose so the group can decide whether to keep it, lower the first threshold, or raise the lookalike weight.

## 15. Composition and determinism

The product state is $(q^{(1)}, \ldots, q^{(8)}, q^{(C)})$: one component state for each indicator plus the classifier state. A URL character is fed to each indicator that reads it, and the classifier receives the resulting score. Every component has exactly one next state for every input, so the product has exactly one next state; no input leaves the transition function undefined.

The implementation runs the eight machines sequentially and sums their weights. That is observationally equivalent to the product machine, and it keeps each rule separately readable and testable.

## 16. Scope and limitations

- Lexical analysis only: no DNS lookup, page fetch, TLS inspection, domain-age check, or percent-decoding.
- The subdomain split assumes the last two labels are the registrable domain; no public-suffix list is shipped.
- The lookalike list is a finite language generated from the two reference lists in `config.py`, not a homoglyph or edit-distance model. A label must contain both parts (`paypal-secure`); `paypal.secure` split across two labels is not matched.
- Punycode labels (`xn--…`) always contain two hyphens, so the dots/hyphens rule flags them even when the destination is legitimate.
- A Safe verdict means only that the weighted score stayed below 50; it does not certify that the destination is legitimate.
- The reference lists and the weights are fixed policy decisions, not learned parameters.

## 17. Regenerating this document

```bash
python docs/generate.py
```

This rewrites `docs/DFA_REFERENCE.md`, `docs/TRACE_at_sign.md`, and every CSV in `docs/tables/` from the current code.

# Pseudocode

_Figure 2. PhishDFA pseudocode._

The pseudocode mirrors the current implementation. The constants below are the
checked-in defaults from `config.py`; runtime overrides loaded by `settings.py`
can change the lists, weights, thresholds, and limits without changing the
automata themselves.

```text
// PhishDFA: Pseudocode

CONSTANTS
  MAX_INPUT_LENGTH ← 2048
  MAX_DOTS ← 3
  MAX_HYPHENS ← 1
  MAX_URL_LENGTH ← 75

  TLDS ← {tk, zip, xyz, ru}
  BRANDS ← {paypal, gcash, bdo, bpi}
  TERMS ← {secure, verify, login, account}
  KEYWORDS ← {login, verify, update, secure, account}
  SHORTENERS ← {bit.ly, tinyurl.com, t.co}
  SEPARATOR ← "-"

  WEIGHTS ← {
    at_symbol: 20, raw_ip: 35, suspicious_tld: 15,
    dots_hyphens: 10, lookalike: 30, long_url: 10,
    dangerous_keyword: 15, url_shortener: 15
  }

  SAFE_BELOW ← 50
  SUSPICIOUS_BELOW ← 65
  HIGH_BELOW ← 75

// Generic DFA engine: M = (Q, Σ, δ, q0, F)
FUNCTION SCAN(M, text)
  state ← M.q0
  steps ← []

  FOR i ← 0 TO LENGTH(text) - 1 DO
    next ← M.δ(state, text[i])
    APPEND (i, text[i], state, next) TO steps
    state ← next
  END FOR

  RETURN {
    accepted ← (state ∈ M.F),
    finalState ← state,
    steps
  }
END FUNCTION

// URL parsing: no DNS, no fetching, no decoding
FUNCTION PARSE(raw)
  raw ← STRIP(raw)

  IF raw MATCHES scheme THEN
    norm ← raw
  ELSE IF raw STARTS WITH "//" THEN
    norm ← "http:" + raw
  ELSE
    norm ← "http://" + raw
  END IF

  parts ← URLSPLIT(norm)
  host ← LOWERCASE(parts.hostname)
  path ← parts.path
  query ← parts.query

  RETURN {
    raw, norm, host, path, query,
    pathQuery ← path + ("?" + query IF query ≠ "")
  }
END FUNCTION

// Indicator 1: @ in authority
FUNCTION AT_SIGN(url)
  state ← q0

  FOR EACH ch IN NORMALIZE(url) DO
    CASE state OF
      q0:
        IF ch = ':' THEN state ← q0c
        ELSE IF ch = '/' THEN state ← q0d

      q0c:
        IF ch = '/' THEN state ← q0d
        ELSE IF ch ≠ ':' THEN state ← q0

      q0d:
        IF ch = '/' THEN state ← q1
        ELSE state ← q3

      q1:
        IF ch = '@' THEN state ← q2
        ELSE IF ch ∈ {'/', '?', '#'} THEN state ← q3

      q2: state ← q2
      q3: state ← q3
    END CASE
  END FOR

  RETURN state = q2
END FUNCTION

// q0  = reading scheme
// q0c = colon after scheme
// q0d = first slash after colon
// q1  = inside authority
// q2  = @ read (accepting)
// q3  = dead state

// Indicator 2: raw IPv4 host
FUNCTION RAW_IP(host)
  index ← 0
  value ← 0
  digits ← 0

  FOR EACH ch IN host DO
    IF ch IS DIGIT THEN
      IF digits = 3 THEN RETURN FALSE
      IF digits > 0 AND value = 0 THEN RETURN FALSE
      value ← value * 10 + DIGIT(ch)
      IF value > 255 THEN RETURN FALSE
      digits ← digits + 1

    ELSE IF ch = '.' THEN
      IF digits = 0 OR index = 3 THEN RETURN FALSE
      index ← index + 1
      value ← 0
      digits ← 0

    ELSE
      RETURN FALSE
    END IF
  END FOR

  RETURN index = 3 AND digits > 0
END FUNCTION

// Indicator 3: suspicious TLD
FUNCTION SUSPICIOUS_TLD(host)
  IF '.' NOT IN host THEN RETURN FALSE

  label ← FINAL_LABEL(host)
  node ← ROOT

  FOR EACH ch IN label DO
    IF ch NOT IN node.children THEN RETURN FALSE
    node ← node.children[ch]
  END FOR

  RETURN node.isTerminal
END FUNCTION

// Indicator 4: excessive dots or hyphens
FUNCTION DOTS_HYPHENS(host)
  dots ← 0
  hyphens ← 0

  FOR EACH ch IN host DO
    IF ch = '.' THEN
      dots ← MIN(4, dots + 1)
    ELSE IF ch = '-' THEN
      hyphens ← MIN(2, hyphens + 1)
    END IF
  END FOR

  RETURN dots = 4 OR hyphens = 2
END FUNCTION

// Indicator 5: lookalike subdomain
LABELS ← {
  brand + SEPARATOR + term,
  term + SEPARATOR + brand
  | brand ∈ BRANDS, term ∈ TERMS
}

FUNCTION LOOKALIKE(url)
  sub ← SUBDOMAIN(host(url))
  IF sub = "" THEN RETURN FALSE

  state ← (ROOT, FALSE)

  FOR EACH ch IN sub DO
    (node, found) ← state

    IF ch = '.' THEN
      state ← (ROOT, found OR (node ≠ DEAD AND node.isTerminal))
    ELSE IF node = DEAD THEN
      state ← (DEAD, found)
    ELSE IF ch IN node.children THEN
      state ← (node.children[ch], found)
    ELSE
      state ← (DEAD, found)
    END IF
  END FOR

  (node, found) ← state
  RETURN found OR (node ≠ DEAD AND node.isTerminal)
END FUNCTION

// Indicator 6: long URL
FUNCTION LONG_URL(url)
  count ← 0

  FOR EACH ch IN url DO
    IF count < 76 THEN
      count ← count + 1
    END IF
  END FOR

  RETURN count = 76
END FUNCTION

// Indicator 7: dangerous keyword
FUNCTION DANGEROUS_KEYWORD(url)
  s ← LOWERCASE(pathQuery(url))
  state ← ROOT

  FOR EACH ch IN s DO
    WHILE state ≠ ROOT AND ch NOT IN state.goto DO
      state ← state.fail
    END WHILE

    IF ch IN state.goto THEN
      state ← state.goto[ch]
    ELSE
      state ← ROOT
    END IF

    IF state.output ≠ ∅ THEN RETURN TRUE
  END FOR

  RETURN FALSE
END FUNCTION

// Indicator 8: URL shortener
FUNCTION URL_SHORTENER(host)
  IF host STARTS WITH "www." THEN
    host ← SUBSTRING(host, 4)
  END IF

  node ← ROOT

  FOR EACH ch IN host DO
    IF ch NOT IN node.children THEN RETURN FALSE
    node ← node.children[ch]
  END FOR

  RETURN node.isTerminal
END FUNCTION

// Weighted classifier
FUNCTION CLASSIFY(url)
  score ← 0
  fired ← []

  FOR EACH (name, weight, test) IN [
    ("@ in authority", 20, AT_SIGN),
    ("Raw IPv4 host", 35, RAW_IP),
    ("Suspicious TLD", 15, SUSPICIOUS_TLD),
    ("Dots or hyphens", 10, DOTS_HYPHENS),
    ("Lookalike subdomain", 30, LOOKALIKE),
    ("Long URL", 10, LONG_URL),
    ("Dangerous keyword", 15, DANGEROUS_KEYWORD),
    ("URL shortener", 15, URL_SHORTENER)
  ] DO
    IF test(url) THEN
      score ← score + weight
      APPEND name TO fired
    END IF
  END FOR

  IF score < SAFE_BELOW THEN
    verdict ← "Safe"
  ELSE IF score < SUSPICIOUS_BELOW THEN
    verdict ← "Suspicious"
  ELSE IF score < HIGH_BELOW THEN
    verdict ← "Highly Suspicious"
  ELSE
    verdict ← "High Risk"
  END IF

  RETURN {score, verdict, fired}
END FUNCTION

// Hand trace: https://a.com@b.com/
// q0 --https--> q0 --":"--> q0c --"/"--> q0d --"/"--> q1
// q1 --"a.com"--> q1 --"@"--> q2 --"b.com/"--> q2
// final state q2 ∈ F  →  ACCEPT
```

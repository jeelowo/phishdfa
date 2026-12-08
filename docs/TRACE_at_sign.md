# Hand trace — `@` in authority

Input: `https://a.com@b.com/`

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

Final state: `q2` · accepted: `True`

Classifier: score **20 / 150**, **Low Risk**, triggered: @ in authority.

The web page renders these same transition rows from the same `Trace` object.

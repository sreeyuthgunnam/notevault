# Test coverage

Generated with `make test` (`pytest --cov`). Coverage is measured on the
secure build with **branch coverage** enabled; CI fails below 90%.

| | Vulnerable build (before) | Secure build (after) |
|---|---|---|
| Automated tests | 0 | 143 |
| Line + branch coverage | 0% (no tests) | **99%** |
| Hypothesis fuzz inputs per run | 0 | ~9,000 (6 properties x 1,500) |

| Test file | Tests | What it covers |
|---|---|---|
| `test_validators.py` | 73 | Allowlists, cleaning, strict identifiers, redirect targets |
| `test_app_auth.py` | 22 | Registration, login, lockout, sessions, CSRF, admin, cookies, headers |
| `test_app_notes.py` | 22 | Notes, comments, search, IDOR, XSS escaping, errors, profile |
| `test_app_reset.py` | 11 | Reset tokens: hashing, expiry, single use, 8-thread race, host header |
| `test_security.py` | 8 | Argon2id, CSPRNG tokens, throttle (incl. thread safety) |
| `test_fuzz_validators.py` | 6 | Property-based fuzzing (Hypothesis) |
| `test_exploit_suite.py` | 1 | Full exploit suite as a regression test |

```
Name                   Stmts   Miss Branch BrPart  Cover   Missing
------------------------------------------------------------------
secure/__init__.py         0      0      0      0   100%
secure/app.py            286      2     56      2    99%   146->150, 299-303
secure/security.py        52      0      0      0   100%
secure/validators.py      79      1     36      1    98%   171
------------------------------------------------------------------
TOTAL                    417      3     92      3    99%
```

The few uncovered branches are defensive paths that need a specific failure
to hit (for example, a corrupt session pointing at a missing user id while a
request is in flight).

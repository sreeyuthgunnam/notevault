# NoteVault: Building, Attacking, and Hardening a Web Application

[![ci](https://github.com/sreeyuthgunnam/notevault/actions/workflows/ci.yml/badge.svg)](https://github.com/sreeyuthgunnam/notevault/actions/workflows/ci.yml)

**Secure Programming (Fall 2026), final project (Option 4)**
Sreeyuth Chowdary Gunnam

NoteVault is a small note-sharing web app (Python / Flask / SQLite) built
**twice**:

| | `vulnerable/` | `secure/` |
|---|---|---|
| Purpose | Deliberately insecure, used as the attack target | Same features, rebuilt with secure programming practices |
| Exploit suite | **14 / 14 attacks succeed** | **0 / 14 attacks succeed** |
| Automated tests | 0 | 143 (99% branch coverage) |
| Bandit / custom Semgrep findings | 17 / 35 | 0 / 0 |
| Dependency CVEs (`pip-audit`) | 12 | 0 |

> ⚠️ **The `vulnerable/` build is intentionally insecure.** It only listens on
> `127.0.0.1`. Never deploy it or expose it to a network.

## What the project covers

| Course module | Where to look |
|---|---|
| Intro / threat modeling | [`docs/threat-model.md`](docs/threat-model.md): STRIDE, data-flow diagram, risk ranking |
| Input validation, regex, cleaning | [`secure/validators.py`](secure/validators.py): NFKC canonicalization, allowlist regexes, strict identifiers |
| Errors and failure modes | Generic error pages with incident ids, fail-closed handlers (V10) |
| Testing, CI/CD, coverage | [`tests/`](tests/), [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`docs/results/coverage.md`](docs/results/coverage.md) |
| Static analysis / linters | Ruff, Bandit, Semgrep, and [our own Semgrep rules](semgrep-rules/notevault.yml) with unit tests. [Comparison](docs/results/static-analysis.md) |
| Memory vulnerabilities, buffer overflows, return-to-libc | [`memory-c/`](memory-c/), [`docs/memory-safety.md`](docs/memory-safety.md): ASan, libFuzzer, hardening flags |
| External services and libraries | Pinned deps + `pip-audit` (V15); the vulnerable build uses Flask/Werkzeug with 12 CVEs |
| Web security: XSS, CSRF, SQL injection | V1-V5, [`docs/vulnerabilities.md`](docs/vulnerabilities.md) |
| PRNG | Predictable reset codes from `random.seed(time)` vs `secrets` (V6) |
| Privacy-preserving storage | Argon2id passwords, hashed reset tokens, minimal data shown (V11) |
| Concurrency | Atomic single-use reset tokens (8-thread race test), thread-safe login throttle |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

python -m vulnerable.app      # http://127.0.0.1:5001  (red banner)
python -m secure.app          # http://127.0.0.1:5002  (green banner)
```
or run both in Docker: `docker compose up --build`.

Seed accounts (same in both builds): `alice` / `alice-garden-77`,
`bob` / `sunshine1`, `admin` / `Adm1n-NoteVault-2026!`

## Run the attacks

```bash
python -m exploits.run_all
```
```
ID   Attack                                     vulnerable        secure
V1   SQL injection: login bypass                 EXPLOITED       blocked
V2   SQL injection: UNION data theft             EXPLOITED       blocked
V3   Stored XSS in comments                      EXPLOITED       blocked
V4   Reflected XSS in search                     EXPLOITED       blocked
V5   CSRF: change victim's email                 EXPLOITED       blocked
V6   Weak PRNG: predict reset code               EXPLOITED       blocked
V7   Hard-coded secret: forge admin session      EXPLOITED       blocked
V8   IDOR: read another user's private note      EXPLOITED       blocked
V9   Open redirect after login                   EXPLOITED       blocked
V10  Verbose errors leak internals               EXPLOITED       blocked
V11  Stolen DB: readable passwords               EXPLOITED       blocked
V12  Missing input validation                    EXPLOITED       blocked
V13  Missing security headers                    EXPLOITED       blocked
V14  Online password brute force                 EXPLOITED       blocked

  vulnerable: 14/14 attacks succeeded
      secure: 0/14 attacks succeeded
```
Full evidence for every attack: [`docs/results/exploit-results.md`](docs/results/exploit-results.md).

## Everything else

```bash
make help        # list all commands
make test        # 143 tests + coverage report (htmlcov/index.html)
make sast        # Bandit + custom Semgrep rules + rule unit tests
make deps-audit  # pip-audit for both builds
make c-demo      # buffer overflow: no protections / hardened / fixed
make c-fuzz      # libFuzzer + AddressSanitizer on both C parsers
```

## Repository layout

```
vulnerable/          insecure app; every flaw is tagged [V1]..[V15] in comments
secure/              hardened app; every fix is tagged [F1]..[F14]
  validators.py      input validation and cleaning
  security.py        Argon2id, CSPRNG tokens, login throttle
exploits/            automated attack suite + CSRF demo page
tests/               pytest + Hypothesis tests for the secure build
semgrep-rules/       custom Semgrep rules + their unit tests
scripts/             static-analysis comparison report
memory-c/            C buffer-overflow / fuzzing / hardening demo
docker/              Dockerfiles (secure image: non-root, read-only FS)
docs/                threat model, vulnerability catalogue, results, screenshots
```

## Results in one place

* [Exploit results](docs/results/exploit-results.md)
* [Static analysis comparison](docs/results/static-analysis.md): our rules
  detect 11 of the 14 vulnerability classes, versus 4 for Bandit and 6 for
  Semgrep's community rules
* [Coverage](docs/results/coverage.md)
* [Memory safety](docs/memory-safety.md)
* [Presentation demo script](docs/demo-script.md)

## A bug in my own "secure" version

After the first round of hardening, Semgrep's community rule
`flask-url-for-external-true` flagged the password-reset email. Its link
was built with `url_for(..., _external=True)`, which trusts the request's
`Host` header, so an attacker could make alice's reset email link to
`evil.example`. It was fixed by building links from a configured base URL,
and a regression test now covers it ([V16](docs/vulnerabilities.md#v16-host-header-poisoning-a-bug-in-the-first-secure-version)).

## What I would do next

* **Rich text, done safely:** allow formatting in notes through an
  allowlist HTML sanitizer (e.g. `nh3`) instead of all-or-nothing escaping.
* **Shared rate limiting:** move the throttle to Redis so it works across
  multiple workers, and add per-IP limits so attackers can't lock out
  victims on purpose.
* **Multi-factor authentication:** TOTP for admin accounts.
* **Breached-password check:** use the Have I Been Pwned k-anonymity API
  instead of a small deny-list.
* **Structure:** split `secure/app.py` into Flask blueprints (auth, notes,
  admin) and use a repository layer for SQL. The single-file layout was kept
  so the before/after diff is easy to read side by side.
* **Dynamic scanning:** add OWASP ZAP baseline scans against the running
  containers in CI.

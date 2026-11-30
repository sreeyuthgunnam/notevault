# NoteVault threat model

This threat model was written **before** hardening, against the vulnerable
build, using Microsoft's STRIDE method. Every threat maps to one or more
vulnerabilities in [vulnerabilities.md](vulnerabilities.md) and to a fix in
the secure build.

## 1. What we are protecting (assets)

| Asset | Why it matters |
|---|---|
| User passwords | Reused across sites; theft enables account takeover elsewhere |
| Private notes | Confidential by design (e.g. flight confirmation codes) |
| Sessions / identity | Whoever holds a session acts as that user |
| Admin privileges | Admin can see every user's data |
| Password-reset tokens | Equivalent to a password while valid |
| Availability of the service | Users rely on it to share notes |

## 2. Who might attack (actors)

| Actor | Capability |
|---|---|
| Anonymous internet user | Can send any HTTP request, register accounts |
| Malicious registered user | Has a valid session; can post notes/comments |
| Malicious third-party website | Can make a logged-in victim's browser send requests (CSRF) |
| Insider / backup thief | Gets a copy of the database file |
| Network attacker | Can observe/modify traffic if HTTPS is not used |

## 3. Data-flow diagram

```mermaid
flowchart LR
    U([User browser]) -- "HTTP: forms, cookies<br/>⚠ TB1: Internet → App" --> A
    E([Evil website]) -. "forged cross-site POST" .-> U
    subgraph Server["NoteVault server (trust boundary TB1)"]
        A[Flask app<br/>routes + templates]
        A -- "SQL queries<br/>⚠ TB2: App → DB" --> D[(SQLite DB<br/>users, notes,<br/>comments, reset_tokens)]
        A -- "reset email" --> M[[Mail sink]]
        A -- "logs" --> L[[Server log]]
    end
    M -- "reset link" --> U
    T([Backup thief]) -. "copies file" .-> D
```

**Trust boundaries**
* **TB1, browser → app:** everything in an HTTP request (form fields, query
  strings, headers including `Host`, cookies) is attacker-controlled.
* **TB2, app → database:** data crossing into SQL must never become SQL code.
* **TB3, app → browser:** data rendered into HTML must never become script.

**Entry points:** `/login`, `/register`, `/search`, `/notes/<id>`,
`/notes/new`, `/notes/<id>/comment`, `/profile`, `/reset`, `/reset/confirm`,
`/admin`, the session cookie, and the `Host` header.

## 4. STRIDE analysis

| # | STRIDE | Threat | Where | Vuln | Mitigation in secure build |
|---|---|---|---|---|---|
| T1 | **S**poofing | Log in as admin without the password via SQL injection | `/login` | V1 | Parameterized queries |
| T2 | **S**poofing | Forge a signed session cookie with the hard-coded key | session cookie | V7 | Random secret from env/0600 file; role loaded from DB |
| T3 | **S**poofing | Predict a password-reset code and take over an account | `/reset` | V6 | 256-bit `secrets` token, hashed, 15-min expiry, single use |
| T4 | **S**poofing | Guess weak passwords online | `/login` | V14 | Lockout after 5 failures; password policy |
| T5 | **T**ampering | Make a victim's browser change their email (CSRF) | `/profile` | V5 | CSRF tokens; SameSite=Lax; re-enter password |
| T6 | **T**ampering | Inject script that runs for every viewer (stored XSS) | comments | V3 | Autoescaping, no `\|safe`, CSP |
| T7 | **T**ampering | Send victims a link that runs script (reflected XSS) | `/search` | V4 | Autoescaping, CSP |
| T8 | **R**epudiation | No record of logins, resets or failures | whole app | (V10) | Structured security event logging (no secrets logged) |
| T9 | **I**nfo disclosure | Dump the users table through the search box | `/search` | V2 | Parameterized `LIKE` with escaped wildcards |
| T10 | **I**nfo disclosure | Read other users' private notes by changing the id | `/notes/<id>` | V8 | Ownership check in the query; 404 for both "missing" and "forbidden" |
| T11 | **I**nfo disclosure | Stack traces reveal code, SQL and file paths | errors | V10 | Generic error page + incident id; details only in server log |
| T12 | **I**nfo disclosure | Stolen DB reveals every password | DB file | V11 | Argon2id salted hashes; reset tokens stored as SHA-256 |
| T13 | **I**nfo disclosure | Find valid usernames via the reset form | `/reset` | V12 | Identical response for any username |
| T14 | **I**nfo disclosure | Poison the reset email's link via the `Host` header | `/reset` | V16* | Links built from a configured base URL |
| T15 | **D**enial of service | Multi-megabyte notes / unbounded input | all forms | V12 | `MAX_CONTENT_LENGTH`, per-field length limits, DB `CHECK`s |
| T16 | **E**levation of privilege | Become admin by editing the `role` in the cookie | `/admin` | V7 | Role always read from the DB |
| T17 | **E**levation of privilege | Exploit known CVEs in outdated libraries | dependencies | V15 | Pinned, audited dependencies (`pip-audit` in CI) |
| T18 | Phishing (spoofing) | Trusted login link redirects to a fake site | `/login?next=` | V9 | Only same-site relative redirects |
| T19 | Clickjacking (tampering) | Frame the app invisibly to trick clicks | all pages | V13 | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'` |

\* V16 was **found in the secure build by static analysis** (Semgrep
community rule `flask-url-for-external-true`) after the first round of
hardening. It is a good reminder that threat models need revisiting.

## 5. Risk ranking (likelihood × impact, 1-3 each)

| Threat | Likelihood | Impact | Risk | Priority |
|---|---|---|---|---|
| T1/T9 SQL injection | 3 | 3 | 9 | Fix first |
| T2/T16 Cookie forgery | 3 | 3 | 9 | Fix first |
| T3 Reset prediction | 2 | 3 | 6 | High |
| T6 Stored XSS | 3 | 2 | 6 | High |
| T10 IDOR | 3 | 2 | 6 | High |
| T12 Plaintext passwords | 2 | 3 | 6 | High |
| T5 CSRF | 2 | 2 | 4 | Medium |
| T4 Brute force | 2 | 2 | 4 | Medium |
| T7 Reflected XSS | 2 | 2 | 4 | Medium |
| T11 Error leakage | 3 | 1 | 3 | Medium |
| T17 Vulnerable deps | 2 | 3 | 6 | High |
| T13, T15, T18, T19 | 2 | 1 | 2 | Low |

## 6. Out of scope / residual risk

* **Transport security:** the demo runs on plain HTTP on localhost. In
  production, terminate TLS in front of the app and set `NOTEVAULT_HTTPS=1`
  (enables the `Secure` cookie flag); add HSTS at the proxy.
* **Distributed rate limiting:** the login throttle is in-memory and per
  process, so run a single worker or move it to Redis.
* **Email delivery:** the mail sink prints to the console in the demo.
* **Account lockout abuse:** an attacker can deliberately lock a victim's
  account for 15 minutes. A production system would add CAPTCHA or
  per-IP limits instead of only per-account limits.

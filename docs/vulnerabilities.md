# Vulnerability catalogue

Each entry shows the vulnerable code, how the exploit suite attacks it, and
the fix. Tags like `[V1]` / `[F1]` appear as comments in
`vulnerable/app.py` and `secure/app.py` so you can jump straight to the code.

| ID | Vulnerability | CWE | Course topic |
|---|---|---|---|
| V1 | SQL injection: login bypass | CWE-89 | SQL-related attacks |
| V2 | SQL injection: UNION data theft | CWE-89 | SQL-related attacks |
| V3 | Stored XSS | CWE-79 | XSS |
| V4 | Reflected XSS | CWE-79 | XSS |
| V5 | Cross-Site Request Forgery | CWE-352 | CSRF |
| V6 | Predictable reset token (weak PRNG) | CWE-338 | PRNG |
| V7 | Hard-coded secret key, trusted cookie role | CWE-798, CWE-565 | Secrets / web basics |
| V8 | Insecure direct object reference | CWE-639 | Access control |
| V9 | Open redirect | CWE-601 | Input validation |
| V10 | Verbose error messages | CWE-209 | Errors and failure modes |
| V11 | Plaintext password storage | CWE-256 | Privacy-preserving storage |
| V12 | Missing input validation, user enumeration | CWE-20, CWE-204 | Input validation |
| V13 | Missing security headers | CWE-1021, CWE-693 | Web security basics |
| V14 | No brute-force protection | CWE-307 | Authentication |
| V15 | Outdated dependencies with known CVEs | CWE-1395 | External libraries |
| V16 | Host-header reset-link poisoning (found in the *secure* build) | CWE-640 | Static analysis |

---

### V1 / V2: SQL injection

**Vulnerable**
```python
row = run_query(
    f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'", fetch="one"
)
```
**Attack.** Username `admin' -- ` turns the query into
`... WHERE username = 'admin' -- ' AND password = ...`. Everything after `--`
is a comment, so no password is checked (V1). In search,
`') UNION SELECT id, username, password, email FROM users -- ` appends the
whole users table to the results (V2).

**Fix (F1/F2).** Parameterized queries everywhere. The driver sends the SQL
and the data separately, so data can never become code. In `LIKE`, the
wildcards `%` and `_` in user input are escaped too.
```python
db.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
```

### V3 / V4: Cross-site scripting

**Vulnerable:** templates render user data with `|safe`, which disables
Jinja2's auto-escaping: `{{ c.body|safe }}`, `{{ q|safe }}`.

**Attack.** A comment `<script>alert('xss')</script>` runs in every visitor's
browser (stored). A link `/search?q=<img src=x onerror=...>` runs script in
whoever clicks it (reflected).

**Fix (F3/F4).** `|safe` is removed, so `<` becomes `&lt;`. Defense in depth:
a strict Content-Security-Policy (`script-src 'self'`) means even an injected
inline script would not execute.

### V5: CSRF

**Vulnerable:** `POST /profile` changes the email with only the session
cookie as proof of intent.

**Attack.** `exploits/demo/csrf_attack.html` auto-submits a hidden form to
NoteVault. The victim's browser attaches their cookie. Note that SameSite
cookies don't help when the attacker's page is *same-site* (another port or
subdomain), which is exactly how the live demo serves it.

**Fix (F5).** `CSRFProtect` requires a secret per-session token in every
POST. Logout became POST-only. Changing email also requires the current
password.

### V6: Predictable password-reset code

**Vulnerable**
```python
random.seed(int(time.time()))
token = f"{random.randint(0, 999999):06d}"
```
**Attack.** The server's clock is in every HTTP `Date` header. The attacker
requests a reset for alice, replays `random.seed()` for the few seconds around
that time, and finds the code in about 4 guesses. The code never expires and
can be reused.

**Fix (F6).** `secrets.token_urlsafe(32)` (256 bits from the OS CSPRNG). Only
its SHA-256 is stored. It expires after 15 minutes, and it is consumed with an
atomic `UPDATE ... RETURNING`, so two simultaneous requests can't both use it
(no TOCTOU race). There is a test that fires it from 8 threads at once.

### V7: Hard-coded secret and client-trusted role

**Vulnerable:** `SECRET_KEY = "notevault-dev-key"`, and the role is read from
the session cookie.

**Attack.** With the key, anyone can sign `{"user_id": 1, "role": "admin"}`
and open `/admin`.

**Fix (F7).** The key comes from `NOTEVAULT_SECRET_KEY` or a random 0600 file
created on first run. The session stores only `user_id`, and the role is
re-read from the database on every request. Login also clears the old session
(no session fixation).

### V8: IDOR

**Vulnerable:** `SELECT ... FROM notes WHERE n.id = {note_id}` with no owner
check.
**Fix (F8).** `WHERE n.id = ? AND (n.is_public = 1 OR n.owner_id = ?)`.
"Not yours" and "doesn't exist" both return 404, so ids can't be probed.

### V9: Open redirect

**Vulnerable:** `redirect(request.args.get("next"))`.
**Fix (F9).** `safe_redirect_target()` allows only paths starting with a
single `/`. It rejects schemes, hosts, `//evil`, `/\evil` and hidden
characters, and is fuzzed with Hypothesis.

### V10: Verbose errors

**Vulnerable:** the error handler renders the exception, the last SQL query
and the full traceback.
**Fix (F10).** Generic messages per status code, plus an incident id that
matches a full server-side log entry. Unexpected errors fail closed.

### V11: Plaintext passwords

**Fix (F11).** Argon2id (memory-hard, salted, tunable). Verification is
constant-time, unknown usernames get a dummy hash check (equal timing), and
hashes are upgraded on login if the parameters change. The schema has a
`CHECK (password_hash LIKE '$argon2id$%')`, so plaintext can't be inserted
even by mistake.

### V12: Input validation

**Fix (F12)**, in `secure/validators.py`:
1. Canonicalize with NFKC normalization.
2. Clean: strip control, zero-width and bidi-override characters from free
   text. In identifiers (strict mode) these are *rejected*, not stripped.
3. Validate with allowlist regexes (`re.fullmatch`) plus length bounds.
4. Back it up with `MAX_CONTENT_LENGTH` (64 KB), database `CHECK`
   constraints, and identical reset responses (no user enumeration).

### V13: Security headers
**Fix.** CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

### V14: Brute force
**Fix (F14).** A thread-safe sliding-window throttle locks an account for 15
minutes after 5 failures (HTTP 429). Registration enforces a password policy
with a common-password deny-list.

### V15: Vulnerable dependencies
`vulnerable/requirements.txt` pins Flask 2.2.2 and Werkzeug 2.2.2.
`pip-audit` reports **12 known CVEs**, including CVE-2024-34069 (Werkzeug
debugger RCE). The secure build pins current versions and `pip-audit` gates
CI.

### V16: Host-header poisoning (a bug in the first "secure" version)
The reset email link was built with `url_for(..., _external=True)`, which
uses the request's `Host` header. Requesting a reset for alice with
`Host: evil.example` put `http://evil.example/reset/confirm?token=...` in
*her* inbox. The Semgrep community rule `flask-url-for-external-true` flagged
it. **Fix:** links are built from the configured `NOTEVAULT_BASE_URL`, and a
regression test sends a forged `Host` header.

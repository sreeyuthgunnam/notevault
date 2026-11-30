# Presentation demo script (about 10 minutes)

## Before class (5 minutes)

```bash
git clone https://github.com/sreeyuthgunnam/notevault.git && cd notevault
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
```
Open three terminals in the repo folder:

| Terminal | Command |
|---|---|
| 1 | `python -m vulnerable.app` (vulnerable build on http://127.0.0.1:5001) |
| 2 | `python -m secure.app` (secure build on http://127.0.0.1:5002) |
| 3 | for the commands below |

Open both URLs side by side in the browser. To reset the data between
rehearsals, stop the apps and delete `vulnerable/instance/` and
`secure/instance/secure.db`.

Seed accounts: `alice` / `alice-garden-77`, `bob` / `sunshine1`,
`admin` / `Adm1n-NoteVault-2026!`

> **If anything breaks live**, every step has a screenshot in
> `docs/screenshots/`, and `python -m exploits.run_all` shows all results
> in a few seconds.

---

## 1. SQL injection login bypass (V1), 1 minute
1. Port **5001** → Log in → username `admin' -- `, any password → you're admin.
   Click **Admin**: every password is visible in plaintext (V11 too).
2. Port **5002** → same input → "Invalid username or password."
3. Say: *"Parameterized queries: the input is data, never SQL."*

## 2. Dump the users table from the search box (V2), 1 minute
Search for: `') UNION SELECT id, username, password, email FROM users -- `
* 5001: every username, email and password appears as "search results".
* 5002: no matches, and the text is shown harmlessly.

## 3. Stored XSS (V3), 1.5 minutes
Log in as bob on both builds, open "Welcome to NoteVault", and comment:
```html
<script>document.querySelector('h1').innerHTML='HACKED via stored XSS'</script>
```
* 5001: the page title is replaced for **everyone** who views the note.
* 5002: the comment shows as plain text. Open DevTools → Network → response
  headers to show the CSP header.

## 4. CSRF (V5), 1.5 minutes
Terminal 3: `python -m http.server 8000 --directory exploits/demo`
1. Log in as alice on 5001. Open http://127.0.0.1:8000/csrf_attack.html
   ("You won a free coffee!"). Go to Profile: email is now `attacker@evil.test`.
2. Log in as alice on 5002. Open http://127.0.0.1:8000/csrf_attack.html#5002,
   then Profile: email unchanged (request rejected for a missing CSRF token).

## 5. Predict a password-reset code (V6), 1 minute
```bash
python -c "from exploits.attacks import *; from exploits.common import Target; print(predictable_reset_token(Target('http://127.0.0.1:5001')).evidence)"
```
Explain: the server seeds `random` with the clock, and the clock is in the HTTP
`Date` header. The secure build uses `secrets.token_urlsafe(32)`, hashed,
expiring, single-use.

## 6. The scoreboard, 1 minute
```bash
python -m exploits.run_all
```
**Vulnerable: 14/14 attacks succeed. Secure: 0/14.**

## 7. Testing and static analysis results, 1.5 minutes (slides)
* 143 tests, 99% branch coverage, Hypothesis fuzzing.
* Static analysis: Bandit 4/14, Semgrep community 6/14, **our rules 11/14**.
  The other 3 can only be caught by tests, which is why both are needed.
* **The twist:** Semgrep's community rules found a real bug (V16) in my
  *secure* version: Host-header reset-link poisoning. Fixed, plus a regression
  test.

## 8. Memory safety, 1 minute
```bash
make -C memory-c demo
```
Same overflow: no protections → ADMIN, hardened flags → aborted, fixed code →
rejected. Then mention that libFuzzer crashed the vulnerable parser on its
very first input, and the fixed parser survived 30 million inputs.

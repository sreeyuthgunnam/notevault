"""Integration tests: password reset (CSPRNG tokens, expiry, single use, race)."""

import re
import threading
import time

from secure.app import create_app

from .conftest import db_exec, login, post_form

TOKEN_RE = re.compile(r"token=([A-Za-z0-9_-]{43})")


def request_reset(client, mailbox, username="alice"):
    r = post_form(client, "/reset", {"username": username})
    assert r.status_code == 200
    return TOKEN_RE.search(mailbox[-1][2]).group(1) if mailbox else None


def confirm(client, token, password="brand-new-password"):
    return post_form(
        client,
        "/reset/confirm",
        {"token": token, "password": password},
        form_page=f"/reset/confirm?token={token}",
    )


def test_full_reset_flow(client, mailbox, app):
    token = request_reset(client, mailbox)
    assert mailbox[-1][0] == "alice@notevault.test"
    ((stored,),) = db_exec(app, "SELECT token_hash FROM reset_tokens")
    assert token not in stored  # only the hash is stored
    r = confirm(client, token)
    assert b"Password changed" in r.data
    assert login(client, "alice", "brand-new-password").status_code == 302


def test_same_response_for_unknown_user(client, mailbox):
    r1 = post_form(client, "/reset", {"username": "alice"}).data
    r2 = post_form(client, "/reset", {"username": "no_such_user"}).data
    r3 = post_form(client, "/reset", {"username": "<bad>"}).data
    assert len(mailbox) == 1
    assert b"If that account exists" in r1 and b"If that account exists" in r2
    assert b"If that account exists" in r3


def test_token_is_single_use(client, mailbox):
    token = request_reset(client, mailbox)
    assert b"Password changed" in confirm(client, token).data
    r = confirm(client, token, "another-new-password")
    assert r.status_code == 400 and b"Invalid or expired" in r.data


def test_new_request_invalidates_old_token(client, mailbox):
    old = request_reset(client, mailbox)
    request_reset(client, mailbox)
    assert confirm(client, old).status_code == 400


def test_expired_token_rejected(client, mailbox, app):
    token = request_reset(client, mailbox)
    db_exec(app, "UPDATE reset_tokens SET expires_at = ?", (time.time() - 1,))
    assert confirm(client, token).status_code == 400


def test_guessed_numeric_token_rejected(client):
    r = confirm(client, "123456")
    assert r.status_code == 400


def test_weak_new_password_rejected(client, mailbox):
    token = request_reset(client, mailbox)
    r = confirm(client, token, "short")
    assert r.status_code == 400 and b"10-128" in r.data


def test_reset_unlocks_throttled_account(client, mailbox):
    for _ in range(5):
        login(client, "alice", "wrong-password!")
    assert login(client, "alice", "alice-garden-77").status_code == 429
    token = request_reset(client, mailbox)
    confirm(client, token)
    assert login(client, "alice", "brand-new-password").status_code == 302


def test_concurrent_token_use_only_succeeds_once(tmp_path):
    """TOCTOU: fire the same token from 8 threads at once; exactly one may win."""
    mail = []
    app = create_app(str(tmp_path / "race.db"), mail_sink=lambda *m: mail.append(m))
    app.config["WTF_CSRF_ENABLED"] = False
    app.test_client().post("/reset", data={"username": "alice"})
    token = TOKEN_RE.search(mail[-1][2]).group(1)
    results = []
    barrier = threading.Barrier(8)

    def worker(i):
        c = app.test_client()
        barrier.wait()
        r = c.post("/reset/confirm", data={"token": token, "password": f"racer-password-{i}"})
        results.append(b"Password changed" in r.data)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_reset_link_ignores_host_header(app, mailbox):
    """Regression: password-reset poisoning via a forged Host header.

    (CSRF is disabled here only because the test client won't send the session
    cookie to a different host; the attack itself doesn't need CSRF.)
    """
    app.config["WTF_CSRF_ENABLED"] = False
    app.test_client().post("/reset", data={"username": "alice"}, headers={"Host": "evil.example"})
    body = mailbox[-1][2]
    assert "evil.example" not in body
    assert "http://127.0.0.1:5002/reset/confirm?token=" in body


def test_reset_link_uses_configured_base_url(tmp_path, monkeypatch):
    monkeypatch.setenv("NOTEVAULT_BASE_URL", "https://notes.example.edu")
    mail = []
    app = create_app(str(tmp_path / "b.db"), mail_sink=lambda *m: mail.append(m))
    app.config["WTF_CSRF_ENABLED"] = False
    app.test_client().post("/reset", data={"username": "alice"})
    assert "https://notes.example.edu/reset/confirm?token=" in mail[-1][2]

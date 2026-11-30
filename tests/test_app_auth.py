"""Integration tests: registration, login, sessions, CSRF, access control."""

import re

from flask import Flask
from flask.sessions import SecureCookieSessionInterface

from .conftest import csrf_from, db_exec, login, post_form


def test_pages_render_with_security_headers(client):
    for path in ["/", "/login", "/register", "/search", "/reset", "/health"]:
        r = client.get(path)
        assert r.status_code == 200, path
        assert "default-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_register_then_login(client, app):
    r = post_form(
        client,
        "/register",
        {"username": "carol_99", "email": "Carol@Example.com", "password": "a-long-passphrase"},
    )
    assert r.status_code == 302
    ((email, pw),) = db_exec(
        app, "SELECT email, password_hash FROM users WHERE username='carol_99'"
    )
    assert email == "carol@example.com"
    assert pw.startswith("$argon2id$") and "a-long-passphrase" not in pw
    assert login(client, "carol_99", "a-long-passphrase").status_code == 302


def test_register_rejects_bad_input_with_400(client):
    r = post_form(
        client,
        "/register",
        {"username": "<b>x</b>", "email": "e@x.com", "password": "a-long-passphrase"},
    )
    assert r.status_code == 400
    assert b"Username must be" in r.data


def test_register_duplicate_username_case_insensitive(client):
    r = post_form(
        client,
        "/register",
        {"username": "ALICE", "email": "a@x.com", "password": "a-long-passphrase"},
    )
    assert r.status_code == 400
    assert b"not available" in r.data


def test_sql_injection_in_login_is_inert(client):
    r = login(client, "admin' -- ", "x")
    assert r.status_code == 401
    assert b"Invalid username or password" in r.data


def test_login_rejects_oversized_fields(client):
    assert login(client, "a" * 100, "x").status_code == 401


def test_unknown_user_and_wrong_password_look_identical(client):
    r1 = login(client, "nobody_here", "whatever-pass")
    r2 = login(client, "alice", "wrong-password!")
    assert r1.status_code == r2.status_code == 401
    assert r1.data.replace(b"nobody_here", b"").count(b"Invalid") == r2.data.count(b"Invalid")


def test_lockout_after_five_failures(client):
    for _ in range(5):
        assert login(client, "bob", "nope-nope-nope").status_code == 401
    # Even the correct password is refused while locked.
    assert login(client, "bob", "sunshine1").status_code == 429


def test_login_regenerates_session(client):
    client.get("/login")
    with client.session_transaction() as s:
        s["planted"] = "attacker-value"
    login(client)
    with client.session_transaction() as s:
        assert "planted" not in s
        assert set(s.keys()) >= {"user_id"}


def test_open_redirect_blocked_but_local_next_allowed(client):
    token = csrf_from(client, "/login")
    r = client.post(
        "/login?next=https://evil.example",
        data={"username": "alice", "password": "alice-garden-77", "csrf_token": token},
    )
    assert r.headers["Location"] == "/notes"
    client.post("/logout", data={"csrf_token": csrf_from(client, "/notes")})
    token = csrf_from(client, "/login")
    r = client.post(
        "/login?next=/notes/1",
        data={"username": "alice", "password": "alice-garden-77", "csrf_token": token},
    )
    assert r.headers["Location"] == "/notes/1"


def test_csrf_token_required(client):
    r = client.post("/login", data={"username": "alice", "password": "alice-garden-77"})
    assert r.status_code == 400
    assert b"form expired" in r.data


def test_logout_requires_post_with_csrf(alice):
    assert alice.get("/logout").status_code == 405
    r = alice.post("/logout", data={"csrf_token": csrf_from(alice, "/notes")})
    assert r.status_code == 302
    assert alice.get("/notes").status_code == 401


def test_admin_requires_admin_role(client):
    assert client.get("/admin").status_code == 403
    login(client)
    assert client.get("/admin").status_code == 403


def test_admin_page_never_shows_hashes(client):
    login(client, "admin", "Adm1n-NoteVault-2026!")
    r = client.get("/admin")
    assert r.status_code == 200
    assert b"alice@notevault.test" in r.data
    assert b"argon2" not in r.data


def test_forged_cookie_with_guessed_key_is_rejected(client):
    fake = Flask("forger")
    fake.secret_key = "notevault-dev-key"
    cookie = (
        SecureCookieSessionInterface()
        .get_signing_serializer(fake)
        .dumps({"user_id": 1, "role": "admin"})
    )
    client.set_cookie("session", cookie)
    assert client.get("/admin").status_code == 403


def test_role_in_cookie_is_ignored(client, app):
    """Even a validly signed cookie can't grant admin: role comes from the DB."""
    login(client)
    with client.session_transaction() as s:
        s["role"] = "admin"
    assert client.get("/admin").status_code == 403


def test_session_for_deleted_user_is_cleared(client, app):
    login(client)
    db_exec(app, "DELETE FROM users WHERE username='alice'")
    assert client.get("/notes").status_code == 401


def test_secret_key_is_random_not_default(app):
    assert app.config["SECRET_KEY"] != "notevault-dev-key"
    assert (
        re.fullmatch(r"[0-9a-f]{64}", app.config["SECRET_KEY"])
        or len(app.config["SECRET_KEY"]) >= 32
    )


def test_secret_key_from_environment(tmp_path, monkeypatch):
    from secure.app import create_app

    monkeypatch.setenv("NOTEVAULT_SECRET_KEY", "k" * 40)
    assert create_app(str(tmp_path / "e.db")).config["SECRET_KEY"] == "k" * 40


def test_https_flag_sets_secure_cookie(tmp_path, monkeypatch):
    from secure.app import create_app

    monkeypatch.setenv("NOTEVAULT_HTTPS", "1")
    assert create_app(str(tmp_path / "h.db")).config["SESSION_COOKIE_SECURE"] is True


def test_secret_key_file_created_with_private_permissions(tmp_path, monkeypatch):
    import os
    import stat

    from secure.app import _load_secret_key

    monkeypatch.delenv("NOTEVAULT_SECRET_KEY", raising=False)
    key = _load_secret_key(str(tmp_path / "inst"))
    path = tmp_path / "inst" / "secret_key"
    assert len(key) == 64
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert _load_secret_key(str(tmp_path / "inst")) == key  # stable across restarts


def test_console_mail_sink_logs(caplog):
    from secure.app import _console_mail

    _console_mail("a@b.com", "subj", "body")
    assert "a@b.com" in caplog.text

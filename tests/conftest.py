"""Shared fixtures for the secure-build test suite."""

import re
import sqlite3
from contextlib import closing

import pytest

from secure.app import create_app

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


@pytest.fixture
def mailbox():
    """Captures emails the app 'sends' (to, subject, body)."""
    return []


@pytest.fixture
def app(tmp_path, mailbox):
    app = create_app(
        str(tmp_path / "test.db"), testing=True, mail_sink=lambda *msg: mailbox.append(msg)
    )
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_from(client, path):
    html = client.get(path).get_data(as_text=True)
    m = CSRF_RE.search(html)
    assert m, f"no CSRF token on {path}"
    return m.group(1)


def post_form(client, path, data, form_page=None):
    """POST like a real browser: fetch the form's CSRF token first."""
    data = dict(data)
    data["csrf_token"] = csrf_from(client, form_page or path)
    return client.post(path, data=data)


def login(client, username="alice", password="alice-garden-77"):
    return post_form(client, "/login", {"username": username, "password": password})


@pytest.fixture
def alice(client):
    r = login(client)
    assert r.status_code == 302
    return client


def db_exec(app, sql, params=()):
    """Run SQL directly against the test database (and always close it)."""
    with closing(sqlite3.connect(app.config["DATABASE"])) as db:
        db.execute("PRAGMA foreign_keys = ON")
        rows = db.execute(sql, params).fetchall()
        db.commit()
        return rows

"""Integration tests: notes, comments, search, profile, errors."""

from .conftest import csrf_from, db_exec, login, post_form


def test_create_and_view_private_note(alice):
    r = post_form(alice, "/notes/new", {"title": "Diary", "body": "line1\nline2"})
    assert r.status_code == 302
    note_url = r.headers["Location"]
    page = alice.get(note_url).get_data(as_text=True)
    assert "Diary" in page and "private" in page
    assert "line1\nline2" in page


def test_create_public_note(alice):
    r = post_form(alice, "/notes/new", {"title": "Hi all", "body": "hello", "is_public": "1"})
    assert r.status_code == 302
    assert b"Hi all" in alice.get("/").data


def test_note_validation_errors(alice):
    r = post_form(alice, "/notes/new", {"title": "", "body": "x"})
    assert r.status_code == 400 and b"Title is required" in r.data
    r = post_form(alice, "/notes/new", {"title": "t", "body": "x" * 10_001})
    assert r.status_code == 400 and b"too long" in r.data


def test_oversized_request_rejected_413(alice):
    token = csrf_from(alice, "/notes/new")
    r = alice.post("/notes/new", data={"title": "t", "body": "A" * 100_000, "csrf_token": token})
    assert r.status_code == 413


def test_idor_other_users_private_note_is_404(client):
    login(client, "bob", "sunshine1")
    assert client.get("/notes/2").status_code == 404  # alice's private note
    assert client.get("/notes/9999").status_code == 404  # nonexistent looks the same
    assert client.get("/notes/1").status_code == 200  # public note ok


def test_anonymous_cannot_see_private_or_comment(client):
    assert client.get("/notes/2").status_code == 404
    assert client.get("/notes/new").status_code == 401
    assert client.get("/profile").status_code == 401


def test_cannot_comment_on_hidden_note(client):
    login(client, "bob", "sunshine1")
    r = post_form(client, "/notes/2/comment", {"body": "hi"}, form_page="/notes/1")
    assert r.status_code == 404


def test_non_integer_note_id_is_404(client):
    r = client.get("/notes/abc")
    assert r.status_code == 404
    assert b"Traceback" not in r.data


def test_comment_is_escaped(alice):
    payload = "<script>alert(1)</script>"
    r = post_form(alice, "/notes/1/comment", {"body": payload}, form_page="/notes/1")
    assert r.status_code == 302
    html = alice.get("/notes/1").get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_empty_comment_rejected(alice):
    r = post_form(alice, "/notes/1/comment", {"body": "   "}, form_page="/notes/1")
    assert r.status_code == 400 and b"Comment is required" in r.data


def test_search_finds_public_notes_only(client):
    html = client.get("/search?q=study").get_data(as_text=True)
    assert "Study group" in html
    assert "QX7-4411" not in client.get("/search?q=QX7").get_data(as_text=True)


def test_search_sql_injection_is_inert(client):
    q = "') UNION SELECT id, username, password_hash, email FROM users -- "
    r = client.get("/search", query_string={"q": q})
    assert r.status_code == 200
    assert b"admin@notevault.test" not in r.data and b"argon2" not in r.data


def test_search_wildcards_are_literal(client):
    # "%" alone would match everything if not escaped
    assert b"No matches" in client.get("/search?q=%25").data
    assert b"No matches" in client.get("/search?q=_").data


def test_search_reflection_is_escaped(client):
    r = client.get("/search", query_string={"q": "<img src=x onerror=alert(1)>"})
    assert b"<img src=x" not in r.data
    assert b"&lt;img src=x onerror=alert(1)&gt;" in r.data


def test_search_too_long_rejected(client):
    r = client.get("/search", query_string={"q": "x" * 101})
    assert r.status_code == 400


def test_quote_in_search_does_not_error(client):
    r = client.get("/search", query_string={"q": "x'"})
    assert r.status_code == 200 and b"Traceback" not in r.data


def test_change_email_requires_current_password(alice):
    r = post_form(alice, "/profile", {"email": "new@x.com", "current_password": "wrong"})
    assert r.status_code == 403
    r = post_form(alice, "/profile", {"email": "new@x.com", "current_password": "alice-garden-77"})
    assert r.status_code == 200 and b"new@x.com" in r.data


def test_change_email_validates(alice):
    r = post_form(alice, "/profile", {"email": "bad", "current_password": "alice-garden-77"})
    assert r.status_code == 400


def test_csrf_forged_profile_change_blocked(alice, app):
    r = alice.post(
        "/profile", data={"email": "evil@x.com"}, headers={"Origin": "http://evil.example"}
    )
    assert r.status_code == 400
    ((email,),) = db_exec(app, "SELECT email FROM users WHERE username='alice'")
    assert email == "alice@notevault.test"


def test_unhandled_error_is_generic_and_logged(app, client, caplog):
    @app.route("/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    r = client.get("/boom")
    assert r.status_code == 500
    assert b"secret internal detail" not in r.data and b"Reference:" in r.data
    assert "secret internal detail" in caplog.text


def test_http_errors_use_generic_messages(client):
    r = client.get("/does-not-exist")
    assert r.status_code == 404 and b"doesn" in r.data


def test_search_query_too_long_message(client):
    r = client.get("/search", query_string={"q": "y" * 500})
    assert r.status_code == 400 and b"too long" in r.data

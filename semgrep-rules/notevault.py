# Test cases for semgrep-rules/notevault.yml. Run with:  semgrep --test semgrep-rules/
# "ruleid:" lines MUST be flagged, "ok:" lines must NOT be flagged.
import random
import secrets
import traceback

from flask import Flask, redirect, render_template, request, session
from flask_wtf.csrf import CSRFProtect


def sql(db, name, uid):
    # ruleid: nv-sql-built-from-strings
    db.execute(f"SELECT * FROM users WHERE username = '{name}'")
    # ruleid: nv-sql-built-from-strings
    db.execute("SELECT * FROM users WHERE id = %s" % uid)
    # ruleid: nv-sql-built-from-strings
    db.execute("SELECT * FROM users WHERE username = '" + name + "'")
    # ruleid: nv-sql-built-from-strings
    db.execute(f"SELECT * FROM users WHERE id = {uid}")
    # ruleid: nv-sql-built-from-strings
    db.execute(f"SELECT * FROM users WHERE id = {uid}")
    # ok: nv-sql-built-from-strings
    db.execute("SELECT * FROM users WHERE username = ?", (name,))
    # ok: nv-sql-built-from-strings
    db.execute("SELECT * FROM notes WHERE title LIKE ?", (f"%{name}%",))


def prng():
    # ruleid: nv-insecure-random
    random.seed(1234)
    # ruleid: nv-insecure-random
    code = random.randint(0, 999999)
    # ok: nv-insecure-random
    token = secrets.token_urlsafe(32)
    return code, token


def secrets_config():
    app = Flask(__name__)
    # ruleid: nv-hardcoded-flask-secret
    app.config["SECRET_KEY"] = "dev"
    # ruleid: nv-hardcoded-flask-secret
    app.secret_key = "changeme"
    # ruleid: nv-hardcoded-flask-secret
    app.config.update(SECRET_KEY="dev", DEBUG=False)
    # ok: nv-hardcoded-flask-secret
    app.config["SECRET_KEY"] = load_secret()
    CSRFProtect(app)
    return app


def no_csrf():
    # ruleid: nv-flask-app-without-csrf
    app = Flask(__name__)
    return app


def with_csrf():
    # ok: nv-flask-app-without-csrf
    app = Flask(__name__)
    CSRFProtect(app)
    return app


def redirects():
    # ruleid: nv-open-redirect
    redirect(request.args.get("next"))
    # ruleid: nv-open-redirect
    redirect(request.args.get("next") or "/")
    # ok: nv-open-redirect
    redirect(safe_redirect_target(request.args.get("next")))
    # ok: nv-open-redirect
    redirect("/notes")


def roles():
    # ruleid: nv-role-trusted-from-session
    role = session.get("role", "user")
    # ruleid: nv-role-trusted-from-session
    session["role"] = "admin"
    # ok: nv-role-trusted-from-session
    session["user_id"] = 1
    return role


def errors(app):
    @app.errorhandler(Exception)
    def handler(exc):
        # ruleid: nv-traceback-sent-to-client, nv-exception-text-sent-to-client
        return render_template("e.html", message=str(exc), trace=traceback.format_exc())

    @app.errorhandler(Exception)
    def safe_handler(exc):
        app.logger.exception("boom")
        # ok: nv-exception-text-sent-to-client
        return render_template("e.html", message="Something went wrong.")

    # ruleid: nv-traceback-sent-to-client
    app.run(debug=True)


def passwords(db, u, p, h):
    # ruleid: nv-plaintext-password-column
    db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (u, p))
    # ruleid: nv-plaintext-password-column
    db.execute("SELECT * FROM users WHERE username = ? AND password = ?", (u, p))
    # ok: nv-plaintext-password-column
    db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (u, h))


def idor(db, note_id, uid):
    # ruleid: nv-object-lookup-without-owner-check
    db.execute("SELECT n.* FROM notes n WHERE n.id = ?", (note_id,))
    # ok: nv-object-lookup-without-owner-check
    db.execute("SELECT n.* FROM notes n WHERE n.id = ? AND n.owner_id = ?", (note_id, uid))


def routes(app):
    # ruleid: nv-state-change-via-get
    @app.route("/logout")
    def logout():
        session.clear()

    # ok: nv-state-change-via-get
    @app.route("/notes")
    def notes():
        return "ok"

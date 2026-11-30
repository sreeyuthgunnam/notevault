"""NoteVault -- SECURE version.

Same features as vulnerable/app.py, rebuilt with secure programming practices.
Comments tagged ``[Fn]`` correspond to vulnerability ``[Vn]`` in the vulnerable
build and to docs/vulnerabilities.md.
"""

import logging
import os
import secrets
import sqlite3
import time

from flask import (
    Flask,
    abort,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException

from . import security
from .validators import (
    ValidationError,
    safe_redirect_target,
    validate_body,
    validate_comment,
    validate_email,
    validate_password,
    validate_query,
    validate_reset_token,
    validate_title,
    validate_username,
)

HERE = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("notevault.secure")

# Same seed accounts as the vulnerable build, but stored as Argon2id hashes.
SEED_USERS = [
    ("admin", "admin@notevault.test", "Adm1n-NoteVault-2026!", "admin"),
    ("alice", "alice@notevault.test", "alice-garden-77", "user"),
    ("bob", "bob@notevault.test", "sunshine1", "user"),
]
SEED_NOTES = [
    ("alice", "Welcome to NoteVault", "Share notes with the class. Be kind!", 1),
    ("alice", "Private: travel plans", "Flight confirmation code QX7-4411. Do not share.", 0),
    ("bob", "Study group", "Meeting in the library at 6pm on Thursday.", 1),
    ("admin", "Admin: server notes", "Backup password rotation is due on Friday.", 0),
]

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _load_secret_key(instance_dir):
    """[F7] Secret key comes from the environment, or a random per-install file.

    Never hard-coded, never committed. The file is created with 0600 permissions.
    """
    env_key = os.environ.get("NOTEVAULT_SECRET_KEY")
    if env_key:
        return env_key
    os.makedirs(instance_dir, exist_ok=True)
    path = os.path.join(instance_dir, "secret_key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def _console_mail(to, subject, body):
    """Development mail sink: prints the message to the server console."""
    log.warning("[dev mail] to=%s subject=%s\n%s", to, subject, body)


def create_app(db_path=None, *, testing=False, mail_sink=None):
    app = Flask(__name__, static_folder=os.path.join(HERE, "..", "static"))
    instance_dir = os.path.join(HERE, "instance")
    app.config.update(
        SECRET_KEY=_load_secret_key(instance_dir),
        DATABASE=db_path or os.path.join(instance_dir, "secure.db"),
        VARIANT="secure",
        TESTING=testing,
        # Session cookie hardening.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("NOTEVAULT_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=30 * 60,
        # [F12] Reject oversized request bodies before they reach our code.
        MAX_CONTENT_LENGTH=64 * 1024,
        WTF_CSRF_TIME_LIMIT=None,  # token lives as long as the session
        # Links in emails are built from this fixed origin, never from the
        # request's Host header (prevents password-reset poisoning).
        PUBLIC_BASE_URL=os.environ.get("NOTEVAULT_BASE_URL", "http://127.0.0.1:5002"),
    )
    app.mail_sink = mail_sink or _console_mail
    app.throttle = security.LoginThrottle()

    # [F5] CSRF tokens required on every state-changing request.
    CSRFProtect(app)

    # ------------------------------------------------------------------ db --
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def init_db():
        os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
        db = sqlite3.connect(app.config["DATABASE"])
        with open(os.path.join(HERE, "schema.sql"), encoding="utf-8") as f:
            db.executescript(f.read())
        for username, email, password, role in SEED_USERS:
            db.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (username, email, security.hash_password(password), role),
            )
        for owner, title, body, is_public in SEED_NOTES:
            db.execute(
                "INSERT INTO notes (owner_id, title, body, is_public) "
                "SELECT id, ?, ?, ? FROM users WHERE username = ?",
                (title, body, is_public, owner),
            )
        db.commit()
        db.close()

    app.init_db = init_db
    if not os.path.exists(app.config["DATABASE"]):
        init_db()

    # ------------------------------------------------------------- helpers --
    def current_user():
        """[F7] Only the user id lives in the signed session; the role is
        always re-read from the database, never trusted from the client."""
        if "user" in g:
            return g.user
        g.user = None
        user_id = session.get("user_id")
        if isinstance(user_id, int):
            row = (
                get_db()
                .execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,))
                .fetchone()
            )
            if row is None:
                session.clear()
            else:
                g.user = row
        return g.user

    def login_required():
        if current_user() is None:
            abort(401)

    @app.context_processor
    def inject_globals():
        return {"user": current_user(), "variant": app.config["VARIANT"]}

    @app.after_request
    def security_headers(resp):
        # [F3]/[F4] Defense in depth against XSS, clickjacking, MIME sniffing.
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------ error handling --
    # [F10] Fail closed with generic messages; details go to the server log only.
    @app.errorhandler(CSRFError)
    def csrf_error(_exc):
        log.info("csrf_rejected path=%s", request.path)
        return render_template(
            "error.html", code=400, message="Your form expired. Please try again."
        ), 400

    @app.errorhandler(HTTPException)
    def http_error(exc):
        messages = {
            401: "Please log in to continue.",
            403: "You don't have access to that page.",
            404: "That page doesn't exist.",
            413: "That submission is too large.",
            429: "Too many attempts. Please wait and try again.",
        }
        msg = messages.get(exc.code, "The request could not be completed.")
        return render_template("error.html", code=exc.code, message=msg), exc.code

    @app.errorhandler(Exception)
    def unhandled_error(_exc):
        incident = secrets.token_hex(4)
        log.exception("unhandled_error incident=%s path=%s", incident, request.path)
        return render_template(
            "error.html",
            code=500,
            message=f"Something went wrong. Reference: {incident}",
        ), 500

    def form_error(template, error, status=400, **ctx):
        return render_template(template, error=error, **ctx), status

    # -------------------------------------------------------------- routes --
    @app.route("/health")
    def health():
        return {"status": "ok", "variant": app.config["VARIANT"]}

    @app.route("/")
    def index():
        notes = (
            get_db()
            .execute(
                "SELECT n.id, n.title, u.username, "
                "(SELECT COUNT(*) FROM comments c WHERE c.note_id = n.id) AS comments "
                "FROM notes n JOIN users u ON u.id = n.owner_id "
                "WHERE n.is_public = 1 ORDER BY n.id DESC"
            )
            .fetchall()
        )
        return render_template("index.html", notes=notes)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            try:
                username = validate_username(request.form.get("username"))
                email = validate_email(request.form.get("email"))
                password = validate_password(request.form.get("password"), username=username)
            except ValidationError as e:
                return form_error("register.html", str(e))
            db = get_db()
            try:
                # [F1] Parameterized query: data never becomes SQL code.
                db.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, security.hash_password(password)),  # [F11]
                )
                db.commit()
            except sqlite3.IntegrityError:
                return form_error("register.html", "That username is not available.")
            log.info("user_registered username=%s", username)
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if not isinstance(username, str) or len(username) > 64 or len(password) > 256:
                return form_error("login.html", "Invalid username or password.", 401)
            key = username.strip().lower()

            # [F14] Lock the account after repeated failures.
            if app.throttle.is_locked(key):
                log.warning("login_locked username=%s", key)
                abort(429)

            # [F1] Parameterized lookup.
            row = (
                get_db()
                .execute(
                    "SELECT id, password_hash FROM users WHERE username = ?",
                    (username.strip(),),
                )
                .fetchone()
            )
            if row is None:
                security.burn_password_check(password)  # same timing as a real check
                ok = False
            else:
                ok = security.verify_password(row["password_hash"], password)

            if not ok:
                app.throttle.record_failure(key)
                log.info("login_failed username=%s", key)
                return form_error("login.html", "Invalid username or password.", 401)

            app.throttle.reset(key)
            if security.needs_rehash(row["password_hash"]):
                get_db().execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (security.hash_password(password), row["id"]),
                )
                get_db().commit()
            # Prevent session fixation: start a brand new session.
            session.clear()
            session.permanent = True
            session["user_id"] = row["id"]
            log.info("login_ok user_id=%s", row["id"])
            # [F9] Only same-site relative redirects are allowed.
            # Semgrep false positive: the target is sanitized by safe_redirect_target.
            target = safe_redirect_target(request.args.get("next"), url_for("my_notes"))
            return redirect(target)  # nosemgrep: open-redirect
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/notes")
    def my_notes():
        login_required()
        notes = (
            get_db()
            .execute(
                "SELECT id, title, is_public FROM notes WHERE owner_id = ? ORDER BY id DESC",
                (current_user()["id"],),
            )
            .fetchall()
        )
        return render_template("my_notes.html", notes=notes)

    @app.route("/notes/new", methods=["GET", "POST"])
    def new_note():
        login_required()
        if request.method == "POST":
            try:
                title = validate_title(request.form.get("title"))
                body = validate_body(request.form.get("body"))
            except ValidationError as e:
                return form_error("new_note.html", str(e))
            is_public = 1 if request.form.get("is_public") == "1" else 0
            db = get_db()
            cur = db.execute(
                "INSERT INTO notes (owner_id, title, body, is_public) VALUES (?, ?, ?, ?)",
                (current_user()["id"], title, body, is_public),
            )
            db.commit()
            return redirect(url_for("view_note", note_id=cur.lastrowid))
        return render_template("new_note.html")

    def visible_note_or_404(note_id):
        """[F8] Object-level authorization: a note is visible only if it is
        public or owned by the current user. Others get 404 (not 403) so we
        don't even confirm that the note exists."""
        user = current_user()
        note = (
            get_db()
            .execute(
                "SELECT n.*, u.username FROM notes n JOIN users u ON u.id = n.owner_id "
                "WHERE n.id = ? AND (n.is_public = 1 OR n.owner_id = ?)",
                (note_id, user["id"] if user else -1),
            )
            .fetchone()
        )
        if note is None:
            abort(404)
        return note

    def comments_for(note_id):
        return (
            get_db()
            .execute(
                "SELECT c.body, u.username FROM comments c "
                "JOIN users u ON u.id = c.author_id WHERE c.note_id = ? ORDER BY c.id",
                (note_id,),
            )
            .fetchall()
        )

    @app.route("/notes/<int:note_id>")
    def view_note(note_id):
        note = visible_note_or_404(note_id)
        return render_template("note.html", note=note, comments=comments_for(note_id))

    @app.route("/notes/<int:note_id>/comment", methods=["POST"])
    def add_comment(note_id):
        login_required()
        note = visible_note_or_404(note_id)
        try:
            # [F3] Validated here, and auto-escaped by Jinja2 when rendered.
            body = validate_comment(request.form.get("body"))
        except ValidationError as e:
            return form_error("note.html", str(e), note=note, comments=comments_for(note_id))
        db = get_db()
        db.execute(
            "INSERT INTO comments (note_id, author_id, body) VALUES (?, ?, ?)",
            (note_id, current_user()["id"], body),
        )
        db.commit()
        return redirect(url_for("view_note", note_id=note_id))

    @app.route("/search")
    def search():
        try:
            q = validate_query(request.args.get("q"))
        except ValidationError as e:
            return form_error("search.html", str(e), q="", results=[])
        results = []
        if q:
            # [F2] Parameterized LIKE; wildcard characters in the input are escaped.
            like = "%" + q.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
            results = (
                get_db()
                .execute(
                    "SELECT n.id, n.title, n.body, u.username "
                    "FROM notes n JOIN users u ON u.id = n.owner_id "
                    "WHERE n.is_public = 1 AND "
                    "(n.title LIKE ? ESCAPE '\\' OR n.body LIKE ? ESCAPE '\\')",
                    (like, like),
                )
                .fetchall()
            )
        # [F4] q is rendered with autoescaping (no |safe in the template).
        return render_template("search.html", q=q, results=results)

    @app.route("/profile", methods=["GET", "POST"])
    def profile():
        login_required()
        user = current_user()
        if request.method == "POST":
            # [F5] CSRFProtect has already verified the token by this point.
            # Defense in depth: changing the email also requires the password.
            row = (
                get_db()
                .execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],))
                .fetchone()
            )
            if not security.verify_password(
                row["password_hash"], request.form.get("current_password", "")
            ):
                return form_error(
                    "profile.html", "Current password is incorrect.", 403, email=user["email"]
                )
            try:
                email = validate_email(request.form.get("email"))
            except ValidationError as e:
                return form_error("profile.html", str(e), email=user["email"])
            db = get_db()
            db.execute("UPDATE users SET email = ? WHERE id = ?", (email, user["id"]))
            db.commit()
            log.info("email_changed user_id=%s", user["id"])
            return render_template("profile.html", email=email, message="Email updated.")
        return render_template("profile.html", email=user["email"])

    GENERIC_RESET_MSG = (
        "If that account exists, a reset link has been emailed. It expires in 15 minutes."
    )

    @app.route("/reset", methods=["GET", "POST"])
    def reset_request():
        if request.method == "POST":
            username = request.form.get("username", "")
            try:
                username = validate_username(username)
            except ValidationError:
                # [F12] Same answer whether or not the user exists (no enumeration).
                return render_template("reset.html", message=GENERIC_RESET_MSG)
            db = get_db()
            row = db.execute(
                "SELECT id, email FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is not None:
                # [F6] CSPRNG token; only its hash is stored; expires; single use.
                token, token_hash = security.new_reset_token()
                db.execute("DELETE FROM reset_tokens WHERE user_id = ?", (row["id"],))
                db.execute(
                    "INSERT INTO reset_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
                    (row["id"], token_hash, time.time() + security.RESET_TOKEN_TTL_SECONDS),
                )
                db.commit()
                # Found by Semgrep's community rule flask-url-for-external-true:
                # url_for(_external=True) trusts the Host header, so an attacker
                # could make the emailed link point at their own server.
                link = app.config["PUBLIC_BASE_URL"].rstrip("/") + url_for(
                    "reset_confirm", token=token
                )
                app.mail_sink(
                    row["email"],
                    "Reset your NoteVault password",
                    f"Use this link within 15 minutes:\n{link}",
                )
                log.info("reset_requested user_id=%s", row["id"])
            return render_template("reset.html", message=GENERIC_RESET_MSG)
        return render_template("reset.html")

    @app.route("/reset/confirm", methods=["GET", "POST"])
    def reset_confirm():
        token = request.values.get("token", "")
        if request.method == "POST":
            try:
                token = validate_reset_token(token)
                password = validate_password(request.form.get("password"))
            except ValidationError as e:
                return form_error("reset_confirm.html", str(e), token=token)
            db = get_db()
            # [F6] Atomic check-and-consume: the UPDATE succeeds for exactly one
            # request, so two concurrent requests cannot both use the token
            # (no TOCTOU race).
            row = db.execute(
                "UPDATE reset_tokens SET used_at = ? "
                "WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? "
                "RETURNING user_id",
                (time.time(), security.hash_token(token), time.time()),
            ).fetchone()
            if row is None:
                db.rollback()
                # Bandit B106 false positive: this clears the form field, it is not a password.
                return form_error(
                    "reset_confirm.html",
                    "Invalid or expired reset code.",
                    token="",  # nosec B106
                )
            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (security.hash_password(password), row["user_id"]),
            )
            db.execute("DELETE FROM reset_tokens WHERE user_id = ?", (row["user_id"],))
            db.commit()
            owner = db.execute(
                "SELECT username FROM users WHERE id = ?", (row["user_id"],)
            ).fetchone()
            app.throttle.reset(owner["username"].lower())
            # Semgrep false positive: only the user id is logged, never a secret.
            log.info("password_reset user_id=%s", row["user_id"])  # nosemgrep
            return render_template(
                "reset_confirm.html", message="Password changed. You can log in now."
            )
        return render_template("reset_confirm.html", token=token)

    @app.route("/admin")
    def admin():
        user = current_user()
        # [F7] Role comes from the database, not from the cookie.
        if user is None or user["role"] != "admin":
            abort(403)
        # [F11] Password hashes are never displayed.
        users = get_db().execute("SELECT id, username, email, role FROM users").fetchall()
        return render_template("admin.html", users=users)

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    create_app().run(host="127.0.0.1", port=5002)

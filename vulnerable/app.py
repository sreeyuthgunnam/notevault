"""NoteVault -- VULNERABLE version.

!!! This application is intentionally insecure. It exists only to be attacked
!!! in a classroom setting. Never deploy it or expose it to a network.

Every deliberate flaw is tagged with an ID like ``[V3]`` that matches the
vulnerability catalogue in docs/vulnerabilities.md and the fix in secure/app.py.
"""

import os
import random
import sqlite3
import time
import traceback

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

HERE = os.path.dirname(os.path.abspath(__file__))

# Seed accounts shared by both versions so the exploit suite can compare them.
SEED_USERS = [
    # username, email, password, role
    ("admin", "admin@notevault.test", "Adm1n-NoteVault-2026!", "admin"),
    ("alice", "alice@notevault.test", "alice-garden-77", "user"),
    ("bob", "bob@notevault.test", "sunshine1", "user"),
]
SEED_NOTES = [
    # owner, title, body, is_public
    ("alice", "Welcome to NoteVault", "Share notes with the class. Be kind!", 1),
    ("alice", "Private: travel plans", "Flight confirmation code QX7-4411. Do not share.", 0),
    ("bob", "Study group", "Meeting in the library at 6pm on Thursday.", 1),
    ("admin", "Admin: server notes", "Backup password rotation is due on Friday.", 0),
]


def create_app(db_path=None):
    app = Flask(__name__, static_folder=os.path.join(HERE, "..", "static"))
    # [V7] Hard-coded, guessable secret key -> anyone can forge session cookies.
    app.config["SECRET_KEY"] = "notevault-dev-key"
    app.config["DATABASE"] = db_path or os.path.join(HERE, "instance", "vulnerable.db")
    app.config["VARIANT"] = "vulnerable"

    # ------------------------------------------------------------------ db --
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    def run_query(sql, fetch="all"):
        """Execute raw SQL. Remembers the last query for the 'debug' error page."""
        g.last_sql = sql
        cur = get_db().execute(sql)
        if fetch == "one":
            return cur.fetchone()
        if fetch == "none":
            get_db().commit()
            return cur
        return cur.fetchall()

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
            # [V11] Passwords stored in plaintext.
            db.execute(
                "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
                (username, email, password, role),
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
        if "user_id" not in session:
            return None
        # [V7] Identity *and role* are trusted straight from the session cookie.
        return {
            "id": session["user_id"],
            "username": session.get("username"),
            "role": session.get("role", "user"),
        }

    @app.context_processor
    def inject_globals():
        return {"user": current_user(), "variant": app.config["VARIANT"]}

    def login_required():
        if current_user() is None:
            abort(401)

    # [V10] Verbose error handler leaks stack traces and SQL to the client.
    @app.errorhandler(Exception)
    def debug_error(exc):
        code = getattr(exc, "code", 500)
        if isinstance(code, int) and code < 500:
            return render_template("error.html", code=code, message=str(exc)), code
        return (
            render_template(
                "error.html",
                code=500,
                message=f"{type(exc).__name__}: {exc}",
                sql=g.get("last_sql"),
                trace=traceback.format_exc(),
            ),
            500,
        )

    # -------------------------------------------------------------- routes --
    @app.route("/health")
    def health():
        return {"status": "ok", "variant": app.config["VARIANT"]}

    @app.route("/")
    def index():
        notes = run_query(
            "SELECT n.id, n.title, u.username, "
            "(SELECT COUNT(*) FROM comments c WHERE c.note_id = n.id) AS comments "
            "FROM notes n JOIN users u ON u.id = n.owner_id "
            "WHERE n.is_public = 1 ORDER BY n.id DESC"
        )
        return render_template("index.html", notes=notes)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None
        if request.method == "POST":
            # [V12] No input validation at all: any length, any characters.
            username = request.form.get("username", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            existing = run_query(f"SELECT id FROM users WHERE username = '{username}'", fetch="one")
            if existing:
                error = "That username is taken."
            else:
                run_query(
                    "INSERT INTO users (username, email, password) "
                    f"VALUES ('{username}', '{email}', '{password}')",
                    fetch="none",
                )
                return redirect(url_for("login"))
        return render_template("register.html", error=error)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # [V1] SQL injection: user input concatenated into the query.
            # [V14] No rate limiting -> unlimited password guessing.
            row = run_query(
                f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'",
                fetch="one",
            )
            if row:
                session["user_id"] = row["id"]
                session["username"] = row["username"]
                session["role"] = row["role"]
                # [V9] Open redirect: 'next' is followed blindly.
                return redirect(request.args.get("next") or url_for("my_notes"))
            error = "Invalid username or password."
        return render_template("login.html", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/notes")
    def my_notes():
        login_required()
        notes = run_query(
            "SELECT id, title, is_public FROM notes "
            f"WHERE owner_id = {current_user()['id']} ORDER BY id DESC"
        )
        return render_template("my_notes.html", notes=notes)

    @app.route("/notes/new", methods=["GET", "POST"])
    def new_note():
        login_required()
        if request.method == "POST":
            title = request.form.get("title", "")
            body = request.form.get("body", "")
            is_public = 1 if request.form.get("is_public") else 0
            # [V12] No length limits; [V1] concatenated SQL again.
            title_sql = title.replace("'", "''")
            body_sql = body.replace("'", "''")
            cur = run_query(
                "INSERT INTO notes (owner_id, title, body, is_public) VALUES "
                f"({current_user()['id']}, '{title_sql}', '{body_sql}', {is_public})",
                fetch="none",
            )
            return redirect(url_for("view_note", note_id=cur.lastrowid))
        return render_template("new_note.html")

    @app.route("/notes/<note_id>")
    def view_note(note_id):
        # [V8] IDOR: no ownership / visibility check on private notes.
        note = run_query(
            "SELECT n.*, u.username FROM notes n JOIN users u ON u.id = n.owner_id "
            f"WHERE n.id = {note_id}",
            fetch="one",
        )
        if note is None:
            abort(404)
        comments = run_query(
            "SELECT c.body, u.username FROM comments c "
            "JOIN users u ON u.id = c.author_id "
            f"WHERE c.note_id = {note_id} ORDER BY c.id"
        )
        return render_template("note.html", note=note, comments=comments)

    @app.route("/notes/<note_id>/comment", methods=["POST"])
    def add_comment(note_id):
        login_required()
        # [V3] Stored XSS: comment saved raw and later rendered with |safe.
        body = request.form.get("body", "").replace("'", "''")
        run_query(
            "INSERT INTO comments (note_id, author_id, body) VALUES "
            f"({note_id}, {current_user()['id']}, '{body}')",
            fetch="none",
        )
        return redirect(url_for("view_note", note_id=note_id))

    @app.route("/search")
    def search():
        q = request.args.get("q", "")
        results = []
        if q:
            # [V2] UNION-based SQL injection in the search box.
            results = run_query(
                "SELECT n.id, n.title, n.body, u.username "
                "FROM notes n JOIN users u ON u.id = n.owner_id "
                f"WHERE n.is_public = 1 AND (n.title LIKE '%{q}%' OR n.body LIKE '%{q}%')"
            )
        # [V4] Reflected XSS: q is echoed back with |safe in the template.
        return render_template("search.html", q=q, results=results)

    @app.route("/profile", methods=["GET", "POST"])
    def profile():
        login_required()
        message = None
        if request.method == "POST":
            # [V5] CSRF: state-changing POST with no anti-CSRF token.
            email = request.form.get("email", "")
            run_query(
                f"UPDATE users SET email = '{email}' WHERE id = {current_user()['id']}",
                fetch="none",
            )
            message = "Email updated."
        row = run_query(f"SELECT email FROM users WHERE id = {current_user()['id']}", fetch="one")
        return render_template("profile.html", email=row["email"], message=message)

    @app.route("/reset", methods=["GET", "POST"])
    def reset_request():
        message = None
        if request.method == "POST":
            username = request.form.get("username", "")
            row = run_query(f"SELECT id FROM users WHERE username = '{username}'", fetch="one")
            if row is None:
                # [V12] User enumeration: different answer for unknown users.
                message = "No such user."
            else:
                # [V6] Predictable token: non-crypto PRNG seeded with the clock.
                random.seed(int(time.time()))
                token = f"{random.randint(0, 999999):06d}"
                run_query(
                    f"INSERT INTO reset_tokens (user_id, token) VALUES ({row['id']}, '{token}')",
                    fetch="none",
                )
                # "Email" the token (printed to the server console for the demo).
                app.logger.warning("[mail to %s] reset code: %s", username, token)
                message = "A 6-digit reset code has been emailed to you."
        return render_template("reset.html", message=message)

    @app.route("/reset/confirm", methods=["GET", "POST"])
    def reset_confirm():
        message = None
        if request.method == "POST":
            username = request.form.get("username", "")
            token = request.form.get("token", "")
            new_password = request.form.get("password", "")
            # [V6] Token never expires, is never invalidated, unlimited attempts.
            row = run_query(
                "SELECT u.id FROM users u JOIN reset_tokens t ON t.user_id = u.id "
                f"WHERE u.username = '{username}' AND t.token = '{token}'",
                fetch="one",
            )
            if row:
                run_query(
                    f"UPDATE users SET password = '{new_password}' WHERE id = {row['id']}",
                    fetch="none",
                )
                message = "Password changed. You can log in now."
            else:
                message = "Invalid code."
        return render_template("reset_confirm.html", message=message)

    @app.route("/admin")
    def admin():
        # [V7] Role check trusts the (forgeable) session cookie.
        user = current_user()
        if user is None or user["role"] != "admin":
            abort(403)
        users = run_query("SELECT id, username, email, password, role FROM users")
        return render_template("admin.html", users=users)

    return app


if __name__ == "__main__":
    # Bound to localhost only. Never expose the vulnerable app.
    create_app().run(host="127.0.0.1", port=5001)

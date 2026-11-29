"""Secure Document Management System (SDMS) - Flask application factory."""
import hmac
import os

from flask import Flask, abort, g, render_template, request

from . import audit, db
from .sessions import SessionStore
from .util import human_size

COOKIE_NAME = "sdms_sid"
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))


def _load_or_create_secret(path, nbytes=32):
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(os.urandom(nbytes))
    with open(path, "rb") as f:
        return f.read()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATA_DIR=os.environ.get("SDMS_DATA_DIR", os.path.join(BASE_DIR, "instance")),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        SESSION_IDLE_TIMEOUT=15 * 60,
        SESSION_ABSOLUTE_TIMEOUT=8 * 3600,
        COOKIE_SECURE=os.environ.get("SDMS_COOKIE_SECURE", "0") == "1",
        KDF_N=2 ** 15,
        RSA_BITS=3072,
        PASSWORD_MIN_LENGTH=12,
        MAX_FAILED_LOGINS=5,
        LOCKOUT_MINUTES=15,
    )
    if test_config:
        app.config.update(test_config)
    data = app.config["DATA_DIR"]
    app.config.setdefault("DATABASE", os.path.join(data, "db", "sdms.sqlite3"))
    app.config.setdefault("STORAGE_DIR", os.path.join(data, "storage"))
    app.config.setdefault("SECRETS_DIR", os.path.join(data, "secrets"))
    for d in (os.path.dirname(app.config["DATABASE"]), app.config["STORAGE_DIR"], app.config["SECRETS_DIR"]):
        os.makedirs(d, exist_ok=True)

    db.init_db(app.config["DATABASE"])
    app.extensions["sdms_audit_key"] = _load_or_create_secret(
        os.path.join(app.config["SECRETS_DIR"], "audit_hmac.key"))
    app.extensions["sdms_sessions"] = SessionStore(app.config["SESSION_IDLE_TIMEOUT"],
                                                   app.config["SESSION_ABSOLUTE_TIMEOUT"])
    app.teardown_appcontext(db.close_db)

    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .documents import bp as docs_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def load_session():
        g.user = None
        g.set_cookie = False
        if request.endpoint == "static":
            return
        store = app.extensions["sdms_sessions"]
        sess = store.get(request.cookies.get(COOKIE_NAME))
        if sess is None:
            sess = store.create()
            g.set_cookie = True
        g.session = sess
        if sess.user_id:
            user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (sess.user_id,)).fetchone()
            if user is None or not user["is_active"]:
                # Account disabled/removed since login: kill the session immediately.
                store.destroy(sess.sid)
                g.session = store.create()
                g.set_cookie = True
            else:
                g.user = user
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            if not hmac.compare_digest(token, g.session.csrf):
                audit.log("csrf_failure", "denied", "endpoint", request.endpoint)
                abort(400)

    @app.after_request
    def security_headers(resp):
        if g.get("set_cookie"):
            resp.set_cookie(COOKIE_NAME, g.session.sid, httponly=True, samesite="Strict",
                            secure=app.config["COOKIE_SECURE"], path="/")
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        if app.config["COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    def flash(message, category="info"):
        g.session.flashes.append((category, message))

    def pop_flashes():
        items, g.session.flashes = g.session.flashes, []
        return items

    app.jinja_env.globals.update(
        csrf_token=lambda: g.session.csrf, pop_flashes=pop_flashes, human_size=human_size)
    app.extensions["sdms_flash"] = flash

    for code, title in ((400, "Bad request"), (403, "Access denied"), (404, "Not found"),
                        (413, "File too large"), (429, "Too many requests")):
        def handler(_e, code=code, title=title):
            return render_template("error.html", code=code, title=title), code
        app.register_error_handler(code, handler)

    return app


def flash(message, category="info"):
    from flask import current_app
    current_app.extensions["sdms_flash"](message, category)

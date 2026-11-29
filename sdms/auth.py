"""Identity management and authentication."""
import re
import threading
import time
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from . import audit, crypto, flash, keyring
from .authz import login_required
from .db import get_db
from .util import new_id, now, now_iso

bp = Blueprint("auth", __name__)

# Argon2id, RFC 9106 "second recommended" profile: t=3, m=64 MiB, p=4.
ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)
_DUMMY_HASH = ph.hash("dummy-password-for-timing-equalisation")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

# Per-IP throttle (in addition to per-account lockout) to slow password spraying.
_ip_failures = {}
_ip_lock = threading.Lock()
IP_WINDOW, IP_MAX_FAILURES = 15 * 60, 20


def _ip_blocked(ip):
    with _ip_lock:
        t = time.time()
        hits = [x for x in _ip_failures.get(ip, []) if t - x < IP_WINDOW]
        _ip_failures[ip] = hits
        return len(hits) >= IP_MAX_FAILURES


def _ip_fail(ip):
    with _ip_lock:
        _ip_failures.setdefault(ip, []).append(time.time())


def password_problems(password, username):
    problems = []
    if len(password) < current_app.config["PASSWORD_MIN_LENGTH"]:
        problems.append(f"at least {current_app.config['PASSWORD_MIN_LENGTH']} characters")
    if len(password) > 256:
        problems.append("at most 256 characters")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if len(set(password)) < 5:
        problems.append("too repetitive")
    return problems


def _store():
    return current_app.extensions["sdms_sessions"]


def start_session(user, keys):
    """Issue a NEW session id at privilege change (prevents session fixation)."""
    _store().destroy(g.session.sid)
    g.session = _store().create(user["id"], keys)
    g.set_cookie = True
    g.user = user


def _register_failure(db, user, reason):
    attempts = user["failed_attempts"] + 1
    locked_until = None
    if attempts >= current_app.config["MAX_FAILED_LOGINS"]:
        locked_until = (now() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])).isoformat()
        attempts = 0
    db.execute("UPDATE users SET failed_attempts = ?, locked_until = COALESCE(?, locked_until) WHERE id = ?",
               (attempts, locked_until, user["id"]))
    db.commit()
    audit.log("login_failure", "failure", "user", user["id"], {"reason": reason}, actor=user)
    if locked_until:
        audit.log("account_locked", "success", "user", user["id"], {"until": locked_until}, actor=user)


# ----------------------------------------------------------------- routes ---
@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3-32 characters: letters, digits, . _ -")
        problems = password_problems(password, username)
        if problems:
            errors.append("Password: " + ", ".join(problems))
        if password != request.form.get("confirm", ""):
            errors.append("Passwords do not match")
        db = get_db()
        if not errors and db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            errors.append("That username is not available")
        if errors:
            return render_template("register.html", errors=errors, username=username), 400
        user_id = create_user(db, username, password, "user")
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        audit.log("register", "success", "user", user_id, actor=user)
        return render_template("recovery_code.html", code=g.pop("new_recovery_code"), username=username)
    return render_template("register.html", errors=[], username="")


def create_user(db, username, password, role):
    user_id = new_id()
    cols, sign_row, code, _keys = keyring.create_user_material(user_id, password)
    ts = now_iso()
    db.execute(
        "INSERT INTO users (id, username, password_hash, role, kdf_salt, umk_wrapped_pw, recovery_salt,"
        " umk_wrapped_rc, enc_key_id, enc_public_key, enc_private_key_enc, sign_key_id, created_at,"
        " password_changed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (user_id, username, ph.hash(password), role, cols["kdf_salt"], cols["umk_wrapped_pw"],
         cols["recovery_salt"], cols["umk_wrapped_rc"], cols["enc_key_id"], cols["enc_public_key"],
         cols["enc_private_key_enc"], cols["sign_key_id"], ts, ts))
    db.execute(
        "INSERT INTO signing_keys (id, user_id, public_key, private_key_enc, created_at) VALUES (?,?,?,?,?)",
        (sign_row["id"], user_id, sign_row["public_key"], sign_row["private_key_enc"], sign_row["created_at"]))
    db.commit()
    g.new_recovery_code = code
    return user_id


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "POST":
        ip = request.remote_addr
        if _ip_blocked(ip):
            audit.log("login_throttled", "denied", "ip", ip)
            abort(429)
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        generic = "Invalid username or password, or the account is locked/disabled."

        if user is None:
            try:   # spend the same time as a real check to avoid username enumeration
                ph.verify(_DUMMY_HASH, password)
            except VerificationError:
                pass
            _ip_fail(ip)
            audit.log("login_failure", "failure", "user", None, {"reason": "unknown_user", "username": username[:32]})
            return render_template("login.html", error=generic, username=username), 401

        if user["locked_until"] and user["locked_until"] > now_iso():
            _ip_fail(ip)
            audit.log("login_failure", "denied", "user", user["id"], {"reason": "locked"}, actor=user)
            return render_template("login.html", error=generic, username=username), 401
        if not user["is_active"]:
            _ip_fail(ip)
            audit.log("login_failure", "denied", "user", user["id"], {"reason": "disabled"}, actor=user)
            return render_template("login.html", error=generic, username=username), 401

        try:
            ph.verify(user["password_hash"], password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            _ip_fail(ip)
            _register_failure(db, user, "bad_password")
            return render_template("login.html", error=generic, username=username), 401

        keys = keyring.unlock_with_password(db, user, password)
        updates = "failed_attempts = 0, locked_until = NULL"
        params = []
        if ph.check_needs_rehash(user["password_hash"]):
            updates += ", password_hash = ?"
            params.append(ph.hash(password))
        db.execute(f"UPDATE users SET {updates} WHERE id = ?", (*params, user["id"]))
        db.commit()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        start_session(user, keys)
        audit.log("login_success", "success", "user", user["id"])
        return redirect(url_for("admin.dashboard" if user["role"] == "admin" else "docs.dashboard"))
    return render_template("login.html", error=None, username="")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit.log("logout", "success", "user", g.user["id"])
    _store().destroy(g.session.sid)
    g.session = _store().create()
    g.set_cookie = True
    g.user = None
    return redirect(url_for("auth.login"))


@bp.route("/recover", methods=["GET", "POST"])
def recover():
    """Forgotten password: the recovery code unwraps the UMK, so the user keeps
    access to all their documents. Without it, the keys are unrecoverable by design."""
    if request.method == "POST":
        ip = request.remote_addr
        if _ip_blocked(ip):
            abort(429)
        username = request.form.get("username", "").strip()
        code = request.form.get("recovery_code", "")
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        generic = "Recovery failed. Check the username and recovery code."
        problems = password_problems(password, username)
        if problems or password != request.form.get("confirm", ""):
            return render_template("recover.html",
                                   error="New password: " + (", ".join(problems) or "passwords do not match")), 400
        if user is None or not user["is_active"] or (user["locked_until"] and user["locked_until"] > now_iso()):
            _ip_fail(ip)
            audit.log("account_recovery", "failure", "user", user["id"] if user else None,
                      {"reason": "unknown_or_unavailable"}, actor=user)
            return render_template("recover.html", error=generic), 401
        try:
            keys = keyring.unlock_with_recovery_code(db, user, code)
        except crypto.IntegrityError:
            _ip_fail(ip)
            _register_failure(db, user, "bad_recovery_code")
            return render_template("recover.html", error=generic), 401

        salt, wrapped = keyring.rewrap_umk_for_password(user["id"], keys["umk"], password)
        new_code, rsalt, rwrapped = keyring.new_recovery_wrap(user["id"], keys["umk"])
        db.execute("UPDATE users SET password_hash = ?, kdf_salt = ?, umk_wrapped_pw = ?, recovery_salt = ?,"
                   " umk_wrapped_rc = ?, failed_attempts = 0, locked_until = NULL, password_changed_at = ?"
                   " WHERE id = ?", (ph.hash(password), salt, wrapped, rsalt, rwrapped, now_iso(), user["id"]))
        db.commit()
        killed = _store().destroy_user(user["id"])
        audit.log("account_recovery", "success", "user", user["id"], {"sessions_terminated": killed}, actor=user)
        return render_template("recovery_code.html", code=new_code, username=username, recovered=True)
    return render_template("recover.html", error=None)


@bp.route("/account")
@login_required
def account():
    db = get_db()
    skey = db.execute("SELECT * FROM signing_keys WHERE id = ?", (g.user["sign_key_id"],)).fetchone()
    return render_template("account.html",
                           enc_fp=crypto.fingerprint(g.user["enc_public_key"]),
                           sign_fp=crypto.fingerprint(skey["public_key"]),
                           sign_created=skey["created_at"],
                           sessions=_store().active_user_sessions(g.user["id"]))


@bp.route("/account/password", methods=["POST"])
@login_required
def change_password():
    db = get_db()
    current = request.form.get("current", "")
    new = request.form.get("password", "")
    try:
        ph.verify(g.user["password_hash"], current)
    except (VerificationError, InvalidHashError):
        audit.log("password_change", "failure", "user", g.user["id"], {"reason": "bad_current_password"})
        flash("Current password is incorrect.", "error")
        return redirect(url_for("auth.account"))
    problems = password_problems(new, g.user["username"])
    if problems or new != request.form.get("confirm", ""):
        flash("New password: " + (", ".join(problems) or "passwords do not match"), "error")
        return redirect(url_for("auth.account"))
    salt, wrapped = keyring.rewrap_umk_for_password(g.user["id"], g.session.keyring["umk"], new)
    db.execute("UPDATE users SET password_hash = ?, kdf_salt = ?, umk_wrapped_pw = ?, password_changed_at = ?"
               " WHERE id = ?", (ph.hash(new), salt, wrapped, now_iso(), g.user["id"]))
    db.commit()
    killed = _store().destroy_user(g.user["id"], except_sid=g.session.sid)
    audit.log("password_change", "success", "user", g.user["id"], {"other_sessions_terminated": killed})
    flash("Password changed. All other sessions were signed out.", "success")
    return redirect(url_for("auth.account"))


@bp.route("/account/rotate-keys", methods=["POST"])
@login_required
def rotate_keys():
    db = get_db()
    count = keyring.rotate_keys(db, g.user, g.session.keyring)
    killed = _store().destroy_user(g.user["id"], except_sid=g.session.sid)
    audit.log("key_rotation", "success", "user", g.user["id"],
              {"document_keys_rewrapped": count, "other_sessions_terminated": killed})
    flash(f"New key pairs generated; {count} document key(s) re-wrapped. Old signing key retired.", "success")
    return redirect(url_for("auth.account"))

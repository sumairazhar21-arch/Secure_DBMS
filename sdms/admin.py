"""Administration. Administrators manage accounts and investigate the audit
trail, but cannot read documents: they hold no document permissions and no
wrapped document keys (least privilege / separation of duties)."""
from datetime import timedelta

from flask import Blueprint, current_app, g, redirect, render_template, request, url_for

from . import audit, docservice, flash
from .authz import role_required
from .db import get_db
from .util import is_uuid, now

bp = Blueprint("admin", __name__, url_prefix="/admin")
admin_only = role_required("admin")


def detect_suspicious(db, hours=24):
    """Simple rule-based monitoring over the audit trail."""
    since = (now() - timedelta(hours=hours)).isoformat()
    alerts = []

    def q(sql, *p):
        return db.execute(sql, (since, *p)).fetchall()

    for r in q("SELECT COALESCE(actor_name, json_extract(details,'$.username'), '?') AS who, ip, COUNT(*) AS n"
               " FROM audit_log WHERE ts >= ? AND action = 'login_failure' GROUP BY who, ip HAVING n >= 3"):
        alerts.append(("high" if r["n"] >= 5 else "medium", "Repeated failed logins",
                       f"{r['n']} failures for '{r['who']}' from {r['ip']}"))
    for r in q("SELECT actor_name, COUNT(*) AS n FROM audit_log WHERE ts >= ? AND action = 'account_locked'"
               " GROUP BY actor_name"):
        alerts.append(("high", "Account lockout", f"'{r['actor_name']}' locked {r['n']} time(s)"))
    for r in q("SELECT actor_name, COUNT(*) AS n, COUNT(DISTINCT target_id) AS t FROM audit_log"
               " WHERE ts >= ? AND action = 'access_denied' GROUP BY actor_name HAVING n >= 3"):
        alerts.append(("high", "Repeated access-denied (possible ID probing / privilege misuse)",
                       f"'{r['actor_name']}' denied {r['n']} times across {r['t']} target(s)"))
    for r in q("SELECT target_id, COUNT(*) AS n FROM audit_log WHERE ts >= ? AND action = 'integrity_failure'"
               " GROUP BY target_id"):
        alerts.append(("critical", "Document integrity failure", f"document {r['target_id']} ({r['n']} event(s))"))
    for r in q("SELECT actor_name, COUNT(*) AS n FROM audit_log WHERE ts >= ? AND action = 'doc_download'"
               " GROUP BY actor_name, substr(ts, 1, 13) HAVING n >= 20"):
        alerts.append(("medium", "Bulk downloading", f"'{r['actor_name']}' downloaded {r['n']} documents in one hour"))
    for r in q("SELECT actor_name, ip, COUNT(*) AS n FROM audit_log WHERE ts >= ? AND action = 'csrf_failure'"
               " GROUP BY actor_name, ip"):
        alerts.append(("medium", "CSRF token failures", f"{r['n']} from {r['ip']} (user {r['actor_name']})"))
    for r in q("SELECT actor_name, COUNT(*) AS n FROM audit_log WHERE ts >= ? AND action = 'login_success'"
               " AND (CAST(substr(ts, 12, 2) AS INTEGER) < 6) GROUP BY actor_name"):
        alerts.append(("low", "Out-of-hours logins (00:00-06:00 UTC)", f"'{r['actor_name']}': {r['n']}"))
    return alerts


@bp.route("/")
@admin_only
def dashboard():
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "documents": db.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
        "shares": db.execute("SELECT COUNT(*) FROM permissions").fetchone()[0],
        "audit": db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0],
    }
    return render_template("admin_dashboard.html", stats=stats, alerts=detect_suspicious(db))


@bp.route("/users")
@admin_only
def users():
    db = get_db()
    rows = db.execute(
        "SELECT u.*, (SELECT COUNT(*) FROM documents d WHERE d.owner_id = u.id) AS docs FROM users u"
        " ORDER BY u.created_at").fetchall()
    store = current_app.extensions["sdms_sessions"]
    sessions = {r["id"]: store.active_user_sessions(r["id"]) for r in rows}
    return render_template("admin_users.html", users=rows, sessions=sessions, now=now().isoformat())


def _target_user(user_id):
    if not is_uuid(user_id):
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


@bp.route("/users/<user_id>/toggle", methods=["POST"])
@admin_only
def toggle_user(user_id):
    u = _target_user(user_id)
    if u is None or u["id"] == g.user["id"]:
        flash("You cannot change that account.", "error")
        return redirect(url_for("admin.users"))
    db = get_db()
    active = 0 if u["is_active"] else 1
    db.execute("UPDATE users SET is_active = ? WHERE id = ?", (active, u["id"]))
    db.commit()
    killed = 0 if active else current_app.extensions["sdms_sessions"].destroy_user(u["id"])
    audit.log("admin_user_enable" if active else "admin_user_disable", "success", "user", u["id"],
              {"username": u["username"], "sessions_terminated": killed})
    flash(f"{u['username']} {'enabled' if active else 'disabled; active sessions terminated'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<user_id>/unlock", methods=["POST"])
@admin_only
def unlock_user(user_id):
    u = _target_user(user_id)
    if u is None:
        return redirect(url_for("admin.users"))
    db = get_db()
    db.execute("UPDATE users SET locked_until = NULL, failed_attempts = 0 WHERE id = ?", (u["id"],))
    db.commit()
    audit.log("admin_user_unlock", "success", "user", u["id"], {"username": u["username"]})
    flash(f"{u['username']} unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@admin_only
def audit_log():
    db = get_db()
    actor = request.args.get("actor", "").strip()
    action = request.args.get("action", "").strip()
    outcome = request.args.get("outcome", "").strip()
    target = request.args.get("target", "").strip()
    sql, params = "SELECT * FROM audit_log WHERE 1=1", []
    if actor:
        sql += " AND actor_name = ?"
        params.append(actor)
    if action:
        sql += " AND action = ?"
        params.append(action)
    if outcome:
        sql += " AND outcome = ?"
        params.append(outcome)
    if target:
        sql += " AND target_id = ?"
        params.append(target)
    rows = db.execute(sql + " ORDER BY seq DESC LIMIT 300", params).fetchall()
    actions = [r[0] for r in db.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    audit.log("admin_audit_view", "success", "audit_log", None,
              {k: v for k, v in (("actor", actor), ("action", action), ("outcome", outcome), ("target", target)) if v}
              or None)
    return render_template("admin_audit.html", rows=rows, actions=actions,
                           f={"actor": actor, "action": action, "outcome": outcome, "target": target})


@bp.route("/audit/verify")
@admin_only
def audit_verify():
    report = audit.verify_chain()
    audit.log("audit_verify", "success" if report["ok"] else "failure", "audit_log", None,
              {"checked": report["checked"], "problems": len(report["problems"])})
    return render_template("admin_audit_verify.html", report=report)


@bp.route("/integrity")
@admin_only
def integrity():
    """Ciphertext-level integrity scan of every document - needs no decryption key."""
    db = get_db()
    results = []
    for d in db.execute("SELECT d.*, u.username AS owner_name FROM documents d JOIN users u ON u.id = d.owner_id"
                        " ORDER BY d.created_at"):
        checks, _ = docservice.check_stored(db, d)
        results.append({"doc": d, "checks": checks, "ok": all(c[1] for c in checks)})
    bad = [r["doc"]["id"] for r in results if not r["ok"]]
    audit.log("integrity_scan", "success" if not bad else "failure", "documents", None,
              {"scanned": len(results), "failed": bad} if bad else {"scanned": len(results)})
    for doc_id in bad:
        audit.log("integrity_failure", "failure", "document", doc_id, {"source": "admin_scan"})
    return render_template("admin_integrity.html", results=results)

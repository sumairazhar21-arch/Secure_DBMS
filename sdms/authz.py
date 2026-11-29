"""Authorization: RBAC for system functions + DAC (owner-granted, per-document
roles) for documents. Every route that touches a document goes through
`authorize_document`, which re-reads the ACL from the database on *every*
request - nothing is cached in the session or trusted from the client.
"""
from functools import wraps

from flask import abort, g, redirect, url_for

from . import audit
from .db import get_db
from .util import is_uuid, now_iso

# System roles (RBAC)
#   admin : manage accounts, view/verify audit trail, run ciphertext integrity scans.
#           Holds NO document permissions and NO document keys (separation of duties).
#   user  : create documents; gets per-document roles below.
#
# Document roles (DAC - granted by the owner, optionally time-limited)
DOCUMENT_POLICY = {
    "read":    {"owner", "editor", "viewer"},
    "verify":  {"owner", "editor", "viewer"},
    "update":  {"owner", "editor"},
    "share":   {"owner"},
    "revoke":  {"owner"},
    "delete":  {"owner"},
    "manage":  {"owner"},      # view the ACL of a document
}


def effective_role(db, user_id, doc):
    """Return 'owner' | 'editor' | 'viewer' | None (expired grants count as None)."""
    if doc["owner_id"] == user_id:
        return "owner"
    p = db.execute("SELECT role, expires_at FROM permissions WHERE doc_id = ? AND user_id = ?",
                   (doc["id"], user_id)).fetchone()
    if p is None:
        return None
    if p["expires_at"] and p["expires_at"] <= now_iso():
        return None
    return p["role"]


def deny(action, target_type=None, target_id=None, **details):
    audit.log("access_denied", "denied", target_type, target_id, dict(details, attempted=action))
    abort(403)


def authorize_document(doc_id, action):
    """Load a document only if g.user may perform `action` on it, else 403.

    Non-existent and forbidden documents produce the *same* response so the
    endpoint cannot be used as an oracle to discover valid document IDs.
    """
    if action not in DOCUMENT_POLICY:
        raise ValueError(action)
    if not is_uuid(doc_id):
        deny(action, "document", str(doc_id)[:64], reason="malformed_id")
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    role = effective_role(db, g.user["id"], doc) if doc else None
    if role not in DOCUMENT_POLICY[action]:
        deny(action, "document", doc_id, reason="not_found" if doc is None else "insufficient_permission",
             role=role)
    return doc, role


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*a, **kw)
    return wrapped


def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] != role:
                deny(f"role:{role}", "endpoint", view.__name__, reason="wrong_system_role",
                     role=g.user["role"])
            return view(*a, **kw)
        return wrapped
    return decorator

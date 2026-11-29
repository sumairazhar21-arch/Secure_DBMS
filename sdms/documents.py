"""Document routes. Each handler calls authorize_document() before doing anything."""
import io

from flask import Blueprint, abort, g, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from . import audit, crypto, docservice, flash
from .authz import authorize_document, role_required
from .db import get_db
from .util import iso_in, now_iso

bp = Blueprint("docs", __name__)
user_only = role_required("user")


def _keys():
    return g.session.keyring


def _meta_or_error(db, doc):
    try:
        return docservice.decrypt_meta(doc, docservice.get_dek(db, doc["id"], g.user["id"], _keys()))
    except (crypto.IntegrityError, docservice.KeyAccessError):
        return None


def _integrity_failure(doc, exc):
    audit.log("integrity_failure", "failure", "document", doc["id"], {"error": str(exc)[:200]})
    return render_template("integrity_error.html", doc=doc, error=str(exc)), 409


@bp.route("/")
def dashboard():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user["role"] == "admin":
        return redirect(url_for("admin.dashboard"))
    db = get_db()
    owned = []
    for d in db.execute("SELECT * FROM documents WHERE owner_id = ? ORDER BY updated_at DESC", (g.user["id"],)):
        shares = db.execute("SELECT COUNT(*) FROM permissions WHERE doc_id = ?", (d["id"],)).fetchone()[0]
        owned.append({"doc": d, "meta": _meta_or_error(db, d), "shares": shares})
    shared = []
    now = now_iso()
    for d in db.execute(
            "SELECT d.*, p.role AS perm_role, p.expires_at, u.username AS owner_name FROM permissions p"
            " JOIN documents d ON d.id = p.doc_id JOIN users u ON u.id = d.owner_id"
            " WHERE p.user_id = ? ORDER BY d.updated_at DESC", (g.user["id"],)):
        expired = bool(d["expires_at"] and d["expires_at"] <= now)
        shared.append({"doc": d, "meta": None if expired else _meta_or_error(db, d), "expired": expired})
    return render_template("dashboard.html", owned=owned, shared=shared)


@bp.route("/documents/upload", methods=["POST"])
@user_only
def upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("docs.dashboard"))
    data = f.read()
    if not data:
        flash("Empty files are not accepted.", "error")
        return redirect(url_for("docs.dashboard"))
    filename = f.filename.replace("\\", "/").rsplit("/", 1)[-1][:200]
    title = (request.form.get("title") or filename).strip()[:200]
    meta = {"filename": filename, "title": title, "mime": (f.mimetype or "application/octet-stream")[:100]}
    doc_id = docservice.create_document(get_db(), g.user, data, meta, _keys())
    audit.log("doc_upload", "success", "document", doc_id, {"bytes": len(data)})
    flash("Document encrypted, signed and stored.", "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>")
@user_only
def detail(doc_id):
    doc, role = authorize_document(doc_id, "read")
    db = get_db()
    meta = _meta_or_error(db, doc)
    owner = db.execute("SELECT username FROM users WHERE id = ?", (doc["owner_id"],)).fetchone()
    signer = db.execute("SELECT username FROM users WHERE id = ?", (doc["signer_id"],)).fetchone()
    perms = []
    if role == "owner":
        perms = db.execute(
            "SELECT p.*, u.username FROM permissions p JOIN users u ON u.id = p.user_id WHERE p.doc_id = ?"
            " ORDER BY u.username", (doc_id,)).fetchall()
    audit.log("doc_view", "success", "document", doc_id, {"role": role})
    return render_template("document.html", doc=doc, meta=meta, role=role, owner=owner["username"],
                           signer=signer["username"], perms=perms, now=now_iso())


@bp.route("/documents/<doc_id>/download")
@user_only
def download(doc_id):
    doc, role = authorize_document(doc_id, "read")
    try:
        meta, plaintext = docservice.open_document(get_db(), doc, g.user["id"], _keys())
    except (crypto.IntegrityError, docservice.KeyAccessError) as exc:
        return _integrity_failure(doc, exc)
    audit.log("doc_download", "success", "document", doc_id, {"role": role, "version": doc["version"]})
    name = secure_filename(meta["filename"]) or "document.bin"
    # Always served as an opaque attachment: an uploaded HTML/SVG file can never
    # execute in the application's origin (stored-XSS defence).
    resp = send_file(io.BytesIO(plaintext), mimetype="application/octet-stream", as_attachment=True,
                     download_name=name, max_age=0)
    resp.headers["Cache-Control"] = "no-store, private"
    return resp


@bp.route("/documents/<doc_id>/verify")
@user_only
def verify(doc_id):
    doc, _role = authorize_document(doc_id, "verify")
    checks = docservice.full_verify(get_db(), doc, g.user["id"], _keys())
    ok = all(c[1] for c in checks)
    audit.log("doc_verify", "success" if ok else "failure", "document", doc_id,
              {"failed": [c[0] for c in checks if not c[1]]} if not ok else None)
    if not ok:
        audit.log("integrity_failure", "failure", "document", doc_id, {"source": "verify"})
    return render_template("verify.html", doc=doc, checks=checks, ok=ok)


@bp.route("/documents/<doc_id>/update", methods=["POST"])
@user_only
def update(doc_id):
    doc, role = authorize_document(doc_id, "update")
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        flash("Choose a non-empty file.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    db = get_db()
    try:
        old_meta, _ = docservice.open_document(db, doc, g.user["id"], _keys())
    except (crypto.IntegrityError, docservice.KeyAccessError) as exc:
        return _integrity_failure(doc, exc)
    meta = {"filename": f.filename.replace("\\", "/").rsplit("/", 1)[-1][:200] or old_meta["filename"],
            "title": old_meta["title"], "mime": (f.mimetype or "application/octet-stream")[:100]}
    try:
        version = docservice.store_new_version(db, doc, data, meta, g.user["id"], _keys())
    except docservice.ConcurrencyError:
        flash("The document was changed by someone else; please retry.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    audit.log("doc_update", "success", "document", doc_id, {"role": role, "new_version": version, "bytes": len(data)})
    flash(f"New version {version} encrypted under a fresh key and signed.", "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@user_only
def share(doc_id):
    doc, _role = authorize_document(doc_id, "share")
    db = get_db()
    username = request.form.get("username", "").strip()
    role = request.form.get("role", "")
    days = request.form.get("days", "").strip()
    if role not in ("viewer", "editor"):
        abort(400)
    expires_at = None
    if days:
        if not days.isdigit() or not 1 <= int(days) <= 365:
            flash("Expiry must be between 1 and 365 days.", "error")
            return redirect(url_for("docs.detail", doc_id=doc_id))
        expires_at = iso_in(days=int(days))
    target = db.execute("SELECT * FROM users WHERE username = ? AND is_active = 1 AND role = 'user'",
                        (username,)).fetchone()
    if target is None or target["id"] == g.user["id"]:
        audit.log("doc_share", "failure", "document", doc_id, {"reason": "invalid_recipient"})
        flash("No such active user (you cannot share with yourself or with administrators).", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    try:
        dek = docservice.get_dek(db, doc_id, g.user["id"], _keys())
    except (crypto.IntegrityError, docservice.KeyAccessError) as exc:
        return _integrity_failure(doc, exc)
    db.execute("INSERT INTO permissions (doc_id, user_id, role, granted_by, granted_at, expires_at)"
               " VALUES (?,?,?,?,?,?) ON CONFLICT(doc_id, user_id) DO UPDATE SET role = excluded.role,"
               " granted_by = excluded.granted_by, granted_at = excluded.granted_at, expires_at = excluded.expires_at",
               (doc_id, target["id"], role, g.user["id"], now_iso(), expires_at))
    db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)"
               " ON CONFLICT(doc_id, user_id) DO UPDATE SET wrapped_dek = excluded.wrapped_dek",
               (doc_id, target["id"], crypto.wrap_key(target["enc_public_key"], dek)))
    db.commit()
    audit.log("doc_share", "success", "document", doc_id,
              {"grantee_id": target["id"], "grantee": target["username"], "role": role, "expires_at": expires_at})
    flash(f"Shared with {target['username']} as {role}" + (f" until {expires_at}" if expires_at else "") + ".",
          "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@user_only
def revoke(doc_id):
    """Revoke = remove ACL entry + destroy the grantee's wrapped key + RE-KEY the
    document (new DEK, new ciphertext) so any key material the revoked user may
    have retained no longer decrypts what is stored."""
    doc, _role = authorize_document(doc_id, "revoke")
    db = get_db()
    target_id = request.form.get("user_id", "")
    perm = db.execute("SELECT p.*, u.username FROM permissions p JOIN users u ON u.id = p.user_id"
                      " WHERE p.doc_id = ? AND p.user_id = ?", (doc_id, target_id)).fetchone()
    if perm is None:
        flash("That user has no permission on this document.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    try:
        meta, plaintext = docservice.open_document(db, doc, g.user["id"], _keys())
    except (crypto.IntegrityError, docservice.KeyAccessError) as exc:
        return _integrity_failure(doc, exc)
    db.execute("DELETE FROM permissions WHERE doc_id = ? AND user_id = ?", (doc_id, target_id))
    db.execute("DELETE FROM document_keys WHERE doc_id = ? AND user_id = ?", (doc_id, target_id))
    # Same transaction as the re-key: if re-encryption fails, the revocation rolls back too.
    version = docservice.store_new_version(
        db, doc, plaintext, {k: meta[k] for k in ("filename", "title", "mime")}, g.user["id"], _keys())
    audit.log("doc_revoke", "success", "document", doc_id,
              {"revoked_user_id": target_id, "revoked_user": perm["username"], "rekeyed_to_version": version})
    flash(f"Access revoked for {perm['username']}; document re-encrypted under a new key (v{version}).", "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@user_only
def delete(doc_id):
    doc, _role = authorize_document(doc_id, "delete")
    docservice.delete_document(get_db(), doc)
    audit.log("doc_delete", "success", "document", doc_id)
    flash("Document deleted: ciphertext overwritten and all wrapped keys destroyed.", "success")
    return redirect(url_for("docs.dashboard"))

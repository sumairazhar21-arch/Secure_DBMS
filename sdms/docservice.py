"""Document protection service: envelope encryption, signing, storage, verification.

Each document *version* gets a fresh random 256-bit data-encryption key (DEK).
  content  -> AES-256-GCM(DEK, aad = doc_id/version/"content") -> storage/<random>.enc
  metadata -> AES-256-GCM(DEK, aad = doc_id/version/"meta")    -> documents.meta_blob
  DEK      -> RSA-OAEP(public key of every authorised user)    -> document_keys
  record   -> Ed25519 signature by the uploading user over
              (doc_id, version, owner, sha256(ciphertext), sha256(meta), signer, key id, time)

Encryption happens on the server *before* anything touches disk; plaintext is
held only in memory for the duration of a request.
"""
import json
import os
import re
import secrets

from flask import current_app

from . import crypto
from .util import new_id, now_iso

_NAME_RE = re.compile(r"^[0-9a-f]{32}$")


class KeyAccessError(Exception):
    """The user holds no wrapped key for the document."""


class ConcurrencyError(Exception):
    pass


# ----------------------------------------------------------------- storage ---
def _path(name):
    if not _NAME_RE.match(name or ""):
        raise ValueError("invalid storage name")
    return os.path.join(current_app.config["STORAGE_DIR"], name + ".enc")


def write_blob(name, data: bytes):
    path = _path(name)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_blob(name):
    try:
        with open(_path(name), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def destroy_blob(name):
    """Best-effort overwrite then unlink. On SSDs / copy-on-write filesystems the
    overwrite is not guaranteed; real protection comes from destroying the
    wrapped DEKs (crypto-shredding)."""
    path = _path(name)
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
        os.remove(path)
    except FileNotFoundError:
        pass


# ------------------------------------------------------------------ crypto ---
def signed_message(doc_id, version, owner_id, ct_sha, meta_sha, signer_id, signing_key_id, signed_at) -> bytes:
    return "|".join(["SDMS-DOC-SIG-v1", doc_id, str(version), owner_id, ct_sha, meta_sha,
                     signer_id, signing_key_id, signed_at]).encode()


def recipients_for(db, doc_id, owner_id):
    rows = db.execute(
        "SELECT id, enc_public_key FROM users WHERE id = ? "
        "OR id IN (SELECT user_id FROM permissions WHERE doc_id = ?)", (owner_id, doc_id)).fetchall()
    return {r["id"]: r["enc_public_key"] for r in rows}


def seal(doc_id, version, owner_id, plaintext: bytes, meta: dict, signer_id, keyring, recipients):
    dek = crypto.random_key()
    meta = dict(meta, size=len(plaintext), sha256=crypto.sha256_hex(plaintext))
    content_blob = crypto.encrypt(dek, plaintext, crypto.aad_content(doc_id, version))
    meta_blob = crypto.encrypt(dek, json.dumps(meta).encode(), crypto.aad_meta(doc_id, version))
    ct_sha, meta_sha = crypto.sha256_hex(content_blob), crypto.sha256_hex(meta_blob)
    signed_at = now_iso()
    signature = crypto.sign(keyring["sign_priv"], signed_message(
        doc_id, version, owner_id, ct_sha, meta_sha, signer_id, keyring["sign_key_id"], signed_at))
    wrapped = {uid: crypto.wrap_key(pub, dek) for uid, pub in recipients.items()}
    return {"content_blob": content_blob, "meta_blob": meta_blob, "ct_sha": ct_sha, "meta_sha": meta_sha,
            "signed_at": signed_at, "signature": signature, "signing_key_id": keyring["sign_key_id"],
            "wrapped": wrapped}


def get_dek(db, doc_id, user_id, keyring):
    row = db.execute("SELECT wrapped_dek FROM document_keys WHERE doc_id = ? AND user_id = ?",
                     (doc_id, user_id)).fetchone()
    if row is None:
        raise KeyAccessError("no wrapped key for this user")
    return crypto.unwrap_key(keyring["enc_priv"], row["wrapped_dek"])


def decrypt_meta(doc, dek):
    return json.loads(crypto.decrypt(dek, doc["meta_blob"], crypto.aad_meta(doc["id"], doc["version"])))


# ------------------------------------------------------------- lifecycle ---
def create_document(db, owner, plaintext, meta, keyring):
    doc_id, version = new_id(), 1
    sealed = seal(doc_id, version, owner["id"], plaintext, meta, owner["id"], keyring,
                  {owner["id"]: owner["enc_public_key"]})
    name = secrets.token_hex(16)
    write_blob(name, sealed["content_blob"])
    ts = now_iso()
    try:
        db.execute(
            "INSERT INTO documents (id, owner_id, version, storage_name, meta_blob, ciphertext_size,"
            " ciphertext_sha256, meta_sha256, signer_id, signing_key_id, signed_at, signature, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (doc_id, owner["id"], version, name, sealed["meta_blob"], len(sealed["content_blob"]),
             sealed["ct_sha"], sealed["meta_sha"], owner["id"], sealed["signing_key_id"], sealed["signed_at"],
             sealed["signature"], ts, ts))
        db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
                   (doc_id, owner["id"], sealed["wrapped"][owner["id"]]))
        db.commit()
    except Exception:
        db.rollback()
        destroy_blob(name)
        raise
    return doc_id


def store_new_version(db, doc, plaintext, meta, signer_id, keyring):
    """Re-encrypt under a brand-new DEK, wrap it for the *current* ACL only,
    re-sign, and atomically swap. Used for edits and for re-keying on revoke."""
    version = doc["version"] + 1
    sealed = seal(doc["id"], version, doc["owner_id"], plaintext, meta, signer_id, keyring,
                  recipients_for(db, doc["id"], doc["owner_id"]))
    name = secrets.token_hex(16)
    write_blob(name, sealed["content_blob"])
    try:
        cur = db.execute(
            "UPDATE documents SET version=?, storage_name=?, meta_blob=?, ciphertext_size=?, ciphertext_sha256=?,"
            " meta_sha256=?, signer_id=?, signing_key_id=?, signed_at=?, signature=?, updated_at=?"
            " WHERE id=? AND version=?",
            (version, name, sealed["meta_blob"], len(sealed["content_blob"]), sealed["ct_sha"], sealed["meta_sha"],
             signer_id, sealed["signing_key_id"], sealed["signed_at"], sealed["signature"], now_iso(),
             doc["id"], doc["version"]))
        if cur.rowcount != 1:
            raise ConcurrencyError("document changed concurrently")
        db.execute("DELETE FROM document_keys WHERE doc_id = ?", (doc["id"],))
        db.executemany("INSERT INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
                       [(doc["id"], uid, w) for uid, w in sealed["wrapped"].items()])
        db.commit()
    except Exception:
        db.rollback()
        destroy_blob(name)
        raise
    destroy_blob(doc["storage_name"])
    return version


def delete_document(db, doc):
    db.execute("DELETE FROM documents WHERE id = ?", (doc["id"],))   # cascades keys + permissions
    db.commit()
    destroy_blob(doc["storage_name"])


# ----------------------------------------------------------- verification ---
def check_stored(db, doc):
    """Integrity checks that need NO decryption key (usable by administrators).
    Returns (checks, blob) where checks = [(label, ok, detail)]."""
    checks = []
    blob = read_blob(doc["storage_name"])
    checks.append(("Encrypted file present in storage", blob is not None,
                   f"{doc['storage_name']}.enc" if blob is not None else "file missing"))
    if blob is not None:
        actual = crypto.sha256_hex(blob)
        checks.append(("Ciphertext SHA-256 matches signed record", actual == doc["ciphertext_sha256"],
                       f"stored {doc['ciphertext_sha256'][:16]}..., actual {actual[:16]}..."))
    meta_actual = crypto.sha256_hex(doc["meta_blob"])
    checks.append(("Encrypted metadata SHA-256 matches signed record", meta_actual == doc["meta_sha256"],
                   f"{meta_actual[:16]}..."))

    key = db.execute("SELECT public_key, user_id FROM signing_keys WHERE id = ?", (doc["signing_key_id"],)).fetchone()
    ok = key is not None and key["user_id"] == doc["signer_id"] and crypto.verify_signature(
        key["public_key"], doc["signature"], signed_message(
            doc["id"], doc["version"], doc["owner_id"], doc["ciphertext_sha256"], doc["meta_sha256"],
            doc["signer_id"], doc["signing_key_id"], doc["signed_at"]))
    detail = f"key {crypto.fingerprint(key['public_key'])}" if key else "signing key not found"
    checks.append(("Ed25519 signature over version record is valid", ok, detail))

    signer_ok = doc["signer_id"] == doc["owner_id"] or db.execute(
        "SELECT 1 FROM permissions WHERE doc_id = ? AND user_id = ?", (doc["id"], doc["signer_id"])).fetchone()
    checks.append(("Signer is the owner or a collaborator", bool(signer_ok), ""))
    return checks, blob


def full_verify(db, doc, user_id, keyring):
    """All checks including authenticated decryption. Never raises."""
    checks, blob = check_stored(db, doc)
    try:
        dek = get_dek(db, doc["id"], user_id, keyring)
        checks.append(("Your wrapped document key unwraps (RSA-OAEP)", True, ""))
    except (KeyAccessError, crypto.IntegrityError) as exc:
        checks.append(("Your wrapped document key unwraps (RSA-OAEP)", False, str(exc)))
        return checks
    try:
        meta = decrypt_meta(doc, dek)
        checks.append(("Metadata decrypts and GCM tag verifies", True, ""))
    except crypto.IntegrityError as exc:
        checks.append(("Metadata decrypts and GCM tag verifies", False, str(exc)))
        return checks
    if blob is None:
        return checks
    try:
        plaintext = crypto.decrypt(dek, blob, crypto.aad_content(doc["id"], doc["version"]))
        checks.append(("Content decrypts and GCM tag verifies", True, ""))
    except crypto.IntegrityError as exc:
        checks.append(("Content decrypts and GCM tag verifies", False, str(exc)))
        return checks
    actual = crypto.sha256_hex(plaintext)
    checks.append(("Plaintext SHA-256 matches signed metadata", actual == meta["sha256"], actual))
    return checks


def open_document(db, doc, user_id, keyring):
    """Return (meta, plaintext) or raise IntegrityError / KeyAccessError."""
    checks, blob = check_stored(db, doc)
    failed = [c for c in checks if not c[1]]
    if failed:
        raise crypto.IntegrityError(failed[0][0] + " - FAILED")
    dek = get_dek(db, doc["id"], user_id, keyring)
    meta = decrypt_meta(doc, dek)
    plaintext = crypto.decrypt(dek, blob, crypto.aad_content(doc["id"], doc["version"]))
    if crypto.sha256_hex(plaintext) != meta["sha256"]:
        raise crypto.IntegrityError("plaintext hash mismatch")
    return meta, plaintext

"""User key hierarchy.

    password ──scrypt──► KEK_pw ─┐
                                 ├─AES-GCM─► UMK (random 256-bit user master key)
    recovery code ─scrypt► KEK_rc┘                │
                                                  ├─AES-GCM─► RSA-3072 private key (unwraps DEKs)
                                                  └─AES-GCM─► Ed25519 private key (signs documents)

Changing a password re-wraps only the UMK; private keys and every document
key stay untouched. The server stores only wrapped material, so a database
dump without a user's password (or recovery code) reveals no private key.
"""
from flask import current_app

from . import crypto
from .util import new_id, now_iso


def _n():
    return current_app.config["KDF_N"]


def create_user_material(user_id: str, password: str):
    """Return (columns-for-users-row, signing_keys-row, recovery_code, keyring)."""
    umk = crypto.random_key()
    recovery_code = crypto.new_recovery_code()
    kdf_salt, rec_salt = crypto.new_salt(), crypto.new_salt()

    enc_key_id, sign_key_id = new_id(), new_id()
    enc_priv = crypto.generate_encryption_keypair(current_app.config["RSA_BITS"])
    sign_priv = crypto.generate_signing_key()

    user_cols = {
        "kdf_salt": kdf_salt,
        "umk_wrapped_pw": crypto.encrypt(crypto.derive_kek(password, kdf_salt, _n()), umk, crypto.aad_umk(user_id, "pw")),
        "recovery_salt": rec_salt,
        "umk_wrapped_rc": crypto.encrypt(
            crypto.derive_kek(crypto.normalize_recovery_code(recovery_code), rec_salt, _n()), umk,
            crypto.aad_umk(user_id, "rc")),
        "enc_key_id": enc_key_id,
        "enc_public_key": crypto.rsa_public_der(enc_priv),
        "enc_private_key_enc": crypto.encrypt(umk, crypto.rsa_private_der(enc_priv),
                                              crypto.aad_private_key(user_id, "enc", enc_key_id)),
        "sign_key_id": sign_key_id,
    }
    sign_row = {
        "id": sign_key_id,
        "user_id": user_id,
        "public_key": crypto.ed25519_public_raw(sign_priv),
        "private_key_enc": crypto.encrypt(umk, crypto.ed25519_private_raw(sign_priv),
                                          crypto.aad_private_key(user_id, "sign", sign_key_id)),
        "created_at": now_iso(),
    }
    keyring = {"umk": umk, "enc_priv": enc_priv, "sign_priv": sign_priv, "sign_key_id": sign_key_id}
    return user_cols, sign_row, recovery_code, keyring


def unlock_with_umk(db, user, umk: bytes):
    enc_der = crypto.decrypt(umk, user["enc_private_key_enc"],
                             crypto.aad_private_key(user["id"], "enc", user["enc_key_id"]))
    srow = db.execute("SELECT * FROM signing_keys WHERE id = ? AND user_id = ?",
                      (user["sign_key_id"], user["id"])).fetchone()
    sign_raw = crypto.decrypt(umk, srow["private_key_enc"],
                              crypto.aad_private_key(user["id"], "sign", srow["id"]))
    return {"umk": umk, "enc_priv": crypto.load_rsa_private(enc_der),
            "sign_priv": crypto.load_ed25519_private(sign_raw), "sign_key_id": srow["id"]}


def unlock_with_password(db, user, password: str):
    kek = crypto.derive_kek(password, user["kdf_salt"], _n())
    umk = crypto.decrypt(kek, user["umk_wrapped_pw"], crypto.aad_umk(user["id"], "pw"))
    return unlock_with_umk(db, user, umk)


def unlock_with_recovery_code(db, user, code: str):
    kek = crypto.derive_kek(crypto.normalize_recovery_code(code), user["recovery_salt"], _n())
    umk = crypto.decrypt(kek, user["umk_wrapped_rc"], crypto.aad_umk(user["id"], "rc"))
    return unlock_with_umk(db, user, umk)


def rewrap_umk_for_password(user_id, umk, password):
    salt = crypto.new_salt()
    return salt, crypto.encrypt(crypto.derive_kek(password, salt, _n()), umk, crypto.aad_umk(user_id, "pw"))


def new_recovery_wrap(user_id, umk):
    code = crypto.new_recovery_code()
    salt = crypto.new_salt()
    wrapped = crypto.encrypt(crypto.derive_kek(crypto.normalize_recovery_code(code), salt, _n()), umk,
                             crypto.aad_umk(user_id, "rc"))
    return code, salt, wrapped


def rotate_keys(db, user, keyring):
    """Replace both key pairs (e.g. suspected key compromise).

    Every document key the user holds is re-wrapped under the new RSA key; the
    old Ed25519 key is retired (private half destroyed, public half retained so
    existing signatures stay verifiable).
    """
    uid, umk = user["id"], keyring["umk"]
    new_enc = crypto.generate_encryption_keypair(current_app.config["RSA_BITS"])
    new_pub = crypto.rsa_public_der(new_enc)
    rows = db.execute("SELECT doc_id, wrapped_dek FROM document_keys WHERE user_id = ?", (uid,)).fetchall()
    for r in rows:
        dek = crypto.unwrap_key(keyring["enc_priv"], r["wrapped_dek"])
        db.execute("UPDATE document_keys SET wrapped_dek = ? WHERE doc_id = ? AND user_id = ?",
                   (crypto.wrap_key(new_pub, dek), r["doc_id"], uid))

    new_sign = crypto.generate_signing_key()
    enc_key_id, sign_key_id, ts = new_id(), new_id(), now_iso()
    db.execute("UPDATE signing_keys SET private_key_enc = NULL, retired_at = ? WHERE user_id = ? AND retired_at IS NULL",
               (ts, uid))
    db.execute("INSERT INTO signing_keys (id, user_id, public_key, private_key_enc, created_at) VALUES (?,?,?,?,?)",
               (sign_key_id, uid, crypto.ed25519_public_raw(new_sign),
                crypto.encrypt(umk, crypto.ed25519_private_raw(new_sign),
                               crypto.aad_private_key(uid, "sign", sign_key_id)), ts))
    db.execute("UPDATE users SET enc_key_id = ?, enc_public_key = ?, enc_private_key_enc = ?, sign_key_id = ? WHERE id = ?",
               (enc_key_id, new_pub,
                crypto.encrypt(umk, crypto.rsa_private_der(new_enc), crypto.aad_private_key(uid, "enc", enc_key_id)),
                sign_key_id, uid))
    db.commit()
    keyring.update({"enc_priv": new_enc, "sign_priv": new_sign, "sign_key_id": sign_key_id})
    return len(rows)

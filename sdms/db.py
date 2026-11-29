"""SQLite persistence. The database holds metadata, wrapped keys, ACLs and the
audit trail. Document content never enters the database (see storage dir)."""
import sqlite3

from flask import current_app, g

SCHEMA = r"""
CREATE TABLE IF NOT EXISTS users (
    id                   TEXT PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash        TEXT NOT NULL,                 -- Argon2id (PHC string)
    role                 TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    is_active            INTEGER NOT NULL DEFAULT 1,
    failed_attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,
    kdf_salt             BLOB NOT NULL,                 -- scrypt salt for password KEK
    umk_wrapped_pw       BLOB NOT NULL,                 -- user master key, AES-GCM under password KEK
    recovery_salt        BLOB NOT NULL,
    umk_wrapped_rc       BLOB NOT NULL,                 -- user master key, AES-GCM under recovery-code KEK
    enc_key_id           TEXT NOT NULL,
    enc_public_key       BLOB NOT NULL,                 -- RSA-3072 SubjectPublicKeyInfo DER
    enc_private_key_enc  BLOB NOT NULL,                 -- PKCS8 DER, AES-GCM under UMK
    sign_key_id          TEXT NOT NULL,                 -- current row in signing_keys
    created_at           TEXT NOT NULL,
    password_changed_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signing_keys (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id),
    public_key       BLOB NOT NULL,                     -- Ed25519 raw public key
    private_key_enc  BLOB,                              -- AES-GCM under UMK; NULL once retired
    created_at       TEXT NOT NULL,
    retired_at       TEXT
);

CREATE TABLE IF NOT EXISTS documents (
    id                 TEXT PRIMARY KEY,
    owner_id           TEXT NOT NULL REFERENCES users(id),
    version            INTEGER NOT NULL,
    storage_name       TEXT NOT NULL UNIQUE,            -- random name of ciphertext file
    meta_blob          BLOB NOT NULL,                   -- encrypted {filename,title,mime,size,sha256}
    ciphertext_size    INTEGER NOT NULL,
    ciphertext_sha256  TEXT NOT NULL,
    meta_sha256        TEXT NOT NULL,
    signer_id          TEXT NOT NULL REFERENCES users(id),
    signing_key_id     TEXT NOT NULL REFERENCES signing_keys(id),
    signed_at          TEXT NOT NULL,
    signature          BLOB NOT NULL,                   -- Ed25519 over the version record
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_keys (
    doc_id       TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id),
    wrapped_dek  BLOB NOT NULL,                         -- RSA-OAEP(user public key, DEK)
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS permissions (
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id),
    role        TEXT NOT NULL CHECK (role IN ('editor', 'viewer')),
    granted_by  TEXT NOT NULL REFERENCES users(id),
    granted_at  TEXT NOT NULL,
    expires_at  TEXT,
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq          INTEGER PRIMARY KEY,
    ts           TEXT NOT NULL,
    actor_id     TEXT,
    actor_name   TEXT,
    ip           TEXT,
    action       TEXT NOT NULL,
    target_type  TEXT,
    target_id    TEXT,
    outcome      TEXT NOT NULL,
    details      TEXT,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL                          -- HMAC-SHA256(key, canonical(entry + prev_hash))
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_name);
CREATE INDEX IF NOT EXISTS idx_perm_user ON permissions(user_id);

-- Append-only enforcement at the database layer (defence in depth: the
-- application never issues UPDATE/DELETE on audit_log; these triggers stop
-- anyone else using the normal SQL interface from doing so either).
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(path):
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()

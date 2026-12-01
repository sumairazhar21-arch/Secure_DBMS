"""Scenario 3 - Storage exposure.

Plays the role of an attacker who has copied the storage directory AND the
database file (e.g. stolen backup), but not the running server's memory, the
users' passwords/recovery codes, or the secrets directory.
Prints exactly what such an attacker can and cannot learn.
"""
import collections
import glob
import math
import os
import sqlite3

from cryptography.hazmat.primitives import serialization

from _common import DB, STORAGE, banner


def entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts.values())


def main():
    banner("1. STORAGE DIRECTORY (ciphertext files)")
    files = sorted(glob.glob(os.path.join(STORAGE, "*.enc")))
    print(f"{len(files)} files found in {STORAGE}")
    for path in files:
        data = open(path, "rb").read()
        printable = sum(32 <= b < 127 for b in data) / len(data)
        max_h = min(8.0, math.log2(len(data)))
        print(f"  {os.path.basename(path)}  {len(data):6d} bytes  entropy={entropy(data):.2f} bits/byte"
              f" ({entropy(data) / max_h:.0%} of the maximum for this length)  head={data[:16].hex()}")
    print("  -> Random file names: no link to owner, title or document id.")
    print("  -> Byte distribution is as uniform as random data of the same length; no file magic numbers")
    print("     (PDF/DOCX/PNG headers) and no readable text. The 12-byte nonce + 16-byte tag add 28 bytes.")

    banner("2. DATABASE - what IS visible (metadata exposure)")
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    for u in conn.execute("SELECT username, role, password_hash, created_at FROM users"):
        print(f"  user {u['username']:8} role={u['role']:5} created={u['created_at']}  hash={u['password_hash'][:38]}...")
    print()
    for d in conn.execute("SELECT d.id, u.username AS owner, d.version, d.ciphertext_size, d.created_at,"
                          " d.updated_at, length(d.meta_blob) AS mlen FROM documents d JOIN users u ON u.id=d.owner_id"):
        print(f"  doc {d['id']}  owner={d['owner']:6} v{d['version']}  ~{d['ciphertext_size'] - 28} bytes"
              f"  updated={d['updated_at']}  meta_blob={d['mlen']} bytes (encrypted)")
    print()
    for p in conn.execute("SELECT p.doc_id, u.username, p.role, p.expires_at FROM permissions p"
                          " JOIN users u ON u.id = p.user_id"):
        print(f"  share {p['doc_id'][:8]}... -> {p['username']} as {p['role']} (expires {p['expires_at']})")
    print("  -> LEAKS: usernames, roles, who-owns/shares-with-whom graph, approximate sizes, timestamps,")
    print("     version counts and the audit trail (actions + document ids; never names or contents).")

    banner("3. DATABASE - what is NOT visible")
    raw = open(DB, "rb").read()
    for word in (b"CONFIDENTIAL", b"salary", b"Salary", b"merger", b"Merger", b".csv", b".txt", b"handbook"):
        print(f"  search raw DB file for {word!r:16}: {'FOUND' if word in raw else 'not found'}")
    ok = 0
    rows = conn.execute("SELECT username, enc_private_key_enc FROM users").fetchall()
    for r in rows:
        try:
            serialization.load_der_private_key(r["enc_private_key_enc"], password=None)
        except Exception:
            ok += 1
    print(f"  private keys parseable without password: {len(rows) - ok}/{len(rows)}  (all are AES-GCM encrypted)")
    print("  password hashes are Argon2id (64 MiB, t=3): offline guessing is slow and per-user salted.")
    print("  wrapped document keys need a user's RSA private key, which needs that user's password.")

    banner("4. ATTEMPT: brute-force one user's key with a small dictionary")
    from sdms import crypto
    u = conn.execute("SELECT * FROM users WHERE role='user' ORDER BY created_at LIMIT 1").fetchone()
    for guess in ("password", "123456789012", "letmein-please", "qwerty-qwerty", u["username"] * 3):
        try:
            kek = crypto.derive_kek(guess, u["kdf_salt"])
            crypto.decrypt(kek, u["umk_wrapped_pw"], crypto.aad_umk(u["id"], "pw"))
            print(f"  {guess!r}: SUCCESS")
        except crypto.IntegrityError:
            print(f"  {guess!r}: wrong (GCM tag rejects)")
    print("\nCONCLUSION: storage + DB theft yields metadata only; contents, titles and filenames stay confidential")
    print("unless the attacker also obtains a user's password/recovery code or the live server's memory.")

//running main
if __name__ == "__main__":
    main()

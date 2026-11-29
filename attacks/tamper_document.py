"""Scenario 4 - Document modification outside the application.

    python attacks/tamper_document.py flip   <doc_id>        flip one byte of the stored ciphertext
    python attacks/tamper_document.py swap   <doc_id> <other> overwrite doc's file with another doc's file
    python attacks/tamper_document.py rehash <doc_id>        flip a byte AND fix ciphertext_sha256 in the DB

Afterwards: try to download / verify the document in the browser, or run
`python manage.py integrity-scan`.
"""
import hashlib
import os
import sqlite3
import sys

from _common import DB, STORAGE, banner


def blob_path(conn, doc_id):
    row = conn.execute("SELECT storage_name FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if row is None:
        sys.exit(f"no such document {doc_id}")
    return os.path.join(STORAGE, row[0] + ".enc")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    mode, doc_id = sys.argv[1], sys.argv[2]
    conn = sqlite3.connect(DB)
    path = blob_path(conn, doc_id)
    data = bytearray(open(path, "rb").read())
    banner(f"Tampering with {os.path.basename(path)} (document {doc_id}) - mode {mode}")
    print(f"before: sha256={hashlib.sha256(data).hexdigest()}")
    if mode in ("flip", "rehash"):
        data[len(data) // 2] ^= 0x01
        open(path, "wb").write(data)
        print(f"flipped 1 bit at offset {len(data) // 2}")
        if mode == "rehash":
            new = hashlib.sha256(data).hexdigest()
            conn.execute("UPDATE documents SET ciphertext_sha256 = ? WHERE id = ?", (new, doc_id))
            conn.commit()
            print("also rewrote documents.ciphertext_sha256 to match (attacker controls DB too)")
    elif mode == "swap" and len(sys.argv) == 4:
        other = open(blob_path(conn, sys.argv[3]), "rb").read()
        open(path, "wb").write(other)
        data = other
        print(f"replaced with ciphertext of document {sys.argv[3]}")
    else:
        sys.exit(__doc__)
    print(f"after:  sha256={hashlib.sha256(data).hexdigest()}")
    print("\nNow download or verify the document: the application refuses to serve it and logs integrity_failure.")


if __name__ == "__main__":
    main()

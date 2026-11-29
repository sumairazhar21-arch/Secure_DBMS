"""SDMS management commands.

    python manage.py create-admin <username>     create an administrator (prompts for password)
    python manage.py seed-demo                   create demo accounts + documents (test data only)
    python manage.py verify-audit                verify the audit hash chain from the command line
    python manage.py integrity-scan              verify every stored ciphertext against its signature
"""
import getpass
import sys

from sdms import audit, create_app, docservice, keyring
from sdms.auth import create_user, password_problems
from sdms.db import get_db

DEMO_USERS = [  # demo credentials for controlled testing - NOT real secrets
    ("admin", "Orchid#Lantern-71", "admin"),
    ("alice", "Maple#River-2026", "user"),
    ("bob", "Copper#Falcon-88", "user"),
    ("carol", "Velvet#Harbor-45", "user"),
]


def _create(db, username, password, role):
    from flask import g
    uid = create_user(db, username, password, role)
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    audit.log("register", "success", "user", uid, {"via": "cli", "role": role}, actor=user)
    return user, g.pop("new_recovery_code")


def create_admin(username):
    password = getpass.getpass("Admin password: ")
    if password != getpass.getpass("Repeat: "):
        sys.exit("Passwords do not match")
    problems = password_problems(password, username)
    if problems:
        sys.exit("Weak password: " + ", ".join(problems))
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        sys.exit("User exists")
    _user, code = _create(db, username, password, "admin")
    print(f"Administrator '{username}' created.\nRecovery code (store offline): {code}")


def seed_demo():
    db = get_db()
    print("Demo accounts (controlled test data):")
    users = {}
    for username, password, role in DEMO_USERS:
        if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            print(f"  {username:6} already exists - skipped")
            continue
        user, code = _create(db, username, password, role)
        users[username] = (user, password)
        print(f"  {username:6} / {password:18} role={role:5}  recovery={code}")

    if "alice" in users and "bob" in users:
        alice, apw = users["alice"]
        keys = keyring.unlock_with_password(db, alice, apw)
        samples = [
            ("Q4 Salary Review", "salaries_q4.csv", b"name,salary\nEmployee A,250000\nEmployee B,310000\n"),
            ("Merger Plan (Confidential)", "merger_plan.txt",
             b"CONFIDENTIAL - project Falcon\nTarget valuation and timeline (fictional test data).\n"),
            ("Team Handbook", "handbook.md", b"# Team handbook\nShared with editors for collaboration.\n"),
        ]
        ids = []
        for title, fname, data in samples:
            doc_id = docservice.create_document(db, alice, data, {"filename": fname, "title": title,
                                                                  "mime": "text/plain"}, keys)
            audit.log("doc_upload", "success", "document", doc_id, {"bytes": len(data), "via": "seed"}, actor=alice)
            ids.append(doc_id)
        # share handbook with bob as editor, merger plan with bob as viewer
        bob = users["bob"][0]
        from sdms import crypto
        from sdms.util import now_iso
        for doc_id, role in ((ids[2], "editor"), (ids[1], "viewer")):
            dek = docservice.get_dek(db, doc_id, alice["id"], keys)
            db.execute("INSERT INTO permissions (doc_id, user_id, role, granted_by, granted_at) VALUES (?,?,?,?,?)",
                       (doc_id, bob["id"], role, alice["id"], now_iso()))
            db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
                       (doc_id, bob["id"], crypto.wrap_key(bob["enc_public_key"], dek)))
            db.commit()
            audit.log("doc_share", "success", "document", doc_id,
                      {"grantee_id": bob["id"], "grantee": "bob", "role": role, "via": "seed"}, actor=alice)
        print("\nalice owns 3 documents; 'Team Handbook' shared with bob (editor),"
              " 'Merger Plan' shared with bob (viewer). carol has no access to anything.")
        for (title, _f, _d), doc_id in zip(samples, ids):
            print(f"  {doc_id}  {title}")


def verify_audit():
    report = audit.verify_chain()
    print(f"Checked {report['checked']} entries: {'INTACT' if report['ok'] else 'TAMPERING DETECTED'}")
    for p in report["problems"]:
        print(f"  entry {p['seq']}: {p['problem']}")
    sys.exit(0 if report["ok"] else 1)


def integrity_scan():
    db = get_db()
    bad = 0
    for d in db.execute("SELECT * FROM documents ORDER BY created_at"):
        checks, _ = docservice.check_stored(db, d)
        failed = [c[0] for c in checks if not c[1]]
        bad += bool(failed)
        print(f"{d['id']}  v{d['version']}  {'OK' if not failed else 'TAMPERED: ' + '; '.join(failed)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    app = create_app()
    with app.app_context():
        cmd = sys.argv[1]
        if cmd == "create-admin" and len(sys.argv) == 3:
            create_admin(sys.argv[2])
        elif cmd == "seed-demo":
            seed_demo()
        elif cmd == "verify-audit":
            verify_audit()
        elif cmd == "integrity-scan":
            integrity_scan()
        else:
            sys.exit(__doc__)

"""Scenario 7 - Audit tampering.

    python attacks/tamper_audit.py modify     change an access_denied entry into a harmless one
    python attacks/tamper_audit.py delete     delete an entry from the middle of the log
    python attacks/tamper_audit.py truncate   delete the last N entries ("cover the tracks")

Step 1 always shows that ordinary SQL UPDATE/DELETE is refused by the database.
Step 2 simulates a stronger attacker with raw file access who drops the triggers.
Step 3 runs the HMAC chain verification and prints what was detected.
"""
import sqlite3
import sys

from _common import DB, app_verify_chain, banner


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "modify"
    conn = sqlite3.connect(DB)

    banner("STEP 1 - attacker uses normal SQL access")
    for sql in ("UPDATE audit_log SET outcome = 'success' WHERE seq = 1", "DELETE FROM audit_log WHERE seq = 1"):
        try:
            conn.execute(sql)
            print(f"  {sql}\n    -> succeeded (unexpected)")
        except sqlite3.DatabaseError as exc:
            print(f"  {sql}\n    -> REFUSED by database: {exc}")

    banner("STEP 2 - attacker with raw DB file access drops the triggers and edits the log")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    if mode == "modify":
        row = conn.execute("SELECT seq FROM audit_log WHERE action IN ('access_denied','login_failure')"
                           " ORDER BY seq DESC LIMIT 1").fetchone() or conn.execute(
            "SELECT MAX(seq) - 1 FROM audit_log").fetchone()
        conn.execute("UPDATE audit_log SET action = 'doc_view', outcome = 'success' WHERE seq = ?", (row[0],))
        print(f"  rewrote entry #{row[0]} to look like a legitimate successful view")
    elif mode == "delete":
        seq = conn.execute("SELECT MAX(seq) / 2 FROM audit_log").fetchone()[0]
        conn.execute("DELETE FROM audit_log WHERE seq = ?", (seq,))
        print(f"  deleted entry #{seq}")
    elif mode == "truncate":
        last = conn.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
        conn.execute("DELETE FROM audit_log WHERE seq > ?", (last - 5,))
        print(f"  deleted the last 5 entries (#{last - 4}..#{last})")
    else:
        sys.exit(__doc__)
    conn.commit()
    conn.close()

    banner("STEP 3 - integrity verification of the audit chain")
    report = app_verify_chain()
    print(f"  entries checked: {report['checked']}")
    print(f"  result: {'INTACT' if report['ok'] else 'TAMPERING DETECTED'}")
    for p in report["problems"]:
        print(f"   - entry {p['seq']}: {p['problem']}")
    print("\nNote: restarting the app recreates the triggers (CREATE TRIGGER IF NOT EXISTS).")

.//running main program
if __name__ == "__main__":
    main()

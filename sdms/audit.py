"""Tamper-evident audit trail.

Every entry stores prev_hash (the previous entry's hash) and
entry_hash = HMAC-SHA256(audit_key, canonical_json(entry fields + prev_hash)).

* Modifying any field of any entry  -> its HMAC no longer verifies.
* Deleting an entry in the middle   -> sequence gap + broken prev_hash link.
* Deleting entries at the end       -> detected against the head "anchor" file,
                                       kept outside the database.
* Forging a replacement chain       -> requires the HMAC key, which is stored
                                       outside the database (secrets dir).

The database additionally refuses UPDATE/DELETE on audit_log via triggers.
Passwords, keys, recovery codes, filenames and document contents are never
written to the audit log - only identifiers and outcomes.
"""
import hashlib
import hmac
import json
import os
import threading

from flask import current_app, g, has_request_context, request

from .db import get_db
from .util import now_iso

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "actor_id", "actor_name", "ip", "action",
          "target_type", "target_id", "outcome", "details", "prev_hash")
_lock = threading.Lock()


def _key() -> bytes:
    return current_app.extensions["sdms_audit_key"]


def _canonical(entry) -> bytes:
    return json.dumps({k: entry[k] for k in FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def compute_hash(key: bytes, entry) -> str:
    return hmac.new(key, _canonical(entry), hashlib.sha256).hexdigest()


def _anchor_path():
    return os.path.join(current_app.config["SECRETS_DIR"], "audit_anchor.json")


def _write_anchor(seq, entry_hash):
    path = _anchor_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"seq": seq, "entry_hash": entry_hash, "updated": now_iso()}, f)
    os.replace(tmp, path)


def read_anchor():
    try:
        with open(_anchor_path(), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def log(action, outcome="success", target_type=None, target_id=None, details=None, actor=None):
    """Append one entry. `actor` may be a users row/dict; defaults to g.user."""
    if actor is None and has_request_context():
        actor = g.get("user")
    ip = request.remote_addr if has_request_context() else "cli"
    entry = {
        "ts": now_iso(),
        "actor_id": actor["id"] if actor else None,
        "actor_name": actor["username"] if actor else None,
        "ip": ip,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "outcome": outcome,
        "details": json.dumps(details, sort_keys=True, separators=(",", ":")) if details else None,
    }
    db = get_db()
    with _lock:
        db.commit()                         # never mix the audit write with pending request work
        db.execute("BEGIN IMMEDIATE")       # serialise writers across processes
        try:
            last = db.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            entry["seq"] = (last["seq"] + 1) if last else 1
            entry["prev_hash"] = last["entry_hash"] if last else GENESIS
            entry["entry_hash"] = compute_hash(_key(), entry)
            db.execute(
                "INSERT INTO audit_log (seq, ts, actor_id, actor_name, ip, action, target_type, target_id,"
                " outcome, details, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                tuple(entry[k] for k in FIELDS) + (entry["entry_hash"],))
            db.commit()
        except Exception:
            db.rollback()
            raise
        _write_anchor(entry["seq"], entry["entry_hash"])
    return entry["seq"]


def verify_chain():
    """Recompute the whole chain. Returns a report dict with a list of problems."""
    key = _key()
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    problems = []
    prev_hash, prev_seq = GENESIS, 0
    for r in rows:
        entry = dict(r)
        if entry["seq"] != prev_seq + 1:
            problems.append({"seq": entry["seq"],
                             "problem": f"sequence gap: entries {prev_seq + 1}..{entry['seq'] - 1} are missing (deleted)"})
        if entry["prev_hash"] != prev_hash:
            problems.append({"seq": entry["seq"], "problem": "chain link broken: prev_hash does not match previous entry"})
        if not hmac.compare_digest(compute_hash(key, entry), entry["entry_hash"]):
            problems.append({"seq": entry["seq"], "problem": "entry content modified: HMAC does not verify"})
        prev_hash, prev_seq = entry["entry_hash"], entry["seq"]

    anchor = read_anchor()
    if anchor:
        if prev_seq < anchor["seq"]:
            problems.append({"seq": prev_seq,
                             "problem": f"log truncated: anchor records {anchor['seq']} entries, only {prev_seq} present"})
        elif prev_seq == anchor["seq"] and not hmac.compare_digest(prev_hash, anchor["entry_hash"]):
            problems.append({"seq": prev_seq, "problem": "head hash does not match external anchor"})
    elif rows:
        problems.append({"seq": None, "problem": "external anchor file missing"})
    return {"ok": not problems, "checked": len(rows), "problems": problems, "anchor": anchor}

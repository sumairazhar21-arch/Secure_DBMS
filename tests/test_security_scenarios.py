"""Part 3 - Security testing and adversarial demonstration.

Each test class corresponds to one required scenario. Run with:
    python -m pytest -v tests/
"""
import glob
import io
import os
import re
import sqlite3

import pytest

from conftest import PASSWORDS, audit_rows, login, post, upload


def _storage_files(app):
    return glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.enc"))


def _doc_row(app, doc_id):
    with app.app_context():
        from sdms.db import get_db
        return dict(get_db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone())


def _blob_path(app, doc_id):
    return os.path.join(app.config["STORAGE_DIR"], _doc_row(app, doc_id)["storage_name"] + ".enc")


# --------------------------------------------------------------------------- #
class TestScenario1UnauthorizedAccess:
    """Threat: a logged-in user reads a document they were never given. Asset: document confidentiality."""

    def test_owner_and_grantee_can_read(self, world):
        c, doc = world["c"], world["doc"]
        assert c["alice"].get(f"/documents/{doc}/download").data == world["secret"]
        assert c["bob"].get(f"/documents/{doc}/download").data == world["secret"]

    def test_user_without_permission_is_denied(self, world):
        c, doc = world["c"], world["doc"]
        for path in (f"/documents/{doc}", f"/documents/{doc}/download", f"/documents/{doc}/verify"):
            r = c["carol"].get(path)
            assert r.status_code == 403
            assert world["secret"] not in r.data and b"Payroll Secret Title" not in r.data
        denied = [r for r in audit_rows(world["app"], action="access_denied") if r["actor_name"] == "carol"]
        assert len(denied) == 3 and all(r["target_id"] == doc for r in denied)

    def test_anonymous_user_is_redirected_to_login(self, world):
        anon = world["app"].test_client()
        r = anon.get(f"/documents/{world['doc']}/download")
        assert r.status_code == 302 and "/login" in r.headers["Location"]

    def test_administrator_cannot_read_documents(self, world):
        r = world["c"]["admin"].get(f"/documents/{world['doc']}/download")
        assert r.status_code == 403
        with world["app"].app_context():
            from sdms.db import get_db
            admin_keys = get_db().execute(
                "SELECT COUNT(*) FROM document_keys k JOIN users u ON u.id = k.user_id WHERE u.role = 'admin'"
            ).fetchone()[0]
        assert admin_keys == 0   # not just policy: the admin holds no key that could decrypt anything


# --------------------------------------------------------------------------- #
class TestScenario2IdentifierManipulation:
    """Threat: IDOR - changing the document ID in the URL. Asset: other users' documents."""

    def test_swapping_own_id_for_victims_id(self, world):
        c = world["c"]
        own = upload(c["carol"], "carol.txt", b"carol's own notes")
        assert c["carol"].get(f"/documents/{own}/download").status_code == 200
        r = c["carol"].get(f"/documents/{world['doc']}/download")      # only the id changed
        assert r.status_code == 403

    def test_grantee_cannot_pivot_to_unshared_document(self, world):
        c = world["c"]
        other = upload(c["alice"], "private.txt", b"alice private, never shared")
        assert c["bob"].get(f"/documents/{world['doc']}/download").status_code == 200
        assert c["bob"].get(f"/documents/{other}/download").status_code == 403

    def test_nonexistent_and_forbidden_ids_are_indistinguishable(self, world):
        c = world["c"]
        r1 = c["carol"].get(f"/documents/{world['doc']}")
        r2 = c["carol"].get("/documents/00000000-0000-4000-8000-000000000000")
        assert r1.status_code == r2.status_code == 403 and r1.data == r2.data

    @pytest.mark.parametrize("bad", ["1", "..%2F..%2Fsecrets%2Faudit_hmac.key", "' OR '1'='1",
                                     "00000000-0000-4000-8000-00000000000Z"])
    def test_malformed_ids_rejected(self, world, bad):
        assert world["c"]["carol"].get(f"/documents/{bad}/download").status_code in (403, 404)

    def test_forged_post_on_victim_document(self, world):
        c = world["c"]
        r = post(c["carol"], f"/documents/{world['doc']}/share", {"username": "carol", "role": "editor"})
        assert r.status_code == 403
        r = post(c["carol"], f"/documents/{world['doc']}/delete")
        assert r.status_code == 403
        assert c["alice"].get(f"/documents/{world['doc']}/download").data == world["secret"]


# --------------------------------------------------------------------------- #
class TestScenario3StorageExposure:
    """Threat: attacker copies the storage directory and/or the database. Asset: confidentiality."""

    def test_storage_files_reveal_no_plaintext(self, world):
        files = _storage_files(world["app"])
        assert files
        for path in files:
            data = open(path, "rb").read()
            assert world["secret"] not in data
            assert b"payroll" not in data.lower() and b"Employee" not in data
            assert os.path.basename(path)[:-4] != world["doc"]          # file name unrelated to doc id

    def test_database_reveals_no_plaintext_titles_or_filenames(self, world):
        raw = open(world["app"].config["DATABASE"], "rb").read()
        for needle in (world["secret"], b"Payroll Secret Title", b"payroll_secret.txt"):
            assert needle not in raw

    def test_database_holds_no_usable_private_keys(self, world):
        from cryptography.hazmat.primitives import serialization
        with world["app"].app_context():
            from sdms.db import get_db
            rows = get_db().execute("SELECT password_hash, enc_private_key_enc FROM users").fetchall()
        for r in rows:
            assert r["password_hash"].startswith("$argon2id$")
            with pytest.raises(Exception):
                serialization.load_der_private_key(r["enc_private_key_enc"], password=None)

    def test_database_plus_storage_without_password_cannot_decrypt(self, world):
        """Even with BOTH the DB and storage, a wrong password cannot unlock alice's keys."""
        from sdms import crypto, keyring
        with world["app"].app_context():
            from sdms.db import get_db
            alice = get_db().execute("SELECT * FROM users WHERE username='alice'").fetchone()
            with pytest.raises(crypto.IntegrityError):
                keyring.unlock_with_password(get_db(), alice, "guessed-password-123")

    def test_server_side_audit_key_not_in_database(self, world):
        key = open(os.path.join(world["app"].config["SECRETS_DIR"], "audit_hmac.key"), "rb").read()
        assert key not in open(world["app"].config["DATABASE"], "rb").read()


# --------------------------------------------------------------------------- #
class TestScenario4DocumentModification:
    """Threat: stored ciphertext or its record is altered outside the app. Asset: integrity."""

    def test_bit_flip_in_stored_file_is_detected(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        path = _blob_path(app, doc)
        data = bytearray(open(path, "rb").read())
        data[40] ^= 0x01
        open(path, "wb").write(bytes(data))

        r = c["alice"].get(f"/documents/{doc}/download")
        assert r.status_code == 409 and b"Integrity check failed" in r.data
        assert world["secret"] not in r.data
        v = c["alice"].get(f"/documents/{doc}/verify")
        assert b"Verification FAILED" in v.data and b"FAIL" in v.data
        assert audit_rows(app, action="integrity_failure", target_id=doc)
        scan = c["admin"].get("/admin/integrity")
        assert b"TAMPERED" in scan.data

    def test_attacker_recomputing_hash_in_db_still_fails_signature(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        from sdms import crypto
        path = _blob_path(app, doc)
        data = bytearray(open(path, "rb").read())
        data[-1] ^= 0xFF
        open(path, "wb").write(bytes(data))
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.execute("UPDATE documents SET ciphertext_sha256 = ? WHERE id = ?", (crypto.sha256_hex(bytes(data)), doc))
        conn.commit()
        conn.close()
        v = c["alice"].get(f"/documents/{doc}/verify").get_data(as_text=True)
        assert "Ed25519 signature over version record is valid</td><td class=\"bad\">FAIL" in v
        assert c["alice"].get(f"/documents/{doc}/download").status_code == 409

    def test_swapping_ciphertext_between_documents_is_detected(self, world):
        app, c = world["app"], world["c"]
        other = upload(c["alice"], "other.txt", b"another document")
        open(_blob_path(app, world["doc"]), "wb").write(open(_blob_path(app, other), "rb").read())
        assert c["alice"].get(f"/documents/{world['doc']}/download").status_code == 409

    def test_rollback_to_previous_version_is_detected(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        old = open(_blob_path(app, doc), "rb").read()
        r = post(c["alice"], f"/documents/{doc}/update", {"file": (io.BytesIO(b"version two"), "v2.txt")},
                 content_type="multipart/form-data")
        assert r.status_code == 302
        open(_blob_path(app, doc), "wb").write(old)          # replay the genuine old ciphertext
        assert c["alice"].get(f"/documents/{doc}/download").status_code == 409

    def test_deleted_storage_file_is_detected(self, world):
        os.remove(_blob_path(world["app"], world["doc"]))
        assert world["c"]["alice"].get(f"/documents/{world['doc']}/download").status_code == 409


# --------------------------------------------------------------------------- #
class TestScenario5PrivilegeMisuse:
    """Threat: a user performs an operation above their role. Asset: integrity of docs and ACLs."""

    def test_viewer_cannot_edit_share_revoke_or_delete(self, world):
        c, doc = world["c"], world["doc"]
        f = {"file": (io.BytesIO(b"defaced"), "x.txt")}
        assert post(c["bob"], f"/documents/{doc}/update", f, content_type="multipart/form-data").status_code == 403
        assert post(c["bob"], f"/documents/{doc}/share", {"username": "carol", "role": "viewer"}).status_code == 403
        assert post(c["bob"], f"/documents/{doc}/share", {"username": "bob", "role": "editor"}).status_code == 403
        assert post(c["bob"], f"/documents/{doc}/delete").status_code == 403
        assert c["alice"].get(f"/documents/{doc}/download").data == world["secret"]

    def test_editor_can_edit_but_not_share_or_delete(self, world):
        c, doc = world["c"], world["doc"]
        post(c["alice"], f"/documents/{doc}/share", {"username": "bob", "role": "editor"})
        r = post(c["bob"], f"/documents/{doc}/update", {"file": (io.BytesIO(b"bob's edit"), "e.txt")},
                 content_type="multipart/form-data")
        assert r.status_code == 302
        assert c["alice"].get(f"/documents/{doc}/download").data == b"bob's edit"
        assert post(c["bob"], f"/documents/{doc}/share", {"username": "carol", "role": "viewer"}).status_code == 403
        assert post(c["bob"], f"/documents/{doc}/delete").status_code == 403

    def test_regular_user_cannot_reach_admin_functions(self, world):
        c = world["c"]
        for path in ("/admin/", "/admin/users", "/admin/audit", "/admin/audit/verify", "/admin/integrity"):
            assert c["alice"].get(path).status_code == 403
        with world["app"].app_context():
            from sdms.db import get_db
            bob_id = get_db().execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        assert post(c["alice"], f"/admin/users/{bob_id}/toggle").status_code == 403

    def test_admin_cannot_use_document_functions(self, world):
        c = world["c"]
        assert c["admin"].get(f"/documents/{world['doc']}").status_code == 403
        assert post(c["admin"], f"/documents/{world['doc']}/share", {"username": "bob", "role": "editor"},
                    page="/account").status_code == 403

    def test_role_parameter_tampering(self, world):
        r = post(world["c"]["alice"], f"/documents/{world['doc']}/share", {"username": "bob", "role": "owner"})
        assert r.status_code == 400

    def test_cross_site_request_forgery_blocked(self, world):
        r = world["c"]["alice"].post(f"/documents/{world['doc']}/delete", data={})
        assert r.status_code == 400
        r = world["c"]["alice"].post(f"/documents/{world['doc']}/delete", data={"csrf_token": "forged"})
        assert r.status_code == 400
        assert audit_rows(world["app"], action="csrf_failure")


# --------------------------------------------------------------------------- #
class TestScenario6PermissionRevocation:
    """Threat: a former collaborator keeps reading after revocation. Asset: confidentiality."""

    def _ids(self, app):
        with app.app_context():
            from sdms.db import get_db
            return {r["username"]: r["id"] for r in get_db().execute("SELECT id, username FROM users")}

    def test_revoked_user_is_denied_and_document_is_rekeyed(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        assert c["bob"].get(f"/documents/{doc}/download").data == world["secret"]   # downloaded copy (limitation)
        bob_id = self._ids(app)["bob"]
        before = _doc_row(app, doc)
        with app.app_context():
            from sdms.db import get_db
            bob_wrapped_before = get_db().execute(
                "SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?", (doc, bob_id)).fetchone()[0]

        r = post(c["alice"], f"/documents/{doc}/revoke", {"user_id": bob_id})
        assert r.status_code == 302
        after = _doc_row(app, doc)

        # 1. server-side enforcement: immediate denial on the very next request
        assert c["bob"].get(f"/documents/{doc}/download").status_code == 403
        assert c["bob"].get(f"/documents/{doc}").status_code == 403
        # 2. cryptographic enforcement: new version, new ciphertext, bob's key row gone
        assert after["version"] == before["version"] + 1
        assert after["storage_name"] != before["storage_name"]
        assert not os.path.exists(os.path.join(app.config["STORAGE_DIR"], before["storage_name"] + ".enc"))
        # 3. even a DEK bob extracted earlier does not decrypt the re-keyed ciphertext
        from sdms import crypto, keyring
        with app.app_context():
            from sdms.db import get_db
            db = get_db()
            bob = db.execute("SELECT * FROM users WHERE id=?", (bob_id,)).fetchone()
            bob_keys = keyring.unlock_with_password(db, bob, PASSWORDS["bob"])
            old_dek = crypto.unwrap_key(bob_keys["enc_priv"], bob_wrapped_before)
            assert db.execute("SELECT 1 FROM document_keys WHERE doc_id=? AND user_id=?", (doc, bob_id)).fetchone() is None
        new_blob = open(_blob_path(app, doc), "rb").read()
        with pytest.raises(crypto.IntegrityError):
            crypto.decrypt(old_dek, new_blob, crypto.aad_content(doc, after["version"]))
        # 4. owner still has access and content unchanged
        assert c["alice"].get(f"/documents/{doc}/download").data == world["secret"]
        assert audit_rows(app, action="doc_revoke", target_id=doc)

    def test_time_limited_grant_expires(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        post(c["alice"], f"/documents/{doc}/share", {"username": "carol", "role": "viewer", "days": "1"})
        assert c["carol"].get(f"/documents/{doc}/download").status_code == 200
        conn = sqlite3.connect(app.config["DATABASE"])   # simulate the passage of time
        conn.execute("UPDATE permissions SET expires_at = '2000-01-01T00:00:00+00:00' WHERE user_id ="
                     " (SELECT id FROM users WHERE username='carol')")
        conn.commit()
        conn.close()
        assert c["carol"].get(f"/documents/{doc}/download").status_code == 403

    def test_disabled_account_loses_access_immediately(self, world):
        app, c = world["app"], world["c"]
        bob_id = self._ids(app)["bob"]
        assert post(c["admin"], f"/admin/users/{bob_id}/toggle", page="/admin/users").status_code == 302
        r = c["bob"].get(f"/documents/{world['doc']}/download")
        assert r.status_code == 302 and "/login" in r.headers["Location"]   # live session killed
        assert login(c["bob"], "bob").status_code == 401


# --------------------------------------------------------------------------- #
class TestScenario7AuditTampering:
    """Threat: covering tracks by editing/deleting audit records. Asset: accountability."""

    def _verify(self, app):
        with app.test_request_context():
            from sdms import audit
            return audit.verify_chain()

    def test_chain_intact_initially(self, world):
        assert self._verify(world["app"])["ok"]
        r = world["c"]["admin"].get("/admin/audit/verify")
        assert b"Chain intact" in r.data

    def test_update_and_delete_blocked_by_database(self, world):
        conn = sqlite3.connect(world["app"].config["DATABASE"])
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("UPDATE audit_log SET outcome='success' WHERE seq = 1")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE seq = 3")
        conn.close()

    def _attacker_conn(self, app):
        """Attacker with raw file access removes the triggers first."""
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("DROP TRIGGER audit_log_no_delete")
        return conn

    def test_modified_entry_detected(self, world):
        app = world["app"]
        world["c"]["carol"].get(f"/documents/{world['doc']}/download")        # leaves an access_denied entry
        conn = self._attacker_conn(app)
        conn.execute("UPDATE audit_log SET outcome='success', action='doc_view' WHERE action='access_denied'")
        conn.commit()
        conn.close()
        report = self._verify(app)
        assert not report["ok"]
        assert any("content modified" in p["problem"] for p in report["problems"])
        assert b"TAMPERING DETECTED" in world["c"]["admin"].get("/admin/audit/verify").data

    def test_deleted_entry_detected(self, world):
        conn = self._attacker_conn(world["app"])
        conn.execute("DELETE FROM audit_log WHERE seq = 5")
        conn.commit()
        conn.close()
        problems = [p["problem"] for p in self._verify(world["app"])["problems"]]
        assert any("sequence gap" in p for p in problems) and any("chain link broken" in p for p in problems)

    def test_truncated_tail_detected(self, world):
        conn = self._attacker_conn(world["app"])
        last = conn.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
        conn.execute("DELETE FROM audit_log WHERE seq > ?", (last - 3,))
        conn.commit()
        conn.close()
        assert any("truncated" in p["problem"] for p in self._verify(world["app"])["problems"])

    def test_forged_entry_without_key_detected(self, world):
        import hashlib
        import json
        conn = self._attacker_conn(world["app"])
        row = conn.execute("SELECT * FROM audit_log WHERE seq = 4").fetchone()
        # attacker recomputes a plain SHA-256 (doesn't have the HMAC key)
        fake = hashlib.sha256(json.dumps(list(row)).encode()).hexdigest()
        conn.execute("UPDATE audit_log SET actor_name='mallory', entry_hash=? WHERE seq = 4", (fake,))
        conn.commit()
        conn.close()
        problems = [p["problem"] for p in self._verify(world["app"])["problems"]]
        assert any("content modified" in p for p in problems) and any("chain link broken" in p for p in problems)


# --------------------------------------------------------------------------- #
class TestAuthenticationControls:
    def test_account_lockout_after_repeated_failures(self, world):
        c = world["app"].test_client()
        for _ in range(5):
            assert login(c, "carol", "wrong-password-xx").status_code == 401
        assert login(c, "carol").status_code == 401          # correct password, but locked
        assert audit_rows(world["app"], action="account_locked")
        assert b"Account lockout" in world["c"]["admin"].get("/admin/").data

    def test_unknown_user_and_wrong_password_look_identical(self, world):
        a = login(world["app"].test_client(), "nosuchuser", "whatever-password")
        b = login(world["app"].test_client(), "carol", "whatever-password")
        assert a.status_code == b.status_code == 401
        strip = lambda r, u: re.sub(r'value="[^"]*"', "", r.get_data(as_text=True))
        assert strip(a, "") == strip(b, "")

    def test_passwords_and_secrets_never_logged(self, world):
        dump = "".join(str(r) for r in audit_rows(world["app"]))
        for pw in PASSWORDS.values():
            assert pw not in dump
        assert world["c"]["alice_recovery"] not in dump
        assert "TOP-SECRET" not in dump and "payroll_secret" not in dump

    def test_logout_invalidates_session_server_side(self, world):
        c = world["c"]["carol"]
        sid = c.get_cookie("sdms_sid").value
        post(c, "/logout")
        stolen = world["app"].test_client()
        stolen.set_cookie("sdms_sid", sid)
        r = stolen.get("/account")
        assert r.status_code == 302 and "/login" in r.headers["Location"]

    def test_session_id_rotated_on_login(self, world):
        c = world["app"].test_client()
        c.get("/login")
        before = c.get_cookie("sdms_sid").value
        login(c, "carol")
        assert c.get_cookie("sdms_sid").value != before

    def test_password_change_keeps_documents_and_recovery_works(self, world):
        app, c, doc = world["app"], world["c"], world["doc"]
        new_pw = "Granite#Meadow-19"
        r = post(c["bob"], "/account/password", {"current": PASSWORDS["bob"], "password": new_pw, "confirm": new_pw},
                 page="/account")
        assert r.status_code == 302
        fresh = app.test_client()
        assert login(fresh, "bob", new_pw).status_code == 302
        assert fresh.get(f"/documents/{doc}/download").data == world["secret"]
        # forgot password -> recovery code
        rec = app.test_client()
        r = post(rec, "/recover", {"username": "bob", "recovery_code": c["bob_recovery"],
                                   "password": "Silver#Orchard-77", "confirm": "Silver#Orchard-77"}, page="/recover")
        assert r.status_code == 200 and b"recovery" in r.data
        assert login(rec, "bob", "Silver#Orchard-77").status_code == 302
        assert rec.get(f"/documents/{doc}/download").data == world["secret"]

    def test_key_rotation_preserves_access_and_old_signatures(self, world):
        c, doc = world["c"], world["doc"]
        assert post(c["alice"], "/account/rotate-keys", page="/account").status_code == 302
        assert c["alice"].get(f"/documents/{doc}/download").data == world["secret"]
        assert b"All checks passed" in c["alice"].get(f"/documents/{doc}/verify").data

    def test_security_headers_present(self, world):
        r = world["c"]["alice"].get("/")
        assert "script-src 'none'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["Cache-Control"] == "no-store"
        cookie = world["app"].test_client().get("/login").headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie

    def test_uploaded_html_is_served_as_attachment(self, world):
        c = world["c"]["carol"]
        doc = upload(c, "evil.html", b"<script>alert(document.cookie)</script>")
        r = c.get(f"/documents/{doc}/download")
        assert r.headers["Content-Type"] == "application/octet-stream"
        assert r.headers["Content-Disposition"].startswith("attachment")

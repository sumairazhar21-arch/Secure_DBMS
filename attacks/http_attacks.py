"""Scenarios 1, 2, 5, 6 against the LIVE server (python run.py) using the
seeded demo accounts (python manage.py seed-demo). Uses only the standard library.

    python attacks/http_attacks.py [base_url]
"""
import html as html_mod
import http.cookiejar
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request

from _common import DB, banner

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
CREDS = {"alice": "Maple#River-2026", "bob": "Copper#Falcon-88", "carol": "Velvet#Harbor-45",
         "admin": "Orchid#Lantern-71"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Browser:
    def __init__(self, name):
        self.name = name
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def req(self, method, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(BASE + path, data=body, method=method)
        try:
            with self.opener.open(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def csrf(self, path="/login"):
        _s, html = self.req("GET", path)
        m = re.search(rb'name="csrf_token" value="([^"]+)"', html)
        return m.group(1).decode() if m else ""

    def post(self, path, data, page="/account"):
        return self.req("POST", path, dict(data, csrf_token=self.csrf(page)))

    def login(self):
        status, _ = self.req("POST", "/login", {"username": self.name, "password": CREDS[self.name],
                                                "csrf_token": self.csrf("/login")})
        assert status == 302, f"login failed for {self.name}: {status}"
        return self


def show(label, status, body, expect):
    verdict = "PASS" if status == expect else "UNEXPECTED"
    content = b"CONFIDENTIAL" in body or b"salary" in body
    note = ("  (plaintext served to authorised user)" if expect == 200 else "  !! CONTENT LEAKED") if content else ""
    print(f"  [{verdict}] {label:62} -> HTTP {status} (expected {expect}){note}")

//main program
def main():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
    docs = [r["id"] for r in conn.execute("SELECT id FROM documents WHERE owner_id = ? ORDER BY created_at",
                                          (ids["alice"],))]
    if len(docs) < 3:
        sys.exit("run `python manage.py seed-demo` on a fresh instance first")
    salary, merger, handbook = docs[:3]
    alice, bob, carol, admin = (Browser(n).login() for n in ("alice", "bob", "carol", "admin"))

    banner("SCENARIO 1 - Unauthorized document access (carol has no permissions)")
    show("alice (owner) downloads salary doc", *alice.req("GET", f"/documents/{salary}/download"), 200)
    show("carol opens salary doc details", *carol.req("GET", f"/documents/{salary}"), 403)
    show("carol downloads salary doc", *carol.req("GET", f"/documents/{salary}/download"), 403)
    show("admin downloads salary doc (admins hold no keys)", *admin.req("GET", f"/documents/{salary}/download"), 403)
    anon = Browser("anon")
    s, _b = anon.req("GET", f"/documents/{salary}/download")
    show("unauthenticated request", s, _b, 302)

    banner("SCENARIO 2 - Identifier manipulation (IDOR)")
    show("bob downloads merger doc (shared with him as viewer)", *bob.req("GET", f"/documents/{merger}/download"), 200)
    show("bob edits URL: merger id -> salary id (not shared)", *bob.req("GET", f"/documents/{salary}/download"), 403)
    show("carol guesses a random UUID", *carol.req("GET", "/documents/3f2b8c1e-9a7d-4e21-b0c4-5d6e7f8a9b0c"), 403)
    show("carol path traversal in id", *carol.req("GET", "/documents/..%2f..%2fsecrets/download"), 404)
    show("carol forges share POST on alice's doc to herself",
         *carol.post(f"/documents/{salary}/share", {"username": "carol", "role": "editor"}), 403)

    banner("SCENARIO 5 - Privilege misuse")
    show("bob (viewer) uploads new version of merger doc",
         *bob.post(f"/documents/{merger}/update", {}), 403)
    show("bob (viewer) re-shares merger doc to carol",
         *bob.post(f"/documents/{merger}/share", {"username": "carol", "role": "viewer"}), 403)
    show("bob (editor) deletes handbook (owner-only)", *bob.post(f"/documents/{handbook}/delete", {}), 403)
    show("bob (editor) revokes himself from handbook... as owner op",
         *bob.post(f"/documents/{handbook}/revoke", {"user_id": ids["bob"]}), 403)
    show("alice opens admin user list", *alice.req("GET", "/admin/users"), 403)
    show("alice disables bob via admin endpoint", *alice.post(f"/admin/users/{ids['bob']}/toggle", {}), 403)
    show("alice POST delete without CSRF token", *alice.req("POST", f"/documents/{salary}/delete", {}), 400)
    show("alice escalates share role to 'owner'",
         *alice.post(f"/documents/{salary}/share", {"username": "bob", "role": "owner"}), 400)

    banner("SCENARIO 6 - Permission revocation")
    show("bob downloads merger doc BEFORE revocation", *bob.req("GET", f"/documents/{merger}/download"), 200)
    v_before = conn.execute("SELECT version, storage_name FROM documents WHERE id=?", (merger,)).fetchone()
    show("alice revokes bob (and re-keys)", *alice.post(f"/documents/{merger}/revoke", {"user_id": ids["bob"]}), 302)
    v_after = conn.execute("SELECT version, storage_name FROM documents WHERE id=?", (merger,)).fetchone()
    show("bob downloads merger doc AFTER revocation", *bob.req("GET", f"/documents/{merger}/download"), 403)
    print(f"  version {v_before['version']} -> {v_after['version']}; ciphertext file "
          f"{v_before['storage_name'][:8]}... -> {v_after['storage_name'][:8]}... (old file destroyed)")
    key = conn.execute("SELECT 1 FROM document_keys WHERE doc_id=? AND user_id=?", (merger, ids["bob"])).fetchone()
    print(f"  bob's wrapped key for the document still present: {bool(key)}")
    print("  LIMITATION: the copy bob downloaded before revocation remains in his possession.")

    banner("Admin view: alerts generated by the above (see /admin/)")
    s, html = admin.req("GET", "/admin/")
    for m in re.finditer(rb'<td><span class="sev sev-(\w+)">\w+</span></td><td>([^<]+)</td><td>([^<]+)</td>', html):
        print(f"  [{m.group(1).decode():8}] {html_mod.unescape(m.group(2).decode())}: "
              f"{html_mod.unescape(m.group(3).decode())}")


if __name__ == "__main__":
    main()

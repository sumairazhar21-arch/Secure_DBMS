import os
import re
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from sdms import create_app  # noqa: E402

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
PASSWORDS = {"alice": "Maple#River-test1", "bob": "Copper#Falcon-t22", "carol": "Velvet#Harbor-t3",
             "admin": "Orchid#Lantern-t4"}


@pytest.fixture
def app(tmp_path):
    app = create_app({"DATA_DIR": str(tmp_path), "KDF_N": 2 ** 14, "RSA_BITS": 2048, "TESTING": True})
    yield app


def csrf(client, path="/login"):
    html = client.get(path, follow_redirects=True).get_data(as_text=True)
    m = CSRF_RE.search(html)
    assert m, f"no csrf token on {path}"
    return m.group(1)


def post(client, path, data=None, page="/", **kw):
    data = dict(data or {})
    data.setdefault("csrf_token", csrf(client, page))
    return client.post(path, data=data, **kw)


def register(client, username):
    r = post(client, "/register", {"username": username, "password": PASSWORDS[username],
                                   "confirm": PASSWORDS[username]}, page="/register")
    assert r.status_code == 200, r.get_data(as_text=True)
    return re.search(r'class="recovery">([^<]+)<', r.get_data(as_text=True)).group(1)


def login(client, username, password=None):
    return post(client, "/login", {"username": username, "password": password or PASSWORDS[username]},
                page="/login")


def upload(client, filename, content, title=None):
    import io
    r = post(client, "/documents/upload",
             {"title": title or filename, "file": (io.BytesIO(content), filename)},
             content_type="multipart/form-data")
    assert r.status_code == 302, r.get_data(as_text=True)
    return r.headers["Location"].rstrip("/").split("/")[-1]


@pytest.fixture
def world(app):
    """alice owns SECRET doc, shared with bob as viewer. carol has nothing. admin exists."""
    with app.app_context():
        from flask import g
        from sdms.auth import create_user
        from sdms.db import get_db
        create_user(get_db(), "admin", PASSWORDS["admin"], "admin")
        g.pop("new_recovery_code", None)

    clients = {}
    for name in ("alice", "bob", "carol"):
        c = app.test_client()
        recovery = register(c, name)
        assert login(c, name).status_code == 302
        clients[name] = c
        clients[name + "_recovery"] = recovery
    clients["admin"] = app.test_client()
    assert login(clients["admin"], "admin").status_code == 302

    secret = b"TOP-SECRET payroll data: Employee A earns 250000"
    doc_id = upload(clients["alice"], "payroll_secret.txt", secret, title="Payroll Secret Title")
    r = post(clients["alice"], f"/documents/{doc_id}/share", {"username": "bob", "role": "viewer"})
    assert r.status_code == 302
    return {"app": app, "c": clients, "doc": doc_id, "secret": secret}


def audit_rows(app, **where):
    with app.app_context():
        from sdms.db import get_db
        sql = "SELECT * FROM audit_log WHERE 1=1" + "".join(f" AND {k} = ?" for k in where)
        return [dict(r) for r in get_db().execute(sql + " ORDER BY seq", tuple(where.values()))]

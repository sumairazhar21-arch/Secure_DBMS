"""Captures demonstration screenshots from the LIVE server with headless Edge/Chrome.

Prerequisites: fresh `python manage.py seed-demo`, `python run.py` running, and
the scenario scripts already run (so the tampered states exist):
    python attacks/http_attacks.py
    python attacks/tamper_document.py flip <salary-doc-id>
    python attacks/tamper_audit.py modify
Then: python docs/screenshots.py
"""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "attacks"))
sys.argv = sys.argv[:1]
from http_attacks import Browser  # noqa: E402

OUT = os.path.join(HERE, "screenshots")
CSS = open(os.path.join(ROOT, "sdms", "static", "style.css"), encoding="utf-8").read()
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            shutil.which("msedge") or "", shutil.which("google-chrome") or "", shutil.which("chromium") or ""]
EXE = next(p for p in BROWSERS if p and os.path.exists(p))


def capture(browser, path, name, height=900, label=None):
    status, body = browser.req("GET", path)
    html = body.decode("utf-8")
    html = re.sub(r'<link rel="stylesheet"[^>]+>', f"<style>{CSS}</style>", html)
    banner = (f'<div style="background:#111;color:#9fe;font:12px Consolas;padding:4px 10px">'
              f'GET {path}  -&gt;  HTTP {status}  (logged in as {browser.name})</div>')
    html = html.replace("<body>", "<body>" + banner, 1)
    tmp = os.path.join(tempfile.gettempdir(), f"sdms_{name}.html")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(html)
    out = os.path.join(OUT, name)
    subprocess.run([EXE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--screenshot={out}",
                    f"--window-size=1280,{height}", "file:///" + tmp.replace("\\", "/")],
                   check=True, capture_output=True, timeout=60)
    print(f"{name:28} HTTP {status}  {path}")


def main():
    os.makedirs(OUT, exist_ok=True)
    conn = sqlite3.connect(os.path.join(ROOT, "instance", "db", "sdms.sqlite3"))
    alice_id = conn.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
    salary, merger, handbook = [r[0] for r in conn.execute(
        "SELECT id FROM documents WHERE owner_id=? ORDER BY created_at", (alice_id,))][:3]
    alice, carol, admin = Browser("alice").login(), Browser("carol").login(), Browser("admin").login()

    capture(alice, "/", "01_dashboard.png", 820)
    capture(alice, f"/documents/{handbook}", "02_document.png", 1000)
    capture(alice, f"/documents/{handbook}/verify", "03_verify_ok.png", 640)
    capture(carol, f"/documents/{salary}/download", "06_denied.png", 420)
    capture(alice, f"/documents/{salary}/download", "07_integrity_fail.png", 470)
    capture(alice, f"/documents/{salary}/verify", "07b_verify_fail.png", 640)
    capture(admin, "/admin/", "04_admin_dashboard.png", 760)
    capture(admin, "/admin/audit?outcome=denied", "05_admin_audit.png", 900)
    capture(admin, "/admin/audit/verify", "08_audit_tamper.png", 420)
    capture(admin, "/admin/integrity", "09_admin_integrity.png", 480)
    capture(admin, "/admin/users", "10_admin_users.png", 480)


if __name__ == "__main__":
    main()

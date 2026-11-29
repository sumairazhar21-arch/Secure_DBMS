"""Generates the report diagrams (docs/img/*.png and *.svg).

Diagrams are written as SVG, then rendered to PNG with headless Edge/Chrome so the
project needs no plotting dependency.  Run: python docs/diagrams.py
"""
import os
import shutil
import subprocess
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "img")
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            shutil.which("msedge") or "", shutil.which("google-chrome") or "", shutil.which("chromium") or ""]

INK, MUTED, RED = "#1d2433", "#5b6478", "#b42318"
FILL = {"blue": "#e3ecfb", "green": "#e1f3e7", "orange": "#fdf0dc", "grey": "#eef0f4", "red": "#fde6e3",
        "white": "#ffffff"}


class SVG:
    def __init__(self, w, h, title):
        self.w, self.h = w, h
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="Segoe UI, Arial, sans-serif">',
            '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker>'
            '<marker id="r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{RED}"/></marker>'
            '<marker id="g" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{MUTED}"/></marker></defs>',
            f'<rect width="{w}" height="{h}" fill="#fff"/>',
            f'<text x="{w / 2}" y="32" text-anchor="middle" font-size="21" font-weight="700" fill="{INK}">'
            f'{escape(title)}</text>']

    def zone(self, x, y, w, h, label, fill):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{FILL[fill]}" '
                          f'stroke="#8a94a8" stroke-width="1.5" stroke-dasharray="7 5"/>')
        self.parts.append(f'<text x="{x + 14}" y="{y + 22}" font-size="13.5" font-style="italic" '
                          f'fill="{MUTED}">{escape(label)}</text>')

    def box(self, x, y, w, h, title, lines=(), fill="white", stroke=INK, fs=13.5):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="9" fill="{FILL[fill]}" '
                          f'stroke="{stroke}" stroke-width="1.6"/>')
        self.parts.append(f'<text x="{x + w / 2}" y="{y + 26}" text-anchor="middle" font-size="{fs + 2}" '
                          f'font-weight="700" fill="{INK}">{escape(title)}</text>')
        for i, line in enumerate(lines):
            self.parts.append(f'<text x="{x + w / 2}" y="{y + 50 + i * (fs + 6)}" text-anchor="middle" '
                              f'font-size="{fs}" fill="{INK}">{escape(line)}</text>')

    def arrow(self, x1, y1, x2, y2, label="", color="a", both=False, dash=False, lx=0, ly=0, curve=0):
        stroke = {"a": INK, "r": RED, "g": MUTED}[color]
        start = f'marker-start="url(#{color})"' if both else ""
        d = f"M{x1},{y1} L{x2},{y2}"
        if curve:
            mx, my = (x1 + x2) / 2 + curve, (y1 + y2) / 2 - curve
            d = f"M{x1},{y1} Q{mx},{my} {x2},{y2}"
        self.parts.append(f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="1.8" '
                          f'{"stroke-dasharray=\"6 4\"" if dash else ""} marker-end="url(#{color})" {start}/>')
        if label:
            cx, cy = (x1 + x2) / 2 + lx, (y1 + y2) / 2 + ly
            for i, part in enumerate(label.split("\n")):
                yy = cy + i * 16 - (len(label.split("\n")) - 1) * 8
                width = len(part) * 6.6 + 10
                self.parts.append(f'<rect x="{cx - width / 2}" y="{yy - 12}" width="{width}" height="16" '
                                  f'fill="#fff" opacity="0.92"/>')
                self.parts.append(f'<text x="{cx}" y="{yy}" text-anchor="middle" font-size="12" '
                                  f'fill="{stroke}">{escape(part)}</text>')

    def path(self, points, label="", color="a", dash=False, lx=0, ly=0, label_at=0):
        """Orthogonal multi-segment arrow; label placed at the midpoint of segment `label_at`."""
        stroke = {"a": INK, "r": RED, "g": MUTED}[color]
        d = "M" + " L".join(f"{x},{y}" for x, y in points)
        self.parts.append(f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="1.8" '
                          f'{"stroke-dasharray=\"6 4\"" if dash else ""} marker-end="url(#{color})"/>')
        if label:
            (x1, y1), (x2, y2) = points[label_at], points[label_at + 1]
            cx, cy = (x1 + x2) / 2 + lx, (y1 + y2) / 2 + ly
            width = len(label) * 6.6 + 10
            self.parts.append(f'<rect x="{cx - width / 2}" y="{cy - 12}" width="{width}" height="16" '
                              f'fill="#fff" opacity="0.95"/>')
            self.parts.append(f'<text x="{cx}" y="{cy}" text-anchor="middle" font-size="12" '
                              f'fill="{stroke}">{escape(label)}</text>')

    def text(self, x, y, s, size=14, color=INK, anchor="start", weight="400"):
        self.parts.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{color}">{escape(s)}</text>')

    def save(self, name):
        svg = "\n".join(self.parts + ["</svg>"])
        svg_path = os.path.join(OUT, name + ".svg")
        with open(svg_path, "w", encoding="utf-8") as f:
            f.write(svg)
        html_path = os.path.join(OUT, name + ".render.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(f'<!doctype html><html><body style="margin:0">{svg}</body></html>')
        exe = next((p for p in BROWSERS if p and os.path.exists(p)), None)
        if exe:
            subprocess.run([exe, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                            "--force-device-scale-factor=2", f"--screenshot={os.path.join(OUT, name + '.png')}",
                            f"--window-size={self.w},{self.h}", "file:///" + html_path.replace("\\", "/")],
                           check=True, capture_output=True, timeout=60)
            os.remove(html_path)
            print("wrote", name + ".png / .svg")
        else:
            print("wrote", name + ".svg (no Edge/Chrome found to render PNG)")


def architecture():
    s = SVG(1300, 830, "SDMS - system architecture, data flows and trust boundaries")
    s.zone(20, 55, 250, 755, "Untrusted: client side", "red")
    s.zone(300, 55, 640, 480, "Trusted: application server (process memory)", "green")
    s.zone(970, 55, 310, 480, "Restricted: secrets", "grey")
    s.zone(300, 560, 980, 250, "Persistent storage (assumed exposable: backups, insiders)", "orange")

    s.box(45, 100, 200, 150, "Web browser", ["users: owner /", "editor / viewer", "administrators"])
    s.box(45, 560, 200, 150, "Attacker", ["IDOR, CSRF, brute", "force, privilege", "misuse, stolen backups"],
          stroke=RED)
    s.box(325, 95, 280, 195, "Auth & Sessions", ["Argon2id password check", "lockout + per-IP throttle",
                                                 "server-side sessions:", "unlocked keys in RAM only"], "blue")
    s.box(635, 95, 280, 195, "Authorization", ["RBAC: admin | user", "DAC: owner / editor / viewer",
                                               "+ expiry; re-checked on", "EVERY request (from DB)"], "blue")
    s.box(325, 320, 280, 195, "Document service", ["AES-256-GCM content + meta", "fresh DEK per version",
                                                   "RSA-OAEP key wrapping", "Ed25519 signatures"], "blue")
    s.box(635, 320, 280, 195, "Audit & monitoring", ["append-only log", "HMAC-SHA256 hash chain",
                                                     "external head anchor", "alert rules, admin console"], "blue")
    s.box(995, 95, 260, 195, "secrets/ directory", ["audit_hmac.key", "audit_anchor.json",
                                                    "not in DB or DB backups"])
    s.box(995, 320, 260, 195, "Users' own secrets", ["passwords and", "recovery codes", "never stored by SDMS;",
                                                     "typed at login to unlock", "the user's UMK in RAM"])
    s.box(325, 605, 440, 185, "Encrypted blob storage", ["storage/<random 128-bit name>.enc",
                                                         "nonce || AES-GCM ciphertext || tag",
                                                         "no plaintext, no filenames,",
                                                         "no link to owner without the DB"], fs=13)
    s.box(800, 605, 455, 185, "SQLite database", ["users: Argon2id hash, wrapped UMK + keys",
                                                  "documents: encrypted meta, hashes, signature",
                                                  "document_keys: RSA-wrapped DEKs; permissions",
                                                  "audit_log (+ append-only triggers)"], fs=13)

    s.arrow(245, 175, 325, 175, "HTTPS, cookie\n+ CSRF token", both=True, ly=-28)
    s.arrow(245, 600, 325, 270, "forged /\nprobing requests", color="r", lx=-22)
    s.arrow(605, 192, 635, 192)
    s.arrow(700, 290, 545, 320, "authorised\noperation", lx=40, ly=-2)
    s.arrow(605, 418, 635, 418)
    s.arrow(430, 515, 430, 605, "ciphertext only", lx=60)
    s.arrow(570, 515, 860, 605, "wrapped keys,\nencrypted meta", lx=-30, ly=8)
    s.arrow(800, 515, 1000, 605, "chained\nentries", lx=40, ly=-6)
    s.arrow(915, 360, 995, 230, "HMAC key\n/ anchor", lx=-8, ly=-6)
    s.save("architecture")


def key_hierarchy():
    s = SVG(1240, 640, "SDMS - key hierarchy (everything stored is wrapped by the level above)")
    s.box(30, 80, 220, 100, "Password", ["user-memorised"])
    s.box(30, 250, 220, 100, "Recovery code", ["120-bit, shown once"])
    s.box(320, 80, 230, 100, "KEK_pw", ["scrypt N=2^15, r=8, p=1"], "grey")
    s.box(320, 250, 230, 100, "KEK_rc", ["scrypt, separate salt"], "grey")
    s.box(630, 160, 230, 110, "UMK", ["random 256-bit", "user master key"], "orange")
    s.box(950, 70, 260, 110, "RSA-3072 private key", ["unwraps DEKs (OAEP)"], "green")
    s.box(950, 250, 260, 110, "Ed25519 private key", ["signs document versions"], "green")
    s.box(320, 470, 250, 120, "document_keys", ["RSA-OAEP(pub_user, DEK)", "one row per authorised user"])
    s.box(630, 470, 230, 120, "DEK (per version)", ["random 256-bit", "AES-256-GCM key"], "blue")
    s.box(950, 470, 260, 120, "Document version", ["content -> storage/*.enc", "metadata -> DB (encrypted)"])
    s.arrow(250, 130, 320, 130)
    s.arrow(250, 300, 320, 300)
    s.arrow(550, 130, 630, 195, "AES-GCM unwrap", ly=-14)
    s.arrow(550, 300, 630, 240, "AES-GCM unwrap", ly=16)
    s.arrow(860, 195, 950, 125, "decrypts", ly=-8)
    s.arrow(860, 240, 950, 305, "decrypts", ly=8)
    s.path([(1210, 125), (1228, 125), (1228, 415), (445, 415), (445, 470)],
           "unwraps the user's own row", label_at=2, lx=-150)
    s.arrow(570, 530, 630, 530)
    s.arrow(860, 530, 950, 530, "encrypts", ly=-12)
    s.arrow(1080, 360, 1080, 470, "signs hashes of", lx=62, ly=-32)
    s.save("key_hierarchy")


def data_flow():
    s = SVG(1240, 520, "SDMS - protection steps on upload and download")
    up = ["1  authenticate session (server-side)", "2  RBAC: system role must be 'user'",
          "3  DEK <- random 256 bits", "4  AES-GCM(content), AES-GCM(metadata)",
          "5  Ed25519 sign(id, v, owner, H(ct), H(meta))", "6  wrap DEK for owner (RSA-OAEP)",
          "7  write storage file, insert DB rows", "8  audit: doc_upload"]
    down = ["1  authenticate session (server-side)", "2  authorize_document(id, 'read')",
            "3  check H(ct), H(meta) and signature", "4  unwrap own DEK (RSA-OAEP)",
            "5  AES-GCM decrypt metadata + content", "6  compare plaintext SHA-256",
            "7  audit: doc_download", "8  send as attachment, Cache-Control: no-store"]
    s.box(30, 60, 575, 400, "Upload", [], "blue")
    s.box(635, 60, 575, 400, "Download", [], "green")
    for i, line in enumerate(up):
        s.text(60, 125 + i * 40, line, 16)
    for i, line in enumerate(down):
        s.text(665, 125 + i * 40, line, 16)
    s.text(922, 490, "fail at step 2 -> HTTP 403 + access_denied;  fail at steps 3-6 -> HTTP 409 + integrity_failure",
           13, RED, "middle")
    s.save("data_flow")


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    architecture()
    key_hierarchy()
    data_flow()

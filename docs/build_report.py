"""Builds the project report: Roll#01_Roll#02_Roll#03_IS_Project.docx

    python docs/diagrams.py        (once, to produce docs/img/*.png via headless Edge/Chrome)
    python docs/build_report.py

Edit TEAM below with your names and roll numbers before submitting.
"""
import glob
import os

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
IMG = os.path.join(HERE, "img")
EVID = os.path.join(HERE, "evidence")
SHOTS = os.path.join(HERE, "screenshots")

TEAM = [
    ("23F-0675", "M. Sumair"),
    ("23F-0626", "Suleman"),
    ("23F-0706", "M. Usman")
]
OUTFILE = os.path.join(ROOT, "_".join(r for r, _ in TEAM) + "_IS_Project.docx")

doc = Document()
st = doc.styles["Normal"]
st.font.name = "Calibri"
st.font.size = Pt(10.5)
for s in doc.sections:
    s.left_margin = s.right_margin = Cm(2.2)
    s.top_margin = s.bottom_margin = Cm(2.0)

ACCENT = RGBColor(0x1F, 0x3A, 0x6B)


# ------------------------------------------------------------------ helpers --
def H(text, level=1):
    h = doc.add_heading(text, level=level)
    for r in h.runs:
        r.font.color.rgb = ACCENT
    return h


def P(text="", bold_prefix=None, italic=False, size=None, align=None):
    p = doc.add_paragraph()
    if bold_prefix:
        r = p.add_run(bold_prefix)
        r.bold = True
    r = p.add_run(text)
    r.italic = italic
    if size:
        r.font.size = Pt(size)
    if align:
        p.alignment = align
    p.paragraph_format.space_after = Pt(5)
    return p


def B(text, bold_prefix=None, level=0):
    p = doc.add_paragraph(style="List Bullet" if level == 0 else "List Bullet 2")
    if bold_prefix:
        p.add_run(bold_prefix).bold = True
    p.add_run(text)
    p.paragraph_format.space_after = Pt(2)
    return p


_num = {"n": 0}


def N_reset():
    _num["n"] = 0


def N(text, bold_prefix=None):
    """Explicitly numbered item (Word's List Number would continue across lists)."""
    _num["n"] += 1
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.9)
    p.paragraph_format.first_line_indent = Cm(-0.6)
    p.paragraph_format.space_after = Pt(2)
    p.add_run(f"{_num['n']}.  ")
    if bold_prefix:
        p.add_run(bold_prefix).bold = True
    p.add_run(text)
    return p


def shade(cell, hex_color):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tcPr.append(shd)


def T(headers, rows, widths=None, size=9):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        r = c.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(size)
        shade(c, "DCE6F5")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            para = cells[i].paragraphs[0]
            text = str(v)
            if text.startswith("**") and "**" in text[2:]:
                end = text.index("**", 2)
                para.add_run(text[2:end]).bold = True
                text = text[end + 2:]
            para.add_run(text).font.size = Pt(size)
            for run in para.runs:
                run.font.size = Pt(size)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def CODE(text, size=7.5):
    for chunk in text.rstrip().split("\n"):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.left_indent = Cm(0.4)
        r = p.add_run(chunk if chunk else " ")
        r.font.name = "Consolas"
        r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
        r.font.size = Pt(size)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def IMGF(path, caption, width=16.5):
    if os.path.exists(path):
        doc.add_picture(path, width=Cm(width))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    else:
        P(f"[Insert image: {os.path.basename(path)}]", italic=True)
    P(caption, italic=True, size=9, align=WD_ALIGN_PARAGRAPH.CENTER)


def evidence(name, start=None, end=None, max_lines=60):
    path = os.path.join(EVID, name)
    if not os.path.exists(path):
        P(f"[evidence file {name} not found - run the attack scripts]", italic=True)
        return
    with open(path, encoding="utf-8-sig") as f:
        lines = f.read().splitlines()
    if start:
        idx = next((i for i, l in enumerate(lines) if start in l), 0)
        lines = lines[idx:]
    if end:
        idx = next((i for i, l in enumerate(lines[1:], 1) if end in l), len(lines))
        lines = lines[:idx]
    if len(lines) > max_lines:
        lines = lines[:max_lines] + ["   ... (truncated - full output in docs/evidence/" + name + ")"]
    CODE("\n".join(lines))


def shot(name, caption):
    path = os.path.join(SHOTS, name)
    if os.path.exists(path):
        IMGF(path, caption, width=15.5)


def page_break():
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# =============================================================== TITLE PAGE ==
for _ in range(4):
    doc.add_paragraph()
P("National University of Computer & Emerging Sciences", size=14, align=WD_ALIGN_PARAGRAPH.CENTER)
P("Chiniot - Faisalabad Campus", size=11, align=WD_ALIGN_PARAGRAPH.CENTER)
doc.add_paragraph()
t = doc.add_paragraph()
t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("CS3002 - Information Security\nSemester Project Report")
r.font.size = Pt(16)
r.bold = True
t = doc.add_paragraph()
t.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = t.add_run("Design and Implementation of a\nSecure Document Management System (SDMS)")
r.font.size = Pt(20)
r.bold = True
r.font.color.rgb = ACCENT
doc.add_paragraph()
P("Group members", size=12, align=WD_ALIGN_PARAGRAPH.CENTER).runs[0].bold = True
for roll, name in TEAM:
    P(f"{roll}    {name}", size=12, align=WD_ALIGN_PARAGRAPH.CENTER)
doc.add_paragraph()
P("Submission date: 29 November 2026", size=11, align=WD_ALIGN_PARAGRAPH.CENTER)
P("\"The objective is not to build the largest system. It is to build a defensible one.\"",
  italic=True, size=10, align=WD_ALIGN_PARAGRAPH.CENTER)
page_break()

# ================================================================ CONTENTS ==
H("Contents", 1)
for line in ["1. Executive summary",
             "2. Part 1 - Security research and design",
             "3. System architecture",
             "4. Threat model",
             "5. Database and storage design",
             "6. Cryptographic design",
             "7. Access-control design",
             "8. Part 2 - Implementation",
             "9. Part 3 - Security testing and adversarial demonstration",
             "10. Part 4 - Design decision records",
             "11. Limitations and future work",
             "12. References and acknowledgements",
             "Appendix A - Setup and run instructions"]:
    P(line)
page_break()

# =========================================================== 1. SUMMARY ==
H("1. Executive summary", 1)
P("SDMS is a working web application in which users upload, store, retrieve, share and delete confidential "
  "documents. It answers each of the project's five design questions with a deliberate, testable design:")
B("Every document version is encrypted on the server with its own random AES-256-GCM key before it touches disk. "
  "The ciphertext lives in a separate storage area under a random name; the database holds only encrypted "
  "metadata and wrapped keys.", "Confidentiality at rest. ")
B("A document key is wrapped (RSA-3072-OAEP) for each authorised user's public key. A user's private keys are "
  "themselves encrypted under a master key that can only be unlocked with that user's password (or a one-time "
  "recovery code). The server never stores a usable private key, and a stolen database plus storage reveals no "
  "document content.", "End-to-end key custody. ")
B("AES-GCM authenticates every byte (bound to document ID and version), and each version record is "
  "signed with the uploader's Ed25519 key, so modification, swapping and roll-back are all detected.",
  "Integrity. ")
B("System roles (RBAC: admin, user) are combined with owner-controlled per-document roles (DAC: owner, editor, "
  "viewer, with optional expiry). A single authorization function, re-evaluated against the database on every "
  "request, guards every document operation.", "Access control. ")
B("Revoking a user deletes their permission and their wrapped key, and re-encrypts the document under a new "
  "key, so even key material they may have extracted earlier no longer decrypts the stored copy.",
  "Revocation. ")
B("Administrators can manage accounts and investigate activity, but hold no document keys and cannot read "
  "documents. This is enforced cryptographically, not only by policy.", "Least privilege. ")
B("An append-only (trigger-enforced), HMAC-SHA256 hash-chained audit log with an external head anchor detects "
  "modification, deletion and truncation. Rule-based alerts flag probing, brute-force and integrity events.",
  "Accountability. ")
P("All seven adversarial scenarios required by Part 3 were executed against our own instance using controlled "
  "test accounts. The system behaved as designed in every case: 46 of 46 automated tests passed, and the live "
  "HTTP attack script produced the expected outcome for every probe. The remaining residual risks, chiefly "
  "server-memory compromise, copies downloaded before revocation and metadata leakage, are stated openly in "
  "Sections 9 and 11.")
page_break()

# ===================================================== 2. PART 1 RESEARCH ==
H("2. Part 1 - Security research and design", 1)
P("For each problem area we document the alternatives considered, the selected approach and the reasons for it, "
  "and the limitations. Answers to the specific questions in the brief are given in order.")

# ---- 2.1
H("2.1 Data storage and confidentiality", 2)
T(["Alternative", "Assessment"], [
    ["Store original files on disk / BLOBs in DB", "Simplest, but any disk, backup or DB leak exposes everything. Rejected."],
    ["Full-disk / database (TDE) encryption only", "Protects against stolen disks, but is transparent to anyone with OS/DB access, "
     "including insiders and attackers who compromise the host. Useful as an extra layer, insufficient alone."],
    ["Server-side encryption with one master key", "Protects backups, but a single key decrypts everything and "
     "administrators can read all documents. Rejected as the primary design."],
    ["Client-side (browser) end-to-end encryption", "Strongest against server compromise, but requires a trusted JS "
     "crypto client and complex key distribution, and the server could still serve malicious JS. Considered (see DDR-7)."],
    ["**Selected: per-document envelope encryption with per-user wrapped keys, ciphertext stored separately from the DB**",
     "Data is protected at rest against storage and DB compromise, administrators cannot decrypt, and the server can "
     "still enforce policy and verify integrity."],
], widths=[5.5, 11])
B("Each upload is stored as an opaque file storage/<128-bit random hex>.enc containing nonce || AES-256-GCM "
  "ciphertext || tag. File names are random so they reveal neither the owner, the title nor the document ID.",
  "Q1 How are documents stored? ")
B("Only in protected (encrypted) form. Plaintext exists only in server memory for the duration of an upload or "
  "download request and is never written to a temporary file.", "Q2 Original or protected form? ")
B("In the application server, immediately after the upload is received and before any persistence (the "
  "encryption boundary is the docservice.seal() call). Decryption happens only after authorization and integrity "
  "checks succeed.", "Q3 Where does protection take place? ")
B("The database stores account records (Argon2id hash, wrapped key material, public keys), document records "
  "(owner, version, encrypted metadata blob, ciphertext and metadata hashes, signature), wrapped document keys, "
  "permissions and the audit log. Stored separately: document ciphertext (storage directory) and server secrets "
  "(audit HMAC key and audit anchor in a restricted secrets directory). Users' passwords and recovery codes are "
  "never stored. See Section 5.", "Q4 What goes in the DB vs elsewhere? ")
B("Storage only: random-named, high-entropy blobs, their sizes (+28 bytes) and timestamps; nothing about owners, "
  "names or content. Storage + database: additionally usernames, roles, who-shares-with-whom, version counts, "
  "approximate sizes and audit events (by ID). Contents, titles and filenames stay encrypted, and private keys are "
  "unusable without a password. Demonstrated in Scenario 3.", "Q5 What does a storage compromise reveal? ")
P("Limitations: metadata (sizes, timing, sharing graph) is visible to a DB attacker; padding and an encrypted ACL "
  "would reduce this at significant complexity cost. Secure deletion on SSDs is best-effort, which is why deletion "
  "also destroys every wrapped key (crypto-shredding).", italic=True)

# ---- 2.2
H("2.2 Cryptographic protection", 2)
T(["Need", "Alternatives considered", "Selected", "Why"], [
    ["Bulk encryption", "AES-CBC + HMAC; ChaCha20-Poly1305; AES-GCM",
     "AES-256-GCM", "AEAD gives confidentiality and integrity in one primitive; hardware-accelerated; NIST SP 800-38D. "
     "CBC+HMAC is easy to compose wrongly."],
    ["Key distribution / sharing", "One shared server key; per-user symmetric keys; RSA-OAEP; X25519 ECIES",
     "RSA-3072-OAEP (SHA-256) key wrapping", "Sharing needs only the recipient's public key; available directly in the "
     "library without a custom construction; 3072 bits is about 128-bit security (NIST SP 800-57)."],
    ["Authenticity of stored versions", "Plain SHA-256 in DB; HMAC with server key; RSA-PSS; Ed25519",
     "Ed25519 signature + SHA-256", "Attributable to the signer; a DB attacker cannot forge it; fast and small (RFC 8032). "
     "A plain hash can simply be recomputed by an attacker."],
    ["Password storage", "SHA-256+salt; bcrypt; PBKDF2; scrypt; Argon2id", "Argon2id (m=64 MiB, t=3, p=4)",
     "Memory-hard, OWASP and RFC 9106 recommended; resists GPU cracking."],
    ["Key derivation from password", "PBKDF2; scrypt; Argon2id raw", "scrypt (N=2^15, r=8, p=1)",
     "Memory-hard KDF in the same audited library; independent salt from the login hash."],
    ["Audit integrity", "Plain hash chain; HMAC chain; signatures; external WORM", "HMAC-SHA256 chain + external anchor",
     "A plain hash chain can be recomputed after editing; HMAC requires a key kept outside the DB."],
], widths=[2.6, 4.2, 3.2, 6.5], size=8.5)
B("Only users holding a wrapped copy of the document's DEK can decrypt it, and unwrapping requires their RSA "
  "private key, which requires their password. The server additionally refuses to serve content to anyone the ACL "
  "does not permit, so two independent controls must both fail.", "Q1 Only authorised users can read: ")
B("Three layers. (a) The AES-GCM tag fails on any change to ciphertext or associated data. The associated data "
  "binds doc_id and version, so swapping blobs between documents or replaying an old version is detected. "
  "(b) SHA-256 of the ciphertext and encrypted metadata are recorded. (c) Those hashes, plus doc ID, version, "
  "owner, signer and time, are signed with Ed25519. Administrators can check (b) and (c) without any key.",
  "Q2 Detecting modification: ")
B("Key hierarchy: password and recovery code -> scrypt -> KEKs -> user master key (UMK) -> RSA and Ed25519 private "
  "keys; per-version DEKs wrapped per user. Keys are generated with the OS CSPRNG via the library, unlocked into "
  "server memory only at login, and discarded on logout or timeout. See Section 6.", "Q3 Managing key material: ")
B("Forgotten password: the recovery code unwraps the UMK, so access is kept and a new recovery code is issued. "
  "Compromised password: change it (only the UMK is re-wrapped) and all other sessions are terminated; an admin "
  "can also disable the account immediately. Compromised private key: 'Rotate keys' generates new key pairs, "
  "re-wraps every DEK the user holds and retires the old signing key (its public half is kept to verify old "
  "signatures). Lost password AND recovery code: by design no one, including administrators, can recover the "
  "keys. Documents shared with others remain available to them, and the owner's copies are lost.",
  "Q4 Compromise or loss: ")
B("The client performs only TLS (transport). All document cryptography runs on the server, so the server is "
  "trusted while a user is logged in. We chose this over browser-side encryption for implementability and "
  "auditability within the project scope; the trade-off is analysed in DDR-7.", "Q5 Client vs server: ")

# ---- 2.3
H("2.3 Authentication and authorization", 2)
T(["Model", "Assessment for SDMS"], [
    ["DAC only", "Natural for document ownership, but cannot express system functions such as administration."],
    ["RBAC only", "Good for system functions; per-document sharing would need one role per document."],
    ["ABAC", "Most expressive (time, department, classification), but heavier to implement and audit. Expiry, a simple "
     "attribute, is supported."],
    ["**Selected: RBAC (system) + DAC (per document, owner-granted) + expiry attribute**",
     "Matches how documents are actually used; small, auditable policy table; least privilege by default."],
], widths=[5, 11.5])
B("Username and password, verified against an Argon2id hash. Accounts lock for 15 minutes after 5 failures, "
  "failures are also throttled per IP, and responses are uniform so attackers cannot enumerate usernames. A random "
  "256-bit session ID in an HttpOnly, SameSite=Strict cookie is rotated at login. Sessions are server-side, with a "
  "15-minute idle and 8-hour absolute timeout.", "Q1 Verifying identity: ")
B("'admin' and 'user' are system roles stored on the account. Owner, editor and viewer are per-document "
  "relationships: owner from documents.owner_id, editor and viewer from the permissions table.",
  "Q2 Admin / owner / editor / viewer: ")
B("Every document route calls authorize_document(doc_id, action), which loads the document and computes the "
  "caller's effective role from the database. Unknown and forbidden IDs return the same 403, so the endpoint "
  "cannot be used as an oracle. Random UUIDs make guessing impractical, but authorization does not depend on "
  "them.", "Q3 Preventing access to others' documents: ")
B("A single policy table (DOCUMENT_POLICY) maps each action to allowed roles. The check runs server-side on every "
  "request, and nothing is cached in the session or trusted from hidden form fields. Hiding buttons in the UI is "
  "cosmetic only; the tests call the endpoints directly.", "Q4 Checked on every operation: ")
B("Yes. Revocation takes effect on the very next request and is backed by re-encryption (Section 2.4).",
  "Q5 Revocation: ")

# ---- 2.4
H("2.4 Secure document sharing", 2)
T(["Alternative", "Assessment"], [
    ["Public / bearer download links", "Anyone who obtains the URL (browser history, logs, Referer, forwarding) gets the "
     "file; hard to revoke. Rejected."],
    ["Signed, expiring URLs", "Better, but still bearer tokens; leakage within the validity window is enough."],
    ["**Selected: identity-bound sharing - ACL entry + DEK wrapped for the recipient's public key**",
     "Access always requires the recipient's authenticated session AND their private key; revocable and auditable."],
], widths=[5.5, 11])
B("The owner enters a username and role (viewer or editor) and an optional expiry in days. The server unwraps "
  "the DEK with the owner's private key, wraps it with the recipient's public key, and records the ACL entry.",
  "Q1 How sharing works: ")
B("Server-side authorization on every request, plus cryptography: without a wrapped key a user cannot decrypt "
  "even if they obtain the ciphertext. Only owners may share; editors and viewers cannot re-share.",
  "Q2 Enforcement: ")
B("They receive 403 and the attempt is logged as access_denied. The revoked user's wrapped key is destroyed and "
  "the document is re-encrypted under a new DEK (new version and new storage file; the old file is overwritten "
  "and deleted). Expired grants are treated exactly like revoked ones.", "Q3 After revocation: ")
B("Bearer URLs leak through history, proxies, logs, Referer headers, chat previews and forwarding, and they "
  "bypass identity checks. SDMS issues no bearer links: download URLs contain only the document ID and are useless "
  "without an authorised session. Referrer-Policy: no-referrer is set.", "Q4 Risks of links: ")
B("Decryption happens in memory, with no temporary files. Responses are sent as Content-Disposition: attachment, "
  "application/octet-stream, X-Content-Type-Options: nosniff and Cache-Control: no-store, so the browser does not "
  "cache them and uploaded HTML or SVG cannot execute in our origin. Limitation: once downloaded, a copy is outside "
  "our control. Every download is audited, so possession can be traced.", "Q5 Downloads and temporary copies: ")

# ---- 2.5
H("2.5 Auditing and accountability", 2)
B("Logins (success, failure, lockout, throttling), logout, registration, password change, recovery and key "
  "rotation; document upload, view, download, update, share, revoke, verify and delete; every access denial; "
  "integrity failures; CSRF failures; and administrator actions, including viewing the audit log itself. Each "
  "entry has timestamp, actor, IP, action, target, outcome and minimal details.", "Q1 What is recorded: ")
B("(a) The application never updates or deletes audit rows. (b) SQLite triggers refuse UPDATE and DELETE on "
  "audit_log. (c) Each entry stores an HMAC-SHA256 over its content plus the previous entry's hash, keyed with a "
  "secret outside the database. (d) The latest sequence number and hash are written to an anchor file outside the "
  "database, so tail truncation is detected. Any edit, deletion or truncation is reported by the verifier "
  "(Scenario 7).", "Q2 Protection: ")
B("The full trail with filters (actor, action, outcome, target), the chain verification report, ciphertext "
  "integrity scans, account status (locked, disabled, active sessions) and alerts. Administrators see document IDs "
  "and owners, but not titles, filenames or contents.", "Q3 What admins investigate: ")
B("No. Administrators are deliberately given no document permissions and no wrapped keys, so they cannot decrypt "
  "documents even by querying the database directly. This applies least privilege and separation of duties, and "
  "limits the damage from a compromised admin account.", "Q4 Should admins read everything? ")
B("Legitimate access appears as success entries by users who hold a permission. Suspicious patterns are surfaced "
  "by rules over the log: repeated failed logins per user or IP, lockouts, repeated access_denied across several "
  "IDs (ID probing or privilege misuse), any integrity_failure, bulk downloading (20 or more per hour), CSRF "
  "failures and out-of-hours logins.", "Q5 Legitimate vs suspicious: ")
P("Passwords, recovery codes, keys, filenames, titles and document contents are never written to the log; an "
  "automated test asserts this.", italic=True)
page_break()

# ========================================================= 3. ARCHITECTURE ==
H("3. System architecture", 1)
IMGF(os.path.join(IMG, "architecture.png"), "Figure 1 - Components, data flows and trust boundaries")
P("Components:")
B("Untrusted. Talks to the server only over HTTP(S), with a session cookie and CSRF token.", "Browser client: ")
B("Argon2id verification, lockout, recovery and an in-memory session store holding each logged-in user's "
  "unlocked keys.", "Auth & session manager: ")
B("A single policy evaluated against the database on every request.", "Authorization (RBAC + DAC): ")
B("Encryption, key wrapping, signing, storage and verification.", "Document service: ")
B("Hash-chained log, verification and alert rules.", "Audit & monitoring: ")
B("Metadata, wrapped keys, ACL and audit log.", "SQLite database: ")
B("Ciphertext files only.", "Blob storage: ")
B("Audit HMAC key and anchor, kept outside the database.", "Secrets directory: ")
IMGF(os.path.join(IMG, "data_flow.png"), "Figure 2 - Protection steps on upload and download", width=15)

# =========================================================== 4. THREAT MODEL ==
H("4. Threat model", 1)
H("4.1 Assets", 2)
T(["Asset", "Security property", "Where"], [
    ["Document contents", "Confidentiality, integrity", "storage/*.enc"],
    ["Document metadata (title, filename, size, hash)", "Confidentiality, integrity", "documents.meta_blob (encrypted)"],
    ["User credentials (passwords, recovery codes)", "Confidentiality", "users' memory only; Argon2id hash in DB"],
    ["Private keys / UMK", "Confidentiality", "DB (encrypted); server RAM while logged in"],
    ["Access-control lists", "Integrity", "permissions, document_keys"],
    ["Audit trail", "Integrity, availability", "audit_log + secrets/"],
    ["Sessions", "Confidentiality, integrity", "server RAM + cookie"],
], widths=[6, 4.5, 6])
H("4.2 Trust boundaries and assumptions", 2)
B("Browser to server (network): untrusted input; TLS assumed in deployment.")
B("Server process to persistent storage: the DB and storage are assumed exposable (backups, misconfiguration, "
  "insider with file access).")
B("Server process to secrets directory: assumed to have stricter OS permissions than the DB and not included in "
  "DB backups.")
B("Trust assumption: the running server process and the host OS are trusted while users are logged in. An "
  "attacker with live root access to the server could capture keys from memory (see limitations).")
H("4.3 Adversaries", 2)
T(["Adversary", "Capability"], [
    ["Outsider", "Anonymous HTTP access; brute force; CSRF via a malicious site"],
    ["Malicious / curious user", "Valid account; manipulates IDs, forms and parameters; keeps copies"],
    ["Revoked collaborator", "Formerly authorised; may have retained downloaded files or key material"],
    ["Storage / backup thief", "Read (or write) access to DB file and/or storage directory"],
    ["Malicious / compromised administrator", "Admin account; may try to read documents or hide actions"],
    ["Log tamperer", "Write access to DB file; tries to alter or delete audit entries"],
], widths=[5, 11.5])
H("4.4 Threats and mitigations (STRIDE)", 2)
T(["#", "STRIDE", "Threat", "Mitigation", "Test"], [
    ["T1", "Spoofing", "Password guessing / credential stuffing", "Argon2id, lockout after 5 failures, per-IP throttle, uniform errors, alert rule", "Auth tests"],
    ["T2", "Spoofing", "Session hijack / fixation", "256-bit random server-side session, HttpOnly, SameSite=Strict, rotated at login, killed on logout/disable", "Auth tests"],
    ["T3", "Tampering", "CSRF: forged state-changing requests", "Per-session CSRF token on every POST, SameSite=Strict", "S5"],
    ["T4", "Info. disclosure", "IDOR: change document ID", "authorize_document() on every route; identical 403 for missing/forbidden", "S1, S2"],
    ["T5", "Elevation", "Viewer edits/shares; user calls admin endpoints; role parameter tampering", "Central policy table; RBAC decorators; server-side validation of roles", "S5"],
    ["T6", "Info. disclosure", "Storage / DB / backup theft", "AES-256-GCM, random names, encrypted metadata, keys wrapped under passwords", "S3"],
    ["T7", "Tampering", "Modify, swap or roll back stored ciphertext", "GCM tag with doc/version AAD, SHA-256 + Ed25519 signature, refuse to serve, integrity scan", "S4"],
    ["T8", "Info. disclosure", "Revoked user keeps access", "ACL removal + wrapped key destruction + re-encryption under new DEK; expiry", "S6"],
    ["T9", "Repudiation", "Edit/delete audit entries", "Append-only triggers, HMAC chain, external anchor, verifier", "S7"],
    ["T10", "Info. disclosure", "Admin reads documents", "Admins hold no keys and no document permissions", "S1, S5"],
    ["T11", "Info. disclosure", "Stored XSS via uploaded HTML; caching of downloads", "Always attachment + octet-stream + nosniff; strict CSP (no scripts); no-store", "Auth tests"],
    ["T12", "Info. disclosure", "Secrets in logs", "Only IDs and outcomes logged; test asserts no passwords/contents", "Auth tests"],
    ["T13", "DoS", "Huge uploads, session flooding", "16 MB upload limit; capped session store with pruning", "-"],
], widths=[0.9, 2.0, 4.3, 7.0, 1.6], size=8)
page_break()

# ===================================================== 5. DATABASE / STORAGE ==
H("5. Database and storage design", 1)
P("Three physically separate locations, each holding only what it must:")
T(["Location", "Contents", "Why here"], [
    ["instance/db/sdms.sqlite3", "users, signing_keys, documents, document_keys, permissions, audit_log",
     "Structured, queryable, transactional. Holds nothing that decrypts documents without a user's password."],
    ["instance/storage/*.enc", "Ciphertext of document content only", "Large opaque blobs; can be on separate media or "
     "object storage; useless without DB + a user's key."],
    ["instance/secrets/", "audit_hmac.key, audit_anchor.json", "Must NOT be in the DB, so that a DB attacker cannot "
     "re-forge the audit chain or hide truncation."],
], widths=[4.2, 5.8, 6.5])
T(["Table", "Key columns", "Notes"], [
    ["users", "id (UUID), username, password_hash (Argon2id), role, is_active, failed_attempts, locked_until, kdf_salt, "
     "umk_wrapped_pw, recovery_salt, umk_wrapped_rc, enc_public_key, enc_private_key_enc, sign_key_id",
     "No plaintext secret. Private key and UMK are AES-GCM encrypted with context-binding AAD."],
    ["signing_keys", "id, user_id, public_key, private_key_enc (NULL once retired), created_at, retired_at",
     "Retired public keys are kept so old signatures stay verifiable after rotation."],
    ["documents", "id (UUID), owner_id, version, storage_name, meta_blob, ciphertext_size, ciphertext_sha256, "
     "meta_sha256, signer_id, signing_key_id, signed_at, signature", "Title, filename, MIME type, size and plaintext "
     "hash are inside the encrypted meta_blob."],
    ["document_keys", "(doc_id, user_id), wrapped_dek", "RSA-OAEP(user public key, DEK); one row per authorised user."],
    ["permissions", "(doc_id, user_id), role (editor|viewer), granted_by, granted_at, expires_at", "Owner is implicit "
     "via documents.owner_id."],
    ["audit_log", "seq, ts, actor_id, actor_name, ip, action, target_type, target_id, outcome, details, prev_hash, "
     "entry_hash", "Triggers block UPDATE and DELETE; entry_hash = HMAC-SHA256 over the canonical entry."],
], widths=[2.6, 7.6, 6.3], size=8.5)
P("Foreign keys are enforced; deleting a document cascades to its keys and permissions. All SQL is parameterised. "
  "Identifiers are random UUIDv4 values, validated before use.")

# ============================================================ 6. CRYPTO ==
H("6. Cryptographic design", 1)
P("All primitives come from the pyca/cryptography library (OpenSSL backend) and argon2-cffi. No algorithm was "
  "implemented by us; sdms/crypto.py contains only thin wrappers that fix safe parameters in one place.")
T(["Purpose", "Algorithm & parameters", "Standard"], [
    ["Document content & metadata", "AES-256-GCM, 96-bit random nonce, 128-bit tag, AAD = sdms/v1/doc/<id>/v<n>/(content|meta)", "NIST SP 800-38D"],
    ["Private-key & UMK protection", "AES-256-GCM, AAD binds user ID, purpose and key ID", "NIST SP 800-38D"],
    ["DEK wrapping", "RSA-3072, OAEP with SHA-256 / MGF1-SHA-256", "RFC 8017, SP 800-56B"],
    ["Version signatures", "Ed25519 over 'SDMS-DOC-SIG-v1|id|version|owner|H(ct)|H(meta)|signer|keyid|time'", "RFC 8032"],
    ["Password hashing", "Argon2id, m=64 MiB, t=3, p=4, 16-byte salt", "RFC 9106"],
    ["Password / recovery KDF", "scrypt N=2^15, r=8, p=1, 16-byte salt, 256-bit output", "RFC 7914"],
    ["Audit chain", "HMAC-SHA256 with 256-bit server key", "RFC 2104"],
    ["Randomness", "os.urandom / secrets (OS CSPRNG)", "-"],
], widths=[3.8, 9.2, 3.5], size=8.5)
IMGF(os.path.join(IMG, "key_hierarchy.png"), "Figure 3 - Key hierarchy", width=16)
H("6.1 Key lifecycle", 2)
T(["Phase", "What happens"], [
    ["Generation", "At registration: random UMK; RSA-3072 and Ed25519 key pairs; random 120-bit recovery code (shown once). "
     "Per document version: a fresh random 256-bit DEK."],
    ["Storage", "UMK wrapped twice (password KEK, recovery KEK). Private keys encrypted under UMK. DEK wrapped under each "
     "authorised user's RSA public key. Nothing is stored unwrapped."],
    ["Use", "At login the password unlocks the UMK and private keys into the server-side session (RAM only). They are used "
     "to unwrap DEKs and sign new versions."],
    ["Distribution", "Sharing wraps the DEK for the recipient's public key; no secret is ever sent to the recipient."],
    ["Rotation", "DEK: on every new version and on every revocation. User keys: on demand ('Rotate keys') - all DEKs "
     "re-wrapped, old signing key retired. Password change re-wraps only the UMK."],
    ["Revocation", "Recipient's wrapped DEK deleted; document re-encrypted under a new DEK."],
    ["Destruction", "Logout, timeout or disable clears the session keyring. Document deletion overwrites the blob and "
     "deletes every wrapped DEK (crypto-shredding)."],
], widths=[3, 13.5])
H("6.2 Trust assumptions", 2)
B("The pyca/cryptography and argon2-cffi libraries and the OS random number generator are correct.")
B("The application server process is not compromised while users are logged in: their unlocked keys are in its "
  "memory, and plaintext passes through it during uploads and downloads.")
B("Public keys in the database are authentic. There is no external PKI; a DB-level attacker could substitute a "
  "public key to receive future shares. Mitigation: users can compare key fingerprints shown on the Account page.")
B("The secrets directory is protected more strongly than the database (separate permissions and backups).")
B("Users choose passwords of at least 12 characters and keep the recovery code offline.")
page_break()

# ===================================================== 7. ACCESS CONTROL ==
H("7. Access-control design", 1)
P("SDMS combines RBAC for system functions with owner-controlled DAC for documents, plus a time attribute (expiry). "
  "Each authenticated request is evaluated by two checks:")
N_reset()
N("role_required(role): the system role must match (admin pages for admin only; document pages for user only).")
N("authorize_document(doc_id, action): loads the document, computes the caller's effective role from "
  "documents.owner_id and permissions (ignoring expired grants), and checks it against DOCUMENT_POLICY. On "
  "failure it logs access_denied and returns 403.")
T(["Action", "Owner", "Editor", "Viewer", "Admin", "No relation"], [
    ["View details / download / verify", "yes", "yes", "yes", "no", "no"],
    ["Upload new version", "yes", "yes", "no", "no", "no"],
    ["Share / change role / set expiry", "yes", "no", "no", "no", "no"],
    ["Revoke (and re-key)", "yes", "no", "no", "no", "no"],
    ["Delete", "yes", "no", "no", "no", "no"],
    ["Create documents", "any user", "", "", "no", ""],
    ["Manage accounts, view audit log, verify chain, integrity scan", "no", "no", "no", "yes", "no"],
], widths=[6.0, 1.7, 1.7, 1.7, 1.7, 2.2], size=8.5)
B("Least privilege: new users have no access to anything; editors cannot re-share; administrators cannot read.")
B("Fail closed: unknown action names raise an error; malformed IDs are denied; any exception yields no content.")
B("Freshness: the ACL and account status are read from the database on every request, so disabling an account or "
  "revoking a permission takes effect on the next click.")
B("Defence in depth: even if authorization were bypassed, a user without a wrapped key cannot decrypt.")
page_break()

# ===================================================== 8. IMPLEMENTATION ==
H("8. Part 2 - Implementation", 1)
P("Language and framework: Python 3.13, Flask 3.1, SQLite, Jinja2 templates (auto-escaped, no JavaScript). "
  "Cryptography: pyca/cryptography 50, argon2-cffi 25. Tests: pytest.")
T(["Required capability", "Where implemented", "How"], [
    ["User identity management & authentication", "auth.py, keyring.py, sessions.py", "Register, login, lockout, logout, "
     "recovery, password change, key rotation; admin enable/disable/unlock."],
    ["Upload, storage, retrieval, deletion", "documents.py, docservice.py", "Encrypt then store; authorize, verify, "
     "decrypt then download; overwrite + crypto-shred on delete."],
    ["Protecting confidential contents", "docservice.seal(), crypto.py", "Per-version AES-256-GCM DEK; encrypted metadata; "
     "RSA-OAEP wrapping."],
    ["Document-level access control", "authz.py", "RBAC + DAC policy table checked on every route."],
    ["Controlled sharing", "documents.share / revoke", "Identity-bound share with role and expiry; revoke with re-keying."],
    ["Verify whether a document was modified", "docservice.full_verify / check_stored, /verify, /admin/integrity",
     "GCM tag, SHA-256, Ed25519 signature; admin scan without keys."],
    ["Audit trail", "audit.py, admin.py", "HMAC-chained append-only log, verifier, alerts, filterable viewer."],
], widths=[4.3, 4.6, 7.6], size=8.5)
P("Additional hardening: CSRF tokens; Content-Security-Policy with script-src 'none'; X-Frame-Options DENY; "
  "nosniff; Referrer-Policy no-referrer; Cache-Control no-store; HSTS and Secure cookies when run with TLS; "
  "16 MB upload limit; debug mode off and bound to localhost; optimistic concurrency on version updates.")
for name, cap in (("01_dashboard.png", "Figure 4 - User dashboard (alice)"),
                  ("02_document.png", "Figure 5 - Document page with sharing controls (owner view)"),
                  ("03_verify_ok.png", "Figure 6 - Integrity verification of an untouched document"),
                  ("04_admin_dashboard.png", "Figure 7 - Administrator overview with security alerts"),
                  ("05_admin_audit.png", "Figure 8 - Audit log viewer filtered to denied events"),
                  ("10_admin_users.png", "Figure 9 - Account administration")):
    shot(name, cap)
page_break()

# ===================================================== 9. TESTING ==
H("9. Part 3 - Security testing and adversarial demonstration", 1)
P("All tests were run only against our own local instance, using fictional demo accounts (admin, alice, bob, "
  "carol) and fictional documents created by 'python manage.py seed-demo'. Starting state: alice owns 'Q4 Salary "
  "Review', 'Merger Plan (Confidential)' and 'Team Handbook'; bob is editor on the Handbook and viewer on the "
  "Merger Plan; carol has no access.")
P("Two forms of evidence are provided: (1) an automated pytest suite (tests/test_security_scenarios.py, 46 tests, "
  "all passing) and (2) standalone attack scripts run against the live server (attacks/*.py). Their output is "
  "saved in docs/evidence/.")

scenarios = [
    ("Scenario 1 - Unauthorized document access",
     "A logged-in user without permission (carol) and an administrator try to read alice's document. "
     "Asset: document confidentiality.",
     ["Log in as carol; request /documents/<salary-id>, /download and /verify.",
      "Log in as admin; request /documents/<salary-id>/download.",
      "Request the download URL without logging in."],
     "403 for carol and admin; redirect to login for anonymous; no content or title in any response; every denial audited.",
     "As expected. carol: 403 on all three URLs; admin: 403 (admins hold zero wrapped keys, which the test verifies "
     "in the DB); anonymous: 302 to /login. Three access_denied entries for carol; alert 'Repeated access-denied' raised.",
     ("01_http_attacks_scenarios_1_2_5_6.txt", "SCENARIO 1", "SCENARIO 2"),
     "None found for direct access. Knowledge that a document ID exists is not revealed (same 403 for missing IDs).",
     "06_denied.png"),
    ("Scenario 2 - Identifier manipulation (IDOR)",
     "A user changes the document ID in the URL or a form to reach another user's document. Asset: other users' documents.",
     ["bob downloads the Merger Plan (shared with him), then changes only the ID in the URL to the Salary Review's ID.",
      "carol replaces the ID with a random UUID, a path-traversal string and an SQL-injection string.",
      "carol submits a forged share form for alice's document naming herself as editor."],
     "Every manipulated request denied; forged POST rejected; nothing changes.",
     "As expected: 403 for the swapped ID and random UUID, 404 for the traversal path (no route matches), 403 for the "
     "forged share. Missing and forbidden IDs return byte-identical responses (verified by test).",
     ("01_http_attacks_scenarios_1_2_5_6.txt", "SCENARIO 2", "SCENARIO 5"),
     "UUIDs are not secret (they appear in URLs and the audit log), so security rests entirely on the server-side check, "
     "which is applied uniformly.", None),
    ("Scenario 3 - Storage exposure",
     "An attacker copies the storage directory and the database file (e.g. a stolen backup). "
     "Asset: confidentiality of contents and keys.",
     ["Run attacks/storage_exposure.py, which reads storage/*.enc and the raw SQLite file without using the application.",
      "Search the raw files for known plaintext words, titles and filenames.",
      "Try to parse private keys, and try a small password dictionary against a user's wrapped master key."],
     "Ciphertext only; no titles, filenames or contents; no usable private keys; dictionary guesses fail.",
     "As expected. Blobs have random names, no file signatures and near-maximal entropy; no keyword was found in the DB "
     "file; 0 of 4 private keys parse; every guess was rejected by the GCM tag. CAN be learned: usernames, roles, the "
     "sharing graph, approximate sizes, timestamps, version counts and audit events (by ID).",
     ("02_storage_exposure_scenario_3.txt", None, None),
     "Metadata leakage (see above). Users with weak passwords remain open to offline guessing, slowed by Argon2id "
     "and scrypt. Fix: padding of sizes, an encrypted ACL, and stronger password policy or MFA.", None),
    ("Scenario 4 - Document modification outside the application",
     "Someone with write access to storage or the DB alters a stored document. Asset: document integrity.",
     ["Run attacks/tamper_document.py flip <doc-id> (flips one bit in the .enc file).",
      "alice downloads the document and opens 'Verify integrity'; the admin runs the integrity scan.",
      "Additional automated variants: attacker also recomputes the hash in the DB; swaps two documents' ciphertexts; "
      "replays an older genuine version; deletes the file."],
     "The document is never served; the user and administrator see which check failed; integrity_failure is audited.",
     "As expected. The download returns HTTP 409 with an integrity error page. Verification shows 'Ciphertext SHA-256' "
     "FAIL and 'GCM tag' FAIL; the admin scan and manage.py integrity-scan mark it TAMPERED. When the attacker also "
     "fixes the hash in the DB, the Ed25519 signature check fails. Swap and roll-back are caught by the AAD and "
     "signature binding to doc ID and version.",
     ("03_document_tampering_scenario_4.txt", None, None),
     "Detection, not prevention or recovery: the tampered document becomes unavailable. Fix: versioned or replicated "
     "backups to restore the last valid version automatically.",
     ("07_integrity_fail.png", "07b_verify_fail.png", "09_admin_integrity.png")),
    ("Scenario 5 - Privilege misuse",
     "Users attempt operations beyond their role. Asset: document integrity, ACLs and admin functions.",
     ["bob (viewer) posts a new version, re-shares to carol and upgrades himself to editor.",
      "bob (editor on the Handbook) tries to delete and to revoke (owner-only).",
      "alice opens /admin/users and posts to the admin disable-user endpoint.",
      "alice submits a share with role='owner'; alice posts a delete without the CSRF token."],
     "403 for role violations, 400 for invalid role and missing CSRF; nothing changes; denials audited.",
     "As expected for all probes (see output). The editor can legitimately upload a new version, which is accepted and "
     "signed with the editor's own key. The administrator is likewise refused all document operations.",
     ("01_http_attacks_scenarios_1_2_5_6.txt", "SCENARIO 5", "SCENARIO 6"),
     "Editors can replace content with anything; this is inherent to the role. Mitigation: every version is signed by "
     "and attributed to its editor, and changes are audited. Version history would allow roll-back (future work).",
     None),
    ("Scenario 6 - Permission revocation",
     "A former collaborator tries to keep reading after revocation. Asset: document confidentiality.",
     ["bob downloads the Merger Plan (succeeds).",
      "alice clicks 'Revoke & re-key' for bob.",
      "bob requests the document again; in the automated test, bob's previously extracted DEK is tried against the new "
      "ciphertext. A time-limited grant is also expired, and an account is disabled while logged in."],
     "Immediate 403; document re-encrypted (new version, new file, old file destroyed); bob's wrapped key gone; "
     "old DEK useless.",
     "As expected: 403 after revocation; version 1 -> 2; new storage file; bob's key row deleted; decrypting the new "
     "ciphertext with bob's old DEK raises an authentication failure. Expired grants return 403. A disabled user's live "
     "session is terminated on the next request.",
     ("01_http_attacks_scenarios_1_2_5_6.txt", "SCENARIO 6", "Admin view"),
     "Copies bob downloaded before revocation (or screenshots) cannot be recalled; this is true of any system without "
     "DRM. Mitigation: audit trail of who downloaded which version and when; short expiry for sensitive shares; "
     "view-only rendering and watermarking as future work.", None),
    ("Scenario 7 - Audit tampering",
     "Someone tries to alter or remove audit records to hide activity. Asset: accountability (audit trail integrity).",
     ["Verify the chain (INTACT).",
      "Run attacks/tamper_audit.py modify: try UPDATE and DELETE through SQL, then drop the triggers (simulating raw file "
      "access) and rewrite an access_denied entry as a harmless doc_view.",
      "Verify again (CLI and /admin/audit/verify). Automated variants: delete a middle entry, truncate the tail, forge an "
      "entry with a recomputed plain SHA-256."],
     "Ordinary SQL refused; any successful edit, deletion or truncation detected and located.",
     "As expected. UPDATE and DELETE were refused with 'audit_log is append-only'. After the raw edit, the verifier "
     "reported 'entry 31: entry content modified: HMAC does not verify'. Deletion gives 'sequence gap' and 'chain link "
     "broken'; truncation gives 'log truncated: anchor records N entries'; the forged hash fails without the HMAC key.",
     ("04_audit_tampering_scenario_7.txt", None, None),
     "Detection, not prevention: an attacker with DB write access can still destroy the log. An attacker who also "
     "steals the HMAC key and the anchor could rebuild a consistent chain. Fix: ship entries in real time to an "
     "external append-only store (syslog/SIEM, WORM bucket) and periodically publish the chain head.",
     "08_audit_tamper.png"),
]

for title, threat, steps, expected, actual, ev, limitation, shot_name in scenarios:
    H(title, 2)
    P(threat, "Threat and asset: ")
    P("", "Steps followed:")
    N_reset()
    for s in steps:
        N(s)
    P(expected, "Expected behaviour: ")
    P(actual, "Actual behaviour: ")
    P("", "Evidence:")
    evidence(*ev)
    for s in (shot_name if isinstance(shot_name, tuple) else (shot_name,) if shot_name else ()):
        shot(s, f"Screenshot - {title}")
    P(limitation, "Limitation and how we would address it: ")

H("9.8 Additional automated tests", 2)
T(["Test", "Result"], [
    ["Lockout after 5 failed logins (correct password then refused); lockout alert raised", "PASS"],
    ["Unknown user and wrong password give identical responses", "PASS"],
    ["Passwords, recovery codes, filenames and contents never appear in the audit log", "PASS"],
    ["Logout invalidates the session server-side (replayed cookie rejected)", "PASS"],
    ["Session ID rotated at login (fixation)", "PASS"],
    ["Password change keeps document access; recovery code resets password and keeps access", "PASS"],
    ["Key rotation keeps access and old signatures still verify", "PASS"],
    ["Security headers (CSP, X-Frame-Options, no-store, HttpOnly, SameSite) present", "PASS"],
    ["Uploaded HTML served as attachment/octet-stream (no stored XSS)", "PASS"],
], widths=[13.5, 3])
P("", "Full test run (summary):")
evidence("05_pytest_full_suite.txt", "collected", None, max_lines=60)
page_break()

# ===================================================== 10. DDRs ==
H("10. Part 4 - Design decision records", 1)
ddrs = [
    ("DDR-1 Document storage and protection",
     "Uploaded documents must stay confidential if storage, backups or the database leak, and their protection must "
     "not depend on the honesty of whoever administers the storage.",
     ["Plaintext files on disk or BLOBs in the DB.", "Full-disk or transparent DB encryption only.",
      "Server-side encryption with a single master key.", "Per-document envelope encryption; ciphertext stored "
      "separately from the database (selected)."],
     "Each document version is encrypted with a fresh AES-256-GCM DEK before it is persisted. Ciphertext is written to "
     "a separate storage area under a random name; the title, filename and plaintext hash are encrypted into the DB "
     "record. Separating ciphertext from keys and metadata means neither store alone is useful, and per-document keys "
     "limit the blast radius of any single key exposure.",
     "Confidentiality at rest, defence in depth, storage separation, crypto-shredding, minimising metadata exposure.",
     "Server sees plaintext during requests; sizes, timestamps and the sharing graph are visible to a DB attacker; "
     "secure overwrite is not guaranteed on SSDs (mitigated by destroying wrapped keys)."),
    ("DDR-2 Cryptographic approach and key management",
     "We need algorithms that give confidentiality and integrity, support sharing without sending secrets, and a key "
     "management scheme in which the server stores no usable key and users can change passwords, recover access and "
     "rotate keys.",
     ["AES-CBC+HMAC vs ChaCha20-Poly1305 vs AES-GCM.", "Single server master key (KMS-style) vs per-user key pairs.",
      "RSA-OAEP vs X25519-based hybrid encryption for wrapping.", "Deriving keys straight from the password vs a random "
      "UMK wrapped by password- and recovery-derived KEKs (selected)."],
     "AES-256-GCM for data (AEAD, standard, hardware-accelerated); RSA-3072-OAEP to wrap DEKs per user (sharing needs "
     "only a public key; directly supported by the library with no custom construction); Ed25519 for signatures; "
     "Argon2id for login hashes; scrypt for KEKs. A random UMK sits between the password and the private keys, so a "
     "password change re-wraps 32 bytes instead of every key, and a recovery code can unlock the same UMK.",
     "Authenticated encryption, hybrid (envelope) cryptography, key hierarchy, key separation, memory-hard KDFs, "
     "context binding with AAD, NIST and RFC standards, never rolling your own crypto.",
     "Lost password plus lost recovery code means permanent loss of that user's copies (by design). RSA is not "
     "post-quantum. Keys live in server RAM during sessions. There is no external PKI for public-key authenticity."),
    ("DDR-3 Authentication and access-control model",
     "Verify users robustly and decide, for every operation, whether the caller may perform it on that document, "
     "while respecting least privilege.",
     ["Session tokens in signed client cookies (Flask default) or JWT.", "Server-side sessions (selected).",
      "Pure RBAC, pure DAC, or ABAC.", "RBAC for system functions + DAC for documents + an expiry attribute (selected)."],
     "Argon2id, lockout, IP throttling and uniform errors resist guessing and enumeration. Server-side sessions let us "
     "keep unlocked keys off the client and revoke sessions instantly; the cookie carries only a random ID. A single "
     "authorize_document() function and policy table, evaluated against the database on every request, prevent IDOR "
     "and privilege escalation regardless of what the UI shows.",
     "Identification vs authentication vs authorization, complete mediation, least privilege, fail-safe defaults, "
     "session management (OWASP), DAC/RBAC/ABAC.",
     "No multi-factor authentication yet; in-memory sessions do not survive restarts and do not scale horizontally "
     "without a shared store; lockout can be abused to lock out a known username for 15 minutes."),
    ("DDR-4 Document sharing and permission revocation",
     "Owners must be able to share confidential documents with specific users, with a choice of rights, and must be "
     "able to revoke access effectively.",
     ["Public or bearer links.", "Signed expiring URLs.", "ACL entries only (policy-only revocation).",
      "ACL + per-recipient wrapped DEK, with re-encryption on revocation (selected)."],
     "Sharing is bound to identity: the DEK is wrapped to the recipient's public key and an ACL row records role and "
     "optional expiry. Only owners can share. Revocation removes the ACL row and the wrapped key, then re-encrypts the "
     "document under a new DEK and re-signs it. A revoked user is denied by policy immediately, and any key material "
     "they kept no longer decrypts what is stored.",
     "Need-to-know, least privilege, revocation, key rotation, forward protection of stored data, risks of bearer tokens.",
     "Already-downloaded copies cannot be revoked. Re-keying cost grows with document size (fine at 16 MB). Expiry is "
     "enforced by policy and keys are not destroyed at expiry; the owner should revoke to re-key."),
    ("DDR-5 Audit logging and protection of audit records",
     "Security-relevant activity must be recorded so that investigators can establish who did what. The records must "
     "resist undetected modification and must not themselves leak secrets.",
     ["Plain log table or text file.", "Plain SHA-256 hash chain.", "Digitally signed entries.",
      "HMAC-SHA256 chain with key and anchor outside the DB, plus append-only triggers (selected)."],
     "Every entry includes an HMAC over its content and the previous hash. Editing, deleting or reordering breaks the "
     "chain, and truncation is caught by the external anchor. A plain hash chain was rejected because an attacker can "
     "recompute it. HMAC is cheaper than per-entry signatures and equally effective while the key stays outside the "
     "DB. Triggers stop casual or accidental modification. Logs contain identifiers and outcomes only.",
     "Accountability, non-repudiation (within the trust model), tamper evidence, log integrity, privacy of logs, "
     "security monitoring.",
     "Tamper-evident, not tamper-proof: a DB writer can still delete the log, and an attacker who obtains the HMAC key "
     "and anchor can rebuild it. Fix: real-time export to an external WORM store or SIEM."),
    ("DDR-6 Administrators cannot read documents",
     "Should administrators automatically be able to read all documents?",
     ["Admins as superusers with full access.", "Admins with a break-glass decryption key.",
      "Admins with no document access at all (selected)."],
     "Admins manage accounts and investigate the audit trail, but are never given wrapped DEKs, cannot be shared with, "
     "and are denied by RBAC on every document route. Confidentiality therefore does not depend on the honesty of "
     "the administrator or the security of the admin account.",
     "Least privilege, separation of duties, insider threat.",
     "No legal or emergency access to a departed user's documents unless they shared them. An escrow scheme (e.g. "
     "M-of-N split recovery key) could be added if policy requires it."),
    ("DDR-7 Server-side rather than client-side encryption",
     "Where should document encryption happen: in the browser (end-to-end) or on the server?",
     ["Browser-side WebCrypto with keys never leaving the client.", "Server-side encryption with per-user wrapped keys (selected)."],
     "Server-side cryptography runs on a mature, audited library, keeps the client simple (no JavaScript, strict CSP), "
     "lets the server verify integrity, and was achievable and testable within the project timeframe. The key "
     "hierarchy still ensures the server stores nothing usable at rest.",
     "Trust boundaries, attack surface, usability vs security trade-offs.",
     "A compromised live server can see plaintext and unlocked keys of logged-in users. Browser-side encryption would "
     "remove this, but the server would still deliver the JavaScript, so it would need code signing or a native "
     "client to be meaningful."),
]
for title, problem, alts, selected, concepts, limits in ddrs:
    H(title, 2)
    T(["Field", "Content"], [
        ["1. Problem", problem],
        ["2. Alternatives considered", "\n".join(f"- {a}" for a in alts)],
        ["3. Selected approach and justification", selected],
        ["4. Information Security concepts", concepts],
        ["5. Limitations, risks and trade-offs", limits],
    ], widths=[4, 12.5], size=9)
page_break()

# ===================================================== 11. LIMITATIONS ==
H("11. Limitations and future work", 1)
T(["Limitation", "Impact", "Planned improvement"], [
    ["Server-side cryptography", "A compromised live server sees plaintext and logged-in users' keys", "Client-side encryption with a signed client; HSM or enclave for key operations"],
    ["No MFA", "A stolen password alone grants access", "TOTP or WebAuthn second factor"],
    ["Metadata visible in DB", "Sharing graph, sizes and timing can be inferred", "Size padding; encrypted ACL; minimise retained logs"],
    ["Downloaded copies", "Cannot be revoked", "In-browser viewer, watermarking, short-lived grants"],
    ["Audit log is local", "A DB attacker can delete it (detected, not prevented)", "Real-time export to WORM/SIEM; publish chain head"],
    ["No public-key authentication", "DB attacker could substitute a public key", "Fingerprint verification UX; signed key directory"],
    ["No version history", "Editors' changes cannot be rolled back", "Keep signed previous versions"],
    ["Single-process sessions", "Restart logs everyone out; no horizontal scaling", "Encrypted shared session store (e.g. Redis with TLS)"],
    ["Development server", "Not production-grade", "Gunicorn/Waitress behind a TLS reverse proxy"],
], widths=[4, 5.5, 7], size=8.5)

# ===================================================== 12. REFERENCES ==
H("12. References and acknowledgements", 1)
refs = [
    "NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC, 2007.",
    "NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management, 2020.",
    "NIST SP 800-56B Rev. 2, Recommendation for Pair-Wise Key Establishment Using Integer Factorization Cryptography, 2019.",
    "NIST SP 800-63B, Digital Identity Guidelines: Authentication and Lifecycle Management.",
    "RFC 8017 - PKCS #1: RSA Cryptography Specifications v2.2 (OAEP).",
    "RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA).",
    "RFC 9106 - Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.",
    "RFC 7914 - The scrypt Password-Based Key Derivation Function.",
    "RFC 2104 - HMAC: Keyed-Hashing for Message Authentication.",
    "OWASP Cheat Sheet Series: Password Storage; Session Management; Authorization; Cross-Site Request Forgery "
    "Prevention; Logging; File Upload; Insecure Direct Object Reference Prevention.",
    "OWASP Top 10 (2021): A01 Broken Access Control, A02 Cryptographic Failures, A07 Identification and "
    "Authentication Failures, A09 Security Logging and Monitoring Failures.",
    "OWASP Application Security Verification Standard (ASVS) 4.0.3.",
    "Shostack, A., Threat Modeling: Designing for Security, Wiley, 2014 (STRIDE).",
    "Stallings, W. and Brown, L., Computer Security: Principles and Practice, 4th ed., Pearson.",
    "pyca/cryptography documentation - https://cryptography.io/ (Apache-2.0 / BSD).",
    "argon2-cffi documentation - https://argon2-cffi.readthedocs.io/ (MIT).",
    "Flask documentation - https://flask.palletsprojects.com/ (BSD-3-Clause).",
    "pytest - https://pytest.org/ (MIT); python-docx and matplotlib were used only to generate this report.",
]
N_reset()
for r in refs:
    N(r)
P("All application code was written by the group for this project. The third-party libraries above are used "
  "unmodified through their public APIs.", italic=True)

# ===================================================== APPENDIX ==
page_break()
H("Appendix A - Setup and run instructions", 1)
CODE("""python -m venv .venv
.venv\\Scripts\\activate            (Windows)   |   source .venv/bin/activate   (macOS/Linux)
pip install -r requirements.txt

python manage.py seed-demo          # demo accounts + documents (fictional test data)
python run.py                       # open http://127.0.0.1:5000

python -m pytest -v tests/          # 46 security tests
python attacks/http_attacks.py      # live attack demo (server must be running)
python attacks/storage_exposure.py
python attacks/tamper_document.py flip <doc_id>
python attacks/tamper_audit.py modify
python manage.py integrity-scan
python manage.py verify-audit""", size=8.5)
T(["User", "Password (demo only)", "Role / state"], [
    ["admin", "Orchid#Lantern-71", "administrator; cannot read documents"],
    ["alice", "Maple#River-2026", "owns 3 documents"],
    ["bob", "Copper#Falcon-88", "editor on Team Handbook, viewer on Merger Plan"],
    ["carol", "Velvet#Harbor-45", "no access"],
], widths=[2.5, 5, 9])

doc.save(OUTFILE)
print("written", OUTFILE)

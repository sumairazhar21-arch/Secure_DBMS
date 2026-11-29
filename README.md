# SDMS: Secure Document Management System

CS3002 Information Security semester project. SDMS is a web application for storing, sharing and auditing confidential documents. The design goal is defensibility rather than size: each security decision is justified in the project report (`Roll#01_Roll#02_Roll#03_IS_Project.docx`) and is checked by an automated adversarial test suite.

## Security features at a glance

| Area | What SDMS does |
|---|---|
| Authentication | Passwords hashed with Argon2id (64 MiB, t=3, p=4). Accounts lock after 5 failed attempts, and each IP address is also throttled. Login responses look the same whether or not the username exists. Sessions are stored server-side behind a random 256-bit ID in an HttpOnly, SameSite=Strict cookie, and the session ID changes at login. Every form carries a CSRF token. |
| Confidentiality | Envelope encryption. Each document version gets a fresh AES-256-GCM key. That key is wrapped with RSA-3072-OAEP for every authorised user. Filenames and titles are encrypted as well. |
| Key management | Password → scrypt → KEK → user master key (UMK) → private keys. A one-time recovery code also unwraps the UMK. Users can change their password, recover their account and rotate their keys without losing any documents. |
| Integrity | The GCM tag is bound to the document ID and version. Each stored version is signed with the uploader's Ed25519 key. The admin integrity scan works without any decryption key. |
| Access control | System roles (RBAC: `admin`, `user`) plus owner-granted document roles (DAC: `owner`, `editor`, `viewer`) with optional expiry. Permissions are checked against the database on every request. |
| Sharing and revocation | Sharing wraps the document key for the recipient. Revoking removes the ACL row, destroys the recipient's wrapped key and re-encrypts the document under a new key. |
| Least privilege | Administrators manage accounts and the audit trail but hold no document keys, so they cannot read documents. |
| Audit | Append-only log enforced by database triggers. Entries form an HMAC-SHA256 hash chain, and the chain head is anchored in a file outside the database. Rule-based alerts are generated. Passwords, keys and document contents are never logged. |

## Requirements

- Python 3.11 or newer (developed on 3.13)
- Windows, macOS or Linux

## Setup

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python manage.py seed-demo      # optional: demo accounts and documents (test data only)
python run.py                   # http://127.0.0.1:5000
```

The first start creates `instance/` with three subfolders:

```
instance/db/sdms.sqlite3        metadata, wrapped keys, ACLs, audit log
instance/storage/*.enc          encrypted document blobs
instance/secrets/               audit HMAC key + audit chain anchor
```

To create a real administrator instead of using the demo data:

```bash
python manage.py create-admin <username>
```

To serve over HTTPS (which enables Secure cookies and HSTS), supply your own certificate:

```bash
python run.py --tls cert.pem key.pem
```

### Demo accounts (from `seed-demo`, fictional test data only)

| User | Password | Role | Starting state |
|---|---|---|---|
| admin | `Orchid#Lantern-71` | admin | manages users and audit; cannot read documents |
| alice | `Maple#River-2026` | user | owns 3 documents |
| bob | `Copper#Falcon-88` | user | editor on *Team Handbook*, viewer on *Merger Plan* |
| carol | `Velvet#Harbor-45` | user | no access to anything |

## Security testing (Part 3)

```bash
python -m pytest -v tests/                  # 46 automated tests, including all 7 required scenarios
```

The attack scripts below run against a live instance. Start from a fresh `seed-demo` and run `python run.py` first.

```bash
python attacks/http_attacks.py              # scenarios 1, 2, 5, 6 over real HTTP
python attacks/storage_exposure.py          # scenario 3: what a stolen DB + storage reveals
python attacks/tamper_document.py flip <doc_id>   # scenario 4 (then download/verify the doc)
python attacks/tamper_audit.py modify       # scenario 7 (also: delete | truncate)
python manage.py integrity-scan             # offline ciphertext/signature check
python manage.py verify-audit               # offline audit chain check
```

Captured output from these runs is in `docs/evidence/`. To reset the demo, stop the server, delete `instance/`, and run `seed-demo` again.

## Project layout

```
sdms/
  crypto.py        thin wrappers over pyca/cryptography (no home-made crypto)
  keyring.py       user key hierarchy: create / unlock / re-wrap / rotate
  docservice.py    envelope encryption, signing, storage, verification
  authz.py         RBAC + DAC policy, authorize_document() used by every doc route
  auth.py          register, login, lockout, logout, recovery, password change, key rotation
  documents.py     upload, view, download, update, share, revoke (+ re-key), verify, delete
  admin.py         users, audit viewer, chain verification, integrity scan, alerts
  audit.py         HMAC hash-chained, append-only audit log
  sessions.py      in-memory server-side sessions
  db.py            schema (including append-only triggers)
tests/             pytest adversarial suite
attacks/           standalone attack demonstrations
docs/              diagrams, report generator, evidence
manage.py          CLI: create-admin, seed-demo, verify-audit, integrity-scan
run.py             development server (localhost only, debug off)
```

## Third-party components

- [Flask](https://flask.palletsprojects.com/) (BSD-3): web framework
- [cryptography](https://cryptography.io/) (Apache-2.0/BSD): AES-GCM, RSA-OAEP, Ed25519, scrypt, HMAC
- [argon2-cffi](https://argon2-cffi.readthedocs.io/) (MIT): Argon2id password hashing
- [pytest](https://pytest.org/) (MIT): test runner
- [python-docx](https://python-docx.readthedocs.io/) (MIT): report generation only (`docs/build_report.py`). Diagrams and screenshots are rendered with headless Edge/Chrome (`docs/diagrams.py`, `docs/screenshots.py`).

## Regenerating the report

```bash
pip install python-docx
python docs/diagrams.py         # docs/img/*.png
python docs/screenshots.py      # docs/screenshots/*.png (server running, scenarios executed)
python docs/build_report.py     # writes Roll#01_Roll#02_Roll#03_IS_Project.docx
```

Before regenerating, put your names and roll numbers in `TEAM` at the top of `docs/build_report.py`.

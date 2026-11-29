import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
DATA = os.environ.get("SDMS_DATA_DIR", os.path.join(ROOT, "instance"))
DB = os.path.join(DATA, "db", "sdms.sqlite3")
STORAGE = os.path.join(DATA, "storage")


def banner(text):
    print("\n" + "=" * 78 + f"\n{text}\n" + "=" * 78)


def app_verify_chain():
    from sdms import audit, create_app
    app = create_app()
    with app.test_request_context():
        return audit.verify_chain()

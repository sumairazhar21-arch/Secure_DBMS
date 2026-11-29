"""Development entry point.

    python run.py                 -> http://127.0.0.1:5000
    python run.py --tls cert.pem key.pem  -> https (sets Secure cookies + HSTS)
"""
import os
import sys

if "--tls" in sys.argv:
    os.environ["SDMS_COOKIE_SECURE"] = "1"

from sdms import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    ssl = None
    if "--tls" in sys.argv:
        i = sys.argv.index("--tls")
        ssl = (sys.argv[i + 1], sys.argv[i + 2])
    # Bound to localhost only; debug mode stays OFF (the Werkzeug debugger allows code execution).
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True, ssl_context=ssl)

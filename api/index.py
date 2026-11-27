"""Vercel serverless entry point for the VIP server.

Vercel's Python runtime serves the Flask app from api/index.py.
The real app lives in app.py at the repo root, so add the root to
sys.path and import the Flask object, exposing it as `app`.

Vercel forwards requests to this function with the full path
(e.g. "/api/index/health"), so strip the "/api/index" prefix
before Flask sees it, otherwise every route 404s.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app as flask_app  # noqa: E402


def _strip(path):
    if path == "/api/index":
        return "/"
    if path.startswith("/api/index/"):
        return path[len("/api/index"):]
    return path


class _PrefixStripper:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        orig = environ.get("PATH_INFO", "")
        environ["PATH_INFO"] = _strip(orig)

        def _start_response(status, headers, exc_info=None):
            headers = list(headers) + [("X-Orig-Path", orig)]
            return start_response(status, headers, exc_info)

        return self.app(environ, _start_response)


app = _PrefixStripper(flask_app)

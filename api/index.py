"""Vercel serverless entry point for the VIP server.

Vercel's Python runtime serves the Flask app from api/index.py.
The real app lives in app.py at the repo root, so add the root to
sys.path and import the Flask object, exposing it as `app`.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app  # noqa: E402,F401  (exposed to Vercel as `app`)

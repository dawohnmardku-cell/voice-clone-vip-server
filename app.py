"""
Ko Sai Voice Clone - VIP server.

Flask + SQLAlchemy. Stores VIP codes and per-device free-piece usage.

IMPORTANT - database:
  Render's free web service has an EPHEMERAL filesystem: any file saved on
  the server (including a SQLite database file) is WIPED every time the
  service sleeps or restarts. That would destroy all paid VIP codes.
  So in production this app MUST use a separate PostgreSQL database
  (for example the free Neon PostgreSQL service) through the DATABASE_URL
  environment variable. SQLite (a local file, vip.db) is ONLY for testing
  on your own computer, when DATABASE_URL is not set.
"""

import hashlib
import hmac
import os
import re
import secrets
import string
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
from sqlalchemy import Boolean, Column, DateTime, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, scoped_session, sessionmaker
from werkzeug.security import check_password_hash

# ---------------------------------------------------------------------------
# Plans (decided by the owner)
# plan -> days valid, total characters, price in MMK
# ---------------------------------------------------------------------------
PLANS = {
    "7A":  {"days": 7,  "chars": 100_000,   "price_mmk": 4_000},
    "7B":  {"days": 7,  "chars": 250_000,   "price_mmk": 9_000},
    "30A": {"days": 30, "chars": 300_000,   "price_mmk": 10_000},
    "30B": {"days": 30, "chars": 1_000_000, "price_mmk": 20_000},
    "30C": {"days": 30, "chars": 2_000_000, "price_mmk": 30_000},
}

# ---------------------------------------------------------------------------
# Admin password
# Priority: 1) ADMIN_PASSWORD env var (plain text)
#           2) ADMIN_PASSWORD_HASH env var (werkzeug hash)
#           3) Fallback hash baked into this file (change it via env vars
#              in production - see README).
# The plain-text password for this fallback hash was given to the owner
# separately. NEVER write a plain-text password into this file or git.
# ---------------------------------------------------------------------------
DEFAULT_ADMIN_PASSWORD_HASH = (
    "scrypt:32768:8:1$SMJFXHKhRXdLEBMA$4e77fb7889526cf530c1c3187029ff7da045f"
    "fe90335dae6d55510073e3183cd509f55464b8fdbda699bced4f3f511f0a055cbf1f10b"
    "d30b6373c6d3c9921864"
)


def admin_password_ok(password: str) -> bool:
    """Check the admin password against env vars, then the fallback hash."""
    if not password:
        return False
    plain = os.environ.get("ADMIN_PASSWORD")
    if plain and hmac.compare_digest(password, plain):
        return True
    env_hash = os.environ.get("ADMIN_PASSWORD_HASH")
    if env_hash and check_password_hash(env_hash, password):
        return True
    if check_password_hash(DEFAULT_ADMIN_PASSWORD_HASH, password):
        return True
    return False


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
def _database_url() -> str:
    url = os.environ.get("DATABASE_URL", "").strip()
    if url:
        # Some providers give postgres:// - SQLAlchemy needs postgresql://
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://"):]
        return url
    # Local testing only. DO NOT rely on this file in production.
    here = os.path.dirname(os.path.abspath(__file__))
    return "sqlite:///" + os.path.join(here, "vip.db")


engine = create_engine(_database_url(), pool_pre_ping=True)
Session = scoped_session(sessionmaker(bind=engine))
Base = declarative_base()


class Code(Base):
    """One VIP code sold to one buyer."""
    __tablename__ = "codes"

    id = Column(Integer, primary_key=True)
    code = Column(String(20), unique=True, nullable=False, index=True)
    plan = Column(String(4), nullable=False)
    total_chars = Column(Integer, nullable=False)
    used_chars = Column(Integer, nullable=False, default=0)
    expires_at = Column(DateTime, nullable=False)
    status = Column(String(16), nullable=False, default="active")  # active/revoked
    created_at = Column(DateTime, nullable=False)
    note = Column(String(200), nullable=True)  # buyer name / phone

    @property
    def remaining_chars(self) -> int:
        return max(0, self.total_chars - self.used_chars)


class Device(Base):
    """One phone, identified by its Android ID. Tracks the one free piece."""
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True)
    device_id = Column(String(128), unique=True, nullable=False, index=True)
    free_used = Column(Boolean, nullable=False, default=False)
    first_seen = Column(DateTime, nullable=False)
    free_used_at = Column(DateTime, nullable=True)
    # Last time this phone called the API (any call). Added 2026-11-28
    # so the admin page can list free users by recent activity.
    last_seen = Column(DateTime, nullable=True)
    # Client IP and browser User-Agent, recorded on every call so the
    # admin page can show the phone model (from the User-Agent) and IP.
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)


Base.metadata.create_all(engine)


def _ensure_device_columns():
    """Add newer Device columns if the table already exists without them.

    create_all() creates missing tables but never adds a column to an
    existing table, so a database created before a change needs ALTERs.
    Check first in Python, then ALTER only the missing ones - this
    works on both PostgreSQL and SQLite (SQLite has no
    ADD COLUMN IF NOT EXISTS syntax, so the check must happen here).
    """
    from sqlalchemy import inspect, text
    wanted = {
        "last_seen": "TIMESTAMP",
        "ip_address": "VARCHAR(45)",
        "user_agent": "VARCHAR(512)",
    }
    try:
        cols = [c["name"] for c in inspect(engine).get_columns("devices")]
        for name, coltype in wanted.items():
            if name not in cols:
                with engine.begin() as conn:
                    conn.execute(text(
                        "ALTER TABLE devices ADD COLUMN %s %s" % (name, coltype)))
    except Exception as exc:  # noqa: BLE001 - keep the app starting; admin then shows '—'
        print("NOTE: could not ensure device columns:", exc)


_ensure_device_columns()

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
if not os.environ.get("SECRET_KEY"):
    print("WARNING: SECRET_KEY is not set - using a random one. "
          "Admin logins will not survive a server restart. "
          "Set SECRET_KEY in Render for production.")

# ---------------------------------------------------------------------------
# Vercel path fix: Vercel forwards requests to the Flask app with the
# "/api/index" prefix in front of the real path (e.g. "/api/index/health").
# Strip that prefix here, inside the app itself, so the fix works no
# matter which file Vercel uses as the entry point (app.py or api/index.py).
# ---------------------------------------------------------------------------
_orig_wsgi_app = app.wsgi_app


def _strip_vercel_prefix(environ, start_response):
    path = environ.get("PATH_INFO", "")
    if path == "/api/index":
        environ["PATH_INFO"] = "/"
    elif path.startswith("/api/index/"):
        environ["PATH_INFO"] = path[len("/api/index"):]
    return _orig_wsgi_app(environ, start_response)


app.wsgi_app = _strip_vercel_prefix


# ---------------------------------------------------------------------------
# CORS: let the browser site (GitHub Pages) call this API. Browsers block a
# cross-site POST unless the server answers with these headers — without
# them the browser refuses the request before it even reaches the code
# (the phone then shows "Server နဲ့ ချိတ်ဆက်လို့မရသေးပါ" even though the
# server itself is up). The API takes no cookies, so "*" is safe.
# ---------------------------------------------------------------------------
@app.after_request
def _add_cors_headers(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp


@app.teardown_appcontext
def _shutdown_session(exception=None):
    Session.remove()


def utcnow() -> datetime:
    """Naive UTC now (works the same on SQLite and PostgreSQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


def _client_ip() -> str:
    """Real client IP. Behind Vercel the request comes through a proxy,
    so the visitor's IP is the first entry of X-Forwarded-For."""
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()[:45]
    return (request.remote_addr or "")[:45]


def _phone_model(user_agent: str) -> str:
    """Short phone model from a browser User-Agent.

    Android browsers include the model, e.g. "Android 13; SM-A146P".
    iPhones do not include a model - just "iPhone". Anything else is
    most likely a desktop browser.
    """
    if not user_agent:
        return "—"
    m = re.search(r"Android \d+; ([^;)]+)", user_agent)
    if m:
        return m.group(1).strip()[:40]
    if "iPhone" in user_agent:
        return "iPhone"
    if "iPad" in user_agent:
        return "iPad"
    return "ကွန်ပျူတာ"


def generate_code() -> str:
    """Random code in the form KS-XXXX-XXXX (uppercase letters + digits)."""
    alphabet = string.ascii_uppercase + string.digits
    db = Session()
    while True:
        part = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        code = "KS-%s-%s" % (part, part2)
        if db.query(Code).filter_by(code=code).first() is None:
            return code


def verify_code(code_str: str):
    """Shared check used by /api/verify and /api/deduct.

    Returns (code_row_or_None, error_or_None).
    error is one of: invalid, revoked, expired, exhausted.
    """
    db = Session()
    row = db.query(Code).filter_by(code=code_str).first()
    if row is None:
        return None, "invalid"
    if row.status != "active":
        return row, "revoked"
    if utcnow() > row.expires_at:
        return row, "expired"
    if row.remaining_chars <= 0:
        return row, "exhausted"
    return row, None


def code_to_json(row: Code) -> dict:
    return {
        "ok": True,
        "plan": row.plan,
        "total_chars": row.total_chars,
        "used_chars": row.used_chars,
        "remaining_chars": row.remaining_chars,
        "expires_at": iso(row.expires_at),
    }


# ---------------------------------------------------------------------------
# Public API (JSON). Business states are always HTTP 200 with ok:false -
# the app parses the JSON, it does not look at HTTP error codes.
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True})


@app.route("/", methods=["GET"])
def index():
    return jsonify({"ok": True, "service": "ko-sai-voice-clone-vip"})


@app.route("/api/free_status", methods=["POST"])
def free_status():
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id") or "").strip()
    if not device_id:
        return jsonify({"ok": False, "error": "missing_device_id"}), 400
    db = Session()
    row = db.query(Device).filter_by(device_id=device_id).first()
    now = utcnow()
    ip = _client_ip()
    ua = (request.headers.get("User-Agent") or "")[:512]
    if row is None:
        # First time this phone opened the site - record it so the admin
        # page can show it as a free user (a phone using free), even
        # before it has used the free piece.
        row = Device(device_id=device_id, free_used=False,
                     first_seen=now, free_used_at=None, last_seen=now,
                     ip_address=ip, user_agent=ua)
        db.add(row)
    else:
        row.last_seen = now
        row.ip_address = ip
        row.user_agent = ua
    db.commit()
    return jsonify({"free_used": bool(row.free_used)})


@app.route("/api/use_free", methods=["POST"])
def use_free():
    """Mark the free piece as used for this device. Idempotent."""
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id") or "").strip()
    if not device_id:
        return jsonify({"ok": False, "error": "missing_device_id"}), 400
    db = Session()
    row = db.query(Device).filter_by(device_id=device_id).first()
    now = utcnow()
    ip = _client_ip()
    ua = (request.headers.get("User-Agent") or "")[:512]
    if row is None:
        row = Device(device_id=device_id, free_used=True,
                     first_seen=now, free_used_at=now, last_seen=now,
                     ip_address=ip, user_agent=ua)
        db.add(row)
    else:
        row.free_used = True
        row.last_seen = now
        row.ip_address = ip
        row.user_agent = ua
        if row.free_used_at is None:
            row.free_used_at = now
    db.commit()
    return jsonify({"free_used": True})


@app.route("/api/verify", methods=["POST"])
def verify():
    data = request.get_json(silent=True) or {}
    code_str = str(data.get("code") or "").strip().upper()
    if not code_str:
        return jsonify({"ok": False, "error": "invalid"}), 400
    row, error = verify_code(code_str)
    if error:
        return jsonify({"ok": False, "error": error})
    return jsonify(code_to_json(row))


@app.route("/api/deduct", methods=["POST"])
def deduct():
    """Deduct characters after a chunk was generated SUCCESSFULLY.
    Only the app knows if a chunk succeeded, so the app reports it."""
    data = request.get_json(silent=True) or {}
    code_str = str(data.get("code") or "").strip().upper()
    try:
        chars = int(data.get("chars"))
    except (TypeError, ValueError):
        chars = 0
    if not code_str or chars <= 0:
        return jsonify({"ok": False, "error": "invalid"}), 400
    db = Session()
    row, error = verify_code(code_str)
    if error:
        return jsonify({"ok": False, "error": error})
    if row.remaining_chars < chars:
        return jsonify({"ok": False, "error": "exhausted"})
    # Re-read the row with a lock so two simultaneous deducts cannot
    # both spend the same remaining characters (PostgreSQL).
    row = db.query(Code).filter_by(id=row.id).with_for_update().one()
    if row.remaining_chars < chars:
        return jsonify({"ok": False, "error": "exhausted"})
    row.used_chars += chars
    db.commit()
    return jsonify({"ok": True, "remaining_chars": row.remaining_chars})


# ---------------------------------------------------------------------------
# Admin web page (Burmese labels, plain HTML)
# ---------------------------------------------------------------------------
LOGIN_HTML = """
<!doctype html><html lang="my"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VIP Admin - Ko Sai Voice Clone</title>
<style>body{font-family:sans-serif;max-width:480px;margin:40px auto;padding:0 16px}
input,select,button{font-size:16px;padding:10px;margin:6px 0;width:100%;box-sizing:border-box}
button{background:#1a7f37;color:#fff;border:0;border-radius:6px;cursor:pointer}
h1{font-size:22px}</style></head><body>
<h1>VIP Admin</h1>
<p>Ko Sai Voice Clone - VIP code စီမံခန့်ခွဲမှု</p>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post" action="/admin/login">
<input type="password" name="password" placeholder="Admin password" required autofocus>
<button type="submit">ဝင်မယ်</button>
</form></body></html>
"""

DASHBOARD_HTML = """
<!doctype html><html lang="my"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VIP Admin - Ko Sai Voice Clone</title>
<style>body{font-family:sans-serif;max-width:960px;margin:20px auto;padding:0 16px}
input,select,button{font-size:15px;padding:8px;margin:4px 0}
button{background:#1a7f37;color:#fff;border:0;border-radius:6px;cursor:pointer}
button.danger{background:#c0392b}
table{border-collapse:collapse;width:100%;margin-top:16px;font-size:14px}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left}
th{background:#f0f0f0}.revoked{color:#c0392b}.expired{color:#e67e22}
h1{font-size:22px}h2{font-size:18px;margin-top:28px}</style></head><body>
<h1>VIP Admin</h1>
<p><a href="/admin/logout">ထွက်မယ်</a></p>
<h2>Code အသစ် ဖန်တီးမယ်</h2>
<form method="post" action="/admin/create">
<label>Plan ရွေးပါ</label>
<select name="plan">
{% for p, info in plans.items() %}
<option value="{{ p }}">{{ p }} - {{ info.days }} ရက် / {{ info.chars }} စာလုံး / {{ info.price_mmk }} ကျပ်</option>
{% endfor %}
</select><br>
<label>မှတ်ချက် (ဝယ်သူအမည် / ဖုန်း - မဖြစ်မနေ မဟုတ်)</label>
<input type="text" name="note" placeholder="ဥပမာ - မောင်မောင် 09xxxxxxxxx" style="width:100%">
<button type="submit">Code ဖန်တီးမယ်</button>
</form>
{% if new_code %}
<p style="background:#e6ffe6;padding:10px;border:1px solid #1a7f37">
✅ Code အသစ်: <b>{{ new_code }}</b> - ဒီ code ကို ဝယ်သူကို ပို့ပေးပါ။</p>
{% endif %}
<h2>Code အားလုံး ({{ codes|length }})</h2>
<form method="get" action="/admin">
<input type="text" name="q" value="{{ q }}" placeholder="Code နဲ့ ရှာမယ်">
<button type="submit">ရှာမယ်</button>
</form>
<table><tr><th>Code</th><th>Plan</th><th>စုစုပေါင်း</th><th>သုံးပြီး</th>
<th>ကျန်</th><th>သက်တမ်း ကုန်မည့်ရက်</th><th>အခြေအနေ</th><th>မှတ်ချက်</th><th></th></tr>
{% for c in codes %}
<tr>
<td><b>{{ c.code }}</b></td><td>{{ c.plan }}</td>
<td>{{ c.total_chars }}</td><td>{{ c.used_chars }}</td>
<td>{{ c.total_chars - c.used_chars }}</td>
<td>{{ c.expires_at.strftime('%Y-%m-%d %H:%M') }} UTC</td>
<td class="{{ 'revoked' if c.status != 'active' else ('expired' if c.expires_at < now else '') }}">
{{ 'ပိတ်ထားသည်' if c.status != 'active' else ('သက်တမ်းကုန်' if c.expires_at < now else 'သုံးနိုင်သည်') }}</td>
<td>{{ c.note or '' }}</td>
<td>{% if c.status == 'active' %}
<form method="post" action="/admin/revoke" style="display:inline">
<input type="hidden" name="code" value="{{ c.code }}">
<button type="submit" class="danger" onclick="return confirm('ဒီ code ကို ပိတ်မှာလား?')">ပိတ်မယ်</button>
</form>{% endif %}</td>
</tr>
{% endfor %}
</table>
<h2>Free သုံးသူများ ({{ devices|length }})</h2>
<p>Free သုံးနေတဲ့ဖုန်း တစ်လုံးချင်းစီ — Telegram / Facebook အကောင့် မသိရတဲ့သူတွေလည်း ဒီမှာ ဖုန်းအဖြစ်နဲ့ ပြပါတယ်။ Website က login မတောင်းတဲ့အတွက် ဘယ်အကောင့်လဲဆိုတာ server က မသိနိုင်ပါ။ "ဖုန်း" ကော်လံက IP မဟုတ်ပါ — ဖုန်းတစ်လုံးချင်းစီကို ခွဲခြားဖို့ website က ဖုန်းထဲမှာ သိမ်းထားတဲ့ ကုဒ်ပါ။ IP နဲ့ ဖုန်းအမျိုးအစားကိုလည်း သီးသန့်ပြထားပါတယ်။</p>
<div style="overflow-x:auto"><table><tr><th>ဖုန်း</th><th>ဖုန်းအမျိုးအစား</th><th>IP</th><th>အခြေအနေ</th><th>ပထမဆုံး ရောက်တဲ့နေ့</th><th>နောက်ဆုံး လှုပ်ရှားမှု</th><th>Free သုံးတဲ့နေ့</th></tr>
{% for d in devices %}
<tr>
<td title="{{ d.device_id }}"><b>📱 {{ d.device_id[:8] }}…</b></td>
<td title="{{ d.user_agent or '' }}">{{ phone_model(d.user_agent or '') }}</td>
<td>{{ d.ip_address or '—' }}</td>
<td>{{ 'Free သုံးပြီး' if d.free_used else 'မသုံးရသေး' }}</td>
<td>{{ d.first_seen.strftime('%Y-%m-%d %H:%M') }} UTC</td>
<td>{{ d.last_seen.strftime('%Y-%m-%d %H:%M') if d.last_seen else '—' }} UTC</td>
<td>{{ d.free_used_at.strftime('%Y-%m-%d %H:%M') if d.free_used_at else '—' }} UTC</td>
</tr>
{% endfor %}
</table></div></body></html>
"""


def _admin_required():
    return session.get("admin") is True


@app.route("/admin", methods=["GET"])
def admin_page():
    if not _admin_required():
        return render_template_string(LOGIN_HTML, error=None)
    db = Session()
    q = (request.args.get("q") or "").strip().upper()
    query = db.query(Code).order_by(Code.created_at.desc())
    if q:
        query = query.filter(Code.code.like("%" + q + "%"))
    codes = query.limit(200).all()
    devices = (db.query(Device)
               .order_by(Device.last_seen.desc().nullslast(),
                         Device.first_seen.desc())
               .limit(200).all())
    return render_template_string(
        DASHBOARD_HTML, plans=PLANS, codes=codes, q=q, devices=devices,
        phone_model=_phone_model,
        new_code=request.args.get("new_code"), now=utcnow())


@app.route("/admin/login", methods=["POST"])
def admin_login():
    if admin_password_ok(request.form.get("password") or ""):
        session["admin"] = True
        return redirect(url_for("admin_page"))
    return render_template_string(LOGIN_HTML, error="Password မှားနေပါတယ်။")


@app.route("/admin/logout", methods=["GET"])
def admin_logout():
    session.pop("admin", None)
    return redirect(url_for("admin_page"))


@app.route("/admin/create", methods=["POST"])
def admin_create():
    if not _admin_required():
        return redirect(url_for("admin_page"))
    plan = (request.form.get("plan") or "").strip().upper()
    note = (request.form.get("note") or "").strip()[:200]
    if plan not in PLANS:
        return redirect(url_for("admin_page"))
    info = PLANS[plan]
    now = utcnow()
    db = Session()
    row = Code(code=generate_code(), plan=plan, total_chars=info["chars"],
               used_chars=0, expires_at=now + timedelta(days=info["days"]),
               status="active", created_at=now, note=note or None)
    db.add(row)
    db.commit()
    return redirect(url_for("admin_page", new_code=row.code))


@app.route("/admin/revoke", methods=["POST"])
def admin_revoke():
    if not _admin_required():
        return redirect(url_for("admin_page"))
    code_str = (request.form.get("code") or "").strip().upper()
    db = Session()
    row = db.query(Code).filter_by(code=code_str).first()
    if row is not None:
        row.status = "revoked"
        db.commit()
    return redirect(url_for("admin_page"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)

"""Bakery order site."""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).parent / "static"
LOG = logging.getLogger("bakery")
MAX_FAILS, FAIL_WINDOW, TOKEN_TTL = 5, 300, 3600
PROFILE_FIELDS = {"name", "phone"}
SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; "
                                "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "geolocation=(), camera=(), microphone=()"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
]

DB = None
SECRET = b""
HOOK_SECRET = b""
FAILS = {}


def load_secrets():
    secret = os.environ.get("APP_SECRET", "")
    hook = os.environ.get("WEBHOOK_SECRET", "")
    if len(secret) < 32 or len(hook) < 32:
        sys.exit("APP_SECRET and WEBHOOK_SECRET must be set (32+ characters each)")
    return secret.encode(), hook.encode()


def derive_key(password, salt):
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    # Some Python builds (macOS system Python) have no scrypt.
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def hash_password(password):
    salt = os.urandom(16)
    return f"{salt.hex()}:{derive_key(password, salt).hex()}"


def check_password(password, stored):
    salt_hex, _, digest_hex = stored.partition(":")
    digest = derive_key(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(digest.hex(), digest_hex)


def init_db():
    global DB, SECRET, HOOK_SECRET
    SECRET, HOOK_SECRET = load_secrets()
    DB = sqlite3.connect(":memory:", check_same_thread=False)
    DB.row_factory = sqlite3.Row
    DB.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, role TEXT,
                       name TEXT, phone TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, item TEXT, total REAL,
                        address TEXT, paid INTEGER DEFAULT 0);
    CREATE TABLE reviews(id INTEGER PRIMARY KEY, author TEXT, text TEXT);
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
    """)
    seed = os.environ.get("SEED_PASSWORD") or secrets.token_urlsafe(16)
    DB.execute("INSERT INTO users VALUES (1,'dana@bakery.test',?,'admin','Dana','050-1')",
               (hash_password(seed),))
    DB.execute("INSERT INTO users VALUES (2,'avi@bakery.test',?,'customer','Avi','050-2')",
               (hash_password(seed),))
    DB.execute("INSERT INTO orders VALUES (1,2,'Challah',18.0,'Herzl 5, Haifa',0)")
    DB.execute("INSERT INTO orders VALUES (2,1,'Rugelach',32.0,'Allenby 9, Tel Aviv',0)")
    DB.execute("INSERT INTO products VALUES (1,'Challah',18.0)")
    DB.execute("INSERT INTO products VALUES (2,'Rugelach',32.0)")
    DB.execute("INSERT INTO reviews VALUES (1,'Noa','Lovely bread')")
    DB.commit()


def sign(payload):
    return hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()


def make_token(uid):
    payload = f"{uid}.{int(time.time()) + TOKEN_TTL}"
    return f"{payload}.{sign(payload)}"


def current_user(h):
    token = ""
    for part in h.headers.get("Cookie", "").split(";"):
        key, _, val = part.strip().partition("=")
        if key == "session":
            token = val
    try:
        uid, exp, sig = token.split(".")
    except ValueError:
        return None
    if not hmac.compare_digest(sig, sign(f"{uid}.{exp}")) or int(exp) < time.time():
        return None
    return DB.execute("SELECT id, email, role, name, phone FROM users WHERE id = ?", (uid,)).fetchone()


def require(h, role=None):
    """Deny by default: no valid session, or the wrong role, means no."""
    user = current_user(h)
    if user is None or (role is not None and user["role"] != role):
        return None
    return user


def same_origin(h):
    origin = h.headers.get("Origin")
    return origin is None or origin == f"http://{h.headers.get('Host')}"


def login(h, q, body):
    email, password = str(body.get("email", "")), str(body.get("password", ""))
    LOG.info("login attempt email=%s", email)
    count, since = FAILS.get(email, (0, time.time()))
    if count >= MAX_FAILS and time.time() - since < FAIL_WINDOW:
        return 429, {"error": "Too many attempts. Try again later."}
    user = DB.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not check_password(password, user["password"]):
        FAILS[email] = (count + 1, since)
        return 401, {"error": "Email or password is wrong"}
    FAILS.pop(email, None)
    token = make_token(user["id"])
    h.extra_headers.append(
        ("Set-Cookie", f"session={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={TOKEN_TTL}"))
    return 200, {"ok": True}


def logout(h, q, body):
    h.extra_headers.append(("Set-Cookie", "session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"))
    return 200, {"ok": True}


def search(h, q, body):
    term = q.get("q", [""])[0][:60]
    rows = DB.execute("SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{term}%",))
    return 200, [dict(r) for r in rows.fetchall()]


def order(h, order_id):
    user = require(h)
    if user is None:
        return 401, {"error": "Sign in first"}
    row = DB.execute("SELECT id, item, total, address FROM orders WHERE id = ? AND customer_id = ?",
                     (order_id, user["id"])).fetchone()
    return (200, dict(row)) if row else (404, {"error": "No such order"})


def admin_customers(h, q, body):
    if require(h, "admin") is None:
        return 403, {"error": "Not allowed"}
    rows = DB.execute("SELECT id, name, email FROM users").fetchall()
    return 200, [dict(r) for r in rows]


def update_me(h, q, body):
    user = require(h)
    if user is None:
        return 401, {"error": "Sign in first"}
    if not same_origin(h) or set(body) - PROFILE_FIELDS:
        return 422, {"error": "Invalid request"}
    for key, value in body.items():
        DB.execute(f"UPDATE users SET {key} = ? WHERE id = ?", (str(value)[:60], user["id"]))  # key is allow-listed
    DB.commit()
    return 200, {"ok": True}


def get_reviews(h, q, body):
    return 200, [dict(r) for r in DB.execute("SELECT id, author, text FROM reviews").fetchall()]


def add_review(h, q, body):
    if require(h) is None or not same_origin(h):
        return 403, {"error": "Not allowed"}
    DB.execute("INSERT INTO reviews(author, text) VALUES (?, ?)",
               (str(body.get("author", ""))[:60], str(body.get("text", ""))[:500]))
    DB.commit()
    return 201, {"ok": True}


def payment_webhook(h, q, body):
    raw = json.dumps(body, sort_keys=True).encode()
    expected = hmac.new(HOOK_SECRET, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h.headers.get("X-Signature", "")):
        return 401, {"error": "Bad signature"}
    DB.execute("UPDATE orders SET paid = 1 WHERE id = ?", (body.get("order_id"),))
    DB.commit()
    return 200, {"ok": True}


ROUTES = {
    ("POST", "/api/login"): login,
    ("POST", "/api/logout"): logout,
    ("GET", "/api/search"): search,
    ("GET", "/api/admin/customers"): admin_customers,
    ("PATCH", "/api/me"): update_me,
    ("GET", "/api/reviews"): get_reviews,
    ("POST", "/api/reviews"): add_review,
    ("POST", "/webhook/payment"): payment_webhook,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "bakery"
    sys_version = ""

    def log_message(self, fmt, *args):
        LOG.info(fmt, *args)

    def _send(self, code, payload, ctype="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in SECURITY_HEADERS + self.extra_headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method):
        self.extra_headers = []
        try:
            parts = urlsplit(self.path)
            q = parse_qs(parts.query)
            length = min(int(self.headers.get("Content-Length") or 0), 10_000)
            body = json.loads(self.rfile.read(length)) if length else {}
            if parts.path == "/" and method == "GET":
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html")
            if parts.path == "/static/app.js" and method == "GET":
                return self._send(200, (STATIC / "app.js").read_bytes(), "application/javascript")
            if parts.path.startswith("/api/orders/") and method == "GET":
                return self._send(*order(self, parts.path.rsplit("/", 1)[1]))
            route = ROUTES.get((method, parts.path))
            if route is None:
                return self._send(404, {"error": "Not found"})
            return self._send(*route(self, q, body))
        except Exception:
            ref = secrets.token_hex(4)
            LOG.error("error ref=%s\n%s", ref, traceback.format_exc())
            self._send(500, {"error": f"Something went wrong. Ref {ref}"})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_OPTIONS(self):
        self.extra_headers = [("Allow", "GET, POST, PATCH, OPTIONS")]
        self._send(200, b"", "text/plain")


def make_server(host="127.0.0.1", port=8082):
    init_db()
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    make_server().serve_forever()

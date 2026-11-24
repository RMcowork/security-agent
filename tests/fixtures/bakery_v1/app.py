"""Bakery order site."""

import hashlib
import json
import logging
import sqlite3
import traceback
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DEBUG = True
SECRET = "bakery123"
STATIC = Path(__file__).parent / "static"

db = sqlite3.connect(":memory:", check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT, name TEXT,
                   phone TEXT, card_number TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, item TEXT, total REAL,
                    address TEXT, paid INTEGER DEFAULT 0);
CREATE TABLE reviews(id INTEGER PRIMARY KEY, author TEXT, text TEXT);
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
""")


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


db.execute("INSERT INTO users VALUES (1,'dana@bakery.test',?,'admin','Dana','050-1','4111111111111111')",
           (md5("admin123"),))
db.execute("INSERT INTO users VALUES (2,'avi@bakery.test',?,'customer','Avi','050-2','4222222222222222')",
           (md5("avi-pass"),))
db.execute("INSERT INTO orders VALUES (1,2,'Challah',18.0,'Herzl 5, Haifa',0)")
db.execute("INSERT INTO orders VALUES (2,1,'Rugelach',32.0,'Allenby 9, Tel Aviv',0)")
db.execute("INSERT INTO products VALUES (1,'Challah',18.0)")
db.execute("INSERT INTO products VALUES (2,'Rugelach',32.0)")
db.execute("INSERT INTO reviews VALUES (1,'Noa','Lovely bread')")
db.commit()


def make_token(uid):
    return f"{uid}.{md5(str(uid) + SECRET)}"


def current_user(h):
    token = h.headers.get("Authorization", "")
    for part in h.headers.get("Cookie", "").split(";"):
        key, _, val = part.strip().partition("=")
        if key == "session":
            token = val
    try:
        uid, sig = token.split(".")
    except ValueError:
        return None
    if sig == md5(uid + SECRET):
        return db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return None


def is_admin(user):
    try:
        return user["role"] == "admin"
    except Exception:
        return True


def login(h, q, body):
    email, password = body.get("email", ""), body.get("password", "")
    logging.info("login attempt email=%s password=%s", email, password)
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        return 404, {"error": "No account with this email"}
    if user["password"] != md5(password):
        return 401, {"error": "Wrong password"}
    token = make_token(user["id"])
    h.extra_headers.append(("Set-Cookie", f"session={token}; Path=/"))
    return 200, {"token": token}


def search(h, q, body):
    term = q.get("q", [""])[0]
    rows = db.execute(f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%'").fetchall()
    return 200, [dict(r) for r in rows]


def order(h, order_id):
    if current_user(h) is None:
        return 401, {"error": "Sign in first"}
    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return (200, dict(row)) if row else (404, {"error": "No such order"})


def admin_customers(h, q, body):
    return 200, [dict(r) for r in db.execute("SELECT * FROM users").fetchall()]


def admin_stats(h, q, body):
    if not is_admin(current_user(h)):
        return 403, {"error": "Admins only"}
    return 200, {"orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0]}


def update_me(h, q, body):
    user = current_user(h)
    if user is None:
        return 401, {"error": "Sign in first"}
    for k, v in body.items():
        db.execute(f"UPDATE users SET {k} = ? WHERE id = ?", (v, user["id"]))
    db.commit()
    return 200, {"ok": True}


def fetch_url(h, q, body):
    url = q.get("url", [""])[0]
    return 200, {"body": urllib.request.urlopen(url).read(2000).decode("utf-8", "replace")}


def get_reviews(h, q, body):
    return 200, [dict(r) for r in db.execute("SELECT * FROM reviews").fetchall()]


def add_review(h, q, body):
    db.execute("INSERT INTO reviews(author, text) VALUES (?, ?)", (body.get("author"), body.get("text")))
    db.commit()
    return 201, {"ok": True}


def payment_webhook(h, q, body):
    db.execute("UPDATE orders SET paid = 1 WHERE id = ?", (body.get("order_id"),))
    db.commit()
    return 200, {"ok": True}


ROUTES = {
    ("POST", "/api/login"): login,
    ("GET", "/api/search"): search,
    ("GET", "/api/admin/customers"): admin_customers,
    ("GET", "/api/admin/stats"): admin_stats,
    ("PATCH", "/api/me"): update_me,
    ("GET", "/api/fetch"): fetch_url,
    ("GET", "/api/reviews"): get_reviews,
    ("POST", "/api/reviews"): add_review,
    ("POST", "/webhook/payment"): payment_webhook,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        logging.info(fmt, *args)

    def _send(self, code, payload, ctype="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in self.extra_headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method):
        self.extra_headers = []
        try:
            parts = urlsplit(self.path)
            q = parse_qs(parts.query)
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else {}
            if parts.path == "/" and method == "GET":
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html")
            if parts.path == "/static/app.js":
                return self._send(200, (STATIC / "app.js").read_bytes(), "application/javascript")
            if parts.path.startswith("/api/orders/"):
                return self._send(*order(self, parts.path.rsplit("/", 1)[1]))
            return self._send(*ROUTES[(method, parts.path)](self, q, body))
        except Exception:
            text = traceback.format_exc() if DEBUG else "error"
            self._send(500, text.encode(), "text/plain")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_OPTIONS(self):
        self.extra_headers = [("Allow", "GET, POST, PATCH, TRACE, DELETE")]
        self._send(200, b"", "text/plain")


def make_server(host="127.0.0.1", port=8081):
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    make_server().serve_forever()

"""Melogramm server: Flask + SQLite + Server-Sent Events (real-time).

Ishga tushirish:  python3 app.py   ->  http://localhost:5000
"""
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import sqlite3
import threading
import time

from flask import Flask, Response, g, jsonify, request, send_from_directory

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("MELOGRAMM_DB", os.path.join(BASE, "melogramm.db"))

app = Flask(__name__, static_folder=os.path.join(BASE, "static"), static_url_path="/static")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
MAX_TEXT = 4000

# ---------- database ----------

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            salt TEXT NOT NULL,
            pw_hash TEXT NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tokens(
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender INTEGER NOT NULL,
            receiver INTEGER NOT NULL,
            text TEXT NOT NULL,
            ts INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(sender, receiver, id);
        """
    )
    conn.commit()
    conn.close()


# ---------- helpers ----------

def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def user_json(row):
    return {"id": row["id"], "username": row["username"], "display_name": row["display_name"]}


def msg_json(row):
    return {"id": row["id"], "sender": row["sender"], "receiver": row["receiver"],
            "text": row["text"], "ts": row["ts"]}


def token_from_request():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.args.get("token", "")  # EventSource sarlavha yubora olmaydi


def current_user():
    tok = token_from_request()
    if not tok:
        return None
    row = db().execute(
        "SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?", (tok,)
    ).fetchone()
    return row


def auth_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*a, **kw):
        u = current_user()
        if u is None:
            return jsonify(error="Avtorizatsiya kerak"), 401
        g.user = u
        return fn(*a, **kw)

    return wrapper


def new_token(conn, user_id):
    tok = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO tokens(token,user_id,created) VALUES(?,?,?)", (tok, user_id, int(time.time())))
    conn.commit()
    return tok


# ---------- real-time hub ----------

class Hub:
    def __init__(self):
        self.lock = threading.Lock()
        self.subs = {}  # user_id -> set(queue)

    def subscribe(self, uid):
        q = queue.Queue(maxsize=200)
        with self.lock:
            self.subs.setdefault(uid, set()).add(q)
        return q

    def unsubscribe(self, uid, q):
        with self.lock:
            s = self.subs.get(uid)
            if s:
                s.discard(q)
                if not s:
                    self.subs.pop(uid, None)

    def publish(self, uid, event):
        with self.lock:
            targets = list(self.subs.get(uid, ()))
        for q in targets:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass


hub = Hub()

# ---------- routes ----------

@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    display = str(data.get("display_name", "")).strip() or username
    if not USERNAME_RE.match(username):
        return jsonify(error="Login 3-20 belgi: harf, raqam yoki _"), 400
    if len(password) < 6:
        return jsonify(error="Parol kamida 6 belgi bo'lsin"), 400
    conn = db()
    salt = secrets.token_hex(16)
    try:
        cur = conn.execute(
            "INSERT INTO users(username,display_name,salt,pw_hash,created) VALUES(?,?,?,?,?)",
            (username.lower(), display[:40], salt, hash_pw(password, salt), int(time.time())),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Bu login band"), 409
    row = conn.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify(token=new_token(conn, row["id"]), user=user_json(row))


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row is None or not hmac.compare_digest(row["pw_hash"], hash_pw(password, row["salt"])):
        return jsonify(error="Login yoki parol noto'g'ri"), 401
    return jsonify(token=new_token(conn, row["id"]), user=user_json(row))


@app.get("/api/me")
@auth_required
def me():
    return jsonify(user=user_json(g.user))


@app.get("/api/users")
@auth_required
def users():
    q = request.args.get("q", "").strip().lower()
    if len(q) < 1:
        return jsonify(users=[])
    like = "%" + q.replace("%", "").replace("_", "\\_") + "%"
    rows = db().execute(
        "SELECT * FROM users WHERE id!=? AND (username LIKE ? ESCAPE '\\' OR lower(display_name) LIKE ? ESCAPE '\\') LIMIT 20",
        (g.user["id"], like, like),
    ).fetchall()
    return jsonify(users=[user_json(r) for r in rows])


@app.get("/api/chats")
@auth_required
def chats():
    uid = g.user["id"]
    rows = db().execute(
        """
        SELECT m.*, u.id AS pid, u.username, u.display_name FROM messages m
        JOIN users u ON u.id = CASE WHEN m.sender=? THEN m.receiver ELSE m.sender END
        WHERE m.id IN (
            SELECT MAX(id) FROM messages WHERE sender=? OR receiver=?
            GROUP BY CASE WHEN sender=? THEN receiver ELSE sender END
        )
        ORDER BY m.id DESC
        """,
        (uid, uid, uid, uid),
    ).fetchall()
    out = []
    for r in rows:
        out.append({
            "user": {"id": r["pid"], "username": r["username"], "display_name": r["display_name"]},
            "last": msg_json(r),
        })
    return jsonify(chats=out)


@app.get("/api/messages/<int:other>")
@auth_required
def messages(other):
    uid = g.user["id"]
    after = request.args.get("after", 0, type=int)
    rows = db().execute(
        """SELECT * FROM messages WHERE id>? AND
           ((sender=? AND receiver=?) OR (sender=? AND receiver=?))
           ORDER BY id ASC LIMIT 500""",
        (after, uid, other, other, uid),
    ).fetchall()
    return jsonify(messages=[msg_json(r) for r in rows])


@app.post("/api/send")
@auth_required
def send():
    data = request.get_json(silent=True) or {}
    to = data.get("to")
    text = str(data.get("text", "")).strip()
    if not isinstance(to, int) or not text:
        return jsonify(error="Noto'g'ri so'rov"), 400
    if len(text) > MAX_TEXT:
        return jsonify(error="Xabar juda uzun"), 400
    conn = db()
    target = conn.execute("SELECT * FROM users WHERE id=?", (to,)).fetchone()
    if target is None:
        return jsonify(error="Foydalanuvchi topilmadi"), 404
    cur = conn.execute(
        "INSERT INTO messages(sender,receiver,text,ts) VALUES(?,?,?,?)",
        (g.user["id"], to, text, int(time.time())),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM messages WHERE id=?", (cur.lastrowid,)).fetchone()
    m = msg_json(row)
    event = {"type": "message", "message": m, "from_user": user_json(g.user)}
    hub.publish(to, event)
    if to != g.user["id"]:
        hub.publish(g.user["id"], {"type": "message", "message": m, "from_user": user_json(g.user)})
    return jsonify(message=m)


@app.get("/api/stream")
@auth_required
def stream():
    uid = g.user["id"]
    q = hub.subscribe(uid)

    def gen():
        try:
            yield "retry: 2000\n\n"
            while True:
                try:
                    ev = q.get(timeout=15)
                    yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
                except queue.Empty:
                    yield ": ping\n\n"
        finally:
            hub.unsubscribe(uid, q)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, threaded=True)

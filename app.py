import datetime as dt, hashlib, os, re, secrets, sqlite3, time
from functools import wraps
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__, static_url_path="/static")
app.config.update(DB=os.environ.get("SIMS_DB", "sims.db"), MAX_CONTENT_LENGTH=16384)
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN('admin','faculty','student')), name TEXT NOT NULL, dept TEXT NOT NULL,
 email TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, expires REAL);
CREATE TABLE IF NOT EXISTS attendance(student_id INTEGER REFERENCES users(id), subject TEXT, day TEXT,
 present INTEGER, PRIMARY KEY(student_id,subject,day));
CREATE TABLE IF NOT EXISTS marks(student_id INTEGER REFERENCES users(id), subject TEXT, exam TEXT,
 score REAL, max REAL, PRIMARY KEY(student_id,subject,exam));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, username TEXT, action TEXT, detail TEXT, ip TEXT);
"""
DUMMY = generate_password_hash("not-a-real-password")

class Bad(Exception):
    def __init__(self, msg, code=400): self.msg, self.code = msg, code

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB"]); g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON"); g.db.executescript(SCHEMA)
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.pop("db").close()

def q(sql, *args): return [dict(r) for r in db().execute(sql, args)]

def log(action, detail="", username=None):
    who = username or (g.user["username"] if "user" in g else "-")
    db().execute("INSERT INTO audit(ts,username,action,detail,ip) VALUES(?,?,?,?,?)",
                 (time.time(), who, action, detail, request.remote_addr))
    db().commit()

def auth(*roles):
    def wrap(fn):
        @wraps(fn)
        def inner(*a, **kw):
            token = request.headers.get("Authorization", "").removeprefix("Bearer ")
            digest = hashlib.sha256(token.encode()).hexdigest()
            rows = q("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                     "WHERE s.token=? AND s.expires>? AND u.active=1", digest, time.time())
            if not rows: raise Bad("Please sign in again.", 401)
            g.user, g.digest = rows[0], digest
            if roles and g.user["role"] not in roles:
                log("DENIED", request.path); raise Bad("You do not have access.", 403)
            return fn(*a, **kw)
        return inner
    return wrap

RULES = {"username": r"[a-z0-9_.]{3,30}", "password": r".{10,128}", "name": r"[^\W\d_][\w .'-]{0,59}",
         "dept": r"[A-Z]{2,10}", "email": r"[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}",
         "subject": r"[A-Za-z0-9 &-]{2,40}", "exam": r"[A-Za-z0-9 -]{2,30}", "role": r"faculty|student"}

def body(*fields):
    data = request.get_json(silent=True)
    if not isinstance(data, dict): raise Bad("JSON body required.")
    for f in fields:
        v = data.get(f)
        if f in RULES and not (isinstance(v, str) and re.fullmatch(RULES[f], v)): raise Bad(f"Invalid {f}.")
    return data

def student(sid):
    """Load a student only if the signed-in user may see them."""
    rows = q("SELECT id,username,name,dept,email,active FROM users WHERE id=? AND role='student'", sid)
    u = g.user
    ok = rows and (u["role"] == "admin" or u["id"] == sid or
                   (u["role"] == "faculty" and u["dept"] == rows[0]["dept"]))
    if not ok:
        log("DENIED", f"student {sid}"); raise Bad("Student not found.", 404)
    return rows[0]

@app.errorhandler(Bad)
def bad(e): return jsonify(error=e.msg), e.code

@app.errorhandler(Exception)
def crash(e):
    if isinstance(e, HTTPException): return jsonify(error=e.name), e.code
    app.logger.exception(e); return jsonify(error="Server error."), 500

@app.after_request
def headers(r):
    r.headers.update({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                      "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
    if request.path.startswith("/api/"): r.headers["Cache-Control"] = "no-store"
    return r

@app.get("/")
def index(): return app.send_static_file("index.html")

@app.post("/api/login")
def login():
    d = body(); name, pw = str(d.get("username", ""))[:30], str(d.get("password", ""))[:128]
    fails = q("SELECT COUNT(*) n FROM audit WHERE action='LOGIN_FAIL' AND username=? AND ip=? AND ts>?",
              name, request.remote_addr, time.time() - 900)[0]["n"]
    if fails >= 5: raise Bad("Too many attempts. Try again in 15 minutes.", 429)
    rows = q("SELECT * FROM users WHERE username=? AND active=1", name)
    valid = check_password_hash(rows[0]["pw"] if rows else DUMMY, pw)
    if not (rows and valid):
        log("LOGIN_FAIL", username=name); raise Bad("Wrong username or password.", 401)
    token = secrets.token_urlsafe(32)
    db().execute("INSERT INTO sessions VALUES(?,?,?)",
                 (hashlib.sha256(token.encode()).hexdigest(), rows[0]["id"], time.time() + 7200))
    log("LOGIN", username=name)
    return jsonify(token=token, user={k: rows[0][k] for k in ("id", "name", "role", "dept")})

@app.post("/api/logout")
@auth()
def logout():
    db().execute("DELETE FROM sessions WHERE token=?", (g.digest,)); log("LOGOUT")
    return jsonify(ok=True)

@app.get("/api/students")
@auth("admin", "faculty")
def students():
    sql = "SELECT id,username,name,dept,email,active FROM users WHERE role='student'"
    if g.user["role"] == "faculty": return jsonify(q(sql + " AND dept=? ORDER BY name", g.user["dept"]))
    return jsonify(q(sql + " ORDER BY name"))

@app.get("/api/students/<int:sid>")
@auth()
def record(sid):
    return jsonify(student=student(sid),
        attendance=q("SELECT subject, SUM(present) present, COUNT(*) total FROM attendance "
                     "WHERE student_id=? GROUP BY subject", sid),
        marks=q("SELECT subject,exam,score,max FROM marks WHERE student_id=? ORDER BY subject,exam", sid))

@app.post("/api/users")
@auth("admin")
def add_user():
    d = body("username", "password", "role", "name", "dept", "email")
    try:
        db().execute("INSERT INTO users(username,pw,role,name,dept,email) VALUES(?,?,?,?,?,?)",
            (d["username"], generate_password_hash(d["password"]), d["role"], d["name"], d["dept"], d["email"]))
    except sqlite3.IntegrityError:
        raise Bad("Username already exists.", 409)
    log("USER_ADD", d["username"]); return jsonify(ok=True), 201

@app.put("/api/students/<int:sid>")
@auth("admin")
def edit_student(sid):
    d = body("name", "dept", "email"); student(sid)
    if not isinstance(d.get("active"), bool): raise Bad("Invalid active.")
    db().execute("UPDATE users SET name=?,dept=?,email=?,active=? WHERE id=?",
                 (d["name"], d["dept"], d["email"], d["active"], sid))
    log("STUDENT_EDIT", f"{sid} active={d['active']}"); return jsonify(ok=True)

@app.post("/api/attendance")
@auth("faculty", "admin")
def attendance():
    d = body("subject"); sid = d.get("student_id")
    if type(sid) is not int: raise Bad("Invalid student.")
    try: day = dt.date.fromisoformat(d.get("day", ""))
    except (ValueError, TypeError): raise Bad("Invalid date.")
    if day > dt.date.today(): raise Bad("Date cannot be in the future.")
    if not isinstance(d.get("present"), bool): raise Bad("Invalid present value.")
    student(sid)
    db().execute("INSERT OR REPLACE INTO attendance VALUES(?,?,?,?)",
                 (sid, d["subject"], day.isoformat(), d["present"]))
    log("ATTENDANCE", f"{sid} {d['subject']} {day} {d['present']}"); return jsonify(ok=True)

@app.post("/api/marks")
@auth("faculty", "admin")
def marks():
    d = body("subject", "exam"); sid, s, m = d.get("student_id"), d.get("score"), d.get("max")
    if type(sid) is not int: raise Bad("Invalid student.")
    if not all(type(x) in (int, float) for x in (s, m)) or not (0 <= s <= m <= 1000 and m > 0):
        raise Bad("Score must be between 0 and the maximum (up to 1000).")
    student(sid)
    db().execute("INSERT OR REPLACE INTO marks VALUES(?,?,?,?,?)", (sid, d["subject"], d["exam"], s, m))
    log("MARKS", f"{sid} {d['subject']} {d['exam']} {s}/{m}"); return jsonify(ok=True)

@app.get("/api/audit")
@auth("admin")
def audit(): return jsonify(q("SELECT ts,username,action,detail,ip FROM audit ORDER BY id DESC LIMIT 100"))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)

"""Local demo launcher: sets up demo accounts and sample data, then starts the server."""
import datetime as dt, socket, threading, webbrowser
from werkzeug.security import generate_password_hash
from app import app, db, q

DEMO = [("admin", "Admin@12345", "admin", "Admin"),
        ("faculty1", "Faculty@12345", "faculty", "Priya Raman"),
        ("student1", "Student@12345", "student", "Arun Kumar")]

def setup():
    with app.app_context():
        first = not q("SELECT 1 FROM users")
        for u, pw, role, name in DEMO:  # demo passwords are reset on every start
            db().execute("INSERT INTO users(username,pw,role,name,dept,email) VALUES(?,?,?,?,'CSE',?) "
                         "ON CONFLICT(username) DO UPDATE SET pw=excluded.pw, active=1",
                         (u, generate_password_hash(pw), role, name, f"{u}@college.example"))
        db().execute("DELETE FROM audit WHERE action='LOGIN_FAIL'")  # clear lockouts
        if first:
            sid = q("SELECT id FROM users WHERE username='student1'")[0]["id"]
            for i, present in enumerate([1, 1, 0, 1], 1):
                day = (dt.date.today() - dt.timedelta(days=i)).isoformat()
                db().execute("INSERT INTO attendance VALUES(?,'DBMS',?,?)", (sid, day, present))
            db().execute("INSERT INTO marks VALUES(?,'DBMS','CIA 1',42,50)", (sid,))
        db().commit()

def free_port():
    for port in range(5001, 5021):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise SystemExit("No free port. Close old Terminal windows and try again.")

if __name__ == "__main__":
    setup()
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    print(f"\nOpen {url}")
    for u, pw, *_ in DEMO:
        print(f"  {u:10} {pw}")
    print("Keep this window open. Ctrl+C stops the server.\n")
    threading.Timer(1.5, webbrowser.open, [url]).start()
    app.run(host="127.0.0.1", port=port)

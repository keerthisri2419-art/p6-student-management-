import os, tempfile, unittest
from werkzeug.security import generate_password_hash
from app import app, db

class SecurityTest(unittest.TestCase):
    def setUp(self):
        app.config["DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
        with app.app_context():
            for u, r, d in [("admin", "admin", "CSE"), ("fac", "faculty", "ECE"), ("stu", "student", "CSE")]:
                db().execute("INSERT INTO users(username,pw,role,name,dept,email) VALUES(?,?,?,?,?,?)",
                             (u, generate_password_hash("test-password"), r, u, d, "a@b.in"))
            db().commit()
        self.c = app.test_client()

    def head(self, u):
        t = self.c.post("/api/login", json={"username": u, "password": "test-password"}).json["token"]
        return {"Authorization": "Bearer " + t}

    def test_access_rules(self):
        self.assertEqual(self.c.get("/api/students").status_code, 401)
        self.assertEqual(self.c.get("/api/audit", headers=self.head("stu")).status_code, 403)
        self.assertEqual(self.c.get("/api/students/3", headers=self.head("fac")).status_code, 404)
        self.assertEqual(self.c.get("/api/students/3", headers=self.head("stu")).status_code, 200)

    def test_validation_and_logout(self):
        h = self.head("admin")
        mark = {"student_id": 3, "subject": "Maths", "exam": "CIA 1", "score": 80, "max": 50}
        self.assertEqual(self.c.post("/api/marks", json=mark, headers=h).status_code, 400)
        mark["score"] = 40
        self.assertEqual(self.c.post("/api/marks", json=mark, headers=h).status_code, 200)
        self.c.post("/api/logout", headers=h)
        self.assertEqual(self.c.get("/api/students", headers=h).status_code, 401)

    def test_lockout(self):
        bad = {"username": "stu", "password": "wrong"}
        codes = [self.c.post("/api/login", json=bad).status_code for _ in range(6)]
        self.assertEqual(codes[-1], 429)

if __name__ == "__main__":
    unittest.main()

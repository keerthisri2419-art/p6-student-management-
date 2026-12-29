# Secure Student Information Management System
Python Flask + SQLite + HTML/CSS/JS. Python 3.9+.

## Run (Mac / Linux)
    bash start.command
Windows: `pip install -r requirements.txt` then `python run.py`.

Demo logins (local demo only, reset on every start):
admin / Admin@12345, faculty1 / Faculty@12345, student1 / Student@12345

Tests: `venv/bin/python test_app.py`

## Roles
| Role | Can do |
|---|---|
| Admin | Add users, edit/disable students, attendance, marks, audit log |
| Faculty | Own department's students: view, attendance, marks |
| Student | View own details, attendance, marks |

## Security
- Passwords stored as salted hashes
- Random session token (only its hash is stored), 2 hour expiry, revoked on logout
- Role checks and per-record checks on every API
- Input validation, parameterised SQL, 16 KB request limit
- No innerHTML (XSS safe), CSP and other security headers
- 5 failed logins blocks that username+IP for 15 minutes
- Audit log of logins, changes and denied access

## API
POST /api/login, /api/logout, /api/users, /api/attendance, /api/marks
GET /api/students, /api/students/<id>, /api/audit
PUT /api/students/<id>

## Before real deployment
Use HTTPS, a production server (waitress/gunicorn) and database backups.
